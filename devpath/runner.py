"""STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.

The header check runs against our own stub (ADR-0013) or the sealed lab app target
(ADR-0014); both targets take exactly the same path. The SQL error check (ADR-0016) runs
against the lab app target only: a control request, then a probe only if the control was
clean, each with its own decision, re-check and watcher.

Rule 4: the engagement is re-read immediately before the decision, and its status and
window again immediately before the socket (``guarded_head``); a
watcher cancels an in-flight send on revoke, and it starts only once the decision is
recorded, so a decision (including a denial) is never lost to it; before any write the
engagement row is locked ``FOR UPDATE``, must be active and inside its window, and the
lock is held through the writes.

Ledger entries and rows are not atomic: a crash can leave an orphan entry, never a
silent row. The report compares ledger entries and rows in both directions.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from devpath import LABEL
from devpath.checks import EXPOSED_CHECK, HEADER_CHECK, SQL_CHECK, Check, check_for
from devpath.engagement import (
    EXECUTION_PATH,
    build_view,
    check_config,
    is_open,
    load_engagement,
)
from devpath.stub import RunningStub
from devpath.targets import (
    FILE_CONTROL,
    FILE_ENV,
    FILE_FTP,
    FILE_GIT_HEAD,
    FILE_SHAPES,
    HEAD_ROOT,
    SQL_CONTROL,
    SQL_PROBE,
    LabTarget,
    RequestShape,
)
from devpath.transport import (
    RECHECK_CODES,
    SendFailed,
    SendRefused,
    TransportDeps,
    guarded_get,
    guarded_head,
    guarded_probe,
)
from vulnscope.config import Settings
from vulnscope.ledger.canonical import JsonValue, sanitize_payload
from vulnscope.ledger.postgres_backend import PostgresChainBackend
from vulnscope.ledger.types import LedgerEntry, VerifyResult
from vulnscope.ledger.verify import verify
from vulnscope.models.evidence import Evidence
from vulnscope.models.finding import Finding
from vulnscope.models.finding_state import can_transition
from vulnscope.models.schemas.common import uuid7
from vulnscope.models.schemas.finding import EvidenceView, FindingView, SourceAdapter
from vulnscope.models.schemas.ledger import VerifyResponse
from vulnscope.policy.clock import SystemClock
from vulnscope.policy.ratelimit import InMemoryRateLimitStore, RateLimitStore
from vulnscope.policy.target import canonical_target
from vulnscope.policy.types import EngagementPolicyView, PolicyDecision, RuleId
from vulnscope.report.model import (
    DecisionFact,
    EngagementFacts,
    IntegrityCheck,
    IntegrityProblem,
    ReportModel,
    ReportOutcome,
    TargetKind,
)
from vulnscope.validate import exposed_files, sql_error
from vulnscope.validate.context import AssetContext
from vulnscope.validate.evidence import build_evidence
from vulnscope.validate.scoring import ScoredFields, expected_fields
from vulnscope.validate.security_headers import evaluate
from vulnscope.validate.types import (
    HeaderResponse,
    ProbeResponse,
    RedactedEvidence,
    SearchResponse,
)

WATCH_INTERVAL_S = 0.25
MAX_LEDGER_ENTRIES = 1000  # report read bound; more means "check incomplete"


@dataclass(frozen=True)
class RunOutcome:
    outcome: ReportOutcome
    decision_seqs: tuple[int, ...]
    finding_id: str | None
    detail: str | None = None  # closed vocabulary: a rule id or a fixed reason code
    # Exposed-files run only: (path name, result code) pairs of a closed set, in memory only.
    paths: tuple[tuple[str, str], ...] = ()


Response = HeaderResponse | SearchResponse | ProbeResponse
Sent = tuple[PolicyDecision, Response | None]


async def _watch(sending: asyncio.Event, still_permitted: Callable[[], Awaitable[bool]]) -> None:
    """Returns only when permission is gone. Idle until the decision has been recorded."""
    await sending.wait()
    while await still_permitted():
        await asyncio.sleep(WATCH_INTERVAL_S)


async def _send_watched(
    *,
    stub: RunningStub | LabTarget,
    fresh_view: Callable[[], Awaitable[EngagementPolicyView]],
    deps: TransportDeps,
    run_id: str,
    still_permitted: Callable[[], Awaitable[bool]],
    shape: RequestShape = HEAD_ROOT,
) -> Sent | None:
    """``None``: permission was withdrawn in flight and the send was cancelled. A failing
    permission poll also cancels the send, and raises (fail closed)."""
    sending = asyncio.Event()  # set by the sender after the recorded, pinned ALLOW

    async def guarded() -> Sent:
        if any(shape is item for item in FILE_SHAPES):
            return await guarded_probe(
                target=stub,  # type: ignore[arg-type]  # refused unless the lab app
                shape=shape,
                fresh_view=fresh_view,
                deps=deps,
                run_id=run_id,
                sending=sending,
            )
        if shape is HEAD_ROOT:
            return await guarded_head(
                stub=stub, fresh_view=fresh_view, deps=deps, run_id=run_id, sending=sending
            )
        return await guarded_get(
            target=stub,  # type: ignore[arg-type]  # the sender refuses all but the lab app
            shape=shape,
            fresh_view=fresh_view,
            deps=deps,
            run_id=run_id,
            sending=sending,
        )

    send = asyncio.create_task(guarded())
    watch = asyncio.create_task(_watch(sending, still_permitted))
    try:
        await asyncio.wait({send, watch}, return_when=asyncio.FIRST_COMPLETED)
        if send.done():
            return send.result()
        watch.result()
        return None
    finally:
        send.cancel()
        watch.cancel()
        await asyncio.gather(send, watch, return_exceptions=True)


async def _still_permitted(engine: AsyncEngine, engagement_id: str, org_id: str) -> bool:
    async with AsyncSession(engine) as session:
        row = await load_engagement(session, engagement_id, org_id)
        return row.status == "active" and is_open(row, SystemClock().now())


async def _chain(backend: PostgresChainBackend, engagement_id: str) -> list[LedgerEntry]:
    return [entry async for entry in backend.read(f"engagement:{engagement_id}")]


def _decision_seqs(entries: list[LedgerEntry], wanted: str) -> tuple[int, ...]:
    found = []
    for entry in entries:
        action = entry.payload.get("action")
        if entry.kind == "policy.decision" and isinstance(action, Mapping):
            if action.get("adapter") == wanted:
                found.append(entry.seq)
    return tuple(found)


class _Run:
    """One check run: its ledger backend, run id and the guarded way to send one request."""

    def __init__(
        self,
        settings: Settings,
        engine: AsyncEngine,
        engagement_id: str,
        org_id: str,
        stub: RunningStub | LabTarget,
        check: Check,
        rate_limit_store: RateLimitStore | None,
    ) -> None:
        check_config(settings, engine)
        self.settings = settings
        self.engine = engine
        self.engagement_id = engagement_id
        self.org_id = org_id
        self.stub = stub
        self.check = check
        self.backend = PostgresChainBackend(engine)
        self.run_id = uuid7()
        self.deps = TransportDeps(
            clock=SystemClock(),
            rate_limit_store=(
                InMemoryRateLimitStore() if rate_limit_store is None else rate_limit_store
            ),
            chain_backend=self.backend,
            lab_enabled=settings.enable_lab,
            lab_cidr=settings.lab_cidr,
        )

    async def fresh_view(self) -> EngagementPolicyView:
        async with AsyncSession(self.engine) as session:
            row = await load_engagement(session, self.engagement_id, self.org_id)
            return build_view(row, self.settings)

    async def still_permitted(self) -> bool:
        return await _still_permitted(self.engine, self.engagement_id, self.org_id)

    async def attempt(
        self, shape: RequestShape, prior: tuple[int, ...]
    ) -> RunOutcome | tuple[PolicyDecision, Response]:
        """One request. A ``RunOutcome`` ends the run. ``prior`` holds the decisions the
        run has already recorded."""
        try:
            sent = await _send_watched(
                stub=self.stub,
                fresh_view=self.fresh_view,
                deps=self.deps,
                run_id=self.run_id,
                still_permitted=self.still_permitted,
                shape=shape,
            )
        except SendFailed as failure:
            seq = failure.decision.ledger_seq
            assert seq is not None  # the sender refuses an unrecorded decision
            return RunOutcome("inconclusive", (*prior, seq), None, failure.code)
        except SendRefused as refusal:
            if refusal.code not in RECHECK_CODES:
                raise
            assert refusal.decision is not None and refusal.decision.ledger_seq is not None
            withdrawn: ReportOutcome = (
                "revoked" if refusal.code == "revoked_before_send" else "denied"
            )
            seqs = (*prior, refusal.decision.ledger_seq)
            return RunOutcome(withdrawn, seqs, None, refusal.code)
        if sent is None:
            entries = await _chain(self.backend, self.engagement_id)
            recorded = _decision_seqs(entries, self.check.adapter_prefix + self.run_id)
            return RunOutcome("revoked", recorded, None, "revoked_in_flight")
        decision, response = sent
        if decision.ledger_seq is None:
            raise RuntimeError("unrecorded policy decision")
        if response is None:
            outcome: ReportOutcome = "revoked" if decision.rule_id is RuleId.REVOKED else "denied"
            seqs = (*prior, decision.ledger_seq)
            return RunOutcome(outcome, seqs, None, decision.rule_id.value)
        return decision, response

    async def record(
        self,
        decision: PolicyDecision,
        evidence: RedactedEvidence,
        scored: ScoredFields | None = None,
    ) -> RunOutcome:
        return await _record_issue(
            engine=self.engine,
            backend=self.backend,
            engagement_id=self.engagement_id,
            org_id=self.org_id,
            decision=decision,
            evidence=evidence,
            check=self.check,
            scored=scored,
        )


async def run_check(
    *,
    settings: Settings,
    engine: AsyncEngine,
    engagement_id: str,
    org_id: str,
    stub: RunningStub | LabTarget,
    rate_limit_store: RateLimitStore | None = None,
) -> RunOutcome:
    """The header presence check: one ``HEAD /``."""
    run = _Run(settings, engine, engagement_id, org_id, stub, HEADER_CHECK, rate_limit_store)
    sent = await run.attempt(HEAD_ROOT, ())
    if isinstance(sent, RunOutcome):
        return sent
    decision, response = sent
    assert isinstance(response, HeaderResponse) and decision.ledger_seq is not None
    result = evaluate(response)
    if result.outcome != "issue":
        return RunOutcome(result.outcome, (decision.ledger_seq,), None, result.reason)
    return await run.record(decision, build_evidence(result))


async def run_sql_check(
    *,
    settings: Settings,
    engine: AsyncEngine,
    engagement_id: str,
    org_id: str,
    stub: LabTarget,
    rate_limit_store: RateLimitStore | None = None,
    context: AssetContext | None = None,
) -> RunOutcome:
    """ADR-0016: the control GET, then the probe GET only after a clean control. The
    sender refuses any target but ``JUICE_SHOP``. ``detail`` is None only for ``issue``.

    ADR-0015: with a ``context`` the finding is written with a preliminary CVSS v4.0 score in
    its existing columns; without one it stays unscored (ADR-0012)."""
    run = _Run(settings, engine, engagement_id, org_id, stub, SQL_CHECK, rate_limit_store)
    first = await run.attempt(SQL_CONTROL, ())
    if isinstance(first, RunOutcome):
        return first
    control_decision, control = first
    assert isinstance(control, SearchResponse) and control_decision.ledger_seq is not None
    seqs: tuple[int, ...] = (control_decision.ledger_seq,)
    stopped = sql_error.control_stop(control)
    if stopped is not None:
        return RunOutcome(stopped.outcome, seqs, None, stopped.reason)
    second = await run.attempt(SQL_PROBE, seqs)
    if isinstance(second, RunOutcome):
        return second
    decision, probe = second
    assert isinstance(probe, SearchResponse) and decision.ledger_seq is not None
    seqs = (*seqs, decision.ledger_seq)
    result = sql_error.evaluate(control, probe)
    if result.outcome != "issue":
        return RunOutcome(result.outcome, seqs, None, result.reason)
    scored = expected_fields(context, sql_indicator=True)
    written = await run.record(decision, sql_error.build_evidence(result), scored)
    return replace(written, decision_seqs=seqs)


async def run_exposed_check(
    *,
    settings: Settings,
    engine: AsyncEngine,
    engagement_id: str,
    org_id: str,
    stub: LabTarget,
    rate_limit_store: RateLimitStore | None = None,
) -> RunOutcome:
    """ADR-0019: a HEAD of an unknown path, then HEADs of three fixed paths only after a
    usable control, each with its own decision, re-check and watcher. The sender refuses any
    target but ``JUICE_SHOP``. ``detail`` is None only for ``issue``. Meant to be its own run
    with its own rate-limit store: the burst of 5 does not cover it after another check."""
    run = _Run(settings, engine, engagement_id, org_id, stub, EXPOSED_CHECK, rate_limit_store)
    first = await run.attempt(FILE_CONTROL, ())
    if isinstance(first, RunOutcome):
        return first
    control_decision, control = first
    assert isinstance(control, ProbeResponse) and control_decision.ledger_seq is not None
    seqs: tuple[int, ...] = (control_decision.ledger_seq,)
    stopped = exposed_files.control_stop(control)
    if stopped is not None:
        return RunOutcome(stopped.outcome, seqs, None, stopped.reason)
    answers: dict[exposed_files.PathName, ProbeResponse] = {}
    decisions: dict[exposed_files.PathName, PolicyDecision] = {}
    fixed: tuple[tuple[exposed_files.PathName, RequestShape], ...] = (
        ("git_head", FILE_GIT_HEAD),
        ("env", FILE_ENV),
        ("ftp", FILE_FTP),
    )
    for name, shape in fixed:
        step = await run.attempt(shape, seqs)
        if isinstance(step, RunOutcome):
            return step
        decision, response = step
        assert isinstance(response, ProbeResponse) and decision.ledger_seq is not None
        seqs = (*seqs, decision.ledger_seq)
        answers[name], decisions[name] = response, decision
    result = exposed_files.evaluate(control, answers)
    shown = tuple(
        (item.name, "indicated" if item.outcome == "issue" else str(item.reason))
        for item in result.paths
    )
    if result.outcome != "issue":
        return RunOutcome(result.outcome, seqs, None, result.reason, shown)
    linked = next(decisions[item.name] for item in result.paths if item.outcome == "issue")
    written = await run.record(linked, exposed_files.build_evidence(result))
    return replace(written, decision_seqs=seqs, paths=shown)


async def _record_issue(
    *,
    engine: AsyncEngine,
    backend: PostgresChainBackend,
    engagement_id: str,
    org_id: str,
    decision: PolicyDecision,
    evidence: RedactedEvidence,
    check: Check,
    scored: ScoredFields | None = None,
) -> RunOutcome:
    assert decision.ledger_seq is not None
    fields = scored if scored is not None else expected_fields(None, sql_indicator=False)
    seqs = (decision.ledger_seq,)
    chain_id = f"engagement:{engagement_id}"
    adapter = SourceAdapter(name=check.adapter_name, version=check.adapter_version)
    finding_id, evidence_id = uuid7(), uuid7()
    parsed = canonical_target(decision.action.target)  # one asset per origin, not per path
    origin = f"{parsed.scheme}://{parsed.host}:{parsed.port}/"
    asset_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{engagement_id}|{origin}"))

    async with AsyncSession(engine) as session, session.begin():
        engagement = await load_engagement(session, engagement_id, org_id, lock=True)
        now = SystemClock().now()  # read after the lock is granted
        if engagement.status != "active":
            return RunOutcome("revoked", seqs, None, "revoked_before_write")
        if not is_open(engagement, now):
            return RunOutcome("denied", seqs, None, "window_closed_before_write")
        if not can_transition("candidate", "confirmed"):
            raise RuntimeError("finding state machine forbids candidate to confirmed")
        view = FindingView(
            id=finding_id,
            schema_version=1,
            org_id=org_id,
            engagement_id=engagement_id,
            asset_id=asset_id,
            title=check.title,
            cwe=check.cwe,
            taxonomy=list(check.taxonomy),
            status="candidate",
            severity=fields.severity,
            evidence_ids=[],
            cvss=fields.cvss,
            priority=fields.priority,
            source_adapter=adapter,
            first_seen=now,
            last_seen=now,
        )

        async def append(kind: str, fields: dict[str, JsonValue]) -> LedgerEntry:
            payload: dict[str, JsonValue] = {
                "schema_version": 1,
                "finding_id": finding_id,
                "execution_path": EXECUTION_PATH,
                **fields,
            }
            return await backend.append(chain_id, kind, "system", sanitize_payload(payload), now)

        await append("finding.transition", {"from": None, "to": "candidate"})
        recorded = await append(
            "evidence",
            {
                "evidence_id": evidence_id,
                "content_sha256": evidence.content_sha256,
                "policy_version": decision.policy_version,
                "adapter": {"name": check.adapter_name, "version": check.adapter_version},
                "decision_seq": decision.ledger_seq,
            },
        )
        evidence_view = EvidenceView(
            id=evidence_id,
            finding_id=finding_id,
            kind=check.evidence_kind,
            redacted_excerpt=evidence.excerpt,
            content_sha256=evidence.content_sha256,
            expected=check.expected,
            observed=check.observed,
            policy_version=decision.policy_version,
            adapter=adapter,
            ledger_chain=chain_id,
            ledger_seq=recorded.seq,
            created_at=now,
        )
        finding = Finding(
            **view.model_dump(exclude={"schema_version", "first_seen", "last_seen"}),
            first_seen=now,
            last_seen=now,
            created_at=now,
            updated_at=now,
        )
        session.add(finding)
        await session.flush()  # bare foreign keys: the finding row must exist first
        session.add(
            Evidence(
                **evidence_view.model_dump(exclude={"created_at"}),
                org_id=org_id,
                engagement_id=engagement_id,
                created_at=now,
                updated_at=now,
            )
        )
        await session.flush()
        await append("finding.transition", {"from": "candidate", "to": "confirmed"})
        finding.status = "confirmed"
        finding.evidence_ids = [evidence_id]
    return RunOutcome("issue", seqs, finding_id)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _decision_agrees(check: Check, linked: LedgerEntry | None, entries: list[LedgerEntry]) -> bool:
    """The linked entry is an allow decision of THIS check. Where the check has fixed URLs,
    it is for that URL, and an earlier allow of the same run covers the control URL."""
    if linked is None or linked.kind != "policy.decision":
        return False
    action = linked.payload.get("action")
    if linked.payload.get("allowed") is not True or not isinstance(action, Mapping):
        return False
    label = action.get("adapter")
    if not isinstance(label, str) or not label.startswith(check.adapter_prefix):
        return False
    if check.decision_url is not None:
        if action.get("target_sha256") != _sha256(check.decision_url):
            return False
    if check.decision_urls:
        if action.get("target_sha256") not in {_sha256(u) for u in check.decision_urls}:
            return False
    if check.control_url is None:
        return True
    wanted = (label, _sha256(check.control_url))
    for entry in entries:
        other = entry.payload.get("action")
        if (
            entry.kind == "policy.decision"
            and entry.seq < linked.seq
            and entry.payload.get("allowed") is True
            and isinstance(other, Mapping)
            and (other.get("adapter"), other.get("target_sha256")) == wanted
        ):
            return True
    return False


def _evidence_agrees(
    row: Evidence,
    finding: Finding | None,
    chain_id: str,
    entries: list[LedgerEntry],
) -> bool:
    """Against the ledger: excerpt hash, ids, policy version, adapter (the row's and the
    finding's), the linked decision, and finding status vs its last transition. Against the
    per-check table, selected by the adapter in the ledger entry, because the ledger does
    not record them: kind, expected, observed, and the finding's title and CWE."""
    by_seq = {entry.seq: entry for entry in entries}
    entry = by_seq.get(row.ledger_seq)
    if finding is None or entry is None or entry.kind != "evidence":
        return False
    recorded = entry.payload
    check = check_for(recorded.get("adapter"))
    if check is None:
        return False
    decision_seq = recorded.get("decision_seq")
    decision = by_seq.get(decision_seq) if isinstance(decision_seq, int) else None
    transitions = [
        e.payload.get("to")
        for e in entries
        if e.kind == "finding.transition" and e.payload.get("finding_id") == finding.id
    ]
    digest = _sha256(row.redacted_excerpt)
    if check.excerpt_ok is not None and not check.excerpt_ok(row.redacted_excerpt):
        return False
    return (
        (row.kind, row.expected, row.observed, finding.title, finding.cwe)
        == (check.evidence_kind, check.expected, check.observed, check.title, check.cwe)
        and row.ledger_chain == chain_id
        and digest == row.content_sha256 == recorded.get("content_sha256")
        and recorded.get("evidence_id") == row.id
        and recorded.get("finding_id") == row.finding_id == finding.id
        and recorded.get("policy_version") == row.policy_version
        and recorded.get("adapter") == row.adapter == finding.source_adapter
        and _decision_agrees(check, decision, entries)
        and bool(transitions)
        and transitions[-1] == finding.status
        and row.id in finding.evidence_ids
    )


def _ledger_id(entry: LedgerEntry, key: str) -> str:
    value = entry.payload.get(key)
    return value if isinstance(value, str) else f"unreadable at ledger sequence {entry.seq}"


def _finding_agrees(finding: Finding, status: object, adapters: list[object]) -> bool:
    """The finding row against the one check its ledger evidence entries name. No such
    entry, an unknown adapter or two different checks: it cannot agree."""
    found = [check_for(adapter) for adapter in adapters]
    if not found or any(check is None or check is not found[0] for check in found):
        return False
    check = found[0]
    assert check is not None
    return (finding.title, finding.cwe, finding.status) == (check.title, check.cwe, status) and (
        finding.source_adapter == check.adapter
    )


def _reconcile(
    entries: list[LedgerEntry],
    findings: list[Finding],
    evidence: list[Evidence],
    checks: Mapping[str, bool],
) -> tuple[IntegrityProblem, ...]:
    """Both directions: every ledger record needs its row and every row its record."""
    last_status: dict[str, object] = {}
    recorded: dict[str, None] = {}  # evidence ids, in ledger order
    claimed: dict[str, list[object]] = {}  # finding id -> adapters of its evidence entries
    for entry in entries:
        if entry.kind == "finding.transition":
            last_status[_ledger_id(entry, "finding_id")] = entry.payload.get("to")
        elif entry.kind == "evidence":
            recorded[_ledger_id(entry, "evidence_id")] = None
            adapters = claimed.setdefault(_ledger_id(entry, "finding_id"), [])
            adapters.append(entry.payload.get("adapter"))
    finding_ids = {row.id for row in findings}
    evidence_ids = {row.id for row in evidence}
    with_evidence = {row.finding_id for row in evidence}
    problems = [
        IntegrityProblem("evidence_row_missing", item)
        for item in recorded
        if item not in evidence_ids
    ]
    for finding_id, status in last_status.items():
        if finding_id not in finding_ids:
            problems.append(IntegrityProblem("finding_row_missing", finding_id))
        if status == "confirmed" and finding_id not in with_evidence:
            problems.append(IntegrityProblem("confirmed_without_evidence", finding_id))
    for finding in findings:
        if finding.id not in last_status:
            problems.append(IntegrityProblem("finding_row_unrecorded", finding.id))
        elif not _finding_agrees(finding, last_status[finding.id], claimed.get(finding.id, [])):
            problems.append(IntegrityProblem("finding_row_differs", finding.id))
    for row in evidence:
        if row.id not in recorded:
            problems.append(IntegrityProblem("evidence_row_unrecorded", row.id))
        elif checks.get(row.id) is not True:
            problems.append(IntegrityProblem("evidence_row_differs", row.id))
    return tuple(problems)


def _score_problems(
    findings: list[Finding], context: AssetContext | None
) -> tuple[IntegrityProblem, ...]:
    """ADR-0015: stored severity, CVSS and priority against what code and the fixture give.
    Only the SQL indicator, and only with a context, may be scored. The ledger does not hold
    these fields, so this is not a ledger comparison."""
    problems = []
    for row in findings:
        adapter = row.source_adapter
        sql = isinstance(adapter, Mapping) and adapter.get("name") == SQL_CHECK.adapter_name
        wanted = expected_fields(context, sql_indicator=sql)
        stored = (row.cvss, row.priority, row.severity)
        if stored != (wanted.cvss.model_dump(), wanted.priority.model_dump(), wanted.severity):
            problems.append(IntegrityProblem("finding_score_differs", row.id))
    return tuple(problems)


async def _read_for_check(
    backend: PostgresChainBackend, chain_id: str, checked: VerifyResult
) -> tuple[list[LedgerEntry], tuple[str, ...]]:
    """A bounded read, with the reason (if any) why it cannot support an "ok"."""
    entries = [e async for e in backend.read(chain_id, 0, MAX_LEDGER_ENTRIES + 1)]
    reason: str | None = None
    if checked.result != "ok":
        reason = "ledger_not_verified"
    elif len(entries) > MAX_LEDGER_ENTRIES:
        reason = "ledger_read_bounded"
    elif not entries:
        reason = "ledger_empty"
    elif not len(entries) == checked.records == await backend.record_count(chain_id):
        reason = "ledger_read_short"
    return entries[:MAX_LEDGER_ENTRIES], () if reason is None else (reason,)


def _finding_view(row: Finding) -> FindingView:
    names = set(FindingView.model_fields) - {"schema_version"}
    return FindingView.model_validate(
        {"schema_version": 1, **{name: getattr(row, name) for name in names}}
    )


def _evidence_view(row: Evidence) -> EvidenceView:
    return EvidenceView.model_validate(
        {name: getattr(row, name) for name in EvidenceView.model_fields}
    )


async def collect_report(
    *,
    settings: Settings,
    engine: AsyncEngine,
    engagement_id: str,
    org_id: str,
    outcome: ReportOutcome,
    target_kind: TargetKind,
    sql_result: str | None = None,
    exposed_result: str | None = None,
    exposed_paths: tuple[tuple[str, str], ...] = (),
    context: AssetContext | None = None,
) -> ReportModel:
    check_config(settings, engine)
    backend = PostgresChainBackend(engine)
    chain_id = f"engagement:{engagement_id}"
    checked = await verify(chain_id, backend)
    entries, gaps = await _read_for_check(backend, chain_id, checked)
    async with AsyncSession(engine) as session:
        engagement = await load_engagement(session, engagement_id, org_id)
        view = build_view(engagement, settings)
        findings = list(
            (
                await session.execute(
                    select(Finding)
                    .where(Finding.engagement_id == engagement_id, Finding.org_id == org_id)
                    .order_by(Finding.id)
                )
            ).scalars()
        )
        evidence = list(
            (
                await session.execute(
                    select(Evidence)
                    .where(Evidence.engagement_id == engagement_id, Evidence.org_id == org_id)
                    .order_by(Evidence.id)
                )
            ).scalars()
        )
    by_id = {row.id: row for row in findings}
    checks = {
        row.id: _evidence_agrees(row, by_id.get(row.finding_id), chain_id, entries)
        for row in evidence
    }
    assert view.authorization_basis is not None
    return ReportModel(
        label=LABEL,
        engagement=EngagementFacts(
            engagement_id=view.engagement_id,
            org_id=view.org_id,
            profile=view.profile,
            status=view.status,
            scope_allow=view.scope_allow,
            scope_deny=view.scope_deny,
            window_not_before=view.window_not_before.isoformat(),
            window_not_after=view.window_not_after.isoformat(),
            approver=view.authorization_basis.approver,
            statement_sha256=view.authorization_basis.statement_sha256,
        ),
        policy_version=view.policy_version,
        decisions=tuple(
            DecisionFact(
                ledger_seq=entry.seq,
                allowed=entry.payload.get("allowed") is True,
                rule_id=str(entry.payload.get("rule_id")),
                reason=str(entry.payload.get("reason")),
            )
            for entry in entries
            if entry.kind == "policy.decision"
        ),
        findings=tuple(_finding_view(row) for row in findings),
        evidence=tuple(_evidence_view(row) for row in evidence),
        evidence_checks=checks,
        integrity=IntegrityCheck(
            gaps,
            (*_reconcile(entries, findings, evidence, checks), *_score_problems(findings, context)),
        ),
        context=context,  # in memory only
        outcome=outcome,
        target_kind=target_kind,  # in memory only: it chooses the report wording
        sql_result=sql_result,  # in memory only; the renderer enforces a closed set
        exposed_result=exposed_result,  # likewise
        exposed_paths=exposed_paths,  # likewise: (path name, result code) pairs
        verify=VerifyResponse(
            result=checked.result,
            first_bad_seq=checked.first_bad_seq,
            records=checked.records,
            checkpoint_seq=checked.checkpoint_seq,
        ),
    )
