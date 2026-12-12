"""ADR-0016 without a database: the verdict, the evidence, the probe gate and the per-check
reconciliation. Modules that are new in this change are imported on use."""

from __future__ import annotations

import hashlib
import importlib
from types import SimpleNamespace
from typing import Any

import pytest
from devpath import runner, targets, transport
from test_devpath_runner import UntouchableEngine, make_settings, url

from vulnscope.policy.types import RuleId

ORIGIN = "http://127.0.0.1:3000"
CONTROL_URL = ORIGIN + "/rest/products/search?q=vsctl7f3a"
PROBE_URL = ORIGIN + "/rest/products/search?q=')"
EXCERPT = (
    "control request status class: 2xx\n"
    "control signature: absent\n"
    "probe request status class: 5xx\n"
    "probe signature: present"
)
CHAIN = "engagement:e"
HEADER_TITLE = "Security response headers missing"
SQL_TITLE = "Error-based SQL injection indicator"


def mod(name: str) -> Any:
    return importlib.import_module(name)


def reply(status: int, present: bool | None) -> Any:
    return mod("vulnscope.validate.types").SearchResponse(status, present)


# --- the verdict ---

CLEAN = (200, False)
VERDICTS = [
    # control, probe, outcome, reason
    (CLEAN, (500, True), "issue", None),
    (CLEAN, (503, True), "issue", None),
    (CLEAN, (599, True), "issue", None),
    ((201, False), (500, True), "inconclusive", "control_not_success"),
    ((204, False), (503, True), "inconclusive", "control_not_success"),
    ((206, False), (500, True), "inconclusive", "control_not_success"),
    ((299, False), (599, True), "inconclusive", "control_not_success"),
    (CLEAN, (500, False), "no_issue", "probe_without_signature"),
    (CLEAN, (200, True), "no_issue", "probe_not_server_error"),
    (CLEAN, (200, False), "no_issue", "probe_not_server_error"),
    (CLEAN, (404, True), "no_issue", "probe_not_server_error"),
    (CLEAN, (499, True), "no_issue", "probe_not_server_error"),
    (CLEAN, (600, True), "no_issue", "probe_not_server_error"),
    (CLEAN, (302, None), "inconclusive", "redirect_not_followed"),
    (CLEAN, (500, None), "inconclusive", "signature_not_checked"),
    ((200, True), (500, True), "inconclusive", "control_has_signature"),
    ((500, True), (500, True), "inconclusive", "control_not_success"),
    ((500, False), (500, True), "inconclusive", "control_not_success"),
    ((404, False), (500, True), "inconclusive", "control_not_success"),
    ((199, False), (500, True), "inconclusive", "control_not_success"),
    ((300, None), (500, True), "inconclusive", "redirect_not_followed"),
    ((200, None), (500, True), "inconclusive", "signature_not_checked"),
]


@pytest.mark.parametrize(("control", "probe", "outcome", "reason"), VERDICTS)
def test_the_indicator_needs_a_clean_control_and_a_failing_probe(
    control: Any, probe: Any, outcome: str, reason: str | None
) -> None:
    check = mod("vulnscope.validate.sql_error")
    result = check.evaluate(reply(*control), reply(*probe))
    assert (result.outcome, result.reason) == (outcome, reason)


@pytest.mark.parametrize(("control", "probe", "outcome", "reason"), VERDICTS)
def test_evidence_exists_only_for_the_indicator_and_is_all_constants(
    control: Any, probe: Any, outcome: str, reason: str | None
) -> None:
    check = mod("vulnscope.validate.sql_error")
    result = check.evaluate(reply(*control), reply(*probe))
    if outcome != "issue":
        with pytest.raises(ValueError):
            check.build_evidence(result)
        return
    evidence = check.build_evidence(result)
    assert evidence.excerpt == EXCERPT == check.INDICATOR_EXCERPT
    assert evidence.content_sha256 == hashlib.sha256(EXCERPT.encode()).hexdigest()


@pytest.mark.parametrize(
    ("outcome", "reason"), [("issue", "x"), ("no_issue", None), ("nonsense", None)]
)
def test_evidence_refuses_a_result_outside_the_vocabulary(outcome: str, reason: str | None) -> None:
    check = mod("vulnscope.validate.sql_error")
    with pytest.raises(ValueError):
        check.build_evidence(check.SqlResult(outcome, reason))


def test_the_signature_is_pinned() -> None:
    assert mod("vulnscope.validate.sql_error").ERROR_SIGNATURE == b"SQLITE" + b"_ERROR"


# --- the probe is sent only after a clean control; one run_check, one decision per request ---


class Script:
    """Stands in for ``_send_watched``: answers by shape and records what was asked."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.asked: list[tuple[Any, str]] = []
        self.recorded: list[Any] = []

    async def __call__(self, **kwargs: Any) -> Any:
        self.asked.append((kwargs["shape"], kwargs["run_id"]))
        answer = self.answers[len(self.asked) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer


def decided(seq: int, rule: RuleId = RuleId.ALLOW) -> Any:
    return SimpleNamespace(ledger_seq=seq, rule_id=rule)


async def run_sql(monkeypatch: pytest.MonkeyPatch, script: Script) -> Any:
    monkeypatch.setattr(runner, "_send_watched", script)
    monkeypatch.setattr(runner, "PostgresChainBackend", lambda engine: object())

    async def record(**kwargs: Any) -> Any:
        script.recorded.append(kwargs)
        return runner.RunOutcome("issue", (kwargs["decision"].ledger_seq,), "f", None)

    monkeypatch.setattr(runner, "_record_issue", record)
    return await runner.run_sql_check(
        settings=make_settings(),
        engine=UntouchableEngine(url()),  # type: ignore[arg-type]
        engagement_id="e",
        org_id="o",
        stub=targets.JUICE_SHOP,
    )


@pytest.mark.parametrize(
    ("control", "outcome", "reason"),
    [
        ((200, True), "inconclusive", "control_has_signature"),
        ((500, True), "inconclusive", "control_not_success"),
        ((404, False), "inconclusive", "control_not_success"),
        ((302, None), "inconclusive", "redirect_not_followed"),
        ((200, None), "inconclusive", "signature_not_checked"),
    ],
)
async def test_the_probe_is_not_sent_after_an_unusable_control(
    monkeypatch: pytest.MonkeyPatch, control: Any, outcome: str, reason: str
) -> None:
    script = Script((decided(1), reply(*control)))
    result = await run_sql(monkeypatch, script)
    assert [asked for asked, _ in script.asked] == [targets.SQL_CONTROL]
    assert (result.outcome, result.detail, result.decision_seqs) == (outcome, reason, (1,))
    assert script.recorded == []


@pytest.mark.parametrize(
    "code",
    [
        "timeout",
        "connection_error",
        "protocol_error",
        "headers_too_large",
        "body_too_large",
        "body_length_unknown",
        "content_encoded",
    ],
)
@pytest.mark.parametrize("failing", [1, 2], ids=["control", "probe"])
async def test_a_failed_request_never_yields_a_finding(
    monkeypatch: pytest.MonkeyPatch, code: str, failing: int
) -> None:
    error = transport.SendFailed(code, decided(failing))
    answers = [error] if failing == 1 else [(decided(1), reply(200, False)), error]
    script = Script(*answers)
    result = await run_sql(monkeypatch, script)
    assert len(script.asked) == failing
    assert (result.outcome, result.detail, result.finding_id) == ("inconclusive", code, None)
    assert result.decision_seqs == tuple(range(1, failing + 1))
    assert script.recorded == []


@pytest.mark.parametrize("denied", [1, 2], ids=["control", "probe"])
async def test_a_denial_stops_the_check(monkeypatch: pytest.MonkeyPatch, denied: int) -> None:
    answers: list[Any] = [(decided(1), reply(200, False)), (decided(2), None)]
    if denied == 1:
        answers = [(decided(1, RuleId.RATE), None)]
    else:
        answers[1] = (decided(2, RuleId.RATE), None)
    script = Script(*answers)
    result = await run_sql(monkeypatch, script)
    assert (result.outcome, result.detail) == ("denied", "RATE")
    assert (len(script.asked), script.recorded) == (denied, [])


async def test_revoke_in_flight_during_the_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    async def chain(*args: Any) -> list[Any]:
        return [
            SimpleNamespace(
                seq=seq,
                kind="policy.decision",
                payload={"action": {"adapter": f"devpath.sql_error@1|job={script.asked[0][1]}"}},
            )
            for seq in (1, 2)
        ]

    monkeypatch.setattr(runner, "_chain", chain)
    script = Script((decided(1), reply(200, False)), None)
    result = await run_sql(monkeypatch, script)
    assert (result.outcome, result.detail) == ("revoked", "revoked_in_flight")
    assert (result.decision_seqs, script.recorded) == ((1, 2), [])


@pytest.mark.parametrize("code", transport.RECHECK_CODES)
async def test_a_refused_recheck_before_the_probe(
    monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    script = Script((decided(1), reply(200, False)), transport.SendRefused(code, decided(2)))
    result = await run_sql(monkeypatch, script)
    expected = "revoked" if code == "revoked_before_send" else "denied"
    assert (result.outcome, result.detail, result.decision_seqs) == (expected, code, (1, 2))
    assert script.recorded == []


async def test_the_indicator_links_the_probe_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    script = Script((decided(1), reply(200, False)), (decided(2), reply(500, True)))
    result = await run_sql(monkeypatch, script)
    assert [asked for asked, _ in script.asked] == [targets.SQL_CONTROL, targets.SQL_PROBE]
    assert len({run for _, run in script.asked}) == 1
    assert (result.outcome, result.decision_seqs) == ("issue", (1, 2))
    [recorded] = script.recorded
    assert recorded["decision"].ledger_seq == 2


async def test_the_sql_check_refuses_the_stub_before_any_decision() -> None:
    stub_module = mod("devpath.stub")
    with stub_module.RunningStub("insecure") as stub:
        with pytest.raises(transport.SendRefused) as caught:
            await runner.run_sql_check(
                settings=make_settings(),
                engine=UntouchableEngine(url()),  # type: ignore[arg-type]
                engagement_id="e",
                org_id="o",
                stub=stub,
            )
        assert stub.connections_before_now() == 0
    assert caught.value.code == "shape_not_allowed"


# --- the per-check table and the two-way reconciliation ---


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class World:
    """A consistent ledger and rows for one finding of the given check."""

    def __init__(self, kind: str) -> None:
        checks = mod("devpath.checks")
        self.check = checks.SQL_CHECK if kind == "sql" else checks.HEADER_CHECK
        name = self.check.adapter_name
        adapter = {"name": name, "version": "1"}
        job = f"{name}@1|job=run-1"

        def decision(seq: int, target: str, adapter_text: str = job) -> Any:
            action = {"adapter": adapter_text, "target_sha256": sha(target)}
            return SimpleNamespace(
                seq=seq, kind="policy.decision", payload={"allowed": True, "action": action}
            )

        self.decision = decision
        if kind == "sql":
            decisions = [decision(1, CONTROL_URL), decision(2, PROBE_URL)]
            excerpt = EXCERPT
        else:
            decisions = [decision(1, ORIGIN + "/"), decision(2, ORIGIN + "/")]
            excerpt = "x-frame-options: absent"

        def transition(seq: int, to: str) -> Any:
            return SimpleNamespace(
                seq=seq, kind="finding.transition", payload={"finding_id": "f1", "to": to}
            )

        evidence_entry = SimpleNamespace(
            seq=4,
            kind="evidence",
            payload={
                "evidence_id": "ev1",
                "finding_id": "f1",
                "content_sha256": sha(excerpt),
                "policy_version": "p",
                "adapter": dict(adapter),
                "decision_seq": 2,
            },
        )
        self.entries = [*decisions, transition(3, "candidate"), evidence_entry]
        self.entries.append(transition(5, "confirmed"))
        self.finding = SimpleNamespace(
            id="f1",
            title=self.check.title,
            cwe=self.check.cwe,
            status="confirmed",
            evidence_ids=["ev1"],
            source_adapter=dict(adapter),
        )
        self.row = SimpleNamespace(
            id="ev1",
            finding_id="f1",
            kind=self.check.evidence_kind,
            expected=self.check.expected,
            observed=self.check.observed,
            redacted_excerpt=excerpt,
            content_sha256=sha(excerpt),
            policy_version="p",
            adapter=dict(adapter),
            ledger_chain=CHAIN,
            ledger_seq=4,
        )

    def entry(self, seq: int) -> Any:
        return next(e for e in self.entries if e.seq == seq)

    def agrees(self) -> bool:
        return bool(runner._evidence_agrees(self.row, self.finding, CHAIN, self.entries))

    def problems(self) -> set[str]:
        checks = {"ev1": self.agrees()}
        found = runner._reconcile(self.entries, [self.finding], [self.row], checks)
        return {p.code for p in found}


def test_the_per_check_table() -> None:
    checks = mod("devpath.checks")
    assert sorted(checks.CHECKS) == [
        "devpath.exposed_files",
        "devpath.security_headers",
        "devpath.sql_error",
    ]
    sql, header = checks.SQL_CHECK, checks.HEADER_CHECK
    assert (sql.title, sql.cwe) == (SQL_TITLE, "CWE-89")
    assert (header.title, header.cwe) == (HEADER_TITLE, None)
    for field in ("title", "evidence_kind", "expected", "observed", "adapter_name"):
        assert getattr(sql, field) != getattr(header, field)


@pytest.mark.parametrize("kind", ["sql", "header"])
def test_a_consistent_finding_reconciles(kind: str) -> None:
    world = World(kind)
    assert (world.agrees(), world.problems()) == (True, set())


def _other(world: World) -> Any:
    checks = mod("devpath.checks")
    return checks.HEADER_CHECK if world.check is checks.SQL_CHECK else checks.SQL_CHECK


def _set_adapter(world: World, name: str, version: str = "1") -> None:
    for holder in (world.row.adapter, world.finding.source_adapter):
        holder.update(name=name, version=version)
    world.entry(4).payload["adapter"] = {"name": name, "version": version}


MIX_UPS = {
    "other-title": lambda w: setattr(w.finding, "title", _other(w).title),
    "other-cwe": lambda w: setattr(w.finding, "cwe", _other(w).cwe),
    "other-kind": lambda w: setattr(w.row, "kind", _other(w).evidence_kind),
    "other-expected": lambda w: setattr(w.row, "expected", _other(w).expected),
    "other-observed": lambda w: setattr(w.row, "observed", _other(w).observed),
    "row-adapter": lambda w: w.row.adapter.update(name=_other(w).adapter_name),
    "finding-adapter": lambda w: w.finding.source_adapter.update(name=_other(w).adapter_name),
    # The whole record claims the other check; its constants and decision do not.
    "ledger-claims-other": lambda w: _set_adapter(w, _other(w).adapter_name),
    "unknown-adapter": lambda w: _set_adapter(w, "devpath.unknown"),
    "unknown-version": lambda w: _set_adapter(w, w.check.adapter_name, "2"),
    "adapter-not-a-mapping": lambda w: w.entry(4).payload.update(adapter="x"),
    "decision-of-other-check": lambda w: w.entry(2).payload["action"].update(
        adapter=f"{_other(w).adapter_name}@1|job=run-1"
    ),
    "decision-denied": lambda w: w.entry(2).payload.update(allowed=False),
    "decision-missing": lambda w: w.entry(4).payload.update(decision_seq=99),
    "decision-without-action": lambda w: w.entry(2).payload.pop("action"),
}


@pytest.mark.parametrize("kind", ["sql", "header"])
@pytest.mark.parametrize("change", MIX_UPS)
def test_a_cross_check_mix_up_is_a_mismatch(kind: str, change: str) -> None:
    world = World(kind)
    MIX_UPS[change](world)
    assert world.agrees() is False
    assert "evidence_row_differs" in world.problems()


@pytest.mark.parametrize("change", ["title", "cwe", "status", "source_adapter"])
@pytest.mark.parametrize("kind", ["sql", "header"])
def test_an_edited_finding_row_differs(kind: str, change: str) -> None:
    world = World(kind)
    edits: dict[str, Any] = {
        "title": "edited",
        "cwe": "CWE-79",
        "status": "candidate",
        "source_adapter": {"name": "edited", "version": "1"},
    }
    setattr(world.finding, change, edits[change])
    assert "finding_row_differs" in world.problems()


def test_a_finding_without_an_evidence_record_has_no_known_check() -> None:
    world = World("sql")
    world.entries = [e for e in world.entries if e.kind != "evidence"]
    assert "finding_row_differs" in world.problems()


CONTROL_FAULTS = {
    "control-missing": lambda w: w.entries.remove(w.entry(1)),
    "control-denied": lambda w: w.entry(1).payload.update(allowed=False),
    "control-other-run": lambda w: w.entry(1).payload["action"].update(
        adapter="devpath.sql_error@1|job=run-2"
    ),
    "control-wrong-target": lambda w: w.entry(1).payload["action"].update(
        target_sha256=sha(PROBE_URL)
    ),
    "control-after-probe": lambda w: setattr(w.entry(1), "seq", 7),
    "link-to-control": lambda w: w.entry(4).payload.update(decision_seq=1),
    "probe-wrong-target": lambda w: w.entry(2).payload["action"].update(
        target_sha256=sha(ORIGIN + "/")
    ),
}


@pytest.mark.parametrize("fault", CONTROL_FAULTS)
def test_the_sql_finding_needs_its_probe_and_control_decisions(fault: str) -> None:
    world = World("sql")
    CONTROL_FAULTS[fault](world)
    assert world.agrees() is False


def test_the_renderer_knows_every_code_the_sender_can_report() -> None:
    """``src/`` cannot import ``devpath``, so the renderer repeats these codes."""
    render = mod("vulnscope.report.render")
    codes = set(transport.FAILURE_CODES) | set(transport.RECHECK_CODES)
    assert codes - render._SQL_NOT_INDICATED == set()
