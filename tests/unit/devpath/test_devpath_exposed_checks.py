"""ADR-0019 without a database: request order and stops of the runner, and the per-check
reconciliation of an exposed-files finding."""

from __future__ import annotations

import dataclasses
import hashlib
from types import SimpleNamespace
from typing import Any

import pytest
from devpath import checks, runner, targets, transport
from test_devpath_runner import UntouchableEngine, make_settings, url
from test_devpath_sql_checks import Script, decided, sha

from vulnscope.policy.types import RuleId
from vulnscope.validate import exposed_files as ef
from vulnscope.validate.types import ProbeResponse

ORIGIN = "http://127.0.0.1:3000"
CONTROL = ORIGIN + "/vs-nf-4c1d9e7a"
GIT, ENV, FTP = ORIGIN + "/.git/HEAD", ORIGIN + "/.env", ORIGIN + "/ftp/"
CHAIN = "engagement:e"
ORDER = [targets.FILE_CONTROL, targets.FILE_GIT_HEAD, targets.FILE_ENV, targets.FILE_FTP]


def r(status: int, media: str = "html") -> ProbeResponse:
    return ProbeResponse(status=status, media=media)  # type: ignore[arg-type]


async def run_exposed(monkeypatch: pytest.MonkeyPatch, script: Script) -> Any:
    monkeypatch.setattr(runner, "_send_watched", script)
    monkeypatch.setattr(runner, "PostgresChainBackend", lambda engine: object())

    async def record(**kwargs: Any) -> Any:
        script.recorded.append(kwargs)
        return runner.RunOutcome("issue", (kwargs["decision"].ledger_seq,), "f", None)

    monkeypatch.setattr(runner, "_record_issue", record)
    return await runner.run_exposed_check(
        settings=make_settings(),
        engine=UntouchableEngine(url()),  # type: ignore[arg-type]
        engagement_id="e",
        org_id="o",
        stub=targets.JUICE_SHOP,
    )


def answers(*responses: ProbeResponse) -> list[Any]:
    return [(decided(i + 1), resp) for i, resp in enumerate(responses)]


async def test_decisions_in_order_control_first_one_run_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = Script(*answers(r(404), r(404), r(404), r(404)))
    result = await run_exposed(monkeypatch, script)
    assert [shape for shape, _ in script.asked] == ORDER
    assert len({run for _, run in script.asked}) == 1
    assert (result.outcome, result.detail, result.decision_seqs) == (
        "no_issue",
        "not_found",
        (1, 2, 3, 4),
    )
    assert script.recorded == []


@pytest.mark.parametrize("status", [100, 204, 206, 301, 302, 400, 401, 403, 405, 429, 500, 503])
async def test_no_path_is_requested_after_an_unusable_control(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    script = Script(*answers(r(status)))
    result = await run_exposed(monkeypatch, script)
    assert [shape for shape, _ in script.asked] == [targets.FILE_CONTROL]
    assert (result.outcome, result.detail, result.decision_seqs) == (
        "inconclusive",
        "control_unusable",
        (1,),
    )
    assert script.recorded == []


async def test_juice_shop_style_fallback_gives_no_indicator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = Script(*answers(r(200), r(200), r(200), r(200)))
    result = await run_exposed(monkeypatch, script)
    assert (result.outcome, result.detail) == ("inconclusive", "indistinguishable_from_fallback")
    assert script.recorded == []


@pytest.mark.parametrize("failing", [1, 2, 3, 4])
@pytest.mark.parametrize("code", ["timeout", "connection_error", "headers_ambiguous"])
async def test_a_failed_request_ends_the_run_without_a_finding(
    monkeypatch: pytest.MonkeyPatch, failing: int, code: str
) -> None:
    good = answers(r(404), r(200, "plain"), r(200, "plain"))[: failing - 1]
    script = Script(*good, transport.SendFailed(code, decided(failing)))
    result = await run_exposed(monkeypatch, script)
    assert len(script.asked) == failing
    assert (result.outcome, result.detail, result.finding_id) == ("inconclusive", code, None)
    assert result.decision_seqs == tuple(range(1, failing + 1))
    assert script.recorded == []


@pytest.mark.parametrize("denied", [1, 2, 3, 4])
async def test_a_denial_stops_the_run(monkeypatch: pytest.MonkeyPatch, denied: int) -> None:
    good = answers(r(404), r(200, "plain"), r(404))[: denied - 1]
    script = Script(*good, (decided(denied, RuleId.RATE), None))
    result = await run_exposed(monkeypatch, script)
    assert (result.outcome, result.detail, len(script.asked)) == ("denied", "RATE", denied)
    assert script.recorded == []


@pytest.mark.parametrize("code", transport.RECHECK_CODES)
@pytest.mark.parametrize("failing", [1, 2, 3, 4])
async def test_a_refused_recheck_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, code: str, failing: int
) -> None:
    good = answers(r(404), r(404), r(404))[: failing - 1]
    script = Script(*good, transport.SendRefused(code, decided(failing)))
    result = await run_exposed(monkeypatch, script)
    expected = "revoked" if code == "revoked_before_send" else "denied"
    assert (result.outcome, result.detail) == (expected, code)
    assert result.decision_seqs == tuple(range(1, failing + 1))
    assert script.recorded == []


async def test_revoke_in_flight_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    async def chain(*args: Any) -> list[Any]:
        return [
            SimpleNamespace(
                seq=seq,
                kind="policy.decision",
                payload={
                    "action": {"adapter": f"devpath.exposed_files@1|job={script.asked[0][1]}"}
                },
            )
            for seq in (1, 2)
        ]

    monkeypatch.setattr(runner, "_chain", chain)
    script = Script(*answers(r(404)), None)
    result = await run_exposed(monkeypatch, script)
    assert (result.outcome, result.detail, result.decision_seqs) == (
        "revoked",
        "revoked_in_flight",
        (1, 2),
    )
    assert script.recorded == []


async def test_the_indicator_links_the_decision_of_an_indicated_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = Script(*answers(r(404), r(404), r(200, "plain"), r(404)))
    result = await run_exposed(monkeypatch, script)
    assert (result.outcome, result.decision_seqs) == ("issue", (1, 2, 3, 4))
    [recorded] = script.recorded
    assert recorded["decision"].ledger_seq == 3  # /.env
    assert recorded["evidence"].excerpt.split("\n")[1] == "/.env: indicated"
    assert recorded["check"] is checks.EXPOSED_CHECK


async def test_the_exposed_check_refuses_the_stub_before_any_decision() -> None:
    from devpath.stub import RunningStub

    with RunningStub("insecure") as stub:
        with pytest.raises(transport.SendRefused) as caught:
            await runner.run_exposed_check(
                settings=make_settings(),
                engine=UntouchableEngine(url()),  # type: ignore[arg-type]
                engagement_id="e",
                org_id="o",
                stub=stub,  # type: ignore[arg-type]
            )
        assert stub.connections_before_now() == 0
    assert caught.value.code == "shape_not_allowed"


# --- the per-check table and the two-way reconciliation ---

RESULT = ef.evaluate(
    r(404),
    {"git_head": r(200, "plain"), "env": r(404), "ftp": r(404)},
)
EXCERPT = ef.build_evidence(RESULT).excerpt


class World:
    """A consistent ledger and rows for one exposed-files finding."""

    def __init__(self) -> None:
        self.check = checks.EXPOSED_CHECK
        name = self.check.adapter_name
        adapter = {"name": name, "version": "1"}
        job = f"{name}@1|job=run-1"

        def decision(seq: int, target: str) -> Any:
            action = {"adapter": job, "target_sha256": sha(target)}
            return SimpleNamespace(
                seq=seq, kind="policy.decision", payload={"allowed": True, "action": action}
            )

        self.decision = decision

        def transition(seq: int, to: str) -> Any:
            return SimpleNamespace(
                seq=seq, kind="finding.transition", payload={"finding_id": "f1", "to": to}
            )

        evidence_entry = SimpleNamespace(
            seq=6,
            kind="evidence",
            payload={
                "evidence_id": "ev1",
                "finding_id": "f1",
                "content_sha256": sha(EXCERPT),
                "policy_version": "p",
                "adapter": dict(adapter),
                "decision_seq": 2,
            },
        )
        self.entries = [
            decision(1, CONTROL),
            decision(2, GIT),
            decision(3, ENV),
            decision(4, FTP),
            transition(5, "candidate"),
            evidence_entry,
            transition(7, "confirmed"),
        ]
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
            redacted_excerpt=EXCERPT,
            content_sha256=sha(EXCERPT),
            policy_version="p",
            adapter=dict(adapter),
            ledger_chain=CHAIN,
            ledger_seq=6,
        )

    def entry(self, seq: int) -> Any:
        return next(e for e in self.entries if e.seq == seq)

    def agrees(self) -> bool:
        return bool(runner._evidence_agrees(self.row, self.finding, CHAIN, self.entries))

    def problems(self) -> set[str]:
        found = runner._reconcile(self.entries, [self.finding], [self.row], {"ev1": self.agrees()})
        return {p.code for p in found}


def test_the_table_row_for_the_exposed_adapter() -> None:
    assert checks.CHECKS["devpath.exposed_files"] is checks.EXPOSED_CHECK
    assert checks.check_for({"name": "devpath.exposed_files", "version": "1"}) is (
        checks.EXPOSED_CHECK
    )
    assert checks.check_for({"name": "devpath.exposed_files", "version": "2"}) is None
    assert checks.EXPOSED_CHECK.title != checks.SQL_CHECK.title
    assert checks.EXPOSED_CHECK.cwe == "CWE-538"


def test_a_consistent_finding_reconciles() -> None:
    world = World()
    assert (world.agrees(), world.problems()) == (True, set())


def test_the_decision_may_be_any_of_the_three_paths_but_not_the_control() -> None:
    for seq, expected in ((2, True), (3, True), (4, True), (1, False)):
        world = World()
        world.entry(6).payload["decision_seq"] = seq
        assert world.agrees() is expected


def test_the_decision_must_be_for_a_fixed_url_of_this_check() -> None:
    world = World()
    world.entries[2] = world.decision(3, ORIGIN + "/.env/")
    world.entry(6).payload["decision_seq"] = 3
    assert world.agrees() is False


def test_a_missing_control_decision_is_a_mismatch() -> None:
    world = World()
    world.entries.pop(0)
    assert world.agrees() is False
    assert "evidence_row_differs" in world.problems()


def test_a_control_decision_after_the_linked_one_is_a_mismatch() -> None:
    world = World()
    world.entry(1).seq = 9
    assert world.agrees() is False


def test_a_denied_control_does_not_count() -> None:
    world = World()
    world.entry(1).payload["allowed"] = False
    assert world.agrees() is False


def test_the_control_of_another_run_does_not_count() -> None:
    world = World()
    world.entry(1).payload["action"]["adapter"] = "devpath.exposed_files@1|job=run-2"
    assert world.agrees() is False


def test_a_mixed_adapter_finding_is_a_mismatch() -> None:
    world = World()
    world.entry(6).payload["adapter"] = {"name": "devpath.sql_error", "version": "1"}
    assert world.agrees() is False


def test_a_finding_row_naming_another_check_differs() -> None:
    world = World()
    world.finding.source_adapter = {"name": "devpath.sql_error", "version": "1"}
    assert "finding_row_differs" in world.problems()


@pytest.mark.parametrize(
    "excerpt",
    [
        "/.git/HEAD: indicated\n/.env: not_found\n/ftp/: not_found\nx",
        "/.git/HEAD: not_found\n/.env: not_found\n/ftp/: not_found",  # no indicator
        "/.git/HEAD: indicated\n/.env: not_found",
        "",
        "made up",
    ],
)
def test_a_tampered_excerpt_with_a_matching_hash_is_a_mismatch(excerpt: str) -> None:
    world = World()
    world.row.redacted_excerpt = excerpt
    world.row.content_sha256 = sha(excerpt)
    world.entry(6).payload["content_sha256"] = sha(excerpt)
    assert world.agrees() is False


def test_a_tampered_excerpt_with_a_stale_hash_is_a_mismatch() -> None:
    world = World()
    world.row.redacted_excerpt = EXCERPT.replace("not_found", "access_denied")
    assert world.agrees() is False


@pytest.mark.parametrize("field", ["kind", "expected", "observed"])
def test_a_row_text_from_another_check_is_a_mismatch(field: str) -> None:
    world = World()
    setattr(
        world.row, field, getattr(checks.SQL_CHECK, {"kind": "evidence_kind"}.get(field, field))
    )
    assert world.agrees() is False


def test_the_stored_status_is_the_one_the_sql_indicator_stores() -> None:
    world = World()
    assert world.finding.status == "confirmed"
    world.finding.status = "likely"
    assert world.agrees() is False  # last transition says confirmed


def test_excerpt_hash_is_of_the_constant_text() -> None:
    assert hashlib.sha256(EXCERPT.encode()).hexdigest() == sha(EXCERPT)
    assert dataclasses.is_dataclass(RESULT)
