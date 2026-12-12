"""ADR-0016 end to end against a disposable task database.

The "lab app" is a fake listener that THIS test process binds on 127.0.0.1:3000. If the
port cannot be bound the test fails and nothing is sent. No real lab app is contacted.

Leak assertions compare a boolean held in a local name, so a failing test cannot print the
canary or the body. The canary is made at run time and never appears in source.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import logging
import uuid
from pathlib import Path
from typing import Any

import pytest
from devpath import LABEL, targets, transport
from lab_fake import OK, FakeLabApp
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vulnscope.config import Settings
from vulnscope.ledger.postgres_backend import PostgresChainBackend
from vulnscope.models.engagement import Engagement
from vulnscope.models.evidence import Evidence
from vulnscope.models.finding import Finding
from vulnscope.models.ledger_models import LedgerEntryRow
from vulnscope.policy.ratelimit import InMemoryRateLimitStore
from vulnscope.report.render import render_report

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("body_data")]

ORIGIN = "http://127.0.0.1:3000"
CONTROL_LINE = b"GET /rest/products/search?q=vsctl7f3a HTTP/1.1"
PROBE_LINE = b"GET /rest/products/search?q=') HTTP/1.1"
HEAD_LINE = b"HEAD / HTTP/1.1"
EXCERPT = (
    "control request status class: 2xx\n"
    "control signature: absent\n"
    "probe request status class: 5xx\n"
    "probe signature: present"
)
PHRASE = "error-based sql injection indicator"
CAP = 64 * 1024


def _runner() -> Any:
    return importlib.import_module("devpath.runner")


def _marker() -> bytes:
    return b"SQLITE" + b"_ERROR"


def _canary() -> str:
    return "bodycanary-" + uuid.uuid4().hex


def _leaks(canary: str, text: str) -> bool:
    return canary in text or canary[11:] in text or _marker().decode() in text


def reply(status: int, body: bytes, extra: bytes = b"") -> bytes:
    head = f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n".encode()
    return head + extra + b"Connection: close\r\n\r\n" + body


def routes(control: bytes | None, probe: bytes | None, head: bytes = OK) -> Any:
    table = {HEAD_LINE: head, CONTROL_LINE: control, PROBE_LINE: probe}

    def pick(request: bytes) -> bytes | None:
        return table[request.split(b"\r\n", 1)[0]]

    return pick


def hostile(canary: str) -> tuple[bytes, bytes]:
    """A clean control and a failing probe, with the canary everywhere a response has room."""
    c = canary.encode()
    extra = b"X-" + c + b": " + c + b"\r\nSet-Cookie: s=" + c + b"\r\n"
    control = reply(200, b'{"data":"' + c + b'"}', extra)
    probe = reply(500, c + b" " + _marker() + b": " + c, extra)
    return control.replace(b" 200 X", b" 200 " + c), probe.replace(b" 500 X", b" 500 " + c)


def lines(app: FakeLabApp) -> list[bytes]:
    return [request.split(b"\r\n", 1)[0] for request in app.requests]


class Case:
    def __init__(self, settings: Settings, engine: AsyncEngine, seeded: Any) -> None:
        self.engine = engine
        self.ids: dict[str, Any] = {
            "settings": settings,
            "engine": engine,
            "engagement_id": seeded.engagement_id,
            "org_id": seeded.org_id,
        }
        self.engagement_id: str = seeded.engagement_id
        self.chain = f"engagement:{seeded.engagement_id}"

    async def run(self, **extra: Any) -> Any:
        return await _runner().run_sql_check(stub=targets.JUICE_SHOP, **self.ids, **extra)

    async def revoke(self) -> None:
        await importlib.import_module("devpath.engagement").revoke_engagement(**self.ids)

    async def entries(self) -> list[Any]:
        return [e async for e in PostgresChainBackend(self.engine).read(self.chain)]

    async def kinds(self) -> list[str]:
        return [e.kind for e in await self.entries()]

    async def rows(self, model: Any) -> list[Any]:
        async with AsyncSession(self.engine) as session:
            query = select(model).where(model.engagement_id == self.engagement_id)
            return list((await session.execute(query)).scalars())

    async def assert_no_finding(self) -> None:
        assert await self.rows(Finding) == []
        assert await self.rows(Evidence) == []
        assert not {"evidence", "finding.transition"} & set(await self.kinds())

    async def report(self, sql_result: str = "indicator", outcome: Any = "issue") -> Any:
        return await _runner().collect_report(
            outcome=outcome, target_kind="lab_app", sql_result=sql_result, **self.ids
        )

    async def everything(self) -> str:
        """Every stored row of this engagement and every ledger payload."""
        dumped = [repr(entry.payload) for entry in await self.entries()]
        async with AsyncSession(self.engine) as session:
            for model, column in (
                (Engagement, Engagement.id),
                (Finding, Finding.engagement_id),
                (Evidence, Evidence.engagement_id),
                (LedgerEntryRow, LedgerEntryRow.chain_id),
            ):
                wanted = self.chain if model is LedgerEntryRow else self.engagement_id
                query = select(model).where(column == wanted)
                for row in (await session.execute(query)).scalars().all():
                    columns = model.__table__.columns
                    dumped.append(repr({c.name: getattr(row, c.key) for c in columns}))
        return "".join(dumped)


@pytest.fixture
async def case(settings: Settings, engine: AsyncEngine) -> Case:
    seeded = await importlib.import_module("devpath.engagement").seed_engagement(
        settings=settings, engine=engine, target=targets.JUICE_SHOP
    )
    return Case(settings, engine, seeded)


async def indicator(case: Case) -> Any:
    control, probe = hostile(_canary())
    with FakeLabApp(routes(control, probe)):
        result = await case.run()
    assert result.outcome == "issue"
    return result


async def test_the_indicator_is_recorded_with_two_decisions(case: Case) -> None:
    canary = _canary()
    with FakeLabApp(routes(*hostile(canary))) as app:
        result = await case.run()
    assert lines(app) == [CONTROL_LINE, PROBE_LINE]
    assert (result.outcome, result.detail, result.decision_seqs) == ("issue", None, (1, 2))
    entries = await case.entries()
    assert [e.kind for e in entries] == [
        "engagement.created",
        "policy.decision",
        "policy.decision",
        "finding.transition",
        "evidence",
        "finding.transition",
    ]
    for seq, request in zip((1, 2), app.requests, strict=True):
        payload = entries[seq].payload
        assert (payload["allowed"], payload["rule_id"]) == (True, "ALLOW")
        # The URL rebuilt from the bytes on the wire is the one the real ledger hashed.
        wire_lines = request.split(b"\r\n")
        sent_target = wire_lines[0].split(b" ")[1]
        [host] = [line[6:] for line in wire_lines if line.startswith(b"Host: ")]
        rebuilt = b"http://" + host + sent_target
        assert payload["action"]["target_sha256"] == hashlib.sha256(rebuilt).hexdigest()
        assert rebuilt.startswith(ORIGIN.encode() + b"/rest/products/search?q=")
        assert payload["action"]["adapter"].startswith("devpath.sql_error@1|job=")
    assert entries[1].payload["action"]["adapter"] == entries[2].payload["action"]["adapter"]
    assert entries[4].payload["decision_seq"] == 2
    [finding] = await case.rows(Finding)
    [evidence] = await case.rows(Evidence)
    assert (finding.title, finding.cwe) == ("Error-based SQL injection indicator", "CWE-89")
    assert (finding.status, finding.severity, finding.cvss["score"]) == ("confirmed", None, None)
    assert evidence.redacted_excerpt == EXCERPT
    assert evidence.content_sha256 == hashlib.sha256(EXCERPT.encode()).hexdigest()
    model = await case.report()
    assert (model.integrity.status, list(model.evidence_checks.values())) == ("ok", [True])
    assert model.verify.result == "ok"
    document = render_report(model)
    assert "MISMATCH" not in document and PHRASE in document.lower()


async def test_nothing_from_either_body_is_stored_logged_or_shown(
    case: Case, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    canary = _canary()
    with FakeLabApp(routes(*hostile(canary))):
        result = await case.run()
    model = await case.report()
    document = render_report(model)
    captured = capsys.readouterr()
    everything = "".join(
        [await case.everything(), document, repr(model), repr(result)]
        + [captured.out, captured.err, caplog.text]
    )
    assert result.outcome == "issue"
    leaked = _leaks(canary, everything)
    assert not leaked


NO_FINDING = {
    # name: (control, probe, outcome, reason, requests)
    "control-has-signature": ((200, "sig"), (500, "sig"), "inconclusive",
                              "control_has_signature", 1),
    "control-server-error": ((500, "sig"), (500, "sig"), "inconclusive",
                             "control_not_success", 1),
    "control-not-found": ((404, "plain"), (500, "sig"), "inconclusive", "control_not_success", 1),
    "control-over-cap": ((200, "huge"), (500, "sig"), "inconclusive", "body_too_large", 1),
    "control-redirect": ((302, "plain"), (500, "sig"), "inconclusive",
                         "redirect_not_followed", 1),
    "probe-ok": ((200, "plain"), (200, "sig"), "no_issue", "probe_not_server_error", 2),
    "probe-plain-500": ((200, "plain"), (500, "plain"), "no_issue",
                        "probe_without_signature", 2),
    "probe-over-cap": ((200, "plain"), (500, "huge"), "inconclusive", "body_too_large", 2),
    "probe-truncated": ((200, "plain"), (500, "cut"), "inconclusive", "protocol_error", 2),
    "probe-encoded": ((200, "plain"), (500, "gzip"), "inconclusive", "content_encoded", 2),
    "probe-redirect": ((200, "plain"), (302, "sig"), "inconclusive",
                       "redirect_not_followed", 2),
}  # fmt: skip


def _shaped(canary: str, status: int, kind: str) -> bytes:
    c = canary.encode()
    if kind == "plain":
        return reply(status, c)
    if kind == "sig":
        return reply(status, c + _marker())
    if kind == "huge":
        return reply(status, _marker() + c + b"a" * CAP)
    if kind == "gzip":
        return reply(status, c + _marker(), b"Content-Encoding: gzip\r\n")
    head = f"HTTP/1.1 {status} X\r\nContent-Length: 9999\r\n\r\n".encode()
    return head + c + _marker()


@pytest.mark.parametrize("name", NO_FINDING)
async def test_anything_else_records_the_decisions_and_no_finding(
    case: Case,
    name: str,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    control, probe, outcome, reason, count = NO_FINDING[name]
    canary = _canary()
    table = routes(_shaped(canary, *control), _shaped(canary, *probe))
    with FakeLabApp(table) as app:
        result = await case.run()
    assert lines(app) == [CONTROL_LINE, PROBE_LINE][:count]
    assert (result.outcome, result.detail, result.finding_id) == (outcome, reason, None)
    assert result.decision_seqs == tuple(range(1, count + 1))
    await case.assert_no_finding()
    assert await case.kinds() == ["engagement.created"] + ["policy.decision"] * count
    model = await case.report(reason, outcome)
    assert model.integrity.status == "ok"
    document = render_report(model)
    assert PHRASE not in document.lower() and f"not indicated (reason: {reason})" in document
    captured = capsys.readouterr()
    everything = "".join(
        [await case.everything(), document, repr(model), repr(result)]
        + [captured.out, captured.err, caplog.text]
    )
    leaked = _leaks(canary, everything)
    assert not leaked


async def test_a_revoked_engagement_records_a_denial_and_sends_nothing(case: Case) -> None:
    await case.revoke()
    with FakeLabApp() as app:
        result = await case.run()
    assert (result.outcome, result.detail, app.requests) == ("revoked", "REVOKED", [])
    assert (await case.entries())[2].payload["allowed"] is False
    await case.assert_no_finding()


async def test_revoke_after_the_control_denies_the_probe(case: Case) -> None:
    """The probe needs its own decision: the revoke between the two is seen and recorded."""
    real = _runner()._send_watched
    calls: list[int] = []

    async def send(**kwargs: Any) -> Any:
        sent = await real(**kwargs)
        calls.append(1)
        if len(calls) == 1:
            await case.revoke()
        return sent

    control, probe = hostile(_canary())
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("devpath.runner._send_watched", send)
        with FakeLabApp(routes(control, probe)) as app:
            result = await case.run()
    assert lines(app) == [CONTROL_LINE]
    assert (result.outcome, result.detail, result.decision_seqs) == ("revoked", "REVOKED", (1, 3))
    assert (await case.entries())[3].payload["rule_id"] == "REVOKED"
    await case.assert_no_finding()


@pytest.mark.parametrize("which", [1, 2], ids=["control", "probe"])
async def test_revoke_between_a_decision_and_its_send(
    case: Case, monkeypatch: pytest.MonkeyPatch, which: int
) -> None:
    real_append = PostgresChainBackend.append
    decisions: list[int] = []

    async def append(self: Any, chain_id: str, kind: str, *args: Any, **kwargs: Any) -> Any:
        entry = await real_append(self, chain_id, kind, *args, **kwargs)
        if kind == "policy.decision":
            decisions.append(1)
            if len(decisions) == which:
                await case.revoke()
        return entry

    monkeypatch.setattr(PostgresChainBackend, "append", append)
    with FakeLabApp(routes(*hostile(_canary()))) as app:
        result = await case.run()
    assert (result.outcome, result.detail) == ("revoked", "revoked_before_send")
    assert lines(app) == [CONTROL_LINE, PROBE_LINE][: which - 1]
    assert result.decision_seqs == tuple(range(1, which + 1))
    await case.assert_no_finding()


@pytest.mark.parametrize("which", [1, 2], ids=["control", "probe"])
async def test_revoke_during_a_stalled_request_cancels_it(case: Case, which: int) -> None:
    control, _ = hostile(_canary())
    table = routes(None, None) if which == 1 else routes(control, None)
    with FakeLabApp(table) as app:
        task = asyncio.create_task(case.run())
        for _ in range(500):
            if len(app.requests) >= which:
                break
            await asyncio.sleep(0.01)
        assert len(app.requests) == which
        await case.revoke()
        result = await asyncio.wait_for(task, 4.0)
        assert await asyncio.to_thread(app.client_closed.wait, 2.0)
    assert (result.outcome, result.detail) == ("revoked", "revoked_in_flight")
    assert result.decision_seqs == tuple(range(1, which + 1))
    await case.assert_no_finding()


async def test_revoke_between_the_probe_response_and_the_write(case: Case) -> None:
    real = _runner()._send_watched
    calls: list[int] = []

    async def send(**kwargs: Any) -> Any:
        sent = await real(**kwargs)
        calls.append(1)
        if len(calls) == 2:
            await case.revoke()
        return sent

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("devpath.runner._send_watched", send)
        with FakeLabApp(routes(*hostile(_canary()))) as app:
            result = await case.run()
    assert len(app.requests) == 2
    assert (result.outcome, result.detail) == ("revoked", "revoked_before_write")
    await case.assert_no_finding()


async def test_the_real_rate_limit_allows_all_three_requests_with_one_store(case: Case) -> None:
    store = InMemoryRateLimitStore()
    control, probe = hostile(_canary())
    with FakeLabApp(routes(control, probe)) as app:
        header = await _runner().run_check(
            stub=targets.JUICE_SHOP, rate_limit_store=store, **case.ids
        )
        result = await case.run(rate_limit_store=store)
    assert lines(app) == [HEAD_LINE, CONTROL_LINE, PROBE_LINE]
    decisions = [e for e in await case.entries() if e.kind == "policy.decision"]
    assert [e.payload["rule_id"] for e in decisions] == ["ALLOW"] * 3
    assert (header.outcome, result.outcome) == ("issue", "issue")
    model = await case.report()
    assert (model.integrity.status, model.integrity.problems) == ("ok", ())
    assert list(model.evidence_checks.values()) == [True, True]
    assert sorted(f.cwe or "" for f in model.findings) == ["", "CWE-89"]
    assert "MISMATCH" not in render_report(model)


# --- the two-way check covers the SQL finding, and a mix-up between checks ---


async def _edit(case: Case, model: Any, **changes: Any) -> None:
    async with AsyncSession(case.engine) as session:
        query = select(model).where(model.engagement_id == case.engagement_id)
        row = (await session.execute(query)).scalar_one()
        for name, value in changes.items():
            setattr(row, name, value)
        await session.commit()


@pytest.mark.parametrize(
    ("model", "changes"),
    [
        (Evidence, {"redacted_excerpt": "edited"}),
        (Evidence, {"kind": "http.response_header_presence"}),
        (Evidence, {"expected": "all five allowlisted response headers present"}),
        (Evidence, {"observed": None}),
        (Evidence, {"adapter": {"name": "devpath.security_headers", "version": "1"}}),
        (Evidence, {"adapter": {"name": "devpath.unknown", "version": "1"}}),
        (Evidence, {"ledger_seq": 2}),
        (Finding, {"title": "Security response headers missing"}),
        (Finding, {"cwe": None}),
        (Finding, {"source_adapter": {"name": "devpath.security_headers", "version": "1"}}),
        (Finding, {"status": "false_positive"}),
        (Finding, {"evidence_ids": []}),
    ],
)
async def test_an_edited_sql_row_is_a_mismatch_and_loses_the_claim(
    case: Case, model: Any, changes: dict[str, Any]
) -> None:
    await indicator(case)
    await _edit(case, model, **changes)
    report = await case.report()
    assert report.integrity.status == "mismatch"
    assert list(report.evidence_checks.values()) == [False]
    document = render_report(report)
    assert "MISMATCH" in document
    assert "remediation not shown" in document
    assert "SQL error check: error-based" not in document


async def test_deleted_sql_rows_are_reported(case: Case) -> None:
    await indicator(case)
    async with AsyncSession(case.engine) as session, session.begin():
        for model in (Evidence, Finding):
            query = select(model).where(model.engagement_id == case.engagement_id)
            await session.delete((await session.execute(query)).scalar_one())
            await session.flush()
    report = await case.report()
    assert report.integrity.status == "mismatch"
    codes = {p.code for p in report.integrity.problems}
    assert {"evidence_row_missing", "finding_row_missing"} <= codes
    assert "SQL error check: error-based" not in render_report(report)


# --- the command (sync tests: it owns its event loop) ---


def _command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = importlib.import_module("devpath.step1b").main(["--out", str(tmp_path)])
    captured = capsys.readouterr()
    assert captured.err == ""
    out = captured.out
    assert out.splitlines()[0] == LABEL and out.splitlines()[-1] == LABEL
    report = tmp_path / "report.html"
    return code, out, report.read_text(encoding="utf-8") if report.exists() else ""


def test_command_shows_the_indicator_and_leaks_nothing(
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    canary = _canary()
    with FakeLabApp(routes(*hostile(canary))) as app:
        code, out, document = _command(tmp_path, capsys)
    assert lines(app) == [HEAD_LINE, CONTROL_LINE, PROBE_LINE]
    written = sorted(path.name for path in tmp_path.iterdir())
    leaked = _leaks(canary, out + document + caplog.text)
    assert not leaked
    assert (code, written) == (0, ["report.html", "report.json"])
    for needle in (
        "step=sql_error result=error_based_sql_injection_indicator outcome=issue",
        "reason=none finding_status=indicated (likely injectable, exploitation not tested) ",
        "step=lab_app outcome=issue finding_status=confirmed ",
        "exploitation=not_tested target_identity=not_verified",
        "evidence_checks_ok=true checked=2",
        "report_check=ok report_problems=0",
    ):
        assert needle in out, needle
    assert "http://" not in out and str(tmp_path) not in out
    assert "q=%27" not in out and "q='" not in out and "q=&#x27;" not in out
    assert PHRASE in document.lower() and "MISMATCH" not in document


def test_command_claims_no_indicator_when_the_evidence_row_was_edited(
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = importlib.import_module("devpath.step1b")
    collect = command.collect_report

    async def edited_first(**kwargs: Any) -> Any:
        async with AsyncSession(kwargs["engine"]) as session, session.begin():
            query = select(Evidence).where(
                Evidence.engagement_id == kwargs["engagement_id"],
                Evidence.kind == "http.sql_error_signature",
            )
            (await session.execute(query)).scalar_one().observed = "edited"
        return await collect(**kwargs)

    monkeypatch.setattr(command, "collect_report", edited_first)
    with FakeLabApp(routes(*hostile(_canary()))):
        code, out, document = _command(tmp_path, capsys)
    assert code == 1
    assert "step=sql_error result=not_verified outcome=not_verified" in out
    assert "error_based" not in out and "finding_status=indicated" not in out
    assert "Status</th><td>confirmed" not in document


def test_command_says_not_indicated(
    settings: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = _canary()
    plain = reply(200, canary.encode())
    with FakeLabApp(routes(plain, plain)) as app:
        code, out, document = _command(tmp_path, capsys)
    leaked = _leaks(canary, out + document)
    assert not leaked
    assert (code, len(app.requests)) == (0, 3)
    assert "step=sql_error result=not_indicated outcome=no_issue" in out
    assert "reason=probe_not_server_error" in out
    assert PHRASE not in document.lower() and "error_based" not in out


def test_command_with_an_unusable_probe_exits_non_zero(
    settings: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = _canary()
    table = routes(reply(200, b"ok"), _shaped(canary, 500, "cut"))
    with FakeLabApp(table):
        code, out, document = _command(tmp_path, capsys)
    leaked = _leaks(canary, out + document)
    assert not leaked
    assert code == 1
    assert "result=not_indicated outcome=inconclusive" in out and "reason=protocol_error" in out


def test_command_skips_the_sql_check_if_the_header_check_did_not_complete(
    settings: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with FakeLabApp(reply(404, b"")) as app:
        code, out, document = _command(tmp_path, capsys)
    assert (code, lines(app)) == (1, [HEAD_LINE])
    assert "step=sql_error result=not_indicated outcome=not_run reason=not_run" in out
    assert "not indicated (reason: not_run)" in document


def test_the_transport_cap_is_the_one_used_here() -> None:
    assert transport.MAX_BODY_BYTES == CAP
