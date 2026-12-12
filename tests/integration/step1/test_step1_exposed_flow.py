"""ADR-0019 end to end against a disposable task database.

The "lab app" is a fake listener that THIS test process binds on 127.0.0.1:3000. If the port
cannot be bound the test fails and nothing is sent. No real lab app is contacted. The positive
path (a non-HTML 200 for /.git/HEAD or /.env) is proven ONLY against this test stub: a real
Juice Shop is expected to give a negative or inconclusive result.

Leak assertions compare a boolean held in a local name, so a failing test cannot print the
canary. The canary is made at run time and never appears in source.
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
from devpath import LABEL, targets
from lab_fake import FakeLabApp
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
PATH_OF = {
    "control": "/vs-nf-4c1d9e7a",
    "git": "/.git/HEAD",
    "env": "/.env",
    "ftp": "/ftp/",
}
LINES = {name: f"HEAD {path} HTTP/1.1".encode() for name, path in PATH_OF.items()}
ORDER = [LINES["control"], LINES["git"], LINES["env"], LINES["ftp"]]
LABEL_TEXT = "indicated (path responds distinctly; contents not retrieved)"
EXCERPT = "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: not_found"


def _runner() -> Any:
    return importlib.import_module("devpath.runner")


def _canary() -> str:
    return "headcanary-" + uuid.uuid4().hex


def _leaks(canary: str, text: str) -> bool:
    return canary in text or canary[11:] in text


def head(status: int, ctype: str | None, canary: str = "") -> bytes:
    lines = [f"HTTP/1.1 {status} X{canary}", "Content-Length: 9984"]
    if ctype is not None:
        lines.append(f"Content-Type: {ctype}")
    if canary:
        lines += [f"X-{canary}: {canary}", f"Set-Cookie: s={canary}", f"Server: {canary}"]
    return ("\r\n".join(lines) + "\r\nConnection: close\r\n\r\n").encode()


def routes(**by_path: bytes | None) -> Any:
    """``control``, ``git``, ``env``, ``ftp``; a missing name answers 404 text/html."""
    table = {LINES[name]: by_path.get(name, head(404, "text/html")) for name in LINES}

    def pick(request: bytes) -> bytes | None:
        return table[request.split(b"\r\n", 1)[0]]

    return pick


def positive(canary: str = "") -> Any:
    """TEST STUB ONLY: a non-HTML 200 for /.git/HEAD and /.env, 404 elsewhere."""
    return routes(git=head(200, "text/plain", canary), env=head(200, "application/octet-stream"))


def juice_shop_style() -> Any:
    """The owner's hand check: every path 200 text/html (length 9984; /ftp/ 11323)."""
    page = head(200, "text/html; charset=UTF-8")
    return routes(control=page, git=page, env=page, ftp=page)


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
        return await _runner().run_exposed_check(stub=targets.JUICE_SHOP, **self.ids, **extra)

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

    async def report(self, result: Any) -> Any:
        shown = "indicator" if result.outcome == "issue" else result.detail
        return await _runner().collect_report(
            outcome=result.outcome,
            target_kind="lab_app",
            exposed_result=shown,
            exposed_paths=result.paths,
            **self.ids,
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


# --- the indicator (test stub only) ---


async def test_the_indicator_is_recorded_with_four_decisions_in_order(case: Case) -> None:
    with FakeLabApp(positive(_canary())) as app:
        result = await case.run()
    assert lines(app) == ORDER
    assert app.extra_bytes() == b""
    assert (result.outcome, result.detail, result.decision_seqs) == ("issue", None, (1, 2, 3, 4))
    entries = await case.entries()
    assert [e.kind for e in entries] == [
        "engagement.created",
        *["policy.decision"] * 4,
        "finding.transition",
        "evidence",
        "finding.transition",
    ]
    for seq, request in zip((1, 2, 3, 4), app.requests, strict=True):
        payload = entries[seq].payload
        assert (payload["allowed"], payload["rule_id"]) == (True, "ALLOW")
        wire = request.split(b"\r\n")
        sent_target = wire[0].split(b" ")[1]
        [host] = [line[6:] for line in wire if line.startswith(b"Host: ")]
        rebuilt = b"http://" + host + sent_target
        assert payload["action"]["target_sha256"] == hashlib.sha256(rebuilt).hexdigest()
        assert payload["action"]["adapter"].startswith("devpath.exposed_files@1|job=")
    adapters = {entries[seq].payload["action"]["adapter"] for seq in (1, 2, 3, 4)}
    assert len(adapters) == 1
    assert entries[6].payload["decision_seq"] == 2  # the first indicated path: /.git/HEAD
    [finding] = await case.rows(Finding)
    [evidence] = await case.rows(Evidence)
    assert (finding.title, finding.cwe) == ("Exposed files and listing indicator", "CWE-538")
    assert (finding.status, finding.severity, finding.cvss["score"]) == ("confirmed", None, None)
    assert evidence.redacted_excerpt == EXCERPT
    assert evidence.content_sha256 == hashlib.sha256(EXCERPT.encode()).hexdigest()
    model = await case.report(result)
    assert (model.integrity.status, list(model.evidence_checks.values())) == ("ok", [True])
    assert model.verify.result == "ok"
    document = render_report(model)
    assert "MISMATCH" not in document and LABEL_TEXT in document
    assert "confirmed" not in document.lower().replace("not confirmed", "")


async def test_nothing_from_a_response_is_stored_logged_or_shown(
    case: Case, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    canary = _canary()
    with FakeLabApp(positive(canary)):
        result = await case.run()
    model = await case.report(result)
    document = render_report(model)
    captured = capsys.readouterr()
    everything = "".join(
        [await case.everything(), document, repr(model), repr(result)]
        + [captured.out, captured.err, caplog.text]
    )
    assert result.outcome == "issue"
    leaked = _leaks(canary, everything)
    assert not leaked


async def test_a_real_juice_shop_style_fallback_gives_no_indicator(case: Case) -> None:
    with FakeLabApp(juice_shop_style()) as app:
        result = await case.run()
    assert lines(app) == ORDER
    assert (result.outcome, result.detail, result.finding_id) == (
        "inconclusive",
        "indistinguishable_from_fallback",
        None,
    )
    assert result.paths == (
        ("git_head", "same_as_fallback"),
        ("env", "same_as_fallback"),
        ("ftp", "indistinguishable_from_fallback"),
    )
    await case.assert_no_finding()
    model = await case.report(result)
    document = render_report(model)
    assert model.integrity.status == "ok" and LABEL_TEXT not in document
    assert "not indicated (reason: indistinguishable_from_fallback)" in document


NO_FINDING = {
    # name: (answers by path, outcome, reason, requests)
    "all-not-found": ({}, "no_issue", "not_found", 4),
    "control-server-error": ({"control": head(500, "text/html")}, "inconclusive",
                             "control_unusable", 1),
    "control-redirect": ({"control": head(302, "text/html")}, "inconclusive",
                         "control_unusable", 1),
    "html-for-a-dotfile": ({"env": head(200, "text/html")}, "no_issue", "not_found", 4),
    "method-not-allowed": ({"git": head(405, None)}, "inconclusive", "method_not_supported", 4),
    "ambiguous-type": (
        {"git": head(200, "text/plain").replace(
            b"Connection", b"Content-Type: text/html\r\nConnection")},
        "inconclusive", "headers_ambiguous", 2,
    ),
    "cut": ({"env": b"HTTP/1.1 200 OK\r\nContent-Ty"}, "inconclusive", "protocol_error", 3),
}  # fmt: skip


@pytest.mark.parametrize("name", NO_FINDING)
async def test_anything_else_records_the_decisions_and_no_finding(
    case: Case,
    name: str,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    answers, outcome, reason, count = NO_FINDING[name]
    with FakeLabApp(routes(**answers)) as app:
        result = await case.run()
    assert lines(app) == ORDER[:count]
    assert (result.outcome, result.detail, result.finding_id) == (outcome, reason, None)
    assert result.decision_seqs == tuple(range(1, count + 1))
    await case.assert_no_finding()
    assert await case.kinds() == ["engagement.created"] + ["policy.decision"] * count
    model = await case.report(result)
    assert model.integrity.status == "ok"
    document = render_report(model)
    assert LABEL_TEXT not in document and f"not indicated (reason: {reason})" in document
    assert capsys.readouterr().err == ""


# --- revoke ---


async def test_a_revoked_engagement_records_a_denial_and_sends_nothing(case: Case) -> None:
    await case.revoke()
    with FakeLabApp() as app:
        result = await case.run()
    assert (result.outcome, result.detail, app.requests) == ("revoked", "REVOKED", [])
    assert (await case.entries())[2].payload["allowed"] is False
    await case.assert_no_finding()


@pytest.mark.parametrize("which", [1, 2, 3, 4], ids=["control", "git", "env", "ftp"])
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
    with FakeLabApp(positive()) as app:
        result = await case.run()
    assert (result.outcome, result.detail) == ("revoked", "revoked_before_send")
    assert lines(app) == ORDER[: which - 1]
    assert result.decision_seqs == tuple(range(1, which + 1))
    await case.assert_no_finding()


@pytest.mark.parametrize("which", [1, 2, 3, 4], ids=["control", "git", "env", "ftp"])
async def test_revoke_after_a_response_denies_the_next_request(case: Case, which: int) -> None:
    """Every request needs its own decision: a revoke between two is seen and recorded."""
    real = _runner()._send_watched
    calls: list[int] = []

    async def send(**kwargs: Any) -> Any:
        sent = await real(**kwargs)
        calls.append(1)
        if len(calls) == which:
            await case.revoke()
        return sent

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("devpath.runner._send_watched", send)
        with FakeLabApp(positive()) as app:
            result = await case.run()
    if which == 4:  # the last response: the write is refused instead
        assert (result.outcome, result.detail) == ("revoked", "revoked_before_write")
        assert len(app.requests) == 4
    else:
        assert (result.outcome, result.detail) == ("revoked", "REVOKED")
        assert lines(app) == ORDER[:which]
        assert result.decision_seqs == (*range(1, which + 1), which + 2)
    await case.assert_no_finding()


@pytest.mark.parametrize("which", [1, 2, 3, 4], ids=["control", "git", "env", "ftp"])
async def test_revoke_during_a_stalled_request_cancels_it(case: Case, which: int) -> None:
    table = {LINES[n]: head(404, "text/html") for n in LINES}
    table[ORDER[which - 1]] = None  # type: ignore[assignment]

    def pick(request: bytes) -> bytes | None:
        return table[request.split(b"\r\n", 1)[0]]

    with FakeLabApp(pick) as app:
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


# --- rate limit: its own run, its own store (owner decision, ADR-0019) ---


async def test_one_run_of_four_requests_is_allowed_by_the_real_policy(case: Case) -> None:
    with FakeLabApp(positive()) as app:
        result = await case.run(rate_limit_store=InMemoryRateLimitStore())
    assert lines(app) == ORDER and result.outcome == "issue"
    decisions = [e for e in await case.entries() if e.kind == "policy.decision"]
    assert [e.payload["rule_id"] for e in decisions] == ["ALLOW"] * 4


# --- the two-way check covers the exposed finding ---


async def _edit(case: Case, model: Any, **changes: Any) -> None:
    async with AsyncSession(case.engine) as session:
        query = select(model).where(model.engagement_id == case.engagement_id)
        row = (await session.execute(query)).scalar_one()
        for name, value in changes.items():
            setattr(row, name, value)
        await session.commit()


async def indicator(case: Case) -> Any:
    with FakeLabApp(positive()):
        result = await case.run()
    assert result.outcome == "issue"
    return result


@pytest.mark.parametrize(
    ("model", "changes"),
    [
        (Evidence, {"redacted_excerpt": "edited"}),
        (Evidence, {"redacted_excerpt": EXCERPT.replace("/ftp/: not_found", "/ftp/: indicated")}),
        (Evidence, {"kind": "http.response_header_presence"}),
        (Evidence, {"expected": "all five allowlisted response headers present"}),
        (Evidence, {"observed": None}),
        (Evidence, {"adapter": {"name": "devpath.sql_error", "version": "1"}}),
        (Evidence, {"adapter": {"name": "devpath.unknown", "version": "1"}}),
        (Evidence, {"ledger_seq": 2}),
        (Finding, {"title": "Error-based SQL injection indicator"}),
        (Finding, {"cwe": "CWE-89"}),
        (Finding, {"source_adapter": {"name": "devpath.sql_error", "version": "1"}}),
        (Finding, {"status": "likely"}),
        (Finding, {"evidence_ids": []}),
    ],
)
async def test_an_edited_exposed_row_is_a_mismatch_and_loses_the_claim(
    case: Case, model: Any, changes: dict[str, Any]
) -> None:
    result = await indicator(case)
    await _edit(case, model, **changes)
    report = await case.report(result)
    assert report.integrity.status == "mismatch"
    assert list(report.evidence_checks.values()) == [False]
    document = render_report(report)
    assert "MISMATCH" in document and "remediation not shown" in document
    assert LABEL_TEXT not in document


async def test_deleted_exposed_rows_are_reported(case: Case) -> None:
    result = await indicator(case)
    async with AsyncSession(case.engine) as session, session.begin():
        for model in (Evidence, Finding):
            query = select(model).where(model.engagement_id == case.engagement_id)
            await session.delete((await session.execute(query)).scalar_one())
            await session.flush()
    report = await case.report(result)
    assert report.integrity.status == "mismatch"
    assert {"evidence_row_missing", "finding_row_missing"} <= {
        p.code for p in report.integrity.problems
    }
    assert LABEL_TEXT not in render_report(report)


# --- the command (sync tests: it owns its event loop) ---


def _command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = importlib.import_module("devpath.exposed").main(["--out", str(tmp_path)])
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
    with FakeLabApp(positive(canary)) as app:
        code, out, document = _command(tmp_path, capsys)
    assert lines(app) == ORDER
    leaked = _leaks(canary, out + document + caplog.text)
    assert not leaked
    assert (code, sorted(p.name for p in tmp_path.iterdir())) == (0, ["report.html", "report.json"])
    for needle in (
        "step=exposed_files result=exposed_path_indicator outcome=issue",
        f"reason=none finding_status={LABEL_TEXT} ",
        "contents=not_retrieved target_identity=not_verified",
        "path=git_head code=indicated",
        "path=env code=indicated",
        "path=ftp code=not_found",
        "evidence_checks_ok=true checked=1",
        "report_check=ok report_problems=0",
    ):
        assert needle in out, needle
    assert "confirmed" not in out.lower()
    assert "http://" not in out and str(tmp_path) not in out
    assert LABEL_TEXT in document and "MISMATCH" not in document


def test_command_on_a_juice_shop_style_fallback_claims_nothing(
    settings: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with FakeLabApp(juice_shop_style()) as app:
        code, out, document = _command(tmp_path, capsys)
    assert (code, len(app.requests)) == (1, 4)
    assert "result=not_indicated outcome=inconclusive" in out
    assert "reason=indistinguishable_from_fallback" in out
    assert "exposed_path_indicator" not in out and LABEL_TEXT not in document


def test_command_with_all_paths_missing_exits_zero_and_says_not_indicated(
    settings: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with FakeLabApp(routes()):
        code, out, document = _command(tmp_path, capsys)
    assert code == 0
    assert "result=not_indicated outcome=no_issue reason=not_found" in out
    assert "does not show that the application is safe" in document


def test_command_claims_no_indicator_when_the_evidence_row_was_edited(
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = importlib.import_module("devpath.exposed")
    collect = command.collect_report

    async def edited_first(**kwargs: Any) -> Any:
        async with AsyncSession(kwargs["engine"]) as session, session.begin():
            query = select(Evidence).where(Evidence.engagement_id == kwargs["engagement_id"])
            (await session.execute(query)).scalar_one().observed = "edited"
        return await collect(**kwargs)

    monkeypatch.setattr(command, "collect_report", edited_first)
    with FakeLabApp(positive()):
        code, out, document = _command(tmp_path, capsys)
    assert code == 1
    assert "step=exposed_files result=not_verified outcome=not_verified" in out
    assert "exposed_path_indicator" not in out and "finding_status=indicated" not in out
    assert "code=indicated" not in out and "<li>/.env: indicated</li>" not in document
    assert LABEL_TEXT not in document


def test_no_report_is_left_after_a_mid_run_failure(
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = importlib.import_module("devpath.exposed")

    async def broken(**kwargs: Any) -> Any:
        raise RuntimeError(_canary())

    monkeypatch.setattr(command, "run_exposed_check", broken)
    with FakeLabApp() as app:
        code = command.main(["--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert (code, app.requests) == (1, [])
    assert "error=RuntimeError" in out and "report_written=false" in out
    assert list(tmp_path.iterdir()) == []


def test_the_transport_vocabulary_matches_the_command_paths() -> None:
    from vulnscope.validate.exposed_files import PATH_NAMES

    assert PATH_NAMES == ("git_head", "env", "ftp")
