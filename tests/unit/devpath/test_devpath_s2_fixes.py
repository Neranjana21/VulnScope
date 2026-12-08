"""Review fixes for ADR-0016: stale reports, control framing, unverified results and wording.

The command tests fake every collaborator: no database and no socket. The framing tests use
only the listener this test process binds itself (``lab_fake``).
"""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from devpath import checks, step1b, transport
from devpath.runner import RunOutcome
from lab_fake import FakeLabApp
from test_devpath_sql_sender import get, marker
from test_devpath_transport import Harness

from vulnscope.models.schemas.finding import (
    UNSCORED_UNKNOWN_INPUTS,
    CvssInfo,
    EvidenceView,
    FindingView,
    Priority,
    SourceAdapter,
)
from vulnscope.models.schemas.ledger import VerifyResponse
from vulnscope.report.model import EngagementFacts, IntegrityCheck, IntegrityProblem, ReportModel
from vulnscope.validate.sql_error import INDICATOR_EXCERPT

SQL_LABEL = "indicated (likely injectable, exploitation not tested)"
OLD = "report of an earlier run"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
HEADER_EXCERPT = "\n".join(
    f"{name}: absent"
    for name in (
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    )
)


def _finding(ident: str, check: checks.Check) -> FindingView:
    return FindingView(
        schema_version=1,
        id=f"finding-{ident}",
        org_id="o",
        engagement_id="e",
        asset_id="a",
        title=check.title,
        status="confirmed",
        severity=None,
        cvss=CvssInfo(version="unscored", score=None, vector="", source="none", snapshot="none"),
        priority=Priority(
            band="unscored",
            reasons=[],
            policy_version="none",
            unknown_inputs=list(UNSCORED_UNKNOWN_INPUTS),
        ),
        cwe=check.cwe,
        taxonomy=list(check.taxonomy),
        owasp_api=None,
        evidence_ids=[f"evidence-{ident}"],
        source_adapter=SourceAdapter(**check.adapter),
        first_seen=NOW,
        last_seen=NOW,
    )


def _evidence(ident: str, check: checks.Check, excerpt: str) -> EvidenceView:
    return EvidenceView(
        id=f"evidence-{ident}",
        finding_id=f"finding-{ident}",
        kind=check.evidence_kind,
        redacted_excerpt=excerpt,
        content_sha256=hashlib.sha256(excerpt.encode()).hexdigest(),
        identity_label=None,
        expected=check.expected,
        observed=check.observed,
        policy_version="p",
        adapter=SourceAdapter(**check.adapter),
        ledger_chain="engagement:e",
        ledger_seq=3,
        created_at=NOW,
    )


def _model(**changes: Any) -> ReportModel:
    values: dict[str, Any] = {
        "label": step1b.LABEL,
        "engagement": EngagementFacts("e", "o", "lab", "active", (), (), "n", "n", "x", "h"),
        "policy_version": "p",
        "decisions": (),
        "findings": (_finding("h", checks.HEADER_CHECK), _finding("s", checks.SQL_CHECK)),
        "evidence": (
            _evidence("h", checks.HEADER_CHECK, HEADER_EXCERPT),
            _evidence("s", checks.SQL_CHECK, INDICATOR_EXCERPT),
        ),
        "evidence_checks": {"evidence-h": True, "evidence-s": True},
        "outcome": "issue",
        "verify": VerifyResponse(result="ok", first_bad_seq=None, records=1, checkpoint_seq=None),
        "integrity": IntegrityCheck((), ()),
        "target_kind": "lab_app",
        "sql_result": "indicator",
    }
    values.update(changes)
    return ReportModel(**values)


class _Engine:
    async def dispose(self) -> None:
        return None


class _Backend:
    def __init__(self, engine: object) -> None:
        pass

    async def read(self, chain: str) -> AsyncIterator[Any]:
        for entry in ():
            yield entry


def _fake_command(
    monkeypatch: pytest.MonkeyPatch, model: ReportModel, sql_step: Any = None
) -> None:
    async def seed(**_: Any) -> Any:
        return type("Seeded", (), {"engagement_id": "e", "org_id": "o"})()

    async def header(**_: Any) -> RunOutcome:
        return RunOutcome("issue", (1,), "finding-h")

    async def sql(**_: Any) -> RunOutcome:
        if sql_step is not None:
            sql_step()
        return RunOutcome("issue", (2, 3), "finding-s")

    async def collect(**_: Any) -> ReportModel:
        return model

    for name, value in {
        "Settings": lambda: object(),
        "require_task_database": lambda settings: "unused",
        "get_async_engine": lambda url: _Engine(),
        "seed_engagement": seed,
        "run_check": header,
        "run_sql_check": sql,
        "collect_report": collect,
        "PostgresChainBackend": _Backend,
    }.items():
        monkeypatch.setattr(step1b, name, value)


def _run(out: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = step1b.main(["--out", str(out)])
    return code, capsys.readouterr().out


def _boom() -> None:
    raise ConnectionError("not printed")


# --- 1: no stale report ---


@pytest.mark.parametrize("failing", ["run_check", "run_sql_check", "collect_report"])
def test_a_failed_run_leaves_no_earlier_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    failing: str,
) -> None:
    _fake_command(monkeypatch, _model())

    async def fail(**_: Any) -> Any:
        _boom()

    monkeypatch.setattr(step1b, failing, fail)
    (tmp_path / "report.html").write_text(OLD, encoding="utf-8")
    (tmp_path / "other.html").write_text(OLD, encoding="utf-8")
    code, out = _run(tmp_path, capsys)
    assert code == 1 and "error=ConnectionError" in out and "report_written" not in out
    assert sorted(path.name for path in tmp_path.iterdir()) == ["other.html"]


def test_a_symlinked_report_is_replaced_and_its_target_untouched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    elsewhere, out_dir = tmp_path / "elsewhere", tmp_path / "out"
    out_dir.mkdir()
    elsewhere.write_text(OLD, encoding="utf-8")
    (out_dir / "report.html").symlink_to(elsewhere)
    code, _ = _run(out_dir, capsys)
    assert code == 0 and elsewhere.read_text(encoding="utf-8") == OLD
    assert not (out_dir / "report.html").is_symlink()


def test_a_symlink_planted_during_the_run_is_not_written_through(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text(OLD, encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    _fake_command(
        monkeypatch, _model(), lambda: (out_dir / "report.html").symlink_to(elsewhere)
    )
    code, out = _run(out_dir, capsys)
    assert code == 1 and "report_written" not in out
    assert elsewhere.read_text(encoding="utf-8") == OLD


# --- 2: the control must be exactly 200 and nothing may follow the declared end ---


def _raw(status: int, length: int, after_headers: bytes) -> bytes:
    head = f"HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    return head.encode() + after_headers


MIS_FRAMED = {
    "empty-200-then-signature": _raw(200, 0, marker()),
    "short-500-then-signature": _raw(500, 2, b"ok" + marker()),
    "204-then-signature": _raw(204, 12, marker()),
    "one-extra-byte": _raw(200, 2, b"okx"),
    "after-last-chunk": (
        b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + marker()
    ),
}


@pytest.mark.usefixtures("body_data")
@pytest.mark.parametrize("name", ["SQL_CONTROL", "SQL_PROBE"])
@pytest.mark.parametrize("case", MIS_FRAMED)
async def test_bytes_after_the_declared_end_are_not_a_result(case: str, name: str) -> None:
    with FakeLabApp(MIS_FRAMED[case]):
        with pytest.raises(transport.SendFailed) as caught:
            await get(Harness(), name)
    assert caught.value.code == "protocol_error"


@pytest.mark.usefixtures("body_data")
async def test_a_206_control_does_not_allow_the_probe() -> None:
    sql_error = __import__("vulnscope.validate.sql_error", fromlist=["control_stop"])
    with FakeLabApp(_raw(206, 2, b"ok")):
        _, response = await get(Harness(), "SQL_CONTROL")
    stopped = sql_error.control_stop(response)
    assert stopped is not None
    assert (stopped.outcome, stopped.reason) == ("inconclusive", "control_not_success")


# --- 3 and 4: what the command says ---


def _line(out: str, start: str) -> str:
    [line] = [text for text in out.splitlines() if text.startswith(start)]
    return line


def test_the_command_words_each_finding_by_its_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    code, out = _run(tmp_path, capsys)
    assert code == 0
    assert "finding_status=confirmed " in _line(out, "step=lab_app ")
    sql = _line(out, "step=sql_error ")
    assert f"finding_status={SQL_LABEL} " in sql and "confirmed" not in sql
    assert "result=error_based_sql_injection_indicator" in sql
    assert out.count("confirmed") == 1


def _broken() -> dict[str, dict[str, Any]]:
    good = _model()
    header, sql = good.findings
    posing = sql.model_copy(update={"source_adapter": header.source_adapter})
    return {
        "mismatch": {
            "integrity": IntegrityCheck((), (IntegrityProblem("evidence_row_differs", "x"),))
        },
        "incomplete": {"integrity": IntegrityCheck(("ledger_not_verified",), ())},
        "evidence-check-failed": {"evidence_checks": {"evidence-h": True, "evidence-s": False}},
        "evidence-gone": {"evidence": good.evidence[:1]},
        "finding-gone": {"findings": good.findings[:1]},
        "adapter-edited": {
            "findings": (header, posing),
            "integrity": IntegrityCheck((), (IntegrityProblem("finding_row_differs", sql.id),)),
        },
    }


@pytest.mark.parametrize("case", list(_broken()))
def test_the_command_claims_nothing_unless_the_check_passed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case: str,
) -> None:
    _fake_command(monkeypatch, dataclasses.replace(_model(), **_broken()[case]))
    code, out = _run(tmp_path, capsys)
    sql = _line(out, "step=sql_error ")
    assert "result=not_verified outcome=not_verified reason=report_check_failed" in sql
    assert "error_based" not in out and "indicated" not in sql and "confirmed" not in sql
    assert "finding_status=not_verified " in sql or "finding_status=none " in sql
    if case != "evidence-check-failed" and case != "evidence-gone":
        assert code == 1
