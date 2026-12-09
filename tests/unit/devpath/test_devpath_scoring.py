"""PS-08 Slice 1 on the development path: the fixture loads fail-closed before anything runs,
the runner stores scores only in existing finding columns, and the report-level check compares
stored scores with code and the fixture.

Everything is faked: no database and no socket.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from devpath import checks, engagement, runner, step1b, targets
from test_devpath_runner import UntouchableEngine, make_settings, url
from test_devpath_s2_fixes import _fake_command, _model, _run
from test_devpath_sql_checks import Script, decided

from vulnscope.validate import scoring
from vulnscope.validate.context import AssetContext, parse_context
from vulnscope.validate.types import SearchResponse

ROOT = Path(__file__).resolve().parents[3]
PACKAGED = ROOT / "devpath" / "context_fixture.json"
GOOD = (
    b'{"schema_version":1,"version":"t-1","threat":{"E":"P"},'
    b'"security_requirements":{"CR":"H","IR":"M","AR":"L"},'
    b'"modified_base_metrics":{"MAV":"N"},"exposure":"internet","asset_criticality":"high"}'
)


def test_the_fixture_constant_points_at_the_packaged_file() -> None:
    assert Path(step1b.CONTEXT_FIXTURE) == PACKAGED and PACKAGED.is_file()
    assert step1b.load_context(PACKAGED).version.startswith("synthetic-")


def test_load_context_reads_a_good_file(tmp_path: Path) -> None:
    path = tmp_path / "c.json"
    path.write_bytes(GOOD)
    assert step1b.load_context(path) == parse_context(GOOD)


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (None, "context_missing"),
        (b"", "context_malformed"),
        (b"{", "context_malformed"),
        (b'{"schema_version":1,"version":"a","x":1}', "context_unknown_field"),
        (b"x" * 100_000, "context_too_large"),
    ],
)
def test_load_context_fails_closed(tmp_path: Path, content: bytes | None, code: str) -> None:
    path = tmp_path / "c.json"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(engagement.ConfigRefused) as caught:
        step1b.load_context(path)
    assert caught.value.code == code


def test_a_directory_or_unreadable_path_is_a_fixed_refusal(tmp_path: Path) -> None:
    with pytest.raises(engagement.ConfigRefused) as caught:
        step1b.load_context(tmp_path)
    assert caught.value.code in {"context_missing", "context_unreadable"}


@pytest.mark.parametrize("content", [b"", b"{", b'{"schema_version":2,"version":"a"}'])
def test_a_bad_fixture_stops_the_command_before_any_engine_or_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: bytes,
) -> None:
    _fake_command(monkeypatch, _model())

    def untouched(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("used despite a bad context fixture")

    for name in ("get_async_engine", "seed_engagement", "run_check", "run_sql_check"):
        monkeypatch.setattr(step1b, name, untouched)
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    monkeypatch.setattr(step1b, "CONTEXT_FIXTURE", bad)
    out = tmp_path / "out"
    out.mkdir()
    (out / "report.html").write_text("report of an earlier run", encoding="utf-8")
    code, text = _run(out, capsys)
    assert code == 2
    assert text.splitlines()[1].startswith("refused=context_")
    assert not (out / "report.html").exists()
    assert "score" not in text.lower() and "cvss" not in text.lower()


def test_the_command_passes_the_loaded_context_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: dict[str, Any] = {}
    _fake_command(monkeypatch, _model())
    original_sql, original_collect = step1b.run_sql_check, step1b.collect_report

    async def sql(**kwargs: Any) -> Any:
        seen["sql"] = kwargs.get("context")
        return await original_sql(**kwargs)

    async def collect(**kwargs: Any) -> Any:
        seen["collect"] = kwargs.get("context")
        return await original_collect(**kwargs)

    monkeypatch.setattr(step1b, "run_sql_check", sql)
    monkeypatch.setattr(step1b, "collect_report", collect)
    path = tmp_path / "c.json"
    path.write_bytes(GOOD)
    monkeypatch.setattr(step1b, "CONTEXT_FIXTURE", path)
    _run(tmp_path / "o", capsys)
    assert seen["sql"] == seen["collect"] == parse_context(GOOD)


# --- the runner stores scores only in the existing finding columns ---

CTX = parse_context(GOOD)


async def _run_sql(monkeypatch: pytest.MonkeyPatch, **extra: Any) -> Script:
    script = Script(
        (decided(1), SearchResponse(200, False)), (decided(2), SearchResponse(500, True))
    )
    monkeypatch.setattr(runner, "_send_watched", script)
    monkeypatch.setattr(runner, "PostgresChainBackend", lambda engine: object())

    async def record(**kwargs: Any) -> Any:
        script.recorded.append(kwargs)
        return runner.RunOutcome("issue", (kwargs["decision"].ledger_seq,), "f", None)

    monkeypatch.setattr(runner, "_record_issue", record)
    await runner.run_sql_check(
        settings=make_settings(),
        engine=UntouchableEngine(url()),  # type: ignore[arg-type]
        engagement_id="e",
        org_id="o",
        stub=targets.JUICE_SHOP,
        **extra,
    )
    return script


async def test_the_runner_hands_the_scored_fields_to_the_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = await _run_sql(monkeypatch, context=CTX)
    [kwargs] = script.recorded
    assert kwargs["scored"] == scoring.expected_fields(CTX, sql_indicator=True)
    assert kwargs["scored"].cvss.score == 5.5


async def test_without_a_context_the_runner_stays_unscored(monkeypatch: pytest.MonkeyPatch) -> None:
    script = await _run_sql(monkeypatch)
    [kwargs] = script.recorded
    assert kwargs["scored"] == scoring.expected_fields(None, sql_indicator=True)
    assert kwargs["scored"].cvss.version == "unscored"


# --- the score reconciliation ---


def row(adapter: str, fields: scoring.ScoredFields, **changes: Any) -> Any:
    values: dict[str, Any] = {
        "id": "f1",
        "source_adapter": {"name": adapter, "version": "1"},
        "cvss": fields.cvss.model_dump(),
        "priority": fields.priority.model_dump(),
        "severity": fields.severity,
    }
    values.update(changes)
    return SimpleNamespace(**values)


SQL = checks.SQL_CHECK.adapter_name
HEADER = checks.HEADER_CHECK.adapter_name
SCORED = scoring.expected_fields(CTX, sql_indicator=True)
UNSCORED = scoring.expected_fields(None, sql_indicator=True)


def problems(findings: list[Any], context: AssetContext | None) -> list[str]:
    return [p.code for p in runner._score_problems(findings, context)]


@pytest.mark.parametrize(
    ("findings", "context"),
    [
        ([row(SQL, SCORED), row(HEADER, UNSCORED, id="f2")], CTX),
        ([row(SQL, UNSCORED), row(HEADER, UNSCORED, id="f2")], None),
        ([], CTX),
    ],
)
def test_consistent_rows_have_no_score_problem(findings: list[Any], context: Any) -> None:
    assert problems(findings, context) == []


@pytest.mark.parametrize(
    "finding",
    [
        row(SQL, SCORED, cvss={**SCORED.cvss.model_dump(), "score": 9.9}),
        row(SQL, SCORED, cvss={**SCORED.cvss.model_dump(), "snapshot": "other"}),
        row(SQL, SCORED, severity="critical"),
        row(SQL, SCORED, severity=None),
        row(SQL, SCORED, priority={**SCORED.priority.model_dump(), "band": "P1"}),
        row(SQL, UNSCORED),  # a context was given, so a score is expected
        row(HEADER, SCORED),  # headers are never scored
        row("devpath.unknown", SCORED),
        row(SQL, SCORED, cvss=None),
    ],
)
def test_a_row_that_differs_from_code_and_fixture_is_a_problem(finding: Any) -> None:
    assert problems([finding], CTX) == ["finding_score_differs"]


def test_a_scored_row_without_a_context_is_a_problem() -> None:
    assert problems([row(SQL, SCORED)], None) == ["finding_score_differs"]
