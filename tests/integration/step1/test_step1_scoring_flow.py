"""PS-08 Slice 1 end to end against a disposable task database and a fake lab app that THIS
test process binds on 127.0.0.1:3000. The score lives only in existing finding columns; the
ledger gains no kind and no payload field."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest
from lab_fake import FakeLabApp
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from test_step1_sql_flow import Case, _canary, _command, hostile, routes

from vulnscope.config import Settings
from vulnscope.models.finding import Finding
from vulnscope.report.render import render_report, scored_assessment
from vulnscope.validate import scoring
from vulnscope.validate.context import parse_context

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("body_data")]

GOOD = (
    b'{"schema_version":1,"version":"t-it-1","threat":{"E":"P"},'
    b'"security_requirements":{"CR":"H","IR":"M","AR":"L"},'
    b'"modified_base_metrics":{"MAV":"N"},"exposure":"internet","asset_criticality":"high"}'
)
CTX = parse_context(GOOD)


@pytest.fixture
async def case(settings: Settings, engine: AsyncEngine) -> Case:
    from devpath import targets

    seeded = await importlib.import_module("devpath.engagement").seed_engagement(
        settings=settings, engine=engine, target=targets.JUICE_SHOP
    )
    return Case(settings, engine, seeded)


async def scored_run(case: Case) -> Any:
    with FakeLabApp(routes(*hostile(_canary()))):
        result = await case.run(context=CTX)
    assert result.outcome == "issue"
    return result


async def report(case: Case, context: Any) -> Any:
    runner = importlib.import_module("devpath.runner")
    return await runner.collect_report(
        outcome="issue", target_kind="lab_app", sql_result="indicator", context=context, **case.ids
    )


async def test_the_score_is_stored_in_existing_columns_only(case: Case) -> None:
    await scored_run(case)
    [finding] = await case.rows(Finding)
    expected = scoring.expected_fields(CTX, sql_indicator=True)
    assert finding.status == "confirmed"  # the stored status is unchanged
    assert finding.cvss == expected.cvss.model_dump()
    assert finding.cvss["snapshot"] == "t-it-1" and finding.cvss["score"] == 5.5
    assert finding.priority == expected.priority.model_dump()
    assert finding.severity == "medium"
    assert await case.kinds() == [
        "engagement.created",
        "policy.decision",
        "policy.decision",
        "finding.transition",
        "evidence",
        "finding.transition",
    ]
    ledger = "".join(repr(e.payload) for e in await case.entries())
    for needle in ("CVSS:4.0", "5.5", "t-it-1", "severity", "priority"):
        assert needle not in ledger


async def test_the_report_shows_the_verified_score(case: Case) -> None:
    result = await scored_run(case)
    model = await report(case, CTX)
    assert model.integrity.status == "ok"
    assessment = scored_assessment(model, result.finding_id)
    assert assessment is not None and (assessment.base_score, assessment.score) == (6.9, 5.5)
    document = render_report(model)
    assert "Base (CVSS-B)" in document and "Contextual (CVSS-BTE)" in document
    assert "Patch directive" in document


async def test_an_edited_score_is_a_mismatch_and_is_not_shown(case: Case) -> None:
    await scored_run(case)
    async with AsyncSession(case.engine) as session, session.begin():
        [row] = (await session.execute(_select(Finding, case))).scalars().all()
        row.cvss = {**row.cvss, "score": 9.9}
    model = await report(case, CTX)
    assert model.integrity.status == "mismatch"
    assert "finding_score_differs" in {p.code for p in model.integrity.problems}
    document = render_report(model)
    assert "9.9" not in document and "Base (CVSS-B)" not in document


async def test_a_scored_row_cannot_be_verified_without_the_fixture(case: Case) -> None:
    await scored_run(case)
    model = await report(case, None)
    assert model.integrity.status == "mismatch"
    assert "Base (CVSS-B)" not in render_report(model)


async def test_without_a_context_the_run_is_unscored_as_before(case: Case) -> None:
    with FakeLabApp(routes(*hostile(_canary()))):
        await case.run()
    [finding] = await case.rows(Finding)
    assert (finding.severity, finding.cvss["score"], finding.cvss["version"]) == (
        None,
        None,
        "unscored",
    )
    assert (await report(case, None)).integrity.status == "ok"


def _select(model: Any, case: Case) -> Any:
    from sqlalchemy import select

    return select(model).where(model.engagement_id == case.engagement_id)


# --- the command (sync tests: it owns its event loop) ---


def test_the_command_shows_the_score_from_the_fixture(
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = importlib.import_module("devpath.step1b")
    fixture = tmp_path / "c.json"
    fixture.write_bytes(GOOD)
    monkeypatch.setattr(command, "CONTEXT_FIXTURE", fixture)
    out = tmp_path / "out"
    with FakeLabApp(routes(*hostile(_canary()))):
        code, text, document = _command(out, capsys)
    assert code == 0
    assert "step=score nomenclature=CVSS-BTE base=6.9 contextual=5.5" in text
    assert "priority=P2" in text and "context_version=t-it-1" in text
    assert "basis=offline_fixture_judgment" in text
    assert "report_check=ok report_problems=0" in text
    assert "Base (CVSS-B)" in document and "Patch directive" in document
    assert "Status</th><td>confirmed" not in document


def test_the_packaged_fixture_runs_the_command(
    settings: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with FakeLabApp(routes(*hostile(_canary()))):
        code, text, document = _command(tmp_path, capsys)
    assert code == 0 and "step=score " in text and "Base (CVSS-B)" in document


def test_a_bad_fixture_stops_the_command_with_a_fixed_code(
    settings: Settings,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = importlib.import_module("devpath.step1b")
    fixture = tmp_path / "c.json"
    fixture.write_text(json.dumps({"schema_version": 1, "version": "v", "extra": 1}))
    monkeypatch.setattr(command, "CONTEXT_FIXTURE", fixture)
    with FakeLabApp(routes(*hostile(_canary()))) as app:
        code = command.main(["--out", str(tmp_path / "o")])
    out = capsys.readouterr().out
    assert code == 2 and "refused=context_unknown_field" in out
    assert app.requests == [] and not (tmp_path / "o" / "report.html").exists()
    assert "step=score" not in out
