"""PS-08 Slice 1: the report shows Base beside contextual, priority apart from CVSS, and shows
no score or priority at all unless the finding's evidence and score fields verify."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest
from test_report_render import HEADINGS, _integrity, _text
from test_report_sql import sql_model

from vulnscope.models.schemas.finding import CvssInfo, Priority
from vulnscope.report.render import render_report, scored_assessment
from vulnscope.validate import scoring
from vulnscope.validate.context import AssetContext

CTX = AssetContext(
    version="t-fixture-1",
    requirements=(("CR", "H"), ("IR", "M"), ("AR", "L")),
    modified=(("MAV", "N"),),
    threat_e="P",
    exposure="internet",
    asset_criticality="high",
)
BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
CONTEXTUAL = BASE + "/E:P/CR:H/IR:M/AR:L/MAV:N"
CANARY = "canary-5d1e7a"


def scored_model(context: AssetContext | None = CTX, **changes: Any) -> Any:
    model = sql_model()
    fields = scoring.expected_fields(CTX, sql_indicator=True)
    finding = model.findings[0].model_copy(
        update={
            "status": "confirmed",
            "severity": fields.severity,
            "cvss": fields.cvss,
            "priority": fields.priority,
        }
    )
    values: dict[str, Any] = {"findings": (finding,), "context": context}
    values.update(changes)
    return dataclasses.replace(model, **values)


def parts(document: str) -> tuple[str, str]:
    text = _text(document)
    summary = text.split(HEADINGS[0], 1)[1].split(HEADINGS[1], 1)[0]
    findings = text.split(HEADINGS[3], 1)[1].split(HEADINGS[4], 1)[0]
    return summary, findings


def edited(model: Any, **update: Any) -> Any:
    """The scored finding with one stored field replaced (a row edited after the run)."""
    finding = model.findings[0].model_copy(update=update)
    return dataclasses.replace(model, findings=(finding,))


def test_a_verified_score_shows_base_beside_contextual() -> None:
    summary, findings = parts(render_report(scored_model()))
    for needle in (
        "Base (CVSS-B)",
        "6.9",
        "Contextual (CVSS-BTE)",
        "5.5",
        BASE,
        CONTEXTUAL,
        "t-fixture-1",
        "medium",
    ):
        assert needle in findings, needle
    assert findings.index("Base (CVSS-B)") < findings.index("Contextual (CVSS-BTE)")
    assert "Patch directive" in summary


def test_context_is_never_presented_as_observed_or_measured() -> None:
    _, findings = parts(render_report(scored_model()))
    lowered = findings.lower()
    assert "offline fixture" in lowered and "judgment" in lowered
    assert "not observed" in lowered and "not measured" in lowered
    assert "worst case" in lowered  # unset E
    assert "assessor" in lowered  # the base vector is assigned, not measured


def test_priority_is_a_separate_block_with_reasons_and_unknown_inputs() -> None:
    _, findings = parts(render_report(scored_model()))
    priority = findings.split("Priority", 1)[1]
    assert "P2" in priority and scoring.POLICY_VERSION in priority
    assert "kev" in priority and "epss" in priority
    assert "no CVE" in priority and "not applicable" in priority
    assert "no live feed" in priority
    assert "offline fixture" in priority
    assert "exploitation was not tested" in priority.lower()


def test_the_directive_follows_the_priority_and_is_not_an_attack_path_claim() -> None:
    summary, _ = parts(render_report(scored_model()))
    assert scoring.directive("P2") in summary
    assert "Top fixes: Not implemented in Step 1." in summary


def test_the_sql_finding_is_never_worded_confirmed() -> None:
    document = render_report(scored_model())
    text = _text(document)
    assert "indicated (likely injectable, exploitation not tested)" in text
    assert "Status</th><td>confirmed" not in document
    assert "confirmed SQL injection" not in text
    assert "confirmed" not in parts(document)[0].lower()


@pytest.mark.parametrize(
    "change",
    [
        {"integrity": _integrity("", ("ledger_not_verified",))},
        {"integrity": _integrity("", (), ("finding_row_differs",))},
        {"evidence_checks": {"ev1text": False}},
        {"context": None},
        {"context": dataclasses.replace(CTX, version="t-other")},
        {"context": dataclasses.replace(CTX, threat_e="U")},
    ],
    ids=["unverified", "mismatch", "evidence-check", "no-context", "other-version", "other-E"],
)
def test_no_score_or_priority_is_shown_when_it_cannot_be_verified(change: dict[str, Any]) -> None:
    document = render_report(scored_model(**change))
    summary, findings = parts(document)
    for needle in ("5.5", "6.9", CONTEXTUAL, "Base (CVSS-B)", "P2", "Patch directive", "t-fixture"):
        assert needle not in summary + findings, needle
    assert "not shown" in findings
    assert "medium" not in findings.split("Severity", 1)[1].split("CWE", 1)[0].lower()


@pytest.mark.parametrize(
    "update",
    [
        lambda m: {"cvss": m.findings[0].cvss.model_copy(update={"score": 9.9})},
        lambda m: {"cvss": m.findings[0].cvss.model_copy(update={"vector": BASE + "/E:U"})},
        lambda m: {"cvss": m.findings[0].cvss.model_copy(update={"snapshot": CANARY})},
        lambda m: {"cvss": m.findings[0].cvss.model_copy(update={"source": CANARY})},
        lambda m: {"severity": "critical"},
        lambda m: {"priority": m.findings[0].priority.model_copy(update={"band": "P1"})},
        lambda m: {"priority": m.findings[0].priority.model_copy(update={"reasons": [CANARY]})},
        lambda m: {
            "priority": m.findings[0].priority.model_copy(update={"unknown_inputs": [CANARY]})
        },
    ],
)
def test_an_edited_score_row_is_hidden_not_shown(update: Any) -> None:
    model = scored_model()
    document = render_report(edited(model, **update(model)))
    summary, findings = parts(document)
    assert CANARY not in document
    for needle in ("9.9", "Patch directive", "Base (CVSS-B)", CONTEXTUAL):
        assert needle not in summary + findings
    assert "not shown" in findings


def test_a_score_on_the_header_finding_adapter_is_not_shown() -> None:
    model = scored_model()
    other = model.findings[0].source_adapter.model_copy(update={"name": "devpath.security_headers"})
    document = render_report(
        dataclasses.replace(
            model,
            findings=(model.findings[0].model_copy(update={"source_adapter": other}),),
            evidence=(model.evidence[0].model_copy(update={"adapter": other}),),
        )
    )
    assert "Base (CVSS-B)" not in document and "Patch directive" not in document


def test_an_unscored_finding_still_says_so() -> None:
    document = render_report(sql_model(context=CTX))
    _, findings = parts(document)
    assert "not scored" in findings and "not assessed" in findings
    assert "Base (CVSS-B)" not in findings and "Patch directive" not in document


def test_scored_assessment_is_none_unless_everything_verifies() -> None:
    model = scored_model()
    finding_id = model.findings[0].id
    got = scored_assessment(model, finding_id)
    assert got is not None and (got.base_score, got.score) == (6.9, 5.5)
    assert scored_assessment(model, "other") is None
    assert scored_assessment(dataclasses.replace(model, context=None), finding_id) is None
    bad = dataclasses.replace(model, integrity=_integrity("", ("ledger_not_verified",)))
    assert scored_assessment(bad, finding_id) is None


def test_the_stub_report_has_no_score_text() -> None:
    from test_report_render import make_model

    document = render_report(make_model())
    assert "Base (CVSS-B)" not in document and "Patch directive" not in document


def test_the_unscored_placeholder_is_unchanged_in_shape() -> None:
    fields = scoring.expected_fields(None, sql_indicator=True)
    assert fields.cvss == CvssInfo(
        version="unscored", score=None, vector="", source="none", snapshot="none"
    )
    assert isinstance(fields.priority, Priority) and fields.severity is None


@pytest.mark.parametrize(
    "phrase",
    [
        "Scoring is preliminary",
        "operator or our judgment",
        "offline fixture, no live threat intelligence",
        "unset E is scored as worst case",
        "reconciliation checks scores against code and the fixture, not the ledger",
        "no PyPI provenance attestation",
        "not compared with the GitHub tag",
        "identical to the sdist and to the wheel RECORD",
        "No Base+Threat+Environmental example was obtained verbatim",
        "no comparison with the FIRST web calculator",
    ],
)
def test_the_lab_limits_state_the_scoring_limits(phrase: str) -> None:
    limits = _text(render_report(scored_model())).split("Limits of this assessment", 1)[1]
    assert phrase in limits


def test_the_lab_limits_no_longer_say_cvss_is_not_compared() -> None:
    limits = _text(render_report(scored_model())).split("Limits of this assessment", 1)[1]
    assert "severity, CVSS, priority, asset id" not in limits
    assert "Findings are unscored" in limits  # header findings still are
    assert "header findings stay unscored" in limits.lower() or "header" in limits.lower()
