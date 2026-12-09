"""PS-08 Slice 1: contextual CVSS v4.0 scoring (ADR-0015). Pure, offline, no I/O."""

from __future__ import annotations

import pytest
from cvss import CVSS4

from vulnscope.models.schemas.finding import UNSCORED_UNKNOWN_INPUTS, FindingView
from vulnscope.validate import scoring
from vulnscope.validate.context import AssetContext, parse_context

# Quoted from https://www.first.org/cvss/v4.0/examples. Expected values must not be altered.
GOLDEN = [
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 5.2),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", 8.3),
    (
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N"
        "/CR:H/IR:L/AR:L/MAV:N/MAC:H/MVC:H/MVI:L/MVA:L",
        8.1,
    ),
    ("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 4.6),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 6.9),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N", 5.9),
]
BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"


def ctx(**fields: object) -> AssetContext:
    values: dict[str, object] = {"version": "t-1"}
    values.update(fields)
    return AssetContext(**values)  # type: ignore[arg-type]


FULL = ctx(
    requirements=(("CR", "H"), ("IR", "M"), ("AR", "L")),
    modified=(("MAV", "N"),),
    threat_e="P",
    exposure="internet",
    asset_criticality="high",
)


@pytest.mark.parametrize(("vector", "expected"), GOLDEN)
def test_the_library_reproduces_the_first_examples(vector: str, expected: float) -> None:
    assert CVSS4(vector).base_score == expected
    assert scoring.score_vector(vector)[0] == expected


def test_the_base_vector_is_the_approved_static_one() -> None:
    assert scoring.BASE_VECTOR == BASE


def test_base_score_of_the_static_vector() -> None:
    assessment = scoring.assess(ctx())
    assert (assessment.base_score, assessment.base_severity) == (6.9, "medium")
    assert assessment.base_vector == BASE


@pytest.mark.parametrize(
    ("fields", "name", "tail"),
    [
        ({}, "CVSS-B", ""),
        ({"threat_e": "P"}, "CVSS-BT", "/E:P"),
        ({"requirements": (("CR", "H"),)}, "CVSS-BE", "/CR:H"),
        ({"modified": (("MAV", "N"),)}, "CVSS-BE", "/MAV:N"),
        (
            {"threat_e": "U", "requirements": (("AR", "L"),), "modified": (("MAV", "N"),)},
            "CVSS-BTE",
            "/E:U/AR:L/MAV:N",
        ),
    ],
)
def test_nomenclature_names_the_metrics_actually_set(
    fields: dict[str, object], name: str, tail: str
) -> None:
    assessment = scoring.assess(ctx(**fields))
    assert assessment.nomenclature == name
    assert assessment.vector == BASE + tail
    assert CVSS4(assessment.vector).clean_vector() == assessment.vector


def test_the_fixture_scores_and_shows_base_beside_contextual() -> None:
    assessment = scoring.assess(FULL)
    assert assessment.nomenclature == "CVSS-BTE"
    assert (assessment.base_score, assessment.score) == (6.9, 5.5)
    assert (assessment.severity, assessment.snapshot) == ("medium", "t-1")
    assert assessment.vector == BASE + "/E:P/CR:H/IR:M/AR:L/MAV:N"


def test_unset_e_is_scored_as_worst_case() -> None:
    worst = CVSS4(BASE + "/E:A").base_score
    assert scoring.assess(ctx()).score == worst
    assert scoring.assess(ctx(threat_e="U")).score < worst


def test_assessment_is_deterministic() -> None:
    assert scoring.assess(FULL) == scoring.assess(FULL)


def test_stored_fields_use_the_existing_finding_contract() -> None:
    fields = scoring.expected_fields(FULL, sql_indicator=True)
    assert (fields.cvss.version, fields.cvss.score, fields.cvss.snapshot) == ("4.0", 5.5, "t-1")
    assert fields.cvss.vector == BASE + "/E:P/CR:H/IR:M/AR:L/MAV:N"
    assert fields.cvss.source == scoring.SOURCE
    assert fields.severity == "medium"
    assert (fields.priority.band, fields.priority.policy_version) == ("P2", scoring.POLICY_VERSION)
    assert fields.priority.unknown_inputs == ["kev", "epss"]
    # A FindingView accepts the scored values (no schema change).
    FindingView.model_validate(
        {
            "id": "f",
            "schema_version": 1,
            "org_id": "o",
            "engagement_id": "e",
            "asset_id": "a",
            "title": "t",
            "status": "confirmed",
            "severity": fields.severity,
            "cvss": fields.cvss.model_dump(),
            "priority": fields.priority.model_dump(),
            "source_adapter": {"name": "n", "version": "1"},
            "first_seen": "2026-01-01T00:00:00+00:00",
            "last_seen": "2026-01-01T00:00:00+00:00",
        }
    )


@pytest.mark.parametrize("context", [None, FULL])
def test_anything_but_a_sql_indicator_with_context_stays_unscored(
    context: AssetContext | None,
) -> None:
    fields = scoring.expected_fields(context, sql_indicator=False)
    assert fields == scoring.expected_fields(None, sql_indicator=True)
    assert (fields.cvss.version, fields.cvss.score, fields.severity) == ("unscored", None, None)
    assert fields.priority.band == "unscored"
    assert tuple(fields.priority.unknown_inputs) == UNSCORED_UNKNOWN_INPUTS


@pytest.mark.parametrize(
    ("severity", "context", "band"),
    [
        ("critical", ctx(), "P1"),
        ("high", ctx(), "P2"),
        ("medium", ctx(), "P3"),
        ("low", ctx(), "P4"),
        ("none", ctx(), "P4"),
        ("medium", ctx(exposure="internet", asset_criticality="high"), "P2"),
        ("critical", ctx(exposure="internet", asset_criticality="high"), "P1"),
        ("medium", ctx(exposure="internet", asset_criticality="medium"), "P3"),
        ("medium", ctx(exposure="internal", asset_criticality="high"), "P3"),
        ("low", ctx(exposure="internet", asset_criticality="high"), "P3"),
    ],
)
def test_priority_rules_are_fixed(severity: str, context: AssetContext, band: str) -> None:
    got, reasons = scoring.prioritise(severity, context)
    assert got == band
    assert reasons and all(isinstance(r, str) for r in reasons)


def test_priority_reasons_say_context_is_judgment_not_observation() -> None:
    _, reasons = scoring.prioritise("medium", FULL)
    text = " ".join(reasons).lower()
    assert "offline fixture" in text and "judgment" in text
    assert "not observed" in text or "not measured" in text
    assert "exploitation was not tested" in text
    assert "observed that" not in text and "measured exposure" not in text


def test_unknown_inputs_name_everything_the_fixture_does_not_give() -> None:
    assert scoring.assess(FULL).unknown_inputs == ("kev", "epss")
    bare = scoring.assess(ctx()).unknown_inputs
    assert bare[:2] == ("kev", "epss")
    for name in (
        "asset_criticality",
        "exposure",
        "exploit_maturity",
        "security_requirement_CR",
        "security_requirement_IR",
        "security_requirement_AR",
        "modified_base_metrics",
    ):
        assert name in bare
    partial = scoring.assess(ctx(exposure="internal")).unknown_inputs
    assert "exposure" not in partial and "asset_criticality" in partial


def test_kev_and_epss_are_explained_as_unavailable() -> None:
    assert "no CVE" in scoring.KEV_EPSS_NOTE and "not applicable" in scoring.KEV_EPSS_NOTE
    assert "no live feed" in scoring.KEV_EPSS_NOTE


@pytest.mark.parametrize("band", ["P1", "P2", "P3", "P4"])
def test_the_directive_is_fixed_text_per_band(band: str) -> None:
    text = scoring.directive(band)
    assert band in text and "parameterised" in text
    assert "confirmed" not in text.lower()


def test_an_unknown_band_has_no_directive() -> None:
    with pytest.raises(ValueError):
        scoring.directive("unscored")


def test_a_fixture_from_json_scores_the_same() -> None:
    parsed = parse_context(
        b'{"schema_version":1,"version":"t-1","threat":{"E":"P"},'
        b'"security_requirements":{"CR":"H","IR":"M","AR":"L"},'
        b'"modified_base_metrics":{"MAV":"N"},"exposure":"internet","asset_criticality":"high"}'
    )
    assert scoring.assess(parsed) == scoring.assess(FULL)


@pytest.mark.parametrize("band", ["P1", "P2", "P3", "P4"])
def test_the_directive_states_the_observation_and_not_the_cause_as_fact(band: str) -> None:
    text = scoring.directive(band)
    assert "SQL error indicator was observed" in text
    assert "likely" in text and "unproven" in text and "exploitation was not tested" in text
    assert "replace SQL built from user input" not in text
