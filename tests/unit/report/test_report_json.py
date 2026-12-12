"""The JSON report is a closed-whitelist rendering of the same ReportModel as the HTML report.

Same labels and limits, deterministic bytes, nothing the HTML hides.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest
from test_report_assets import HOSTILE as ASSET_HOSTILE
from test_report_assets import _inv, _row
from test_report_exposed import exposed_model
from test_report_render import make_model
from test_report_scoring import BASE, CONTEXTUAL, scored_model
from test_report_sql import sql_model

from vulnscope.assets.model import SimulatedOwnership
from vulnscope.models.schemas.finding import FindingView
from vulnscope.report import json_report, labels
from vulnscope.report.assets_section import ASSET_LIMITS, render_assets_document
from vulnscope.report.json_report import (
    SCHEMA_VERSION,
    build_assets_json,
    build_report_json,
)
from vulnscope.report.render import LABEL, render_report

SQL_LABEL = labels.SQL_INDICATED_LABEL
EXPOSED_LABEL = labels.EXPOSED_INDICATED_LABEL


def load(model: Any) -> dict[str, Any]:
    data = json.loads(build_report_json(model))
    assert isinstance(data, dict)
    return data


def sql_confirmed() -> Any:
    return with_status(sql_model(), "confirmed")


def with_status(model: Any, status: str) -> Any:
    finding = model.findings[0].model_copy(update={"status": status})
    return dataclasses.replace(model, findings=(finding,))


# --- shape, schema_version, determinism ---


def test_schema_version_is_a_documented_integer() -> None:
    assert SCHEMA_VERSION == 1
    data = load(make_model())
    assert data["schema_version"] == SCHEMA_VERSION
    assert isinstance(data["schema_version"], int) and not isinstance(data["schema_version"], bool)
    assert data["label"] == LABEL


def test_same_model_gives_identical_bytes_with_a_trailing_newline() -> None:
    for model in (make_model(), sql_model(), scored_model(), exposed_model()):
        first, second = build_report_json(model), build_report_json(model)
        assert first == second
        assert first.endswith("\n") and not first.endswith("\n\n")
        assert first.isascii()
        assert "\r" not in first


def test_keys_are_sorted_at_every_level() -> None:
    def walk(value: Any) -> None:
        if isinstance(value, dict):
            assert list(value) == sorted(value)
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(load(scored_model()))
    walk(load(exposed_model()))


def test_a_rebuilt_equal_model_gives_the_same_bytes() -> None:
    assert build_report_json(sql_model()) == build_report_json(sql_model())


def test_the_ledger_verification_result_is_carried_as_in_the_html() -> None:
    model = make_model()
    data = load(model)
    assert data["ledger_verification"] == {
        "result": model.verify.result,
        "records": model.verify.records,
        "first_bad_seq": None,
        "checkpoint_seq": None,
    }
    assert data["integrity"]["status"] == "ok"


# --- labels by adapter name ---


def test_sql_finding_is_indicated_and_never_confirmed() -> None:
    data = load(sql_confirmed())
    shown = data["findings"][0]["status_label"]
    assert shown == SQL_LABEL
    assert "confirmed" not in json.dumps(data["findings"]).lower().replace(
        "exploitation not tested", ""
    )


def test_exposed_finding_is_indicated_and_never_confirmed() -> None:
    data = load(exposed_model())
    assert data["findings"][0]["status_label"] == EXPOSED_LABEL
    assert "confirmed" not in json.dumps(data["findings"]).lower()


def test_header_adapter_keeps_confirmed_and_unknown_adapter_is_not_verified() -> None:
    header = make_model()
    header = dataclasses.replace(
        header,
        findings=(
            header.findings[0].model_copy(
                update={
                    "status": "confirmed",
                    "source_adapter": header.findings[0].source_adapter.model_copy(
                        update={"name": labels.HEADER_ADAPTER}
                    ),
                }
            ),
        ),
        evidence=(
            header.evidence[0].model_copy(
                update={
                    "adapter": header.findings[0].source_adapter.model_copy(
                        update={"name": labels.HEADER_ADAPTER}
                    )
                }
            ),
        ),
    )
    assert load(header)["findings"][0]["status_label"] == "confirmed"
    other = with_status(make_model(), "confirmed")
    assert load(other)["findings"][0]["status_label"] == labels.NOT_VERIFIED_LABEL


def test_the_label_follows_the_html_label_for_each_adapter() -> None:
    for model in (sql_confirmed(), exposed_model(), scored_model()):
        shown = load(model)["findings"][0]["status_label"]
        assert shown in render_report(model)


def test_an_unverified_sql_finding_is_not_labelled_as_an_indicator() -> None:
    model = sql_confirmed()
    broken = dataclasses.replace(model, evidence_checks={model.evidence[0].id: False})
    shown = load(broken)["findings"][0]["status_label"]
    assert shown == labels.NOT_VERIFIED_LABEL
    assert shown != SQL_LABEL


def test_the_raw_stored_status_is_not_a_json_field() -> None:
    finding = load(sql_confirmed())["findings"][0]
    assert "status" not in finding


# --- scores only when verified ---


def test_a_verified_score_shows_base_and_contextual_together() -> None:
    score = load(scored_model())["findings"][0]["score"]
    assert score["state"] == "verified"
    assert score["base"]["vector"] == BASE
    assert score["contextual"]["vector"] == CONTEXTUAL
    assert score["base"]["score"] == 6.9 and score["contextual"]["score"] == 5.5
    assert score["contextual"]["nomenclature"] == "CVSS-BTE"
    assert "judgment" in score["note"].lower()
    assert score["priority"]["band"]


def test_an_unverified_score_shows_no_number_vector_or_priority() -> None:
    model = scored_model()
    for broken in (
        dataclasses.replace(model, context=None),
        dataclasses.replace(model, evidence_checks={model.evidence[0].id: False}),
        dataclasses.replace(
            model, findings=(model.findings[0].model_copy(update={"severity": "critical"}),)
        ),
    ):
        finding = load(broken)["findings"][0]
        assert finding["score"]["state"] == "not_shown"
        text = json.dumps(finding)
        assert "6.9" not in text and "5.5" not in text and BASE not in text
        assert finding["severity"] == "not shown"


def test_an_unscored_finding_has_null_score_and_the_unscored_band() -> None:
    score = load(make_model())["findings"][0]["score"]
    assert score["state"] == "unscored"
    assert score["score"] is None and score["priority"]["band"] == "unscored"


def test_directives_exist_only_for_a_verified_score() -> None:
    assert load(scored_model())["patch_directives"]
    assert load(sql_model())["patch_directives"] == []


# --- check lines, limits and wording ---


def test_limits_are_the_same_text_as_the_html_limits() -> None:
    from vulnscope.report.render import _limits_for

    for model in (make_model(), sql_model(), exposed_model()):
        assert load(model)["limits"] == list(_limits_for(model))
    assert "Findings are unscored." in load(make_model())["limits"]


def test_the_sql_summary_states_exploitation_not_tested_or_no_safety_claim() -> None:
    check = load(sql_model())["check"]
    assert check["sql_error"]["result"] == "indicator"
    assert "exploitation" in check["sql_error"]["summary"].lower()
    none = load(dataclasses.replace(sql_model(), sql_result="not_run"))["check"]["sql_error"]
    assert "does not show that the application is safe" in none["summary"]


def test_an_exposed_run_lists_per_path_codes_and_the_limits_sentence() -> None:
    check = load(exposed_model())["check"]
    assert check["run"] == "exposed_files"
    assert check["sql_error"] is None
    assert check["exposed_files"]["result"] == "indicator"
    assert check["exposed_files"]["paths"]
    assert "contents not retrieved" in check["exposed_files"]["limits"].lower()


def test_an_unverified_exposed_run_lists_no_paths() -> None:
    model = exposed_model()
    broken = dataclasses.replace(model, evidence_checks={model.evidence[0].id: False})
    check = load(broken)["check"]["exposed_files"]
    assert check["paths"] == []
    assert "nothing is claimed" in check["summary"]


def test_a_model_the_html_refuses_is_refused_by_the_json_builder_too() -> None:
    with pytest.raises(ValueError):
        build_report_json(dataclasses.replace(make_model(), label="other"))
    with pytest.raises(ValueError):
        build_report_json(dataclasses.replace(sql_model(), sql_result="made-up"))


# --- inventory in the report model ---


def test_inventory_is_carried_with_simulated_and_imported_wording() -> None:
    model = dataclasses.replace(
        make_model(),
        inventory=_inv(_row(ownership=SimulatedOwnership("a.test", "simulated-matched"))),
    )
    inventory = load(model)["inventory"]
    row = inventory["assets"][0]
    assert row["provenance"] == "imported"
    assert row["provenance_note"] == "imported, not validated"
    assert row["ownership"] == {
        "status": "simulated-matched",
        "simulated": True,
        "note": "SIMULATED, proves nothing",
    }
    assert inventory["limits"] == list(ASSET_LIMITS)
    assert load(make_model())["inventory"] is None


def test_not_run_ownership_is_null() -> None:
    inv = _inv(_row(ownership=None))
    assert json.loads(build_assets_json(inv))["inventory"]["assets"][0]["ownership"] is None


# --- hostile strings ---

HOSTILE = (
    "\"'><script>alert(1)</script>&amp;\x00\x07\x1b[31m\u202e\u2066 line\nbreak \\ back\ud800"
    + "x" * 5000
)


def test_hostile_strings_stay_plain_json_strings() -> None:
    t = HOSTILE
    model = make_model(t)
    text = build_report_json(model)
    data = json.loads(text)  # parses
    assert text.isascii()
    for raw in ("<", ">", "&", "\x00", "\x1b", "\u202e"):
        assert raw not in text
    assert "\u202e" not in data["findings"][0]["title"]
    assert "\u2066" not in data["findings"][0]["title"]
    # capped like the HTML (4096 chars plus the marker)
    assert len(data["findings"][0]["title"]) <= 4096 + len(" [truncated]") + len("title ")
    assert "</script>" not in text


def test_hostile_strings_in_the_inventory_and_script_tag_are_inert() -> None:
    model = dataclasses.replace(make_model(), inventory=_inv(_row(host=ASSET_HOSTILE)))
    text = build_report_json(model)
    assert "<script" not in text and "<img" not in text
    assert json.loads(text)["inventory"]["assets"][0]["host"].startswith("\"'>")


def test_no_unsafe_character_survives_in_any_decoded_string() -> None:
    import unicodedata

    def strings(value: Any) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, dict):
            return [s for k, v in value.items() for s in (*strings(k), *strings(v))]
        if isinstance(value, list):
            return [s for v in value for s in strings(v)]
        return []

    data = load(make_model(HOSTILE))
    for text in strings(data):
        for ch in text:
            if ch not in "\n\t":
                assert unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}


def test_oversize_input_fails_closed() -> None:
    base = make_model()
    many = tuple(base.decisions[0] for _ in range(201))
    with pytest.raises(ValueError):
        build_report_json(dataclasses.replace(base, decisions=many))


# --- closed whitelist: forbidden content and unknown fields never leak ---

CANARY = "canary-7e41f0a2"


def test_a_new_model_field_is_not_dumped_by_accident() -> None:
    @dataclasses.dataclass(frozen=True)
    class Extended(type(make_model())):  # type: ignore[misc]
        secret_new_field: str = CANARY

    base = make_model()
    values = {f.name: getattr(base, f.name) for f in dataclasses.fields(base)}
    extended = Extended(**values, secret_new_field=CANARY)
    assert CANARY not in build_report_json(extended)
    assert build_report_json(extended) == build_report_json(base)


def test_a_new_finding_and_evidence_field_is_not_dumped_by_accident() -> None:
    model = make_model()

    class RichFinding(FindingView):
        leaked: str = CANARY

    finding = RichFinding(**model.findings[0].model_dump(), leaked=CANARY)
    rich = dataclasses.replace(model, findings=(finding,))
    assert CANARY not in build_report_json(rich)


def test_the_set_of_top_level_keys_is_closed() -> None:
    assert set(load(scored_model())) == set(json_report.TOP_LEVEL_KEYS)
    assert set(load(exposed_model())) == set(json_report.TOP_LEVEL_KEYS)


def test_no_body_header_value_length_or_env_marker_is_present() -> None:
    text = build_report_json(scored_model())
    for forbidden in (
        "content-length",
        "set-cookie",
        "authorization:",
        "body_sha256",
        "response_body",
        "VULNSCOPE_DATABASE_URL",
        "postgresql",
        "password",
    ):
        assert forbidden not in text.lower()


def test_the_json_is_not_a_second_source_of_the_stored_excerpt_when_it_mismatches() -> None:
    model = sql_model()
    broken = dataclasses.replace(model, evidence_checks={model.evidence[0].id: False})
    item = load(broken)["evidence"][0]
    assert item["cross_check"] == "MISMATCH"
    assert item["redacted_excerpt"] is None


# --- assets-only document ---


def test_assets_json_carries_label_limits_and_schema_version() -> None:
    inv = _inv(_row(label="denied"), _row(host="x.corp.test", label="excluded"))
    data = json.loads(build_assets_json(inv))
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["kind"] == "vulnscope.assets"
    assert [a["label"] for a in data["inventory"]["assets"]] == ["denied", "excluded"]
    assert data["inventory"]["limits"] == list(ASSET_LIMITS)
    assert data["label"] in render_assets_document(inv)
    assert build_assets_json(inv) == build_assets_json(inv)
    assert build_assets_json(inv).endswith("\n")


def test_assets_json_challenge_and_sources_match_the_html() -> None:
    inv = _inv()
    data = json.loads(build_assets_json(inv))["inventory"]
    assert data["ownership_challenge"] == inv.ownership_challenge
    assert data["sources"][0]["sha256"] == inv.sources[0].sha256
    assert data["ledger_note"] == inv.ledger_note
