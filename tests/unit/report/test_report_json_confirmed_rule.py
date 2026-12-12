"""The "never confirmed" rule for SQL and exposed-files findings (ADR-0020), fail-closed:
the label field must equal the fixed label exactly, and no field named status, label or
status_label anywhere inside such a finding may equal "confirmed". Free text may say the word."""

from __future__ import annotations

import json
from typing import Any

import pytest
from test_report_exposed import exposed_model
from test_report_json import sql_confirmed
from test_report_scoring import scored_model

from vulnscope.report.json_report import build_report_json, check_report_json
from vulnscope.report.labels import EXPOSED_INDICATED_LABEL, SQL_INDICATED_LABEL
from vulnscope.report.render import render_report

CASES = {
    "sql": (sql_confirmed, SQL_INDICATED_LABEL),
    "scored": (scored_model, SQL_INDICATED_LABEL),
    "exposed": (exposed_model, EXPOSED_INDICATED_LABEL),
}


def _mutate(model: Any, change: Any) -> str:
    data = json.loads(build_report_json(model))
    change(data)
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_honest_label_is_the_fixed_label(name: str) -> None:
    build, fixed = CASES[name]
    assert json.loads(build_report_json(build()))["findings"][0]["status_label"] == fixed


@pytest.mark.parametrize("name", sorted(CASES))
@pytest.mark.parametrize("forged", ["confirmed", "Confirmed", " confirmed ", "CONFIRMED"])
def test_a_label_forged_to_confirmed_fails(name: str, forged: str) -> None:
    model = CASES[name][0]()
    text = _mutate(model, lambda d: d["findings"][0].__setitem__("status_label", forged))
    assert "confirmed_label" in check_report_json(model, text, render_report(model))


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_label_that_is_not_the_fixed_label_fails(name: str) -> None:
    model = CASES[name][0]()
    text = _mutate(
        model, lambda d: d["findings"][0].__setitem__("status_label", "indicated, probably")
    )
    assert "confirmed_label" in check_report_json(model, text, render_report(model))


@pytest.mark.parametrize("name", sorted(CASES))
@pytest.mark.parametrize("key", ["status", "label", "status_label", "Status"])
def test_a_raw_status_field_leaking_confirmed_fails(name: str, key: str) -> None:
    model = CASES[name][0]()
    text = _mutate(model, lambda d: d["findings"][0].__setitem__(key, "confirmed"))
    assert "confirmed_field" in check_report_json(model, text, render_report(model))


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_nested_status_field_leaking_confirmed_fails(name: str) -> None:
    model = CASES[name][0]()
    text = _mutate(
        model, lambda d: d["findings"][0].__setitem__("extra", [{"status": "confirmed"}])
    )
    assert "confirmed_field" in check_report_json(model, text, render_report(model))


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_hostile_title_containing_confirmed_passes(name: str) -> None:
    model = CASES[name][0]()
    finding = model.findings[0].model_copy(update={"title": "SQLi confirmed, really confirmed"})
    model = model.__class__(**{**model.__dict__, "findings": (finding, *model.findings[1:])})
    text = build_report_json(model)
    assert "SQLi confirmed" in text
    assert check_report_json(model, text, render_report(model)) == ()
