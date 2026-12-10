"""A report model that carries both the verified scored SQL finding (contextual CVSS) and the
asset inventory shows both sections, with both sets of limits and the labelling rules intact."""

from __future__ import annotations

import dataclasses

from test_report_assets import HOSTILE, _inv, _row
from test_report_render import ALLOWED_TAGS, HEADINGS, Shape, _text
from test_report_scoring import BASE, CONTEXTUAL, scored_model

from vulnscope.assets.model import SimulatedOwnership
from vulnscope.report.assets_section import ASSET_LIMITS
from vulnscope.report.model import ReportModel
from vulnscope.report.render import render_report

SQL_LABEL = "indicated (likely injectable, exploitation not tested)"


def _both() -> ReportModel:
    model = scored_model()
    row = _row(host=HOSTILE, ownership=SimulatedOwnership(HOSTILE, "simulated-matched"))
    return dataclasses.replace(model, inventory=_inv(_row(), row))


def test_the_model_validates_with_both_fields_set() -> None:
    model = _both()
    assert model.context is not None and model.inventory is not None
    assert len(model.inventory.assets) == 2
    assert model.findings[0].cvss is not None
    assert render_report(model)


def test_scores_and_inventory_sections_are_both_present() -> None:
    text = _text(render_report(_both()))
    findings = text.split(HEADINGS[3], 1)[1].split(HEADINGS[4], 1)[0]
    assets = text.split(HEADINGS[2], 1)[1].split(HEADINGS[3], 1)[0]
    assert "Base (CVSS-B)" in findings and "Contextual (CVSS-BTE)" in findings
    assert BASE in findings and CONTEXTUAL in findings
    assert "6.9" in findings and "5.5" in findings
    assert "www.corp.test" in assets and "in-scope" in assets
    assert "There is no asset inventory" not in text


def test_sql_finding_is_indicated_and_never_confirmed() -> None:
    text = _text(render_report(_both()))
    findings = text.split(HEADINGS[3], 1)[1].split(HEADINGS[4], 1)[0]
    assert SQL_LABEL in findings
    assert "confirmed" not in findings.lower()


def test_inventory_labels_simulated_wording_and_limits_survive() -> None:
    text = _text(render_report(_both()))
    for phrase in ("SIMULATED", "proves nothing", "simulated-matched"):
        assert phrase in text
    joined = " ".join(ASSET_LIMITS)
    for phrase in ("only what the supplied files said", "possibly stale"):
        assert phrase in joined and phrase in text
    lowered = text.lower()
    assert "offline fixture" in lowered and "not observed" in lowered


def test_hostile_host_name_is_escaped_in_the_combined_document() -> None:
    document = render_report(_both())
    shape = Shape(document)
    assert set(shape.tags) <= ALLOWED_TAGS | {"/" + t for t in ALLOWED_TAGS}
    assert "<script" not in document and "<img" not in document and "<!--" not in document
    assert shape.comments == []
    assert HOSTILE in "".join(shape.text)
