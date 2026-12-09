"""Assets/inventory report section: labels, source hash, adapter, provenance, decision_seq,
the limits block, and escaping of every rendered field."""

from __future__ import annotations

import dataclasses

import pytest
from test_report_render import ALLOWED_TAGS, HOSTILE, Shape, make_model

from vulnscope.adapters.common import MAX_HOSTS
from vulnscope.assets.model import AssetRow, Inventory, SimulatedOwnership, SourceInfo
from vulnscope.assets.ownership import CHALLENGE_PREFIX
from vulnscope.report import assets_section
from vulnscope.report.assets_section import (
    ASSET_LIMITS,
    render_assets_document,
    render_assets_section,
)
from vulnscope.report.render import render_report

SHA = "ab" * 32


def _row(host: str = "www.corp.test", **changes: object) -> AssetRow:
    values: dict[str, object] = dict(
        host=host,
        kind="name",
        addresses=("198.51.100.7",),
        ports=(),
        adapters=("import.ct_json",),
        provenance="imported",
        label="in-scope",
        rule_id="ALLOW",
        decision_seq=3,
        ownership=SimulatedOwnership(host, "simulated-matched"),
    )
    values.update(changes)
    return AssetRow(**values)  # type: ignore[arg-type]


def _inv(*rows: AssetRow, **changes: object) -> Inventory:
    values: dict[str, object] = dict(
        sources=(SourceInfo("import.ct_json", SHA, 100, 1, 0),),
        assets=rows or (_row(),),
        ledger_note="in-memory ledger of this run",
        ownership_challenge=CHALLENGE_PREFIX + "A" * 32,
    )
    values.update(changes)
    return Inventory(**values)  # type: ignore[arg-type]


def test_limits_block_states_the_four_required_limits() -> None:
    text = " ".join(ASSET_LIMITS)
    for phrase in (
        "only what the supplied files said",
        "possibly stale",
        "nothing was discovered or probed",
        "ownership check is simulated offline and proves nothing",
        "authorization remains self-attested",
    ):
        assert phrase in text
    document = render_assets_section(_inv())
    for phrase in ("only what the supplied files said", "simulated offline and proves nothing"):
        assert phrase in document


def test_section_shows_label_hash_adapter_provenance_and_decision_seq() -> None:
    document = render_assets_section(_inv())
    for expected in (
        "www.corp.test",
        "in-scope",
        SHA,
        "import.ct_json",
        "imported",
        ">3<",
        "ALLOW",
    ):
        assert expected in document


def test_ownership_is_labelled_simulated_wherever_it_appears() -> None:
    document = render_assets_section(_inv())
    assert "SIMULATED" in document
    assert "proves nothing" in document
    assert "simulated-matched" in document
    assert "verified" not in document.lower().replace("not verified", "")
    assert "owned" not in document.lower()
    quiet = render_assets_section(_inv(_row(ownership=None), ownership_challenge=None))
    assert "simulated-matched" not in quiet


def test_label_is_not_worded_as_authorization() -> None:
    document = render_assets_section(_inv()).lower()
    assert "authorized" not in document.replace("authorization remains self-attested", "")
    assert "permitted" not in document and "allowed" not in document


def test_hostile_text_in_every_field_is_escaped() -> None:
    row = _row(
        host=HOSTILE,
        addresses=(HOSTILE,),
        adapters=(HOSTILE,),
        rule_id=HOSTILE,
        ownership=SimulatedOwnership(HOSTILE, HOSTILE),
    )
    inv = _inv(
        row,
        sources=(SourceInfo(HOSTILE, HOSTILE, 1, 1, 1),),
        ledger_note=HOSTILE,
        ownership_challenge=HOSTILE,
    )
    document = render_assets_document(inv)
    shape = Shape(document)
    assert set(shape.tags) <= ALLOWED_TAGS | {"/" + t for t in ALLOWED_TAGS}
    assert all(name in {"lang", "charset", "http-equiv", "content"} for _t, name, _v in shape.attrs)
    assert "<script" not in document and "<img" not in document and "<!--" not in document
    assert shape.comments == []
    assert HOSTILE in "".join(shape.text)


def test_control_bidi_and_oversized_values_are_neutralised() -> None:
    nasty = "a\u202eb\x00c\ud800d" + "z" * 10_000
    document = render_assets_section(_inv(_row(host=nasty)))
    assert "\u202e" not in document and "\x00" not in document
    assert "[truncated]" in document


def test_too_many_rows_fail_closed() -> None:
    rows = tuple(_row(f"h{i}.corp.test") for i in range(assets_section.MAX_ROWS + 1))
    with pytest.raises(ValueError):
        render_assets_section(_inv(*rows))
    assert assets_section.MAX_ROWS >= MAX_HOSTS


def test_unknown_label_or_provenance_is_refused_not_rendered() -> None:
    with pytest.raises(ValueError):
        render_assets_section(_inv(_row(label="allowed")))
    with pytest.raises(ValueError):
        render_assets_section(_inv(_row(provenance="confirmed")))  # imports are never confirmed


def test_document_has_the_label_csp_and_no_active_content() -> None:
    document = render_assets_document(_inv())
    assert document.startswith("<!DOCTYPE html>")
    assert "default-src &#x27;none&#x27;" in document  # html-escaped quotes
    assert "not the security boundary" in document
    assert "<script" not in document and "<link" not in document and "<style" not in document


def test_hook_in_the_full_report_is_optional_and_keeps_the_old_text() -> None:
    plain = render_report(make_model())
    assert "There is no asset inventory or lifecycle" in plain
    with_inv = render_report(dataclasses.replace(make_model(), inventory=_inv()))
    assert "There is no asset inventory or lifecycle" not in with_inv
    assert "www.corp.test" in with_inv and "simulated offline and proves nothing" in with_inv
    head = with_inv.split("3 Assets and lifecycle", 1)[1].split("4 Findings", 1)[0]
    assert "imported" in head
