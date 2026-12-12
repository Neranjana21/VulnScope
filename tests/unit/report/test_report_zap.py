"""The separate ZAP import document (zap_import.html / zap_import.json, own schema_version).
Pure rendering and checking; synthetic data only."""

from __future__ import annotations

import html
import json
import re
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "assets"))
import zap_support as z  # noqa: E402
from assets_support import FixedClock, make_view, new_backend  # noqa: E402

from vulnscope.adapters.zap_json import (  # noqa: E402
    ZapAlert,
    ZapAlertHost,
    ZapImportResult,
    parse_zap_json,
)
from vulnscope.assets.inventory import build_inventory  # noqa: E402
from vulnscope.assets.model import Inventory  # noqa: E402
from vulnscope.report import json_report  # noqa: E402
from vulnscope.report import zap_report as zr  # noqa: E402


async def _inv(result: ZapImportResult) -> Inventory:
    from devpath.zap_import import finalize_inventory

    inv = await build_inventory(
        [result],
        engagement=make_view(),
        clock=FixedClock(),
        chain_backend=new_backend(),
        ledger_note="test ledger",
    )
    return finalize_inventory(inv)


async def _doc(document: dict[str, Any] | None = None) -> tuple[Inventory, ZapImportResult]:
    result = parse_zap_json(z.dumps(document or z.canary_document()))
    return await _inv(result), result


def _alert(**kw: Any) -> ZapAlert:
    base: dict[str, Any] = dict(
        pluginid="10020",
        name="Missing Header",
        risk=2,
        confidence=2,
        cwe=1021,
        wasc=15,
        hosts=(ZapAlertHost("app.corp.test", 3),),
        instance_count=3,
    )
    base.update(kw)
    return ZapAlert(**base)


def _text(markup: str) -> str:
    return html.unescape(markup)


async def test_html_has_the_fixed_wording() -> None:
    inv, result = await _doc()
    page = _text(zr.render_zap_document(inv, result.alerts))
    for expected in (
        "imported from a ZAP report; not executed or validated by VulnScope",
        "ZAP's rating (not assessed by VulnScope)",
        "ZAP's confidence",
        "unscored: no CVSS contextual score is computed for imported alerts",
        "Cookie Without Secure Flag",
        "app.corp.test",
        "imported",
        "not a permission",
    ):
        assert expected in page
    assert "default-src 'none'" in page


async def test_json_has_its_own_schema_and_kind_and_the_report_schema_is_untouched() -> None:
    inv, result = await _doc()
    data = json.loads(zr.build_zap_json(inv, result.alerts))
    assert data["schema_version"] == zr.ZAP_SCHEMA_VERSION == 1
    assert data["kind"] == zr.KIND_ZAP == "zap_import"
    assert json_report.SCHEMA_VERSION == 1
    assert zr.KIND_ZAP not in (json_report.KIND_REPORT, json_report.KIND_ASSETS)
    assert data["statement"] == "imported from a ZAP report; not executed or validated by VulnScope"


async def test_json_key_sets_are_closed() -> None:
    inv, result = await _doc()
    data = json.loads(zr.build_zap_json(inv, result.alerts))
    assert tuple(sorted(data)) == zr.TOP_LEVEL_KEYS
    alert = data["alerts"][0]
    assert tuple(sorted(alert)) == zr.ALERT_KEYS
    assert tuple(sorted(alert["hosts"][0])) == zr.HOST_KEYS
    assert alert["provenance"] == "imported"
    banned = {"score", "cvss", "severity", "status", "status_label", "priority", "evidence"}
    assert not banned & set(alert)
    assert not banned & set(alert["hosts"][0])


async def test_a_field_added_to_a_dataclass_later_is_not_emitted() -> None:
    inv, result = await _doc()
    before = zr.build_zap_json(inv, result.alerts)
    extra = type("Extra", (ZapAlert,), {})  # subclass, same fields: output identical
    clone = extra(**{f: getattr(result.alerts[0], f) for f in ZapAlert.__dataclass_fields__})
    assert zr.build_zap_json(inv, (clone,)) == before


async def test_output_is_deterministic() -> None:
    inv, result = await _doc()
    assert zr.build_zap_json(inv, result.alerts) == zr.build_zap_json(inv, result.alerts)
    assert zr.render_zap_document(inv, result.alerts) == zr.render_zap_document(inv, result.alerts)
    assert zr.build_zap_json(inv, result.alerts).endswith("\n")


@pytest.mark.parametrize(
    ("confidence", "shown"),
    [
        (0, "false positive (per ZAP)"),
        (1, "Low"),
        (2, "Medium"),
        (3, "High"),
        (4, "set by a ZAP user"),
        (None, "unknown"),
    ],
)
async def test_confidence_words_are_a_closed_map(confidence: Any, shown: str) -> None:
    inv, _ = await _doc()
    alerts = (_alert(confidence=confidence),)
    data = json.loads(zr.build_zap_json(inv, alerts))
    assert data["alerts"][0]["zap_confidence"] == shown
    assert data["alerts"][0]["confidence_code"] == confidence
    assert f"<td>{shown}</td>" in zr.render_zap_document(inv, alerts)


@pytest.mark.parametrize(
    ("risk", "shown"), [(0, "Informational"), (1, "Low"), (2, "Medium"), (3, "High")]
)
async def test_risk_words_are_a_closed_map_and_informational_is_shown(
    risk: int, shown: str
) -> None:
    inv, _ = await _doc()
    alerts = (_alert(risk=risk),)
    data = json.loads(zr.build_zap_json(inv, alerts))
    assert data["alerts"][0]["zap_rating"] == shown
    assert shown in zr.render_zap_document(inv, alerts)


async def test_the_word_confirmed_is_never_emitted() -> None:
    inv, _ = await _doc()
    pattern = re.compile(r"c\s*o\s*n\s*f\s*i\s*r\s*m", re.IGNORECASE)
    for confidence in (0, 1, 2, 3, 4, None):
        for risk in (0, 1, 2, 3):
            alerts = (_alert(confidence=confidence, risk=risk),)
            page = zr.render_zap_document(inv, alerts)
            data = zr.build_zap_json(inv, alerts)
            for text in (page, _text(page), data, json.dumps(json.loads(data), ensure_ascii=False)):
                assert not pattern.search(text)
    for item in (*zr.ZAP_LIMITS, zr.DOC_LABEL, zr.STATEMENT):
        assert not pattern.search(item)


async def test_the_confirm_scan_covers_the_reused_inventory_text_too() -> None:
    inv, result = await _doc()
    pattern = re.compile(r"confirm", re.IGNORECASE)
    assert not pattern.search(zr.render_zap_document(inv, result.alerts))
    assert not pattern.search(zr.build_zap_json(inv, result.alerts))


async def test_html_escapes_every_value() -> None:
    inv, _ = await _doc()
    hostile = "<script>alert(1)</script>\"'&\u202e\x00"
    alerts = (
        _alert(
            name=hostile * 3,
            pluginid="1<b>",
            hosts=(ZapAlertHost(hostile, 1),),
        ),
    )
    with pytest.raises(ValueError):  # a host with no inventory row fails closed
        zr.render_zap_document(inv, alerts)
    row = replace(inv.assets[0], host=hostile)
    hostile_inv = replace(inv, assets=(row,), ledger_note=hostile)
    page = zr.render_zap_document(hostile_inv, alerts)
    assert "<script>" not in page and "</script>" not in page
    assert "\u202e" not in page and "\x00" not in page
    assert "&lt;script&gt;" in page
    text = zr.build_zap_json(hostile_inv, alerts)
    assert text.isascii() and "<" not in text and ">" not in text and "&" not in text
    assert "\\u202e" not in text and "\\u0000" not in text


async def test_a_field_over_2048_characters_fails_closed_never_truncates() -> None:
    inv, _ = await _doc()
    ok = (_alert(name="N" * 2048),)
    assert "N" * 2048 in zr.render_zap_document(inv, ok)
    for builder in (zr.render_zap_document, zr.build_zap_json):
        with pytest.raises(ValueError):
            builder(inv, (_alert(name="N" * 10_000),))
        with pytest.raises(ValueError):
            builder(inv, (_alert(name="N" * 2049),))


def _many_hosts(inv: Inventory, n: int) -> tuple[Inventory, tuple[ZapAlert, ...]]:
    rows = tuple(replace(inv.assets[0], host=f"h{i:03d}.corp.test") for i in range(n))
    hosts = tuple(ZapAlertHost(r.host, 2) for r in rows)
    alert = _alert(hosts=hosts, instance_count=2 * n)
    return replace(inv, assets=rows), (alert,)


async def test_at_most_25_hosts_are_listed_with_the_full_count() -> None:
    inv, _ = await _doc()
    big_inv, alerts = _many_hosts(inv, 40)
    data = json.loads(zr.build_zap_json(big_inv, alerts))
    alert = data["alerts"][0]
    assert zr.MAX_LISTED_HOSTS == 25
    assert len(alert["hosts"]) == 25 and alert["hosts_not_listed"] == 15
    assert alert["instance_count"] == 80
    page = zr.render_zap_document(big_inv, alerts)
    assert "+15 more hosts" in page and "80" in page
    assert page.count("h039.corp.test") == 1  # the hosts table only, not the alert's list
    assert page.count("h000.corp.test") == 2  # the hosts table and the alert's list
    exactly, alerts25 = _many_hosts(inv, 25)
    assert json.loads(zr.build_zap_json(exactly, alerts25))["alerts"][0]["hosts_not_listed"] == 0


async def test_host_labels_and_decision_sequence_are_shown_beside_each_alert_host() -> None:
    inv, result = await _doc()
    data = json.loads(zr.build_zap_json(inv, result.alerts))
    host = data["alerts"][0]["hosts"][0]
    row = inv.assets[0]
    assert host == {
        "host": row.host,
        "instances": 1,
        "scope_label": row.label,
        "decision_seq": row.decision_seq,
    }
    page = _text(zr.render_zap_document(inv, result.alerts))
    assert f"decision {row.decision_seq}" in page and row.label in page


async def test_fail_closed_cases() -> None:
    inv, result = await _doc()
    alert = result.alerts[0]
    with pytest.raises(ValueError):
        zr.build_zap_json(inv, (_alert(hosts=(ZapAlertHost("absent.corp.test", 1),)),))
    with pytest.raises(ValueError):
        zr.build_zap_json(inv, (_alert(risk=7),))
    with pytest.raises(ValueError):
        zr.build_zap_json(inv, (_alert(risk=True),))
    with pytest.raises(ValueError):
        zr.build_zap_json(inv, (_alert(confidence=9),))
    with pytest.raises(ValueError):
        zr.render_zap_document(inv, (_alert(risk=-1),))
    bad_row = replace(inv.assets[0], provenance="detected")
    for builder in (zr.build_zap_json, zr.render_zap_document):
        with pytest.raises(ValueError):
            builder(replace(inv, assets=(bad_row,)), result.alerts)
        with pytest.raises(ValueError):
            builder(
                replace(inv, assets=(replace(inv.assets[0], adapters=("import.dns_json",)),)),
                (alert,),
            )
        with pytest.raises(ValueError):
            builder(
                replace(inv, assets=(replace(inv.assets[0], provenance="confirmed"),)), (alert,)
            )
        with pytest.raises(ValueError):
            builder(inv, (alert,) * 501)
        with pytest.raises(ValueError):
            builder(inv, (_alert(name="x" * 5000),))


async def test_the_document_size_cap_raises() -> None:
    inv, _ = await _doc()
    alerts = tuple(
        _alert(
            pluginid=str(i),
            name=f"Alert {i} " + "w" * 100,
            hosts=(ZapAlertHost("app.corp.test", 1),),
        )
        for i in range(500)
    )
    big_hosts = tuple(replace(inv.assets[0], host=f"h{i:03d}.corp.test") for i in range(500))
    many = tuple(
        _alert(pluginid=str(i), hosts=tuple(ZapAlertHost(r.host, 1) for r in big_hosts[:25]))
        for i in range(500)
    )
    big_inv = replace(inv, assets=big_hosts)
    with pytest.raises(ValueError):
        zr.render_zap_document(big_inv, many)
    with pytest.raises(ValueError):
        zr.build_zap_json(big_inv, many)
    assert zr.render_zap_document(inv, alerts[:5])


async def test_no_cvss_or_score_key_for_alerts() -> None:
    inv, result = await _doc()
    text = zr.build_zap_json(inv, result.alerts).lower()
    data = json.loads(text)
    assert "cvss" not in json.dumps(data["alerts"]).lower()
    assert "score" not in json.dumps(data["alerts"]).lower()
    assert "unscored" in data["unscored_note"].lower()


async def test_limits_state_the_honest_boundaries() -> None:
    inv, result = await _doc()
    page = _text(zr.render_zap_document(inv, result.alerts))
    joined = " ".join(zr.ZAP_LIMITS).lower()
    for phrase in (
        "synthetic fixtures",
        "not verified against a real zap file",
        "hosting not verified",
        "self-attested",
        "not an allow",
        "per distinct host",
        "never widen scope",
        "counts only",
        "no ownership check",
    ):
        assert phrase in joined, phrase
    for limit in zr.ZAP_LIMITS:
        assert limit in page


# --- check ---


async def _clean() -> tuple[Inventory, tuple[ZapAlert, ...], str, str]:
    inv, result = await _doc()
    return (
        inv,
        result.alerts,
        zr.build_zap_json(inv, result.alerts),
        zr.render_zap_document(inv, result.alerts),
    )


async def test_check_passes_the_clean_pair() -> None:
    inv, alerts, text, page = await _clean()
    assert zr.check_zap_json(inv, alerts, text) == ()
    assert zr.check_zap_json(inv, alerts, text, page) == ()


def _mutate(text: str, fn: Any) -> str:
    data = json.loads(text)
    fn(data)
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


async def test_check_catches_tampering() -> None:
    inv, alerts, text, _ = await _clean()

    def a(data: dict[str, Any]) -> dict[str, Any]:
        return data["alerts"][0]

    cases: list[tuple[str, Any]] = [
        ("alert_not_imported", lambda d: a(d).update(provenance="validated")),
        ("alert_not_imported", lambda d: a(d).pop("provenance")),
        ("alert_extra_key", lambda d: a(d).update(unlisted="x")),
        ("alert_scored", lambda d: a(d).update(score=9.8)),
        ("alert_scored", lambda d: a(d).update(cvss={"base": 1})),
        ("alert_confirmed", lambda d: a(d).update(status="Confirmed")),
        ("alert_confirmed", lambda d: a(d).update(status_label=" CONFIRMED ")),
        ("alert_confirmed", lambda d: a(d).update(label="confirmed")),
        ("alert_confirmed", lambda d: a(d).update(Status="cOnFiRmEd")),
        ("alert_extra_key", lambda d: a(d)["hosts"][0].update(path="/x")),
        ("alert_extra_key", lambda d: a(d)["hosts"][0].update(attack="x")),
        ("alert_extra_key", lambda d: a(d)["hosts"][0].update(evidence="x")),
        ("schema_version", lambda d: d.update(schema_version=2)),
        ("schema_version", lambda d: d.update(schema_version=True)),
        ("json_differs_from_model", lambda d: a(d).update(name="Other")),
        ("json_differs_from_model", lambda d: d["alerts"].pop()),
    ]
    for code, fn in cases:
        assert code in zr.check_zap_json(inv, alerts, _mutate(text, fn)), code


async def test_check_catches_malformed_and_hostile_json() -> None:
    inv, alerts, text, _ = await _clean()
    assert zr.check_zap_json(inv, alerts, "") == ("json_malformed",)
    assert zr.check_zap_json(inv, alerts, "[]") == ("json_malformed",)
    assert zr.check_zap_json(inv, alerts, text[:-20]) == ("json_malformed",)
    dup = text.replace('"kind": "zap_import",', '"kind": "zap_import", "kind": "zap_import",', 1)
    assert dup != text and zr.check_zap_json(inv, alerts, dup) == ("json_malformed",)
    nan = text.replace('"schema_version": 1', '"schema_version": NaN', 1)
    assert zr.check_zap_json(inv, alerts, nan) == ("json_malformed",)
    inf = text.replace('"instances": 1', '"instances": Infinity', 1)
    assert inf != text and zr.check_zap_json(inv, alerts, inf) == ("json_malformed",)
    raw = text.replace('"kind": "zap_import"', '"kind": "zap<import"', 1)
    assert "unsafe_string" in zr.check_zap_json(inv, alerts, raw)


async def test_check_catches_html_disagreement() -> None:
    inv, alerts, text, page = await _clean()
    assert "html_disagrees" in zr.check_zap_json(inv, alerts, text, page + " ")
    assert "html_disagrees" in zr.check_zap_json(inv, alerts, text, page.replace("Medium", "High"))
    assert "html_disagrees" in zr.check_zap_json(inv, alerts, text, "")


async def test_check_scans_the_whole_html_for_the_word() -> None:
    inv, alerts, text, page = await _clean()
    problems = zr.check_zap_json(inv, alerts, text, page.replace("Medium", "Confirmed"))
    assert "alert_confirmed" in problems and "html_disagrees" in problems
