"""ZAP JSON import adapter (ADR-0021). Synthetic fixtures only; parser tested on synthetic
fixtures, not verified against a real ZAP file; every structural assumption is from memory and
unverified. Every refusal is a fixed code for the whole file; nothing is truncated."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
import zap_support as z

from vulnscope.adapters import zap_json
from vulnscope.adapters.common import MAX_FILE_BYTES, ImportRejected
from vulnscope.adapters.zap_json import (
    REFUSAL_CODES,
    REJECT_CODES,
    ZAP_ADAPTER,
    ZapImportResult,
    load_zap_json,
    parse_zap_json,
    uri_host,
)


def _code(data: bytes) -> str:
    with pytest.raises(ImportRejected) as info:
        parse_zap_json(data)
    assert info.value.code in REFUSAL_CODES
    return info.value.code


def _ok(document: Any) -> ZapImportResult:
    return parse_zap_json(z.dumps(document))


# --- file level refusals ---


def test_adapter_constant_is_fixed() -> None:
    assert ZAP_ADAPTER == "import.zap_json"
    assert _ok(z.report()).adapter == "import.zap_json"


def test_load_refuses_missing_directory_symlink_and_fifo(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_bytes(z.dumps(z.report()))
    link = tmp_path / "link.json"
    link.symlink_to(good)
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    for bad in (tmp_path / "missing.json", tmp_path, link, fifo):
        with pytest.raises(ImportRejected) as info:
            load_zap_json(bad)
        assert info.value.code == "not_a_file"
    assert load_zap_json(good).adapter == ZAP_ADAPTER


def test_load_refuses_a_file_over_the_size_cap(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(ImportRejected) as info:
        load_zap_json(big)
    assert info.value.code == "too_large"
    assert _code(b" " * (MAX_FILE_BYTES + 1)) == "too_large"


@pytest.mark.parametrize(
    "data",
    [
        b"\xff\xfe",
        b"\xef\xbb\xbf" + z.dumps(z.report()),
        b"",
        b"{",
        b'{"site": [}',
        b'{"site": [] ',
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": -Infinity}',
        b'{"a": 1e999}',
        b'{"site": [], "a": NaN}',
        b"\x00",
    ],
)
def test_bad_encoding_or_json_is_refused(data: bytes) -> None:
    assert _code(data) == "bad_json"


def test_a_non_bytes_input_is_refused() -> None:
    with pytest.raises(ImportRejected) as info:
        parse_zap_json("{}")  # type: ignore[arg-type]
    assert info.value.code == "not_bytes"


@pytest.mark.parametrize(
    "data",
    [
        b"[]",
        b"1",
        b'"x"',
        b"null",
        b"{}",
        b'{"site": 1}',
        b'{"site": {}}',
        b'{"site": []}',
        b'{"site": null}',
        b'{"sites": [{}]}',
    ],
)
def test_wrong_shape_is_refused(data: bytes) -> None:
    assert _code(data) == "wrong_shape"


def test_depth_limit_is_eight() -> None:
    base = z.report()  # nesting 7: object, site list, site, alerts list, alert, instances, instance
    assert _ok(base).adapter == ZAP_ADAPTER
    eight = z.report([z.site(alerts=[z.alert(instances=[z.instance(extra=[1])])])])
    assert _ok(eight).adapter == ZAP_ADAPTER  # depth 8 is accepted
    nine = z.report([z.site(alerts=[z.alert(instances=[z.instance(extra=[[1]])])])])
    assert _code(z.dumps(nine)) == "too_deep"
    deep = b'{"site": ' + b"[" * 50 + b"]" * 50 + b"}"
    assert _code(deep) == "too_deep"


def test_node_cap() -> None:
    ok = z.report(pad=[0] * 40_000)
    assert _ok(ok).adapter == ZAP_ADAPTER
    assert _code(z.dumps(z.report(pad=[0] * 50_001))) == "too_many_nodes"


def test_keys_per_object_cap_is_64() -> None:
    ok = z.report(**{f"k{i}": 1 for i in range(64 - 3)})  # 3 keys already present
    assert len(ok) == 64
    assert _ok(ok).adapter == ZAP_ADAPTER
    over = z.report(**{f"k{i}": 1 for i in range(64 - 2)})
    assert len(over) == 65
    assert _code(z.dumps(over)) == "too_many_keys"
    nested = z.report([z.site(**{f"k{i}": 1 for i in range(70)})])
    assert _code(z.dumps(nested)) == "too_many_keys"


def test_site_cap() -> None:
    sites = [z.site() for _ in range(50)]
    assert _ok(z.report(sites)).adapter == ZAP_ADAPTER
    assert _code(z.dumps(z.report([z.site() for _ in range(51)]))) == "too_many_sites"


def _many_alerts(n: int) -> dict[str, Any]:
    alerts = [z.alert("A", pluginid=str(i + 1)) for i in range(n)]
    return z.report([z.site(alerts=alerts)])


def test_alert_cap_accepts_500_and_refuses_501_without_truncating() -> None:
    result = _ok(_many_alerts(500))
    assert len(result.alerts) == 500
    assert _code(z.dumps(_many_alerts(501))) == "too_many_alerts"


def _many_instances(n: int, **alert_fields: Any) -> dict[str, Any]:
    return z.report(
        [z.site(alerts=[z.alert(instances=[z.instance() for _ in range(n)], **alert_fields)])]
    )


def test_instance_cap_accepts_5000_and_refuses_5001_without_truncating() -> None:
    result = _ok(_many_instances(5000))
    assert result.alerts[0].instance_count == 5000
    assert _code(z.dumps(_many_instances(5001))) == "too_many_instances"


def test_instances_of_a_dropped_alert_still_count_toward_the_cap() -> None:
    assert _code(z.dumps(_many_instances(5001, pluginid="bad"))) == "too_many_instances"


def test_instance_cap_is_for_the_whole_file() -> None:
    sites = [z.site(alerts=[z.alert(instances=[z.instance() for _ in range(2500)])])] * 2
    assert _ok(z.report(sites)).adapter == ZAP_ADAPTER
    sites = [z.site(alerts=[z.alert(instances=[z.instance() for _ in range(2501)])])] * 2
    assert _code(z.dumps(z.report(sites))) == "too_many_instances"


def test_host_cap_is_enforced_in_the_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    # Site agreement bounds hosts by the site cap (50), so the 500 cap cannot be reached by a
    # real file; it is kept as a second wall and exercised here with a lowered limit.
    monkeypatch.setattr(zap_json, "MAX_HOSTS", 3)

    def sites(n: int) -> dict[str, Any]:
        out = []
        for i in range(n):
            host = f"h{i}.corp.test"
            out.append(z.site(host, [z.alert(instances=[z.instance(f"http://{host}/")])]))
        return z.report(out)

    assert len(_ok(sites(3)).records) == 3
    assert _code(z.dumps(sites(4))) == "too_many_hosts"


@pytest.mark.parametrize(
    "raw",
    [
        b'{"site": [], "site": []}',
        b'{"site": [{"@host": "a.test", "@host": "a.test", "alerts": []}]}',
        b'{"site": [{"@host": "a.test", "alerts": [{"alert": "A", "alert": "B"}]}]}',
        (
            b'{"site": [{"@host": "app.corp.test", "alerts": [{"pluginid": "1", "instances":'
            b' [{"uri": "http://app.corp.test/", "uri": "http://app.corp.test/"}]}]}]}'
        ),
        b'{"site": [], "ignored": {"attack": 1, "attack": 2}}',
        (
            b'{"site": [{"@host": "app.corp.test", "alerts": [{"pluginid": "1", "instances":'
            b' [{"uri": "http://app.corp.test/", "requestheader": {"a": 1, "a": 2}}]}]}]}'
        ),
    ],
)
def test_duplicate_keys_anywhere_are_refused(raw: bytes) -> None:
    assert _code(raw) == "duplicate_key"


# --- per-item drops (counted, never stored) ---

ACCEPTED_URIS = [
    ("http://app.corp.test/", "app.corp.test"),
    ("HTTP://APP.CORP.TEST/x", "app.corp.test"),
    ("https://app.corp.test:8443/a?b#c", "app.corp.test"),
    ("http://app.corp.test", "app.corp.test"),
    ("http://app.corp.test?x=1", "app.corp.test"),
    ("http://app.corp.test#frag", "app.corp.test"),
    ("http://198.51.100.7/", "198.51.100.7"),
    ("http://[2001:db8::1]:80/", "2001:db8::1"),
    ("http://app.corp.test/" + "p" * 5000, "app.corp.test"),
]

DROPPED_URIS = [
    "http://user:pw@app.corp.test/",
    "http://app.corp.test:80@evil.test/",
    "http://@app.corp.test/",
    "javascript:alert(1)",
    "ftp://app.corp.test/",
    "//app.corp.test/p",
    "app.corp.test/p",
    "http:\\\\app.corp.test",
    "http://app.corp.test\\@evil.test/",
    "http://app.corp.test\\evil/",
    "http://app.corp.test./",
    "http://127.1/",
    "http://0x7f.1/",
    "http://2130706433/",
    "http://bücher.test/",
    "http://*.corp.test/",
    "http://app.corp.test:0/",
    "http://app.corp.test:65536/",
    "http://app.corp.test:80a/",
    "http://app.corp.test:/",
    "http://app.corp.test:80:80/",
    "http://app.corp.test /",
    "http://app.corp.test\r\n/",
    "http://app.corp.test\x00/",
    "http://app.corp.test\t/",
    "http://[::1/",
    "http://[::1]x/",
    "http:///",
    "http://",
    "",
    " http://app.corp.test/",
]


@pytest.mark.parametrize(("uri", "host"), ACCEPTED_URIS)
def test_uri_authority_is_the_only_thing_kept(uri: str, host: str) -> None:
    assert uri_host(uri) == host
    result = _ok(z.report([z.site(host, [z.alert(instances=[z.instance(uri)])])]))
    assert [r.host for r in result.records] == [host]
    assert result.alerts[0].hosts[0].host == host
    assert "/a" not in repr(result) and "frag" not in repr(result) and "x=1" not in repr(result)


@pytest.mark.parametrize("uri", DROPPED_URIS)
def test_a_bad_uri_is_dropped_and_counted(uri: str) -> None:
    assert uri_host(uri) is None
    result = _ok(z.report([z.site(alerts=[z.alert(instances=[z.instance(uri)])])]))
    assert result.alerts == () and result.records == ()
    counts = dict(result.rejected)
    assert counts.get("bad_uri") == 1 and counts.get("no_instances") == 1
    assert set(counts) <= REJECT_CODES


@pytest.mark.parametrize("uri", [None, 5, ["http://app.corp.test/"], {"a": 1}, True])
def test_a_non_string_uri_is_dropped(uri: Any) -> None:
    assert uri_host(uri) is None
    result = _ok(z.report([z.site(alerts=[z.alert(instances=[{"uri": uri}, "x", None, 3])])]))
    assert result.alerts == ()
    assert dict(result.rejected)["bad_instance"] == 3


def test_a_missing_uri_key_is_dropped() -> None:
    result = _ok(z.report([z.site(alerts=[z.alert(instances=[{"method": "GET"}])])]))
    assert result.alerts == () and dict(result.rejected)["bad_uri"] == 1


def test_a_hostile_path_after_a_good_host_leaves_no_trace() -> None:
    uris = [
        "http://app.corp.test/<script>alert(1)</script>?q=\u202e%00#x\u0000",
        "http://app.corp.test/",
    ]
    result = _ok(z.report([z.site(alerts=[z.alert(instances=[z.instance(u) for u in uris])])]))
    assert result.alerts[0].instance_count == 2
    text = repr(result)
    assert "script" not in text and "202e" not in text.lower() and "%00" not in text


def test_site_and_uri_hosts_must_agree() -> None:
    other = z.instance("http://other.corp.test/")
    mixed = z.report([z.site("app.corp.test", [z.alert(instances=[z.instance(), other])])])
    result = _ok(mixed)
    assert result.alerts[0].instance_count == 1
    assert [h.host for h in result.alerts[0].hosts] == ["app.corp.test"]
    assert dict(result.rejected)["site_mismatch"] == 1
    assert [r.host for r in result.records] == ["app.corp.test"]  # other.corp.test never kept
    assert "other.corp.test" not in repr(result)


@pytest.mark.parametrize("host", [None, "", "BAD HOST", 5, "app.corp.test."])
def test_an_unusable_site_host_drops_every_instance(host: Any) -> None:
    doc = z.report([z.site(alerts=[z.alert()])])
    if host is None:
        del doc["site"][0]["@host"]
    else:
        doc["site"][0]["@host"] = host
    result = _ok(doc)
    assert result.alerts == () and result.records == ()
    assert dict(result.rejected)["site_mismatch"] == 1


def test_non_object_sites_and_alerts_are_counted() -> None:
    doc = z.report([1, "x", z.site(alerts=[7, None, z.alert(), []]), z.site(alerts=3)])
    result = _ok(doc)
    assert len(result.alerts) == 1
    counts = dict(result.rejected)
    assert counts["site_not_object"] == 2
    assert counts["not_an_object"] == 3
    assert counts["alerts_not_list"] == 1


@pytest.mark.parametrize(
    "pluginid", ["", "abc", "-1", "1.0", 1234567890, True, None, [], "１２", " 1", "1 "]
)
def test_bad_pluginid_drops_the_alert(pluginid: Any) -> None:
    result = _ok(z.report([z.site(alerts=[z.alert(pluginid=pluginid)])]))
    assert result.alerts == ()
    assert dict(result.rejected)["bad_pluginid"] == 1


def test_pluginid_may_be_string_or_int_and_is_normalised() -> None:
    a = _ok(z.report([z.site(alerts=[z.alert(pluginid=40012)])])).alerts[0]
    b = _ok(z.report([z.site(alerts=[z.alert(pluginid="0040012")])])).alerts[0]
    assert a.pluginid == b.pluginid == "40012"


@pytest.mark.parametrize("risk", ["9", "-1", "x", True, False, None, 2.5, "", "10", [], {}])
def test_bad_riskcode_drops_the_alert(risk: Any) -> None:
    result = _ok(z.report([z.site(alerts=[z.alert(riskcode=risk)])]))
    assert result.alerts == ()
    assert dict(result.rejected)["bad_risk"] == 1


@pytest.mark.parametrize(("risk", "expected"), [("0", 0), (1, 1), ("2", 2), (3, 3)])
def test_riskcode_zero_to_three(risk: Any, expected: int) -> None:
    assert _ok(z.report([z.site(alerts=[z.alert(riskcode=risk)])])).alerts[0].risk == expected


@pytest.mark.parametrize("conf", ["5", "-1", 99, "x", True, None, ..., 1.5])
def test_confidence_out_of_range_is_unknown_not_dropped(conf: Any) -> None:
    result = _ok(z.report([z.site(alerts=[z.alert(confidence=conf)])]))
    assert result.alerts[0].confidence is None
    assert dict(result.rejected)["bad_confidence"] == 1


@pytest.mark.parametrize("conf", ["0", 1, "2", 3, "4"])
def test_confidence_zero_to_four(conf: Any) -> None:
    alert = _ok(z.report([z.site(alerts=[z.alert(confidence=conf)])])).alerts[0]
    assert alert.confidence == int(conf)


@pytest.mark.parametrize("value", ["abc", "9999999", "1e3", True, [], "１", -5, 10**9])
def test_bad_cwe_and_wasc_become_none_and_are_counted(value: Any) -> None:
    alert = _ok(z.report([z.site(alerts=[z.alert(cweid=value, wascid=value)])]))
    assert alert.alerts[0].cwe is None and alert.alerts[0].wasc is None
    counts = dict(alert.rejected)
    assert counts["bad_cwe"] == 1 and counts["bad_wasc"] == 1


@pytest.mark.parametrize("value", ["0", "-1", 0, -1, ..., None])
def test_cwe_zero_minus_one_and_absent_are_none_without_a_count(value: Any) -> None:
    result = _ok(z.report([z.site(alerts=[z.alert(cweid=value, wascid=value)])]))
    assert result.alerts[0].cwe is None and result.alerts[0].wasc is None
    assert "bad_cwe" not in dict(result.rejected)


def test_cwe_and_wasc_values() -> None:
    alert = _ok(z.report([z.site(alerts=[z.alert(cweid="79", wascid=8)])])).alerts[0]
    assert (alert.cwe, alert.wasc) == (79, 8)


HOSTILE_NAMES = [
    "<script>alert(1)</script>",
    "a\u202eb",
    "a\x00b",
    "a\nb",
    "x" * 10_000,
    "x" * 121,
    "",
    "   ",
    "é",
    "a&b",
    'a"b',
    "a<b",
    "a=b",
    "a;b",
    "User Confirmed",
    "con firmed finding",
    "CONFIRMED",
    "Con-firmed",
    5,
    None,
]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_hostile_name_is_replaced_by_a_fixed_placeholder(name: Any) -> None:
    result = _ok(z.report([z.site(alerts=[z.alert(name, pluginid="4242")])]))
    assert result.alerts[0].name == "ZAP plugin 4242"
    assert dict(result.rejected)["bad_name"] == 1


@pytest.mark.parametrize(
    "name",
    ["X-Content-Type-Options Header Missing", "A" * 120, "Cookie (No HttpOnly): a/b.c,d'e-f_g"],
)
def test_a_plain_name_is_kept_as_is(name: str) -> None:
    assert _ok(z.report([z.site(alerts=[z.alert(name)])])).alerts[0].name == name


def test_name_falls_back_to_the_name_key() -> None:
    a = z.alert(...)  # no usable alert name below
    a.pop("alert", None)
    a["name"] = "Fallback Name"
    assert _ok(z.report([z.site(alerts=[a])])).alerts[0].name == "Fallback Name"


# --- allowlist and canaries ---


def test_unknown_and_forbidden_keys_leave_no_trace() -> None:
    result = _ok(z.canary_document())
    assert not z.leaks(repr(result))
    assert not z.leaks(repr(result.records))
    alert = result.alerts[0]
    assert alert.name == "Cookie Without Secure Flag"
    assert [(h.host, h.count) for h in alert.hosts] == [("app.corp.test", 1)]
    assert "canary-dropped-host.test" not in repr(result)


def test_positive_control_every_canary_is_planted_and_the_helper_detects_a_leak() -> None:
    raw = z.dumps(z.canary_document()).decode()
    missing = [name for name, token in z.CANARIES.items() if token not in raw]
    assert missing == []
    assert z.leaks(raw)
    # The same helper the leak tests use must fail on a deliberately contaminated output.
    result = _ok(z.canary_document())
    for token in z.CANARIES.values():
        assert z.leaks(repr(result) + " " + token)
        assert z.leaks(repr(result) + " " + token.lower())
    assert not z.leaks(repr(result))


def test_the_result_has_no_addresses_ports_or_extra_text() -> None:
    result = _ok(z.canary_document())
    for record in result.records:
        assert record.addresses == () and record.ports == ()
    assert result.cnames == () and result.txt == ()


def test_dedupe_across_sites_and_hosts_sums_counts() -> None:
    def one(host: str, n: int) -> dict[str, Any]:
        ins = [z.instance(f"http://{host}/p{i}") for i in range(n)]
        return z.site(host, [z.alert(instances=ins)])

    result = _ok(z.report([one("a.corp.test", 2), one("b.corp.test", 3), one("a.corp.test", 1)]))
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert alert.instance_count == 6
    assert [(h.host, h.count) for h in alert.hosts] == [("a.corp.test", 3), ("b.corp.test", 3)]
    assert [r.host for r in result.records] == ["a.corp.test", "b.corp.test"]


def test_different_ratings_do_not_merge() -> None:
    doc = z.report([z.site(alerts=[z.alert(riskcode="1"), z.alert(riskcode="3")])])
    assert len(_ok(doc).alerts) == 2


def test_an_alert_with_no_valid_instance_is_dropped() -> None:
    for ins in ([], None, "x", {}):
        broken = z.alert()
        broken["instances"] = ins
        result = _ok(z.report([z.site(alerts=[broken])]))
        assert result.alerts == () and result.records == ()
        assert dict(result.rejected)["no_instances"] == 1


def test_determinism_hash_and_size() -> None:
    data = z.dumps(z.canary_document())
    a, b = parse_zap_json(data), parse_zap_json(data)
    assert a == b and repr(a) == repr(b)
    import hashlib

    assert a.sha256 == hashlib.sha256(data).hexdigest() and a.size_bytes == len(data)


def test_alerts_are_ordered_deterministically_by_risk() -> None:
    alerts = [
        z.alert("Low One", pluginid="1", riskcode="1"),
        z.alert("High One", pluginid="2", riskcode="3"),
        z.alert("Info One", pluginid="3", riskcode="0"),
    ]
    result = _ok(z.report([z.site(alerts=alerts)]))
    assert [a.risk for a in result.alerts] == [3, 1, 0]


def test_informational_alerts_are_kept() -> None:
    alert = _ok(z.report([z.site(alerts=[z.alert(riskcode="0", confidence="0")])])).alerts[0]
    assert (alert.risk, alert.confidence) == (0, 0)


def test_the_word_confirmed_never_appears_in_a_result() -> None:
    doc = z.report(
        [z.site(alerts=[z.alert(confidence="4", riskdesc="High (Confirmed)", status="Confirmed")])]
    )
    result = _ok(doc)
    assert result.alerts[0].confidence == 4
    assert "confirm" not in repr(result).lower()


def test_rejected_codes_are_from_the_closed_set() -> None:
    result = _ok(z.canary_document())
    assert {c for c, _n in result.rejected} <= REJECT_CODES
    assert json.dumps(sorted(REJECT_CODES))  # a plain, printable constant


def test_the_module_has_no_network_process_or_resolver_import() -> None:
    import ast

    tree = ast.parse(Path(zap_json.__file__).read_text(encoding="utf-8"))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
    tops = {name.split(".")[0] for name in names}
    assert not tops & {"socket", "ssl", "http", "urllib", "httpx", "subprocess", "devpath", "dns"}
