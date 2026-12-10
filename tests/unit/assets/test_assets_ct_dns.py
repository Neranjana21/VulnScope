"""CT log JSON export and DNS record JSON adapters: operator files only, allowlisted fields,
caps, hostile content."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from assets_support import write_bytes

from vulnscope.adapters import common
from vulnscope.adapters.common import ImportRejected, read_import_file
from vulnscope.adapters.ct_json import CT_ADAPTER, load_ct_json, parse_ct_json
from vulnscope.adapters.dns_json import DNS_ADAPTER, load_dns_json, parse_dns_json


def _j(value: object) -> bytes:
    return json.dumps(value).encode("utf-8")


def test_adapter_names_are_fixed() -> None:
    assert CT_ADAPTER == "import.ct_json"
    assert DNS_ADAPTER == "import.dns_json"


def test_ct_keeps_only_allowlisted_fields_and_hashes_the_file() -> None:
    data = _j(
        [
            {
                "common_name": "www.corp.test",
                "name_value": "www.corp.test\napi.corp.test",
                "issuer_name": "SECRET-ISSUER-TEXT",
                "note": "<script>alert(1)</script>",
                "id": 5,
            }
        ]
    )
    result = parse_ct_json(data)
    assert result.adapter == CT_ADAPTER
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.size_bytes == len(data)
    assert sorted(r.host for r in result.records) == ["api.corp.test", "www.corp.test"]
    assert all(r.addresses == () and r.ports == () for r in result.records)
    dump = repr(result)
    assert "SECRET-ISSUER" not in dump and "script" not in dump


def test_ct_duplicates_are_merged_by_the_adapter() -> None:
    data = _j([{"common_name": "A.corp.test", "name_value": "a.corp.test\nA.CORP.TEST"}] * 3)
    assert [r.host for r in parse_ct_json(data).records] == ["a.corp.test"]


def test_ct_rejected_names_are_counted_not_stored() -> None:
    hostile = [
        "*.corp.test",
        "a.corp.test.",
        "x\r\nHost: evil.test",
        "u@corp.test",
        "corp.test:80",
        "ｅvil.test",
        "127.1",
    ]
    data = _j(
        [{"name_value": "\n".join(hostile + ["ok.corp.test"]), "common_name": "ok.corp.test"}]
    )
    result = parse_ct_json(data)
    assert [r.host for r in result.records] == ["ok.corp.test"]
    assert sum(n for _c, n in result.rejected) >= len(hostile) - 1  # CRLF splits into two lines
    flat = repr(result)
    assert "evil" not in flat and "Host:" not in flat


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"{",
        b"null",
        b'{"a":1}',
        b'"x"',
        b"\xff\xfe[]",
        b"\xef\xbb\xbf[]",
        b"[NaN]",
        b"[1e999999]",
    ],
)
def test_ct_malformed_documents_are_rejected(data: bytes) -> None:
    with pytest.raises(ImportRejected):
        parse_ct_json(data)


def test_ct_non_object_entries_are_counted() -> None:
    result = parse_ct_json(_j([1, "x", None, [], {"common_name": "a.corp.test"}]))
    assert [r.host for r in result.records] == ["a.corp.test"]
    assert sum(n for _c, n in result.rejected) == 4


def test_ct_non_string_fields_are_counted() -> None:
    result = parse_ct_json(_j([{"common_name": 5, "name_value": ["a.corp.test"]}]))
    assert result.records == ()
    assert sum(n for _c, n in result.rejected) >= 1


def test_ct_deep_nesting_is_rejected() -> None:
    data = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(ImportRejected) as info:
        parse_ct_json(data)
    assert info.value.code == "too_deep"
    deep_obj = b'[{"x":' + b"[" * 50 + b"]" * 50 + b"}]"
    with pytest.raises(ImportRejected) as info2:
        parse_ct_json(deep_obj)
    assert info2.value.code == "too_deep"


def test_ct_deep_nesting_inside_a_string_is_not_depth() -> None:
    data = _j([{"common_name": "a.corp.test", "x": "[" * 5000}])
    assert [r.host for r in parse_ct_json(data).records] == ["a.corp.test"]


def test_ct_entry_count_cap() -> None:
    entries = [{"common_name": "a.corp.test"}] * (common.MAX_RECORDS + 1)
    with pytest.raises(ImportRejected) as info:
        parse_ct_json(_j(entries))
    assert info.value.code == "too_many_records"


def test_ct_host_count_cap() -> None:
    entries = [{"common_name": f"h{i}.corp.test"} for i in range(common.MAX_HOSTS + 1)]
    with pytest.raises(ImportRejected) as info:
        parse_ct_json(_j(entries))
    assert info.value.code == "too_many_hosts"


def test_ct_names_per_entry_cap() -> None:
    entry = {
        "name_value": "\n".join(f"h{i}.corp.test" for i in range(common.MAX_NAMES_PER_ENTRY + 1))
    }
    with pytest.raises(ImportRejected) as info:
        parse_ct_json(_j([entry]))
    assert info.value.code == "too_many_names"


def test_oversized_file_is_refused_before_it_is_read(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    with big.open("wb") as fh:
        fh.truncate(common.MAX_FILE_BYTES + 1)
    with pytest.raises(ImportRejected) as info:
        load_ct_json(big)
    assert info.value.code == "too_large"


def test_load_refuses_non_regular_files(tmp_path: Path) -> None:
    with pytest.raises(ImportRejected) as info:
        read_import_file(tmp_path)
    assert info.value.code == "not_a_file"
    with pytest.raises(ImportRejected):
        read_import_file(tmp_path / "missing.json")
    target = write_bytes(tmp_path / "t.json", b"[]")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(ImportRejected) as info2:
        read_import_file(link)
    assert info2.value.code == "not_a_file"


def test_load_reads_and_hashes(tmp_path: Path) -> None:
    path = write_bytes(tmp_path / "ct.json", _j([{"common_name": "a.corp.test"}]))
    result = load_ct_json(path)
    assert result.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


# ---- DNS ---------------------------------------------------------------------------------


def test_dns_allowlisted_record_types() -> None:
    data = _j(
        [
            {"name": "www.corp.test", "type": "A", "value": "198.51.100.7", "ttl": 5, "x": "free"},
            {"name": "www.corp.test", "type": "AAAA", "value": "2001:db8::7"},
            {"name": "alias.corp.test", "type": "CNAME", "value": "www.corp.test"},
            {"name": "corp.test", "type": "MX", "value": "10 mail.corp.test"},
            {"name": "corp.test", "type": "TXT", "value": "v=spf1 SECRET free text"},
            {"name": "corp.test", "type": "SOA", "value": "x"},
        ]
    )
    result = parse_dns_json(data)
    assert result.adapter == DNS_ADAPTER
    by_host = {r.host: r for r in result.records}
    assert by_host["www.corp.test"].addresses == ("198.51.100.7", "2001:db8::7")
    assert ("alias.corp.test", "www.corp.test") in result.cnames
    assert "corp.test" not in by_host  # MX/TXT/SOA create no host
    assert result.txt == ()  # a TXT that is not a challenge record is dropped
    assert "SECRET" not in repr(result) and "mail" not in repr(result)
    assert sum(n for _c, n in result.rejected) >= 3


def test_dns_challenge_txt_is_kept_only_in_the_fixed_shape() -> None:
    good = "vulnscope-simulated-ownership=" + "A1b2C3d4E5f6G7h8"
    data = _j(
        [
            {"name": "_vulnscope-challenge.corp.test", "type": "TXT", "value": good},
            {"name": "_vulnscope-challenge.x.test", "type": "TXT", "value": good + "<b>"},
            {"name": "other.corp.test", "type": "TXT", "value": good},
        ]
    )
    result = parse_dns_json(data)
    assert result.txt == (("_vulnscope-challenge.corp.test", good),)


@pytest.mark.parametrize(
    "record",
    [
        {"name": "a.corp.test", "type": "A", "value": "2001:db8::1"},  # wrong family
        {"name": "a.corp.test", "type": "AAAA", "value": "192.0.2.1"},
        {"name": "a.corp.test", "type": "A", "value": "192.0.2.1 "},
        {"name": "a.corp.test", "type": "A", "value": "0x7f.1"},
        {"name": "a.corp.test", "type": "A", "value": "192.000.002.001"},
        {"name": "*.corp.test", "type": "A", "value": "192.0.2.1"},
        {"name": "a.corp.test.", "type": "A", "value": "192.0.2.1"},
        {"name": "a.corp.test", "type": "CNAME", "value": "192.0.2.1"},
        {"name": "a.corp.test", "type": "CNAME", "value": "b.corp.test\r\n"},
        {"name": "a.corp.test", "type": "a", "value": "192.0.2.1", "extra": 1},
        {"name": 5, "type": "A", "value": "192.0.2.1"},
        {"name": "a.corp.test", "type": "A"},
        {"name": "a.corp.test", "type": "A", "value": ["192.0.2.1"]},
    ],
)
def test_dns_hostile_records_never_become_hosts(record: dict[str, object]) -> None:
    result = parse_dns_json(_j([record]))
    assert all(r.host != "a.corp.test" or r.addresses == () for r in result.records)
    assert all("\r" not in r.host and "*" not in r.host for r in result.records)
    assert sum(n for _c, n in result.rejected) >= 1


def test_dns_caps_and_shape() -> None:
    with pytest.raises(ImportRejected):
        parse_dns_json(b'{"a": 1}')
    with pytest.raises(ImportRejected):
        parse_dns_json(b"[" * 500 + b"]" * 500)
    many = [{"name": "a.corp.test", "type": "A", "value": "192.0.2.1"}] * (common.MAX_RECORDS + 1)
    with pytest.raises(ImportRejected) as info:
        parse_dns_json(_j(many))
    assert info.value.code == "too_many_records"


def test_dns_load_from_file(tmp_path: Path) -> None:
    path = write_bytes(
        tmp_path / "dns.json", _j([{"name": "a.corp.test", "type": "A", "value": "192.0.2.1"}])
    )
    assert load_dns_json(path).records[0].addresses == ("192.0.2.1",)
