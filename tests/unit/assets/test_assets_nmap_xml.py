"""Nmap XML adapter: stdlib only, files only, never runs Nmap, rejects DTD/entities first."""

from __future__ import annotations

import hashlib
import tracemalloc
from pathlib import Path

import pytest
from assets_support import NMAP_OK

from vulnscope.adapters import common
from vulnscope.adapters.common import ImportRejected
from vulnscope.adapters.nmap_xml import NMAP_ADAPTER, load_nmap_xml, parse_nmap_xml


def _doc(body: str, head: str = '<?xml version="1.0"?>\n') -> bytes:
    return (head + f"<nmaprun>{body}</nmaprun>").encode()


def test_adapter_name_and_allowlisted_output() -> None:
    result = parse_nmap_xml(NMAP_OK)
    assert result.adapter == NMAP_ADAPTER == "import.nmap_xml"
    assert result.sha256 == hashlib.sha256(NMAP_OK).hexdigest()
    by_host = {r.host: r for r in result.records}
    www = by_host["www.corp.test"]
    assert www.addresses == ("198.51.100.7",)
    ports = {(p.port, p.proto, p.service) for p in www.ports}
    assert ports == {(80, "tcp", "http"), (22, "tcp", "ssh"), (5353, "udp", "other")}
    dump = repr(result)
    for dropped in ("SECRET-BANNER", "FREE TEXT", "9.9", "weird-svc", "00:11:22", "OPERATOR"):
        assert dropped not in dump


def test_ip_only_host_is_keyed_by_the_ip() -> None:
    xml = _doc('<host><address addr="192.0.2.9" addrtype="ipv4"/></host>')
    assert [r.host for r in parse_nmap_xml(xml).records] == ["192.0.2.9"]


def test_down_and_bad_hosts_are_counted() -> None:
    xml = _doc(
        '<host><status state="down"/><address addr="192.0.2.1" addrtype="ipv4"/></host>'
        '<host><address addr="999.1.1.1" addrtype="ipv4"/></host>'
        '<host><address addr="192.0.2.2" addrtype="ipv4"/><hostnames>'
        '<hostname name="evil.test&#13;&#10;x"/><hostname name="*.corp.test"/></hostnames></host>'
    )
    result = parse_nmap_xml(xml)
    assert [r.host for r in result.records] == ["192.0.2.2"]
    assert sum(n for _c, n in result.rejected) >= 4


@pytest.mark.parametrize(
    "xml",
    [
        b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun/>',
        b'<?xml version="1.0"?><!doctype nmaprun><nmaprun/>',
        b'<?xml version="1.0"?>\n<!DOCTYPE x [<!ENTITY a "x">]><nmaprun>&a;</nmaprun>',
        b'<?xml version="1.0"?><!DOCTYPE x SYSTEM "http://203.0.113.1/x.dtd"><nmaprun/>',
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/hostname">]>'
        b"<nmaprun>&e;</nmaprun>",
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "http://203.0.113.1/">]>'
        b"<nmaprun>&e;</nmaprun>",
        b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
        b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>'
        b"<nmaprun>&lol3;</nmaprun>",
        b'<?xml version="1.0"?><nmaprun><!ENTITY a "b"></nmaprun>',
        b'<?xml version="1.0"?><nmaprun><!ELEMENT a ANY></nmaprun>',
        b'<?xml version="1.0"?><nmaprun><!ATTLIST a b CDATA "c"></nmaprun>',
        b'<?xml version="1.0"?><nmaprun><!-- <!DOCTYPE x> --></nmaprun>',  # fail closed
        b'<?xml version="1.0"?><nmaprun><![CDATA[ <!DOCTYPE x> ]]></nmaprun>',
        b'<?xml version="1.0"?><nmaprun><!dOcTyPe x></nmaprun>',
        b'<?xml version="1.0"?><nmaprun><?xml-stylesheet href="http://203.0.113.1/"?></nmaprun>',
    ],
)
def test_dtd_and_entities_rejected_before_parsing(xml: bytes) -> None:
    with pytest.raises(ImportRejected) as info:
        parse_nmap_xml(xml)
    assert info.value.code in {"doctype", "entity_or_dtd", "processing_instruction"}


def test_billion_laughs_is_rejected_fast_and_cheap() -> None:
    laughs = b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
    prev = "lol"
    for i in range(2, 10):
        ref = f"&{prev};" * 10
        laughs += f'<!ENTITY lol{i} "{ref}">'.encode()
        prev = f"lol{i}"
    laughs += b"]><nmaprun>&" + prev.encode() + b";</nmaprun>"
    tracemalloc.start()
    with pytest.raises(ImportRejected):
        parse_nmap_xml(laughs)
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 5_000_000


@pytest.mark.parametrize(
    ("label", "data"),
    [
        ("utf16le", '<?xml version="1.0"?><!DOCTYPE a><nmaprun/>'.encode("utf-16-le")),
        ("utf16be", '<?xml version="1.0"?><!DOCTYPE a><nmaprun/>'.encode("utf-16-be")),
        ("utf16bom", '<?xml version="1.0"?><!DOCTYPE a><nmaprun/>'.encode("utf-16")),
        ("utf32", '<?xml version="1.0"?><!DOCTYPE a><nmaprun/>'.encode("utf-32")),
        ("utf8bom", b"\xef\xbb\xbf" + b'<?xml version="1.0"?><!DOCTYPE a><nmaprun/>'),
        ("cp037", '<?xml version="1.0"?><!DOCTYPE a><nmaprun/>'.encode("cp037")),
        (
            "declared_utf7",
            b'<?xml version="1.0" encoding="UTF-7"?><nmaprun>+ADw-!DOCTYPE a+AD4-</nmaprun>',
        ),
        ("declared_latin1", b'<?xml version="1.0" encoding="ISO-8859-1"?><nmaprun/>'),
        ("declared_utf16_but_ascii", b'<?xml version="1.0" encoding="UTF-16"?><nmaprun/>'),
        ("nul_byte", b'<?xml version="1.0"?><nmaprun>\x00</nmaprun>'),
        ("invalid_utf8", b'<?xml version="1.0"?><nmaprun>\xff\xfe</nmaprun>'),
        ("not_xml", b"hello"),
        ("empty", b""),
        ("wrong_root", b"<html/>"),
        ("truncated", b"<nmaprun><host>"),
    ],
)
def test_odd_encodings_and_garbage_are_rejected(label: str, data: bytes) -> None:
    with pytest.raises(ImportRejected):
        parse_nmap_xml(data)


def test_declared_utf8_and_ascii_are_accepted() -> None:
    for enc in ("UTF-8", "utf-8", "US-ASCII", "ascii"):
        xml = f'<?xml version="1.0" encoding="{enc}"?><nmaprun/>'.encode()
        assert parse_nmap_xml(xml).records == ()


def test_depth_cap() -> None:
    xml = b"<nmaprun>" + b"<a>" * (common.MAX_XML_DEPTH + 5) + b"</a>" * (common.MAX_XML_DEPTH + 5)
    with pytest.raises(ImportRejected) as info:
        parse_nmap_xml(xml + b"</nmaprun>")
    assert info.value.code == "too_deep"
    huge = b"<nmaprun>" + b"<a>" * 100_000 + b"</a>" * 100_000 + b"</nmaprun>"
    with pytest.raises(ImportRejected):
        parse_nmap_xml(huge)


def test_element_count_and_size_caps(tmp_path: Path) -> None:
    xml = b"<nmaprun>" + b"<a/>" * (common.MAX_XML_ELEMENTS + 1) + b"</nmaprun>"
    with pytest.raises(ImportRejected) as info:
        parse_nmap_xml(xml)
    assert info.value.code == "too_many_elements"
    big = tmp_path / "big.xml"
    with big.open("wb") as fh:
        fh.truncate(common.MAX_FILE_BYTES + 1)
    with pytest.raises(ImportRejected) as info2:
        load_nmap_xml(big)
    assert info2.value.code == "too_large"


def test_host_and_port_caps() -> None:
    hosts = "".join(
        f'<host><address addr="192.0.2.{i % 250 + 1}" addrtype="ipv4"/>'
        f'<hostnames><hostname name="h{i}.corp.test"/></hostnames></host>'
        for i in range(common.MAX_HOSTS + 1)
    )
    with pytest.raises(ImportRejected) as info:
        parse_nmap_xml(_doc(hosts))
    assert info.value.code == "too_many_hosts"
    ports = "".join(
        f'<port protocol="tcp" portid="{i + 1}"><state state="open"/></port>'
        for i in range(common.MAX_PORTS_PER_HOST + 1)
    )
    xml = _doc(f'<host><address addr="192.0.2.1" addrtype="ipv4"/><ports>{ports}</ports></host>')
    with pytest.raises(ImportRejected) as info2:
        parse_nmap_xml(xml)
    assert info2.value.code == "too_many_ports"


def test_bad_ports_and_protocols_are_counted() -> None:
    xml = _doc(
        '<host><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="0"><state state="open"/></port>'
        '<port protocol="tcp" portid="65536"><state state="open"/></port>'
        '<port protocol="sctp" portid="80"><state state="open"/></port>'
        '<port protocol="tcp" portid="80x"><state state="open"/></port>'
        '<port protocol="tcp" portid="443"><state state="open"/></port>'
        "</ports></host>"
    )
    result = parse_nmap_xml(xml)
    assert [(p.port, p.proto) for r in result.records for p in r.ports] == [(443, "tcp")]
    assert sum(n for _c, n in result.rejected) == 4


def test_html_in_values_is_not_kept() -> None:
    xml = _doc(
        '<host><address addr="192.0.2.1" addrtype="ipv4"/><hostnames>'
        '<hostname name="&lt;script&gt;alert(1)&lt;/script&gt;"/></hostnames></host>'
    )
    assert "<" not in repr(parse_nmap_xml(xml))


def test_adapters_import_no_networking_subprocess_or_third_party_xml() -> None:
    import ast

    src = Path(common.__file__).parent
    forbidden = {
        "socket",
        "subprocess",
        "urllib",
        "http",
        "httpx",
        "ssl",
        "asyncio",
        "requests",
        "defusedxml",
        "lxml",
        "multiprocessing",
        "ctypes",
    }
    for name in ("nmap_xml.py", "ct_json.py", "dns_json.py", "common.py"):
        tree = ast.parse((src / name).read_text(encoding="utf-8"))
        top: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                top.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top.add(node.module.split(".")[0])
        assert not top & forbidden, (name, top & forbidden)
