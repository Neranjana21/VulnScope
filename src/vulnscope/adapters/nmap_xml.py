"""Nmap XML adapter. Reads a file the operator saved earlier; Nmap is never run or bundled.

Standard library ``xml.etree.ElementTree`` only (no defusedxml). The hostile-XML defence is
done BEFORE any parser sees the bytes: input must be ASCII-compatible UTF-8 (a declared
other encoding, a BOM or a NUL byte is refused, so a DOCTYPE cannot hide in UTF-16, UTF-7 or
EBCDIC), and any ``<!`` other than a comment or CDATA section, and any processing
instruction other than the leading XML declaration, is refused. So there is no DTD and no
entity, internal or external, for the parser to expand or fetch. Depth, element and host
caps apply. Kept: addresses (IPv4/IPv6 only), hostnames, and open ports with protocol and a
service name from a fixed small set. Banners, versions, script output and MAC addresses are
dropped unread.
"""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Final, Literal

from vulnscope.adapters.common import (
    MAX_ADDRESSES_PER_HOST,
    MAX_HOSTNAMES_PER_HOST,
    MAX_HOSTS,
    MAX_PORTS_PER_HOST,
    MAX_XML_DEPTH,
    MAX_XML_ELEMENTS,
    SERVICE_ALLOWLIST,
    ImportedRecord,
    ImportRejected,
    ImportResult,
    PortFact,
    Rejections,
    canonical_host,
    check_size,
    host_kind,
    parse_port,
    read_import_file,
    sha256_hex,
)

NMAP_ADAPTER: Final = "import.nmap_xml"
_DECLARATION: Final = re.compile(rb"<\?xml\s[^>]*?>", re.ASCII)
_ENCODING: Final = re.compile(rb"""encoding\s*=\s*["']([^"']*)["']""", re.ASCII | re.IGNORECASE)
_OK_ENCODINGS: Final = frozenset({b"utf-8", b"us-ascii", b"ascii"})
_SAFE_BANG: Final = (b"<!--", b"<![CDATA[")


def _guard(data: bytes) -> None:
    """Refuse everything that could carry a DTD or an entity, before parsing."""
    if not data.lstrip(b" \t\r\n").startswith(b"<"):
        raise ImportRejected("not_xml")
    if data.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")) or b"\x00" in data:
        raise ImportRejected("encoding")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ImportRejected("encoding") from exc
    body = data
    declaration = _DECLARATION.match(data.lstrip(b" \t\r\n"))
    if declaration is not None:
        encodings = _ENCODING.findall(declaration.group(0))
        if len(encodings) > 1 or any(e.lower() not in _OK_ENCODINGS for e in encodings):
            raise ImportRejected("encoding")
        body = data.lstrip(b" \t\r\n")[declaration.end() :]
    lowered = body.lower()
    if b"<!doctype" in lowered:
        raise ImportRejected("doctype")
    index = body.find(b"<!")
    while index != -1:
        if not body.startswith(_SAFE_BANG, index):
            raise ImportRejected("entity_or_dtd")
        index = body.find(b"<!", index + 2)
    if b"<!entity" in lowered or b"<!element" in lowered or b"<!attlist" in lowered:
        raise ImportRejected("entity_or_dtd")  # also inside comments/CDATA: fail closed
    if b"<?" in body:
        raise ImportRejected("processing_instruction")


def _walk(data: bytes) -> ET.Element:
    depth = 0
    count = 0
    parser = ET.XMLParser()
    root: ET.Element | None = None
    try:
        for event, element in ET.iterparse(
            io.BytesIO(data), events=("start", "end"), parser=parser
        ):
            if event == "start":
                depth += 1
                count += 1
                if depth > MAX_XML_DEPTH:
                    raise ImportRejected("too_deep")
                if count > MAX_XML_ELEMENTS:
                    raise ImportRejected("too_many_elements")
                if root is None:
                    root = element
            else:
                depth -= 1
    except ET.ParseError as exc:
        raise ImportRejected("bad_xml") from exc
    if root is None or root.tag != "nmaprun":
        raise ImportRejected("wrong_root")
    return root


def _host_record(host: ET.Element, rejected: Rejections) -> list[ImportedRecord]:
    status = host.find("status")
    if status is not None and status.get("state") != "up":
        rejected.add("not_up")
        return []
    addresses: dict[str, None] = {}
    for node in host.findall("address"):
        kind = node.get("addrtype")
        if kind not in ("ipv4", "ipv6"):
            continue  # MAC addresses and anything else are dropped unread
        ip = canonical_host(node.get("addr"))
        if ip is None or host_kind(ip) != "ip" or (":" in ip) != (kind == "ipv6"):
            rejected.add("bad_address")
        elif len(addresses) >= MAX_ADDRESSES_PER_HOST:
            rejected.add("too_many_addresses")
        else:
            addresses[ip] = None
    names: dict[str, None] = {}
    hostnames = host.find("hostnames")
    for node in hostnames.findall("hostname") if hostnames is not None else []:
        name = canonical_host(node.get("name"))
        if name is None or host_kind(name) != "name" or len(names) >= MAX_HOSTNAMES_PER_HOST:
            rejected.add("bad_host")
        else:
            names[name] = None
    ports: dict[tuple[int, str], PortFact] = {}
    port_nodes = host.find("ports")
    all_ports = port_nodes.findall("port") if port_nodes is not None else []
    if len(all_ports) > MAX_PORTS_PER_HOST:
        raise ImportRejected("too_many_ports")
    for node in all_ports:
        state = node.find("state")
        if state is None or state.get("state") != "open":
            continue
        number = parse_port(node.get("portid"))
        proto_text = node.get("protocol")
        proto: Literal["tcp", "udp"]
        if number is None or proto_text not in ("tcp", "udp"):
            rejected.add("bad_port")
            continue
        proto = "udp" if proto_text == "udp" else "tcp"
        service = node.find("service")
        name = service.get("name") if service is not None else None
        label = name if isinstance(name, str) and name in SERVICE_ALLOWLIST else "other"
        ports[(number, proto)] = PortFact(number, proto, label)
    if not addresses and not names:
        return []
    shown = tuple(ports.values())
    if names:
        return [ImportedRecord(h, tuple(addresses), shown) for h in names]
    return [ImportedRecord(ip, (ip,), shown) for ip in addresses]


def parse_nmap_xml(data: bytes) -> ImportResult:
    check_size(data)
    _guard(data)
    root = _walk(data)
    rejected = Rejections()
    merged: dict[str, ImportedRecord] = {}
    for host in root.findall("host"):
        for record in _host_record(host, rejected):
            merged.setdefault(record.host, record)
            if len(merged) > MAX_HOSTS:
                raise ImportRejected("too_many_hosts")
    return ImportResult(
        adapter=NMAP_ADAPTER,
        sha256=sha256_hex(data),
        size_bytes=len(data),
        records=tuple(merged.values()),
        rejected=rejected.as_tuple(),
    )


def load_nmap_xml(path: Path | str) -> ImportResult:
    data, _digest = read_import_file(path)
    return parse_nmap_xml(data)
