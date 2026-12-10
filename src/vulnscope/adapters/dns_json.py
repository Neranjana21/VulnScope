"""DNS record JSON adapter (an operator-supplied zone or lookup export, never a live query).

Input: a JSON list of ``{"name", "type", "value"}`` objects. Kept: A, AAAA and CNAME records
with strictly validated values, plus TXT values only in the fixed simulated-challenge shape
(for the SIMULATED ownership check). All other types and every other field are dropped
unread. Addresses are mentioned, never resolved or probed.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Final

from vulnscope.adapters.common import (
    ImportedRecord,
    ImportResult,
    Rejections,
    add_host,
    canonical_host,
    host_kind,
    parse_json_list,
    read_import_file,
    sha256_hex,
)

DNS_ADAPTER: Final = "import.dns_json"
CHALLENGE_PREFIX: Final = "vulnscope-simulated-ownership="
CHALLENGE_NAME_PREFIX: Final = "_vulnscope-challenge."
_CHALLENGE_RE: Final = re.compile(r"vulnscope-simulated-ownership=[A-Za-z0-9_-]{16,64}", re.ASCII)
_KEPT_TYPES: Final = frozenset({"A", "AAAA", "CNAME", "TXT"})
MAX_ADDRESSES: Final = 16


def _address(kind: str, value: object) -> str | None:
    host = canonical_host(value)
    if host is None or host_kind(host) != "ip":
        return None
    version = ipaddress.ip_address(host).version
    return host if (kind == "A") == (version == 4) else None


def parse_dns_json(data: bytes) -> ImportResult:
    entries = parse_json_list(data)
    rejected = Rejections()
    hosts: dict[str, None] = {}
    addresses: dict[str, dict[str, None]] = {}
    cnames: dict[tuple[str, str], None] = {}
    txt: dict[tuple[str, str], None] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            rejected.add("not_an_object")
            continue
        kind, name, value = entry.get("type"), entry.get("name"), entry.get("value")
        if not isinstance(kind, str) or kind not in _KEPT_TYPES:
            rejected.add("unsupported_type")
            continue
        if kind == "TXT":
            owner = name.lower() if isinstance(name, str) else ""
            base = (
                owner[len(CHALLENGE_NAME_PREFIX) :]
                if owner.startswith(CHALLENGE_NAME_PREFIX)
                else ""
            )
            if (
                canonical_host(base) is None
                or host_kind(base) != "name"
                or not isinstance(value, str)
                or not _CHALLENGE_RE.fullmatch(value)
            ):
                rejected.add("txt_dropped")
                continue
            txt[(owner, value)] = None
            continue
        host = canonical_host(name)
        if host is None or host_kind(host) != "name":
            rejected.add("bad_host")
            continue
        if kind == "CNAME":
            target = canonical_host(value)
            if target is None or host_kind(target) != "name":
                rejected.add("bad_value")
                continue
            add_host(hosts, host)
            add_host(hosts, target)
            cnames[(host, target)] = None
            continue
        ip = _address(kind, value)
        if ip is None:
            rejected.add("bad_value")
            continue
        add_host(hosts, host)
        bucket = addresses.setdefault(host, {})
        bucket[ip] = None
        if len(bucket) > MAX_ADDRESSES:
            rejected.add("too_many_addresses")
            del bucket[ip]
    return ImportResult(
        adapter=DNS_ADAPTER,
        sha256=sha256_hex(data),
        size_bytes=len(data),
        records=tuple(ImportedRecord(host=h, addresses=tuple(addresses.get(h, {}))) for h in hosts),
        rejected=rejected.as_tuple(),
        cnames=tuple(cnames),
        txt=tuple(txt),
    )


def load_dns_json(path: Path | str) -> ImportResult:
    data, _digest = read_import_file(path)
    return parse_dns_json(data)
