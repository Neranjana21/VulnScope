"""Certificate Transparency JSON export adapter (a file the operator saved earlier).

Reads a JSON list of objects and keeps ONLY ``common_name`` and the newline-separated
``name_value``; every other field (issuer, serial, dates, free text) is dropped unread.
Wildcard names are counted and dropped: they name no host. No lookups are made.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from vulnscope.adapters.common import (
    MAX_NAMES_PER_ENTRY,
    ImportedRecord,
    ImportRejected,
    ImportResult,
    Rejections,
    add_host,
    canonical_host,
    host_kind,
    parse_json_list,
    read_import_file,
    sha256_hex,
)

CT_ADAPTER: Final = "import.ct_json"


def parse_ct_json(data: bytes) -> ImportResult:
    entries = parse_json_list(data)
    rejected = Rejections()
    hosts: dict[str, None] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            rejected.add("not_an_object")
            continue
        names: list[object] = []
        common_name = entry.get("common_name")
        if common_name is not None:
            names.append(common_name)
        name_value = entry.get("name_value")
        if name_value is not None:
            if not isinstance(name_value, str):
                rejected.add("wrong_type")
            else:
                lines = name_value.split("\n")
                if len(lines) > MAX_NAMES_PER_ENTRY:
                    raise ImportRejected("too_many_names")
                names.extend(lines)
        for name in names:
            if not isinstance(name, str):
                rejected.add("wrong_type")
            elif name.startswith("*."):
                rejected.add("wildcard")
            else:
                host = canonical_host(name)
                if host is None:
                    rejected.add("bad_host")
                else:
                    if host_kind(host) == "ip":
                        rejected.add("not_a_name")
                        continue
                    add_host(hosts, host)
    return ImportResult(
        adapter=CT_ADAPTER,
        sha256=sha256_hex(data),
        size_bytes=len(data),
        records=tuple(ImportedRecord(host=h) for h in hosts),
        rejected=rejected.as_tuple(),
    )


def load_ct_json(path: Path | str) -> ImportResult:
    data, _digest = read_import_file(path)
    return parse_ct_json(data)
