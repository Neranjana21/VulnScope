"""Provenance is DERIVED from existing status and adapter name; nothing is stored for it.

Closed set: imported, detected, validated, confirmed. Imports (the fixed adapter list) are
"imported" whatever a status says: an import can never read as validated or confirmed.
Other adapters follow the report wording (``report.labels``): only a header finding is
"confirmed"; an SQL finding is "validated" (indicated); everything else unproven is
"detected".
"""

from __future__ import annotations

from typing import Final

from vulnscope.report.labels import HEADER_ADAPTER, SQL_ADAPTER

IMPORT_ADAPTERS: Final = ("import.ct_json", "import.dns_json", "import.nmap_xml")
_DETECTED: Final = frozenset(
    {"candidate", "likely", "inconclusive", "false_positive", "blocked_by_policy"}
)
_KNOWN: Final = _DETECTED | {"confirmed", "remediated"}


def provenance(adapter_name: str | None, status: str | None) -> str:
    if adapter_name in IMPORT_ADAPTERS:
        return "imported"
    if status is None:
        return "detected"
    if status not in _KNOWN:
        raise ValueError("unknown finding status")
    if status == "confirmed":
        if adapter_name == HEADER_ADAPTER:
            return "confirmed"
        return "validated" if adapter_name == SQL_ADAPTER else "detected"
    if status == "remediated":
        return "validated"
    return "detected"
