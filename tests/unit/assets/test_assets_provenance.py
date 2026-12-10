"""Provenance is derived from status + adapter name; imports are a fixed list and can never
read as validated or confirmed. No new ledger kind or payload field."""

from __future__ import annotations

import pytest

from vulnscope.assets.provenance import IMPORT_ADAPTERS, provenance
from vulnscope.report.labels import HEADER_ADAPTER, SQL_ADAPTER

STATUSES = [
    "candidate",
    "likely",
    "confirmed",
    "false_positive",
    "inconclusive",
    "blocked_by_policy",
    "remediated",
]


def test_import_adapter_list_is_fixed() -> None:
    assert IMPORT_ADAPTERS == ("import.ct_json", "import.dns_json", "import.nmap_xml")


@pytest.mark.parametrize("status", [*STATUSES, None])
@pytest.mark.parametrize("adapter", IMPORT_ADAPTERS)
def test_imports_are_never_above_imported(adapter: str, status: str | None) -> None:
    assert provenance(adapter, status) == "imported"


def test_import_prefix_with_unknown_suffix_is_not_trusted_as_import_list() -> None:
    assert provenance("import.other", "confirmed") != "confirmed"


@pytest.mark.parametrize(
    "status", ["candidate", "likely", "inconclusive", "false_positive", "blocked_by_policy"]
)
def test_non_import_unproven_is_detected(status: str) -> None:
    assert provenance("devpath.anything", status) == "detected"


def test_validator_adapters_follow_the_report_wording() -> None:
    assert provenance(HEADER_ADAPTER, "confirmed") == "confirmed"
    assert provenance(SQL_ADAPTER, "confirmed") == "validated"  # indicated, not confirmed
    assert provenance("devpath.unknown", "confirmed") == "detected"
    assert provenance(HEADER_ADAPTER, "candidate") == "detected"


def test_unknown_status_is_refused() -> None:
    with pytest.raises(ValueError):
        provenance("devpath.x", "owned")
