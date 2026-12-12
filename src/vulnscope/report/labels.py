"""The one place that words a finding status for people (ADR-0016). Display only: the stored
status, the state machine and the ledger are unchanged. Pure, no imports from other layers.

Any user-facing output of a finding status (HTML, command, a later export) uses this.
"""

from __future__ import annotations

from typing import Final

SQL_ADAPTER: Final = "devpath.sql_error"
HEADER_ADAPTER: Final = "devpath.security_headers"
EXPOSED_ADAPTER: Final = "devpath.exposed_files"
SQL_INDICATED_LABEL: Final = "indicated (likely injectable, exploitation not tested)"
# ADR-0019: stored as the same word the SQL indicator stores, never displayed as
# "confirmed": only headers were seen, no content was retrieved.
EXPOSED_INDICATED_LABEL: Final = "indicated (path responds distinctly; contents not retrieved)"
NOT_VERIFIED_LABEL: Final = "not verified"


def status_label(adapter_name: str | None, status: str) -> str:
    """``adapter_name`` is None when it cannot be determined. Only a header finding is ever
    worded "confirmed": an SQL finding is "indicated", anything else is "not verified"."""
    if status != "confirmed":
        return status
    if adapter_name == SQL_ADAPTER:
        return SQL_INDICATED_LABEL
    if adapter_name == EXPOSED_ADAPTER:
        return EXPOSED_INDICATED_LABEL
    if adapter_name == HEADER_ADAPTER:
        return status
    return NOT_VERIFIED_LABEL
