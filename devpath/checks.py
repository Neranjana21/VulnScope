"""STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.

The per-check table (ADR-0016). The report selects a row by the adapter name already in the
``evidence`` ledger entry. An unknown adapter, or a field taken from another check, is a
mismatch. The ledger does not record these constants; rows are compared with this code.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from devpath.transport import (
    ORIGIN_URL_FILE_CONTROL,
    ORIGIN_URL_FILE_ENV,
    ORIGIN_URL_FILE_FTP,
    ORIGIN_URL_FILE_GIT_HEAD,
    ORIGIN_URL_SQL_CONTROL,
    ORIGIN_URL_SQL_PROBE,
)
from vulnscope.validate.exposed_files import parse_indicator_excerpt


@dataclass(frozen=True)
class Check:
    adapter_name: str
    adapter_version: str
    title: str
    cwe: str | None
    taxonomy: tuple[str, ...]
    evidence_kind: str
    expected: str
    observed: str
    # Fixed full URLs, compared with the target hash in the ledger. ``control_url`` also
    # requires an earlier allow decision of the same run for that URL.
    decision_url: str | None = None
    control_url: str | None = None
    # The linked decision may be for any one of these (a check with several paths).
    decision_urls: frozenset[str] = frozenset()
    # An extra test of the stored excerpt text; None when the evidence hash is enough.
    excerpt_ok: Callable[[str], bool] | None = None

    @property
    def adapter(self) -> dict[str, str]:
        return {"name": self.adapter_name, "version": self.adapter_version}

    @property
    def adapter_prefix(self) -> str:
        return f"{self.adapter_name}@{self.adapter_version}|job="


HEADER_CHECK: Final = Check(
    adapter_name="devpath.security_headers",
    adapter_version="1",
    title="Security response headers missing",
    cwe=None,
    taxonomy=("security-headers",),
    evidence_kind="http.response_header_presence",
    expected="all five allowlisted response headers present",
    observed="one or more allowlisted response headers absent",
)

SQL_CHECK: Final = Check(
    adapter_name="devpath.sql_error",
    adapter_version="1",
    title="Error-based SQL injection indicator",
    cwe="CWE-89",
    taxonomy=("sql-error",),
    evidence_kind="http.sql_error_signature",
    expected="no server error carrying the database error signature after the quote probe",
    observed=(
        "server error carrying the signature after the quote probe; the control request "
        "succeeded without it; exploitation not tested"
    ),
    decision_url=ORIGIN_URL_SQL_PROBE,
    control_url=ORIGIN_URL_SQL_CONTROL,
)

EXPOSED_CHECK: Final = Check(
    adapter_name="devpath.exposed_files",
    adapter_version="1",
    title="Exposed files and listing indicator",
    cwe="CWE-538",
    taxonomy=("exposed-files",),
    evidence_kind="http.exposed_path_status",
    expected="no fixed path answers distinctly from a request for an unknown path",
    observed=(
        "one or more fixed paths answered distinctly from a request for an unknown path; "
        "contents not retrieved"
    ),
    control_url=ORIGIN_URL_FILE_CONTROL,
    decision_urls=frozenset((ORIGIN_URL_FILE_GIT_HEAD, ORIGIN_URL_FILE_ENV, ORIGIN_URL_FILE_FTP)),
    excerpt_ok=lambda text: parse_indicator_excerpt(text) is not None,
)

CHECKS: Final[Mapping[str, Check]] = MappingProxyType(
    {check.adapter_name: check for check in (HEADER_CHECK, SQL_CHECK, EXPOSED_CHECK)}
)


def check_for(adapter: object) -> Check | None:
    """The row for a ledger ``adapter`` value, only if name AND version match exactly."""
    if not isinstance(adapter, Mapping):
        return None
    name = adapter.get("name")
    check = CHECKS.get(name) if isinstance(name, str) else None
    if check is None or dict(adapter) != check.adapter:
        return None
    return check
