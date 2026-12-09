"""One database error signature after one fixed probe input (ADR-0016). Pure and read-only.

The input is two statuses and one boolean each: no response body reaches this package.
An indicator needs BOTH a clean 200 control and a 5xx probe carrying the signature.
Anything else is "not indicated" with a reason from a closed set, and is never a claim
that the application is safe. Exploitation is not tested.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Literal, get_args

from vulnscope.validate.types import Outcome, RedactedEvidence, SearchResponse

# The fixed bytes the sender looks for in a body that it then drops.
ERROR_SIGNATURE = b"SQLITE_ERROR"

SqlReason = Literal[
    "redirect_not_followed",
    "signature_not_checked",
    "control_not_success",
    "control_has_signature",
    "probe_not_server_error",
    "probe_without_signature",
]
SQL_REASONS: tuple[SqlReason, ...] = get_args(SqlReason)

# The only evidence this check can store: status classes and signature present/absent.
INDICATOR_EXCERPT = "\n".join(
    (
        "control request status class: 2xx",
        "control signature: absent",
        "probe request status class: 5xx",
        "probe signature: present",
    )
)
_REJECTED = "check result is outside the closed vocabulary"


@dataclass(frozen=True)
class SqlResult:
    """``outcome`` ``issue`` has no reason; every other result has one."""

    outcome: Outcome
    reason: SqlReason | None


def _unreadable(response: SearchResponse) -> SqlResult | None:
    if 300 <= response.status < 400:
        return SqlResult("inconclusive", "redirect_not_followed")
    if response.signature_present is None:
        return SqlResult("inconclusive", "signature_not_checked")
    return None


def control_stop(control: SearchResponse) -> SqlResult | None:
    """None only for a 200 control without the signature: only then may the probe be sent."""
    unreadable = _unreadable(control)
    if unreadable is not None:
        return unreadable
    if control.status != 200:  # 204, 206 and other 2xx are not a complete answer
        return SqlResult("inconclusive", "control_not_success")
    if control.signature_present is not False:
        return SqlResult("inconclusive", "control_has_signature")
    return None


def evaluate(control: SearchResponse, probe: SearchResponse) -> SqlResult:
    stopped = control_stop(control) or _unreadable(probe)
    if stopped is not None:
        return stopped
    if not 500 <= probe.status < 600:
        return SqlResult("no_issue", "probe_not_server_error")
    if probe.signature_present is not True:
        return SqlResult("no_issue", "probe_without_signature")
    return SqlResult("issue", None)


def build_evidence(result: SqlResult) -> RedactedEvidence:
    """Only an indicator has evidence, and its excerpt is a constant of this module."""
    if (result.outcome, result.reason) != ("issue", None):
        raise ValueError(_REJECTED)
    digest = hashlib.sha256(INDICATOR_EXCERPT.encode("utf-8")).hexdigest()
    return RedactedEvidence(excerpt=INDICATOR_EXCERPT, content_sha256=digest)
