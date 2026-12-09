"""Contextual CVSS v4.0 scoring and a separate priority (ADR-0015). Pure, offline, no I/O.

Preliminary. The base vector is a static, assessor-assigned judgment for the SQL error
indicator only; the context (security requirements, modified metrics, threat E, exposure,
asset criticality) comes from an offline fixture and is operator or our judgment, never
observed or measured. No live threat intelligence is used. An unset E is scored as the
worst case (A) by the CVSS v4.0 rules. The CVSS numbers come from the unmodified ``cvss``
package; the priority is separate and uses fixed rules over the facts passed in.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from cvss import CVSS4  # type: ignore[import-untyped]

from vulnscope.models.schemas.finding import (
    UNSCORED,
    UNSCORED_UNKNOWN_INPUTS,
    CvssInfo,
    Priority,
)
from vulnscope.validate.context import AssetContext

# Assessor-assigned and static. VC:L is a judgment: the error alone does not prove data access.
BASE_VECTOR: Final = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
VERSION: Final = "4.0"
SOURCE: Final = "assessor base vector + offline context fixture (judgment, not measured)"
POLICY_VERSION: Final = "devpath-priority-1"
KEV_EPSS_NOTE: Final = (
    "kev and epss: not applicable or unknown. This finding has no CVE identifier and no live "
    "feed was consulted, so no KEV or EPSS value is used."
)
_BANDS: Final = ("P1", "P2", "P3", "P4")
_START_BAND: Final = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 3}
_WHEN: Final = {
    "P1": "patch first, ahead of other planned work",
    "P2": "patch in the next release cycle",
    "P3": "patch in planned work",
    "P4": "patch when convenient",
}
_ORDER: Final = ("CR", "IR", "AR")


@dataclass(frozen=True)
class Assessment:
    base_vector: str
    base_score: float
    base_severity: str
    vector: str
    score: float
    severity: str
    nomenclature: str  # CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE: the metric groups actually set
    snapshot: str  # the context fixture version
    band: str
    reasons: tuple[str, ...]
    unknown_inputs: tuple[str, ...]


@dataclass(frozen=True)
class ScoredFields:
    """The values for the existing finding columns ``cvss``, ``priority`` and ``severity``."""

    cvss: CvssInfo
    priority: Priority
    severity: str | None


def score_vector(vector: str) -> tuple[float, str]:
    """Score and lower-case qualitative severity from the library, which raises on a bad vector."""
    parsed = CVSS4(vector)
    return float(parsed.base_score), str(parsed.severity).lower()


def _vector(context: AssetContext) -> tuple[str, str]:
    tail: list[str] = []
    if context.threat_e is not None:
        tail.append(f"E:{context.threat_e}")
    tail += [f"{name}:{value}" for name, value in context.requirements]
    tail += [f"{name}:{value}" for name, value in context.modified]
    threat = context.threat_e is not None
    environment = bool(context.requirements or context.modified)
    name = "CVSS-B" + ("T" if threat else "") + ("E" if environment else "")
    return "/".join([BASE_VECTOR, *tail]), name


def prioritise(severity: str, context: AssetContext) -> tuple[str, tuple[str, ...]]:
    """Fixed rules: the band starts from the contextual severity and rises one step only if
    the fixture states internet exposure AND high asset criticality (none severity: no rise)."""
    index = _START_BAND[severity]
    reasons = [
        f"Starting band {_BANDS[index]} from the contextual CVSS v4.0 severity ({severity}).",
    ]
    states = context.exposure is not None and context.asset_criticality is not None
    if (
        severity != "none"
        and context.exposure == "internet"
        and context.asset_criticality == "high"
    ):
        index = max(0, index - 1)
        reasons.append(
            f"Raised one band to {_BANDS[index]}: the offline fixture states internet exposure "
            "and high asset criticality. Both are operator or assessor judgment from an offline "
            "fixture, not observed or measured."
        )
    elif states:
        reasons.append(
            "Not raised: the offline fixture gives exposure and asset criticality (judgment, "
            "not observed or measured), but the rule needs internet exposure and high "
            "asset criticality."
        )
    else:
        reasons.append(
            "No exposure or asset-criticality adjustment: the offline fixture does not give both."
        )
    reasons.append(
        "Exploitation was not tested: this is an error-based indicator only and no impact is shown."
    )
    reasons.append("No KEV or EPSS adjustment: no CVE and no live feed, so both are unknown.")
    return _BANDS[index], tuple(reasons)


def _unknown_inputs(context: AssetContext) -> tuple[str, ...]:
    unknown = ["kev", "epss"]
    if context.asset_criticality is None:
        unknown.append("asset_criticality")
    if context.exposure is None:
        unknown.append("exposure")
    if context.threat_e is None:
        unknown.append("exploit_maturity")
    given = {name for name, _ in context.requirements}
    unknown += [f"security_requirement_{name}" for name in _ORDER if name not in given]
    if not context.modified:
        unknown.append("modified_base_metrics")
    return tuple(unknown)


def assess(context: AssetContext) -> Assessment:
    vector, nomenclature = _vector(context)
    base_score, base_severity = score_vector(BASE_VECTOR)
    score, severity = score_vector(vector)
    band, reasons = prioritise(severity, context)
    return Assessment(
        base_vector=BASE_VECTOR,
        base_score=base_score,
        base_severity=base_severity,
        vector=vector,
        score=score,
        severity=severity,
        nomenclature=nomenclature,
        snapshot=context.version,
        band=band,
        reasons=reasons,
        unknown_inputs=_unknown_inputs(context),
    )


def directive(band: str) -> str:
    """Fixed patch directive text for a priority band (a derived display, never stored)."""
    if band not in _WHEN:
        raise ValueError("no directive for this band")
    return (
        f"{band} ({_WHEN[band]}): an SQL error indicator was observed on the search route "
        "(GET /rest/products/search, parameter q). An SQL cause is likely but unproven, and "
        "exploitation was not tested. Review the code behind this route; if it builds SQL "
        "from user input, use a parameterised query, return a generic error instead of "
        "database error text, then run the check again. The priority comes from fixed rules "
        "over an offline fixture, not from CVSS alone."
    )


def expected_fields(context: AssetContext | None, *, sql_indicator: bool) -> ScoredFields:
    """What the finding columns must hold. Only the SQL indicator, and only with a context, is
    scored; everything else keeps the ADR-0012 placeholder."""
    if not sql_indicator or context is None:
        return ScoredFields(
            cvss=CvssInfo(version=UNSCORED, score=None, vector="", source="none", snapshot="none"),
            priority=Priority(
                band=UNSCORED,
                reasons=[],
                policy_version="none",
                unknown_inputs=list(UNSCORED_UNKNOWN_INPUTS),
            ),
            severity=None,
        )
    result = assess(context)
    return ScoredFields(
        cvss=CvssInfo(
            version=VERSION,
            vector=result.vector,
            score=result.score,
            source=SOURCE,
            snapshot=result.snapshot,
        ),
        priority=Priority(
            band=result.band,
            reasons=list(result.reasons),
            policy_version=POLICY_VERSION,
            unknown_inputs=list(result.unknown_inputs),
        ),
        severity=result.severity,
    )
