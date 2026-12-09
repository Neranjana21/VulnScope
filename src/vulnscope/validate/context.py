"""Offline asset and threat context for contextual CVSS v4.0 scoring (ADR-0015). Pure.

The context is an operator or assessor judgment taken from a synthetic offline fixture. It is
not observed or measured, and no live threat intelligence is consulted. This module only
parses bytes it is given: it never opens a file or touches the network. Parsing fails closed
with a fixed code that never echoes the input; missing, malformed, oversized or unknown-field
input is refused, and nothing is defaulted.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Final, NoReturn

MAX_CONTEXT_BYTES: Final = 4096
CODES: Final = (
    "context_too_large",
    "context_malformed",
    "context_unknown_field",
    "context_missing_field",
    "context_invalid_value",
)
_VERSION = re.compile(r"[A-Za-z0-9._-]{1,64}")
_TOP = frozenset(
    {
        "schema_version",
        "version",
        "security_requirements",
        "modified_base_metrics",
        "threat",
        "exposure",
        "asset_criticality",
    }
)
_REQUIREMENTS: Final = ("CR", "IR", "AR")
_REQUIREMENT_VALUES = frozenset("HML")
_MODIFIED: Final[dict[str, frozenset[str]]] = {
    "MAV": frozenset("NALP"),
    "MAC": frozenset("LH"),
    "MAT": frozenset("NP"),
    "MPR": frozenset("NLH"),
    "MUI": frozenset("NPA"),
    "MVC": frozenset("NLH"),
    "MVI": frozenset("NLH"),
    "MVA": frozenset("NLH"),
    "MSC": frozenset("NLH"),
    "MSI": frozenset("NLHS"),
    "MSA": frozenset("NLHS"),
}
_THREAT_E = frozenset("APU")
_EXPOSURE = frozenset({"internet", "internal", "local"})
_CRITICALITY = frozenset({"high", "medium", "low"})


class ContextError(ValueError):
    """``code`` is one of ``CODES``. The message is the code: it never carries input text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AssetContext:
    """Every field except ``version`` is optional; whatever is absent is an unknown input."""

    version: str
    requirements: tuple[tuple[str, str], ...] = ()
    modified: tuple[tuple[str, str], ...] = ()
    threat_e: str | None = None
    exposure: str | None = None
    asset_criticality: str | None = None


def _fail(code: str) -> NoReturn:
    raise ContextError(code)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            _fail("context_malformed")
        seen[key] = value
    return seen


def _no_constant(_: str) -> NoReturn:
    _fail("context_malformed")


def _load(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_CONTEXT_BYTES:
        _fail("context_too_large")
    try:
        loaded = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail("context_malformed")
    if not isinstance(loaded, dict):
        _fail("context_malformed")
    return loaded


def _object(value: object, allowed: frozenset[str] | tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict) or not value:
        _fail("context_invalid_value")
    if any(key not in allowed for key in value):
        _fail("context_unknown_field")
    return value


def _choice(value: object, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        _fail("context_invalid_value")
    return value


def parse_context(raw: bytes) -> AssetContext:
    data = _load(raw)
    if any(key not in _TOP for key in data):
        _fail("context_unknown_field")
    if "schema_version" not in data or "version" not in data:
        _fail("context_missing_field")
    schema = data["schema_version"]
    if type(schema) is not int or schema != 1:
        _fail("context_invalid_value")
    version = data["version"]
    if not isinstance(version, str) or _VERSION.fullmatch(version) is None:
        _fail("context_invalid_value")

    requirements: tuple[tuple[str, str], ...] = ()
    if "security_requirements" in data:
        given = _object(data["security_requirements"], _REQUIREMENTS)
        requirements = tuple(
            (name, _choice(given[name], _REQUIREMENT_VALUES))
            for name in _REQUIREMENTS
            if name in given
        )
    modified: tuple[tuple[str, str], ...] = ()
    if "modified_base_metrics" in data:
        given = _object(data["modified_base_metrics"], tuple(_MODIFIED))
        modified = tuple((n, _choice(given[n], _MODIFIED[n])) for n in _MODIFIED if n in given)
    threat_e: str | None = None
    if "threat" in data:
        given = _object(data["threat"], ("E",))
        threat_e = _choice(given["E"], _THREAT_E)
    exposure = _choice(data["exposure"], _EXPOSURE) if "exposure" in data else None
    criticality = (
        _choice(data["asset_criticality"], _CRITICALITY) if "asset_criticality" in data else None
    )
    return AssetContext(
        version=version,
        requirements=requirements,
        modified=modified,
        threat_e=threat_e,
        exposure=exposure,
        asset_criticality=criticality,
    )
