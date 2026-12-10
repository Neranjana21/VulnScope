"""Plain frozen data for the derived inventory. Pure: no I/O, no imports from other layers
except the adapter data types. Every string here came from a hostile file or is a constant;
the report renderer escapes it."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from vulnscope.adapters.common import PortFact

Label = Literal["in-scope", "excluded", "denied", "unknown"]
LABELS: Final = ("in-scope", "excluded", "denied", "unknown")
Provenance = Literal["imported", "detected", "validated", "confirmed"]

OWNERSHIP_STATUSES: Final = (
    "simulated-matched",
    "simulated-not-matched",
    "simulated-not-checked",
)


@dataclass(frozen=True)
class SimulatedOwnership:
    """Result of the SIMULATED offline ownership check. It proves nothing."""

    domain: str
    status: str  # one of OWNERSHIP_STATUSES
    simulated: Literal[True] = True


@dataclass(frozen=True)
class SourceInfo:
    adapter: str
    sha256: str  # of the supplied file
    size_bytes: int
    accepted: int  # hosts kept from this file
    rejected: int  # values dropped (counted, never stored)


@dataclass(frozen=True)
class AssetRow:
    host: str
    kind: Literal["name", "ip"]
    addresses: tuple[str, ...]
    ports: tuple[PortFact, ...]
    adapters: tuple[str, ...]  # import adapters that mentioned it, in first-seen order
    provenance: str  # derived by assets.provenance; imports are always "imported"
    label: str  # one of LABELS; NEVER an authorization
    rule_id: str  # the recorded policy rule that produced the label
    decision_seq: int  # ledger sequence of the recorded import scope decision
    ownership: SimulatedOwnership | None = None


@dataclass(frozen=True)
class Inventory:
    sources: tuple[SourceInfo, ...]
    assets: tuple[AssetRow, ...]
    ledger_note: str  # where decision_seq points (e.g. "in-memory ledger of this run")
    ownership_challenge: str | None = None
