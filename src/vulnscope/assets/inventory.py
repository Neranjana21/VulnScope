"""Build the derived inventory and label every imported host through the EXISTING
``decide_and_record`` (ADR-0017).

Each distinct host (names and every address a file mentions) gets exactly one recorded
policy decision, so ``decision_seq`` is kept and rule 8 holds for allows and denials alike.
The action is kind ``"dns"`` and the adapter is ``import.<kind>|job=imp-<file hash prefix>``:
a ledger reader can tell it is a scope question about an imported name, not traffic. The
resolver is file-fed (``OfflineResolver``): nothing resolves, connects or sends.

The label is a read of the recorded decision and nothing more. It is never an ALLOW for any
later action (that needs its own decision), imported hosts never widen scope, and the
simulated ownership result sits beside the label without touching it. Exclusions and the
always-deny list come first because they are policy's own order.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

from vulnscope.adapters.common import (
    MAX_HOSTS,
    ImportedRecord,
    ImportRejected,
    ImportResult,
    PortFact,
    host_kind,
)
from vulnscope.assets.model import AssetRow, Inventory, SimulatedOwnership, SourceInfo
from vulnscope.assets.ownership import TxtResolver, simulate_ownership_check
from vulnscope.assets.provenance import provenance
from vulnscope.assets.resolver import OfflineResolver
from vulnscope.ledger.chain import ChainBackend
from vulnscope.policy.clock import Clock
from vulnscope.policy.decide_and_record import decide_and_record
from vulnscope.policy.ratelimit import InMemoryRateLimitStore
from vulnscope.policy.types import Action, EngagementPolicyView, PolicyDecision, RuleId

ACTION_KIND: Final = "dns"
_DENIED_RULES = frozenset({RuleId.DENY_ALWAYS_LIST, RuleId.DENY_PRIVATE_RANGE})


@dataclass
class _Acc:
    host: str
    first: ImportResult
    adapters: dict[str, None] = field(default_factory=dict)
    addresses: dict[str, None] = field(default_factory=dict)
    ports: dict[tuple[int, str], PortFact] = field(default_factory=dict)


def label_for(decision: PolicyDecision) -> str:
    """Closed mapping from a recorded decision to a display label. Not an authorization."""
    if decision.allowed:
        return "in-scope"
    if decision.rule_id is RuleId.EXCLUDED:
        return "excluded"
    if decision.rule_id in _DENIED_RULES:
        return "denied"
    return "unknown"


def _accumulate(results: Sequence[ImportResult]) -> dict[str, _Acc]:
    hosts: dict[str, _Acc] = {}

    def entry(host: str, result: ImportResult) -> _Acc:
        acc = hosts.get(host)
        if acc is None:
            if len(hosts) >= MAX_HOSTS:
                raise ImportRejected("too_many_hosts")
            acc = hosts[host] = _Acc(host, result)
        acc.adapters[result.adapter] = None
        return acc

    for result in results:
        for record in result.records:
            _merge(entry(record.host, result), record)
            for address in record.addresses:  # an address in a file is an asset of its own
                entry(address, result)
    return hosts


def _merge(acc: _Acc, record: ImportedRecord) -> None:
    for address in record.addresses:
        acc.addresses[address] = None
    for port in record.ports:
        acc.ports[(port.port, port.proto)] = port


async def build_inventory(
    results: Sequence[ImportResult],
    *,
    engagement: EngagementPolicyView,
    clock: Clock,
    chain_backend: ChainBackend,
    ledger_note: str,
    actor: str = "system",
    ownership_challenge: str | None = None,
    txt_resolver: TxtResolver | None = None,
) -> Inventory:
    if engagement.profile != "standard":
        raise ValueError("imports are labelled under the standard profile only")
    hosts = _accumulate(results)
    resolver = OfflineResolver.from_results(results)
    store = InMemoryRateLimitStore(max_keys=4 * MAX_HOSTS, max_keys_per_engagement=2 * MAX_HOSTS)
    rows: list[AssetRow] = []
    for host in sorted(hosts):
        acc = hosts[host]
        action = Action(
            kind=ACTION_KIND,
            target=host,
            adapter=f"{acc.first.adapter}|job=imp-{acc.first.sha256[:24]}",
        )
        decision = await decide_and_record(
            action,
            engagement,
            clock.now(),
            resolver=resolver,
            clock=clock,
            rate_limit_store=store,
            chain_backend=chain_backend,
            actor=actor,
        )
        if decision.ledger_seq is None:  # cannot happen; never invent a reference
            raise RuntimeError("decision was not recorded")
        label = label_for(decision)
        ownership: SimulatedOwnership | None = None
        if (
            ownership_challenge is not None
            and txt_resolver is not None
            and host_kind(host) == "name"
        ):
            if label in ("denied", "excluded"):
                ownership = SimulatedOwnership(host, "simulated-not-checked")
            else:
                ownership = simulate_ownership_check(host, ownership_challenge, txt_resolver)
        adapters = tuple(acc.adapters)
        rows.append(
            AssetRow(
                host=host,
                kind=host_kind(host),
                addresses=tuple(acc.addresses),
                ports=tuple(sorted(acc.ports.values(), key=lambda p: (p.port, p.proto))),
                adapters=adapters,
                provenance=provenance(adapters[0], None),
                label=label,
                rule_id=decision.rule_id.value,
                decision_seq=decision.ledger_seq,
                ownership=ownership,
            )
        )
    sources = tuple(
        SourceInfo(r.adapter, r.sha256, r.size_bytes, len(r.records), r.rejected_total)
        for r in results
    )
    return Inventory(
        sources=sources,
        assets=tuple(rows),
        ledger_note=ledger_note,
        ownership_challenge=ownership_challenge if txt_resolver is not None else None,
    )
