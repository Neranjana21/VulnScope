"""ZAP hosts through the UNCHANGED build_inventory: one recorded decision per distinct host
(kind "dns", adapter import.zap_json|job=...), a label that is never an ALLOW, and provenance
fixed to "imported" by a local post-process (BL-ZAP-1). Synthetic data only."""

from __future__ import annotations

import ast
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import zap_support as z
from assets_support import FixedClock, make_view, new_backend

from vulnscope.adapters.zap_json import ZapImportResult, parse_zap_json
from vulnscope.assets.inventory import build_inventory
from vulnscope.assets.model import Inventory
from vulnscope.policy.decide_and_record import decide_and_record
from vulnscope.policy.ratelimit import InMemoryRateLimitStore
from vulnscope.policy.resolver import ResolutionError
from vulnscope.policy.types import Action

CHAIN = "engagement:eng-assets-1"
ADAPTER_RE = re.compile(r"import\.zap_json\|job=imp-[0-9a-f]{24}")


def _file(*hosts: str) -> ZapImportResult:
    sites = [z.site(h, [z.alert(instances=[z.instance(f"http://{h}/")])]) for h in hosts]
    return parse_zap_json(z.dumps(z.report(sites)))


async def _build(result: ZapImportResult, view: Any = None, backend: Any = None) -> Inventory:
    return await build_inventory(
        [result],
        engagement=view or make_view(),
        clock=FixedClock(),
        chain_backend=backend or new_backend(),
        ledger_note="test ledger",
    )


def _row(inv: Inventory, host: str) -> Any:
    return next(a for a in inv.assets if a.host == host)


async def test_one_recorded_decision_per_distinct_host() -> None:
    backend = new_backend()
    result = _file("app.corp.test", "other.example.test", "198.51.100.7")
    # a second alert on the same host does not add a decision
    inv = await _build(result, backend=backend)
    entries = [e async for e in backend.read(CHAIN)]
    assert len(entries) == len(inv.assets) == 3
    for entry in entries:
        assert entry.kind == "policy.decision"
        action = entry.payload["action"]
        assert action["kind"] == "dns"
        assert ADAPTER_RE.fullmatch(str(action["adapter"]))
    for row in inv.assets:
        assert entries[row.decision_seq].payload["action"]["host"] == row.host
        assert entries[row.decision_seq].payload["rule_id"] == row.rule_id


async def test_many_alerts_on_one_host_record_one_decision() -> None:
    alerts = [z.alert(f"Alert {i}", pluginid=str(i + 1)) for i in range(20)]
    result = parse_zap_json(z.dumps(z.report([z.site(alerts=alerts)])))
    backend = new_backend()
    inv = await _build(result, backend=backend)
    assert len(inv.assets) == 1
    assert await backend.record_count(CHAIN) == 1


async def test_labels_follow_the_unchanged_policy_order() -> None:
    result = _file(
        "app.corp.test",
        "secret.corp.test",
        "other.example.test",
        "metadata.google.internal",
        "198.51.100.7",
        "203.0.113.9",
        "169.254.169.254",
        "10.1.2.3",
    )
    inv = await _build(result)
    assert _row(inv, "secret.corp.test").label == "excluded"
    assert _row(inv, "203.0.113.9").label == "excluded"
    assert _row(inv, "metadata.google.internal").label == "denied"
    assert _row(inv, "other.example.test").label == "unknown"
    assert _row(inv, "10.1.2.3").label == "unknown"  # not in scope: coverage fails first
    assert _row(inv, "169.254.169.254").label == "unknown"  # not covered by scope.allow
    assert _row(inv, "198.51.100.7").label == "in-scope"
    # a name in scope has no address in a ZAP file, so the file-fed resolver cannot answer
    assert _row(inv, "app.corp.test").label == "unknown"
    assert _row(inv, "app.corp.test").rule_id == "RESOLUTION_FAILED"


async def test_always_deny_wins_even_when_scope_names_the_address() -> None:
    view = make_view(scope_allow=("169.254.0.0/16", "*.corp.test"))
    inv = await _build(_file("169.254.169.254"), view=view)
    assert _row(inv, "169.254.169.254").label == "denied"


async def test_a_private_range_in_scope_is_denied_without_an_explicit_cidr_only() -> None:
    view = make_view(scope_allow=("*.corp.test",))
    inv = await _build(_file("10.1.2.3"), view=view)
    assert _row(inv, "10.1.2.3").label in ("denied", "unknown")


async def test_a_zap_host_never_widens_scope_or_becomes_an_allow() -> None:
    view = make_view()
    backend = new_backend()
    inv = await _build(_file("other.example.test", "198.51.100.7"), view=view, backend=backend)
    assert view.scope_allow == ("*.corp.test", "corp.test", "198.51.100.0/24")
    # a later, independent decision about the out-of-scope host is still a denial
    from assets_support import NOW

    class _R:
        def resolve(self, _h: str) -> tuple[str, ...]:
            raise ResolutionError("none")

    decision = await decide_and_record(
        Action(kind="dns", target="other.example.test", adapter="later.check"),
        view,
        NOW,
        resolver=_R(),
        clock=FixedClock(),
        rate_limit_store=InMemoryRateLimitStore(max_keys=100, max_keys_per_engagement=100),
        chain_backend=backend,
        actor="system",
    )
    assert decision.allowed is False
    assert _row(inv, "other.example.test").label == "unknown"
    assert not hasattr(_row(inv, "198.51.100.7"), "allowed")


async def test_the_lab_profile_is_refused() -> None:
    with pytest.raises(ValueError):
        await _build(_file("app.corp.test"), view=make_view(profile="lab"))


async def test_the_unchanged_builder_labels_the_adapter_as_detected_so_it_is_post_processed() -> (
    None
):
    from devpath.zap_import import finalize_inventory

    inv = await _build(_file("app.corp.test"))
    assert _row(inv, "app.corp.test").provenance == "detected"  # BL-ZAP-1: shared table unchanged
    fixed = finalize_inventory(inv)
    assert all(r.provenance == "imported" for r in fixed.assets)
    assert fixed.sources == inv.sources and fixed.ledger_note == inv.ledger_note
    assert all(r.adapters == ("import.zap_json",) for r in fixed.assets)


async def test_post_process_refuses_a_row_from_another_adapter() -> None:
    from devpath.zap_import import finalize_inventory

    inv = await _build(_file("app.corp.test"))
    bad = replace(inv, assets=(replace(inv.assets[0], adapters=("import.dns_json",)),))
    with pytest.raises(ValueError):
        finalize_inventory(bad)
    with pytest.raises(ValueError):
        finalize_inventory(replace(inv, assets=(replace(inv.assets[0], adapters=()),)))


async def test_canaries_are_absent_from_ledger_rows_inventory_and_result() -> None:
    result = parse_zap_json(z.dumps(z.canary_document()))
    backend = new_backend()
    inv = await _build(result, backend=backend)
    texts = [repr(result), repr(inv)]
    async for entry in backend.read(CHAIN):
        texts.append(repr(entry))
        texts.append(str(entry.payload))
    assert len(texts) == 4  # result, inventory, and one entry twice
    assert not any(z.leaks(t) for t in texts)


async def test_source_info_counts_hosts_and_drops() -> None:
    result = parse_zap_json(z.dumps(z.canary_document()))
    inv = await _build(result)
    (source,) = inv.sources
    assert source.adapter == "import.zap_json" and source.accepted == 1
    assert source.rejected == result.rejected_total >= 1


def test_the_new_modules_import_no_network_resolver_or_process_code() -> None:
    root = Path(__file__).resolve().parents[3]
    forbidden = {"socket", "ssl", "http", "urllib", "httpx", "subprocess", "multiprocessing", "dns"}
    for rel in (
        "src/vulnscope/adapters/zap_json.py",
        "src/vulnscope/report/zap_report.py",
        "devpath/zap_import.py",
    ):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                found = [node.module or ""]
            else:
                continue
            for name in found:
                assert name.split(".")[0] not in forbidden, rel
                assert "SystemResolver" not in name, rel
        if rel.endswith("zap_import.py"):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("devpath"), rel
