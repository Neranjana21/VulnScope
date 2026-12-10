"""Derived inventory: every imported host goes through the existing decide_and_record
(action kind "dns", adapter import.*), is labelled from the recorded decision, and nothing
about a label is ever an ALLOW for later action."""

from __future__ import annotations

import json
from typing import Any

import pytest
from assets_support import FixedClock, make_view, new_backend

from vulnscope.adapters.ct_json import parse_ct_json
from vulnscope.adapters.dns_json import parse_dns_json
from vulnscope.adapters.nmap_xml import parse_nmap_xml
from vulnscope.assets.inventory import build_inventory
from vulnscope.assets.model import Inventory
from vulnscope.assets.resolver import OfflineResolver
from vulnscope.policy.resolver import ResolutionError


def _ct(*names: str) -> Any:
    return parse_ct_json(json.dumps([{"common_name": n} for n in names]).encode())


def _dns(*records: tuple[str, str, str]) -> Any:
    return parse_dns_json(
        json.dumps([{"name": n, "type": t, "value": v} for n, t, v in records]).encode()
    )


async def _build(results: list[Any], view: Any = None, backend: Any = None) -> Inventory:
    return await build_inventory(
        results,
        engagement=view or make_view(),
        clock=FixedClock(),
        chain_backend=backend or new_backend(),
        ledger_note="test ledger",
    )


def _row(inv: Inventory, host: str) -> Any:
    return next(a for a in inv.assets if a.host == host)


async def test_labels_come_from_recorded_decisions() -> None:
    results = [
        _ct("www.corp.test", "secret.corp.test", "other.example.test", "metadata.google.internal"),
        _dns(
            ("www.corp.test", "A", "198.51.100.7"),
            ("evil.corp.test", "A", "169.254.169.254"),
            ("excl.corp.test", "A", "203.0.113.5"),
        ),
    ]
    backend = new_backend()
    inv = await _build(results, backend=backend)
    assert _row(inv, "www.corp.test").label == "in-scope"
    assert _row(inv, "secret.corp.test").label == "excluded"
    assert _row(inv, "other.example.test").label == "unknown"
    assert _row(inv, "metadata.google.internal").label == "denied"
    assert _row(inv, "metadata.google.internal").rule_id == "DENY_ALWAYS_LIST"
    assert _row(inv, "evil.corp.test").label == "denied"  # name resolves to link-local
    assert _row(inv, "excl.corp.test").label == "excluded"  # resolves into an excluded CIDR
    # an address mentioned in a file is its own asset and is decided too
    assert _row(inv, "198.51.100.7").label == "in-scope"
    assert _row(inv, "169.254.169.254").label == "unknown"  # not covered by scope.allow
    assert _row(inv, "203.0.113.5").label == "excluded"
    # every decision is in the ledger and every row points at its sequence number
    entries = [e async for e in backend.read("engagement:eng-assets-1")]
    assert len(entries) == len(inv.assets)
    assert sorted(a.decision_seq for a in inv.assets) == [e.seq for e in entries]
    for entry in entries:
        assert entry.kind == "policy.decision"
        action = entry.payload["action"]
        assert action["kind"] == "dns"
        assert str(action["adapter"]).startswith("import.")
    for row in inv.assets:
        entry = entries[row.decision_seq]
        assert entry.payload["rule_id"] == row.rule_id
        assert entry.payload["action"]["host"] == row.host


async def test_always_deny_beats_a_scope_allow_that_covers_it() -> None:
    view = make_view(scope_allow=("169.254.0.0/16", "*.corp.test"))
    inv = await _build([_ct("metadata.google.internal")], view)
    assert _row(inv, "metadata.google.internal").label == "denied"
    only_ip = parse_nmap_xml(
        b'<nmaprun><host><address addr="169.254.169.254" addrtype="ipv4"/></host></nmaprun>'
    )
    inv2 = await _build([only_ip], view)
    row = _row(inv2, "169.254.169.254")
    assert (row.label, row.rule_id) == ("denied", "DENY_ALWAYS_LIST")


async def test_exclusions_beat_inclusions() -> None:
    view = make_view(scope_allow=("*.corp.test",), scope_deny=("*.corp.test",))
    inv = await _build([_ct("a.corp.test")], view)
    assert _row(inv, "a.corp.test").label == "excluded"


async def test_name_in_scope_without_an_address_is_unknown_not_in_scope() -> None:
    inv = await _build([_ct("www.corp.test")])
    row = _row(inv, "www.corp.test")
    assert row.label == "unknown"
    assert row.rule_id == "RESOLUTION_FAILED"


async def test_duplicates_merge_and_decide_once() -> None:
    backend = new_backend()
    results = [
        _ct("www.corp.test", "WWW.corp.test"),
        _dns(("www.corp.test", "A", "198.51.100.7")),
        parse_nmap_xml(
            b'<nmaprun><host><address addr="198.51.100.7" addrtype="ipv4"/><hostnames>'
            b'<hostname name="www.corp.test"/></hostnames><ports>'
            b'<port protocol="tcp" portid="80"><state state="open"/></port>'
            b"</ports></host></nmaprun>"
        ),
    ]
    inv = await _build(results, backend=backend)
    hosts = [a.host for a in inv.assets]
    assert sorted(hosts) == ["198.51.100.7", "www.corp.test"]
    row = _row(inv, "www.corp.test")
    assert row.adapters == ("import.ct_json", "import.dns_json", "import.nmap_xml")
    assert [(p.port, p.proto) for p in row.ports] == [(80, "tcp")]
    assert await backend.record_count("engagement:eng-assets-1") == 2


async def test_provenance_is_imported_for_every_row() -> None:
    inv = await _build([_ct("www.corp.test"), _dns(("www.corp.test", "A", "198.51.100.7"))])
    assert {a.provenance for a in inv.assets} == {"imported"}


async def test_sources_carry_the_file_hash_and_adapter() -> None:
    ct = _ct("www.corp.test")
    inv = await _build([ct])
    assert [(s.adapter, s.sha256) for s in inv.sources] == [(ct.adapter, ct.sha256)]
    action_adapter = None
    backend = new_backend()
    await _build([ct], backend=backend)
    async for entry in backend.read("engagement:eng-assets-1"):
        action_adapter = entry.payload["action"]["adapter"]
    assert action_adapter == f"import.ct_json|job=imp-{ct.sha256[:24]}"


async def test_imported_hosts_never_widen_scope() -> None:
    view = make_view()
    before = (view.scope_allow, view.scope_deny, view.expected_ip_ranges)
    await _build(
        [_ct("newhost.corp.test", "x.other.test"), _dns(("x.other.test", "A", "192.0.2.4"))], view
    )
    assert (view.scope_allow, view.scope_deny, view.expected_ip_ranges) == before
    # a later decision about a host that was only imported is unchanged: out of scope stays so
    inv = await _build([_ct("x.other.test"), _dns(("x.other.test", "A", "192.0.2.4"))], view)
    assert _row(inv, "x.other.test").label == "unknown"


async def test_a_label_is_not_an_allow() -> None:
    inv = await _build([_ct("www.corp.test"), _dns(("www.corp.test", "A", "198.51.100.7"))])
    row = _row(inv, "www.corp.test")
    assert row.label == "in-scope"
    assert not hasattr(row, "allowed") and not hasattr(row, "allow")
    # the later action needs its own decision and its own record
    backend = new_backend()
    from vulnscope.policy.decide_and_record import decide_and_record
    from vulnscope.policy.ratelimit import InMemoryRateLimitStore
    from vulnscope.policy.types import Action

    d = await decide_and_record(
        Action(kind="http", target="http://www.corp.test/", adapter="devpath.later"),
        make_view(status="revoked"),
        FixedClock().now(),
        resolver=OfflineResolver({}),
        clock=FixedClock(),
        rate_limit_store=InMemoryRateLimitStore(),
        chain_backend=backend,
        actor="system",
    )
    assert not d.allowed  # the inventory label did not carry over to a revoked engagement


@pytest.mark.parametrize("status", ["revoked", "expired", "pending"])
async def test_non_active_engagement_labels_nothing_in_scope(status: str) -> None:
    inv = await _build(
        [_ct("www.corp.test"), _dns(("www.corp.test", "A", "198.51.100.7"))],
        make_view(status=status),
    )
    assert all(a.label != "in-scope" for a in inv.assets)
    assert all(a.label == "unknown" for a in inv.assets)


async def test_expired_window_labels_nothing_in_scope() -> None:
    inv = await _build(
        [_ct("www.corp.test")],
        make_view(
            window_not_before=FixedClock().now().replace(year=2020),
            window_not_after=FixedClock().now().replace(year=2021),
        ),
    )
    assert all(a.label == "unknown" for a in inv.assets)


async def test_lab_profile_is_refused() -> None:
    with pytest.raises(ValueError):
        await _build([_ct("www.corp.test")], make_view(profile="lab"))


async def test_loopback_and_private_literals_are_not_in_scope_by_import() -> None:
    nmap = parse_nmap_xml(
        b'<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/></host>'
        b'<host><address addr="10.0.0.5" addrtype="ipv4"/></host></nmaprun>'
    )
    inv = await _build([nmap])
    assert {a.label for a in inv.assets} <= {"unknown", "denied"}


async def test_host_cap_fails_closed() -> None:
    from vulnscope.adapters.common import MAX_HOSTS, ImportRejected

    first = _ct(*[f"a{i}.corp.test" for i in range(MAX_HOSTS)])
    second = _ct("one-more.corp.test")
    with pytest.raises(ImportRejected) as info:
        await _build([first, second])
    assert info.value.code == "too_many_hosts"


async def test_ledger_failure_propagates_and_no_label_is_invented() -> None:
    class Boom:
        async def head(self, chain_id: str) -> None:
            raise RuntimeError("ledger down")

    with pytest.raises(RuntimeError):
        await build_inventory(
            [_ct("www.corp.test")],
            engagement=make_view(),
            clock=FixedClock(),
            chain_backend=Boom(),
            ledger_note="x",  # type: ignore[arg-type]
        )


def test_offline_resolver_answers_only_from_files() -> None:
    r = OfflineResolver.from_results(
        [
            _dns(
                ("a.corp.test", "A", "192.0.2.1"),
                ("b.corp.test", "CNAME", "a.corp.test"),
                ("c.corp.test", "CNAME", "d.corp.test"),
                ("d.corp.test", "CNAME", "c.corp.test"),
            )
        ]
    )
    assert r.resolve("a.corp.test") == ("192.0.2.1",)
    assert r.resolve("b.corp.test") == ("192.0.2.1",)
    for missing in ("zzz.corp.test", "c.corp.test"):  # unknown name and a CNAME loop
        with pytest.raises(ResolutionError):
            r.resolve(missing)
