"""SIMULATED ownership check: random challenge, TXT matcher over an injected offline resolver.
It proves nothing, never allows anything and never changes scope (authorization is
self-attested). Strict tests: this touches the authorization story."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

import pytest
from assets_support import FixedClock, make_view, new_backend

from vulnscope.adapters.dns_json import parse_dns_json
from vulnscope.assets import ownership
from vulnscope.assets.inventory import build_inventory
from vulnscope.assets.ownership import (
    CHALLENGE_NAME_PREFIX,
    CHALLENGE_PREFIX,
    OfflineTxtResolver,
    SimulatedOwnership,
    new_challenge,
    simulate_ownership_check,
)
from vulnscope.policy.resolver import ResolutionError

SHAPE = re.compile(r"vulnscope-simulated-ownership=[A-Za-z0-9_-]{32,64}")


class Fixture:
    def __init__(self, table: dict[str, tuple[str, ...]]) -> None:
        self.table = table
        self.calls: list[str] = []

    def txt(self, name: str) -> tuple[str, ...]:
        self.calls.append(name)
        if name not in self.table:
            raise ResolutionError("no record")
        return self.table[name]


def test_challenge_is_random_and_well_formed() -> None:
    tokens = {new_challenge() for _ in range(50)}
    assert len(tokens) == 50
    assert all(SHAPE.fullmatch(t) for t in tokens)
    assert all(t.startswith(CHALLENGE_PREFIX) for t in tokens)


def test_match_requires_the_exact_value_at_the_challenge_name() -> None:
    challenge = new_challenge()
    fx = Fixture({CHALLENGE_NAME_PREFIX + "corp.test": ("v=spf1 -all", challenge)})
    result = simulate_ownership_check("corp.test", challenge, fx)
    assert result.status == "simulated-matched"
    assert result.simulated is True
    assert fx.calls == [CHALLENGE_NAME_PREFIX + "corp.test"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.upper(),
        lambda c: c + "x",
        lambda c: c[:-1],
        lambda c: " " + c,
        lambda c: c + "\n",
        lambda c: c.replace("=", "= "),
        lambda c: '"' + c + '"',
        lambda c: c + c,
        lambda c: "",
    ],
)
def test_near_misses_do_not_match(mutate: Any) -> None:
    challenge = new_challenge()
    fx = Fixture({CHALLENGE_NAME_PREFIX + "corp.test": (mutate(challenge),)})
    assert simulate_ownership_check("corp.test", challenge, fx).status == "simulated-not-matched"


def test_a_different_challenge_or_name_does_not_match() -> None:
    a, b = new_challenge(), new_challenge()
    fx = Fixture({CHALLENGE_NAME_PREFIX + "corp.test": (a,)})
    assert simulate_ownership_check("corp.test", b, fx).status == "simulated-not-matched"
    assert simulate_ownership_check("other.test", a, fx).status == "simulated-not-matched"
    # a record at the bare name (not the challenge name) is not accepted
    fx2 = Fixture({"corp.test": (a,)})
    assert simulate_ownership_check("corp.test", a, fx2).status == "simulated-not-matched"


def test_resolver_failures_fail_closed_never_raise() -> None:
    class Hostile:
        def txt(self, name: str) -> tuple[str, ...]:
            raise RuntimeError("boom")

    assert simulate_ownership_check("corp.test", new_challenge(), Hostile()).status == (
        "simulated-not-matched"
    )

    class Weird:
        def txt(self, name: str) -> Any:
            return [b"x", 5, None, "a" * 100_000]

    assert simulate_ownership_check("corp.test", new_challenge(), Weird()).status == (
        "simulated-not-matched"
    )


@pytest.mark.parametrize(
    "domain", ["192.0.2.1", "2001:db8::1", "a.corp.test.", "*.corp.test", "", "a b"]
)
def test_only_valid_names_are_checked(domain: str) -> None:
    fx = Fixture({})
    result = simulate_ownership_check(domain, new_challenge(), fx)
    assert result.status == "simulated-not-checked"
    assert fx.calls == []


def test_malformed_challenge_is_refused() -> None:
    with pytest.raises(ValueError):
        simulate_ownership_check("corp.test", "short", Fixture({}))
    with pytest.raises(ValueError):
        simulate_ownership_check("corp.test", CHALLENGE_PREFIX + "x" * 10, Fixture({}))


def test_offline_txt_resolver_is_fed_only_by_the_fixture() -> None:
    challenge = new_challenge()
    data = json.dumps(
        [{"name": CHALLENGE_NAME_PREFIX + "corp.test", "type": "TXT", "value": challenge}]
    ).encode()
    r = OfflineTxtResolver.from_results([parse_dns_json(data)])
    assert simulate_ownership_check("corp.test", challenge, r).status == "simulated-matched"
    assert simulate_ownership_check("x.corp.test", challenge, r).status == "simulated-not-matched"


def test_everything_ownership_is_named_simulated() -> None:
    names = [n for n in dir(ownership) if not n.startswith("_")]
    suspicious = [
        n
        for n in names
        if re.search(r"owner|verif|prove|proof|attest", n, re.I)
        and "simulat" not in n.lower()
        and n not in {"SimulatedOwnership"}
    ]
    assert suspicious == []
    doc = (ownership.__doc__ or "").lower()
    assert "simulated" in doc and "proves nothing" in doc
    for status in ("simulated-matched", "simulated-not-matched", "simulated-not-checked"):
        assert status.startswith("simulated")


def test_module_cannot_decide_or_touch_the_network() -> None:
    tree = ast.parse(Path(ownership.__file__).read_text(encoding="utf-8"))
    top: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            top.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top.add(node.module)
    assert not {
        m
        for m in top
        if m.split(".")[0] in {"socket", "ssl", "http", "urllib", "httpx", "subprocess", "asyncio"}
    }
    assert not {
        m
        for m in top
        if m.startswith("vulnscope.policy.decide") or "ledger" in m or m.startswith("vulnscope.api")
    }
    assert not hasattr(SimulatedOwnership, "allowed")


async def test_a_match_never_turns_a_denial_into_an_allow_or_changes_scope() -> None:
    challenge = new_challenge()
    view = make_view()
    before = (view.scope_allow, view.scope_deny)
    dns = parse_dns_json(
        json.dumps(
            [
                {
                    "name": CHALLENGE_NAME_PREFIX + "secret.corp.test",
                    "type": "TXT",
                    "value": challenge,
                },
                {
                    "name": CHALLENGE_NAME_PREFIX + "other.example.test",
                    "type": "TXT",
                    "value": challenge,
                },
                {"name": CHALLENGE_NAME_PREFIX + "ok.corp.test", "type": "TXT", "value": challenge},
                {"name": "ok.corp.test", "type": "A", "value": "198.51.100.9"},
                {"name": "metadata.google.internal", "type": "A", "value": "192.0.2.1"},
                {"name": "secret.corp.test", "type": "A", "value": "198.51.100.10"},
                {"name": "other.example.test", "type": "A", "value": "192.0.2.77"},
                {
                    "name": CHALLENGE_NAME_PREFIX + "metadata.google.internal",
                    "type": "TXT",
                    "value": challenge,
                },
            ]
        ).encode()
    )

    async def run(with_ownership: bool) -> Any:
        return await build_inventory(
            [dns],
            engagement=view,
            clock=FixedClock(),
            chain_backend=new_backend(),
            ledger_note="t",
            ownership_challenge=challenge if with_ownership else None,
            txt_resolver=OfflineTxtResolver.from_results([dns]) if with_ownership else None,
        )

    plain, owned = await run(False), await run(True)
    assert {(a.host, a.label, a.rule_id) for a in plain.assets} == {
        (a.host, a.label, a.rule_id) for a in owned.assets
    }
    by = {a.host: a for a in owned.assets}
    assert by["secret.corp.test"].label == "excluded"
    assert by["secret.corp.test"].ownership.status == "simulated-not-checked"
    assert by["metadata.google.internal"].label == "denied"
    assert by["metadata.google.internal"].ownership.status == "simulated-not-checked"
    assert by["other.example.test"].label == "unknown"
    assert by["other.example.test"].ownership.status == "simulated-matched"
    assert by["ok.corp.test"].ownership.status == "simulated-matched"
    assert by["ok.corp.test"].label == "in-scope"
    assert all(a.ownership is None for a in plain.assets)
    assert (view.scope_allow, view.scope_deny) == before
    assert owned.ownership_challenge == challenge
