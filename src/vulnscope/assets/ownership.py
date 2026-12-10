"""SIMULATED ownership check, offline. It proves nothing.

A random challenge token and a TXT-record matcher run against an INJECTED resolver that is
fed from an offline fixture (synthetic data). No live DNS is ever made. A "matched" result
says only that the fixture contained the token; it is NOT proof of control of a domain. It
never turns a denial into an allow, never changes scope, never calls the policy and never
writes the ledger: authorization remains self-attested.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Iterable
from typing import Final, Protocol

from vulnscope.adapters.common import ImportResult, canonical_host, host_kind
from vulnscope.adapters.dns_json import CHALLENGE_NAME_PREFIX, CHALLENGE_PREFIX
from vulnscope.assets.model import SimulatedOwnership
from vulnscope.policy.resolver import ResolutionError

__all__ = [
    "CHALLENGE_NAME_PREFIX",
    "CHALLENGE_PREFIX",
    "OfflineTxtResolver",
    "SimulatedOwnership",
    "TxtResolver",
    "is_valid_challenge",
    "new_challenge",
    "simulate_ownership_check",
]

_TOKEN_CHARS: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
MAX_TXT_VALUES: Final = 32
MAX_TXT_LEN: Final = 255


class TxtResolver(Protocol):
    def txt(self, name: str) -> tuple[str, ...]: ...


class OfflineTxtResolver:
    """TXT answers only from the supplied fixture (challenge-shaped records)."""

    def __init__(self, table: dict[str, tuple[str, ...]]) -> None:
        self._table = dict(table)

    @classmethod
    def from_results(cls, results: Iterable[ImportResult]) -> OfflineTxtResolver:
        table: dict[str, list[str]] = {}
        for result in results:
            for name, value in result.txt:
                table.setdefault(name, []).append(value)
        return cls({k: tuple(v) for k, v in table.items()})

    def txt(self, name: str) -> tuple[str, ...]:
        if name not in self._table:
            raise ResolutionError("no TXT record in the supplied fixture")
        return self._table[name]


def new_challenge() -> str:
    return CHALLENGE_PREFIX + secrets.token_urlsafe(32)


def is_valid_challenge(challenge: object) -> bool:
    if not isinstance(challenge, str) or not challenge.startswith(CHALLENGE_PREFIX):
        return False
    token = challenge[len(CHALLENGE_PREFIX) :]
    return 16 <= len(token) <= 64 and all(c in _TOKEN_CHARS for c in token)


def simulate_ownership_check(
    domain: str, challenge: str, resolver: TxtResolver
) -> SimulatedOwnership:
    """SIMULATED. Looks only at ``_vulnscope-challenge.<domain>`` through ``resolver``.

    A resolver failure or odd answer is "not matched", never an exception and never a match."""
    if not is_valid_challenge(challenge):
        raise ValueError("malformed challenge")
    host = canonical_host(domain)
    if host is None or host_kind(host) != "name" or host != domain:
        return SimulatedOwnership(
            domain if isinstance(domain, str) else "", "simulated-not-checked"
        )
    try:
        answers = resolver.txt(CHALLENGE_NAME_PREFIX + host)
    except Exception:  # noqa: BLE001 - any failure of the injected resolver is "not matched"
        return SimulatedOwnership(host, "simulated-not-matched")
    matched = False
    if isinstance(answers, tuple | list):
        for value in list(answers)[:MAX_TXT_VALUES]:
            if (
                isinstance(value, str)
                and len(value) <= MAX_TXT_LEN
                and value.isascii()
                and hmac.compare_digest(value.encode("ascii"), challenge.encode("ascii"))
            ):
                matched = True
    return SimulatedOwnership(host, "simulated-matched" if matched else "simulated-not-matched")
