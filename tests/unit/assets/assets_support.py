"""Test helpers for the PS-08 import tests. Synthetic data only: .test names and the
documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vulnscope.ledger.memory_backend import InMemoryChainBackend
from vulnscope.policy.denylist import compute_policy_version
from vulnscope.policy.types import EngagementPolicyView

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "assets"


class FixedClock:
    def __init__(self, now: datetime = NOW) -> None:
        self._now = now
        self._mono = 0.0

    def now(self) -> datetime:
        return self._now

    def monotonic(self) -> float:
        return self._mono


def make_view(**overrides: Any) -> EngagementPolicyView:
    values: dict[str, Any] = dict(
        engagement_id="eng-assets-1",
        org_id="org-assets-1",
        profile="standard",
        status="active",
        scope_allow=("*.corp.test", "corp.test", "198.51.100.0/24"),
        scope_deny=("secret.corp.test", "203.0.113.0/24"),
        expected_ip_ranges=(),
        rate_limit_rps=1000.0,
        window_not_before=NOW - timedelta(hours=1),
        window_not_after=NOW + timedelta(hours=1),
        policy_version=compute_policy_version(lab_enabled=False, lab_cidr=None),
    )
    values.update(overrides)
    return EngagementPolicyView(**values)


def new_backend() -> InMemoryChainBackend:
    return InMemoryChainBackend()


def ct_file(path: Path, entries: list[Mapping[str, Any]]) -> Path:
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


def write_bytes(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


NMAP_OK = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="OPERATOR-SUPPLIED" start="1">
<host><status state="up"/>
<address addr="198.51.100.7" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostnames><hostname name="www.corp.test" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="SECRET-BANNER" version="9.9"/>
<script id="http-title" output="FREE TEXT BANNER"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" extrainfo="x"/></port>
<port protocol="tcp" portid="23"><state state="closed"/></port>
<port protocol="udp" portid="5353"><state state="open"/><service name="weird-svc"/></port>
</ports></host>
</nmaprun>
"""
