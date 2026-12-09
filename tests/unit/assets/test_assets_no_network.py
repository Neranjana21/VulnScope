"""Nothing in this slice sends traffic, resolves a name or runs a program."""

from __future__ import annotations

import ast
import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
from assets_support import NMAP_OK, FixedClock, make_view, new_backend

from vulnscope.adapters.ct_json import parse_ct_json
from vulnscope.adapters.dns_json import parse_dns_json
from vulnscope.adapters.nmap_xml import parse_nmap_xml
from vulnscope.assets.inventory import build_inventory
from vulnscope.assets.ownership import CHALLENGE_NAME_PREFIX, OfflineTxtResolver, new_challenge
from vulnscope.policy.resolver import SystemResolver
from vulnscope.report.assets_section import render_assets_document

ROOT = Path(__file__).resolve().parents[3]
PACKAGES = [ROOT / "src" / "vulnscope" / "assets", ROOT / "src" / "vulnscope" / "adapters"]
FORBIDDEN_TOP = {
    "socket",
    "ssl",
    "http",
    "urllib",
    "httpx",
    "h11",
    "requests",
    "aiohttp",
    "subprocess",
    "multiprocessing",
    "ctypes",
    "dns",
    "defusedxml",
    "lxml",
    "devpath",
    "sqlalchemy",
    "fastapi",
}


def _fail(*_a: Any, **_k: Any) -> Any:
    raise AssertionError("network or process access attempted")


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block every way out. The loop's own socketpair (send/recv) is left alone."""
    for name in (
        "create_connection",
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "getnameinfo",
    ):
        monkeypatch.setattr(socket, name, _fail)
    for method in ("connect", "connect_ex", "sendto", "sendmsg"):
        monkeypatch.setattr(socket.socket, method, _fail)
    monkeypatch.setattr(SystemResolver, "resolve", _fail)
    monkeypatch.setattr(subprocess, "Popen", _fail)
    monkeypatch.setattr(subprocess, "run", _fail)


async def test_full_flow_makes_no_network_or_process_call(no_network: None) -> None:
    challenge = new_challenge()
    dns = parse_dns_json(
        json.dumps(
            [
                {"name": "www.corp.test", "type": "A", "value": "198.51.100.7"},
                {"name": "dead.corp.test", "type": "A", "value": "198.51.100.8"},
                {
                    "name": CHALLENGE_NAME_PREFIX + "www.corp.test",
                    "type": "TXT",
                    "value": challenge,
                },
            ]
        ).encode()
    )
    ct = parse_ct_json(
        json.dumps(
            [{"common_name": "api.corp.test"}, {"common_name": "gone.example.test"}]
        ).encode()
    )
    nmap = parse_nmap_xml(NMAP_OK)
    inv = await build_inventory(
        [ct, dns, nmap],
        engagement=make_view(),
        clock=FixedClock(),
        chain_backend=new_backend(),
        ledger_note="t",
        ownership_challenge=challenge,
        txt_resolver=OfflineTxtResolver.from_results([dns]),
    )
    assert len(inv.assets) >= 4
    assert "html" in render_assets_document(inv).lower()


def test_new_packages_import_no_networking_or_process_modules() -> None:
    seen = 0
    for base in PACKAGES:
        for path in sorted(base.rglob("*.py")):
            seen += 1
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
                for name in names:
                    assert name.split(".")[0] not in FORBIDDEN_TOP, (path.name, name)
                    assert "SystemResolver" not in name, (path.name, name)
                    assert not name.startswith("vulnscope.api"), (path.name, name)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    assert node.func.id not in {"eval", "exec", "__import__", "open"}, path.name
    assert seen >= 8


def test_no_nmap_binary_is_ever_named_or_executed() -> None:
    for base in PACKAGES:
        for path in base.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute):
                    assert node.attr not in {"system", "popen", "Popen", "spawn", "execv", "execvp"}
