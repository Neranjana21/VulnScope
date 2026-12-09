"""Offline asset import CLI: input files and --out only, no target or port options, no
devpath transport or sender import, never sends anything."""

from __future__ import annotations

import ast
import json
import socket
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]
DEVPATH_ASSETS = ROOT / "devpath" / "assets.py"

SCOPE = {
    "engagement_id": "eng-cli-1",
    "org_id": "org-cli-1",
    "allow": ["*.corp.test", "corp.test"],
    "deny": ["secret.corp.test"],
}


def _fail(*_a: Any, **_k: Any) -> Any:
    raise AssertionError("socket used")


@pytest.fixture
def no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, _fail)
    for method in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method, _fail)


def _write(tmp: Path, name: str, content: object) -> Path:
    path = tmp / name
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


def _files(tmp: Path) -> dict[str, Path]:
    return {
        "scope": _write(tmp, "scope.json", SCOPE),
        "ct": _write(
            tmp,
            "ct.json",
            [
                {
                    "common_name": "www.corp.test",
                    "name_value": "www.corp.test\nsecret.corp.test\nmetadata.google.internal",
                }
            ],
        ),
        "dns": _write(
            tmp, "dns.json", [{"name": "www.corp.test", "type": "A", "value": "198.51.100.7"}]
        ),
    }


def test_cli_writes_the_inventory_report(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import REPORT_FILE, main

    f = _files(tmp_path)
    out = tmp_path / "out"
    code = main(
        [
            "--scope",
            str(f["scope"]),
            "--ct",
            str(f["ct"]),
            "--dns",
            str(f["dns"]),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    document = (out / REPORT_FILE).read_text(encoding="utf-8")
    for expected in (
        "www.corp.test",
        "in-scope",
        "excluded",
        "denied",
        "imported",
        "simulated offline and proves nothing",
        "only what the supplied files said",
    ):
        assert expected in document
    printed = capsys.readouterr().out
    assert "nothing is sent" in printed.lower()
    assert "in-memory" in document


def test_cli_with_nmap_and_simulated_ownership_fixture(tmp_path: Path, no_socket: None) -> None:
    from devpath.assets import REPORT_FILE, main

    from vulnscope.assets.ownership import CHALLENGE_NAME_PREFIX, CHALLENGE_PREFIX

    f = _files(tmp_path)
    nmap = tmp_path / "scan.xml"
    nmap.write_bytes(
        b'<nmaprun><host><address addr="198.51.100.7" addrtype="ipv4"/><hostnames>'
        b'<hostname name="www.corp.test"/></hostnames></host></nmaprun>'
    )
    token = CHALLENGE_PREFIX + "Q" * 32
    owner = _write(
        tmp_path,
        "own.json",
        [{"name": CHALLENGE_NAME_PREFIX + "www.corp.test", "type": "TXT", "value": token}],
    )
    out = tmp_path / "out"
    code = main(
        [
            "--scope",
            str(f["scope"]),
            "--nmap",
            str(nmap),
            "--ownership-fixture",
            str(owner),
            "--challenge",
            token,
            "--out",
            str(out),
        ]
    )
    assert code == 0
    document = (out / REPORT_FILE).read_text(encoding="utf-8")
    assert "simulated-matched" in document and "SIMULATED" in document


def test_cli_has_only_file_and_out_options() -> None:
    from devpath.assets import build_parser

    options = {
        opt
        for action in build_parser()._actions
        for opt in action.option_strings  # noqa: SLF001
    }
    assert options <= {
        "-h",
        "--help",
        "--scope",
        "--ct",
        "--dns",
        "--nmap",
        "--ownership-fixture",
        "--challenge",
        "--out",
    }
    joined = " ".join(options).lower()
    for banned in ("target", "port", "host", "url", "lab", "profile", "live", "resolve"):
        assert banned not in joined


@pytest.mark.parametrize(
    "extra", [["--target", "a.test"], ["--port", "80"], ["--url", "http://a.test"], []]
)
def test_cli_refuses_unknown_or_missing_options(
    tmp_path: Path, extra: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import main

    code = main(["--out", str(tmp_path / "o"), *extra])
    assert code == 2


def test_cli_refuses_a_lab_profile_or_bad_scope(tmp_path: Path, no_socket: None) -> None:
    from devpath.assets import main

    f = _files(tmp_path)
    for bad in (
        {**SCOPE, "profile": "lab"},
        {**SCOPE, "allow": ["not a host!"]},
        {"allow": []},
        [1],
    ):
        scope = _write(tmp_path, "bad.json", bad)
        assert (
            main(["--scope", str(scope), "--ct", str(f["ct"]), "--out", str(tmp_path / "o")]) == 2
        )


def test_cli_rejects_a_hostile_nmap_file_with_a_nonzero_exit(
    tmp_path: Path, no_socket: None
) -> None:
    from devpath.assets import REPORT_FILE, main

    f = _files(tmp_path)
    xml = tmp_path / "evil.xml"
    xml.write_bytes(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>')
    out = tmp_path / "out"
    assert main(["--scope", str(f["scope"]), "--nmap", str(xml), "--out", str(out)]) == 2
    assert not (out / REPORT_FILE).exists()


def test_cli_never_overwrites_an_existing_report_or_follows_a_symlink(
    tmp_path: Path, no_socket: None
) -> None:
    from devpath.assets import REPORT_FILE, main

    f = _files(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    (out / REPORT_FILE).symlink_to(victim)
    main(["--scope", str(f["scope"]), "--ct", str(f["ct"]), "--out", str(out)])
    assert victim.read_text(encoding="utf-8") == "keep"


def test_cli_prints_no_file_content(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import main

    f = _files(tmp_path)
    canary = tmp_path / "ct2.json"
    canary.write_text(json.dumps([{"common_name": "www.corp.test", "issuer": "CANARY-ISSUER-93"}]))
    main(["--scope", str(f["scope"]), "--ct", str(canary), "--out", str(tmp_path / "o")])
    assert "CANARY" not in capsys.readouterr().out


def test_cli_imports_no_transport_sender_or_network_module() -> None:
    tree = ast.parse(DEVPATH_ASSETS.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names.add(module)
            names.update(f"{module}.{a.name}" for a in node.names)
    for name in names:
        top = name.split(".")[0]
        assert top not in {
            "socket",
            "ssl",
            "http",
            "httpx",
            "h11",
            "urllib",
            "subprocess",
            "sqlalchemy",
        }
        assert not name.startswith("devpath.transport") and not name.startswith("devpath.stub")
        assert not name.startswith("devpath.runner") and not name.startswith("devpath.step1")
        assert not name.startswith("devpath.targets") and not name.startswith("devpath.engagement")
        assert "SystemResolver" not in name


def test_cli_leaves_an_existing_report_alone_when_validation_fails(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import REPORT_FILE, main

    out = tmp_path / "typo"
    out.mkdir()
    (out / REPORT_FILE).write_text("not ours", encoding="utf-8")
    code = main(["--scope", str(tmp_path / "missing.json"), "--out", str(out)])
    assert code == 2
    assert (out / REPORT_FILE).read_text(encoding="utf-8") == "not ours"
    assert "refused=" in capsys.readouterr().out


def test_cli_refuses_a_symlinked_out_directory(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import REPORT_FILE, main

    f = _files(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    (real / REPORT_FILE).write_text("keep", encoding="utf-8")
    link = tmp_path / "linkdir"
    link.symlink_to(real, target_is_directory=True)
    for out in (link, link / "sub"):
        code = main(["--scope", str(f["scope"]), "--ct", str(f["ct"]), "--out", str(out)])
        assert code == 2
    assert (real / REPORT_FILE).read_text(encoding="utf-8") == "keep"
    assert not (real / "sub").exists()
    assert "refused=out_symlink" in capsys.readouterr().out


def test_cli_replaces_its_own_earlier_report_after_validation(
    tmp_path: Path, no_socket: None
) -> None:
    from devpath.assets import REPORT_FILE, main

    f = _files(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / REPORT_FILE).write_text("old", encoding="utf-8")
    assert main(["--scope", str(f["scope"]), "--ct", str(f["ct"]), "--out", str(out)]) == 0
    assert "old" not in (out / REPORT_FILE).read_text(encoding="utf-8")


def test_cli_refuses_a_scope_file_with_a_duplicate_key(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import main

    f = _files(tmp_path)
    scope = _write(
        tmp_path,
        "dup.json",
        '{"engagement_id":"e","org_id":"o","allow":["corp.test"],'
        '"deny":["secret.corp.test"],"deny":[]}',
    )
    code = main(["--scope", str(scope), "--ct", str(f["ct"]), "--out", str(tmp_path / "o")])
    assert code == 2
    assert "refused=scope_invalid" in capsys.readouterr().out
    assert not (tmp_path / "o" / "assets.html").exists()


def test_cli_refuses_a_host_overflow_across_files_with_a_fixed_code(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import main

    f = _files(tmp_path)
    paths = []
    for n in range(2):
        rows = [
            {"name": f"h{n}-{i}.corp.test", "type": "A", "value": "198.51.100.7"}
            for i in range(300)
        ]
        paths.append(str(_write(tmp_path, f"d{n}.json", rows)))
    code = main(
        [
            "--scope",
            str(f["scope"]),
            "--dns",
            paths[0],
            "--dns",
            paths[1],
            "--out",
            str(tmp_path / "o"),
        ]
    )
    out = capsys.readouterr().out
    assert code == 2
    assert "refused=import_too_many_hosts" in out
    assert "error=" not in out
    assert not (tmp_path / "o" / "assets.html").exists()
