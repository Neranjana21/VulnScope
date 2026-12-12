"""Replacing an earlier assets.html / assets.json pair is all or nothing: both targets are
validated before either is touched; on any failure the old files stay exactly as they were."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

SCOPE = {"engagement_id": "e1", "org_id": "o1", "allow": ["*.corp.test", "corp.test"]}


@pytest.fixture(autouse=True)
def _no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("socket used")

    for name in ("create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, fail)


def _argv(tmp: Path, out: Path) -> list[str]:
    scope = tmp / "scope.json"
    ct = tmp / "ct.json"
    scope.write_text(json.dumps(SCOPE), encoding="utf-8")
    ct.write_text(
        json.dumps([{"common_name": "www.corp.test", "name_value": "www.corp.test"}]),
        encoding="utf-8",
    )
    return ["--scope", str(scope), "--ct", str(ct), "--out", str(out)]


def _listing(out: Path) -> list[str]:
    return sorted(p.name for p in out.iterdir())


def test_json_target_a_directory_leaves_the_old_html_and_refuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import JSON_FILE, REPORT_FILE, main

    out = tmp_path / "out"
    out.mkdir()
    (out / REPORT_FILE).write_text("old html", encoding="utf-8")
    (out / JSON_FILE).mkdir()
    code = main(_argv(tmp_path, out))
    text = capsys.readouterr().out
    assert code == 2
    assert "report_written=false" in text and "refused=out_report_not_regular" in text
    assert (out / REPORT_FILE).read_text(encoding="utf-8") == "old html"
    assert (out / JSON_FILE).is_dir()
    assert _listing(out) == sorted([JSON_FILE, REPORT_FILE])


def test_json_target_a_symlink_leaves_everything_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import JSON_FILE, REPORT_FILE, main

    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim.json"
    victim.write_text("keep", encoding="utf-8")
    (out / REPORT_FILE).write_text("old html", encoding="utf-8")
    (out / JSON_FILE).symlink_to(victim)
    code = main(_argv(tmp_path, out))
    assert code == 2
    assert "report_written=false" in capsys.readouterr().out
    assert victim.read_text(encoding="utf-8") == "keep"
    assert (out / REPORT_FILE).read_text(encoding="utf-8") == "old html"
    assert (out / JSON_FILE).is_symlink()


def test_html_target_a_directory_leaves_the_old_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import JSON_FILE, REPORT_FILE, main

    out = tmp_path / "out"
    out.mkdir()
    (out / REPORT_FILE).mkdir()
    (out / JSON_FILE).write_text("old json", encoding="utf-8")
    code = main(_argv(tmp_path, out))
    assert code == 2
    assert "report_written=false" in capsys.readouterr().out
    assert (out / JSON_FILE).read_text(encoding="utf-8") == "old json"
    assert (out / REPORT_FILE).is_dir()


def test_a_failure_while_replacing_restores_the_old_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import devpath.assets as module

    out = tmp_path / "out"
    out.mkdir()
    (out / module.REPORT_FILE).write_text("old html", encoding="utf-8")
    (out / module.JSON_FILE).write_text("old json", encoding="utf-8")
    real_replace = Path.replace

    def flaky(self: Path, target: Any) -> Path:
        if Path(target).name == module.JSON_FILE:
            raise OSError("simulated")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", flaky)
    code = module.main(_argv(tmp_path, out))
    assert code == 1
    assert "report_written=false" in capsys.readouterr().out
    assert (out / module.REPORT_FILE).read_text(encoding="utf-8") == "old html"
    assert (out / module.JSON_FILE).read_text(encoding="utf-8") == "old json"
    assert _listing(out) == sorted([module.JSON_FILE, module.REPORT_FILE])


def test_a_clean_run_replaces_both_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    from devpath.assets import JSON_FILE, REPORT_FILE, main

    out = tmp_path / "out"
    out.mkdir()
    (out / REPORT_FILE).write_text("old html", encoding="utf-8")
    (out / JSON_FILE).write_text("old json", encoding="utf-8")
    assert main(_argv(tmp_path, out)) == 0
    assert "old" not in (out / REPORT_FILE).read_text(encoding="utf-8")
    assert json.loads((out / JSON_FILE).read_text(encoding="utf-8"))["schema_version"]
    assert _listing(out) == sorted([JSON_FILE, REPORT_FILE])
