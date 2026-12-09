"""Every assets CLI exit that writes no new report says report_written=false."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

SCOPE = {"engagement_id": "e1", "org_id": "o1", "allow": ["*.corp.test", "corp.test"]}
OLD = "old report"


def _w(tmp: Path, name: str, content: object) -> str:
    path = tmp / name
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return str(path)


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    from devpath.assets import main

    code = main(argv)
    return code, capsys.readouterr().out


def _cases(tmp: Path) -> dict[str, tuple[list[str], str]]:
    scope = _w(tmp, "scope.json", SCOPE)
    ct = _w(tmp, "ct.json", [{"common_name": "www.corp.test", "name_value": "www.corp.test"}])
    dup = _w(tmp, "dup.json", '{"engagement_id":"e","org_id":"o","deny":[],"deny":[]}')
    bad_ct = _w(tmp, "bad_ct.json", "not json")
    plain = tmp / "plain"
    plain.write_text("x", encoding="utf-8")
    real = tmp / "real"
    real.mkdir()
    link = tmp / "link"
    link.symlink_to(real, target_is_directory=True)
    many = [
        _w(
            tmp,
            f"m{n}.json",
            [
                {"name": f"h{n}-{i}.corp.test", "type": "A", "value": "198.51.100.7"}
                for i in range(300)
            ],
        )
        for n in range(2)
    ]
    out = str(tmp / "out")
    return {
        "scope_unreadable": (
            ["--scope", str(tmp / "nope.json"), "--ct", ct, "--out", out],
            "refused=scope_unreadable",
        ),
        "scope_invalid": (["--scope", dup, "--ct", ct, "--out", out], "refused=scope_invalid"),
        "out_symlink": (["--scope", scope, "--ct", ct, "--out", str(link)], "refused=out_symlink"),
        "out_not_directory": (
            ["--scope", scope, "--ct", ct, "--out", str(plain)],
            "refused=out_not_directory",
        ),
        "too_many_hosts": (
            ["--scope", scope, "--dns", many[0], "--dns", many[1], "--out", out],
            "refused=import_too_many_hosts",
        ),
        "import_rejected": (["--scope", scope, "--ct", bad_ct, "--out", out], "refused=import_ct_"),
        "no_import_files": (["--scope", scope, "--out", out], "refused=no_import_files"),
        "challenge_without_fixture": (
            ["--scope", scope, "--ct", ct, "--challenge", "x", "--out", out],
            "refused=challenge_without_fixture",
        ),
        "ownership_fixture": (
            [
                "--scope",
                scope,
                "--ct",
                ct,
                "--ownership-fixture",
                bad_ct,
                "--challenge",
                "x",
                "--out",
                out,
            ],
            "refused=",
        ),
        "usage": (["--bogus"], "usage_error=true"),
    }


@pytest.mark.parametrize(
    "name",
    [
        "scope_unreadable",
        "scope_invalid",
        "out_symlink",
        "out_not_directory",
        "too_many_hosts",
        "import_rejected",
        "no_import_files",
        "challenge_without_fixture",
        "ownership_fixture",
        "usage",
    ],
)
def test_refusal_prints_report_written_false(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    argv, marker = _cases(tmp_path)[name]
    code, out = _run(argv, capsys)
    assert code == 2
    assert marker in out
    assert "report_written=false" in out
    assert "report_written=true" not in out


def test_refusal_does_not_touch_an_old_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import REPORT_FILE

    outdir = tmp_path / "keep"
    outdir.mkdir()
    (outdir / REPORT_FILE).write_text(OLD, encoding="utf-8")
    code, out = _run(["--scope", str(tmp_path / "nope.json"), "--out", str(outdir)], capsys)
    assert code == 2
    assert "report_written=false" in out
    assert (outdir / REPORT_FILE).read_text(encoding="utf-8") == OLD


def test_unexpected_error_prints_report_written_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import devpath.assets as mod

    def boom(*_a: Any, **_k: Any) -> str:
        raise RuntimeError("x")

    monkeypatch.setattr(mod, "render_assets_document", boom)
    scope = _w(tmp_path, "s2.json", SCOPE)
    ct = _w(tmp_path, "c2.json", [{"common_name": "www.corp.test", "name_value": "www.corp.test"}])
    code, out = _run(["--scope", scope, "--ct", ct, "--out", str(tmp_path / "o2")], capsys)
    assert code == 1
    assert "error=RuntimeError" in out
    assert "report_written=false" in out


def test_success_prints_report_written_true(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scope = _w(tmp_path, "s.json", SCOPE)
    ct = _w(tmp_path, "c.json", [{"common_name": "www.corp.test", "name_value": "www.corp.test"}])
    code, out = _run(["--scope", scope, "--ct", ct, "--out", str(tmp_path / "o")], capsys)
    assert code == 0
    assert "report_written=true" in out
    assert "report_written=false" not in out
