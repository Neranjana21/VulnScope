"""step1b never removes or overwrites a report that was there before (--out validation).

Every collaborator is faked, as in ``test_devpath_s2_fixes``: no database and no socket.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from devpath import step1b
from test_devpath_s2_fixes import OLD, _fake_command, _model, _run

NOTE = "next=choose_a_new_out"


def _tree(root: Path) -> dict[str, bytes | None]:
    """Every path under ``root`` (symlinks not followed) with its bytes (None for non-files)."""
    seen: dict[str, bytes | None] = {}
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(base) / name
            seen[str(path.relative_to(root))] = (
                path.read_bytes() if path.is_file() and not path.is_symlink() else None
            )
    return seen


def _refused(out: str, code: str) -> bool:
    lines = out.splitlines()
    return f"refused={code}" in lines and "report_written=false" in lines and NOTE in lines


def _guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refusal must come before any engine, seed or request."""

    def untouched(*args: object, **kwargs: object) -> object:
        raise AssertionError("used despite an --out refusal")

    _fake_command(monkeypatch, _model())
    for name in ("get_async_engine", "seed_engagement", "run_check", "run_sql_check"):
        monkeypatch.setattr(step1b, name, untouched)


def test_an_existing_report_file_is_refused_and_left_byte_identical(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    (tmp_path / "report.html").write_bytes(OLD.encode())
    before = _tree(tmp_path)
    code, out = _run(tmp_path, capsys)
    assert code == 2 and _refused(out, "out_report_exists")
    assert "report_written=true" not in out
    assert _tree(tmp_path) == before == {"report.html": OLD.encode()}


def test_an_existing_report_symlink_is_refused_and_its_target_untouched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    elsewhere, out_dir = tmp_path / "elsewhere", tmp_path / "out"
    out_dir.mkdir()
    elsewhere.write_bytes(OLD.encode())
    (out_dir / "report.html").symlink_to(elsewhere)
    code, out = _run(out_dir, capsys)
    assert code == 2 and _refused(out, "out_report_exists")
    assert (out_dir / "report.html").is_symlink() and os.readlink(out_dir / "report.html") == str(
        elsewhere
    )
    assert elsewhere.read_bytes() == OLD.encode()


def test_a_dangling_report_symlink_is_refused_and_nothing_is_created(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "report.html").symlink_to(tmp_path / "missing")
    code, out = _run(out_dir, capsys)
    assert code == 2 and _refused(out, "out_report_exists")
    assert not (tmp_path / "missing").exists()
    assert sorted(p.name for p in out_dir.iterdir()) == ["report.html"]


def test_a_report_that_is_a_directory_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    (tmp_path / "report.html").mkdir()
    code, out = _run(tmp_path, capsys)
    assert code == 2 and _refused(out, "out_report_exists")


def test_a_symlinked_out_directory_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    real, link = tmp_path / "real", tmp_path / "link"
    real.mkdir()
    link.symlink_to(real)
    code, out = _run(link, capsys)
    assert code == 2 and _refused(out, "out_symlink")
    assert list(real.iterdir()) == []


def test_a_symlinked_parent_component_is_refused_even_when_out_is_new(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    real, link = tmp_path / "real", tmp_path / "link"
    real.mkdir()
    link.symlink_to(real)
    code, out = _run(link / "new", capsys)
    assert code == 2 and _refused(out, "out_symlink")
    assert list(real.iterdir()) == []


def test_an_out_that_is_a_file_is_refused_and_unchanged(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    target = tmp_path / "file"
    target.write_bytes(OLD.encode())
    code, out = _run(target, capsys)
    assert code == 2 and _refused(out, "out_not_directory")
    assert target.read_bytes() == OLD.encode()


def test_an_out_below_a_file_is_not_creatable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    blocker = tmp_path / "file"
    blocker.write_bytes(OLD.encode())
    code, out = _run(blocker / "a" / "b", capsys)
    assert code == 2 and _refused(out, "out_not_creatable")
    assert _tree(tmp_path) == {"file": OLD.encode()}


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_an_out_in_a_read_only_directory_is_not_creatable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        code, out = _run(locked / "new", capsys)
    finally:
        locked.chmod(0o700)
    assert code == 2 and _refused(out, "out_not_creatable")
    assert list(locked.iterdir()) == []


def test_a_refusal_prints_only_fixed_lines(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guard(monkeypatch)
    (tmp_path / "report.html").write_bytes(OLD.encode())
    _, out = _run(tmp_path, capsys)
    assert out.splitlines() == [
        step1b.LABEL,
        "refused=out_report_exists",
        "report_written=false",
        NOTE,
    ]
    assert str(tmp_path) not in out


def test_a_missing_out_directory_is_created_and_the_report_is_new(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    out_dir = tmp_path / "a" / "b"
    code, out = _run(out_dir, capsys)
    assert code == 0 and "report_written=true" in out and "report_written=false" not in out
    assert sorted(p.name for p in out_dir.iterdir()) == ["report.html", "report.json"]


def test_an_existing_empty_out_directory_gets_one_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    (tmp_path / "other.html").write_bytes(OLD.encode())
    code, out = _run(tmp_path, capsys)
    assert code == 0 and "report_written=true" in out
    assert (tmp_path / "other.html").read_bytes() == OLD.encode()
    assert (tmp_path / "report.html").is_file()


def test_a_refusal_in_a_missing_out_creates_nothing_when_config_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("VULNSCOPE_ENABLE_LAB", raising=False)
    out_dir = tmp_path / "new"
    code, out = _run(out_dir, capsys)
    assert code == 2 and "refused=lab_not_enabled" in out and "report_written=false" in out
    assert not out_dir.exists()


def test_a_run_never_unlinks_anything(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(Path, "unlink", lambda self, *a, **k: calls.append(self))
    monkeypatch.setattr(os, "unlink", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(os, "remove", lambda *a, **k: calls.append(a))
    _guard(monkeypatch)
    (tmp_path / "report.html").write_bytes(OLD.encode())
    _run(tmp_path, capsys)
    assert calls == []
