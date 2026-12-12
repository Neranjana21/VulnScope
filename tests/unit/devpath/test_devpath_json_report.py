"""The JSON report is written by the same code path as the HTML report: step1b, the exposed
command and the assets command. Both files or neither; an earlier report is never replaced
(step1b, exposed); a symlinked --out is refused.

Command collaborators are faked as in ``test_devpath_s2_fixes``: no database and no socket.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

import pytest
from devpath import checks, exposed, step1b
from devpath.runner import RunOutcome
from test_devpath_assets_cli import _fail, _files
from test_devpath_s2_fixes import (
    OLD,
    _Backend,
    _Engine,
    _evidence,
    _fake_command,
    _finding,
    _model,
    _run,
)

from vulnscope.report.json_report import SCHEMA_VERSION, build_report_json
from vulnscope.report.render import render_report


@pytest.fixture
def no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, _fail)
    for method in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method, _fail)


EXPOSED_EXCERPT = "/.git/HEAD: not_found\n/.env: indicated\n/ftp/: not_found"
EXPOSED_PATHS = (("git_head", "not_found"), ("env", "indicated"), ("ftp", "not_found"))
HTML = "report.html"
JSON = "report.json"


def exposed_model() -> Any:
    return _model(
        findings=(_finding("x", checks.EXPOSED_CHECK),),
        evidence=(_evidence("x", checks.EXPOSED_CHECK, EXPOSED_EXCERPT),),
        evidence_checks={"evidence-x": True},
        sql_result=None,
        exposed_result="indicator",
        exposed_paths=EXPOSED_PATHS,
    )


def _tree(root: Path) -> dict[str, bytes | None]:
    seen: dict[str, bytes | None] = {}
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(base) / name
            seen[str(path.relative_to(root))] = (
                path.read_bytes() if path.is_file() and not path.is_symlink() else None
            )
    return seen


def _fake_exposed(monkeypatch: pytest.MonkeyPatch, model: Any, between: Any = None) -> None:
    async def seed(**_: Any) -> Any:
        return type("Seeded", (), {"engagement_id": "e", "org_id": "o"})()

    async def run(**_: Any) -> RunOutcome:
        if between is not None:
            between()
        return RunOutcome("issue", (1,), model.findings[0].id, paths=model.exposed_paths)

    async def collect(**_: Any) -> Any:
        return model

    for name, value in {
        "Settings": lambda: object(),
        "require_task_database": lambda settings: "unused",
        "get_async_engine": lambda url: _Engine(),
        "seed_engagement": seed,
        "run_exposed_check": run,
        "collect_report": collect,
        "PostgresChainBackend": _Backend,
    }.items():
        monkeypatch.setattr(exposed, name, value)


def _run_exposed(out: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = exposed.main(["--out", str(out)])
    return code, capsys.readouterr().out


# --- step1b ---


def test_step1b_writes_both_files_and_json_matches_the_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model = _model()
    _fake_command(monkeypatch, model)
    code, out = _run(tmp_path / "o", capsys)
    assert code == 0, out
    assert "report_written=true" in out and "report_json=report.json" in out
    folder = tmp_path / "o"
    assert sorted(p.name for p in folder.iterdir()) == [HTML, JSON]
    assert (folder / HTML).read_text(encoding="utf-8") == render_report(model)
    assert (folder / JSON).read_text(encoding="utf-8") == build_report_json(model)
    data = json.loads((folder / JSON).read_text(encoding="utf-8"))
    assert data["schema_version"] == SCHEMA_VERSION


@pytest.mark.parametrize("existing", [HTML, JSON])
def test_step1b_refuses_an_existing_report_file_and_writes_neither(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    existing: str,
) -> None:
    _fake_command(monkeypatch, _model())

    def untouched(*args: object, **kwargs: object) -> object:
        raise AssertionError("used despite an --out refusal")

    # The refusal comes before any engine, seed or request, whichever file is in the way.
    for name in ("get_async_engine", "seed_engagement", "run_check", "run_sql_check"):
        monkeypatch.setattr(step1b, name, untouched)
    (tmp_path / existing).write_bytes(OLD.encode())
    code, out = _run(tmp_path, capsys)
    assert code == 2 and "refused=out_report_exists" in out
    assert "report_written=false" in out and "report_written=true" not in out
    assert _tree(tmp_path) == {existing: OLD.encode()}


def test_step1b_refuses_a_symlinked_out_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    code, out = _run(link, capsys)
    assert code == 2 and "refused=out_symlink" in out and "report_written=false" in out
    assert list(real.iterdir()) == []


def test_step1b_a_report_json_symlink_is_refused_and_target_untouched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    victim = tmp_path / "victim"
    victim.write_text(OLD, encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / JSON).symlink_to(victim)
    code, out = _run(out_dir, capsys)
    assert code == 2 and "report_written=false" in out
    assert victim.read_text(encoding="utf-8") == OLD
    assert not (out_dir / HTML).exists()


def test_step1b_html_planted_during_the_run_means_no_json_is_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text(OLD, encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    _fake_command(monkeypatch, _model(), lambda: (out_dir / HTML).symlink_to(elsewhere))
    code, out = _run(out_dir, capsys)
    assert code == 2 and "report_written=false" in out and "report_written=true" not in out
    assert not (out_dir / JSON).exists()
    assert elsewhere.read_text(encoding="utf-8") == OLD


def test_step1b_json_planted_during_the_run_leaves_no_partial_pair(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text(OLD, encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    _fake_command(monkeypatch, _model(), lambda: (out_dir / JSON).symlink_to(elsewhere))
    code, out = _run(out_dir, capsys)
    assert code == 2 and "refused=out_report_exists" in out
    assert "report_written=false" in out and "report_written=true" not in out
    assert not (out_dir / HTML).exists()  # our own html is removed again
    assert elsewhere.read_text(encoding="utf-8") == OLD
    assert (out_dir / JSON).is_symlink()  # the planted one is not ours: left alone


def test_step1b_a_json_build_failure_writes_neither_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())

    def boom(model: Any) -> str:
        raise ValueError("not printed")

    monkeypatch.setattr(step1b, "build_report_json", boom)
    code, out = _run(tmp_path / "o", capsys)
    assert code == 1 and "report_written=false" in out and "not printed" not in out
    assert not list((tmp_path / "o").iterdir())


def test_step1b_a_failed_json_check_writes_neither_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    monkeypatch.setattr(step1b, "check_report_json", lambda *a, **k: ("json_differs_from_model",))
    code, out = _run(tmp_path / "o", capsys)
    assert code == 2 and "refused=report_json_check_failed" in out
    assert "report_written=false" in out and "report_written=true" not in out
    assert not list((tmp_path / "o").iterdir())


def test_step1b_a_post_write_check_failure_removes_the_pair_it_just_wrote(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    monkeypatch.setattr(step1b, "check_report_dir", lambda *a, **k: ("json_missing",))
    code, out = _run(tmp_path / "o", capsys)
    assert code == 2 and "report_written=false" in out
    assert not list((tmp_path / "o").iterdir())


def test_step1b_json_has_no_confirmed_label_for_the_sql_finding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_command(monkeypatch, _model())
    _run(tmp_path / "o", capsys)
    data = json.loads((tmp_path / "o" / JSON).read_text(encoding="utf-8"))
    by_adapter = {f["source_adapter"]["name"]: f["status_label"] for f in data["findings"]}
    assert by_adapter["devpath.sql_error"].startswith("indicated")
    assert by_adapter["devpath.security_headers"] == "confirmed"


# --- exposed ---


def test_exposed_writes_both_files_and_json_matches_the_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model = exposed_model()
    _fake_exposed(monkeypatch, model)
    code, out = _run_exposed(tmp_path / "o", capsys)
    assert "report_written=true" in out and "report_json=report.json" in out, out
    assert code in (0, 1)
    folder = tmp_path / "o"
    assert sorted(p.name for p in folder.iterdir()) == [HTML, JSON]
    assert (folder / JSON).read_text(encoding="utf-8") == build_report_json(model)
    data = json.loads((folder / JSON).read_text(encoding="utf-8"))
    assert data["findings"][0]["status_label"].startswith("indicated")
    assert "confirmed" not in data["findings"][0]["status_label"]


@pytest.mark.parametrize("existing", [HTML, JSON])
def test_exposed_refuses_an_existing_report_and_writes_neither(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    existing: str,
) -> None:
    _fake_exposed(monkeypatch, exposed_model())
    (tmp_path / existing).write_bytes(OLD.encode())
    code, out = _run_exposed(tmp_path, capsys)
    assert code == 2 and "refused=out_report_exists" in out and "report_written=false" in out
    assert _tree(tmp_path) == {existing: OLD.encode()}


def test_exposed_refuses_a_symlinked_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_exposed(monkeypatch, exposed_model())
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    code, out = _run_exposed(link, capsys)
    assert code == 2 and "refused=out_symlink" in out and "report_written=false" in out
    assert list(real.iterdir()) == []


def test_exposed_html_planted_during_the_run_means_no_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text(OLD, encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    _fake_exposed(monkeypatch, exposed_model(), lambda: (out_dir / HTML).symlink_to(elsewhere))
    code, out = _run_exposed(out_dir, capsys)
    assert code == 2 and "report_written=false" in out
    assert not (out_dir / JSON).exists()
    assert elsewhere.read_text(encoding="utf-8") == OLD


# --- assets ---


def _assets(tmp: Path, out: Path, *extra: str) -> int:
    from devpath.assets import main

    f = _files(tmp)
    return main(["--scope", str(f["scope"]), "--ct", str(f["ct"]), "--out", str(out), *extra])


def test_assets_writes_both_files_with_the_same_labels(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert _assets(tmp_path, out) == 0
    printed = capsys.readouterr().out
    assert "report_written=true" in printed and "json_file=assets.json" in printed
    assert sorted(p.name for p in out.iterdir()) == ["assets.html", "assets.json"]
    data = json.loads((out / "assets.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == SCHEMA_VERSION
    labels = {a["host"]: a["label"] for a in data["inventory"]["assets"]}
    assert set(labels.values()) >= {"denied", "excluded"}
    assert set(labels.values()) <= {"in-scope", "excluded", "denied", "unknown"}
    html = (out / "assets.html").read_text(encoding="utf-8")
    for host in labels:
        assert host in html
    for label in labels.values():
        assert f"<td>{label}</td>" in html
    first = data["inventory"]["assets"][0]
    assert first["provenance_note"] == "imported, not validated"


def test_assets_refusal_writes_neither_and_prints_report_written_false(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    from devpath.assets import main

    out = tmp_path / "out"
    assert main(["--scope", str(tmp_path / "nope.json"), "--ct", "x", "--out", str(out)]) == 2
    printed = capsys.readouterr().out
    assert "report_written=false" in printed
    assert not out.exists()


def test_assets_symlinked_out_is_refused_and_nothing_is_written(
    tmp_path: Path, no_socket: None, capsys: pytest.CaptureFixture[str]
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    assert _assets(tmp_path, link) == 2
    printed = capsys.readouterr().out
    assert "refused=out_symlink" in printed and "report_written=false" in printed
    assert list(real.iterdir()) == []


def test_assets_a_symlinked_json_is_not_written_through(tmp_path: Path, no_socket: None) -> None:
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("keep", encoding="utf-8")
    (out / "assets.json").symlink_to(victim)
    _assets(tmp_path, out)
    assert victim.read_text(encoding="utf-8") == "keep"


def test_assets_json_is_a_pair_with_the_html_replacement_rule(
    tmp_path: Path, no_socket: None
) -> None:
    """The assets html has always replaced its own earlier report after validation; the JSON
    follows the same rule so the two files always belong to one run."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "assets.html").write_text("old", encoding="utf-8")
    (out / "assets.json").write_text("old", encoding="utf-8")
    assert _assets(tmp_path, out) == 0
    assert "old" not in (out / "assets.html").read_text(encoding="utf-8")
    assert json.loads((out / "assets.json").read_text(encoding="utf-8"))["schema_version"] == 1


def test_assets_a_json_that_cannot_be_created_leaves_no_partial_pair(
    tmp_path: Path,
    no_socket: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import devpath.assets as assets

    real_create = assets.create_file

    def failing(out: Path, name: str, text: str) -> None:
        if name == "assets.json":
            raise FileExistsError(name)
        real_create(out, name, text)

    monkeypatch.setattr(assets, "create_file", failing)
    out = tmp_path / "out"
    assert _assets(tmp_path, out) in (1, 2)
    printed = capsys.readouterr().out
    assert "report_written=false" in printed and "report_written=true" not in printed
    assert not (out / "assets.html").exists() and not (out / "assets.json").exists()
