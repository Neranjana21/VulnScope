"""The exposed-files command is its own run (ADR-0019): no target argument, refusals before
anything else, and the default step1b run never calls it."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path
from typing import Any

import pytest
from devpath import LABEL

PASSWORD = "canary-pw-7f3a9c"


def command() -> Any:
    return importlib.import_module("devpath.exposed")


def test_the_only_option_is_the_output_directory_and_it_is_not_step1bs() -> None:
    parser = command().build_parser()
    options = {name for action in parser._actions for name in action.option_strings}
    assert options == {"-h", "--help", "--out"}
    assert [a.dest for a in parser._actions if not a.option_strings] == []
    assert parser.get_default("out") == ".reports/exposed"
    step1b = importlib.import_module("devpath.step1b").build_parser()
    assert step1b.get_default("out") != parser.get_default("out")


@pytest.mark.parametrize(
    "argv",
    [
        ["http://" + PASSWORD],
        ["--target", PASSWORD],
        ["--path", "/.env"],
        ["--port", "5432"],
        ["--host=" + PASSWORD],
        ["--only", "exposed-files"],
        ["--ou", PASSWORD],
    ],
)
def test_target_like_arguments_are_rejected_without_being_echoed(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert command().main(argv) == 2
    out = capsys.readouterr()
    assert (out.out, out.err) == ("usage_error=true\nreport_written=false\n", "")


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({}, "lab_not_enabled"),
        ({"VULNSCOPE_ENABLE_LAB": "1", "VULNSCOPE_LAB_CIDR": "127.0.0.0/8"}, "lab_cidr_set"),
        ({"VULNSCOPE_ENABLE_LAB": "1"}, "database_not_task"),
    ],
)
def test_config_refusals_happen_before_anything_else(
    env: dict[str, str],
    code: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("VULNSCOPE_ENABLE_LAB", raising=False)
    monkeypatch.delenv("VULNSCOPE_LAB_CIDR", raising=False)
    monkeypatch.setenv(
        "VULNSCOPE_DATABASE_URL", f"postgresql+asyncpg://a:{PASSWORD}@127.0.0.1:5432/vulnscope"
    )
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    def untouched(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("used despite a refusal")

    for attribute in ("get_async_engine", "seed_engagement", "run_exposed_check"):
        monkeypatch.setattr(command(), attribute, untouched)
    assert command().main([]) == 2
    out = capsys.readouterr()
    assert (out.out, out.err) == (f"{LABEL}\nrefused={code}\nreport_written=false\n", "")


def test_an_existing_report_is_never_replaced(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "report.html").write_text("earlier", encoding="utf-8")
    assert command().main(["--out", str(tmp_path)]) == 2
    out = capsys.readouterr().out
    assert "refused=out_report_exists" in out and "report_written=false" in out
    assert (tmp_path / "report.html").read_text(encoding="utf-8") == "earlier"


def test_unexpected_errors_print_only_the_class_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode() -> None:
        raise RuntimeError(PASSWORD)

    monkeypatch.setattr(command(), "Settings", explode)
    assert command().main([]) == 1
    out = capsys.readouterr()
    assert (out.out, out.err) == (f"{LABEL}\nerror=RuntimeError\nreport_written=false\n", "")


def _names(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.alias):
            found.add(node.name)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.add(node.value)
    return found


def test_the_default_step1b_run_never_calls_the_exposed_check() -> None:
    root = Path(importlib.import_module("devpath").__file__ or "").parent
    names = _names(root / "step1b.py")
    for forbidden in (
        "run_exposed_check",
        "devpath.exposed",
        "exposed",
        "FILE_CONTROL",
        "guarded_probe",
    ):
        assert forbidden not in names
    for other in ("step1.py", "assets.py"):
        assert "run_exposed_check" not in _names(root / other)


def test_an_unverified_indicator_prints_no_per_path_indicated_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from types import SimpleNamespace

    from devpath.runner import RunOutcome

    paths = (("git_head", "indicated"), ("env", "indicated"), ("ftp", "not_found"))
    result = RunOutcome("issue", (1, 2), "f-1", None, paths)
    model = SimpleNamespace(findings=(), evidence=())  # nothing verifies: a tampered excerpt
    assert command()._say_result(model, result) is False
    out = capsys.readouterr().out
    assert "result=not_verified outcome=not_verified reason=report_check_failed" in out
    assert "code=indicated" not in out and "path=" not in out
    assert "contents=not_retrieved" in out
