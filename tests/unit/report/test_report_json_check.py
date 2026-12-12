"""The report check also verifies the JSON: it parses, carries schema_version, has no
"confirmed" label for the SQL or exposed adapters, keeps hostile strings plain, and agrees with
the model and the HTML. A missing or malformed JSON beside an HTML report is a failure."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from test_report_exposed import exposed_model
from test_report_json import sql_confirmed
from test_report_render import make_model
from test_report_scoring import scored_model

from vulnscope.report.json_report import (
    build_assets_json,
    build_report_json,
    check_assets_json,
    check_report_dir,
    check_report_json,
)
from vulnscope.report.render import render_report

MODELS = {
    "stub": make_model,
    "sql": sql_confirmed,
    "scored": scored_model,
    "exposed": exposed_model,
}


def pair(model: Any) -> tuple[str, str]:
    return build_report_json(model), render_report(model)


def mutated(model: Any, change: Any) -> str:
    data = json.loads(build_report_json(model))
    change(data)
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


@pytest.mark.parametrize("name", sorted(MODELS))
def test_an_honest_pair_has_no_problems(name: str) -> None:
    model = MODELS[name]()
    text, html = pair(model)
    assert check_report_json(model, text, html) == ()


def test_malformed_json_is_a_failure() -> None:
    model = sql_confirmed()
    _, html = pair(model)
    for text in ("", "{", "not json", "[]", "null", '{"a": 1, "a": 2}', '{"schema_version": NaN}'):
        assert check_report_json(model, text, html) != (), text


def test_a_missing_schema_version_or_a_wrong_one_is_a_failure() -> None:
    model = sql_confirmed()
    _, html = pair(model)
    gone = mutated(model, lambda d: d.pop("schema_version"))
    assert "schema_version" in check_report_json(model, gone, html)
    wrong = mutated(model, lambda d: d.__setitem__("schema_version", 99))
    assert "schema_version" in check_report_json(model, wrong, html)
    as_bool = mutated(model, lambda d: d.__setitem__("schema_version", True))
    assert "schema_version" in check_report_json(model, as_bool, html)


@pytest.mark.parametrize("name", ["sql", "exposed", "scored"])
def test_a_confirmed_label_injected_for_sql_or_exposed_is_a_failure(name: str) -> None:
    model = MODELS[name]()
    _, html = pair(model)
    text = mutated(model, lambda d: d["findings"][0].__setitem__("status_label", "confirmed"))
    problems = check_report_json(model, text, html)
    assert "confirmed_label" in problems


def test_a_tampered_verification_result_is_a_failure() -> None:
    model = sql_confirmed()
    _, html = pair(model)
    text = mutated(model, lambda d: d["ledger_verification"].__setitem__("result", "tampered"))
    assert "verification_result" in check_report_json(model, text, html)


def test_a_tampered_finding_label_is_a_failure() -> None:
    model = sql_confirmed()
    _, html = pair(model)
    text = mutated(model, lambda d: d["findings"][0].__setitem__("status_label", "fine"))
    assert "finding_labels" in check_report_json(model, text, html)


def test_any_other_tampering_is_caught_by_the_exact_comparison() -> None:
    model = scored_model()
    _, html = pair(model)
    text = mutated(model, lambda d: d["findings"][0]["score"]["contextual"].__setitem__("score", 1))
    assert "json_differs_from_model" in check_report_json(model, text, html)
    text = mutated(model, lambda d: d.__setitem__("injected", "x"))
    assert "json_differs_from_model" in check_report_json(model, text, html)


def test_html_that_disagrees_with_the_json_is_a_failure() -> None:
    model = sql_confirmed()
    text, html = pair(model)
    label = json.loads(text)["findings"][0]["status_label"]
    assert check_report_json(model, text, html.replace(label, "something else")) != ()
    result = json.loads(text)["ledger_verification"]["result"]
    swapped = html.replace(f"<td>{result}</td>", "<td>other</td>")
    assert "html_disagrees" in check_report_json(model, text, swapped)


def test_an_unsafe_string_in_the_json_is_a_failure() -> None:
    model = make_model()
    _, html = pair(model)
    raw = build_report_json(model).replace('"title text"', '"x\\u202e</script>"')
    problems = check_report_json(model, raw, html)
    assert "unsafe_string" in problems
    raw = build_report_json(model).replace('"title text"', '"<b>"')
    assert "unsafe_string" in check_report_json(model, raw, html)


def test_hostile_model_strings_pass_the_check() -> None:
    model = make_model("\"'><script>alert(1)</script>\x00\x07\u202e line\n")
    text, html = pair(model)
    assert check_report_json(model, text, html) == ()


# --- the directory check ---


def write(folder: Path, model: Any) -> None:
    text, html = pair(model)
    (folder / "report.html").write_text(html, encoding="utf-8")
    (folder / "report.json").write_text(text, encoding="utf-8")


def test_a_directory_with_both_honest_files_passes(tmp_path: Path) -> None:
    model = sql_confirmed()
    write(tmp_path, model)
    assert check_report_dir(tmp_path, model) == ()


def test_a_missing_json_beside_an_html_report_is_a_failure(tmp_path: Path) -> None:
    model = sql_confirmed()
    write(tmp_path, model)
    (tmp_path / "report.json").unlink()
    assert check_report_dir(tmp_path, model) == ("json_missing",)


def test_a_missing_html_is_a_failure(tmp_path: Path) -> None:
    model = sql_confirmed()
    write(tmp_path, model)
    (tmp_path / "report.html").unlink()
    assert "html_missing" in check_report_dir(tmp_path, model)


def test_a_malformed_or_tampered_json_in_a_directory_is_a_failure(tmp_path: Path) -> None:
    model = sql_confirmed()
    write(tmp_path, model)
    (tmp_path / "report.json").write_text("{not json", encoding="utf-8")
    assert "json_malformed" in check_report_dir(tmp_path, model)
    (tmp_path / "report.json").write_bytes(b"\xff\xfe")
    assert "json_malformed" in check_report_dir(tmp_path, model)
    text = build_report_json(model).replace(model.findings[0].title, "other")
    (tmp_path / "report.json").write_text(text, encoding="utf-8")
    assert "json_differs_from_model" in check_report_dir(tmp_path, model)


def test_a_symlinked_json_in_a_directory_is_a_failure(tmp_path: Path) -> None:
    model = sql_confirmed()
    write(tmp_path, model)
    real = tmp_path / "real.json"
    (tmp_path / "report.json").rename(real)
    (tmp_path / "report.json").symlink_to(real)
    assert "json_unsafe" in check_report_dir(tmp_path, model)


def test_an_oversize_json_in_a_directory_is_a_failure(tmp_path: Path) -> None:
    model = sql_confirmed()
    write(tmp_path, model)
    (tmp_path / "report.json").write_text(" " * (2 * 1024 * 1024), encoding="utf-8")
    assert "json_malformed" in check_report_dir(tmp_path, model)


# --- assets ---


def test_assets_json_check() -> None:
    from test_report_assets import _inv

    inv = _inv()
    text = build_assets_json(inv)
    assert check_assets_json(inv, text) == ()
    assert check_assets_json(inv, text.replace("in-scope", "denied")) != ()
    assert check_assets_json(inv, "{") != ()
    assert check_assets_json(inv, "") != ()
    data = json.loads(text)
    data.pop("schema_version")
    assert check_assets_json(inv, json.dumps(data)) != ()


def test_the_report_dir_check_never_changes_a_file(tmp_path: Path) -> None:
    model = dataclasses.replace(sql_confirmed())
    write(tmp_path, model)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    check_report_dir(tmp_path, model)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
