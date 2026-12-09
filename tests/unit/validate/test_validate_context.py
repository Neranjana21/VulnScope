"""PS-08 Slice 1: the offline context fixture parser fails closed with fixed codes."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from vulnscope.validate import context as context_module
from vulnscope.validate.context import MAX_CONTEXT_BYTES, ContextError, parse_context

ROOT = Path(__file__).resolve().parents[3]
VALID: dict[str, Any] = {
    "schema_version": 1,
    "version": "t-1",
    "security_requirements": {"CR": "H", "IR": "M", "AR": "L"},
    "modified_base_metrics": {"MAV": "N", "MSI": "S"},
    "threat": {"E": "P"},
    "exposure": "internet",
    "asset_criticality": "high",
}


def raw(**changes: Any) -> bytes:
    data = {**VALID, **changes}
    return json.dumps({k: v for k, v in data.items() if v is not None}).encode()


def code_of(data: bytes) -> str:
    with pytest.raises(ContextError) as caught:
        parse_context(data)
    return caught.value.code


def test_a_valid_fixture_parses() -> None:
    got = parse_context(raw())
    assert got.version == "t-1"
    assert got.requirements == (("CR", "H"), ("IR", "M"), ("AR", "L"))
    assert got.modified == (("MAV", "N"), ("MSI", "S"))
    assert (got.threat_e, got.exposure, got.asset_criticality) == ("P", "internet", "high")


def test_only_version_fields_are_required() -> None:
    got = parse_context(b'{"schema_version":1,"version":"v"}')
    assert (got.requirements, got.modified, got.threat_e) == ((), (), None)
    assert (got.exposure, got.asset_criticality) == (None, None)


def test_the_packaged_fixture_is_valid_and_versioned() -> None:
    path = ROOT / "devpath" / "context_fixture.json"
    got = parse_context(path.read_bytes())
    assert got.version.startswith("synthetic-")
    assert path.stat().st_size < MAX_CONTEXT_BYTES


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"", "context_malformed"),
        (b"\xff\xfe", "context_malformed"),
        (b"{", "context_malformed"),
        (b"[]", "context_malformed"),
        (b'"x"', "context_malformed"),
        (b"null", "context_malformed"),
        (b'{"schema_version":1,"version":"a","version":"b"}', "context_malformed"),
        (b'{"schema_version":NaN,"version":"a"}', "context_malformed"),
        (b"[" * 2000 + b"]" * 2000, "context_malformed"),
        (b"x" * (MAX_CONTEXT_BYTES + 1), "context_too_large"),
        (raw(extra=1), "context_unknown_field"),
        (raw(threat={"E": "P", "X": "1"}), "context_unknown_field"),
        (raw(security_requirements={"CR": "H", "ZZ": "H"}), "context_unknown_field"),
        (raw(modified_base_metrics={"AV": "N"}), "context_unknown_field"),
        (raw(version=None), "context_missing_field"),
        (raw(schema_version=None), "context_missing_field"),
        (raw(schema_version=2), "context_invalid_value"),
        (raw(schema_version=True), "context_invalid_value"),
        (raw(version=""), "context_invalid_value"),
        (raw(version="a b"), "context_invalid_value"),
        (raw(version="x" * 65), "context_invalid_value"),
        (raw(version=5), "context_invalid_value"),
        (raw(threat={"E": "X"}), "context_invalid_value"),
        (raw(threat={"E": "A", "E2": "A"}), "context_unknown_field"),
        (raw(threat={}), "context_invalid_value"),
        (raw(security_requirements={"CR": "Z"}), "context_invalid_value"),
        (raw(security_requirements={"CR": "X"}), "context_invalid_value"),
        (raw(modified_base_metrics={"MAV": "Q"}), "context_invalid_value"),
        (raw(modified_base_metrics={"MAV": 1}), "context_invalid_value"),
        (raw(modified_base_metrics={}), "context_invalid_value"),
        (raw(security_requirements=[]), "context_invalid_value"),
        (raw(exposure="everywhere"), "context_invalid_value"),
        (raw(asset_criticality="critical"), "context_invalid_value"),
    ],
)
def test_bad_fixtures_fail_closed_with_a_fixed_code(data: bytes, code: str) -> None:
    assert code_of(data) == code


def test_the_error_never_echoes_the_input() -> None:
    canary = "canary-zq81"
    for data in (raw(extra=canary), raw(exposure=canary), raw(version=canary + " x")):
        with pytest.raises(ContextError) as caught:
            parse_context(data)
        assert canary not in str(caught.value) and canary not in repr(caught.value)
        assert caught.value.code in context_module.CODES


def test_the_context_module_does_no_io_and_no_networking() -> None:
    tree = ast.parse(Path(context_module.__file__).read_text(encoding="utf-8"))
    names = {
        n.module if isinstance(n, ast.ImportFrom) else a.name
        for n in ast.walk(tree)
        if isinstance(n, ast.Import | ast.ImportFrom)
        for a in (n.names if isinstance(n, ast.Import) else [n])
    }
    top = {str(name).split(".")[0] for name in names}
    assert not top & {"socket", "http", "httpx", "urllib", "asyncio", "subprocess", "os", "pathlib"}
    calls = {
        n.func.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    assert "open" not in calls
