"""No exception from the ZAP parser may carry any part of the input document (synthetic canary)."""

from __future__ import annotations

import traceback
from pathlib import Path

import pytest

from vulnscope.adapters.common import ImportRejected
from vulnscope.adapters.zap_json import load_zap_json, parse_zap_json

CANARY = "CANARYEXCDOC5e1d9"

BAD_INPUTS: dict[str, bytes] = {
    "syntax_error": f'{{"site": [ "{CANARY}" '.encode(),
    "trailing_garbage": f'{{"a": "{CANARY}"}} x'.encode(),
    "invalid_utf8": f'{{"a": "{CANARY}'.encode() + b'\xff\xfe"}',
    "bom": b"\xef\xbb\xbf" + f'{{"a": "{CANARY}"}}'.encode(),
    "duplicate_key": f'{{"{CANARY}": 1, "{CANARY}": 2}}'.encode(),
    "non_finite": f'{{"a": "{CANARY}", "b": NaN}}'.encode(),
    "bad_float": f'{{"a": "{CANARY}", "b": 1e999}}'.encode(),
    "wrong_shape": f'["{CANARY}"]'.encode(),
}


def _chain(exc: BaseException) -> list[BaseException]:
    seen: list[BaseException] = []
    stack: list[BaseException | None] = [exc]
    while stack:
        item = stack.pop()
        if item is None or any(item is s for s in seen):
            continue
        seen.append(item)
        stack.extend([item.__cause__, item.__context__])
    return seen


def contaminated(exc: BaseException) -> bool:
    """Boolean only: True if the canary is anywhere the exception can be inspected."""
    for item in _chain(exc):
        parts: list[str] = [str(item), repr(item), repr(item.args)]
        parts.extend(repr(v) for v in vars(item).values())
        parts.extend(traceback.format_exception(item))
        if any(CANARY in part for part in parts):
            return True
    return False


def _raised(data: bytes) -> ImportRejected:
    with pytest.raises(ImportRejected) as info:
        parse_zap_json(data)
    return info.value


def test_positive_control_the_canary_is_in_every_input_and_the_helper_detects_it() -> None:
    for data in BAD_INPUTS.values():
        assert CANARY.encode() in data
    assert contaminated(ValueError(f"x {CANARY}"))
    assert contaminated(_with_doc_attr())
    assert contaminated(_with_context())
    assert not contaminated(ValueError("clean"))


def _with_doc_attr() -> BaseException:
    err = ValueError("clean")
    err.doc = CANARY  # type: ignore[attr-defined]
    return err


def _with_context() -> BaseException:
    try:
        try:
            raise ValueError(CANARY)
        except ValueError:
            raise RuntimeError("clean") from None
    except RuntimeError as exc:
        return exc


@pytest.mark.parametrize("name", sorted(BAD_INPUTS))
def test_a_refused_document_leaves_no_trace_in_the_exception(name: str) -> None:
    exc = _raised(BAD_INPUTS[name])
    assert not contaminated(exc)
    assert exc.__cause__ is None
    assert exc.__context__ is None
    assert vars(exc) == {"code": exc.code}


def test_a_file_that_fails_to_parse_leaves_no_trace(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_bytes(BAD_INPUTS["syntax_error"])
    with pytest.raises(ImportRejected) as info:
        load_zap_json(path)
    assert not contaminated(info.value)
    assert info.value.__cause__ is None
    assert info.value.__context__ is None
