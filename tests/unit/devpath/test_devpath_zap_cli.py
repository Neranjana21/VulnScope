"""devpath.zap_import: one operator-supplied ZAP JSON file plus a scope file, --out only; no
target, host, URL or port option; create-only, both files or neither; read back and checked."""

from __future__ import annotations

import ast
import json
import logging
import re
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "assets"))
import zap_support as z  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "devpath" / "zap_import.py"
SCOPE = {
    "engagement_id": "eng-zap-1",
    "org_id": "org-zap-1",
    "allow": ["*.corp.test", "corp.test", "198.51.100.0/24"],
    "deny": ["secret.corp.test"],
}
HTML, JSON = "zap_import.html", "zap_import.json"
KEY_VALUE = re.compile(r"[a-z_]+=[A-Za-z0-9_.-]+")


def _fail(*_a: Any, **_k: Any) -> Any:
    raise AssertionError("socket used")


@pytest.fixture(autouse=True)
def no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, _fail)
    for method in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method, _fail)


def _files(tmp: Path, document: Any = None, scope: Any = None) -> dict[str, Path]:
    scope_path = tmp / "scope.json"
    scope_path.write_text(json.dumps(SCOPE if scope is None else scope), encoding="utf-8")
    zap_path = tmp / "zap.json"
    zap_path.write_bytes(z.dumps(z.canary_document() if document is None else document))
    return {"scope": scope_path, "zap": zap_path, "out": tmp / "out"}


def _args(f: dict[str, Path], *extra: str) -> list[str]:
    return ["--scope", str(f["scope"]), "--zap", str(f["zap"]), "--out", str(f["out"]), *extra]


def _run(f: dict[str, Path]) -> int:
    from devpath.zap_import import main

    return main(_args(f))


def _outputs(capsys: pytest.CaptureFixture[str]) -> str:
    seen = capsys.readouterr()
    return seen.out + seen.err


def _nothing_left(out: Path) -> bool:
    return not out.exists() or not any(out.iterdir())


def test_success_writes_both_files_and_reports_fixed_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path)
    assert _run(f) == 0
    printed = _outputs(capsys)
    assert "report_written=true" in printed and "schema_version=1" in printed
    assert (f["out"] / HTML).is_file() and (f["out"] / JSON).is_file()
    assert sorted(p.name for p in f["out"].iterdir()) == [HTML, JSON]
    page = (f["out"] / HTML).read_text(encoding="utf-8")
    assert "imported from a ZAP report; not executed or validated by VulnScope" in page
    data = json.loads((f["out"] / JSON).read_text(encoding="utf-8"))
    assert data["kind"] == "zap_import" and data["schema_version"] == 1
    assert "nothing is sent" in printed.lower()


def test_output_is_only_fixed_keys_counts_and_constants(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path)
    assert _run(f) == 0
    from devpath.zap_import import BANNER

    for line in _outputs(capsys).splitlines():
        if line == BANNER:
            continue
        assert all(KEY_VALUE.fullmatch(tok) for tok in line.split()), "unexpected output shape"


def test_canaries_are_absent_from_every_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    f = _files(tmp_path)
    assert _run(f) == 0
    html_text = (f["out"] / HTML).read_text(encoding="utf-8")
    json_text = (f["out"] / JSON).read_text(encoding="utf-8")
    assert not z.leaks(html_text)
    assert not z.leaks(json_text)
    assert not z.leaks(_outputs(capsys))
    assert not z.leaks(caplog.text)


def test_canaries_are_absent_from_refusal_output_and_exceptions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    c = z.CANARIES
    f = _files(tmp_path)
    f["zap"].write_text(
        '{"site": [], "' + c["extra_key"] + '": 1, "' + c["extra_key"] + '": 2}', encoding="utf-8"
    )
    assert _run(f) == 2
    printed = _outputs(capsys)
    assert "refused=import_zap_duplicate_key" in printed and "report_written=false" in printed
    assert not z.leaks(printed) and not z.leaks(caplog.text)
    from vulnscope.adapters.common import ImportRejected
    from vulnscope.adapters.zap_json import parse_zap_json

    with pytest.raises(ImportRejected) as info:
        parse_zap_json(f["zap"].read_bytes())
    assert not z.leaks(repr(info.value)) and not z.leaks(str(info.value))


def test_unexpected_errors_print_only_the_class_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    def boom(_path: Any) -> Any:
        raise RuntimeError(z.CANARIES["extra_value"])

    monkeypatch.setattr(mod, "load_zap_json", boom)
    f = _files(tmp_path)
    assert _run(f) == 1
    printed = _outputs(capsys)
    assert "error=RuntimeError" in printed and "report_written=false" in printed
    assert not z.leaks(printed) and _nothing_left(f["out"])


def test_the_word_confirmed_is_never_printed_or_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = z.report([z.site(alerts=[z.alert(confidence="4", riskcode="3")])])
    f = _files(tmp_path, doc)
    assert _run(f) == 0
    blob = _outputs(capsys) + (f["out"] / HTML).read_text() + (f["out"] / JSON).read_text()
    assert "confirm" not in blob.lower()
    assert "set by a ZAP user" in (f["out"] / HTML).read_text()
    assert "confirm" not in MODULE.read_text(encoding="utf-8").lower()


def test_labels_decisions_and_counts_are_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sites = [
        z.site(h, [z.alert(instances=[z.instance(f"http://{h}/")])])
        for h in (
            "198.51.100.7",
            "secret.corp.test",
            "other.example.test",
            "metadata.google.internal",
        )
    ]
    f = _files(tmp_path, z.report(sites))
    assert _run(f) == 0
    printed = _outputs(capsys)
    assert "decisions_recorded=4" in printed and "hosts=4" in printed
    assert "label_in_scope=1" in printed and "label_excluded=1" in printed
    assert "label_denied=1" in printed and "label_unknown=1" in printed
    data = json.loads((f["out"] / JSON).read_text(encoding="utf-8"))
    assert {a["provenance"] for a in data["inventory"]["assets"]} == {"imported"}
    assert all(a["decision_seq"] >= 0 for a in data["inventory"]["assets"])


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (b"", "bad_json"),
        (b"{", "bad_json"),
        (b'{"a": NaN}', "bad_json"),
        (b"[]", "wrong_shape"),
        (b'{"site": []}', "wrong_shape"),
        (b'{"site": [], "site": []}', "duplicate_key"),
        (b" " * (2 * 1024 * 1024 + 1), "too_large"),
        (b'{"site": ' + b"[" * 30 + b"]" * 30 + b"}", "too_deep"),
    ],
)
def test_refused_zap_files_leave_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes, code: str
) -> None:
    f = _files(tmp_path)
    f["zap"].write_bytes(content)
    assert _run(f) == 2
    printed = _outputs(capsys)
    assert f"refused=import_zap_{code}" in printed and "report_written=false" in printed
    assert "report_written=true" not in printed and _nothing_left(f["out"])


def test_a_file_with_no_valid_alert_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path, z.report([z.site(alerts=[z.alert(pluginid="bad")])]))
    assert _run(f) == 2
    assert "refused=zap_no_alerts" in _outputs(capsys) and _nothing_left(f["out"])


def test_a_missing_or_symlinked_zap_file_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path)
    real = f["zap"]
    link = tmp_path / "link.json"
    link.symlink_to(real)
    for path in (tmp_path / "missing.json", link, tmp_path):
        f["zap"] = path
        assert _run(f) == 2
        assert "refused=import_zap_not_a_file" in _outputs(capsys)
    assert _nothing_left(f["out"])


@pytest.mark.parametrize(
    "scope",
    [
        {**SCOPE, "profile": "lab"},
        {**SCOPE, "allow": ["not a host!"]},
        {"allow": []},
        [1],
        {**SCOPE, "extra": 1},
    ],
)
def test_bad_or_lab_scope_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], scope: Any
) -> None:
    f = _files(tmp_path, scope=scope)
    assert _run(f) == 2
    assert "refused=scope_invalid" in _outputs(capsys) and _nothing_left(f["out"])


def test_an_unreadable_scope_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = _files(tmp_path)
    f["scope"].write_text("{", encoding="utf-8")
    assert _run(f) == 2
    assert "refused=scope_unreadable" in _outputs(capsys)
    f["scope"].write_text('{"allow": [], "allow": []}', encoding="utf-8")
    assert _run(f) == 2
    f["scope"] = tmp_path / "missing.json"
    assert _run(f) == 2 and "refused=scope_unreadable" in _outputs(capsys)


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--scope", "s"],
        ["--zap", "z"],
        ["--scope", "s", "--zap", "z", "--target", "a.test"],
        ["--scope", "s", "--zap", "z", "--port", "80"],
        ["--scope", "s", "--zap", "z", "--url", "http://a.test"],
        ["--scope", "s", "--zap", "z", "--host", "a.test"],
        ["--scope", "s", "--zap", "z", "--sc"],  # abbreviations are not accepted
    ],
)
def test_usage_errors_exit_2_without_echoing_arguments(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    from devpath.zap_import import main

    assert main(argv) == 2
    printed = _outputs(capsys)
    assert "usage_error=true" in printed and "report_written=false" in printed
    assert "a.test" not in printed


def test_the_parser_has_only_file_and_out_options() -> None:
    from devpath.zap_import import build_parser

    options = {
        opt
        for action in build_parser()._actions
        for opt in action.option_strings  # noqa: SLF001
    }
    assert options <= {"-h", "--help", "--scope", "--zap", "--out"}
    joined = " ".join(options).lower()
    for banned in ("target", "port", "host", "url", "lab", "profile", "live", "resolve"):
        assert banned not in joined


def test_the_report_too_large_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    def too_big(*_a: Any, **_k: Any) -> str:
        raise ValueError("size")

    monkeypatch.setattr(mod, "build_zap_json", too_big)
    f = _files(tmp_path)
    assert _run(f) == 2
    assert "refused=report_too_large" in _outputs(capsys) and _nothing_left(f["out"])


def test_a_failing_json_check_refuses_and_leaves_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    monkeypatch.setattr(mod, "check_zap_json", lambda *_a, **_k: ("json_differs_from_model",))
    f = _files(tmp_path)
    assert _run(f) == 2
    printed = _outputs(capsys)
    assert "refused=report_json_check_failed" in printed and "report_written=false" in printed
    assert _nothing_left(f["out"])


# --- out directory rules ---


@pytest.mark.parametrize("existing", [[HTML], [JSON], [HTML, JSON]])
def test_an_existing_report_file_is_never_replaced(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], existing: list[str]
) -> None:
    f = _files(tmp_path)
    f["out"].mkdir()
    for name in existing:
        (f["out"] / name).write_bytes(b"ORIGINAL " + name.encode())
    assert _run(f) == 2
    printed = _outputs(capsys)
    assert "refused=out_report_exists" in printed and "report_written=false" in printed
    for name in existing:
        assert (f["out"] / name).read_bytes() == b"ORIGINAL " + name.encode()
    assert {p.name for p in f["out"].iterdir()} == set(existing)


@pytest.mark.parametrize("name", [HTML, JSON])
def test_a_symlink_at_a_target_is_not_followed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    f = _files(tmp_path)
    f["out"].mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    (f["out"] / name).symlink_to(victim)
    assert _run(f) == 2
    assert victim.read_text(encoding="utf-8") == "keep"
    assert [p.name for p in f["out"].iterdir()] == [name]
    (f["out"] / name).unlink()
    (f["out"] / name).symlink_to(tmp_path / "does-not-exist")
    assert _run(f) == 2
    assert not (tmp_path / "does-not-exist").exists()
    assert "out_report_exists" in _outputs(capsys)


def test_a_symlink_in_the_out_path_or_a_file_as_out_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "linked").symlink_to(real)
    f["out"] = tmp_path / "linked"
    assert _run(f) == 2 and "refused=out_symlink" in _outputs(capsys)
    f["out"] = tmp_path / "linked" / "sub"
    assert _run(f) == 2 and "refused=out_symlink" in _outputs(capsys)
    assert list(real.iterdir()) == []
    afile = tmp_path / "afile"
    afile.write_text("x", encoding="utf-8")
    f["out"] = afile
    assert _run(f) == 2 and "refused=out_not_directory" in _outputs(capsys)
    assert afile.read_text(encoding="utf-8") == "x"


def test_a_failure_creating_the_json_removes_the_html_this_call_made(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    real_create = mod.create_file

    def failing(out: Path, name: str, text: str) -> None:
        if name == JSON:
            raise OSError("disk full")
        real_create(out, name, text)

    monkeypatch.setattr(mod, "create_file", failing)
    f = _files(tmp_path)
    assert _run(f) == 1
    printed = _outputs(capsys)
    assert "report_written=false" in printed and "error=OSError" in printed
    assert _nothing_left(f["out"])


def test_a_json_that_appears_meanwhile_is_not_touched_and_the_html_is_removed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    real_create = mod.create_file

    def racing(out: Path, name: str, text: str) -> None:
        if name == JSON:
            (out / JSON).write_bytes(b"SOMEONE ELSE")
        real_create(out, name, text)

    monkeypatch.setattr(mod, "create_file", racing)
    f = _files(tmp_path)
    assert _run(f) == 2
    assert "report_written=false" in _outputs(capsys)
    assert (f["out"] / JSON).read_bytes() == b"SOMEONE ELSE"
    assert not (f["out"] / HTML).exists()


def test_read_back_detects_a_tampered_file_and_removes_both(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    real_create = mod.create_file

    def tampering(out: Path, name: str, text: str) -> None:
        real_create(out, name, text)
        if name == JSON:
            (out / JSON).write_text(text.replace('"zap_import"', '"other"'), encoding="utf-8")

    monkeypatch.setattr(mod, "create_file", tampering)
    f = _files(tmp_path)
    assert _run(f) == 2
    printed = _outputs(capsys)
    assert "refused=report_json_check_failed" in printed and "report_written=false" in printed
    assert _nothing_left(f["out"])


def test_read_back_refuses_a_symlink_swapped_in_after_the_write(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    real_create = mod.create_file
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")

    def swapping(out: Path, name: str, text: str) -> None:
        real_create(out, name, text)
        if name == HTML:
            (out / HTML).unlink()
            (out / HTML).symlink_to(victim)

    monkeypatch.setattr(mod, "create_file", swapping)
    f = _files(tmp_path)
    assert _run(f) == 2
    assert "report_written=false" in _outputs(capsys)
    assert victim.read_text(encoding="utf-8") == "keep"
    assert _nothing_left(f["out"])


def test_read_back_refuses_a_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import devpath.zap_import as mod

    real_create = mod.create_file

    def removing(out: Path, name: str, text: str) -> None:
        real_create(out, name, text)
        if name == JSON:
            (out / JSON).unlink()

    monkeypatch.setattr(mod, "create_file", removing)
    f = _files(tmp_path)
    assert _run(f) == 2
    assert "report_written=false" in _outputs(capsys) and _nothing_left(f["out"])


def test_two_runs_into_the_same_folder_refuse_the_second(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path)
    assert _run(f) == 0
    first = (f["out"] / JSON).read_bytes()
    assert _run(f) == 2
    assert (f["out"] / JSON).read_bytes() == first


def test_the_module_imports_no_transport_sender_or_network_module() -> None:
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names.add(module)
            names.update(f"{module}.{a.name}" for a in node.names)
    for name in names:
        assert name.split(".")[0] not in {
            "socket",
            "ssl",
            "http",
            "httpx",
            "h11",
            "urllib",
            "subprocess",
            "sqlalchemy",
        }
        for banned in ("transport", "stub", "runner", "step1", "targets", "engagement"):
            assert not name.startswith(f"devpath.{banned}")
        assert "SystemResolver" not in name
