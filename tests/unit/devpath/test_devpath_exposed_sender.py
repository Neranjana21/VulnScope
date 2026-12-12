"""ADR-0019: the four fixed HEAD requests of the exposed-files indicator. Refusals, wire bytes,
what leaves the sender.

Refusal tests feed forged ALLOW decisions to the sender: the policy decides on scheme, host and
port only, so the pin is the only method, path and query control. In each, the socket factory
is a tripwire and an audit hook counts every ``socket()`` and connect: both stay at zero.

Port 3000 is only ever a listener this test process binds itself (``lab_fake``). Leak
assertions compare booleans held in local names; the canary is made at run time.
"""

from __future__ import annotations

import ast
import asyncio
import copy
import dataclasses
import hashlib
import logging
import pickle
import traceback
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from devpath import targets, transport
from devpath.stub import RunningStub
from lab_fake import FakeLabApp, silent_port
from test_devpath_lab_target import bad_decisions, forged, no_network
from test_devpath_transport import Harness

from vulnscope.policy.target import canonical_target
from vulnscope.policy.types import PolicyDecision, RuleId
from vulnscope.validate.types import ProbeResponse

ORIGIN = "http://127.0.0.1:3000"
PATHS = {
    "FILE_CONTROL": "/vs-nf-4c1d9e7a",
    "FILE_GIT_HEAD": "/.git/HEAD",
    "FILE_ENV": "/.env",
    "FILE_FTP": "/ftp/",
}
OTHERS = {
    "HEAD_ROOT": "/",
    "SQL_CONTROL": "/rest/products/search?q=vsctl7f3a",
    "SQL_PROBE": "/rest/products/search?q=')",
}
PREFIX = "devpath.exposed_files@1|job="
pytestmark = pytest.mark.usefixtures("body_data")


def shape(name: str) -> Any:
    return getattr(targets, name)


def url(name: str) -> str:
    return ORIGIN + {**PATHS, **OTHERS}[name]


def head(status: int = 200, *header_lines: bytes, reason: bytes = b"X") -> bytes:
    lines = b"".join(line + b"\r\n" for line in header_lines)
    return b"HTTP/1.1 %d %s\r\n%sConnection: close\r\n\r\n" % (status, reason, lines)


async def probe(harness: Harness, name: str, target: Any = targets.JUICE_SHOP) -> Any:
    return await transport.guarded_probe(
        target=target,
        shape=shape(name),
        fresh_view=harness.fresh_view,
        deps=harness.deps,
        run_id="run-1",
    )


async def refuse_pinned(
    monkeypatch: pytest.MonkeyPatch, target: Any, decision: PolicyDecision, sent_shape: Any
) -> str:
    sending = asyncio.Event()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await transport._pinned_send(target, decision, sending, sent_shape)
    assert not sending.is_set()
    return str(caught.value.code)


@pytest.fixture
def stub() -> Iterator[RunningStub]:
    with RunningStub("insecure") as running:
        yield running


# --- the fixed lines and the allowlist ---


def test_the_fixed_request_lines_are_pinned() -> None:
    for name, path in PATHS.items():
        line = transport._request_line(targets.JUICE_SHOP, shape(name), None)
        assert line == ("HEAD", path, PREFIX)
    assert transport.EXPOSED_ADAPTER_PREFIX == PREFIX


def test_the_four_shapes_are_distinct_sealed_markers() -> None:
    objects = [shape(n) for n in PATHS]
    assert len({id(o) for o in objects}) == 4
    for item in objects:
        assert type(item) is targets.RequestShape
        assert not hasattr(item, "__dict__")


def test_no_other_exposed_path_exists_in_the_development_code() -> None:
    found: list[str] = []
    for source in sorted(Path(transport.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                if text.startswith(("/.", "/ftp", "/vs-nf")):
                    found.append(text)
    assert sorted(found) == sorted(PATHS.values())


def test_the_policy_parser_accepts_the_four_fixed_targets() -> None:
    """Slice 3 precondition: the dot paths are not refused by the policy target parser."""
    for name in PATHS:
        parsed = canonical_target(url(name))
        assert (parsed.scheme, parsed.host, parsed.port) == ("http", "127.0.0.1", 3000)


@pytest.mark.parametrize("name", PATHS)
def test_a_file_shape_goes_to_the_lab_app_only(name: str, stub: RunningStub) -> None:
    with pytest.raises(transport.SendRefused) as caught:
        transport._request_line(stub, shape(name), None)
    assert caught.value.code == "shape_not_allowed"


@pytest.mark.parametrize("name", OTHERS)
async def test_guarded_probe_refuses_the_older_shapes(name: str) -> None:
    harness = Harness()
    with pytest.raises(transport.SendRefused) as caught:
        await probe(harness, name)
    assert (caught.value.code, caught.value.decision, harness.ledger.entries) == (
        "shape_not_allowed",
        None,
        [],
    )


@pytest.mark.parametrize("name", PATHS)
async def test_the_older_entry_points_refuse_the_file_shapes(name: str) -> None:
    harness = Harness()
    with pytest.raises(transport.SendRefused) as caught:
        await transport.guarded_get(
            target=targets.JUICE_SHOP,
            shape=shape(name),
            fresh_view=harness.fresh_view,
            deps=harness.deps,
            run_id="run-1",
        )
    assert caught.value.code == "shape_not_allowed" and harness.ledger.entries == []


@pytest.mark.parametrize("name", PATHS)
async def test_guarded_probe_refuses_a_stub_target(name: str, stub: RunningStub) -> None:
    harness = Harness()
    with pytest.raises(transport.SendRefused) as caught:
        await probe(harness, name, stub)
    assert caught.value.code == "shape_not_allowed" and harness.ledger.entries == []


# --- the pin ---


@pytest.mark.parametrize("name", PATHS)
def test_each_shape_accepts_exactly_its_own_target_text(name: str) -> None:
    assert transport._refusal(forged(url(name)), 3000, shape(name)) is None
    for other in (set(PATHS) | set(OTHERS)) - {name}:
        assert transport._refusal(forged(url(other)), 3000, shape(name)) == "target_not_exact"


@pytest.mark.parametrize(
    ("sent", "decided"), [(a, b) for a in PATHS for b in (*PATHS, *OTHERS) if a != b], ids=str
)
async def test_a_decision_for_one_shape_sent_as_another_is_refused(
    monkeypatch: pytest.MonkeyPatch, sent: str, decided: str
) -> None:
    code = await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(url(decided)), shape(sent))
    assert code == "target_not_exact"


@pytest.mark.parametrize("sent", OTHERS)
@pytest.mark.parametrize("decided", PATHS)
async def test_a_file_decision_sent_as_an_older_shape_is_refused(
    monkeypatch: pytest.MonkeyPatch, sent: str, decided: str
) -> None:
    code = await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(url(decided)), shape(sent))
    assert code == "target_not_exact"


VARIANTS = {
    "git_head": [
        "/.git/head",
        "/.GIT/HEAD",
        "/.Git/Head",
        "/.git/HEAD/",
        "/.git/HEAD?",
        "/.git/HEAD?a=1",
        "/.git//HEAD",
        "//.git/HEAD",
        "/.git/./HEAD",
        "/.git/x/../HEAD",
        "/%2egit/HEAD",
        "/.git/%48EAD",
        "/.git%2FHEAD",
        "/.git/HEAD#x",
        "/.git/HEAD ",
        "/.git/HEAD;x",
        "/.git",
        "/.git/",
        "/.git/HEAD%00",
        "/.git/HEAD\r\nX: 1",
        "/git/HEAD",
        "/.git/HEADx",
        "/.git/config",
        "/.git/HEAD&x=1",
    ],
    "env": [
        "/.ENV",
        "/.Env",
        "/.env/",
        "/.env?",
        "/.env?a=1",
        "//.env",
        "/./.env",
        "/x/../.env",
        "/%2eenv",
        "/.env%00",
        "/.env#x",
        "/.env ",
        "/.env;x",
        "/env",
        "/.envx",
        "/.env.local",
        "/.env\r\nX: 1",
        "/.env.bak",
    ],
    "ftp": [
        "/ftp",
        "/FTP/",
        "/Ftp/",
        "/ftp//",
        "//ftp/",
        "/ftp/?",
        "/ftp/?a=1",
        "/ftp/.",
        "/ftp/..",
        "/ftp/../ftp/",
        "/%66tp/",
        "/ftp%2F",
        "/ftp/#x",
        "/ftp/ ",
        "/ftp/;x",
        "/ftp/x",
        "/ftp/\r\nX: 1",
    ],
    "control": [
        "/vs-nf-4c1d9e7b",
        "/VS-NF-4C1D9E7A",
        "/vs-nf-4c1d9e7a/",
        "/vs-nf-4c1d9e7a?a=1",
        "/vs-nf-4c1d9e7a#x",
        "//vs-nf-4c1d9e7a",
        "/vs-nf-4c1d9e7",
        "/%76s-nf-4c1d9e7a",
    ],
}
SHAPE_OF = {
    "git_head": "FILE_GIT_HEAD",
    "env": "FILE_ENV",
    "ftp": "FILE_FTP",
    "control": "FILE_CONTROL",
}
VARIANT_CASES = [(key, text) for key, texts in VARIANTS.items() for text in texts]


@pytest.mark.parametrize(
    ("key", "text"), VARIANT_CASES, ids=[f"{k}:{t!r}" for k, t in VARIANT_CASES]
)
async def test_a_path_variant_never_reaches_a_socket(
    monkeypatch: pytest.MonkeyPatch, key: str, text: str
) -> None:
    await refuse_pinned(
        monkeypatch, targets.JUICE_SHOP, forged(ORIGIN + text), shape(SHAPE_OF[key])
    )


@pytest.mark.parametrize("name", PATHS)
@pytest.mark.parametrize(
    "target_text",
    ["ftp/", ".env", "127.0.0.1:3000/.env", "/ftp/", "/.env", "//127.0.0.1:3000/.env", ""],
)
async def test_a_target_that_is_not_an_absolute_url_is_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, target_text: str
) -> None:
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(target_text), shape(name))


@pytest.mark.parametrize(
    "base",
    [
        "http://127.0.0.2:3000",
        "http://0.0.0.0:3000",
        "http://[::1]:3000",
        "http://10.0.0.5:3000",
        "http://169.254.169.254:3000",
        "http://localhost:3000",
        "http://127.1:3000",
        "http://2130706433:3000",
        "http://user@127.0.0.1:3000",
        "https://127.0.0.1:3000",
        "HTTP://127.0.0.1:3000",
        "http://127.0.0.1",
        "http://127.0.0.1:80",
        "http://127.0.0.1:3001",
        "http://127.0.0.1:03000",
    ],
)
@pytest.mark.parametrize("name", PATHS)
async def test_a_wrong_scheme_host_or_port_never_reaches_a_socket(
    monkeypatch: pytest.MonkeyPatch, name: str, base: str
) -> None:
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(base + PATHS[name]), shape(name))


@pytest.mark.parametrize("case", sorted(bad_decisions(3000, 40000)))
@pytest.mark.parametrize("name", PATHS)
async def test_the_older_forged_matrix_holds_for_the_file_shapes(
    monkeypatch: pytest.MonkeyPatch, name: str, case: str
) -> None:
    decision = bad_decisions(3000, 40000)[case]
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape(name))


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"allowed": False}, "not_an_allow"),
        ({"allowed": 1}, "not_an_allow"),
        ({"rule_id": RuleId.RATE}, "not_an_allow"),
        ({"ledger_seq": None}, "not_recorded"),
        ({"resolved_ips": ("127.0.0.2",)}, "address_not_pinned"),
        ({"resolved_ips": ()}, "address_not_pinned"),
    ],
)
@pytest.mark.parametrize("name", PATHS)
async def test_a_bad_decision_with_the_exact_target_is_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, changes: dict[str, Any], code: str
) -> None:
    decision = dataclasses.replace(forged(url(name)), **changes)
    assert await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape(name)) == code


@pytest.mark.parametrize("name", PATHS)
@pytest.mark.parametrize(("change", "code"), [("kind", "kind_not_pinned"), ("hop", "redirect_hop")])
async def test_a_wrong_action_with_the_exact_target_is_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, change: str, code: str
) -> None:
    target = url(name)
    decision = forged(target, kind="dns") if change == "kind" else forged(target, hop=True)
    assert await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape(name)) == code


def _fake_shapes() -> dict[str, Any]:
    def subclass() -> Any:
        return type("Sub", (targets.RequestShape,), {})()

    def equal() -> Any:
        namespace = {"__eq__": lambda self, other: True, "__hash__": object.__hash__}
        return type("Equal", (targets.RequestShape,), namespace)()

    return {
        "new-instance": lambda: targets.RequestShape(),
        "copy": lambda: copy.copy(targets.FILE_ENV),
        "deepcopy": lambda: copy.deepcopy(targets.FILE_ENV),
        "pickled": lambda: pickle.loads(pickle.dumps(targets.FILE_ENV)),
        "subclass": subclass,
        "equal-instance": equal,
        "class-object": lambda: targets.RequestShape,
        "none": lambda: None,
        "method-HEAD": lambda: "HEAD",
        "method-GET": lambda: "GET",
        "path": lambda: "/.env",
        "url": lambda: url("FILE_ENV"),
        "name": lambda: "FILE_ENV",
        "pair": lambda: ("HEAD", "/.env"),
        "bytes": lambda: b"/.env",
    }


@pytest.mark.parametrize("fake", sorted(_fake_shapes()))
@pytest.mark.parametrize("decided", PATHS)
async def test_a_fake_shape_is_refused_everywhere(
    monkeypatch: pytest.MonkeyPatch, fake: str, decided: str
) -> None:
    made = _fake_shapes()[fake]()
    code = await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(url(decided)), made)
    assert code == "shape_not_allowed"
    harness = Harness()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await transport.guarded_probe(
                target=targets.JUICE_SHOP,
                shape=made,
                fresh_view=harness.fresh_view,
                deps=harness.deps,
                run_id="run-1",
            )
    assert caught.value.code == "shape_not_allowed" and harness.ledger.entries == []


@pytest.mark.parametrize("fake_target", ["lab", None, "127.0.0.1", ("127.0.0.1", 3000)])
async def test_a_fake_target_is_refused(monkeypatch: pytest.MonkeyPatch, fake_target: Any) -> None:
    harness = Harness()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused):
            await probe(harness, "FILE_ENV", fake_target)
    assert harness.ledger.entries == []


# --- recheck, one decision per request ---


@pytest.mark.parametrize("name", PATHS)
async def test_a_revoke_between_the_decision_and_the_send_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    harness = Harness()
    real = harness.ledger.append

    async def append(**kwargs: Any) -> Any:
        entry = await real(**kwargs)
        harness.view_changes.update(status="revoked")
        return entry

    harness.ledger.append = append  # type: ignore[method-assign]
    sending = asyncio.Event()
    with FakeLabApp(head(200)) as app:
        with pytest.raises(transport.SendRefused) as caught:
            await transport.guarded_probe(
                target=targets.JUICE_SHOP,
                shape=shape(name),
                fresh_view=harness.fresh_view,
                deps=harness.deps,
                run_id="run-1",
                sending=sending,
            )
    assert caught.value.code == "revoked_before_send"
    assert (app.requests, sending.is_set()) == ([], False)
    assert [e["payload"]["rule_id"] for e in harness.ledger.entries] == ["ALLOW"]


async def test_a_denial_is_recorded_and_nothing_is_sent() -> None:
    harness = Harness(lab_enabled=False)
    with FakeLabApp(head(200)) as app:
        decision, response = await probe(harness, "FILE_ENV")
    assert (decision.allowed, response, app.requests) == (False, None, [])
    assert len(harness.ledger.entries) == 1


async def test_four_requests_take_four_decisions_each_with_its_own_recheck() -> None:
    harness = Harness()
    with FakeLabApp(head(200)) as app:
        decisions = [(await probe(harness, name))[0] for name in PATHS]
    assert harness.events == ["view", "head", "append", "view"] * 4
    assert [d.ledger_seq for d in decisions] == [0, 1, 2, 3] and len(app.requests) == 4
    actions = [e["payload"]["action"] for e in harness.ledger.entries]
    assert {a["adapter"] for a in actions} == {PREFIX + "run-1"}
    assert len({a["target_sha256"] for a in actions}) == 4


# --- the wire ---

WIRE = {
    name: b"HEAD %s HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nConnection: close\r\n\r\n" % path.encode()
    for name, path in PATHS.items()
}


@pytest.mark.parametrize("name", PATHS)
async def test_the_exact_wire_bytes(name: str) -> None:
    harness = Harness()
    with FakeLabApp(head(200, b"Content-Type: text/plain")) as app:
        await probe(harness, name)
    assert app.requests == [WIRE[name]]
    assert app.extra_bytes() == b""  # no request body follows the headers


@pytest.mark.parametrize("name", PATHS)
async def test_the_url_rebuilt_from_the_wire_is_the_one_the_ledger_hashed(name: str) -> None:
    harness = Harness()
    with FakeLabApp(head(200)) as app:
        await probe(harness, name)
    [request] = app.requests
    lines = request.split(b"\r\n")
    _, sent_target, _ = lines[0].split(b" ")
    [host] = [line[6:] for line in lines if line.startswith(b"Host: ")]
    rebuilt = b"http://" + host + sent_target
    [entry] = harness.ledger.entries
    assert hashlib.sha256(rebuilt).hexdigest() == entry["payload"]["action"]["target_sha256"]
    assert rebuilt == url(name).encode()


async def test_no_cookie_or_auth_is_sent_after_the_server_sets_one() -> None:
    raw = head(200, b"Set-Cookie: sid=abc", b"WWW-Authenticate: Basic", b"Content-Type: text/html")
    harness = Harness()
    with FakeLabApp(raw) as app:
        for name in PATHS:
            await probe(harness, name)
    assert app.requests == [WIRE[n] for n in PATHS]


# --- what leaves the sender: a status and one media class ---

MEDIA_CASES = {
    b"text/html": "html",
    b"TEXT/HTML": "html",
    b"text/html; charset=utf-8": "html",
    b" text/html ;charset=utf-8": "html",
    b"application/xhtml+xml": "html",
    b"text/plain": "plain",
    b"text/plain; charset=UTF-8": "plain",
    b"application/json": "json",
    b"application/json; charset=utf-8": "json",
    b"application/octet-stream": "octet",
    b"image/png": "other",
    b"text/css": "other",
    b"application/x-git": "other",
    b"garbage": "other",
    b"": "other",
    b";": "other",
}


@pytest.mark.parametrize("value", MEDIA_CASES, ids=[repr(v) for v in MEDIA_CASES])
async def test_the_media_type_is_one_class_of_a_closed_set(value: bytes) -> None:
    with FakeLabApp(head(200, b"Content-Type: " + value)):
        _, response = await probe(Harness(), "FILE_ENV")
    assert response == ProbeResponse(status=200, media=MEDIA_CASES[value])  # type: ignore[arg-type]


async def test_no_content_type_is_absent() -> None:
    with FakeLabApp(head(200)):
        _, response = await probe(Harness(), "FILE_ENV")
    assert response == ProbeResponse(status=200, media="absent")


@pytest.mark.parametrize(
    "extra",
    [
        [b"Content-Type: text/html", b"Content-Type: text/html"],
        [b"Content-Type: text/html", b"Content-Type: text/plain"],
        [b"content-type: text/html", b"Content-Type: text/html"],
    ],
    ids=["duplicate", "conflicting", "mixed-case-duplicate"],
)
async def test_duplicate_or_conflicting_content_type_is_ambiguous(extra: list[bytes]) -> None:
    with FakeLabApp(head(200, *extra)):
        with pytest.raises(transport.SendFailed) as caught:
            await probe(Harness(), "FILE_ENV")
    assert caught.value.code == "headers_ambiguous"
    assert "headers_ambiguous" in transport.FAILURE_CODES


@pytest.mark.parametrize("status", [200, 204, 301, 302, 401, 403, 404, 405, 410, 500, 501, 503])
async def test_the_status_is_returned_unchanged(status: int) -> None:
    with FakeLabApp(head(status, b"Content-Type: text/plain")):
        _, response = await probe(Harness(), "FILE_GIT_HEAD")
    assert response == ProbeResponse(status=status, media="plain")


async def test_a_redirect_is_not_followed() -> None:
    raw = head(302, b"Location: http://127.0.0.1:3000/.env", b"Content-Type: text/html")
    with FakeLabApp(raw) as app:
        _, response = await probe(Harness(), "FILE_ENV")
    assert len(app.requests) == 1
    assert response == ProbeResponse(status=302, media="html")


async def test_content_length_is_deliberately_unused() -> None:
    """A huge or lying Content-Length on HEAD changes nothing and is not kept."""
    outcomes = []
    for length in (b"0", b"9999999999", b"12"):
        with FakeLabApp(head(200, b"Content-Length: " + length, b"Content-Type: text/plain")):
            outcomes.append((await probe(Harness(), "FILE_ENV"))[1])
    assert outcomes[0] == outcomes[1] == outcomes[2]
    assert "length" not in repr(outcomes[0]).lower()


def _canary() -> str:
    return "headcanary-" + uuid.uuid4().hex


def _hostile(canary: str) -> bytes:
    c = canary.encode()
    return head(
        200,
        b"Content-Type: text/html; charset=" + c,
        b"X-" + c + b": " + c,
        b"Set-Cookie: s=" + c,
        b"Location: http://127.0.0.1:3000/" + c,
        b"Server: " + c,
        b"Content-Length: 123456",
        reason=c,
    )


def _leaks(canary: str, text: str) -> bool:
    return canary in text or canary[11:] in text


async def test_no_canary_leaves_the_sender_or_reaches_the_ledger_or_logs(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    canary = _canary()
    harness = Harness()
    seen: list[str] = []
    with FakeLabApp(_hostile(canary)):
        for name in PATHS:
            decision, response = await probe(harness, name)
            seen += [repr(decision), repr(response)]
    captured = capsys.readouterr()
    everything = "".join(
        seen + [repr(harness.ledger.entries), captured.out, captured.err, caplog.text]
    )
    leaked = _leaks(canary, everything)
    assert not leaked


# --- closed failure codes ---


async def _failure(raw: bytes | None, **patch: Any) -> transport.SendFailed:
    with FakeLabApp(raw):
        with pytest.raises(transport.SendFailed) as caught:
            await probe(Harness(), "FILE_ENV")
    return caught.value


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"", "protocol_error"),
        (b"HTTP/1.1 200 OK\r\nContent-Type: text/pla", "protocol_error"),
        (b"garbage\r\n\r\n", "protocol_error"),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "protocol_error"),
        (b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 17000 + b"\r\n\r\n", "headers_too_large"),
        (b"HTTP/1.1 100 Continue\r\n\r\n" * 2000 + b"HTTP/1.1 200 OK\r\n\r\n", "headers_too_large"),
    ],
    ids=["empty", "cut", "garbage", "101", "huge-headers", "endless-informational"],
)
async def test_failures_have_closed_codes_and_no_target_bytes(raw: bytes, code: str) -> None:
    canary = _canary()
    failure = await _failure(raw + canary.encode() if code == "protocol_error" else raw)
    assert failure.code == code and code in transport.FAILURE_CODES
    text = "".join(traceback.format_exception(failure)) + repr(failure)
    leaked = _leaks(canary, text)
    assert not leaked
    assert failure.__cause__ is None and failure.__context__ is None


async def test_total_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transport, "TOTAL_TIMEOUT_S", 0.2)
    failure = await _failure(None)
    assert failure.code == "timeout"


async def test_a_refused_connection_is_a_connection_error() -> None:
    with silent_port():
        with pytest.raises(transport.SendFailed) as caught:
            await probe(Harness(), "FILE_ENV")
    assert caught.value.code == "connection_error"
