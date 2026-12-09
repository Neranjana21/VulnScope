"""ADR-0016: the two fixed GETs of the SQL error check. Refusals, wire bytes, the body.

Refusal tests feed forged ALLOW decisions to the sender (the policy ignores path and query,
so the sender's pin is the only method, path and query control). In each of them the socket
factory is a tripwire and an audit hook counts every ``socket()`` and connect: both must
stay at zero.

Port 3000 is only ever a listener this test process binds itself (``lab_fake``).

Leak assertions compare a boolean held in a local name, so a failing test cannot print the
canary or the body. The canary is made at run time and never appears in source.
"""

from __future__ import annotations

import ast
import asyncio
import copy
import dataclasses
import hashlib
import logging
import pickle
import socket
import traceback
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import lab_fake
import pytest
from devpath import targets, transport
from devpath.stub import RunningStub
from lab_fake import FakeLabApp
from test_devpath_lab_target import bad_decisions, forged, no_network
from test_devpath_transport import Harness

from vulnscope.policy.target import canonical_target
from vulnscope.policy.types import PolicyDecision, RuleId

ORIGIN = "http://127.0.0.1:3000"
CONTROL_PATH = "/rest/products/search?q=vsctl7f3a"
PROBE_PATH = "/rest/products/search?q=')"  # raw U+0027 and U+0029; any % is refused
PATHS = {"HEAD_ROOT": "/", "SQL_CONTROL": CONTROL_PATH, "SQL_PROBE": PROBE_PATH}
SQL_SHAPES = ("SQL_CONTROL", "SQL_PROBE")
CAP = 64 * 1024
pytestmark = pytest.mark.usefixtures("body_data")


def shape(name: str) -> Any:
    return getattr(targets, name)


def url(name: str) -> str:
    return ORIGIN + PATHS[name]


def marker() -> bytes:
    return b"SQLITE" + b"_ERROR"


async def refuse_pinned(
    monkeypatch: pytest.MonkeyPatch, target: Any, decision: PolicyDecision, sent_shape: Any
) -> str:
    sending = asyncio.Event()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await transport._pinned_send(target, decision, sending, sent_shape)
    assert not sending.is_set()
    return str(caught.value.code)


async def get(harness: Harness, name: str, target: Any = None) -> Any:
    return await transport.guarded_get(
        target=targets.JUICE_SHOP if target is None else target,
        shape=shape(name),
        fresh_view=harness.fresh_view,
        deps=harness.deps,
        run_id="run-1",
    )


@pytest.fixture
def stub() -> Iterator[RunningStub]:
    with RunningStub("insecure") as running:
        yield running


# --- the pin accepts exactly three strings for the lab app ---


@pytest.mark.parametrize("name", PATHS)
def test_each_shape_accepts_exactly_its_own_target_text(name: str) -> None:
    assert transport._refusal(forged(url(name)), 3000, shape(name)) is None
    for other in set(PATHS) - {name}:
        got = transport._refusal(forged(url(other)), 3000, shape(name))
        assert got == "target_not_exact"


@pytest.mark.parametrize("name", SQL_SHAPES)
def test_the_policy_parser_accepts_the_fixed_targets(name: str) -> None:
    parsed = canonical_target(url(name))
    assert (parsed.scheme, parsed.host, parsed.port) == ("http", "127.0.0.1", 3000)


def test_no_other_path_exists_in_the_development_code() -> None:
    """An enumerated refusal list cannot name every value someone might add to the pin, so
    the path strings in the code are pinned too. The report text lives under ``src/``."""
    found: list[str] = []
    for source in sorted(Path(transport.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "/rest" in node.value or "?q=" in node.value:
                    found.append(node.value)
    assert sorted(found) == sorted([CONTROL_PATH, PROBE_PATH])


def test_the_fixed_request_lines_are_pinned() -> None:
    assert transport._request_line(targets.JUICE_SHOP, targets.HEAD_ROOT, None)[:2] == ("HEAD", "/")
    for name in SQL_SHAPES:
        line = transport._request_line(targets.JUICE_SHOP, shape(name), None)
        assert line[:2] == ("GET", PATHS[name])
        assert line[2] == "devpath.sql_error@1|job="
    assert transport.MAX_BODY_BYTES == CAP
    assert transport.MAX_HEADER_BYTES == 16 * 1024
    assert transport.MAX_BODY_WIRE_BYTES == 2 * CAP


# --- shape against decision target ---


@pytest.mark.parametrize(
    ("sent", "decided"), [(a, b) for a in PATHS for b in PATHS if a != b], ids=str
)
async def test_a_shape_and_decision_target_mismatch_is_refused(
    monkeypatch: pytest.MonkeyPatch, sent: str, decided: str
) -> None:
    """Includes HEAD with a decision for the search path, and GET with a decision for /."""
    code = await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(url(decided)), shape(sent))
    assert code == "target_not_exact"


PATH_VARIANTS = {
    "trailing-slash": "/rest/products/search/?q={q}",
    "upper-path": "/REST/products/search?q={q}",
    "title-path": "/rest/Products/search?q={q}",
    "upper-param": "/rest/products/search?Q={q}",
    "double-slash": "//rest/products/search?q={q}",
    "inner-double-slash": "/rest//products/search?q={q}",
    "dot-segment": "/rest/./products/search?q={q}",
    "dot-dot": "/rest/x/../products/search?q={q}",
    "encoded-dot": "/rest/%2e/products/search?q={q}",
    "encoded-letter": "/%72est/products/search?q={q}",
    "encoded-slash": "/rest%2Fproducts/search?q={q}",
    "path-param": "/rest/products/search;x?q={q}",
    "suffix": "/rest/products/searchx?q={q}",
    "prefix-only": "/rest/products?q={q}",
    "absolute-form": "/http://127.0.0.1:3000/rest/products/search?q={q}",
    "extra-param": "/rest/products/search?q={q}&limit=1",
    "extra-param-first": "/rest/products/search?a=1&q={q}",
    "duplicate-param": "/rest/products/search?q={q}&q={q}",
    "trailing-amp": "/rest/products/search?q={q}&",
    "trailing-quote": "/rest/products/search?q={q}'",
    "fragment": "/rest/products/search?q={q}#x",
    "trailing-space": "/rest/products/search?q={q} ",
    "literal-crlf": "/rest/products/search?q={q}\r\nX-Injected: 1",
    "encoded-crlf": "/rest/products/search?q={q}%0d%0a",
    "literal-nul": "/rest/products/search?q={q}\x00",
    "second-question-mark": "/rest/products/search??q={q}",
    "no-value": "/rest/products/search?q=",
    "no-query": "/rest/products/search",
}
SEARCH = "/rest/products/search?q="


def _queries() -> dict[str, str]:
    """Every value but the two fixed ones. Look-alike quotes are built with ``chr``."""
    values = {
        "percent-quote": "%27",
        "old-probe-lone-quote": "'",
        "old-probe-percent-lone-quote": "%27",
        "percent-quote-paren": "%27)",
        "percent-quote-percent-paren": "%27%29",
        "raw-quote-percent-paren": "'%29",
        "quote-paren-encoded-comma": "')%2C",
        "quote-paren-space": "') ",
        "quote-paren-plus": "')+",
        "quote-paren-comment": "')--",
        "quote-paren-semicolon": "');",
        "quote-paren-extra-param": "')&limit=1",
        "quote-paren-fragment": "')#x",
        "doubled-paren": "'))",
        "paren-quote": ")'",
        "fullwidth-paren": "'" + chr(0xFF09),
        "paren-only": ")",
        "double-encoded-quote": "%2527",
        "triple-encoded-quote": "%252527",
        "bare-percent": "%",
        "percent-then-quote": "%'",
        "unicode-escape-quote": "%u0027",
        "backslash-u-quote": chr(92) + "u0027",
        "backslash-quote": chr(92) + "'",
        "overlong-utf8-quote": "%c0%a7",
        "encoded-fullwidth-quote": "%EF%BC%87",
        "html-decimal-entity": "&#39;",
        "html-hex-entity": "&#x27;",
        "html-named-entity": "&apos;",
        "encoded-html-entity": "%26%2339%3B",
        "right-single-quote": chr(0x2019),
        "left-single-quote": chr(0x2018),
        "modifier-apostrophe": chr(0x02BC),
        "fullwidth-apostrophe": chr(0xFF07),
        "prime": chr(0x2032),
        "acute-accent": chr(0x00B4),
        "backtick": "`",
        "double-quote": '"',
        "encoded-double-quote": "%22",
        "doubled-quote": "''",
        "encoded-doubled-quote": "%27%27",
        "raw-and-encoded-quote": "'%27",
        "quote-space": "' ",
        "quote-plus": "'+",
        "plus-quote": "+'",
        "text-before-quote": "a'",
        "text-after-quote": "'a",
        "quote-comment": "'--",
        "quote-semicolon": "';",
        "quote-paren": "'))",
        "quote-nul": "'" + chr(0),
        "quote-extra-param": "'&limit=1",
        "quote-duplicate-param": "'&q='",
        "quote-fragment": "'#x",
        "quote-newline": "'" + chr(10),
        "or-text": "%27%20OR%201%3D1--",
        "or-raw": "' OR 1=1--",
        "or-raw-no-space": "'OR'1'='1",
        "union-text": "%27%20UNION%20SELECT%201--",
        "union-raw": "qwert')) UNION SELECT 1--",
        "union-no-quote": "UNION",
        "other-control": "vsctl7f3b",
        "upper-control": "VSCTL7F3A",
        "encoded-control": "%76sctl7f3a",
        "control-with-quote": "vsctl7f3a'",
        "apple": "apple",
    }
    cases = {name: SEARCH + value for name, value in values.items()}
    cases["ftp"] = "/ftp"
    cases["login"] = "/rest/user/login"
    return cases


QUERY_VARIANTS = _queries()


@pytest.mark.parametrize("variant", PATH_VARIANTS)
@pytest.mark.parametrize("name", SQL_SHAPES)
async def test_a_path_variant_never_reaches_a_socket(
    monkeypatch: pytest.MonkeyPatch, name: str, variant: str
) -> None:
    value = PATHS[name].split("=", 1)[1]
    decision = forged(ORIGIN + PATH_VARIANTS[variant].replace("{q}", value))
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape(name))


@pytest.mark.parametrize("variant", QUERY_VARIANTS)
@pytest.mark.parametrize("name", PATHS)
async def test_a_query_variant_never_reaches_a_socket(
    monkeypatch: pytest.MonkeyPatch, name: str, variant: str
) -> None:
    decision = forged(ORIGIN + QUERY_VARIANTS[variant])
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape(name))


@pytest.mark.parametrize(
    "target_text",
    [CONTROL_PATH, "rest/products/search?q=')", "127.0.0.1:3000" + PROBE_PATH, PROBE_PATH],
)
async def test_a_target_that_is_not_an_absolute_url_is_refused(
    monkeypatch: pytest.MonkeyPatch, target_text: str
) -> None:
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(target_text), shape("SQL_PROBE"))


@pytest.mark.parametrize(
    "base",
    [
        "http://127.0.0.2:3000",
        "http://0.0.0.0:3000",
        "http://[::1]:3000",
        "http://[::ffff:127.0.0.1]:3000",
        "http://10.0.0.5:3000",
        "http://169.254.169.254:3000",
        "http://localhost:3000",
        "http://localhost.:3000",
        "http://host.docker.internal:3000",
        "http://127.1:3000",
        "http://2130706433:3000",
        "http://0x7f000001:3000",
        "http://127.0.0.1.:3000",
        "http://user@127.0.0.1:3000",
        "http://user:pw@127.0.0.1:3000",
        "https://127.0.0.1:3000",
        "HTTP://127.0.0.1:3000",
        "http://127.0.0.1",
        "http://127.0.0.1:80",
        "http://127.0.0.1:3001",
        "http://127.0.0.1:5432",
        "http://127.0.0.1:03000",
        "http://127.0.0.1:65536",
    ],
)
@pytest.mark.parametrize("name", SQL_SHAPES)
async def test_a_wrong_host_or_port_form_never_reaches_a_socket(
    monkeypatch: pytest.MonkeyPatch, name: str, base: str
) -> None:
    await refuse_pinned(monkeypatch, targets.JUICE_SHOP, forged(base + PATHS[name]), shape(name))


@pytest.mark.parametrize("case", sorted(bad_decisions(3000, 40000)))
@pytest.mark.parametrize("name", SQL_SHAPES)
async def test_the_older_forged_matrix_holds_for_the_get_shapes(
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
@pytest.mark.parametrize("name", SQL_SHAPES)
async def test_a_bad_decision_with_the_exact_target_is_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, changes: dict[str, Any], code: str
) -> None:
    decision = dataclasses.replace(forged(url(name)), **changes)
    got = await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape(name))
    assert got == code


@pytest.mark.parametrize(("change", "code"), [("kind", "kind_not_pinned"), ("hop", "redirect_hop")])
async def test_a_wrong_action_with_the_exact_target_is_refused(
    monkeypatch: pytest.MonkeyPatch, change: str, code: str
) -> None:
    probe = url("SQL_PROBE")
    decision = forged(probe, kind="dns") if change == "kind" else forged(probe, hop=True)
    got = await refuse_pinned(monkeypatch, targets.JUICE_SHOP, decision, shape("SQL_PROBE"))
    assert got == code


# --- the sealed shapes ---


class _SubShape:
    pass


def _fake_shapes() -> dict[str, Any]:
    def subclass() -> Any:
        return type("Sub", (targets.RequestShape,), {})()

    def equal() -> Any:
        namespace = {"__eq__": lambda self, other: True, "__hash__": object.__hash__}
        return type("Equal", (targets.RequestShape,), namespace)()

    class Liar:
        @property
        def __class__(self) -> type:
            return targets.RequestShape

    return {
        "new-instance": lambda: targets.RequestShape(),
        "copy": lambda: copy.copy(targets.SQL_PROBE),
        "deepcopy": lambda: copy.deepcopy(targets.SQL_PROBE),
        "pickled": lambda: pickle.loads(pickle.dumps(targets.SQL_PROBE)),
        "subclass": subclass,
        "equal-instance": equal,
        "class-spoof": Liar,
        "plain-object": _SubShape,
        "class-object": lambda: targets.RequestShape,
        "none": lambda: None,
        **{
            f"method-{m}": (lambda value=m: value)
            for m in ("GET", "get", "Get", "HEAD", "head", "Head", "POST", "PUT", "PATCH")
        },
        **{
            f"method-{m}": (lambda value=m: value)
            for m in ("DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND")
        },
        "bytes": lambda: b"GET",
        "path": lambda: PROBE_PATH,
        "url": lambda: url("SQL_PROBE"),
        "name": lambda: "SQL_PROBE",
        "pair": lambda: ("GET", PROBE_PATH),
        "post-pair": lambda: ("POST", PROBE_PATH),
    }


FAKE_NAMES = (
    "new-instance copy deepcopy pickled subclass equal-instance class-spoof plain-object "
    "class-object none method-GET method-get method-Get method-HEAD method-head method-Head "
    "method-POST method-PUT method-PATCH method-DELETE method-OPTIONS method-TRACE "
    "method-CONNECT method-PROPFIND bytes path url name pair post-pair"
).split()


def test_the_fake_shape_list_is_complete() -> None:
    assert sorted(_fake_shapes()) == sorted(FAKE_NAMES)


@pytest.mark.parametrize("fake", FAKE_NAMES)
@pytest.mark.parametrize("decided", PATHS)
async def test_a_fake_shape_never_reaches_a_socket(
    monkeypatch: pytest.MonkeyPatch, decided: str, fake: str
) -> None:
    forged_shape = _fake_shapes()[fake]()
    assert all(forged_shape is not shape(name) for name in PATHS)
    code = await refuse_pinned(
        monkeypatch, targets.JUICE_SHOP, forged(url(decided)), forged_shape
    )
    assert code == "shape_not_allowed"


@pytest.mark.parametrize("fake", [*FAKE_NAMES, "HEAD_ROOT"])
async def test_guarded_get_refuses_a_fake_shape_before_any_read(
    monkeypatch: pytest.MonkeyPatch, fake: str
) -> None:
    forged_shape = targets.HEAD_ROOT if fake == "HEAD_ROOT" else _fake_shapes()[fake]()
    harness = Harness()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await transport.guarded_get(
                target=targets.JUICE_SHOP,
                shape=forged_shape,
                fresh_view=harness.fresh_view,
                deps=harness.deps,
                run_id="run-1",
            )
    assert caught.value.code == "shape_not_allowed"
    assert (harness.events, harness.ledger.entries) == ([], [])


def test_the_shapes_carry_no_state() -> None:
    for name in PATHS:
        with pytest.raises(AttributeError):
            shape(name).path = "/ftp"
    assert len({id(shape(name)) for name in PATHS}) == 3


# --- the target restriction: the stub gets HEAD / only ---


@pytest.mark.parametrize("name", SQL_SHAPES)
async def test_the_stub_never_gets_a_get(
    stub: RunningStub, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    decision = forged(f"http://127.0.0.1:{stub.port}{PATHS[name]}")
    code = await refuse_pinned(monkeypatch, stub, decision, shape(name))
    assert code == "shape_not_allowed"
    harness = Harness()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await get(harness, name, stub)
    assert caught.value.code == "shape_not_allowed"
    assert (harness.events, harness.ledger.entries) == ([], [])


@pytest.mark.parametrize("name", SQL_SHAPES)
@pytest.mark.parametrize("fake", ["new-instance", "none", "url", "port"])
async def test_other_targets_never_get_a_get(
    monkeypatch: pytest.MonkeyPatch, name: str, fake: str
) -> None:
    target = {
        "new-instance": targets.LabTarget(),
        "none": None,
        "url": url(name),
        "port": 3000,
    }[fake]
    harness = Harness()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await transport.guarded_get(
                target=target,  # type: ignore[arg-type]
                shape=shape(name),
                fresh_view=harness.fresh_view,
                deps=harness.deps,
                run_id="run-1",
            )
        with pytest.raises(transport.SendRefused):
            await transport._pinned_send(target, forged(url(name)), None, shape(name))
    assert caught.value.code == "not_the_real_stub"
    assert harness.events == []


# --- one decision, one request, each with its own re-check ---


@pytest.mark.parametrize("name", SQL_SHAPES)
@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"ledger_seq": None}, "not_recorded"),
        ({"rule_id": RuleId.OUT_OF_SCOPE}, "not_an_allow"),
        ({"resolved_ips": ("10.0.0.1",)}, "address_not_pinned"),
    ],
)
async def test_guarded_get_applies_the_pin(
    monkeypatch: pytest.MonkeyPatch, name: str, changes: dict[str, Any], code: str
) -> None:
    real = transport.decide_and_record

    async def fake(*args: Any, **kwargs: Any) -> PolicyDecision:
        return dataclasses.replace(await real(*args, **kwargs), **changes)

    monkeypatch.setattr(transport, "decide_and_record", fake)
    harness = Harness()
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await get(harness, name)
    assert caught.value.code == code
    assert harness.events == ["view", "head", "append", "view"]


@pytest.mark.parametrize("decided", ["HEAD_ROOT", "SQL_CONTROL"])
async def test_a_reused_decision_for_another_request_is_refused(
    monkeypatch: pytest.MonkeyPatch, decided: str
) -> None:
    """The decision call answers a probe with a decision made for another request."""

    async def stale(*args: Any, **kwargs: Any) -> PolicyDecision:
        return forged(url(decided), adapter="devpath.sql_error@1|job=run-1")

    monkeypatch.setattr(transport, "decide_and_record", stale)
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await get(Harness(), "SQL_PROBE")
    assert caught.value.code == "action_mismatch"


@pytest.mark.parametrize("name", SQL_SHAPES)
@pytest.mark.parametrize(
    ("changes", "code"),
    [
        (lambda: {"status": "revoked"}, "revoked_before_send"),
        (
            lambda: {"window_not_after": datetime.now(UTC) - timedelta(microseconds=1)},
            "window_closed_before_send",
        ),
    ],
    ids=["revoked", "window-expired"],
)
async def test_a_change_during_recording_sends_no_get(
    monkeypatch: pytest.MonkeyPatch, name: str, changes: Any, code: str
) -> None:
    harness = Harness()
    real = harness.ledger.append

    async def append(**kwargs: Any) -> Any:
        entry = await real(**kwargs)
        harness.view_changes.update(changes())
        return entry

    harness.ledger.append = append  # type: ignore[method-assign]
    with no_network(monkeypatch):
        with pytest.raises(transport.SendRefused) as caught:
            await get(harness, name)
    assert caught.value.code == code
    assert [e["payload"]["rule_id"] for e in harness.ledger.entries] == ["ALLOW"]


@pytest.mark.parametrize("name", SQL_SHAPES)
async def test_a_denied_get_is_recorded_and_nothing_is_sent(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    harness = Harness()
    harness.view_changes["status"] = "revoked"
    with no_network(monkeypatch):
        decision, response = await get(harness, name)
    assert (decision.rule_id, response) == (RuleId.REVOKED, None)
    assert [e["payload"]["rule_id"] for e in harness.ledger.entries] == ["REVOKED"]


@pytest.mark.parametrize("failing", ["head", "append"])
async def test_a_ledger_failure_sends_no_get(
    monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    with no_network(monkeypatch):
        with pytest.raises(ConnectionError):
            await get(Harness(ledger_fail=failing), "SQL_PROBE")


async def test_the_rate_limit_denies_when_the_bucket_is_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Policy's own limit, unchanged: a denial is recorded and nothing is sent."""
    harness = Harness()
    harness.view_changes["rate_limit_rps"] = 1.0
    with FakeLabApp(http(200, b"")) as app:
        await get(harness, "SQL_CONTROL")
        decision, response = await get(harness, "SQL_PROBE")
    assert (decision.rule_id, response, len(app.requests)) == (RuleId.RATE, None, 1)


# --- exact wire bytes, against a listener this test owns ---


def http(status: int, body: bytes, extra: bytes = b"") -> bytes:
    head = f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n".encode()
    return head + extra + b"Connection: close\r\n\r\n" + body


def chunked(status: int, *parts: bytes, end: bytes = b"0\r\n\r\n") -> bytes:
    head = f"HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
    framed = b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in parts)
    return head + framed + end


WIRE = {
    "HEAD_ROOT": b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nConnection: close\r\n\r\n",
    "SQL_CONTROL": (
        b"GET /rest/products/search?q=vsctl7f3a HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n"
        b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    ),
    "SQL_PROBE": (
        b"GET /rest/products/search?q=') HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n"
        b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    ),
}


@pytest.mark.parametrize("name", PATHS)
async def test_the_exact_wire_bytes(name: str) -> None:
    harness = Harness()
    with FakeLabApp(http(200, b"")) as app:
        if name == "HEAD_ROOT":
            await harness.head(targets.JUICE_SHOP)
        else:
            await get(harness, name)
    assert app.requests == [WIRE[name]]
    assert app.extra_bytes() == b""  # no request body follows the headers


@pytest.mark.parametrize("name", PATHS)
async def test_the_url_rebuilt_from_the_wire_is_the_one_the_ledger_hashed(name: str) -> None:
    harness = Harness()
    with FakeLabApp(http(200, b"")) as app:
        if name == "HEAD_ROOT":
            await harness.head(targets.JUICE_SHOP)
        else:
            await get(harness, name)
    [request] = app.requests
    lines = request.split(b"\r\n")
    _, sent_target, _ = lines[0].split(b" ")
    [host] = [line[6:] for line in lines if line.startswith(b"Host: ")]
    rebuilt = b"http://" + host + sent_target
    [entry] = harness.ledger.entries
    assert hashlib.sha256(rebuilt).hexdigest() == entry["payload"]["action"]["target_sha256"]
    assert rebuilt == url(name).encode()
    if name == "SQL_PROBE":
        assert sent_target == b"/rest/products/search?q=')"
        assert sent_target.count(b"'") == 1 and sent_target.count(b")") == 1
        assert b"%" not in sent_target


def test_each_url_is_accepted_only_for_its_own_shape() -> None:
    for text_name in PATHS:
        for name in PATHS:
            got = transport._refusal(forged(url(text_name)), 3000, shape(name))
            assert (got is None) == (text_name == name)


def test_the_old_lone_quote_probe_is_refused_for_every_shape() -> None:
    for spelling, why in (("'", "target_not_exact"), ("%27", "target_unparseable")):
        for name in PATHS:
            got = transport._refusal(forged(ORIGIN + SEARCH + spelling), 3000, shape(name))
            assert got == why


def test_percent_27_is_refused_for_every_shape() -> None:
    for name in PATHS:
        got = transport._refusal(forged(ORIGIN + SEARCH + "%27"), 3000, shape(name))
        assert got is not None


async def test_two_gets_take_two_decisions_with_their_own_rechecks() -> None:
    harness = Harness()
    with FakeLabApp(http(200, b"")) as app:
        first, _ = await get(harness, "SQL_CONTROL")
        second, _ = await get(harness, "SQL_PROBE")
    assert harness.events == ["view", "head", "append", "view"] * 2
    assert (first.ledger_seq, second.ledger_seq, len(app.requests)) == (0, 1, 2)
    payloads = [e["payload"]["action"] for e in harness.ledger.entries]
    assert [p["adapter"] for p in payloads] == ["devpath.sql_error@1|job=run-1"] * 2
    assert payloads[0]["target_sha256"] != payloads[1]["target_sha256"]


async def test_no_cookie_or_auth_is_sent_after_the_control_sets_one() -> None:
    raw = http(200, b"", b"Set-Cookie: sid=abc\r\nWWW-Authenticate: Basic\r\n")
    harness = Harness()
    with FakeLabApp(raw) as app:
        await get(harness, "SQL_CONTROL")
        await get(harness, "SQL_PROBE")
    assert app.requests == [WIRE["SQL_CONTROL"], WIRE["SQL_PROBE"]]


# --- reading the body ---


async def fetch(raw: bytes, name: str = "SQL_PROBE") -> Any:
    with FakeLabApp(raw) as app:
        _, response = await get(Harness(), name)
    assert len(app.requests) == 1
    return response


async def failure(raw: bytes) -> str:
    with FakeLabApp(raw) as app:
        with pytest.raises(transport.SendFailed) as caught:
            await get(Harness(), "SQL_PROBE")
    assert len(app.requests) == 1
    error = caught.value
    assert error.__cause__ is None and error.__context__ is None
    return str(error.code)


def _pad(size: int, tail: bytes = b"") -> bytes:
    return b"a" * (size - len(tail)) + tail


def close_delimited(status: int, body: bytes) -> bytes:
    return f"HTTP/1.1 {status} X\r\nConnection: close\r\n\r\n".encode() + body


@pytest.mark.parametrize("name", ["content-length", "chunked", "chunked-split-signature"])
async def test_a_complete_body_with_the_signature_is_found(name: str) -> None:
    raw = {
        "content-length": http(500, b"x" + marker() + b"y"),
        "chunked": chunked(500, b"x" + marker()),
        "chunked-split-signature": chunked(500, marker()[:5], marker()[5:]),
    }[name]
    response = await fetch(raw)
    assert (response.status, response.signature_present) == (500, True)


@pytest.mark.parametrize(
    "body",
    [b"", b"ok", b"sqlite_error", b"SQLITE ERROR", b"SQLITE_ERRO", b"SQLITE\x00_ERROR"],
)
async def test_a_complete_body_without_the_exact_bytes_is_absent(body: bytes) -> None:
    response = await fetch(http(500, body))
    assert (response.status, response.signature_present) == (500, False)


async def test_a_signature_only_in_headers_or_reason_phrase_is_not_found() -> None:
    raw = (
        b"HTTP/1.1 500 " + marker() + b"\r\nX-E: " + marker() + b"\r\nContent-Length: 2\r\n\r\nok"
    )
    assert (await fetch(raw)).signature_present is False


@pytest.mark.parametrize("framing", ["content-length", "chunked"])
async def test_a_body_at_the_cap_is_accepted(framing: str) -> None:
    body = _pad(CAP, marker())
    raw = http(500, body) if framing == "content-length" else chunked(500, body[:100], body[100:])
    assert (await fetch(raw)).signature_present is True


@pytest.mark.parametrize("framing", ["content-length", "chunked"])
@pytest.mark.parametrize("size", [CAP + 1, CAP * 4])
async def test_a_body_over_the_cap_is_not_a_result(framing: str, size: int) -> None:
    body = marker() + _pad(size - len(marker()))
    raw = http(500, body) if framing == "content-length" else chunked(500, body)
    assert await failure(raw) == "body_too_large"


async def test_chunk_framing_overhead_is_bounded_too() -> None:
    """A body within the cap that costs more than the wire cap in chunk framing."""
    one = b"1;" + b"e" * 40 + b"\r\na\r\n"
    raw = b"HTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\n" + one * 4000 + b"0\r\n\r\n"
    assert await failure(raw) == "body_too_large"


TRUNCATED = {
    "content-length-short": (
        b"HTTP/1.1 500 X\r\nContent-Length: 100\r\n\r\n" + b"SQLITE" + b"_ERROR"
    ),
    "content-length-no-body": b"HTTP/1.1 500 X\r\nContent-Length: 100\r\n\r\n",
    "chunked-no-last-chunk": chunked(500, b"SQLITE" + b"_ERROR", end=b""),
    "chunked-mid-chunk": b"HTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\n40\r\nSQLITE",
    "chunked-no-final-crlf": chunked(500, b"SQLITE" + b"_ERROR", end=b"0\r\n"),
    "chunked-bad-size": (
        b"HTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n"
    ),
    "chunked-bad-terminator": (
        b"HTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n"
    ),
    "two-content-lengths": b"HTTP/1.1 500 X\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
    "bad-content-length": b"HTTP/1.1 500 X\r\nContent-Length: -1\r\n\r\nab",
    "both-framings": (
        b"HTTP/1.1 500 X\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    ),
    "unknown-transfer-encoding": b"HTTP/1.1 500 X\r\nTransfer-Encoding: gzip\r\n\r\nab",
    "headers-truncated": b"HTTP/1.1 500 X\r\nContent-Le",
    "nothing": b"",
}


@pytest.mark.parametrize("name", TRUNCATED)
async def test_a_truncated_or_broken_response_is_not_a_result(name: str) -> None:
    assert await failure(TRUNCATED[name]) == "protocol_error"


@pytest.mark.parametrize("body", [b"", b"ok", b"SQLITE" + b"_ERROR"])
async def test_a_close_delimited_body_is_never_complete(body: bytes) -> None:
    """EOF cannot be told apart from a cut connection, so it is no result at all."""
    assert await failure(close_delimited(500, body)) == "body_length_unknown"


@pytest.mark.parametrize(
    "header",
    [
        b"Content-Encoding: gzip\r\n",
        b"content-encoding: br\r\n",
        b"Content-Encoding: deflate\r\n",
        b"Content-Encoding: identity, gzip\r\n",
        b"Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
        b"Content-Encoding:\r\n",
    ],
)
async def test_a_content_encoded_body_is_not_a_result(header: bytes) -> None:
    assert await failure(http(500, marker(), header)) == "content_encoded"


async def test_an_identity_content_encoding_is_accepted() -> None:
    raw = http(500, marker(), b"Content-Encoding: Identity\r\n")
    assert (await fetch(raw)).signature_present is True


@pytest.mark.parametrize("status", [301, 302, 307, 308])
async def test_a_redirect_is_not_followed_and_its_body_is_not_searched(status: int) -> None:
    with RunningStub("secure") as second:
        location = f"Location: http://127.0.0.1:{second.port}/\r\n".encode()
        response = await fetch(http(status, marker(), location))
        assert second.connections_before_now() == 0
    assert (response.status, response.signature_present) == (status, None)


async def test_headers_over_the_cap_fail_even_with_a_body() -> None:
    raw = http(500, marker(), b"X-Pad: " + b"a" * (16 * 1024) + b"\r\n")
    assert await failure(raw) == "headers_too_large"


async def test_headers_just_under_the_cap_do_not_count_the_body() -> None:
    head = b"HTTP/1.1 500 X\r\nContent-Length: 12\r\nX-Pad: "
    pad = b"a" * (16 * 1024 - len(head) - 4)
    response = await fetch(head + pad + b"\r\n\r\n" + marker())
    assert response.signature_present is True


async def test_informational_responses_are_bounded() -> None:
    raw = b"HTTP/1.1 100 Continue\r\n\r\n" * 2000 + http(500, marker())
    assert await failure(raw) == "headers_too_large"


async def test_a_stalled_body_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transport, "TOTAL_TIMEOUT_S", 0.3)
    partial = b"HTTP/1.1 500 X\r\nContent-Length: 100\r\n\r\n" + marker()
    with FakeLabApp(partial, hold_open=True) as app:
        started = asyncio.get_running_loop().time()
        with pytest.raises(transport.SendFailed) as caught:
            await get(Harness(), "SQL_PROBE")
        assert asyncio.get_running_loop().time() - started < 2.0
        assert await asyncio.to_thread(app.client_closed.wait, 2.0)
    assert caught.value.code == "timeout"


async def test_a_trickled_body_is_bounded_by_the_total_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bytes keep arriving, so only a TOTAL limit (not an idle one) can stop this."""
    monkeypatch.setattr(transport, "TOTAL_TIMEOUT_S", 0.4)
    partial = b"HTTP/1.1 500 X\r\nContent-Length: 1000\r\n\r\n"
    with FakeLabApp(partial, trickle_s=0.05):
        started = asyncio.get_running_loop().time()
        with pytest.raises(transport.SendFailed) as caught:
            await get(Harness(), "SQL_PROBE")
        assert asyncio.get_running_loop().time() - started < 2.0
    assert caught.value.code == "timeout"


async def test_cancelling_during_the_body_closes_the_socket() -> None:
    partial = b"HTTP/1.1 500 X\r\nContent-Length: 100\r\n\r\n" + marker()
    with FakeLabApp(partial, hold_open=True) as app:
        task = asyncio.create_task(get(Harness(), "SQL_PROBE"))
        assert await asyncio.to_thread(app.got_request.wait, 5.0)
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert await asyncio.to_thread(app.client_closed.wait, 2.0)


async def test_nothing_listening_is_a_connection_error() -> None:
    with lab_fake.silent_port():
        with pytest.raises(transport.SendFailed) as caught:
            await get(Harness(), "SQL_CONTROL")
    assert caught.value.code == "connection_error"


async def test_an_unexpected_parser_error_is_a_fixed_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canary = _canary()

    async def explode(*args: Any, **kwargs: Any) -> Any:
        raise ValueError(canary)

    monkeypatch.setattr(transport, "_search_body", explode)
    with FakeLabApp(http(500, b"ok")):
        with pytest.raises(transport.SendFailed) as caught:
            await get(Harness(), "SQL_PROBE")
    assert caught.value.code == "protocol_error"
    assert caught.value.__cause__ is None and caught.value.__context__ is None


# --- nothing from the body leaves the sender ---


def _canary() -> str:
    return "bodycanary-" + uuid.uuid4().hex


def _leaks(canary: str, text: str) -> bool:
    return canary in text or canary[11:] in text or marker().decode() in text


def _hostile(canary: str, kind: str) -> bytes:
    c = canary.encode()
    body = c + b" " + marker() + b" " + c
    extra = b"X-" + c + b": " + c + b"\r\nSet-Cookie: s=" + c + b"\r\n"
    return {
        "found": http(500, body, extra),
        "absent": http(500, c, extra),
        "ok-status": http(200, body, extra),
        "redirect": http(302, body, b"Location: http://" + c + b".invalid/\r\n"),
        "chunked": chunked(500, body),
        "over-cap": http(500, body + c * 4000),
        "truncated": b"HTTP/1.1 500 X\r\nContent-Length: 9999\r\n\r\n" + body,
        "bad-chunk": b"HTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\n" + body + b"\r\n",
        "bad-terminator": (
            b"HTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab" + body + b"\r\n"
        ),
        "encoded": http(500, body, b"Content-Encoding: x-" + c + b"\r\n"),
        "close-delimited": close_delimited(500, body),
        "bad-status-line": body + b"\r\n\r\n",
        "bad-header": b"HTTP/1.1 500 X\r\nbad header " + body + b"\r\n\r\n",
    }[kind]


HOSTILE_KINDS = (
    "found absent ok-status redirect chunked over-cap truncated bad-chunk bad-terminator "
    "encoded close-delimited bad-status-line bad-header"
).split()


def _dump_chain(error: BaseException) -> str:
    """The exception, its chain, and the locals of every frame inside ``devpath``."""
    parts: list[str] = []
    seen: BaseException | None = error
    while seen is not None:
        parts += [str(seen), repr(seen), repr(seen.args), repr(vars(seen))]
        frame_info = seen.__traceback__
        while frame_info is not None:
            frame = frame_info.tb_frame
            if "/devpath/" in frame.f_code.co_filename.replace("\\", "/"):
                if "/tests/" not in frame.f_code.co_filename.replace("\\", "/"):
                    parts.append(repr(dict(frame.f_locals)))
            frame_info = frame_info.tb_next
        parts += traceback.format_exception(seen)
        seen = seen.__cause__ or seen.__context__
    return "".join(parts)


@pytest.mark.parametrize("kind", HOSTILE_KINDS)
async def test_nothing_from_the_response_leaves_the_sender(
    kind: str, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    canary = _canary()
    harness = Harness()
    seen: list[str] = []
    with FakeLabApp(_hostile(canary, kind)):
        try:
            decision, response = await get(harness, "SQL_PROBE")
        except transport.SendFailed as error:
            seen += [_dump_chain(error), repr(error.decision)]
        else:
            seen += [repr(decision), repr(response), str(response)]
            seen.append(repr(dataclasses.asdict(response)))
    captured = capsys.readouterr()
    seen += [repr(harness.ledger.entries), caplog.text, captured.out, captured.err]
    # Nothing is kept in the sender's module state. The one exception is the imported
    # signature constant itself, which is code, not body data.
    state = {k: v for k, v in vars(transport).items() if v is not transport.ERROR_SIGNATURE}
    seen.append(repr(state))
    leaked = _leaks(canary, "".join(seen))
    assert not leaked
    # No derivative either (a length, a hash): the sender writes and logs nothing at all.
    silent = (captured.out, captured.err) == ("", "")
    silent = silent and all(record.name == "asyncio" for record in caplog.records)
    assert silent


async def test_the_response_object_holds_a_status_and_one_boolean() -> None:
    response = await fetch(_hostile(_canary(), "found"))
    names = [field.name for field in dataclasses.fields(response)]
    assert names == ["status", "signature_present"]
    kinds = (type(response.status), type(response.signature_present))
    assert kinds == (int, bool)


# --- port 3000 is only ever a listener the test owns ---


def test_a_failed_bind_fails_the_test_and_sends_nothing() -> None:
    """With the port taken, the helper FAILS (no skip) and makes no connection."""
    with FakeLabApp() as owner:
        connects: list[Any] = []
        real = socket.socket.connect
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(socket.socket, "connect", lambda *a: connects.append(a) or real(*a))
            with pytest.raises(pytest.fail.Exception) as caught:
                FakeLabApp()
        assert not isinstance(caught.value, pytest.skip.Exception)
        assert "Nothing was sent" in str(caught.value)
        assert (connects, owner.requests) == ([], [])
