"""STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.

``guarded_head`` and ``guarded_get`` are the only ways to send: fresh engagement view,
then ``decide_and_record``, then a second fresh read of status and window, then exactly
one fixed request to an in-code target on 127.0.0.1. One decision, one request. There are
seven requests, named by sealed ``devpath.targets`` shape objects (identity only):

- ``HEAD /``, to our own stub or the sealed ``JUICE_SHOP`` (ADR-0014);
- the two GETs of the SQL error check, to ``JUICE_SHOP`` only (ADR-0016);
- the four HEADs of the exposed-files check (``guarded_probe``), to ``JUICE_SHOP`` only
  (ADR-0019): only the status and one media class of each response leave this module.

No cookie, credential or request body is ever sent and redirects are never followed. The
scope guard decides; the re-check and the pin checks here can only refuse, never allow.
The pin is needed because the policy restricts neither ports (ADR-0013) nor method, path
or query (ADR-0016): it is the only such control. A revoke or expiry after the second
read and before the bytes are on the wire is not prevented here.

Cancellation seam: to stop an in-flight request (revoke watcher), run the guarded call
as a task and cancel it. The socket is closed and ``CancelledError`` propagates.

What leaves this module: for HEAD, the status and only the NAMES of the five allowlisted
headers (values are replaced with ``b""``; ``Location`` is never read); for a GET, the
status and ONE boolean. A GET body is searched in memory and dropped. It is never
returned, logged, hashed, measured or put in an exception. Dropping is not secure
erasure: copies may stay in process memory until reused.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

import h11

from devpath.stub import NotTheRealStub, RunningStub, bound_port
from devpath.targets import (
    FILE_CONTROL,
    FILE_ENV,
    FILE_FTP,
    FILE_GIT_HEAD,
    HEAD_ROOT,
    JUICE_SHOP,
    JUICE_SHOP_PORT,
    SQL_CONTROL,
    SQL_PROBE,
    LabTarget,
    RequestShape,
)
from vulnscope.ledger.chain import ChainBackend
from vulnscope.policy.clock import Clock
from vulnscope.policy.decide_and_record import decide_and_record
from vulnscope.policy.ratelimit import RateLimitStore
from vulnscope.policy.resolver import ResolutionError
from vulnscope.policy.target import TargetParseError, canonical_target
from vulnscope.policy.types import Action, EngagementPolicyView, PolicyDecision, RuleId
from vulnscope.validate.sql_error import ERROR_SIGNATURE
from vulnscope.validate.types import (
    HEADER_NAMES,
    HeaderResponse,
    MediaType,
    ProbeResponse,
    SearchResponse,
)

PINNED_HOST = "127.0.0.1"
ADAPTER_PREFIX = "devpath.security_headers@1|job="
SQL_ADAPTER_PREFIX = "devpath.sql_error@1|job="
EXPOSED_ADAPTER_PREFIX = "devpath.exposed_files@1|job="
# ADR-0019: the four HEAD paths. The control is an unknown, random-looking path.
_FILE_CONTROL_PATH = "/vs-nf-4c1d9e7a"
_FILE_GIT_HEAD_PATH = "/.git/HEAD"
_FILE_ENV_PATH = "/.env"
_FILE_FTP_PATH = "/ftp/"
# The only GET paths that exist. The route was seen once by the owner (2026-12-09, Juice Shop
# 20.4.0-SNAPSHOT, a manual curl, not a VulnScope run); other versions may differ.
_SQL_CONTROL_PATH = "/rest/products/search?q=vsctl7f3a"
# Two RAW characters, U+0027 then U+0029, never percent-encoded: the policy parser rejects
# any % in a target, and the text decided, hashed in the ledger and sent must be the same
# bytes. The owner's manual test sent them raw. A lone quote answered 200 with no error on
# the observed version, so it is no longer accepted anywhere.
_SQL_PROBE_PATH = "/rest/products/search?q=')"
ORIGIN_URL_SQL_CONTROL = f"http://{PINNED_HOST}:{JUICE_SHOP_PORT}{_SQL_CONTROL_PATH}"
ORIGIN_URL_SQL_PROBE = f"http://{PINNED_HOST}:{JUICE_SHOP_PORT}{_SQL_PROBE_PATH}"
ORIGIN_URL_FILE_CONTROL = f"http://{PINNED_HOST}:{JUICE_SHOP_PORT}{_FILE_CONTROL_PATH}"
ORIGIN_URL_FILE_GIT_HEAD = f"http://{PINNED_HOST}:{JUICE_SHOP_PORT}{_FILE_GIT_HEAD_PATH}"
ORIGIN_URL_FILE_ENV = f"http://{PINNED_HOST}:{JUICE_SHOP_PORT}{_FILE_ENV_PATH}"
ORIGIN_URL_FILE_FTP = f"http://{PINNED_HOST}:{JUICE_SHOP_PORT}{_FILE_FTP_PATH}"
TOTAL_TIMEOUT_S = 5.0  # per request: connect, send and receive together
RECHECK_TIMEOUT_S = 2.0  # the pre-send re-read; running out of time refuses
RECHECK_CODES = ("revoked_before_send", "window_closed_before_send", "recheck_failed")
# ``SendFailed`` codes: a closed set.
FAILURE_CODES = (
    "timeout",
    "connection_error",
    "protocol_error",
    "headers_too_large",
    "body_too_large",
    "body_length_unknown",
    "content_encoded",
    "headers_ambiguous",
)
MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 64 * 1024  # decoded body of a GET
MAX_BODY_WIRE_BYTES = 2 * MAX_BODY_BYTES  # read after the headers, chunk framing included
_KEPT_NAMES = frozenset(name.encode("ascii") for name in HEADER_NAMES)


@dataclass(frozen=True)
class TransportDeps:
    clock: Clock
    rate_limit_store: RateLimitStore
    chain_backend: ChainBackend
    actor: str = "system"
    lab_enabled: bool = False
    lab_cidr: str | None = None


class SendRefused(Exception):
    """The sender refused before creating a socket. ``code`` is from a closed set."""

    def __init__(self, code: str, decision: PolicyDecision | None) -> None:
        super().__init__(code)
        self.code = code
        self.decision = decision


class SendFailed(Exception):
    """An allowed send failed. ``code`` is fixed text and never contains target bytes."""

    def __init__(self, code: str, decision: PolicyDecision) -> None:
        super().__init__(code)
        self.code = code
        self.decision = decision


class _WireError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _RefusingResolver:
    """Step 1 performs no DNS. IP literals never reach a resolver."""

    def resolve(self, hostname: str) -> tuple[str, ...]:
        raise ResolutionError("Step 1 performs no DNS")


def _stub_port(stub: object, decision: PolicyDecision | None) -> int:
    try:
        return bound_port(stub)
    except NotTheRealStub:
        raise SendRefused("not_the_real_stub", decision) from None
    except (OSError, RuntimeError):
        raise SendRefused("stub_not_running", decision) from None


def _target_port(target: object, decision: PolicyDecision | None) -> int:
    """The allowlist (ADR-0014): the object ``JUICE_SHOP`` itself (identity only), or an
    exact running stub asked for its socket's port. Everything else is refused."""
    if target is JUICE_SHOP:
        return JUICE_SHOP_PORT
    return _stub_port(target, decision)


def _line(shape: object, decision: PolicyDecision | None) -> tuple[str, str, str]:
    """(method, path, adapter prefix) for exactly the three sealed shapes, by identity.
    Nothing is read from the object."""
    if shape is HEAD_ROOT:
        return "HEAD", "/", ADAPTER_PREFIX
    if shape is SQL_CONTROL:
        return "GET", _SQL_CONTROL_PATH, SQL_ADAPTER_PREFIX
    if shape is SQL_PROBE:
        return "GET", _SQL_PROBE_PATH, SQL_ADAPTER_PREFIX
    if shape is FILE_CONTROL:
        return "HEAD", _FILE_CONTROL_PATH, EXPOSED_ADAPTER_PREFIX
    if shape is FILE_GIT_HEAD:
        return "HEAD", _FILE_GIT_HEAD_PATH, EXPOSED_ADAPTER_PREFIX
    if shape is FILE_ENV:
        return "HEAD", _FILE_ENV_PATH, EXPOSED_ADAPTER_PREFIX
    if shape is FILE_FTP:
        return "HEAD", _FILE_FTP_PATH, EXPOSED_ADAPTER_PREFIX
    raise SendRefused("shape_not_allowed", decision)


def _is_file_shape(shape: object) -> bool:
    return any(shape is s for s in (FILE_CONTROL, FILE_GIT_HEAD, FILE_ENV, FILE_FTP))


def _request_line(
    target: object, shape: object, decision: PolicyDecision | None
) -> tuple[str, str, str]:
    """The shape allowlist per target: anything but ``HEAD /`` goes to ``JUICE_SHOP`` only."""
    line = _line(shape, decision)
    if shape is not HEAD_ROOT and target is not JUICE_SHOP:
        raise SendRefused("shape_not_allowed", decision)
    return line


def _url(port: int, path: str) -> str:
    return f"http://{PINNED_HOST}:{port}{path}"


def _refusal(
    decision: PolicyDecision, pinned_port: int, shape: RequestShape = HEAD_ROOT
) -> str | None:
    """Why this decision must not be sent as ``shape``, or None. Can only refuse."""
    if decision.allowed is not True or decision.rule_id is not RuleId.ALLOW:
        return "not_an_allow"
    if decision.ledger_seq is None:
        return "not_recorded"
    if decision.action.is_redirect_hop:
        return "redirect_hop"
    try:
        target = canonical_target(decision.action.target)
    except TargetParseError:
        return "target_unparseable"
    if target.scheme != "http":
        return "scheme_not_pinned"
    if target.host != PINNED_HOST:
        return "host_not_pinned"
    if target.port != pinned_port:
        return "port_not_pinned"
    if decision.resolved_ips != (PINNED_HOST,):
        return "address_not_pinned"
    if decision.action.kind != "http":
        return "kind_not_pinned"
    # The parser canonicalises (127.1 becomes 127.0.0.1) and the policy ignores path and
    # query, so the whole text must equal the one string this shape may be decided for.
    if decision.action.target != _url(pinned_port, _line(shape, decision)[1]):
        return "target_not_exact"
    return None


async def _recheck(
    fresh_view: Callable[[], Awaitable[EngagementPolicyView]], clock: Clock
) -> str | None:
    """Why the send must not start now, or None. Can only refuse; any failure refuses."""
    try:
        async with asyncio.timeout(RECHECK_TIMEOUT_S):
            view = await fresh_view()
        if view.status != "active":
            return "revoked_before_send"
        # The clock is read after the view, so a slow read cannot hide an expiry.
        if not view.window_not_before <= clock.now() <= view.window_not_after:
            return "window_closed_before_send"
    except Exception:  # noqa: BLE001 - fail closed; the error text is never kept
        return "recheck_failed"
    return None


def _new_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    return sock


async def _read_head(sock: socket.socket, conn: h11.Connection) -> h11.Response:
    """Reads at most ``MAX_HEADER_BYTES`` until the final response headers are complete."""
    loop = asyncio.get_running_loop()
    received = 0
    while True:
        event = conn.next_event()
        if event is h11.NEED_DATA:
            if received >= MAX_HEADER_BYTES:
                raise _WireError("headers_too_large")
            data = await loop.sock_recv(sock, min(4096, MAX_HEADER_BYTES - received))
            received += len(data)
            conn.receive_data(data)
        elif isinstance(event, h11.Response):
            return event
        elif not isinstance(event, h11.InformationalResponse):
            raise _WireError("protocol_error")


_MEDIA_CLASSES: dict[bytes, MediaType] = {
    b"text/html": "html",
    b"application/xhtml+xml": "html",
    b"text/plain": "plain",
    b"application/json": "json",
    b"application/octet-stream": "octet",
}


def _media_class(headers: Sequence[tuple[bytes, bytes]]) -> MediaType:
    """One class of a closed set from ``Content-Type``; parameters are dropped here and the
    value is never kept. More than one such header, however equal, is ambiguous."""
    values = [v for n, v in headers if n == b"content-type"]
    if not values:
        return "absent"
    if len(values) > 1:
        raise _WireError("headers_ambiguous")
    essence = values[0].split(b";", 1)[0].strip().lower()
    return _MEDIA_CLASSES.get(essence, "other")


def _require_checkable_body(headers: Sequence[tuple[bytes, bytes]]) -> None:
    """Only an unencoded body whose end the server declared can be shown to be complete.
    A close-delimited body cannot be told apart from a cut connection."""
    if any(v.strip().lower() != b"identity" for n, v in headers if n == b"content-encoding"):
        raise _WireError("content_encoded")
    chunked = any(n == b"transfer-encoding" for n, _ in headers)
    sized = any(n == b"content-length" for n, _ in headers)
    if chunked and sized:
        raise _WireError("protocol_error")
    if not chunked and not sized:
        raise _WireError("body_length_unknown")


async def _search_body(sock: socket.socket, conn: h11.Connection) -> bool:
    """Whether the COMPLETE body holds the signature. Over a cap or cut short is an error,
    never an answer. The body stays inside this function."""
    loop = asyncio.get_running_loop()
    body = bytearray()
    received = 0
    try:
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                data = await loop.sock_recv(sock, 4096)
                received += len(data)
                if received > MAX_BODY_WIRE_BYTES:
                    raise _WireError("body_too_large")
                conn.receive_data(data)  # b"" is EOF: h11 raises if the body is unfinished
            elif isinstance(event, h11.Data):
                if len(body) + len(event.data) > MAX_BODY_BYTES:
                    raise _WireError("body_too_large")
                body += event.data
            elif isinstance(event, h11.EndOfMessage):
                # Bytes already read past the declared end: the framing cannot be trusted.
                # Best effort only; bytes not yet read are never seen.
                if conn.trailing_data[0]:
                    raise _WireError("protocol_error")
                return ERROR_SIGNATURE in body
            else:
                raise _WireError("protocol_error")
    finally:
        body.clear()


async def _exchange(
    sock: socket.socket, ip: str, port: int, method: str, path: str, probe: bool = False
) -> HeaderResponse | SearchResponse | ProbeResponse:
    loop = asyncio.get_running_loop()
    await loop.sock_connect(sock, (ip, port))  # numeric address: no lookup
    conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEADER_BYTES)
    headers = [("Host", f"{ip}:{port}"), ("Connection", "close")]
    if method == "GET":
        headers.insert(1, ("Accept-Encoding", "identity"))
    request = h11.Request(method=method, target=path, headers=headers)
    wire = (conn.send(request) or b"") + (conn.send(h11.EndOfMessage()) or b"")
    await loop.sock_sendall(sock, wire)
    response = await _read_head(sock, conn)
    status = response.status_code
    if probe:  # ADR-0019: the status and one media class; nothing else of the response
        return ProbeResponse(status=status, media=_media_class(list(response.headers)))
    if method == "HEAD":
        return HeaderResponse(
            status=status,
            headers=tuple((bytes(n), b"") for n, _ in response.headers if n in _KEPT_NAMES),
        )
    if 300 <= status < 400:  # not followed, and its body is not searched
        return SearchResponse(status=status, signature_present=None)
    _require_checkable_body(list(response.headers))
    return SearchResponse(status=status, signature_present=await _search_body(sock, conn))


async def _send(
    ip: str, port: int, method: str, path: str, decision: PolicyDecision, probe: bool = False
) -> HeaderResponse | SearchResponse | ProbeResponse:
    sock = _new_socket()
    try:
        async with asyncio.timeout(TOTAL_TIMEOUT_S):
            return await _exchange(sock, ip, port, method, path, probe)
    except TimeoutError:  # must precede OSError, its base class
        code = "timeout"
    except _WireError as exc:
        code = exc.code
    except h11.ProtocolError:
        code = "protocol_error"
    except OSError:
        code = "connection_error"
    except Exception:  # noqa: BLE001 - its text could quote target bytes
        code = "protocol_error"
    finally:
        sock.close()
    # Raised outside the handlers so no exception context can carry target bytes.
    raise SendFailed(code, decision)


async def _pinned_send(
    target: object,
    decision: PolicyDecision,
    sending: asyncio.Event | None,
    shape: RequestShape = HEAD_ROOT,
) -> HeaderResponse | SearchResponse | ProbeResponse:
    """The last gate before a socket: allowlisted target, allowlisted shape for it, then
    the pin. No await comes between these checks and the creation of the socket."""
    port = _target_port(target, decision)
    method, path, _ = _request_line(target, shape, decision)
    refused = _refusal(decision, port, shape)
    if refused is not None:
        raise SendRefused(refused, decision)
    if sending is not None:
        sending.set()  # signal only: the decision is recorded and the send starts now
    return await _send(PINNED_HOST, port, method, path, decision, _is_file_shape(shape))


async def _guarded(
    target: object,
    shape: RequestShape,
    fresh_view: Callable[[], Awaitable[EngagementPolicyView]],
    deps: TransportDeps,
    run_id: str,
    sending: asyncio.Event | None,
) -> tuple[PolicyDecision, HeaderResponse | SearchResponse | ProbeResponse | None]:
    port = _target_port(target, None)
    _, path, prefix = _request_line(target, shape, None)
    action = Action(kind="http", target=_url(port, path), adapter=prefix + run_id)
    view = await fresh_view()  # re-read immediately before the decision (rule 4)
    decision = await decide_and_record(
        action,
        view,
        deps.clock.now(),
        resolver=_RefusingResolver(),
        clock=deps.clock,
        rate_limit_store=deps.rate_limit_store,
        chain_backend=deps.chain_backend,
        actor=deps.actor,
        lab_enabled=deps.lab_enabled,
        lab_cidr=deps.lab_cidr,
    )
    if not decision.allowed:
        return decision, None
    if decision.action != action:
        raise SendRefused("action_mismatch", decision)
    # The last await before the socket: everything below it is synchronous until connect.
    withdrawn = await _recheck(fresh_view, deps.clock)
    if withdrawn is not None:
        raise SendRefused(withdrawn, decision)
    return decision, await _pinned_send(target, decision, sending, shape)


async def guarded_head(
    *,
    stub: RunningStub | LabTarget,
    fresh_view: Callable[[], Awaitable[EngagementPolicyView]],
    deps: TransportDeps,
    run_id: str,
    sending: asyncio.Event | None = None,
) -> tuple[PolicyDecision, HeaderResponse | None]:
    """Decide, record, then ``HEAD /`` the target. There is no URL, host or port argument.
    ``stub`` (the name predates ADR-0014) must be an exact ``devpath.stub.RunningStub``
    or the object ``devpath.targets.JUICE_SHOP``.

    A deny returns ``(decision, None)`` with nothing sent. Any error from the first view
    read or the ledger propagates before a socket exists. ``SendRefused``: an allow failed
    the pin, or the pre-send re-check refused it (a code in ``RECHECK_CODES``).
    ``SendFailed``: the allowed request timed out or the response was unusable.
    """
    decision, response = await _guarded(stub, HEAD_ROOT, fresh_view, deps, run_id, sending)
    assert response is None or isinstance(response, HeaderResponse)
    return decision, response


async def guarded_get(
    *,
    target: LabTarget,
    shape: RequestShape,
    fresh_view: Callable[[], Awaitable[EngagementPolicyView]],
    deps: TransportDeps,
    run_id: str,
    sending: asyncio.Event | None = None,
) -> tuple[PolicyDecision, SearchResponse | None]:
    """As ``guarded_head``, for one of the two GETs, to ``JUICE_SHOP`` only. ``shape``
    must be the object ``SQL_CONTROL`` or ``SQL_PROBE``; there is no path argument."""
    if shape is not SQL_CONTROL and shape is not SQL_PROBE:
        raise SendRefused("shape_not_allowed", None)
    decision, response = await _guarded(target, shape, fresh_view, deps, run_id, sending)
    assert response is None or isinstance(response, SearchResponse)
    return decision, response


async def guarded_probe(
    *,
    target: LabTarget,
    shape: RequestShape,
    fresh_view: Callable[[], Awaitable[EngagementPolicyView]],
    deps: TransportDeps,
    run_id: str,
    sending: asyncio.Event | None = None,
) -> tuple[PolicyDecision, ProbeResponse | None]:
    """As ``guarded_get``, for one of the four HEADs of the exposed-files indicator
    (ADR-0019), to ``JUICE_SHOP`` only. ``shape`` must be one of ``FILE_CONTROL``,
    ``FILE_GIT_HEAD``, ``FILE_ENV`` or ``FILE_FTP``; there is no path or method argument.
    Only the status and one media class leave this function."""
    if not _is_file_shape(shape):
        raise SendRefused("shape_not_allowed", None)
    decision, response = await _guarded(target, shape, fresh_view, deps, run_id, sending)
    assert response is None or isinstance(response, ProbeResponse)
    return decision, response
