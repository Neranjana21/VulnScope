"""Test-owned stand-in for the lab app, and the port 3000 safety net.

Nothing here talks to a real lab app. The audit hook blocks every connect to port 3000
unless this test process holds that port itself.
"""

from __future__ import annotations

import socket
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest


def withhold_body_details(item: Any, call: Any, report: Any) -> None:
    """For tests that request the ``body_data`` fixture. Boolean assertions are not enough:
    pytest also prints captured output, captured logs, tracebacks, exception text and
    values, any of which would hold body data if the code under test leaked it. So all of
    that is dropped, and a failure shows only the exception type and the line in the test."""
    if "body_data" not in getattr(item, "fixturenames", ()):
        return
    report.sections = []
    if report.failed and call.excinfo is not None:
        lines = [e.lineno + 1 for e in call.excinfo.traceback if str(e.path) == str(item.path)]
        report.longrepr = (
            f"{call.excinfo.typename} at {item.path.name} line {lines[-1] if lines else 0} "
            f"({report.when}); details withheld: this test handles response bodies"
        )


PORT = 3000  # deliberately independent of the code under test
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_OWNED = [False]


def _guard(event: str, args: tuple[Any, ...]) -> None:
    if event != "socket.connect" or _OWNED[0]:
        return
    address = args[1]
    if isinstance(address, tuple) and len(address) > 1 and address[1] == PORT:
        raise RuntimeError("test safety net: connect to port 3000 that this test does not own")


sys.addaudithook(_guard)


def _bind() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Rebinding after TIME_WAIT only: on Linux it cannot take over a live listener.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.1", PORT))
    except OSError:
        sock.close()
        pytest.fail(
            "127.0.0.1:3000 is in use by something this test did not start; "
            "stop it and run again. Nothing was sent.",
            pytrace=False,
        )
    return sock


@contextmanager
def silent_port() -> Iterator[None]:
    """We hold the port but do not listen, so a connect is really refused."""
    sock = _bind()
    _OWNED[0] = True
    try:
        yield
    finally:
        _OWNED[0] = False
        sock.close()


Reply = bytes | None | Callable[[bytes], bytes | None]


class FakeLabApp:
    """``response=None`` stalls: reads the request and never answers. A callable picks the
    reply from the request bytes. ``hold_open`` sends the reply and then keeps the connection;
    ``trickle_s`` then sends one more byte at that interval."""

    def __init__(
        self, response: Reply = OK, *, hold_open: bool = False, trickle_s: float | None = None
    ) -> None:
        self.response = response
        self._hold_open = hold_open
        self._trickle_s = trickle_s
        self._extra = bytearray()
        self._handlers: list[threading.Thread] = []
        self.requests: list[bytes] = []
        self.got_request = threading.Event()
        self.client_closed = threading.Event()
        self._sock = _bind()
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        _OWNED[0] = True
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            handler = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            self._handlers.append(handler)
            handler.start()

    def extra_bytes(self) -> bytes:
        """Bytes received after the request headers, once every connection is finished."""
        for handler in list(self._handlers):
            handler.join(2.0)
        return bytes(self._extra)

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            try:
                conn.settimeout(10.0)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                end = data.index(b"\r\n\r\n") + 4
                self._extra += data[end:]
                data = data[:end]
                self.requests.append(data)
                self.got_request.set()
                reply = self.response(data) if callable(self.response) else self.response
                if reply is not None:
                    conn.sendall(reply)
                if reply is None or self._hold_open:
                    while conn.recv(4096):
                        pass
                    self.client_closed.set()
                    return
                if self._trickle_s is not None:
                    while not self._stop.wait(self._trickle_s):
                        conn.sendall(b"a")
                    return
                conn.shutdown(socket.SHUT_WR)
                while chunk := conn.recv(4096):
                    self._extra += chunk
            except OSError:
                pass

    def close(self) -> None:
        _OWNED[0] = False
        self._stop.set()
        self._thread.join(2.0)
        self._sock.close()

    def __enter__(self) -> FakeLabApp:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
