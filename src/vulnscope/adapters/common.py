"""Shared import rules: file reading, caps, and the strict host, IP and port grammars.

Development spike, not the security boundary. Everything read from a file is hostile: only
allowlisted fields survive, text is never kept free-form, and rejected values are COUNTED by
a closed set of codes, never stored or echoed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

MAX_FILE_BYTES: Final = 2 * 1024 * 1024
MAX_RECORDS: Final = 2000  # entries in a JSON list
MAX_HOSTS: Final = 500  # distinct hosts per file (and in a whole inventory)
MAX_NAMES_PER_ENTRY: Final = 100
MAX_JSON_DEPTH: Final = 6
MAX_XML_DEPTH: Final = 16
MAX_XML_ELEMENTS: Final = 50_000
MAX_PORTS_PER_HOST: Final = 1024
MAX_HOSTNAMES_PER_HOST: Final = 10
MAX_ADDRESSES_PER_HOST: Final = 16

_LABEL_RE: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_IPV4_RE: Final = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", re.ASCII)
_IPV6_CHARS_RE: Final = re.compile(r"[0-9A-Fa-f:.]{2,45}", re.ASCII)
_HEX_LAST_RE: Final = re.compile(r"0x[0-9a-f]*", re.ASCII)
_PORT_RE: Final = re.compile(r"[0-9]{1,5}", re.ASCII)

# Services Nmap may name that we keep; anything else is stored as "other" (no banners).
SERVICE_ALLOWLIST: Final = frozenset(
    {"http", "https", "ssh", "ftp", "smtp", "domain", "mysql", "postgresql"}
)


class ImportRejected(Exception):
    """The whole file is refused. ``code`` is from a closed set and never carries file text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PortFact:
    port: int
    proto: Literal["tcp", "udp"]
    service: str  # SERVICE_ALLOWLIST member or "other"


@dataclass(frozen=True)
class ImportedRecord:
    host: str  # canonical name or IP literal
    addresses: tuple[str, ...] = ()
    ports: tuple[PortFact, ...] = ()


@dataclass(frozen=True)
class ImportResult:
    adapter: str
    sha256: str
    size_bytes: int
    records: tuple[ImportedRecord, ...]
    rejected: tuple[tuple[str, int], ...] = ()
    cnames: tuple[tuple[str, str], ...] = ()
    txt: tuple[tuple[str, str], ...] = ()

    @property
    def rejected_total(self) -> int:
        return sum(count for _code, count in self.rejected)


class Rejections:
    """Counts of dropped values by code. Never keeps the value."""

    def __init__(self) -> None:
        self._counts: Counter[str] = Counter()

    def add(self, code: str, n: int = 1) -> None:
        self._counts[code] += n

    def as_tuple(self) -> tuple[tuple[str, int], ...]:
        return tuple(sorted(self._counts.items()))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_import_file(path: Path | str) -> tuple[bytes, str]:
    """Read one regular file (a symlink is refused) of at most MAX_FILE_BYTES.

    Returns ``(data, sha256)``. The size is checked on the open descriptor before reading
    and the read itself is bounded, so a growing file cannot exceed the cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise ImportRejected("not_a_file") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ImportRejected("not_a_file")
        if info.st_size > MAX_FILE_BYTES:
            raise ImportRejected("too_large")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES:
        raise ImportRejected("too_large")
    return data, sha256_hex(data)


def check_size(data: bytes) -> None:
    if not isinstance(data, bytes):
        raise ImportRejected("not_bytes")
    if len(data) > MAX_FILE_BYTES:
        raise ImportRejected("too_large")


def canonical_host(text: object) -> str | None:
    """A canonical lower-case DNS name or IP literal, or None. Never raises.

    Names: ASCII LDH labels only (IDN must be punycode), no trailing dot, no wildcard, no
    port, no userinfo, and the last label must not look numeric (so ``127.1``, ``0x7f.1``
    and ``2130706433`` are refused). IPs: dotted-quad IPv4 without leading zeros, or IPv6
    text without brackets, scope id or prefix length."""
    if not isinstance(text, str) or not 1 <= len(text) <= 253 or not text.isascii():
        return None
    if _IPV4_RE.fullmatch(text) or (":" in text and _IPV6_CHARS_RE.fullmatch(text)):
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return None
    lowered = text.lower()
    labels = lowered.split(".")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        return None
    last = labels[-1]
    if last.isdigit() or _HEX_LAST_RE.fullmatch(last):
        return None
    return lowered


def host_kind(host: str) -> Literal["ip", "name"]:
    return "ip" if (":" in host or _IPV4_RE.fullmatch(host)) else "name"


def parse_port(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and _PORT_RE.fullmatch(value):
        number = int(value, 10)
    else:
        return None
    return number if 1 <= number <= 65535 else None


def json_depth_ok(data: bytes, limit: int = MAX_JSON_DEPTH) -> bool:
    """Bracket nesting depth outside strings, scanned without recursion."""
    depth = 0
    in_string = False
    escaped = False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > limit:
                return False
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return True


def _reject_constant(_name: str) -> object:
    raise ValueError("non-finite number")


def _finite_float(text: str) -> float:
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("non-finite number")
    return value


def parse_json_list(data: bytes) -> list[object]:
    """Strict JSON: UTF-8 without BOM, bounded depth, no NaN/Infinity, top level a list."""
    check_size(data)
    if not json_depth_ok(data):
        raise ImportRejected("too_deep")
    import json  # local: keeps the module header free of anything but file and grammar code

    try:
        text = data.decode("utf-8")
        value = json.loads(text, parse_constant=_reject_constant, parse_float=_finite_float)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ImportRejected("bad_json") from exc
    if not isinstance(value, list):
        raise ImportRejected("wrong_shape")
    if len(value) > MAX_RECORDS:
        raise ImportRejected("too_many_records")
    return value


def add_host(hosts: dict[str, None], host: str) -> None:
    """Track distinct hosts for the per-file cap."""
    hosts.setdefault(host, None)
    if len(hosts) > MAX_HOSTS:
        raise ImportRejected("too_many_hosts")
