"""OWASP ZAP "traditional JSON" report adapter (an operator-supplied FILE, never a ZAP run).

Parser tested on synthetic fixtures; not verified against a real ZAP file; every structural
assumption is from memory, unverified (ADR-0021, assumptions A-1 to A-12).

Kept per alert, and nothing else: a sanitised alert name, the plugin id, ZAP's own risk and
confidence codes, the CWE and WASC ids, each instance's HOST (never scheme, port, path, query,
fragment or userinfo) and a count of instances per host. Attack strings, evidence, request and
response data, parameters, descriptions and every other key are dropped unread. Dropped values
are COUNTED by a closed set of codes and never stored. A cap breach refuses the whole file with
a fixed code; nothing is truncated to fit. Standard library only: no socket, resolver or process.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vulnscope.adapters.common import (
    MAX_HOSTS,
    ImportedRecord,
    ImportRejected,
    ImportResult,
    Rejections,
    canonical_host,
    check_size,
    json_depth_ok,
    parse_port,
    read_import_file,
    sha256_hex,
)

ZAP_ADAPTER: Final = "import.zap_json"
MAX_ZAP_DEPTH: Final = 8
MAX_NODES: Final = 50_000
MAX_KEYS: Final = 64
MAX_SITES: Final = 50
MAX_ALERTS: Final = 500
MAX_INSTANCES: Final = 5_000
MAX_NAME_CHARS: Final = 120

REFUSAL_CODES: Final = frozenset(
    {
        "not_a_file",
        "not_bytes",
        "too_large",
        "bad_json",
        "too_deep",
        "wrong_shape",
        "duplicate_key",
        "too_many_nodes",
        "too_many_keys",
        "too_many_sites",
        "too_many_alerts",
        "too_many_instances",
        "too_many_hosts",
    }
)
REJECT_CODES: Final = frozenset(
    {
        "site_not_object",
        "alerts_not_list",
        "not_an_object",
        "bad_name",
        "bad_pluginid",
        "bad_risk",
        "bad_confidence",
        "bad_cwe",
        "bad_wasc",
        "bad_instance",
        "bad_uri",
        "site_mismatch",
        "no_instances",
    }
)

_NAME_RE: Final = re.compile(r"[A-Za-z0-9 ()/._:,'-]{1,120}", re.ASCII)
_DIGITS_RE: Final = re.compile(r"[0-9]+", re.ASCII)
_AUTHORITY_BAD: Final = re.compile(r"[^\x21-\x7e]|[@\\]")
_SCHEME_LEN: Final = {"http://": 7, "https://": 8}
_NOT_A_WORD: Final = re.compile(r"[^a-z]")
_RESERVED_WORD: Final = "con" + "firmed"  # never emitted: a name containing it is replaced


@dataclass(frozen=True)
class ZapAlertHost:
    host: str
    count: int  # valid instances of the alert on this host (our own count)


@dataclass(frozen=True)
class ZapAlert:
    pluginid: str  # 1 to 9 ASCII digits
    name: str  # printable ASCII, or "ZAP plugin <id>" if the file's name was unusable
    risk: int  # ZAP's riskcode 0..3 (ZAP's rating, not ours)
    confidence: int | None  # ZAP's confidence 0..4, None if absent or out of range
    cwe: int | None
    wasc: int | None
    hosts: tuple[ZapAlertHost, ...]  # sorted by host
    instance_count: int  # sum of host counts


@dataclass(frozen=True)
class ZapImportResult(ImportResult):
    alerts: tuple[ZapAlert, ...] = ()


# --- strict JSON ---


def _reject_constant(_name: str) -> object:
    raise ValueError("non-finite number")


def _finite_float(text: str) -> float:
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("non-finite number")
    return value


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Every object, kept or ignored: duplicate keys refuse the file, and so do too many keys."""
    if len(pairs) > MAX_KEYS:
        raise ImportRejected("too_many_keys")
    keys = {key for key, _value in pairs}
    if len(keys) != len(pairs):
        raise ImportRejected("duplicate_key")
    return dict(pairs)


def _count_nodes(root: Any) -> None:
    stack = [root]
    seen = 0
    while stack:
        item = stack.pop()
        seen += 1
        if seen > MAX_NODES:
            raise ImportRejected("too_many_nodes")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _load(data: bytes) -> dict[str, Any]:
    check_size(data)
    if not json_depth_ok(data, MAX_ZAP_DEPTH):
        raise ImportRejected("too_deep")
    # The parse error is dropped, never chained: JSONDecodeError keeps the whole document
    # (.doc) and UnicodeDecodeError keeps the bytes (.object). Raising outside the ``except``
    # leaves __cause__ and __context__ both empty.
    value: Any = None
    failed = False
    try:
        text = data.decode("utf-8")
        if text.startswith("\ufeff"):
            raise ValueError("byte order mark")
        value = json.loads(
            text,
            object_pairs_hook=_object,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        failed = True
    if failed:
        raise ImportRejected("bad_json")
    if not isinstance(value, dict):
        raise ImportRejected("wrong_shape")
    _count_nodes(value)
    return value


# --- field rules ---


def _digits(value: object, max_len: int) -> int | None:
    """A non-negative integer from an int or an ASCII digit string of at most ``max_len``
    digits, else None. Booleans, floats and anything else are not numbers here."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value < 10**max_len else None
    if isinstance(value, str) and len(value) <= max_len and _DIGITS_RE.fullmatch(value):
        return int(value, 10)
    return None


def _name(value: object) -> str | None:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value) or not value.strip():
        return None
    if _RESERVED_WORD in _NOT_A_WORD.sub("", value.lower()):
        return None
    return value


def _optional_id(value: object, rejected: Rejections, code: str) -> int | None:
    """CWE and WASC ids: 0, -1 and absent mean "none" quietly; other junk is counted."""
    if value is None or value in ("0", "-1") or (value in (0, -1) and not isinstance(value, bool)):
        return None
    number = _digits(value, 6)
    if number is None:
        rejected.add(code)
        return None
    return number or None


def uri_host(uri: object) -> str | None:
    """The canonical host of an ``http://`` or ``https://`` URI, or None. Only the authority
    (up to the first ``/``, ``?`` or ``#``) is looked at; the rest of the string is never
    validated, kept or shown. Userinfo, backslashes, whitespace, control and non-ASCII
    characters in the authority refuse the whole URI."""
    if not isinstance(uri, str):
        return None
    start = 0
    for scheme, length in _SCHEME_LEN.items():
        head = uri[:length]
        if head.isascii() and head.lower() == scheme:
            start = length
            break
    if start == 0:
        return None
    end = len(uri)
    for mark in "/?#":
        position = uri.find(mark, start)
        if position != -1:
            end = min(end, position)
    authority = uri[start:end]
    if not authority or _AUTHORITY_BAD.search(authority):
        return None
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return None
        host_text, rest = authority[1:close], authority[close + 1 :]
        host = canonical_host(host_text)
        if host is None or ":" not in host:
            return None
    else:
        host_text, colon, rest = authority.partition(":")
        rest = colon + rest
        host = canonical_host(host_text)
        if host is None:
            return None
    if rest:
        if not rest.startswith(":") or parse_port(rest[1:]) is None:
            return None
    return host


# --- the parser ---


def _site_host(site: dict[str, Any]) -> str | None:
    return canonical_host(site.get("@host"))


def parse_zap_json(data: bytes) -> ZapImportResult:
    document = _load(data)
    sites = document.get("site")
    if not isinstance(sites, list) or not sites:
        raise ImportRejected("wrong_shape")
    if len(sites) > MAX_SITES:
        raise ImportRejected("too_many_sites")
    rejected = Rejections()
    hosts: dict[str, None] = {}
    merged: dict[tuple[str, str, int, int | None, int | None, int | None], dict[str, int]] = {}
    alerts_seen = 0
    instances_seen = 0
    for site in sites:
        if not isinstance(site, dict):
            rejected.add("site_not_object")
            continue
        expected_host = _site_host(site)
        raw_alerts = site.get("alerts")
        if raw_alerts is None:
            continue
        if not isinstance(raw_alerts, list):
            rejected.add("alerts_not_list")
            continue
        for raw in raw_alerts:
            alerts_seen += 1
            if alerts_seen > MAX_ALERTS:
                raise ImportRejected("too_many_alerts")
            instances = raw.get("instances") if isinstance(raw, dict) else None
            if isinstance(instances, list):
                instances_seen += len(instances)
                if instances_seen > MAX_INSTANCES:
                    raise ImportRejected("too_many_instances")
            if not isinstance(raw, dict):
                rejected.add("not_an_object")
                continue
            _alert(raw, instances, expected_host, rejected, hosts, merged)
    alerts = tuple(_finish(merged))
    return ZapImportResult(
        adapter=ZAP_ADAPTER,
        sha256=sha256_hex(data),
        size_bytes=len(data),
        records=tuple(ImportedRecord(host=h) for h in hosts),
        rejected=rejected.as_tuple(),
        alerts=alerts,
    )


def _alert(
    raw: dict[str, Any],
    instances: object,
    expected_host: str | None,
    rejected: Rejections,
    hosts: dict[str, None],
    merged: dict[tuple[str, str, int, int | None, int | None, int | None], dict[str, int]],
) -> None:
    number = _digits(raw.get("pluginid"), 9)
    if number is None:
        rejected.add("bad_pluginid")
        return
    pluginid = str(number)
    risk = _digits(raw.get("riskcode"), 1)
    if risk is None or risk > 3:
        rejected.add("bad_risk")
        return
    name = _name(raw.get("alert"))
    if name is None and not isinstance(raw.get("alert"), str):
        name = _name(raw.get("name"))
    if name is None:
        rejected.add("bad_name")
        name = f"ZAP plugin {pluginid}"
    confidence = _digits(raw.get("confidence"), 1)
    if confidence is None or confidence > 4:
        rejected.add("bad_confidence")
        confidence = None
    cwe = _optional_id(raw.get("cweid"), rejected, "bad_cwe")
    wasc = _optional_id(raw.get("wascid"), rejected, "bad_wasc")
    counts: dict[str, int] = {}
    for instance in instances if isinstance(instances, list) else []:
        if not isinstance(instance, dict):
            rejected.add("bad_instance")
            continue
        host = uri_host(instance.get("uri"))
        if host is None:
            rejected.add("bad_uri")
            continue
        if expected_host is None or host != expected_host:
            rejected.add("site_mismatch")
            continue
        counts[host] = counts.get(host, 0) + 1
    if not counts:
        rejected.add("no_instances")
        return
    for host in counts:
        hosts.setdefault(host, None)
        if len(hosts) > MAX_HOSTS:
            raise ImportRejected("too_many_hosts")
    bucket = merged.setdefault((pluginid, name, risk, confidence, cwe, wasc), {})
    for host, count in counts.items():
        bucket[host] = bucket.get(host, 0) + count


def _finish(
    merged: dict[tuple[str, str, int, int | None, int | None, int | None], dict[str, int]],
) -> list[ZapAlert]:
    def order(key: tuple[str, str, int, int | None, int | None, int | None]) -> tuple[Any, ...]:
        pluginid, name, risk, confidence, cwe, wasc = key
        return (
            -risk,
            name,
            int(pluginid),
            -1 if confidence is None else confidence,
            cwe or 0,
            wasc or 0,
        )

    out: list[ZapAlert] = []
    for key in sorted(merged, key=order):
        pluginid, name, risk, confidence, cwe, wasc = key
        host_counts = merged[key]
        out.append(
            ZapAlert(
                pluginid=pluginid,
                name=name,
                risk=risk,
                confidence=confidence,
                cwe=cwe,
                wasc=wasc,
                hosts=tuple(ZapAlertHost(h, host_counts[h]) for h in sorted(host_counts)),
                instance_count=sum(host_counts.values()),
            )
        )
    return out


def load_zap_json(path: Path | str) -> ZapImportResult:
    data, _digest = read_import_file(path)
    return parse_zap_json(data)
