"""The separate ZAP import document (ADR-0021): ``zap_import.html`` and ``zap_import.json``.

Pure, standard library only. It has its OWN ``schema_version`` and ``kind``; the existing report
and assets JSON (``json_report.SCHEMA_VERSION``) are untouched. Alerts never enter the shared
``Inventory``, findings or evidence: they exist only here.

* Every value is hostile (rule 9): HTML goes through the assets section's escaping helpers and
  JSON through the report's cleaning and ``_dump``.
* A CLOSED whitelist builder: every key is written here by name. A field added to a dataclass
  later is never emitted by accident.
* Risk and confidence words come from fixed maps and are labelled as ZAP's own ratings. No score,
  status or severity is produced for an alert, and the reserved word for a proven result is never
  emitted by any code path (a fail-closed scan in ``check_zap_json`` backs this).
* Over-size input or an unknown value raises ``ValueError``; nothing is truncated to fit.
"""

from __future__ import annotations

import html
import re
from collections.abc import Sequence
from typing import Any, Final

from vulnscope.adapters.zap_json import MAX_ALERTS, ZAP_ADAPTER, ZapAlert
from vulnscope.assets.model import LABELS, AssetRow, Inventory
from vulnscope.report.assets_section import (
    MAX_DOCUMENT_BYTES,
    MAX_FIELD_CHARS,
    MAX_ROWS,
    MAX_SOURCES,
    _el,
    _Markup,
)
from vulnscope.report.json_report import _all_strings, _dump, _inventory, _parse, _s, _unsafe

ZAP_SCHEMA_VERSION: Final = 1
KIND_ZAP: Final = "zap_import"
MAX_LISTED_HOSTS: Final = 25
STATEMENT: Final = "imported from a ZAP report; not executed or validated by VulnScope"
DOC_LABEL: Final = (
    "ZAP IMPORT (OFFLINE): " + STATEMENT + "; development spike, not the security boundary; "
    "nothing was sent"
)
UNSCORED_NOTE: Final = "unscored: no CVSS contextual score is computed for imported alerts"
RATING_HEADER: Final = "ZAP's rating (not assessed by VulnScope)"
CONFIDENCE_HEADER: Final = "ZAP's confidence"
RISK_WORDS: Final = {0: "Informational", 1: "Low", 2: "Medium", 3: "High"}
CONFIDENCE_WORDS: Final = {
    0: "false positive (per ZAP)",
    1: "Low",
    2: "Medium",
    3: "High",
    4: "set by a ZAP user",
}
UNKNOWN_CONFIDENCE: Final = "unknown"

# Constants of this module, never file data.
ZAP_LIMITS: Final = (
    "Parser tested on synthetic fixtures; not verified against a real ZAP file; every "
    "structural assumption is from memory, unverified.",
    "Alerts are only what the ZAP file said: nothing was run, probed or validated by "
    "VulnScope. Risk and confidence are ZAP's own ratings, not VulnScope's, and no score is "
    "computed.",
    "Hosts and instance counts only: URL paths, queries, attack strings, evidence, requests, "
    "responses, parameters and descriptions are dropped unread. Dropped values are counted, "
    "not stored.",
    "A scope label records one policy decision made per distinct host for the name as written; "
    "it is not an ALLOW for any action. Imported hosts never widen scope, and any later action "
    "needs its own recorded decision.",
    "A name in scope has no address in a ZAP file, so it is labelled unknown (resolution "
    "failed) rather than in-scope.",
    "Hosting not verified: no DNS lookup was made, so where a named host really runs is "
    "unknown. A host in the file may not be one the operator owns or may test; authorization "
    "is self-attested and no ownership check was run.",
    "Alert names are free text limited to printable ASCII; treat them as hostile.",
)

TOP_LEVEL_KEYS: Final = (
    "alerts",
    "inventory",
    "kind",
    "label",
    "schema_version",
    "statement",
    "unscored_note",
)
ALERT_KEYS: Final = (
    "confidence_code",
    "cwe",
    "hosts",
    "hosts_not_listed",
    "instance_count",
    "name",
    "plugin_id",
    "provenance",
    "risk_code",
    "wasc",
    "zap_confidence",
    "zap_rating",
)
HOST_KEYS: Final = ("decision_seq", "host", "instances", "scope_label")

_TOO_BIG: Final = "zap import document exceeds the size cap"
_RESERVED: Final = "con" + "firmed"  # the word that must never be emitted
_RESERVED_RE: Final = re.compile(r"\s*".join(_RESERVED), re.IGNORECASE)
_PERCENT_RE: Final = re.compile(r"%([0-9A-Fa-f]{2})")
_SCOREISH: Final = ("score", "cvss", "severity", "priority")


def _plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _rows(inventory: Inventory) -> dict[str, AssetRow]:
    if len(inventory.assets) > MAX_ROWS or len(inventory.sources) > MAX_SOURCES:
        raise ValueError(_TOO_BIG)
    rows: dict[str, AssetRow] = {}
    for row in inventory.assets:
        if row.label not in LABELS:
            raise ValueError("inventory row has an unknown label")
        if row.provenance != "imported":
            raise ValueError("a ZAP row must be provenance imported")
        if row.adapters != (ZAP_ADAPTER,):
            raise ValueError("a ZAP document holds ZAP rows only")
        if len(row.host) > MAX_FIELD_CHARS:
            raise ValueError(_TOO_BIG)
        rows[row.host] = row
    if len(inventory.ledger_note) > MAX_FIELD_CHARS:
        raise ValueError(_TOO_BIG)
    return rows


def _validate(inventory: Inventory, alerts: Sequence[ZapAlert]) -> dict[str, AssetRow]:
    rows = _rows(inventory)
    if len(alerts) > MAX_ALERTS:
        raise ValueError(_TOO_BIG)
    for alert in alerts:
        if not _plain_int(alert.risk) or alert.risk not in RISK_WORDS:
            raise ValueError("alert risk outside the closed set")
        if alert.confidence is not None and (
            not _plain_int(alert.confidence) or alert.confidence not in CONFIDENCE_WORDS
        ):
            raise ValueError("alert confidence outside the closed set")
        if len(alert.name) > MAX_FIELD_CHARS or len(alert.pluginid) > MAX_FIELD_CHARS:
            raise ValueError(_TOO_BIG)
        for host in alert.hosts:
            if host.host not in rows:
                raise ValueError("an alert host has no inventory row")
    return rows


def _confidence_word(code: int | None) -> str:
    return UNKNOWN_CONFIDENCE if code is None else CONFIDENCE_WORDS[code]


def _host_text(host: Any, row: AssetRow) -> str:
    return (
        f"{host.host} ({host.count} instance{'s' if host.count != 1 else ''}; "
        f"scope label {row.label}; decision {row.decision_seq})"
    )


def _hosts_cell(alert: ZapAlert, rows: dict[str, AssetRow]) -> _Markup:
    listed = alert.hosts[:MAX_LISTED_HOSTS]
    items = [_el("li", _host_text(h, rows[h.host])) for h in listed]
    hidden = len(alert.hosts) - len(listed)
    if hidden > 0:
        items.append(_el("li", f"+{hidden} more hosts"))
    return _el("ul", *items)


def render_zap_document(inventory: Inventory, alerts: Sequence[ZapAlert]) -> str:
    rows = _validate(inventory, alerts)
    sources = _el(
        "table",
        _el(
            "tr",
            *[
                _el("th", h)
                for h in (
                    "Import adapter",
                    "File SHA-256",
                    "Size (bytes)",
                    "Hosts kept",
                    "Values dropped",
                )
            ],
        ),
        *[
            _el(
                "tr",
                *[
                    _el("td", c)
                    for c in (s.adapter, s.sha256, s.size_bytes, s.accepted, s.rejected)
                ],
            )
            for s in inventory.sources
        ],
    )
    hosts = _el(
        "table",
        _el(
            "tr",
            *[
                _el("th", h)
                for h in (
                    "Host",
                    "Kind",
                    "Imported by",
                    "Provenance",
                    "Scope label",
                    "Policy rule",
                    "Decision seq",
                )
            ],
        ),
        *[
            _el(
                "tr",
                *[
                    _el("td", c)
                    for c in (
                        r.host,
                        r.kind,
                        ", ".join(r.adapters),
                        r.provenance,
                        r.label,
                        r.rule_id,
                        r.decision_seq,
                    )
                ],
            )
            for r in inventory.assets
        ],
    )
    alert_table = _el(
        "table",
        _el(
            "tr",
            *[
                _el("th", h)
                for h in (
                    "ZAP plugin",
                    "Alert name (sanitised)",
                    RATING_HEADER,
                    CONFIDENCE_HEADER,
                    "CWE",
                    "WASC",
                    "Instances (total)",
                    "Hosts",
                )
            ],
        ),
        *[
            _el(
                "tr",
                _el("td", a.pluginid),
                _el("td", a.name),
                _el("td", RISK_WORDS[a.risk]),
                _el("td", _confidence_word(a.confidence)),
                _el("td", "none" if a.cwe is None else a.cwe),
                _el("td", "none" if a.wasc is None else a.wasc),
                _el("td", a.instance_count),
                _el("td", _hosts_cell(a, rows)),
            )
            for a in alerts
        ],
    )
    body = _el(
        "body",
        _el("h1", "VulnScope ZAP import"),
        _el("p", _el("strong", DOC_LABEL)),
        _el(
            "p",
            "Derived from the supplied file only. Each host was given a scope label by a "
            "recorded policy decision; the label is not a permission to act.",
        ),
        _el("h2", "Source file"),
        sources,
        _el("p", "Decision sequence numbers refer to: ", inventory.ledger_note),
        _el("h2", "Hosts named in the file"),
        hosts,
        _el("h2", "ZAP alerts (imported)"),
        _el("p", UNSCORED_NOTE),
        alert_table,
        _el("h2", "Limits of this import"),
        _el("ul", *[_el("li", item) for item in ZAP_LIMITS]),
    )
    head = _el(
        "head",
        _el("meta", attrs=[("charset", "utf-8")]),
        _el(
            "meta",
            attrs=[("http-equiv", "Content-Security-Policy"), ("content", "default-src 'none'")],
        ),
        _el("title", DOC_LABEL),
    )
    document = "<!DOCTYPE html>\n" + _el("html", head, body, attrs=[("lang", "en")])
    if len(document.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise ValueError(_TOO_BIG)
    return document


def _alert_object(alert: ZapAlert, rows: dict[str, AssetRow]) -> dict[str, Any]:
    listed = alert.hosts[:MAX_LISTED_HOSTS]
    return {
        "plugin_id": _s(alert.pluginid),
        "name": _s(alert.name),
        "zap_rating": RISK_WORDS[alert.risk],
        "risk_code": alert.risk,
        "zap_confidence": _confidence_word(alert.confidence),
        "confidence_code": alert.confidence,
        "cwe": alert.cwe,
        "wasc": alert.wasc,
        "instance_count": alert.instance_count,
        "hosts": [
            {
                "host": _s(h.host),
                "instances": h.count,
                "scope_label": _s(rows[h.host].label),
                "decision_seq": rows[h.host].decision_seq,
            }
            for h in listed
        ],
        "hosts_not_listed": len(alert.hosts) - len(listed),
        "provenance": "imported",
    }


def build_zap_json(inventory: Inventory, alerts: Sequence[ZapAlert]) -> str:
    rows = _validate(inventory, alerts)
    render_zap_document(inventory, alerts)  # the HTML renderer's size rules apply to both
    shared = _inventory(inventory)
    shared["limits"] = list(ZAP_LIMITS)  # this document's own limits, not the assets text
    return _dump(
        {
            "schema_version": ZAP_SCHEMA_VERSION,
            "kind": KIND_ZAP,
            "label": DOC_LABEL,
            "statement": STATEMENT,
            "unscored_note": UNSCORED_NOTE,
            "inventory": shared,
            "alerts": [_alert_object(a, rows) for a in alerts],
        }
    )


# --- the check ---


def _unquote(text: str) -> str:
    return _PERCENT_RE.sub(lambda m: chr(int(m.group(1), 16)), text)


def _reserved_word_present(texts: Sequence[str]) -> bool:
    for text in texts:
        for variant in (text, _unquote(text), html.unescape(text), html.unescape(_unquote(text))):
            if _RESERVED_RE.search(variant):
                return True
    return False


def _alert_problems(data: dict[str, Any]) -> list[str]:
    found: list[str] = []
    items = data.get("alerts")
    if not isinstance(items, list):
        return found
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("provenance") != "imported":
            found.append("alert_not_imported")
        scored = {k for k in item if any(w in k.lower() for w in _SCOREISH)}
        if scored:
            found.append("alert_scored")
        if set(item) - set(ALERT_KEYS) - scored:
            found.append("alert_extra_key")
        hosts = item.get("hosts")
        for host in hosts if isinstance(hosts, list) else []:
            if isinstance(host, dict) and set(host) - set(HOST_KEYS):
                found.append("alert_extra_key")
    return found


def check_zap_json(
    inventory: Inventory,
    alerts: Sequence[ZapAlert],
    json_text: str,
    html_text: str | None = None,
) -> tuple[str, ...]:
    data = _parse(json_text)
    if data is None:
        return ("json_malformed",)
    problems: list[str] = []
    version = data.get("schema_version")
    if isinstance(version, bool) or version != ZAP_SCHEMA_VERSION:
        problems.append("schema_version")
    if _unsafe(json_text, data):
        problems.append("unsafe_string")
    problems.extend(_alert_problems(data))
    texts = _all_strings(data)
    if html_text is not None:
        texts = [*texts, html_text]
    if _reserved_word_present(texts):
        problems.append("alert_confirmed")
    try:
        if json_text != build_zap_json(inventory, alerts):
            problems.append("json_differs_from_model")
    except ValueError:
        problems.append("json_differs_from_model")
    if html_text is not None:
        try:
            if html_text != render_zap_document(inventory, alerts):
                problems.append("html_disagrees")
        except ValueError:
            problems.append("html_disagrees")
    return tuple(dict.fromkeys(problems))
