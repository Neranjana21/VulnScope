"""Assets/inventory report section (PS-08, ADR-0017). Pure, standard library only.

Self-contained on purpose (own escaping) so ``render.py`` needs only one small hook. Rule 9:
every string in the inventory is hostile; every value goes through ``_text`` (cap, replace
control, bidi and surrogate characters, ``html.escape(quote=True)``). Markup comes only from
``_el``. No script, link, style or external resource is ever emitted. Over-size input fails
closed with ``ValueError``; rows are never silently dropped.
"""

from __future__ import annotations

import html
import unicodedata
from collections.abc import Sequence
from typing import Final

from vulnscope.assets.model import LABELS, AssetRow, Inventory
from vulnscope.assets.provenance import IMPORT_ADAPTERS

DOC_LABEL: Final = (
    "ASSET IMPORT (OFFLINE): development spike, not the security boundary; nothing was sent"
)
MAX_ROWS: Final = 500
MAX_SOURCES: Final = 50
MAX_FIELD_CHARS: Final = 2048
MAX_DOCUMENT_BYTES: Final = 512 * 1024
_UNSAFE: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_PROVENANCE: Final = frozenset({"imported", "detected", "validated", "confirmed"})
_TOO_BIG: Final = "inventory section exceeds the size cap"

# Constants of this module, never file data.
ASSET_LIMITS: Final = (
    "Inventory is only what the supplied files said, possibly stale; nothing was discovered "
    "or probed.",
    "The ownership check is simulated offline and proves nothing; authorization remains "
    "self-attested.",
    "A label records a scope decision made for the name or address as written; it is not an "
    "ALLOW for any action. Imported hosts never widen scope, and any later action needs its "
    "own recorded decision.",
    "Provenance is derived from status and adapter name; an import is never validated or "
    "confirmed by being imported.",
    "Rejected or dropped values are counted, not stored. Banners, versions, script output and "
    "free text in the files are dropped.",
)


class _Markup(str):
    """HTML built by this module only."""


def _clean(value: str) -> str:
    if len(value) > MAX_FIELD_CHARS:
        value = value[:MAX_FIELD_CHARS] + " [truncated]"
    return "".join(
        "�" if c not in "\n\t" and unicodedata.category(c) in _UNSAFE else c for c in value
    )


def _text(value: object) -> _Markup:
    return _Markup(html.escape(_clean(str(value)), quote=True))


def _el(tag: str, *children: object, attrs: Sequence[tuple[str, str]] = ()) -> _Markup:
    """``tag`` and attribute names are constants of this module, never data."""
    opening = tag + "".join(f' {name}="{_text(value)}"' for name, value in attrs)
    if tag == "meta":
        return _Markup(f"<{opening}>")
    inner = "".join(c if type(c) is _Markup else _text(c) for c in children)
    return _Markup(f"<{opening}>{inner}</{tag}>\n")


def _row_cells(row: AssetRow) -> list[object]:
    ports = ", ".join(f"{p.port}/{p.proto} {p.service}" for p in row.ports) or "none"
    owner = (
        "not run" if row.ownership is None else f"SIMULATED, proves nothing: {row.ownership.status}"
    )
    return [
        row.host,
        row.kind,
        ", ".join(row.addresses) or "none",
        ports,
        ", ".join(row.adapters),
        row.provenance,
        row.label,
        row.rule_id,
        row.decision_seq,
        owner,
    ]


def _check(inventory: Inventory) -> None:
    if len(inventory.assets) > MAX_ROWS or len(inventory.sources) > MAX_SOURCES:
        raise ValueError(_TOO_BIG)
    for row in inventory.assets:
        if row.label not in LABELS:
            raise ValueError("inventory row has an unknown label")
        if row.provenance not in _PROVENANCE:
            raise ValueError("inventory row has an unknown provenance")
        if row.provenance != "imported" and all(a in IMPORT_ADAPTERS for a in row.adapters):
            raise ValueError("an imported row cannot carry a provenance above imported")


def render_assets_section(inventory: Inventory) -> str:
    """The section body: sources, assets table and the limits block."""
    _check(inventory)
    parts: list[_Markup] = [
        _el(
            "p",
            "Derived from the supplied files only. Each host was given a scope label by a "
            "recorded policy decision; the label is not a permission to act.",
        ),
        _el("h3", "Source files"),
        _el(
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
        ),
        _el("p", "Decision sequence numbers refer to: ", inventory.ledger_note),
    ]
    if inventory.ownership_challenge is not None:
        parts.append(
            _el(
                "p",
                "SIMULATED ownership check, offline: it proves nothing and changes no label. "
                "Challenge token used: ",
                inventory.ownership_challenge,
            )
        )
    header = (
        "Host",
        "Kind",
        "Addresses",
        "Open ports",
        "Imported by",
        "Provenance",
        "Scope label",
        "Policy rule",
        "Decision seq",
        "Ownership check",
    )
    parts += [
        _el("h3", "Inventory"),
        _el(
            "table",
            _el("tr", *[_el("th", h) for h in header]),
            *[_el("tr", *[_el("td", c) for c in _row_cells(r)]) for r in inventory.assets],
        ),
        _el("h3", "Limits of this inventory"),
        _el("ul", *[_el("li", item) for item in ASSET_LIMITS]),
    ]
    return "".join(parts)


def render_assets_document(inventory: Inventory) -> str:
    """A standalone HTML document for the offline command."""
    body = render_assets_section(inventory)
    head = _el(
        "head",
        _el("meta", attrs=[("charset", "utf-8")]),
        _el(
            "meta",
            attrs=[("http-equiv", "Content-Security-Policy"), ("content", "default-src 'none'")],
        ),
        _el("title", DOC_LABEL),
    )
    document = "<!DOCTYPE html>\n" + _el(
        "html",
        head,
        _el(
            "body",
            _el("h1", "VulnScope assets and imports"),
            _el("p", _el("strong", DOC_LABEL)),
            _Markup(body),
        ),
        attrs=[("lang", "en")],
    )
    if len(document.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise ValueError(_TOO_BIG)
    return document
