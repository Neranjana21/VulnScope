"""The JSON report (ADR-0020): a second rendering of the same ``ReportModel`` as the HTML report.

It is not a separate source of truth and it adds no data source. Pure, standard library only.

* A CLOSED whitelist builder: every key is written here by name. There is no dataclass or
  pydantic dump, so a field added to the model later is never emitted by accident.
* Every string is hostile (rule 9). It goes through the HTML renderer's own ``_clean`` (cap,
  control, bidi and surrogate characters replaced), then ``json.dumps`` with ``ensure_ascii``;
  ``<``, ``>`` and ``&`` are additionally written as ``\\u`` escapes so the text is inert if it
  is ever pasted into markup. It still parses as ordinary JSON.
* Deterministic: ``sort_keys``, two-space indent, no timestamps beyond those the model already
  carries, a trailing newline. The same model gives identical bytes.
* The same labels and limits as the HTML: the displayed label is chosen by adapter name through
  ``labels.status_label`` (via the renderer's ``_shown_status``); the stored status is not a
  field. Scores appear only when the renderer's own rule verifies them.

``SCHEMA_VERSION`` is an integer. It changes when a key is removed or renamed or its meaning
changes; adding a key also changes it, because the key set is closed (``TOP_LEVEL_KEYS``).
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from vulnscope.assets.model import AssetRow, Inventory
from vulnscope.models.schemas.finding import UNSCORED, EvidenceView, FindingView
from vulnscope.report.assets_section import (
    ASSET_LIMITS,
    DOC_LABEL,
    MAX_ROWS,
    MAX_SOURCES,
    render_assets_document,
)
from vulnscope.report.labels import (
    EXPOSED_ADAPTER,
    EXPOSED_INDICATED_LABEL,
    NOT_VERIFIED_LABEL,
    SQL_ADAPTER,
    SQL_INDICATED_LABEL,
)
from vulnscope.report.model import ReportModel
from vulnscope.report.render import (
    _EXPOSED_LIMITS,
    _NOT_IMPLEMENTED,
    _PROBLEM_WORDS,
    _SCORE_NOT_SHOWN,
    _SCORE_NOTE,
    _SQL_NO_RESULT,
    MAX_DECISIONS,
    MAX_EVIDENCE,
    MAX_FINDINGS,
    MAX_PROBLEMS,
    MAX_REPORT_BYTES,
    _agrees,
    _capped,
    _clean,
    _digest,
    _exposed_ok,
    _exposed_summary,
    _limits_for,
    _severity_shown,
    _shown_status,
    _sql_summary,
    render_report,
    scored_assessment,
)
from vulnscope.validate.exposed_files import PATH_TEXT
from vulnscope.validate.scoring import POLICY_VERSION, directive

SCHEMA_VERSION: Final = 1
KIND_REPORT: Final = "vulnscope.step1.report"
KIND_ASSETS: Final = "vulnscope.assets"
MAX_JSON_BYTES: Final = MAX_REPORT_BYTES
TOP_LEVEL_KEYS: Final = (
    "check",
    "decisions",
    "engagement",
    "evidence",
    "findings",
    "integrity",
    "inventory",
    "kind",
    "label",
    "ledger_verification",
    "limits",
    "outcome",
    "patch_directives",
    "policy_version",
    "schema_version",
    "target_kind",
    "top_fixes",
)
ASSETS_TOP_LEVEL_KEYS: Final = ("inventory", "kind", "label", "schema_version")
_UNSAFE: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_TOO_BIG: Final = "json report exceeds the size cap"
_IMPORTED_NOTE: Final = "imported, not validated"
_SIMULATED_NOTE: Final = "SIMULATED, proves nothing"
_CONFIRMING_ADAPTERS: Final = frozenset({SQL_ADAPTER, EXPOSED_ADAPTER})


def _s(value: object) -> str:
    return _clean(str(value))


def _strings(values: Any) -> list[str]:
    return [_s(v) for v in _capped(list(values), 100)]


def _adapter(adapter: Any) -> dict[str, str]:
    return {"name": _s(adapter.name), "version": _s(adapter.version)}


def _opt(value: str | None) -> str | None:
    return None if value is None else _s(value)


# --- findings and evidence ---


def _priority(finding: FindingView) -> dict[str, Any]:
    priority = finding.priority
    return {
        "band": _s(priority.band),
        "policy_version": _s(priority.policy_version),
        "reasons": _strings(priority.reasons),
        "unknown_inputs": _strings(priority.unknown_inputs),
    }


def _score(model: ReportModel, finding: FindingView) -> dict[str, Any]:
    """A score is a result only if the renderer's rule verifies it; otherwise none is shown."""
    assessed = scored_assessment(model, finding.id)
    cvss = finding.cvss
    if assessed is not None:
        return {
            "state": "verified",
            "version": _s(cvss.version),
            "base": {
                "score": assessed.base_score,
                "severity": _s(assessed.base_severity),
                "vector": _s(assessed.base_vector),
            },
            "contextual": {
                "nomenclature": _s(assessed.nomenclature),
                "score": assessed.score,
                "severity": _s(assessed.severity),
                "vector": _s(assessed.vector),
            },
            "source": _s(cvss.source),
            "snapshot": _s(cvss.snapshot),
            "note": _SCORE_NOTE,
            "priority": {
                "band": _s(assessed.band),
                "policy_version": POLICY_VERSION,
                "reasons": _strings(assessed.reasons),
                "unknown_inputs": _strings(assessed.unknown_inputs),
            },
        }
    if cvss.version != UNSCORED:
        return {"state": "not_shown", "reason": _SCORE_NOT_SHOWN}
    return {
        "state": "unscored",
        "version": _s(cvss.version),
        "score": None if cvss.score is None else cvss.score,
        "vector": _s(cvss.vector or "none"),
        "source": _s(cvss.source),
        "snapshot": _s(cvss.snapshot),
        "priority": _priority(finding),
    }


def _finding(model: ReportModel, finding: FindingView) -> dict[str, Any]:
    return {
        "id": _s(finding.id),
        "asset_id": _s(finding.asset_id),
        "title": _s(finding.title),
        "status_label": _s(_shown_status(model, finding)),
        "severity": _s(_severity_shown(model, finding)),
        "cwe": _opt(finding.cwe),
        "taxonomy": _strings(finding.taxonomy),
        "owasp_api": _opt(finding.owasp_api),
        "source_adapter": _adapter(finding.source_adapter),
        "evidence_ids": _strings(finding.evidence_ids),
        "first_seen": finding.first_seen.isoformat(),
        "last_seen": finding.last_seen.isoformat(),
        "score": _score(model, finding),
    }


def _evidence(model: ReportModel, item: EvidenceView) -> dict[str, Any]:
    agrees = _agrees(model, item)
    return {
        "id": _s(item.id),
        "finding_id": _s(item.finding_id),
        "kind": _s(item.kind),
        "cross_check": "match" if agrees else "MISMATCH",
        "content_sha256": _s(item.content_sha256),
        "recomputed_sha256": _digest(item),
        # The excerpt is repeated only where the cross-check agrees; the HTML shows it always.
        "redacted_excerpt": _s(item.redacted_excerpt) if agrees else None,
        "identity_label": _opt(item.identity_label),
        "expected": _opt(item.expected),
        "observed": _opt(item.observed),
        "policy_version": _s(item.policy_version),
        "adapter": _adapter(item.adapter),
        "ledger_chain": _s(item.ledger_chain),
        "ledger_seq": item.ledger_seq,
        "created_at": item.created_at.isoformat(),
    }


# --- check summaries ---


def _check(model: ReportModel) -> dict[str, Any]:
    if model.exposed_result is not None:
        shown = model.exposed_paths and (model.exposed_result != "indicator" or _exposed_ok(model))
        paths = (
            [{"path": PATH_TEXT[name], "code": _s(code)} for name, code in model.exposed_paths]
            if shown
            else []
        )
        return {
            "run": "exposed_files",
            "outcome": _s(model.outcome),
            "sql_error": None,
            "exposed_files": {
                "result": _s(model.exposed_result),
                "summary": _s(_exposed_summary(model)),
                "paths": paths,
                "limits": _EXPOSED_LIMITS,
            },
        }
    if model.target_kind != "lab_app":
        return {
            "run": "header",
            "outcome": _s(model.outcome),
            "sql_error": None,
            "exposed_files": None,
        }
    return {
        "run": "header_and_sql",
        "outcome": _s(model.outcome),
        "sql_error": {
            "result": _SQL_NO_RESULT if model.sql_result is None else _s(model.sql_result),
            "summary": _s(_sql_summary(model)),
        },
        "exposed_files": None,
    }


# --- inventory ---


def _row(row: AssetRow) -> dict[str, Any]:
    ownership = None
    if row.ownership is not None:
        ownership = {
            "status": _s(row.ownership.status),
            "simulated": True,
            "note": _SIMULATED_NOTE,
        }
    return {
        "host": _s(row.host),
        "kind": _s(row.kind),
        "addresses": _strings(row.addresses),
        "ports": [
            {"port": p.port, "proto": _s(p.proto), "service": _s(p.service)} for p in row.ports
        ],
        "adapters": _strings(row.adapters),
        "provenance": _s(row.provenance),
        "provenance_note": _IMPORTED_NOTE if row.provenance == "imported" else None,
        "label": _s(row.label),
        "rule_id": _s(row.rule_id),
        "decision_seq": row.decision_seq,
        "ownership": ownership,
    }


def _inventory(inventory: Inventory) -> dict[str, Any]:
    if len(inventory.assets) > MAX_ROWS or len(inventory.sources) > MAX_SOURCES:
        raise ValueError(_TOO_BIG)
    return {
        "sources": [
            {
                "adapter": _s(s.adapter),
                "sha256": _s(s.sha256),
                "size_bytes": s.size_bytes,
                "accepted": s.accepted,
                "rejected": s.rejected,
            }
            for s in inventory.sources
        ],
        "assets": [_row(r) for r in inventory.assets],
        "ledger_note": _s(inventory.ledger_note),
        "ownership_challenge": _opt(inventory.ownership_challenge),
        "limits": list(ASSET_LIMITS),
    }


# --- documents ---


def _dump(document: Mapping[str, Any]) -> str:
    text = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
    # Only ever inside strings: keep the text inert if pasted into markup. Still valid JSON.
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    text += "\n"
    if len(text.encode("ascii")) > MAX_JSON_BYTES:
        raise ValueError(_TOO_BIG)
    return text


def build_report_json(model: ReportModel) -> str:
    """The JSON rendering of ``model``. Raises ``ValueError`` for any model the HTML renderer
    refuses (it is called first), so the two files never disagree about what is acceptable."""
    render_report(model)  # validates label, target kind and the closed result sets
    findings = _capped(model.findings, MAX_FINDINGS)
    evidence = _capped(model.evidence, MAX_EVIDENCE)
    facts = model.engagement
    verify = model.verify
    check = model.integrity
    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": KIND_REPORT,
        "label": _s(model.label),
        "target_kind": _s(model.target_kind),
        "outcome": _s(model.outcome),
        "check": _check(model),
        "ledger_verification": {
            "result": _s(verify.result),
            "records": verify.records,
            "first_bad_seq": verify.first_bad_seq,
            "checkpoint_seq": verify.checkpoint_seq,
        },
        "integrity": {
            "status": check.status,
            "incomplete_reasons": _strings(check.incomplete_reasons),
            "problems": [
                {
                    "code": _s(_PROBLEM_WORDS.get(p.code, p.code)),
                    "record_id": _s(p.record_id),
                }
                for p in _capped(check.problems, MAX_PROBLEMS)
            ],
        },
        "engagement": {
            "engagement_id": _s(facts.engagement_id),
            "org_id": _s(facts.org_id),
            "profile": _s(facts.profile),
            "status": _s(facts.status),
            "scope_allow": _strings(facts.scope_allow),
            "scope_deny": _strings(facts.scope_deny),
            "window_not_before": _s(facts.window_not_before),
            "window_not_after": _s(facts.window_not_after),
            "approver_self_attested": _s(facts.approver),
            "authorization_statement_sha256": _s(facts.statement_sha256),
        },
        "policy_version": _s(model.policy_version),
        "decisions": [
            {
                "ledger_seq": d.ledger_seq,
                "decision": "allow" if d.allowed else "deny",
                "rule_id": _s(d.rule_id),
                "reason": _s(d.reason),
            }
            for d in _capped(model.decisions, MAX_DECISIONS)
        ],
        "findings": [_finding(model, f) for f in findings],
        "evidence": [_evidence(model, e) for e in evidence],
        "patch_directives": [
            {"finding_id": _s(f.id), "band": _s(a.band), "text": _s(directive(a.band))}
            for f in findings
            if (a := scored_assessment(model, f.id)) is not None
        ],
        "top_fixes": _NOT_IMPLEMENTED,
        "inventory": None if model.inventory is None else _inventory(model.inventory),
        "limits": [_s(item) for item in _limits_for(model)],
    }
    return _dump(document)


def build_assets_json(inventory: Inventory) -> str:
    """The JSON rendering of the assets-only document (``devpath.assets``)."""
    render_assets_document(inventory)  # validates rows, labels, provenance and size
    return _dump(
        {
            "schema_version": SCHEMA_VERSION,
            "kind": KIND_ASSETS,
            "label": DOC_LABEL,
            "inventory": _inventory(inventory),
        }
    )


# --- the check ---


class _Duplicate(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _Duplicate("duplicate key")
    return dict(pairs)


def _reject_constant(_name: str) -> Any:
    raise ValueError("non-finite number")


def _parse(text: str) -> dict[str, Any] | None:
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _all_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (*_all_strings(k), *_all_strings(v))]
    if isinstance(value, list):
        return [s for v in value for s in _all_strings(v)]
    return []


def _unsafe(text: str, data: dict[str, Any]) -> bool:
    if not text.isascii() or any(ch in text for ch in "<>&\x00"):
        return True
    return any(
        unicodedata.category(ch) in _UNSAFE and ch not in "\n\t"
        for string in _all_strings(data)
        for ch in string
    )


def _html_cell(value: str) -> str:
    import html as html_module

    return html_module.escape(_clean(value), quote=True)


_FIXED_LABELS: Final = {
    SQL_ADAPTER: SQL_INDICATED_LABEL,
    EXPOSED_ADAPTER: EXPOSED_INDICATED_LABEL,
}
_STATUS_KEYS: Final = frozenset({"status", "label", "status_label"})


def _is_confirmed(value: object) -> bool:
    return isinstance(value, str) and value.strip().casefold() == "confirmed"


def _confirmed_field(value: Any) -> bool:
    """True if a key named status, label or status_label (any case) holds "confirmed" anywhere
    inside ``value``. Free text under other keys (a title, an excerpt) is not looked at."""
    if isinstance(value, dict):
        return any(
            (isinstance(k, str) and k.strip().casefold() in _STATUS_KEYS and _is_confirmed(v))
            or _confirmed_field(v)
            for k, v in value.items()
        )
    if isinstance(value, list):
        return any(_confirmed_field(v) for v in value)
    return False


def _confirmed_problems(item: dict[str, Any], adapter: str, expected: dict[str, str]) -> list[str]:
    """The fail-closed "never confirmed" rule for an SQL or exposed-files finding (ADR-0020).
    1. ``status_label`` must be exactly the fixed label of its adapter (labels.py), or the
       fixed "not verified" label, or the label the renderer derives from a stored status that
       is not "confirmed"; it is never "confirmed" in any case or spacing.
    2. No field named status, label or status_label (any case, at any depth in the finding)
       may hold "confirmed": that would be the raw stored status leaking.
    Free text such as a title may contain the word; it is not a status field."""
    problems: list[str] = []
    label = item.get("status_label")
    allowed = {_FIXED_LABELS[adapter], NOT_VERIFIED_LABEL}
    derived = expected.get(str(item.get("id")))
    if derived is not None and not _is_confirmed(derived):
        allowed.add(derived)
    if _is_confirmed(label) or label not in allowed:
        problems.append("confirmed_label")
    if _confirmed_field(item):
        problems.append("confirmed_field")
    return problems


def check_report_json(
    model: ReportModel, json_text: str, html_text: str | None = None
) -> tuple[str, ...]:
    """Fixed problem codes, empty if the JSON is sound. The JSON must parse, carry
    ``schema_version``, never label an SQL or exposed-files finding "confirmed", keep hostile
    strings plain, and agree with the model (byte for byte) and with the HTML on the ledger
    verification result and the finding labels."""
    problems: list[str] = []
    data = _parse(json_text)
    if data is None:
        return ("json_malformed",)
    version = data.get("schema_version")
    if version != SCHEMA_VERSION or isinstance(version, bool):
        problems.append("schema_version")
    if _unsafe(json_text, data):
        problems.append("unsafe_string")
    findings = data.get("findings")
    findings = findings if isinstance(findings, list) else []
    expected_by_id = {_s(f.id): _s(_shown_status(model, f)) for f in model.findings}
    for item in findings:
        if not isinstance(item, dict):
            continue
        adapter = item.get("source_adapter")
        name = adapter.get("name") if isinstance(adapter, dict) else None
        if name in _CONFIRMING_ADAPTERS:
            problems.extend(_confirmed_problems(item, str(name), expected_by_id))
    expected_labels = [_s(_shown_status(model, f)) for f in model.findings]
    actual_labels = [f.get("status_label") if isinstance(f, dict) else None for f in findings]
    if actual_labels != expected_labels:
        problems.append("finding_labels")
    ledger = data.get("ledger_verification")
    if not isinstance(ledger, dict) or ledger.get("result") != _s(model.verify.result):
        problems.append("verification_result")
    if html_text is not None:
        result = _html_cell(model.verify.result)
        if f"Verification result</th>\n<td>{result}</td>" not in html_text or any(
            f"<td>{_html_cell(label)}</td>" not in html_text for label in expected_labels
        ):
            problems.append("html_disagrees")
    try:
        if json_text != build_report_json(model):
            problems.append("json_differs_from_model")
    except ValueError:
        problems.append("json_differs_from_model")
    return tuple(problems)


def check_assets_json(inventory: Inventory, json_text: str) -> tuple[str, ...]:
    problems: list[str] = []
    data = _parse(json_text)
    if data is None:
        return ("json_malformed",)
    version = data.get("schema_version")
    if version != SCHEMA_VERSION or isinstance(version, bool):
        problems.append("schema_version")
    if _unsafe(json_text, data):
        problems.append("unsafe_string")
    try:
        if json_text != build_assets_json(inventory):
            problems.append("json_differs_from_model")
    except ValueError:
        problems.append("json_differs_from_model")
    return tuple(problems)


def _read(path: Path) -> str | None:
    """None if it is missing, a symlink, not a regular file, over the cap or not UTF-8."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_JSON_BYTES:
            return None
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def check_report_dir(
    out: Path, model: ReportModel, *, html_name: str = "report.html", json_name: str = "report.json"
) -> tuple[str, ...]:
    """Read both files of a finished report folder and check them against ``model``. A missing
    or malformed JSON beside an HTML report is a failure. Reads only."""
    html_path, json_path = out / html_name, out / json_name
    if html_path.is_symlink() or not html_path.is_file():
        return ("html_missing",)
    if json_path.is_symlink():
        return ("json_unsafe",)
    if not json_path.exists():
        return ("json_missing",)
    html_text = _read(html_path)
    json_text = _read(json_path)
    if html_text is None:
        return ("html_missing",)
    if json_text is None:
        return ("json_malformed",)
    return check_report_json(model, json_text, html_text)
