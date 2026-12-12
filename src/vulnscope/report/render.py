"""STEP 1 DEVELOPMENT PATH report (ADR-0013). Pure, standard library only.

Rule 9: every string in the model is hostile. All markup is built by ``_el``; any child
or attribute value that is not markup built here goes through ``_text``, which caps it,
replaces control, bidi and surrogate characters, and applies ``html.escape(quote=True)``.
No script, link, style or external resource is ever emitted. Over-size input fails
closed with ``ValueError``; items are never silently dropped.
"""

from __future__ import annotations

import hashlib
import html
import unicodedata
from collections.abc import Iterable, Sequence

from vulnscope.models.schemas.finding import UNSCORED, EvidenceView, FindingView
from vulnscope.policy.types import RuleId
from vulnscope.report.assets_section import render_assets_section
from vulnscope.report.labels import EXPOSED_ADAPTER, SQL_ADAPTER, status_label
from vulnscope.report.model import ReportModel, TargetKind
from vulnscope.validate.exposed_files import (
    PATH_NAMES,
    PATH_REASONS,
    PATH_TEXT,
    RUN_REASONS,
    parse_indicator_excerpt,
)
from vulnscope.validate.scoring import (
    KEV_EPSS_NOTE,
    POLICY_VERSION,
    Assessment,
    assess,
    directive,
    expected_fields,
)
from vulnscope.validate.sql_error import INDICATOR_EXCERPT, SQL_REASONS
from vulnscope.validate.types import HEADER_NAMES, HeaderName

LABEL = "STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary"
MAX_REPORT_BYTES = 512 * 1024
MAX_FIELD_CHARS = 4096
MAX_DECISIONS = 200
MAX_FINDINGS = 50
MAX_EVIDENCE = 100
MAX_LIST_ITEMS = 100
MAX_PROBLEMS = 500
_CHECK_WORDS = {"ok": "ok", "mismatch": "MISMATCH", "incomplete": "check incomplete"}
# The record can be an SQL finding, which is never worded as "confirmed" (ADR-0016).
_PROBLEM_WORDS = {"confirmed_without_evidence": "status_without_evidence"}

_TOO_BIG = "report exceeds the size cap"
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_NOT_IMPLEMENTED = "Not implemented in Step 1."

# Constants of this module, never target data.
_NOT_VERIFIED = "remediation not shown: evidence could not be verified"
_NONE_ABSENT = "The verified evidence marks no header as absent."
_PRESENCE_ONLY = (
    "This check is presence-only. Adding a header changes its result but does not show that "
    "the value is safe or that the site is secure."
)
_REMEDIATION: dict[HeaderName, str] = {
    "content-security-policy": (
        "Send a Content-Security-Policy header that allows only the sources the application "
        "needs. A Content-Security-Policy-Report-Only header helps with testing a policy, but "
        "it does not enforce it and this check does not count it."
    ),
    "x-frame-options": (
        "Send X-Frame-Options with DENY, or SAMEORIGIN if the application frames its own "
        "pages. A CSP frame-ancestors rule is also worth setting, but a CSP frame-ancestors "
        "rule does not count as X-Frame-Options for this check."
    ),
    "x-content-type-options": (
        "Send X-Content-Type-Options with nosniff, and check that every response declares the "
        "correct Content-Type."
    ),
    "referrer-policy": (
        "Send a Referrer-Policy that limits what is shared with other sites, for example "
        "strict-origin-when-cross-origin, or no-referrer if no referrer is needed."
    ),
    "permissions-policy": (
        "Send a Permissions-Policy that turns off browser features the application does not "
        "use, for example camera, microphone and geolocation. Browser support varies."
    ),
}
_SNIPPETS: dict[HeaderName, str] = {
    "content-security-policy": (
        "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'"
    ),
    "x-frame-options": "X-Frame-Options: DENY",
    "x-content-type-options": "X-Content-Type-Options: nosniff",
    "referrer-policy": "Referrer-Policy: strict-origin-when-cross-origin",
    "permissions-policy": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
}
_SNIPPET_CAUTION = (
    "These are static, generic starting points, not generated from the target. They can break "
    "an application, so adapt and test them before deploying. The check is presence-only: a "
    "snippet does not make a site secure. The frame-ancestors rule in the first snippet does "
    "not count as X-Frame-Options for this check."
)

LIMITS: tuple[str, ...] = (
    "Development path only; not the security boundary and not a Slice 1 result.",
    "It checks five response headers with one HEAD request to our own stub on 127.0.0.1.",
    "Each header is reported only as present or absent, by its literal name. Values are never "
    "judged: a weak, empty or wrong value counts as present. An equivalent control elsewhere is "
    "not recognised: a CSP frame-ancestors rule does not count as X-Frame-Options.",
    "No redirect is followed. A 3xx response is inconclusive and its Location is neither read "
    "nor stored, so no redirect denial (REDIRECT_DENIED) is demonstrated.",
    "Revoke is tested only in integration; it is not part of the demo, and its latency was "
    "not measured.",
    "That the development path is excluded from the built package is shown from the build "
    "configuration only; no wheel was built.",
    "No egress gateway, worker, queue, job token, process or network isolation: enforcement is "
    "in-process code and can be bypassed by a code bug or by other in-process code.",
    "DNS, TLS, redirect following, real labs and real targets are not exercised.",
    "Findings are unscored.",
    "No checkpoint: truncation of the ledger tail or a rewritten chain is undetectable.",
    "The database role can still modify evidence rows, delete finding and evidence rows, and "
    "rewind chain heads (GR-SEC-9). Ledger entries and result rows are not written atomically.",
    "Engagement status and window are read again from the database just before the request. A "
    "revoke or window expiry that happens after that re-read and before the request bytes are on "
    "the wire is not prevented: the in-flight watcher may cancel too late. A request refused by "
    "the re-read leaves an allow decision in the ledger with nothing sent. No separate entry "
    "records the refusal. This is accepted for the development spike only (backlog "
    "BL-S1-F9: record the abort when Step 2 lands).",
    "The report-level check compares ledger entries and result rows in both directions for this "
    "engagement. Compared with the ledger: evidence content hash, ids, policy version, adapter "
    "and finding status. Compared with fixed constants in this code, selected per check by the "
    "adapter name in the ledger, because the ledger does not record them: evidence kind, "
    "expected and observed text, finding title and CWE. Other fields (for "
    "example severity, CVSS, priority, asset id, taxonomy, identity label and timestamps) are "
    "not compared. An unverified, short or over-bound ledger read is reported as incomplete.",
    "Structural log scrubbing (SEC-6) is absent.",
    "Engagement creation bypassed the API. Authorization is self-attested.",
)

# The lab app limits (ADR-0014): the stub sentences that would be false are replaced.
_LAB_REPLACED: dict[str, str] = {
    LIMITS[1]: (
        "It checks five response headers with one HEAD request to the lab app on "
        "127.0.0.1:3000. The SQL error check, when it runs, adds up to two fixed GET requests "
        "to the same address: a control (/rest/products/search?q=vsctl7f3a) and, only after a "
        "clean control, a probe (/rest/products/search?q=')) with one fixed raw input (a "
        "single quote and a closing parenthesis); no other spelling is accepted by the "
        "sender. Together they are the two fixed GET requests this code can send. It is "
        "meant only for a deliberately vulnerable lab app that the operator runs locally."
    ),
    LIMITS[4]: (
        "Revoke is tested only in integration; neither command demonstrates it, and its "
        "latency was not measured."
    ),
    LIMITS[7]: (
        "DNS, TLS, redirect following and real targets are not exercised. The only requests "
        "are the header presence check and the two GETs of the SQL error check."
    ),
    LIMITS[8]: (
        "Header findings are unscored. Findings are unscored, with one exception: when an "
        "offline context fixture is supplied, the SQL error indicator carries a preliminary "
        "CVSS v4.0 score and a separate priority (see the scoring limits below)."
    ),
    LIMITS[12]: (
        "The report-level check compares ledger entries and result rows in both directions for "
        "this engagement. Compared with the ledger: evidence content hash, ids, policy version, "
        "adapter and finding status. Compared with fixed constants in this code, selected per "
        "check by the adapter name in the ledger, because the ledger does not record them: "
        "evidence kind, expected and observed text, finding title and CWE. Severity, CVSS and "
        "priority are compared with this code and the offline context fixture, not with the "
        "ledger. Other fields (for example asset id, taxonomy, identity label and timestamps) "
        "are not compared. An unverified, short or over-bound ledger read is reported as "
        "incomplete."
    ),
}
_SCORING_LIMITS: tuple[str, ...] = (
    "Scoring is preliminary (ADR-0015). The base vector is a static vector assigned by the "
    "assessor for the SQL error indicator only, and the context (security requirements, "
    "modified metrics, threat E, exposure, asset criticality) is operator or our judgment from "
    "an offline fixture, not observed or measured. The scoring uses an offline fixture, no live "
    "threat intelligence: the finding has no CVE, so no KEV or EPSS value is used. An unset E "
    "is scored as worst case. The priority is separate from CVSS, from fixed rules.",
    "Scoring reconciliation: reconciliation checks scores against code and the fixture, not "
    "the ledger, which does not record them. No score or priority is shown unless the report "
    "check is ok and the stored fields equal what this code and the fixture give.",
    "The cvss package (3.6, used unmodified) has no PyPI provenance attestation and was not "
    "compared with the GitHub tag; its files were verified identical to the sdist and to the "
    "wheel RECORD. The lock file hash-pins only cvss.",
    "Nine FIRST example vectors reproduce in tests. No Base+Threat+Environmental example was "
    "obtained verbatim, and no comparison with the FIRST web calculator was done.",
)
_LAB_ADDED: tuple[str, ...] = (
    "Port 3000 cannot identify Juice Shop: the sender cannot verify that whatever listens "
    "there is Juice Shop. It could be any other local server, such as your own development "
    "server. The operator attests it.",
    "Container and network settings used for the lab are lab hygiene, not the worker "
    "boundary: lab isolation not verified.",
    "The header check looks only at the presence of the five header names, as one boolean "
    "each. Cookies and server banners are not examined. Apart from HEAD /, no path or "
    "request other than the two fixed GETs of the SQL error check is sent.",
    "SEC-6 and GR-SEC-9 remain open while a lab app's responses are read.",
    "The SQL error check is part of a development spike, not the security boundary. It "
    "reports an indicator only if the control returned 200 without one fixed database error "
    "signature and the probe returned 5xx with it. Exploitation was not tested, no data "
    "access is shown, and other causes of such an error are not ruled out. A result of not "
    "indicated does not show safety: one parameter, one input and one signature are tried.",
    "Each GET body (at most 64 KiB, with 16 KiB of headers and 5 s per request) is held in "
    "memory only and then dropped. Only the status and whether the signature was present are "
    "used: no body, body hash, excerpt, error text or length is stored. The memory is not "
    "securely erased, and the control response may carry application data while it is held. "
    "A content-encoded, over-cap, cut-short or close-delimited body gives no result, and so "
    "do bytes seen after the declared end of a response (a best-effort check: bytes not yet "
    "read are not seen).",
    "Observed once by the owner on 2026-12-09 against Juice Shop 20.4.0-SNAPSHOT (lone "
    "quote: 200 empty; ') : 500 with the signature), by a manual request, not run by "
    "VulnScope itself. Still one parameter, one input, one signature. Other versions or "
    "apps may differ. That these GETs change no state is an expectation, not something "
    "this check proves.",
    "For an SQL finding the report also requires, in the ledger, an allow decision for the "
    "fixed probe URL and an earlier one of the same run for the fixed control URL. The "
    "ledger does not record what either request was answered with; the verdict is covered "
    "only through the hash of the constant evidence excerpt.",
)
LAB_APP_LIMITS: tuple[str, ...] = (
    tuple(_LAB_REPLACED.get(item, item) for item in LIMITS) + _LAB_ADDED + _SCORING_LIMITS
)
# The limits of an exposed-files report: the request sentences of the SQL and header reports
# (two fixed GETs) do not apply to it, so they are replaced.
_EXPOSED_REQUESTS = (
    "It sends four fixed HEAD requests to the lab app on 127.0.0.1:3000: one control for an "
    "unknown path, then /.git/HEAD, /.env and /ftp/. No body is read. It is meant only for a "
    "deliberately vulnerable lab app that the operator runs locally."
)
_EXPOSED_REQUESTS_ONLY = (
    "DNS, TLS, redirect following and real targets are not exercised. The only requests are "
    "the four fixed HEAD requests of the exposed-files check; no body is read."
)
_EXPOSED_LIMIT_ITEMS: tuple[str, ...] = tuple(
    _EXPOSED_REQUESTS
    if item == _LAB_REPLACED[LIMITS[1]]
    else _EXPOSED_REQUESTS_ONLY
    if item == _LAB_REPLACED[LIMITS[7]]
    else item
    for item in LAB_APP_LIMITS
    if item != _LAB_ADDED[2]
)
_LIMITS_BY_KIND: dict[TargetKind, tuple[str, ...]] = {
    "own_stub": LIMITS,
    "lab_app": LAB_APP_LIMITS,
}
# (text before the header name, text after it) of the reproduce line.
_REPRODUCE: dict[TargetKind, tuple[str, str]] = {
    "own_stub": (
        "How to reproduce: HEAD / was sent to the demo's own local stub on 127.0.0.1; "
        "the response had no ",
        " header. The stub is temporary, so to reproduce this, run the demo again.",
    ),
    "lab_app": (
        "How to reproduce: HEAD / was sent to the lab app on 127.0.0.1:3000; "
        "the response had no ",
        " header. The sender cannot verify that the app is Juice Shop. To reproduce this, "
        "run devpath.step1b again with the same app listening.",
    ),
}


# ADR-0016. Constants of this module, never target data.
# Everything a run can report besides an indicator. The codes of the development sender and
# runner are repeated here because nothing under src/ may import them; a test keeps them equal.
_SQL_NOT_INDICATED: frozenset[str] = frozenset(
    (
        "not_run",
        "timeout",
        "connection_error",
        "protocol_error",
        "headers_too_large",
        "body_too_large",
        "body_length_unknown",
        "content_encoded",
        "headers_ambiguous",
        "revoked_before_send",
        "window_closed_before_send",
        "recheck_failed",
        "revoked_in_flight",
        "revoked_before_write",
        "window_closed_before_write",
        *SQL_REASONS,
        *(rule.value for rule in RuleId if rule is not RuleId.ALLOW),
    )
)
# ADR-0019. Constants of this module, never target data.
_EXPOSED_RESULTS: frozenset[str] = frozenset(
    (
        "indicator",
        *RUN_REASONS,
        # failures of the sender and runner, as for the SQL check
        *(code for code in _SQL_NOT_INDICATED if code not in SQL_REASONS and code != "not_run"),
    )
)
_EXPOSED_CODES: frozenset[str] = frozenset(("indicated", *PATH_REASONS))
_EXPOSED_LINE = "Exposed files and listing indicator: "
_EXPOSED_INDICATED = (
    "at least one fixed path answered with a status and media type that differ from the answer "
    "to an unknown path. Only headers were requested: the contents were not retrieved, so it is "
    "not shown that a file or a listing is readable."
)
_EXPOSED_NO_RESULT = "no result recorded for this report."
_EXPOSED_UNVERIFIED = "the result could not be verified against its evidence; nothing is claimed."
_EXPOSED_LIMITS = (
    "Listing and file indicator only; contents not retrieved. Four HEAD requests were sent to "
    "127.0.0.1:3000 in this run: an unknown path, then /.git/HEAD, /.env and /ftp/, one each. "
    "No header check and no SQL check ran in this run, so the request list in the limits of "
    "section 7 does not apply to it. It is not a complete exposed-file scan, it cannot identify "
    "Juice Shop, and a server may answer HEAD differently from GET. A catch-all page that "
    "answers every path alike gives no indicator, and /ftp/ is then inconclusive. Lab "
    "isolation is not verified. SEC-6 and GR-SEC-9 are open."
)
_EXPOSED_REMEDIATION = (
    "Remove or block dotfiles and version-control or configuration paths (such as .git and "
    ".env) from the web root, and disable directory listing. VulnScope did not read the "
    "contents: the operator checks by hand whether a file was really readable, and rotates any "
    "secret it held."
)
_SQL_LINE = "SQL error check: "
_SQL_INDICATED = (
    "error-based SQL injection indicator (CWE-89). Exploitation was not tested, and the "
    "check cannot identify Juice Shop."
)
_SQL_UNVERIFIED = "the result could not be verified against its evidence; nothing is claimed."
_SQL_NO_RESULT = "no result recorded for this report."
_SQL_SEEN = (
    "Seen: the control request succeeded without a database error signature, and the "
    "request with the fixed probe input got a server error carrying it. Exploitation was "
    "not tested, so no data access or impact is shown. The check cannot identify Juice "
    "Shop: whatever listened on 127.0.0.1:3000 answered."
)
_SQL_REMEDIATION = (
    "Use a parameterised query: keep the SQL text constant and pass user input only as bound "
    "parameters, never by building SQL text from it. Also return a generic error to clients "
    "instead of database error details; hiding the error alone does not fix the query."
)
_SQL_REPRODUCE = (
    "How to reproduce: GET /rest/products/search?q=') was sent to the lab app on "
    "127.0.0.1:3000, after the control GET /rest/products/search?q=vsctl7f3a; run "
    "devpath.step1b again with the same app listening."
)
_SQL_SNIPPET = (
    'pattern = f"%{term}%"  # the value, never part of the SQL text\n'
    "cursor.execute(\n"
    '    "SELECT id, name FROM products WHERE name LIKE ? OR description LIKE ?",\n'
    "    (pattern, pattern),\n"
    ")"
)
_SQL_SNIPPET_CAUTION = (
    "This is a static, generic starting point in Python DB-API style with sqlite3 "
    "placeholders. It is not generated from the target and is not the target's code, and "
    "the table and column names are made up. Adapt it to your database library and test it. "
    "The characters % and _ in the term still act as wildcards."
)


class _Markup(str):
    """HTML produced by this module. Only ``_el`` and ``_text`` create it."""


def _clean(value: str) -> str:
    if len(value) > MAX_FIELD_CHARS:
        value = value[:MAX_FIELD_CHARS] + " [truncated]"
    return "".join(
        "�" if c not in "\n\t" and unicodedata.category(c) in _UNSAFE_CATEGORIES else c
        for c in value
    )


def _text(value: object) -> _Markup:
    return _Markup(html.escape(_clean(str(value)), quote=True))


def _el(tag: str, *children: object, attrs: Sequence[tuple[str, str]] = ()) -> _Markup:
    """``tag`` and attribute names are constants of this module, never model data."""
    opening = tag + "".join(f' {name}="{_text(value)}"' for name, value in attrs)
    if tag == "meta":
        return _Markup(f"<{opening}>")
    inner = "".join(c if type(c) is _Markup else _text(c) for c in children)
    return _Markup(f"<{opening}>{inner}</{tag}>\n")


def _capped[T](items: Sequence[T], limit: int) -> Sequence[T]:
    if len(items) > limit:
        raise ValueError(_TOO_BIG)
    return items


def _joined(items: Sequence[str]) -> str:
    return ", ".join(_capped(items, MAX_LIST_ITEMS)) or "none"


def _or_unstated(value: str | None) -> str:
    return "not stated" if value is None else value


def _bullets(items: Iterable[str]) -> _Markup:
    return _el("ul", *[_el("li", item) for item in items])


def _table(rows: Iterable[tuple[str, object]]) -> _Markup:
    return _el("table", *[_el("tr", _el("th", key), _el("td", value)) for key, value in rows])


def _digest(item: EvidenceView) -> str:
    return hashlib.sha256(item.redacted_excerpt.encode("utf-8", "surrogatepass")).hexdigest()


def _agrees(model: ReportModel, item: EvidenceView) -> bool:
    """The runner's check and the hash recomputed here must both agree."""
    return model.evidence_checks.get(item.id) is True and _digest(item) == item.content_sha256


def _parse_absent(excerpt: str) -> tuple[HeaderName, ...] | None:
    """Exactly one ``name: absent|present`` line per allowlisted name, in order, else None.

    The names returned are this code's constants; no excerpt text is passed on.
    """
    lines = excerpt.split("\n")
    if len(lines) != len(HEADER_NAMES):
        return None
    absent: list[HeaderName] = []
    for name, line in zip(HEADER_NAMES, lines, strict=True):
        if line == name + ": absent":
            absent.append(name)
        elif line != name + ": present":
            return None
    return tuple(absent)


def _verified_absent(model: ReportModel, finding: FindingView) -> tuple[HeaderName, ...] | None:
    """None unless every part of this finding's evidence can be relied on (fail closed).

    Any report-level problem suppresses every finding: a problem may name a ledger payload
    id, so it cannot safely be pinned to one finding.
    """
    if model.integrity.status != "ok":
        return None
    linked = [item for item in model.evidence if item.finding_id == finding.id]
    if sorted(item.id for item in linked) != sorted(finding.evidence_ids):
        return None
    if not all(_agrees(model, item) for item in linked):
        return None
    parsed = {_parse_absent(item.redacted_excerpt) for item in linked}
    return parsed.pop() if len(parsed) == 1 else None


def _verified_sql(model: ReportModel, finding: FindingView) -> bool:
    """Fail closed, as ``_verified_absent``: the whole report check is ok, every listed
    evidence row is present and agrees, and each excerpt is the one constant."""
    if model.integrity.status != "ok" or finding.source_adapter.name != SQL_ADAPTER:
        return False
    linked = [item for item in model.evidence if item.finding_id == finding.id]
    if not linked or sorted(item.id for item in linked) != sorted(finding.evidence_ids):
        return False
    return all(
        _agrees(model, item)
        and item.adapter == finding.source_adapter
        and item.redacted_excerpt == INDICATOR_EXCERPT
        for item in linked
    )


def sql_indicator_verified(model: ReportModel, finding_id: str | None) -> bool:
    """Whether this finding's SQL indicator may be claimed. The command uses the same rule."""
    return any(f.id == finding_id and _verified_sql(model, f) for f in model.findings)


def scored_assessment(model: ReportModel, finding_id: str | None) -> Assessment | None:
    """The score and priority of one finding, only if it may be shown as a result.

    Fail closed: the SQL indicator must be verified (report check ok, every evidence row
    agrees), a context must be present, and the stored severity, CVSS and priority must
    equal what this code gives for that context. Anything else gives None, and then no
    score, priority or directive is shown. The command uses the same rule.
    """
    context = model.context
    if context is None or model.target_kind != "lab_app":
        return None
    for finding in model.findings:
        if finding.id != finding_id or not _verified_sql(model, finding):
            continue
        wanted = expected_fields(context, sql_indicator=True)
        stored = (finding.cvss, finding.priority, finding.severity)
        if stored == (wanted.cvss, wanted.priority, wanted.severity):
            return assess(context)
    return None


def _verified_exposed(model: ReportModel, finding: FindingView) -> bool:
    """Fail closed, as ``_verified_sql``; each excerpt must parse as an indicator excerpt."""
    if model.integrity.status != "ok" or finding.source_adapter.name != EXPOSED_ADAPTER:
        return False
    linked = [item for item in model.evidence if item.finding_id == finding.id]
    if not linked or sorted(item.id for item in linked) != sorted(finding.evidence_ids):
        return False
    return all(
        _agrees(model, item)
        and item.adapter == finding.source_adapter
        and parse_indicator_excerpt(item.redacted_excerpt) is not None
        for item in linked
    )


def exposed_indicator_verified(model: ReportModel, finding_id: str | None) -> bool:
    """Whether this finding's exposed-files indicator may be claimed. The command uses it too."""
    return any(f.id == finding_id and _verified_exposed(model, f) for f in model.findings)


def _shown_status(model: ReportModel, finding: FindingView) -> str:
    """The adapter name is relied on only if the report check is ok, the evidence names the
    same adapter and, for the SQL check, is verified. Otherwise it counts as undetermined."""
    name: str | None = finding.source_adapter.name
    agreed = model.integrity.status == "ok" and all(
        item.adapter == finding.source_adapter
        for item in model.evidence
        if item.finding_id == finding.id
    )
    unverified = (name == SQL_ADAPTER and not _verified_sql(model, finding)) or (
        name == EXPOSED_ADAPTER and not _verified_exposed(model, finding)
    )
    if not agreed or unverified:
        name = None
    return status_label(name, finding.status)


def _sql_remediation(model: ReportModel, finding: FindingView) -> list[_Markup]:
    if model.target_kind != "lab_app" or not _verified_sql(model, finding):
        return [_el("p", _NOT_VERIFIED)]
    return [_el("p", text) for text in (_SQL_SEEN, _SQL_REMEDIATION, _SQL_REPRODUCE)]


def _remediation_block(model: ReportModel, finding: FindingView) -> list[_Markup]:
    parts = [_el("p", _el("strong", "Remediation"))]
    if finding.source_adapter.name == SQL_ADAPTER:
        return parts + _sql_remediation(model, finding)
    if finding.source_adapter.name == EXPOSED_ADAPTER:
        if model.target_kind != "lab_app" or not _verified_exposed(model, finding):
            return [*parts, _el("p", _NOT_VERIFIED)]
        return [*parts, _el("p", _EXPOSED_REMEDIATION)]
    absent = _verified_absent(model, finding)
    if absent is None:
        return [*parts, _el("p", _NOT_VERIFIED)]
    if not absent:
        return [*parts, _el("p", _NONE_ABSENT)]
    parts.append(_el("p", _PRESENCE_ONLY))
    before, after = _REPRODUCE[model.target_kind]
    for name in absent:
        parts += [
            _el("p", _el("strong", "Absent header: ", name)),
            _el("p", _REMEDIATION[name]),
            _el("p", before, name, after),
        ]
    return parts


def _no_snippets() -> list[_Markup]:
    """An exposed-files run: the fix is configuration advice, shown with the finding."""
    return [_el("p", "No code snippet for this run. Retest: ", _NOT_IMPLEMENTED)]


def _snippets_section(target_kind: TargetKind) -> list[_Markup]:
    parts = [_el("h3", "Fix snippets"), _el("p", _SNIPPET_CAUTION)]
    for name in HEADER_NAMES:
        parts += [_el("p", _el("strong", name)), _el("pre", _SNIPPETS[name])]
    if target_kind == "lab_app":  # only this target kind has the SQL error check
        parts += [
            _el("h3", "Fix snippet for the SQL error check: parameterised query"),
            _el("p", _SQL_SNIPPET_CAUTION),
            _el("pre", _SQL_SNIPPET),
        ]
    parts.append(_el("p", "Retest: ", _NOT_IMPLEMENTED))
    return parts


def _evidence_block(model: ReportModel, item: EvidenceView) -> list[_Markup]:
    return [
        _el(
            "p",
            _el(
                "strong", "Evidence cross-check: ", "match" if _agrees(model, item) else "MISMATCH"
            ),
        ),
        _table(
            [
                ("Evidence id", item.id),
                ("Finding id", item.finding_id),
                ("Kind", item.kind),
                ("Stored content SHA-256", item.content_sha256),
                ("Recomputed excerpt SHA-256", _digest(item)),
                ("Identity label", _or_unstated(item.identity_label)),
                ("Expected", _or_unstated(item.expected)),
                ("Observed", _or_unstated(item.observed)),
                ("Policy version", item.policy_version),
                ("Adapter", f"{item.adapter.name} {item.adapter.version}"),
                ("Ledger chain", item.ledger_chain),
                ("Ledger sequence", item.ledger_seq),
                ("Created at", item.created_at.isoformat()),
            ]
        ),
        _el("pre", item.redacted_excerpt),
    ]


_SCORE_NOT_SHOWN = (
    "not shown: the stored score fields could not be verified against the evidence and the "
    "offline context fixture"
)
_SCORE_NOTE = (
    "Judgment, not measurement. The base vector is a static vector assigned by the assessor "
    "for this indicator only; VC:L is a judgment, because the error alone does not prove data "
    "access. The context values come from an offline fixture and are operator or our "
    "judgment, not observed or measured. No live threat intelligence is used. A threat metric "
    "E that is not set is scored as the worst case. This scoring is preliminary."
)


def _scored_blocks(assessed: Assessment, finding: FindingView) -> list[_Markup]:
    cvss = finding.cvss
    return [
        _table(
            [
                ("Version", cvss.version),
                ("Base (CVSS-B)", f"{assessed.base_score} {assessed.base_severity}"),
                ("Base vector", assessed.base_vector),
                (
                    f"Contextual ({assessed.nomenclature})",
                    f"{assessed.score} {assessed.severity}",
                ),
                ("Contextual vector", assessed.vector),
                ("Source", cvss.source),
                ("Context fixture version (snapshot)", cvss.snapshot),
            ]
        ),
        _el("p", _SCORE_NOTE),
        _el("p", _el("strong", "Priority")),
        _table(
            [
                ("Band", assessed.band),
                ("Priority policy version", POLICY_VERSION),
                ("Unknown inputs", _joined(assessed.unknown_inputs)),
            ]
        ),
        _el("p", KEV_EPSS_NOTE),
        _el("p", "Reasons:"),
        _bullets(assessed.reasons),
    ]


def _score_blocks(model: ReportModel, finding: FindingView) -> list[_Markup]:
    """Scored fields are a result only if ``scored_assessment`` verifies them; a scored
    finding that does not verify shows none of its score, severity or priority."""
    assessed = scored_assessment(model, finding.id)
    if assessed is not None:
        return [_el("p", _el("strong", "CVSS v4")), *_scored_blocks(assessed, finding)]
    cvss, priority = finding.cvss, finding.priority
    if cvss.version != UNSCORED:
        return [
            _el("p", _el("strong", "CVSS v4")),
            _el("p", "CVSS and priority ", _SCORE_NOT_SHOWN, "."),
        ]
    return [
        _el("p", _el("strong", "CVSS v4")),
        _table(
            [
                ("Version", cvss.version),
                ("Score", "not scored" if cvss.score is None else cvss.score),
                ("Vector", cvss.vector or "none"),
                ("Source", cvss.source),
                ("Snapshot", cvss.snapshot),
            ]
        ),
        _el("p", _el("strong", "Priority")),
        _table(
            [
                ("Band", priority.band),
                ("Reasons", _joined(priority.reasons)),
                ("Priority policy version", priority.policy_version),
                ("Unknown inputs", _joined(priority.unknown_inputs)),
            ]
        ),
    ]


def _severity_shown(model: ReportModel, finding: FindingView) -> str:
    if finding.cvss.version != UNSCORED:
        assessed = scored_assessment(model, finding.id)
        return "not shown" if assessed is None else assessed.severity
    return "not assessed" if finding.severity is None else finding.severity


def _finding_block(model: ReportModel, finding: FindingView) -> list[_Markup]:
    return [
        _el("h3", "Finding: ", finding.title),
        _table(
            [
                ("Finding id", finding.id),
                ("Asset id", finding.asset_id),
                ("Status", _shown_status(model, finding)),
                ("Severity", _severity_shown(model, finding)),
                ("CWE", _or_unstated(finding.cwe)),
                ("Taxonomy", _joined(finding.taxonomy)),
                ("OWASP API", _or_unstated(finding.owasp_api)),
                (
                    "Source adapter",
                    f"{finding.source_adapter.name} " f"{finding.source_adapter.version}",
                ),
                ("First seen", finding.first_seen.isoformat()),
                ("Last seen", finding.last_seen.isoformat()),
            ]
        ),
        *_score_blocks(model, finding),
    ]


def _integrity_line(model: ReportModel) -> _Markup:
    word = _CHECK_WORDS[model.integrity.status]
    return _el("p", _el("strong", "Report-level ledger and row check: ", word))


def _integrity_block(model: ReportModel) -> list[_Markup]:
    """Independent of the listed rows, so it shows even when every row is gone."""
    check = model.integrity
    parts = [_integrity_line(model)]
    if check.incomplete_reasons:
        parts.append(_el("p", "Incomplete because: ", _joined(check.incomplete_reasons)))
    problems = _capped(check.problems, MAX_PROBLEMS)
    if problems:
        parts.append(_el("p", "MISMATCH between the ledger and the result rows:"))
        rows = [_el("tr", _el("th", "Problem"), _el("th", "Record id"))]
        rows += [
            _el("tr", _el("td", _PROBLEM_WORDS.get(p.code, p.code)), _el("td", p.record_id))
            for p in problems
        ]
        parts.append(_el("table", *rows))
    return parts


def _findings_section(model: ReportModel) -> list[_Markup]:
    findings = _capped(model.findings, MAX_FINDINGS)
    evidence = _capped(model.evidence, MAX_EVIDENCE)
    parts = _integrity_block(model)
    if not findings:
        parts.append(_el("p", "No findings."))
    for finding in findings:
        parts += _finding_block(model, finding)
        for item in evidence:
            if item.finding_id == finding.id:
                parts += _evidence_block(model, item)
        parts += _remediation_block(model, finding)
    listed = {finding.id for finding in findings}
    orphans = [item for item in evidence if item.finding_id not in listed]
    if orphans:
        parts.append(_el("h3", "Evidence not linked to a listed finding"))
        for item in orphans:
            parts += _evidence_block(model, item)
    return parts


def _scope_section(model: ReportModel) -> list[_Markup]:
    facts = model.engagement
    decisions = _capped(model.decisions, MAX_DECISIONS)
    rows = [_el("tr", *[_el("th", h) for h in ("Ledger sequence", "Decision", "Rule", "Reason")])]
    rows += [
        _el(
            "tr",
            *[
                _el("td", cell)
                for cell in (d.ledger_seq, "allow" if d.allowed else "deny", d.rule_id, d.reason)
            ],
        )
        for d in decisions
    ]
    return [
        _table(
            [
                ("Engagement id", facts.engagement_id),
                ("Organisation id", facts.org_id),
                ("Profile", facts.profile),
                ("Status", facts.status),
                ("Scope allow", _joined(facts.scope_allow)),
                ("Scope deny", _joined(facts.scope_deny)),
                ("Window not before", facts.window_not_before),
                ("Window not after", facts.window_not_after),
                ("Approver (self-attested)", facts.approver),
                ("Authorization statement SHA-256", facts.statement_sha256),
                ("Policy version", model.policy_version),
            ]
        ),
        _el("p", "Hosting verification: not performed in Step 1."),
        _el("h3", "Policy decisions"),
        _el("table", *rows),
    ]


def _limits_for(model: ReportModel) -> tuple[str, ...]:
    if model.exposed_result is not None:
        return _EXPOSED_LIMIT_ITEMS
    return _LIMITS_BY_KIND[model.target_kind]


def _ledger_section(model: ReportModel) -> list[_Markup]:
    verify = model.verify
    checkpoint = (
        "no checkpoint (not verified against one)"
        if verify.checkpoint_seq is None
        else verify.checkpoint_seq
    )
    return [
        _table(
            [
                ("Verification result", verify.result),
                ("Records", verify.records),
                (
                    "First bad sequence",
                    "none" if verify.first_bad_seq is None else verify.first_bad_seq,
                ),
                ("Checkpoint status", checkpoint),
            ]
        ),
        _el("h3", "Limits of this assessment"),
        _bullets(_limits_for(model)),
    ]


def _sql_summary(model: ReportModel) -> str:
    result = model.sql_result
    if result is None:
        return _SQL_NO_RESULT
    if result == "indicator":
        verified = any(_verified_sql(model, finding) for finding in model.findings)
        return _SQL_INDICATED if verified else _SQL_UNVERIFIED
    return f"not indicated (reason: {result}). This does not show that the application is safe."


def _exposed_ok(model: ReportModel) -> bool:
    return any(_verified_exposed(model, finding) for finding in model.findings)


def _exposed_summary(model: ReportModel) -> str:
    result = model.exposed_result
    if result is None:
        return _EXPOSED_NO_RESULT
    if result == "indicator":
        return _EXPOSED_INDICATED if _exposed_ok(model) else _EXPOSED_UNVERIFIED
    return f"not indicated (reason: {result}). This does not show that the application is safe."


def _exposed_lines(model: ReportModel) -> list[_Markup]:
    """The run of the exposed-files check: its own run, so no header or SQL line is shown."""
    parts = [
        _el("p", "Exposed-files check outcome: ", model.outcome),
        _el("p", _EXPOSED_LINE, _exposed_summary(model)),
    ]
    if model.exposed_paths and (model.exposed_result != "indicator" or _exposed_ok(model)):
        items = [f"{PATH_TEXT[name]}: {code}" for name, code in model.exposed_paths]
        parts.append(_bullets(items))
    parts.append(_el("p", _EXPOSED_LIMITS))
    return parts


def _outcome_lines(model: ReportModel) -> list[_Markup]:
    if model.exposed_result is not None:
        return _exposed_lines(model)
    if model.target_kind != "lab_app":
        return [_el("p", "Outcome: ", model.outcome)]
    return [
        _el("p", "Header check outcome: ", model.outcome),
        _el("p", _SQL_LINE, _sql_summary(model)),
    ]


def _directives(model: ReportModel) -> list[_Markup]:
    """Patch directives come from the priority band of a verified score only. They are not an
    attack-path result: the top-fix line above still says that is not implemented."""
    found = [
        (assessed.band, finding)
        for finding in _capped(model.findings, MAX_FINDINGS)
        if (assessed := scored_assessment(model, finding.id)) is not None
    ]
    return [
        _el("p", _el("strong", "Patch directive: "), directive(band), " Finding id: ", finding.id)
        for band, finding in sorted(found, key=lambda item: item[0])
    ]


def render_report(model: ReportModel) -> str:
    if model.label != LABEL:
        raise ValueError("report model does not carry the Step 1 label")
    if model.target_kind not in _LIMITS_BY_KIND:
        raise ValueError("report model has an unknown target kind")
    if model.sql_result is not None:
        known = model.sql_result == "indicator" or model.sql_result in _SQL_NOT_INDICATED
        if not known or model.target_kind != "lab_app":
            raise ValueError("report model has an unknown SQL check result")
    if model.exposed_result is not None or model.exposed_paths:
        paths_ok = all(
            name in PATH_NAMES and code in _EXPOSED_CODES for name, code in model.exposed_paths
        )
        if (
            model.exposed_result not in _EXPOSED_RESULTS
            or not paths_ok
            or len(model.exposed_paths) > len(PATH_NAMES)
            or model.target_kind != "lab_app"
            or model.sql_result is not None
        ):
            raise ValueError("report model has an unknown exposed-files result")
    sections: list[tuple[str, list[_Markup]]] = [
        (
            "1 Summary and top fixes",
            [
                *_outcome_lines(model),
                _integrity_line(model),
                _el("p", "Findings listed: ", len(model.findings)),
                _el("p", "Top fixes: ", _NOT_IMPLEMENTED),
                *_directives(model),
            ],
        ),
        (
            "2 Scope, authorization (self-attested), policy used and hosting-verification notes",
            _scope_section(model),
        ),
        (
            "3 Assets and lifecycle",
            [_Markup(render_assets_section(model.inventory))]
            if model.inventory is not None
            else [_el("p", _NOT_IMPLEMENTED, " There is no asset inventory or lifecycle.")],
        ),
        (
            "4 Findings (status, evidence, CVSS v4, priority with reasons and unknown inputs)",
            _findings_section(model),
        ),
        (
            "5 Attack paths and the recommended fix set (method stated)",
            [_el("p", _NOT_IMPLEMENTED, " No paths, fix set or method.")],
        ),
        (
            "6 Fix snippets and retest results",
            _no_snippets()
            if model.exposed_result is not None
            else _snippets_section(model.target_kind),
        ),
        ("7 Ledger verification result, checkpoint status and limitations", _ledger_section(model)),
    ]
    head = _el(
        "head",
        _el("meta", attrs=[("charset", "utf-8")]),
        _el(
            "meta",
            attrs=[("http-equiv", "Content-Security-Policy"), ("content", "default-src 'none'")],
        ),
        _el("title", LABEL),
    )
    body: list[_Markup] = [_el("h1", "VulnScope report"), _el("p", _el("strong", LABEL))]
    for heading, parts in sections:
        body.append(_el("h2", heading))
        body += parts
    document = "<!DOCTYPE html>\n" + _el("html", head, _el("body", *body), attrs=[("lang", "en")])
    if len(document.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError(_TOO_BIG)
    return document
