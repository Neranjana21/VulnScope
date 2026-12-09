"""ADR-0016: report wording, remediation, fix snippet and limits for the SQL error check."""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any

import pytest
from test_report_render import HEADINGS, _integrity, _text, make_model

from vulnscope.models.schemas.finding import SourceAdapter
from vulnscope.report.model import ReportModel
from vulnscope.report.render import render_report

EXCERPT = (
    "control request status class: 2xx\n"
    "control signature: absent\n"
    "probe request status class: 5xx\n"
    "probe signature: present"
)
PHRASE = "error-based sql injection indicator"
NOT_SHOWN = "remediation not shown: evidence could not be verified"
REPRODUCE = "How to reproduce: GET /rest/products/search?q=')"
CANARY = "canary-9b2c4d"


def sql_model(excerpt: str = EXCERPT, **changes: Any) -> ReportModel:
    base = make_model()
    adapter = SourceAdapter(name="devpath.sql_error", version="1")
    finding = base.findings[0].model_copy(
        update={
            "title": "Error-based SQL injection indicator",
            "cwe": "CWE-89",
            "source_adapter": adapter,
        }
    )
    item = base.evidence[0].model_copy(
        update={
            "redacted_excerpt": excerpt,
            "content_sha256": hashlib.sha256(excerpt.encode()).hexdigest(),
            "adapter": adapter,
        }
    )
    values: dict[str, Any] = {
        "findings": (finding,),
        "evidence": (item,),
        "target_kind": "lab_app",
        "sql_result": "indicator",
    }
    values.update(changes)
    return dataclasses.replace(base, **values)


def section(document: str, index: int) -> str:
    text = _text(document)
    start = text.split(HEADINGS[index], 1)[1]
    return start.split(HEADINGS[index + 1], 1)[0] if index + 1 < len(HEADINGS) else start


def test_a_verified_indicator_is_worded_with_its_limits() -> None:
    document = render_report(sql_model())
    summary, findings = section(document, 0), section(document, 3)
    assert "SQL error check: error-based SQL injection indicator" in summary
    assert "CWE-89" in findings
    assert "Exploitation was not tested" in findings
    assert "cannot identify Juice Shop" in findings
    assert findings.count(REPRODUCE) == 1
    assert "control GET /rest/products/search?q=vsctl7f3a" in findings
    assert "127.0.0.1:3000" in findings
    assert "parameterised" in findings
    assert NOT_SHOWN not in findings
    assert "Absent header" not in findings
    assert "confirmed SQL injection" not in _text(document)


def test_the_sql_fix_snippet_is_static_and_parameterised() -> None:
    first = section(render_report(sql_model()), 5)
    second = section(render_report(sql_model(CANARY, findings=(), evidence=())), 5)
    assert first == second
    assert "LIKE ?" in first and "cursor.execute(" in first
    assert "generic starting point" in first and CANARY not in first


def test_the_own_stub_report_has_no_sql_material() -> None:
    text = _text(render_report(make_model()))
    for forbidden in ("SQL", "CWE-89", "/rest/products"):
        assert forbidden not in text


def _unverified() -> dict[str, ReportModel]:
    good = sql_model()
    item = good.evidence[0]
    finding = good.findings[0]
    other = SourceAdapter(name="devpath.unknown", version="1")
    header = SourceAdapter(name="devpath.security_headers", version="1")
    return {
        "mismatch": dataclasses.replace(
            good, integrity=_integrity(codes=("evidence_row_differs",))
        ),
        "incomplete": dataclasses.replace(good, integrity=_integrity(reasons=("ledger_empty",))),
        "runner-check-failed": dataclasses.replace(good, evidence_checks={item.id: False}),
        "no-evidence": dataclasses.replace(good, evidence=()),
        "other-excerpt": sql_model(EXCERPT.replace("present", "absent")),
        "extra-excerpt-line": sql_model(EXCERPT + "\n" + CANARY),
        "header-excerpt": sql_model("x-frame-options: absent"),
        "unknown-adapter": dataclasses.replace(
            good, findings=(finding.model_copy(update={"source_adapter": other}),)
        ),
        "header-adapter-sql-excerpt": dataclasses.replace(
            good, findings=(finding.model_copy(update={"source_adapter": header}),)
        ),
    }


UNVERIFIED = (
    "mismatch incomplete runner-check-failed no-evidence other-excerpt extra-excerpt-line "
    "header-excerpt unknown-adapter header-adapter-sql-excerpt"
).split()


@pytest.mark.parametrize("case", UNVERIFIED)
def test_unverified_sql_evidence_shows_no_remediation_and_no_claim(case: str) -> None:
    document = render_report(_unverified()[case])
    findings, summary = section(document, 3), section(document, 0)
    assert NOT_SHOWN in findings
    assert "How to reproduce" not in findings
    assert PHRASE not in summary.lower()
    assert "could not be verified" in summary


NOT_INDICATED = [
    "not_run",
    "probe_not_server_error",
    "probe_without_signature",
    "control_has_signature",
    "control_not_success",
    "signature_not_checked",
    "redirect_not_followed",
    "timeout",
    "connection_error",
    "protocol_error",
    "headers_too_large",
    "body_too_large",
    "body_length_unknown",
    "content_encoded",
    "revoked_before_send",
    "window_closed_before_send",
    "recheck_failed",
    "revoked_in_flight",
    "revoked_before_write",
    "window_closed_before_write",
    "REVOKED",
    "RATE",
    "OUT_OF_SCOPE",
]


@pytest.mark.parametrize("reason", NOT_INDICATED)
def test_every_other_result_is_not_indicated(reason: str) -> None:
    model = sql_model(findings=(), evidence=(), evidence_checks={}, sql_result=reason)
    document = render_report(model)
    assert f"SQL error check: not indicated (reason: {reason})" in section(document, 0)
    assert "does not show that the application is safe" in section(document, 0)
    assert PHRASE not in _text(document).lower()
    assert "How to reproduce" not in _text(document)


@pytest.mark.parametrize("reason", ["", "anything", CANARY, "safe", "no_issue"])
def test_a_reason_outside_the_closed_vocabulary_fails_closed(reason: str) -> None:
    with pytest.raises(ValueError):
        render_report(sql_model(sql_result=reason))


def test_no_result_is_stated_as_no_result() -> None:
    model = sql_model(findings=(), evidence=(), evidence_checks={}, sql_result=None)
    document = render_report(model)
    assert "SQL error check: no result recorded for this report" in section(document, 0)
    assert PHRASE not in _text(document).lower()


def test_an_indicator_result_without_a_finding_makes_no_claim() -> None:
    model = sql_model(findings=(), evidence=(), evidence_checks={})
    document = render_report(model)
    assert PHRASE not in _text(document).lower()
    assert "could not be verified" in section(document, 0)


@pytest.mark.parametrize(
    "phrase",
    [
        "development spike",
        "not the security boundary",
        "lab isolation not verified",
        "Port 3000 cannot identify Juice Shop",
        "two fixed GET requests",
        "one fixed raw input",
        "no other spelling",
        "cannot verify that whatever listens there is Juice Shop",
        "Exploitation was not tested",
        "64 KiB",
        "held in memory only and then dropped",
        "not securely erased",
        "Observed once by the owner on 2026-12-09 against Juice Shop 20.4.0-SNAPSHOT",
        "lone quote: 200 empty",
        "500 with the signature",
        "Other versions or apps may differ",
        "not run by VulnScope itself",
        "Cookies and server banners are not examined",
        "SEC-6",
        "GR-SEC-9",
    ],
)
def test_the_sql_limits_are_stated(phrase: str) -> None:
    document = render_report(sql_model(findings=(), evidence=(), sql_result="not_run"))
    limits = _text(document).split("Limits of this assessment", 1)[1]
    assert phrase in limits


def test_the_limits_no_longer_say_from_memory_or_unverified_route() -> None:
    document = render_report(sql_model(findings=(), evidence=(), sql_result="not_run"))
    limits = _text(document).split("Limits of this assessment", 1)[1]
    for stale in ("from memory", "come from memory", "unverified against a real application"):
        assert stale not in limits


def test_the_reproduce_label_is_html_escaped_in_the_raw_document() -> None:
    raw = render_report(sql_model())
    assert "q=&#x27;)" in raw
    assert "q=')" not in raw
    assert "%27" not in raw


def test_the_lab_limits_no_longer_claim_that_no_get_is_sent() -> None:
    text = _text(render_report(sql_model()))
    assert "%27" not in text
    for stale in (
        "GET requests and response bodies are not examined",
        "The only request is the header presence check",
    ):
        assert stale not in text


SQL_LABEL = "indicated (likely injectable, exploitation not tested)"


def _confirmed(model: ReportModel) -> ReportModel:
    findings = tuple(f.model_copy(update={"status": "confirmed"}) for f in model.findings)
    return dataclasses.replace(model, findings=findings)


def test_a_confirmed_sql_row_is_shown_as_indicated() -> None:
    document = render_report(_confirmed(sql_model()))
    assert f"Status {SQL_LABEL}" in " ".join(section(document, 3).split())
    assert "confirmed" not in section(document, 0) + section(document, 3)


@pytest.mark.parametrize("case", UNVERIFIED)
def test_unverified_sql_rows_are_never_called_confirmed(case: str) -> None:
    document = render_report(_confirmed(_unverified()[case]))
    findings = " ".join(section(document, 3).split())
    assert "Status not verified" in findings
    assert "confirmed" not in findings and SQL_LABEL not in findings


@pytest.mark.parametrize("integrity", ["ok", "mismatch"])
def test_the_problem_table_does_not_call_a_finding_confirmed(integrity: str) -> None:
    check = _integrity(codes=("confirmed_without_evidence",) if integrity == "mismatch" else ())
    document = render_report(dataclasses.replace(_confirmed(sql_model()), integrity=check))
    assert "confirmed" not in section(document, 3)


def test_a_header_finding_keeps_its_wording() -> None:
    header = SourceAdapter(name="devpath.security_headers", version="1")
    base = make_model()
    finding = base.findings[0].model_copy(
        update={"status": "confirmed", "source_adapter": header}
    )
    item = base.evidence[0].model_copy(update={"adapter": header})
    model = dataclasses.replace(base, findings=(finding,), evidence=(item,))
    assert "Status confirmed" in " ".join(section(render_report(model), 3).split())


def test_the_label_is_chosen_in_one_place_by_adapter_name() -> None:
    from vulnscope.report.labels import status_label

    assert status_label("devpath.sql_error", "confirmed") == SQL_LABEL
    assert status_label("devpath.security_headers", "confirmed") == "confirmed"
    for unknown in (None, "", "devpath.unknown", "DEVPATH.SQL_ERROR"):
        assert status_label(unknown, "confirmed") == "not verified"
    assert status_label("devpath.sql_error", "candidate") == "candidate"
