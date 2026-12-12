"""ADR-0019: report wording, label, remediation and limits for the exposed-files indicator."""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any

import pytest
from test_report_render import HEADINGS, _integrity, _text, make_model

from vulnscope.models.schemas.finding import SourceAdapter
from vulnscope.report import labels
from vulnscope.report.model import ReportModel
from vulnscope.report.render import exposed_indicator_verified, render_report

EXCERPT = "/.git/HEAD: not_found\n/.env: indicated\n/ftp/: not_found"
PATHS = (("git_head", "not_found"), ("env", "indicated"), ("ftp", "not_found"))
LABEL = "indicated (path responds distinctly; contents not retrieved)"
NOT_SHOWN = "remediation not shown: evidence could not be verified"
CANARY = "canary-9b2c4d"
ADAPTER = SourceAdapter(name="devpath.exposed_files", version="1")


def exposed_model(excerpt: str = EXCERPT, **changes: Any) -> ReportModel:
    base = make_model()
    finding = base.findings[0].model_copy(
        update={
            "title": "Exposed files and listing indicator",
            "cwe": "CWE-538",
            "status": "confirmed",
            "source_adapter": ADAPTER,
        }
    )
    item = base.evidence[0].model_copy(
        update={
            "redacted_excerpt": excerpt,
            "content_sha256": hashlib.sha256(excerpt.encode()).hexdigest(),
            "adapter": ADAPTER,
        }
    )
    values: dict[str, Any] = {
        "findings": (finding,),
        "evidence": (item,),
        "target_kind": "lab_app",
        "exposed_result": "indicator",
        "exposed_paths": PATHS,
    }
    values.update(changes)
    return dataclasses.replace(base, **values)


def section(document: str, index: int) -> str:
    text = _text(document)
    start = text.split(HEADINGS[index], 1)[1]
    return start.split(HEADINGS[index + 1], 1)[0] if index + 1 < len(HEADINGS) else start


# --- the label (display only, by adapter name) ---


def test_the_label_is_chosen_by_adapter_name_and_is_never_confirmed() -> None:
    assert labels.status_label("devpath.exposed_files", "confirmed") == LABEL
    assert labels.status_label("devpath.exposed_files", "confirmed") != "confirmed"
    assert labels.status_label("devpath.security_headers", "confirmed") == "confirmed"
    assert labels.status_label("devpath.sql_error", "confirmed").startswith("indicated (likely")
    assert labels.status_label(None, "confirmed") == "not verified"
    assert labels.status_label("devpath.exposed_files", "candidate") == "candidate"


def test_a_verified_indicator_shows_the_label_and_no_confirmed() -> None:
    document = render_report(exposed_model())
    findings = section(document, 3)
    assert LABEL in findings
    assert "confirmed" not in _text(document).lower().replace("not confirmed", "")
    assert exposed_indicator_verified(exposed_model(), exposed_model().findings[0].id)


def test_the_summary_lists_per_path_codes_only_and_states_the_limits() -> None:
    document = render_report(exposed_model())
    summary = section(document, 0)
    for line in ("/.git/HEAD: not_found", "/.env: indicated", "/ftp/: not_found"):
        assert line in summary
    assert "Exposed files and listing indicator:" in summary
    assert "contents were not retrieved" in summary
    for phrase in (
        "Listing and file indicator only",
        "not a complete exposed-file scan",
        "cannot identify Juice Shop",
        "Lab isolation is not verified",
        "SEC-6 and GR-SEC-9 are open",
        "Four HEAD requests",
    ):
        assert phrase in summary
    assert "Header check outcome" not in summary and "SQL error check" not in summary


def test_the_remediation_is_static_and_says_the_operator_checks_by_hand() -> None:
    findings = section(render_report(exposed_model()), 3)
    assert "Remove or block dotfiles" in findings and "disable directory listing" in findings
    assert "operator checks by hand" in findings and "rotates any secret" in findings
    assert NOT_SHOWN not in findings
    first = section(render_report(exposed_model()), 3)
    second = section(render_report(exposed_model(EXCERPT.replace("not_found", "access_denied"))), 3)
    assert first.count("Remove or block") == second.count("Remove or block") == 1


def test_an_exposed_report_has_no_sql_snippet() -> None:
    snippets = section(render_report(exposed_model()), 5)
    assert "cursor.execute" not in snippets and "LIKE ?" not in snippets


def test_a_not_indicated_run_says_so_without_claiming_safety() -> None:
    model = exposed_model(
        findings=(),
        evidence=(),
        outcome="inconclusive",
        exposed_result="indistinguishable_from_fallback",
        exposed_paths=(
            ("git_head", "same_as_fallback"),
            ("env", "same_as_fallback"),
            ("ftp", "indistinguishable_from_fallback"),
        ),
    )
    summary = section(render_report(model), 0)
    assert "not indicated (reason: indistinguishable_from_fallback)" in summary
    assert "does not show that the application is safe" in summary
    assert LABEL not in _text(render_report(model))


@pytest.mark.parametrize("result", ["timeout", "headers_ambiguous", "control_unusable", "RATE"])
def test_sender_and_runner_codes_are_known_results(result: str) -> None:
    model = exposed_model(
        findings=(), evidence=(), outcome="inconclusive", exposed_result=result, exposed_paths=()
    )
    assert f"not indicated (reason: {result})" in section(render_report(model), 0)


def _unverified() -> dict[str, ReportModel]:
    good = exposed_model()
    item = good.evidence[0]
    finding = good.findings[0]
    other = SourceAdapter(name="devpath.unknown", version="1")
    sql = SourceAdapter(name="devpath.sql_error", version="1")
    return {
        "mismatch": dataclasses.replace(
            good, integrity=_integrity(codes=("evidence_row_differs",))
        ),
        "incomplete": dataclasses.replace(good, integrity=_integrity(reasons=("ledger_empty",))),
        "runner-check-failed": dataclasses.replace(good, evidence_checks={item.id: False}),
        "no-evidence": dataclasses.replace(good, evidence=()),
        "no-indicator-excerpt": exposed_model(EXCERPT.replace("indicated", "not_found")),
        "extra-line": exposed_model(EXCERPT + "\n" + CANARY),
        "forged-word": exposed_model(EXCERPT.replace("indicated", "confirmed")),
        "header-excerpt": exposed_model("x-frame-options: absent"),
        "unknown-adapter": dataclasses.replace(
            good, findings=(finding.model_copy(update={"source_adapter": other}),)
        ),
        "evidence-adapter-differs": dataclasses.replace(
            good, evidence=(item.model_copy(update={"adapter": sql}),)
        ),
    }


@pytest.mark.parametrize("name", sorted(_unverified()))
def test_an_unverified_finding_gets_neither_label_nor_claim_nor_remediation(name: str) -> None:
    model = _unverified()[name]
    document = render_report(model)
    text = _text(document)
    assert LABEL not in text
    assert "remediation not shown" in text or not model.evidence
    assert "Remove or block dotfiles" not in text
    assert "contents were not retrieved, so it is not shown" not in text
    assert not any(exposed_indicator_verified(model, f.id) for f in model.findings)


@pytest.mark.parametrize(
    "changes",
    [
        {"exposed_result": "made_up"},
        {"exposed_result": "<script>"},
        {"exposed_paths": (("other", "indicated"),)},
        {"exposed_paths": (("env", "made_up"),)},
        {"exposed_paths": PATHS + PATHS},
        {"sql_result": "indicator"},
        {"target_kind": "own_stub"},
    ],
)
def test_a_model_outside_the_closed_sets_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        render_report(exposed_model(**changes))


def test_hostile_text_in_the_excerpt_is_never_rendered_as_a_result() -> None:
    model = exposed_model(EXCERPT + "\n<b>" + CANARY + "</b>")
    document = render_report(model)
    assert "<b>" + CANARY not in document
    assert LABEL not in _text(document)


def test_the_exposed_report_limits_state_head_requests_not_two_gets() -> None:
    for model in (exposed_model(), _unverified()["mismatch"]):
        text = _text(render_report(model))
        assert "two fixed GET" not in text
        assert "two fixed GETs" not in text
        assert "four fixed HEAD requests" in text
        assert "no body is read" in text


def test_the_sql_and_header_reports_keep_their_limits_wording() -> None:
    base = make_model()
    lab = dataclasses.replace(base, target_kind="lab_app")
    assert "two fixed GET requests" in _text(render_report(lab))


def test_a_new_closed_reason_is_a_known_result_and_path_code() -> None:
    model = exposed_model(
        findings=(),
        evidence=(),
        outcome="inconclusive",
        exposed_result="media_type_unrecognised",
        exposed_paths=(
            ("git_head", "media_type_unrecognised"),
            ("env", "not_found"),
            ("ftp", "not_found"),
        ),
    )
    summary = section(render_report(model), 0)
    assert "not indicated (reason: media_type_unrecognised)" in summary
    assert "/.git/HEAD: media_type_unrecognised" in summary


@pytest.mark.parametrize("name", sorted(_unverified()))
def test_an_unverified_run_prints_no_per_path_indicated_line(name: str) -> None:
    model = _unverified()[name]
    if model.exposed_result != "indicator":
        pytest.skip("not an indicator run")
    summary = section(render_report(model), 0)
    assert "/.env: indicated" not in summary
    assert "indicated" not in summary.replace("not indicated", "")
    assert "nothing is claimed" in summary


def test_a_tampered_excerpt_prints_no_indicated_path_line() -> None:
    summary = section(render_report(exposed_model(EXCERPT + "\nx")), 0)
    assert "/.env: indicated" not in summary and "nothing is claimed" in summary
