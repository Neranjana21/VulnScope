"""STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.

ADR-0014 command (``python -m devpath.step1b``). It takes no target, host or port: the
only target is the sealed ``JUICE_SHOP`` object, 127.0.0.1 on its fixed port. The port
cannot identify the application, so the operator attests what listens there. It starts
no server, container or other process. First one HEAD of ``/``, the same five-header
presence check and the same guarded path as ``devpath.step1``. Then, only if that check
completed, the SQL error check (ADR-0016): a control GET and, after a clean control, a
probe GET. Each request has its own recorded decision. Output follows that command's
rules: fixed keys, ids, counts, rule ids and constants only, never exception text and
nothing derived from a response body beyond the verdict.

An earlier ``report.html`` is never removed or replaced. ``--out`` is checked before anything
else: if it already holds ``report.html`` (a file, symlink or anything else), is or lies
below a symlink, is not a directory or cannot be created, the command refuses with exit 2,
``refused=<code>``, ``report_written=false`` and a note to choose a new ``--out``. The
report is created exclusively, never through a symlink. ADR-0020: report.json (the same
model as JSON) is written with it, both files or neither, under the same rules. Every failure prints
``report_written=false``; success prints ``report_written=true``.

Exit codes: 0 if both checks completed (issue or no issue) with the ledger and report
checks ok; 1 for anything else, including a failed connection or an unusable response
(no finding from that check); 2 for a usage error, a configuration refusal or an ``--out``
refusal.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from devpath import LABEL
from devpath.checks import HEADER_CHECK, SQL_CHECK
from devpath.engagement import ConfigRefused, require_task_database, seed_engagement
from devpath.runner import RunOutcome, collect_report, run_check, run_sql_check
from devpath.step1 import _checks_ok, _joined, _Parser, _rule, _say, _UsageError
from devpath.targets import JUICE_SHOP
from vulnscope.config import Settings
from vulnscope.db.session import get_async_engine
from vulnscope.ledger.postgres_backend import PostgresChainBackend
from vulnscope.policy.ratelimit import InMemoryRateLimitStore
from vulnscope.report.json_report import (
    SCHEMA_VERSION,
    build_report_json,
    check_report_dir,
    check_report_json,
)
from vulnscope.report.labels import status_label
from vulnscope.report.model import ReportModel
from vulnscope.report.render import render_report, scored_assessment, sql_indicator_verified
from vulnscope.validate.context import MAX_CONTEXT_BYTES, AssetContext, ContextError, parse_context
from vulnscope.validate.types import HEADER_NAMES

DEFAULT_OUT = ".reports/step1b"  # git-ignored
REPORT_FILE = "report.html"
JSON_FILE = "report.json"  # ADR-0020: the same model, rendered as JSON, in the same folder
# ADR-0015: a synthetic, offline context fixture. A constant of this code: there is no option.
CONTEXT_FIXTURE = Path(__file__).resolve().with_name("context_fixture.json")
_COMPLETED = ("issue", "no_issue")


def load_context(path: Path) -> AssetContext:
    """Fail closed with a fixed code, before anything is sent: a missing, unreadable,
    oversized, malformed or unknown-field fixture is refused and never defaulted."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CONTEXT_BYTES + 1)
    except FileNotFoundError:
        raise ConfigRefused("context_missing") from None
    except OSError:
        raise ConfigRefused("context_unreadable") from None
    try:
        return parse_context(raw)
    except ContextError as error:
        raise ConfigRefused(error.code) from None


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="python -m devpath.step1b", description=LABEL, allow_abbrev=False)
    parser.add_argument("--out", default=DEFAULT_OUT, help="directory for the HTML report")
    return parser


def _status(model: ReportModel, result: RunOutcome) -> str:
    status = next((f.status for f in model.findings if f.id == result.finding_id), "none")
    return status if status in ("none", "confirmed") else "unexpected"


def _sql_result(result: RunOutcome | None) -> str:
    """For the report: "indicator", "not_run" or the runner's fixed reason code."""
    if result is None:
        return "not_run"
    if result.outcome == "issue":
        return "indicator"
    return result.detail or "not_run"


def _say_sql(model: ReportModel, result: RunOutcome | None) -> None:
    found = result is not None and result.outcome == "issue"
    # The indicator is claimed only if the rows and the ledger passed the report's check.
    verified = found and sql_indicator_verified(model, result.finding_id if result else None)
    verdict = "error_based_sql_injection_indicator" if verified else "not_indicated"
    outcome = "not_run" if result is None else result.outcome
    reason = "none" if verified else _sql_result(result)
    status = "none" if result is None else _status(model, result)
    if found and not verified:
        verdict, outcome, reason = "not_verified", "not_verified", "report_check_failed"
    if status != "none":
        status = status_label(SQL_CHECK.adapter_name, status) if verified else "not_verified"
    _say(
        step="sql_error",
        result=verdict,
        outcome=outcome,
        reason=reason,
        finding_status=status,
        finding_id=(result and result.finding_id) or "none",
        decision_seq=_joined(() if result is None else result.decision_seqs),
    )
    _say(exploitation="not_tested", target_identity="not_verified")
    # A score is a result only if the report's own rule verifies it (ADR-0015).
    assessed = scored_assessment(model, result.finding_id) if result and found else None
    if assessed is not None:
        _say(
            step="score",
            nomenclature=assessed.nomenclature,
            base=assessed.base_score,
            contextual=assessed.score,
            severity=assessed.severity,
            priority=assessed.band,
            context_version=assessed.snapshot,
            basis="offline_fixture_judgment",
        )
    for item in model.evidence:
        if result is not None and item.finding_id == result.finding_id:
            _say(evidence_id=item.id, ledger_seq=item.ledger_seq)


def _lexists(path: Path) -> bool:
    return path.is_symlink() or path.exists()


def check_out(out: Path) -> None:
    """Refuse, with a fixed code and before anything is created, an ``--out`` that could
    replace, hide or redirect a report. Looks only; creates and removes nothing. Every
    component of the absolute path is checked without following links. A ``..`` component
    is refused as a symlink risk (a lexical collapse could hide one)."""
    if ".." in out.parts:
        raise ConfigRefused("out_symlink")
    path = out.absolute()
    for prefix in (*reversed(path.parents), path):
        if prefix.is_symlink():
            raise ConfigRefused("out_symlink")
    if _lexists(path):
        if not path.is_dir():
            raise ConfigRefused("out_not_directory")
        if _lexists(path / REPORT_FILE) or _lexists(path / JSON_FILE):
            raise ConfigRefused("out_report_exists")


def prepare_out(out: Path) -> None:
    """Create the directory (after every refusal that needs no write). No permission probe:
    an unwritable place is found by trying, and refused with a fixed code."""
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise ConfigRefused("out_not_creatable") from None


def create_file(out: Path, name: str, document: str) -> None:
    """The one write: create-only, so nothing that exists (or appeared since the check) is
    overwritten or written through. A partial file this call made is removed."""
    prepare_out(out)
    target = out / name
    try:
        handle = target.open("x", encoding="utf-8")
    except FileExistsError:
        raise ConfigRefused("out_report_exists") from None
    except OSError:
        raise ConfigRefused("out_not_creatable") from None
    try:
        with handle:
            handle.write(document)
    except BaseException:
        target.unlink(missing_ok=True)  # our own, just created, partial file
        raise


def _write_report(out: Path, document: str) -> None:
    create_file(out, REPORT_FILE, document)


def write_reports(out: Path, model: ReportModel) -> None:
    """Both files or neither. Everything is rendered and checked in memory first, so a model
    that cannot be rendered writes nothing. The HTML is created first: if it is refused, no
    JSON is written. If the JSON is refused, the HTML this call made is removed again (only
    that file: it is ours, just created). A final read-back check that fails removes both."""
    document = render_report(model)
    json_text = build_report_json(model)
    if check_report_json(model, json_text, document):
        raise ConfigRefused("report_json_check_failed")
    _write_report(out, document)
    try:
        create_file(out, JSON_FILE, json_text)
    except BaseException:
        (out / REPORT_FILE).unlink(missing_ok=True)
        raise
    if check_report_dir(out, model):
        (out / REPORT_FILE).unlink(missing_ok=True)
        (out / JSON_FILE).unlink(missing_ok=True)
        raise ConfigRefused("report_json_check_failed")


async def _run(out: Path, written: list[bool]) -> int:
    settings = Settings()
    url = require_task_database(settings)  # before any engine or socket
    context = load_context(CONTEXT_FIXTURE)  # also before any engine or socket
    prepare_out(out)  # likewise: an --out that cannot be created stops the run here
    engine = get_async_engine(url)  # SQL echo is off by default
    try:
        seeded = await seed_engagement(settings=settings, engine=engine, target=JUICE_SHOP)
        ids: dict[str, Any] = {
            "settings": settings,
            "engine": engine,
            "engagement_id": seeded.engagement_id,
            "org_id": seeded.org_id,
        }
        _say(step="seed", engagement_id=seeded.engagement_id)
        _say(target_identity="not_verified", lab_isolation="not_verified")

        limits = InMemoryRateLimitStore()  # one store, so the rate limit covers all three
        result = await run_check(stub=JUICE_SHOP, rate_limit_store=limits, **ids)
        sql: RunOutcome | None = None
        if result.outcome in _COMPLETED:  # otherwise nothing more is sent
            sql = await run_sql_check(
                stub=JUICE_SHOP, rate_limit_store=limits, context=context, **ids
            )
        model = await collect_report(
            outcome=result.outcome,
            target_kind="lab_app",
            sql_result=_sql_result(sql),
            context=context,
            **ids,
        )

        _say(
            step="lab_app",
            outcome=result.outcome,
            finding_status=status_label(HEADER_CHECK.adapter_name, _status(model, result)),
            finding_id=result.finding_id or "none",
            observation=result.detail or "none",
            decision_seq=_joined(result.decision_seqs),
            rule_id=_rule(model, result),
        )
        for item in model.evidence:
            if item.finding_id != result.finding_id:
                continue
            _say(evidence_id=item.id, ledger_seq=item.ledger_seq)
            # Print our own constants, never the stored text.
            lines = item.redacted_excerpt.split("\n")
            for name in HEADER_NAMES:
                verdict = next(
                    (v for v in ("absent", "present") if f"{name}: {v}" in lines), "mismatch"
                )
                _say(header=name, verdict=verdict)
        _say_sql(model, sql)

        _say(step="verify", result=model.verify.result, records=model.verify.records)
        chain = f"engagement:{seeded.engagement_id}"
        async for entry in PostgresChainBackend(engine).read(chain):
            _say(ledger="entry", seq=entry.seq, kind=entry.kind)
        checks_ok = _checks_ok(model)
        _say(evidence_checks_ok=str(checks_ok).lower(), checked=len(model.evidence_checks))
        _say(report_check=model.integrity.status, report_problems=len(model.integrity.problems))

        write_reports(out, model)
        written.append(True)
        _say(report_written="true", report_file=REPORT_FILE)
        _say(report_json=JSON_FILE, report_json_check="ok", schema_version=SCHEMA_VERSION)

        runs = (result, sql)
        completed = all(run is not None and run.outcome in _COMPLETED for run in runs)
        found = [run for run in runs if run is not None and run.outcome == "issue"]
        # Exactly the findings of this run, each confirmed, and nothing else.
        completed = completed and sorted(f.id for f in model.findings) == sorted(
            run.finding_id or "" for run in found
        )
        if found:
            completed = completed and checks_ok
            completed = completed and all(_status(model, run) == "confirmed" for run in found)
        ok = completed and model.verify.result == "ok" and model.integrity.status == "ok"
        return 0 if ok else 1
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except _UsageError:
        _say(usage_error="true")
        _say(report_written="false")
        return 2
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    print(LABEL)
    written: list[bool] = []
    try:
        out = Path(args.out)
        check_out(out)  # looks only: an earlier report is never touched
        code = asyncio.run(_run(out, written))
    except ConfigRefused as refusal:
        _say(refused=refusal.code)
        _say(report_written=str(bool(written)).lower())
        if refusal.code.startswith("out_"):
            _say(next="choose_a_new_out")
        return 2
    except BaseException as exc:  # noqa: B036 - class name only, whatever was raised
        _say(error=type(exc).__name__)
        _say(report_written=str(bool(written)).lower())
        return 1
    finally:
        logging.disable(previous)
    print(LABEL)
    return code


if __name__ == "__main__":
    sys.exit(main())
