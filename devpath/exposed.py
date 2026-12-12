"""STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.

ADR-0019 command (``python -m devpath.exposed``): the exposed-files and listing indicator as
its OWN run. It takes no target, host, port or path: the only target is the sealed
``JUICE_SHOP`` object, 127.0.0.1 on its fixed port. The port cannot identify the application,
so the operator attests what listens there. It starts no server, container or other process.

Why a separate command: the policy burst is 5 requests per run (the rate-limit store resets
per run, BL-S1-F4). This run sends four HEAD requests (an unknown path, then /.git/HEAD,
/.env and /ftp/) with its own store; run after the three requests of ``devpath.step1b`` in one
store, the sixth would be refused. ``devpath.step1b`` never calls this check.

Only headers are requested: the contents of a file or listing are never retrieved. The
check reports a path that responds distinctly from an unknown path; it never says "confirmed".
Output follows the rules of ``devpath.step1b``: fixed keys, ids, counts, rule ids and
constants only, never exception text and nothing derived from a response.

``--out`` is checked exactly as in ``devpath.step1b``: an earlier report is never removed or
replaced. Exit codes: 0 if the check completed (issue or no issue) with the ledger and report
checks ok; 1 for anything else, including a failed connection or an unusable response; 2 for
a usage error, a configuration refusal or an ``--out`` refusal.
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
from devpath.checks import EXPOSED_CHECK
from devpath.engagement import ConfigRefused, require_task_database, seed_engagement
from devpath.runner import RunOutcome, collect_report, run_exposed_check
from devpath.step1 import _checks_ok, _joined, _Parser, _say, _UsageError
from devpath.step1b import JSON_FILE, check_out, prepare_out, write_reports
from devpath.targets import JUICE_SHOP
from vulnscope.config import Settings
from vulnscope.db.session import get_async_engine
from vulnscope.ledger.postgres_backend import PostgresChainBackend
from vulnscope.policy.ratelimit import InMemoryRateLimitStore
from vulnscope.report.json_report import SCHEMA_VERSION
from vulnscope.report.labels import status_label
from vulnscope.report.model import ReportModel
from vulnscope.report.render import exposed_indicator_verified

DEFAULT_OUT = ".reports/exposed"  # git-ignored; its own folder, never step1b's
_COMPLETED = ("issue", "no_issue")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="python -m devpath.exposed", description=LABEL, allow_abbrev=False)
    parser.add_argument("--out", default=DEFAULT_OUT, help="directory for the HTML report")
    return parser


def _status(model: ReportModel, result: RunOutcome) -> str:
    status = next((f.status for f in model.findings if f.id == result.finding_id), "none")
    return status if status in ("none", "confirmed") else "unexpected"


def _result(result: RunOutcome) -> str:
    """For the report: "indicator" or the runner's fixed reason code."""
    return "indicator" if result.outcome == "issue" else (result.detail or "not_run")


def _say_result(model: ReportModel, result: RunOutcome) -> bool:
    """Prints the verdict; True if an indicator was claimed (only if the report check passed)."""
    found = result.outcome == "issue"
    verified = found and exposed_indicator_verified(model, result.finding_id)
    verdict = "exposed_path_indicator" if verified else "not_indicated"
    outcome: str = result.outcome
    reason = "none" if verified else _result(result)
    if found and not verified:
        verdict, outcome, reason = "not_verified", "not_verified", "report_check_failed"
    status = _status(model, result)
    if status != "none":
        status = status_label(EXPOSED_CHECK.adapter_name, status) if verified else "not_verified"
    _say(
        step="exposed_files",
        result=verdict,
        outcome=outcome,
        reason=reason,
        finding_status=status,
        finding_id=result.finding_id or "none",
        decision_seq=_joined(result.decision_seqs),
    )
    _say(contents="not_retrieved", target_identity="not_verified")
    if verified or not found:  # an unverified indicator claims nothing, not even per path
        for name, code in result.paths:  # our own constants, never anything from a response
            _say(path=name, code=code)
    for item in model.evidence:
        if item.finding_id == result.finding_id:
            _say(evidence_id=item.id, ledger_seq=item.ledger_seq)
    return verified


async def _run(out: Path, written: list[bool]) -> int:
    settings = Settings()
    url = require_task_database(settings)  # before any engine or socket
    prepare_out(out)  # an --out that cannot be created stops the run here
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

        limits = InMemoryRateLimitStore()  # this run's own store (ADR-0019)
        result = await run_exposed_check(stub=JUICE_SHOP, rate_limit_store=limits, **ids)
        model = await collect_report(
            outcome=result.outcome,
            target_kind="lab_app",
            exposed_result=_result(result),
            exposed_paths=result.paths,
            **ids,
        )
        verified = _say_result(model, result)

        _say(step="verify", result=model.verify.result, records=model.verify.records)
        chain = f"engagement:{seeded.engagement_id}"
        async for entry in PostgresChainBackend(engine).read(chain):
            _say(ledger="entry", seq=entry.seq, kind=entry.kind)
        checks_ok = _checks_ok(model)
        _say(evidence_checks_ok=str(checks_ok).lower(), checked=len(model.evidence_checks))
        _say(report_check=model.integrity.status, report_problems=len(model.integrity.problems))

        write_reports(out, model)
        written.append(True)
        _say(report_written="true", report_file="report.html")
        _say(report_json=JSON_FILE, report_json_check="ok", schema_version=SCHEMA_VERSION)

        found = result.outcome == "issue"
        # Exactly the finding of this run, confirmed, verified, and nothing else.
        completed = result.outcome in _COMPLETED and sorted(f.id for f in model.findings) == (
            [result.finding_id or ""] if found else []
        )
        if found:
            completed = completed and checks_ok and verified
            completed = completed and _status(model, result) == "confirmed"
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
