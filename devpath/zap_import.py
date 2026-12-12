"""OFFLINE ZAP JSON IMPORT (PS-08 slice 4, ADR-0021): development spike, not the security boundary.

``python -m devpath.zap_import --scope scope.json --zap FILE [--out DIR]``

Parser tested on synthetic fixtures; not verified against a real ZAP file; every structural
assumption is from memory, unverified.

Reads ONE operator-supplied ZAP JSON report and a scope file and writes ``zap_import.html`` and
``zap_import.json``. It has no target, host, URL or port option, sends nothing, resolves nothing
and imports no devpath transport or sender code. Each distinct host in the report gets one
recorded policy decision through the existing ``build_inventory`` (in-memory ledger for this run
only); a label is not an ALLOW and imported hosts never widen scope. The alerts are shown as a
tiny allowlisted summary, labelled as imported and unscored.

The pair is create-only: if either file already exists nothing is written, nothing is replaced,
and both files are created or neither. After writing, both are read back from disk and checked.
Output: fixed keys, counts and constants only, never file content or exception text.
Exit codes: 0 report written; 1 unexpected error; 2 usage error, refused configuration or a
refused import file (no report is left behind).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from devpath.assets import (
    LEDGER_NOTE,
    _check_out_dir,
    _load_scope,
    _Parser,
    _Refused,
    _say,
    _UsageError,
    create_file,
)
from vulnscope.adapters.common import ImportRejected, read_import_file
from vulnscope.adapters.zap_json import ZAP_ADAPTER, ZapImportResult, load_zap_json
from vulnscope.assets.inventory import build_inventory
from vulnscope.assets.model import AssetRow, Inventory
from vulnscope.ledger.memory_backend import InMemoryChainBackend
from vulnscope.policy.clock import SystemClock
from vulnscope.report.zap_report import (
    ZAP_SCHEMA_VERSION,
    build_zap_json,
    check_zap_json,
    render_zap_document,
)

BANNER = (
    "OFFLINE ZAP IMPORT: nothing is sent, nothing is resolved; "
    "development spike, not the security boundary"
)
DEFAULT_OUT = ".reports/zap_import"  # git-ignored
REPORT_FILE = "zap_import.html"
JSON_FILE = "zap_import.json"


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="python -m devpath.zap_import", description=BANNER, allow_abbrev=False)
    parser.add_argument("--scope", required=True, help="scope JSON file")
    parser.add_argument("--zap", required=True, help="ZAP JSON report file")
    parser.add_argument("--out", default=DEFAULT_OUT, help="directory for the two output files")
    return parser


def finalize_inventory(inventory: Inventory) -> Inventory:
    """Fix provenance to ``imported`` for rows that only this adapter named (BL-ZAP-1).

    ``provenance()`` knows three import adapters and returns ``detected`` for any other name.
    The shared table is not edited by this slice, so the rows are corrected here, and only for
    rows whose sole adapter is the ZAP import. Anything else is refused."""
    fixed: list[AssetRow] = []
    for row in inventory.assets:
        if row.adapters != (ZAP_ADAPTER,):
            raise ValueError("a ZAP inventory holds ZAP rows only")
        fixed.append(replace(row, provenance="imported"))
    return replace(inventory, assets=tuple(fixed))


def _read_back(path: Path) -> str:
    """The file as it is on disk now. The shared reader refuses a symlink, a non-regular file
    and anything over its cap, and reads through the open descriptor (``O_NOFOLLOW``)."""
    try:
        data, _digest = read_import_file(path)
        return data.decode("utf-8")
    except (ImportRejected, UnicodeDecodeError) as exc:
        raise _Refused("report_json_check_failed") from exc


def _exists(path: Path) -> bool:
    """True for anything at the path, a dangling symlink included."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _write_pair(
    out: Path, document: str, json_text: str, result: ZapImportResult, inv: Inventory
) -> None:
    """Create both files or neither. Existing files (even a symlink) are never touched."""
    html_path, json_path = out / REPORT_FILE, out / JSON_FILE
    for path in (html_path, json_path):
        if _exists(path):
            raise _Refused("out_report_exists")
    made: list[Path] = []
    try:
        try:
            create_file(out, REPORT_FILE, document)
            made.append(html_path)
            create_file(out, JSON_FILE, json_text)
            made.append(json_path)
        except FileExistsError as exc:
            raise _Refused("out_report_exists") from exc
        on_disk_html = _read_back(html_path)
        on_disk_json = _read_back(json_path)
        if check_zap_json(inv, result.alerts, on_disk_json, on_disk_html):
            raise _Refused("report_json_check_failed")
    except BaseException:
        for path in made:
            path.unlink(missing_ok=True)
        raise


async def _run(args: argparse.Namespace, out: Path) -> int:
    view = _load_scope(args.scope)
    try:
        result = load_zap_json(args.zap)
    except ImportRejected as exc:
        raise _Refused(f"import_zap_{exc.code}") from exc
    if not result.alerts:
        raise _Refused("zap_no_alerts")
    try:
        built = await build_inventory(
            [result],
            engagement=view,
            clock=SystemClock(),
            chain_backend=InMemoryChainBackend(),
            ledger_note=LEDGER_NOTE,
        )
    except ImportRejected as exc:
        raise _Refused(f"import_{exc.code}") from exc
    inventory = finalize_inventory(built)
    try:
        document = render_zap_document(inventory, result.alerts)
        json_text = build_zap_json(inventory, result.alerts)
    except ValueError as exc:
        raise _Refused("report_too_large") from exc
    if check_zap_json(inventory, result.alerts, json_text, document):
        raise _Refused("report_json_check_failed")
    # Everything is validated and rendered: only now may anything on disk change.
    _check_out_dir(out)
    out.mkdir(parents=True, exist_ok=True)
    _check_out_dir(out)
    _write_pair(out, document, json_text, result, inventory)
    counts: dict[str, int] = {}
    for row in inventory.assets:
        counts[row.label] = counts.get(row.label, 0) + 1
    _say(
        sources=len(inventory.sources),
        alerts=len(result.alerts),
        hosts=len(inventory.assets),
        decisions_recorded=len(inventory.assets),
        **{f"label_{name.replace('-', '_')}": n for name, n in sorted(counts.items())},
    )
    _say(report_written="true", report_file=REPORT_FILE)
    _say(json_file=JSON_FILE, schema_version=ZAP_SCHEMA_VERSION)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except _UsageError:
        _say(usage_error="true", report_written="false")
        return 2
    print(BANNER)
    out = Path(args.out)
    try:
        _check_out_dir(out)
        code = asyncio.run(_run(args, out))
    except _Refused as refusal:
        _say(refused=refusal.code, report_written="false")
        return 2
    except BaseException as exc:  # noqa: B036 - class name only, whatever was raised
        _say(error=type(exc).__name__, report_written="false")
        return 1
    print(BANNER)
    return code


if __name__ == "__main__":
    sys.exit(main())
