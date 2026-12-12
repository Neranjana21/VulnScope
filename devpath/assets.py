"""OFFLINE ASSET IMPORT (PS-08, ADR-0017/0018): development spike, not the security boundary.

``python -m devpath.assets --scope scope.json [--ct f.json] [--dns f.json] [--nmap f.xml]
[--ownership-fixture f.json] [--challenge TOKEN] [--out DIR]``

Reads operator-supplied FILES only and writes one HTML section. It has no target, host, URL
or port option, sends nothing, resolves nothing and imports no devpath transport or sender
code. The scope file is the engagement the labels are computed against (keys: engagement_id,
org_id, allow, deny, expected_ip_ranges); the standard profile is always used. Decisions are
recorded through the existing ``decide_and_record`` into an IN-MEMORY ledger that lives for
this run only, so ``decision_seq`` in the report refers to that run-local chain.

Output: fixed keys, counts and constants only, never file content or exception text.
Exit codes: 0 report written; 1 unexpected error; 2 usage error, refused configuration or a
refused import file (no report is left behind).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import stat
import sys
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import NoReturn

from vulnscope.adapters.common import ImportRejected, ImportResult, read_import_file
from vulnscope.adapters.ct_json import load_ct_json
from vulnscope.adapters.dns_json import load_dns_json
from vulnscope.adapters.nmap_xml import load_nmap_xml
from vulnscope.assets.inventory import build_inventory
from vulnscope.assets.ownership import OfflineTxtResolver, is_valid_challenge, new_challenge
from vulnscope.ledger.memory_backend import InMemoryChainBackend
from vulnscope.policy.clock import SystemClock
from vulnscope.policy.denylist import compute_policy_version
from vulnscope.policy.types import EngagementPolicyView
from vulnscope.report.assets_section import render_assets_document
from vulnscope.report.json_report import (
    SCHEMA_VERSION,
    build_assets_json,
    check_assets_json,
)

BANNER = (
    "OFFLINE ASSET IMPORT: nothing is sent, nothing is resolved; "
    "development spike, not the security boundary"
)
DEFAULT_OUT = ".reports/assets"  # git-ignored
REPORT_FILE = "assets.html"
JSON_FILE = "assets.json"  # ADR-0020: the same inventory as JSON, written with the HTML
LEDGER_NOTE = "an in-memory ledger that exists for this run only (not persisted)"
_SCOPE_KEYS = frozenset({"engagement_id", "org_id", "allow", "deny", "expected_ip_ranges"})


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # never echo argv back
        raise _UsageError

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        raise _UsageError


class _Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="python -m devpath.assets", description=BANNER, allow_abbrev=False)
    parser.add_argument("--scope", required=True, help="scope JSON file")
    parser.add_argument("--ct", action="append", default=[], help="CT log JSON export")
    parser.add_argument("--dns", action="append", default=[], help="DNS record JSON file")
    parser.add_argument("--nmap", action="append", default=[], help="Nmap XML file")
    parser.add_argument("--ownership-fixture", default=None, help="SIMULATED ownership TXT fixture")
    parser.add_argument("--challenge", default=None, help="SIMULATED challenge token")
    parser.add_argument("--out", default=DEFAULT_OUT, help="directory for the HTML section")
    return parser


def _say(**fields: object) -> None:
    print(" ".join(f"{key}={value}" for key, value in fields.items()))


def _string_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _Refused("scope_invalid")
    return tuple(value)


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _value in pairs]
    if len(set(keys)) != len(keys):
        raise _Refused("scope_invalid")
    return dict(pairs)


def _check_out_dir(out: Path) -> None:
    """Refuse a symlink anywhere in the --out path, or a non-directory, before any write."""
    probe = out.absolute()
    for part in (probe, *probe.parents):
        if part.is_symlink():
            raise _Refused("out_symlink")
    if probe.exists() and not probe.is_dir():
        raise _Refused("out_not_directory")


def create_file(out: Path, name: str, text: str) -> None:
    """Create-only ("x"): a file or symlink that appeared since is not written to. A partial
    file this call made is removed."""
    target = out / name
    with target.open("x", encoding="utf-8") as handle:
        try:
            handle.write(text)
        except BaseException:
            target.unlink(missing_ok=True)
            raise


def _check_target(path: Path) -> None:
    """A target is absent or a regular file. A symlink, directory or special file is refused."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise _Refused("out_report_not_regular")


def _replace_pair(out: Path, document: str, json_text: str) -> None:
    html_path, json_path = out / REPORT_FILE, out / JSON_FILE
    _check_target(html_path)
    _check_target(json_path)
    # Staged in a private folder inside --out (same filesystem, so each replace is atomic).
    stage = out / f".stage-{secrets.token_hex(8)}"
    stage.mkdir(mode=0o700)
    backup = stage / "old.html"
    kept = False  # the old HTML is parked under the backup name
    swapped = False  # the new HTML is in place
    try:
        create_file(stage, REPORT_FILE, document)
        create_file(stage, JSON_FILE, json_text)
        try:
            html_path.replace(backup)
            kept = True
        except FileNotFoundError:
            pass
        (stage / REPORT_FILE).replace(html_path)
        swapped = True
        (stage / JSON_FILE).replace(json_path)
    except BaseException:
        if swapped:
            html_path.unlink(missing_ok=True)  # ours, just placed: no mismatched pair
        if kept:
            backup.replace(html_path)
        raise
    finally:
        for leftover in stage.iterdir():
            leftover.unlink(missing_ok=True)
        stage.rmdir()


def _load_scope(path: str) -> EngagementPolicyView:
    try:
        data, _digest = read_import_file(path)
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (ImportRejected, ValueError, RecursionError) as exc:
        raise _Refused("scope_unreadable") from exc
    if not isinstance(document, dict) or not set(document) <= _SCOPE_KEYS:
        raise _Refused("scope_invalid")  # includes any "profile" key: imports never use lab
    engagement_id, org_id = document.get("engagement_id"), document.get("org_id")
    if not isinstance(engagement_id, str) or not isinstance(org_id, str):
        raise _Refused("scope_invalid")
    now = SystemClock().now()
    try:
        return EngagementPolicyView(
            engagement_id=engagement_id,
            org_id=org_id,
            profile="standard",
            status="active",
            scope_allow=_string_list(document.get("allow", [])),
            scope_deny=_string_list(document.get("deny", [])),
            expected_ip_ranges=_string_list(document.get("expected_ip_ranges", [])),
            rate_limit_rps=1000.0,
            window_not_before=now - timedelta(hours=1),
            window_not_after=now + timedelta(hours=1),
            policy_version=compute_policy_version(lab_enabled=False, lab_cidr=None),
        )
    except (ValueError, TypeError) as exc:
        raise _Refused("scope_invalid") from exc


def _imports(args: argparse.Namespace) -> list[ImportResult]:
    results: list[ImportResult] = []
    plan = (
        ("ct", args.ct, load_ct_json),
        ("dns", args.dns, load_dns_json),
        ("nmap", args.nmap, load_nmap_xml),
    )
    for kind, paths, loader in plan:
        for path in paths:
            try:
                results.append(loader(path))
            except ImportRejected as exc:
                raise _Refused(f"import_{kind}_{exc.code}") from exc
    return results


async def _run(args: argparse.Namespace, out: Path) -> int:
    view = _load_scope(args.scope)
    results = _imports(args)
    if not results:
        raise _Refused("no_import_files")
    txt_resolver: OfflineTxtResolver | None = None
    challenge: str | None = None
    if args.ownership_fixture is not None:
        challenge = args.challenge if args.challenge is not None else new_challenge()
        if not is_valid_challenge(challenge):
            raise _Refused("challenge_invalid")
        try:
            fixture = load_dns_json(args.ownership_fixture)
        except ImportRejected as exc:
            raise _Refused(f"ownership_fixture_{exc.code}") from exc
        txt_resolver = OfflineTxtResolver.from_results([fixture])
    elif args.challenge is not None:
        raise _Refused("challenge_without_fixture")
    try:
        inventory = await build_inventory(
            results,
            engagement=view,
            clock=SystemClock(),
            chain_backend=InMemoryChainBackend(),
            ledger_note=LEDGER_NOTE,
            ownership_challenge=challenge,
            txt_resolver=txt_resolver,
        )
    except ImportRejected as exc:  # a cap reached across files: same fixed refusal as one file
        raise _Refused(f"import_{exc.code}") from exc
    document = render_assets_document(inventory)
    json_text = build_assets_json(inventory)
    if check_assets_json(inventory, json_text):
        raise _Refused("report_json_check_failed")
    # Everything is validated and rendered: only now may anything on disk change.
    _check_out_dir(out)
    out.mkdir(parents=True, exist_ok=True)
    _check_out_dir(out)
    # An earlier pair is replaced as a pair or not at all (ADR-0020): both targets are checked
    # before anything changes, both new files are written under temporary names, and a failure
    # while swapping puts the old files back.
    _replace_pair(out, document, json_text)
    counts: dict[str, int] = {}
    for row in inventory.assets:
        counts[row.label] = counts.get(row.label, 0) + 1
    _say(
        sources=len(inventory.sources),
        assets=len(inventory.assets),
        decisions_recorded=len(inventory.assets),
        **{f"label_{name.replace('-', '_')}": n for name, n in sorted(counts.items())},
    )
    _say(report_written="true", report_file=REPORT_FILE)
    _say(json_file=JSON_FILE, schema_version=SCHEMA_VERSION)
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
