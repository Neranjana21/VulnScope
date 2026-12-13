# ADR-0021: Offline OWASP ZAP JSON import as a separate document
Status: accepted (owner task PS-08 slice 4). A development spike only, not the security boundary.

This is not a Slice 1 result and not a Slice 1 pre-gate pass.

**Honesty statement: parser tested on synthetic fixtures; not verified against a real ZAP file; every structural assumption is from memory, unverified.**

## Context
Operators may hold an OWASP ZAP "traditional JSON" report. VulnScope must not run ZAP or contact any host to use it (no gateway exists yet). This slice reads one such file, labels every host it names through the existing scope decision, and shows a tiny summary of the alerts. It builds on ADR-0017 (offline imports, labels) and ADR-0020 (JSON report).

## Decision
- **Adapter** `import.zap_json` (`src/vulnscope/adapters/zap_json.py`), standard library only: no socket, resolver, subprocess or parsing dependency. It reads one regular file (2 MiB, no symlink), strictly: UTF-8 without BOM, duplicate keys refused in every object (kept or ignored), NaN and Infinity refused, own JSON depth limit 8.
- **Separate document.** `report/zap_report.py` writes `zap_import.html` and `zap_import.json` with their own `schema_version` (1) and `kind` (`zap_import`). The existing report and assets JSON schema (`SCHEMA_VERSION`) is unchanged. Alerts never enter `Inventory`, findings, evidence or the existing report or assets JSON.
- **What is kept per alert, and nothing else:** a sanitised alert name (printable ASCII, 120 characters, otherwise "ZAP plugin <id>"), `pluginid`, `riskcode` and `confidence` (ZAP's own ratings, labelled as ZAP's), `cweid`, `wascid`, the host, and the instance COUNT per host. **URI paths are dropped entirely:** only the authority host of each instance URI is kept (no scheme, port, path, query, fragment or userinfo), and it must agree with the site's own host. Attack strings, evidence, request and response data, parameters, descriptions and every other key are dropped unread.
- **Closed vocabulary.** Risk: 0 Informational, 1 Low, 2 Medium, 3 High, shown as "ZAP's rating (not assessed by VulnScope)". Confidence: 0 "false positive (per ZAP)", 1 Low, 2 Medium, 3 High, 4 "set by a ZAP user". Informational alerts are shown. The reserved word for a proven result is never emitted by any code path; the document check scans for it and a name that would contain it is replaced by the placeholder. No CVSS or score is computed for an alert.
- **Scope labels.** Each distinct host goes through the existing `decide_and_record` via the unchanged `build_inventory` (ADR-0017): action kind `dns` (no new ledger kind or field), adapter `import.zap_json|job=imp-<24 hex of the file hash>`. A label is a read of a recorded decision, never an ALLOW; imported hosts never widen scope; the standard profile only (lab refused). A name in scope has no address in a ZAP file, so the file-fed resolver cannot answer and it is labelled `unknown` (rule RESOLUTION_FAILED), not `in-scope`. An IP-literal host inside the allow range is labelled `in-scope`.
- **Provenance** is always `imported`. The shared `provenance()` table does not list this adapter and returns `detected` for it, so `devpath.zap_import` corrects the rows with a local post-process and the document builder fails closed unless every row is `imported` and its only adapter is `import.zap_json` (BL-ZAP-1 below).
- **Caps (breach refuses the whole file with a fixed code; nothing is truncated):** file 2 MiB, depth 8, 50 000 nodes, 64 keys per object, 50 sites, 500 alerts, 5 000 instances (counted before any other check, dropped alerts included), 500 distinct hosts. Display: at most 25 hosts listed per alert with "+N more hosts" and the full instance count shown. Because every instance host must equal its site's host and there are at most 50 sites, the 500-host cap cannot be reached by a real file; it is kept as a second wall and tested with a lowered limit.
- **Command** `python -m devpath.zap_import --scope scope.json --zap FILE [--out DIR]`: no host, URL or port option. Create-only and never replaces: if either output exists (even a dangling symlink) nothing is written. Both files or neither (a partial pair this call made is removed). Both are read back from disk (no symlink) and run through `check_zap_json`; any failure removes what this call made and prints `report_written=false`. Output is fixed keys and counts only.

## Assumptions about the ZAP layout (all UNVERIFIED, from memory, no real file was ever read)
| # | Assumption (each row: from memory, unverified) | Failure mode |
|---|---|---|
| A-1 | Top level is an object with a `site` list (1 to 50 entries); other top-level keys are ignored (from memory, unverified) | `wrong_shape` refusal |
| A-2 | `site[].@host` is the site's host; instance URIs must match it (from memory, unverified) | instances dropped (`site_mismatch`) |
| A-3 | `site[].alerts[]` is a list of objects (from memory, unverified) | counted drop |
| A-4 | The alert name is under `alert`, falling back to `name` (from memory, unverified) | placeholder name |
| A-5 | `pluginid` is a string or int of up to 9 digits (from memory, unverified) | alert dropped |
| A-6 | `riskcode` is 0 to 3 (string or int) (from memory, unverified) | alert dropped |
| A-7 | `confidence` is 0 to 4 (from memory, unverified) | shown "unknown" |
| A-8 | `cweid` and `wascid` are digits; 0, -1 or absent mean none (from memory, unverified) | shown "none" |
| A-9 | Each alert has an `instances` list whose items have a `uri` (from memory, unverified) | alert dropped (`no_instances`) |
| A-10 | An alert-level `count` is ignored; our own count of valid instances is used (from memory, unverified) | n/a |
| A-11 | An alert with no valid instance is dropped; no host is guessed from the site block (from memory, unverified) | alert dropped |
| A-12 | Identical alerts (plugin, name, ratings, CWE, WASC) on several sites merge into one with per-host counts (from memory, unverified) | n/a |

If a real file differs, the failure is a counted drop or a refusal, never a silent guess; a mismatch amends this ADR rather than loosening the parser.

## Risks (ids and titles from the threat model)
- **T4** "Hostile response content injects into the report or UI (XSS, terminal escapes, huge payloads)": a ZAP file is hostile text even though the operator supplied it. Strict ASCII name charset, closed vocabulary, allowlist, caps, escape on render, a JSON unsafe-string scan. Residual: stdlib `json` handles hostile bytes within the caps.
- **T6** "Secrets leak via logs, errors, evidence or reports": ZAP reports embed attack payloads, evidence, cookies and tokens. Those fields are never read and the URI beyond the host is never kept. Canary tests cover the ledger rows, HTML, JSON, stdout, stderr, logs and exceptions. Residual: no structural log scrubbing yet (SEC-6); an alert name is free ASCII text.
- **T11** "DoS of the platform or the target (runaway scan, huge output)": caps with hard refusal, 25-host display cap, document size cap. No target is contacted.
- **T1** "Target redirect or DNS trick sends the scanner to an out-of-scope or internal host (SSRF-style)": no network path here, but a label could be read as permission. It is a recorded decision, never an ALLOW; always-deny and exclusions come first in the unchanged policy.
- **T2** "URL parsing differences (userinfo, IDN, trailing dot, alternative IP encodings, IPv4-mapped IPv6) bypass the scope check": host extraction uses `canonical_host` only and refuses `@`, backslash, whitespace, IDN, wildcard and alternative IP forms. The decision is on the string host, not a resolved address (see T14).
- **T14** "A name in scope resolves to third-party infrastructure": not verified; no DNS is done, so a host's real hosting is unknown, and the document says so.
- **T7** "Operator claims authorization they lack": a ZAP file can name hosts the operator never scanned or does not own. Labels are self-attested and record only the engagement's scope; no ownership check is run.
- **T5** "Ledger edit, truncation, reorder or fork": import decisions land in an in-memory ledger for the run, not persisted or checkpointed. The `dns`-kind marker residual (ADR-0017) is accepted, not widened.
- Not a T-row: ZAP's "High" or "User Confirmed" could read as VulnScope's judgment. Controls: "ZAP's rating", no score, the proof word never emitted, confidence 4 shown as "set by a ZAP user".

## Limits
- Parser tested on synthetic fixtures; not verified against a real ZAP file; every structural assumption is from memory, unverified.
- Alerts are what the file said; nothing was run, probed or validated. ZAP's rating is not VulnScope's.
- Counts only: no path, evidence or attack data survives, so the document cannot point to where an issue is.
- A label records a decision per distinct host (name-level, port and scheme are not inputs). Ledger entries have kind `dns` and are in memory for the run.

## Alternatives rejected
- A schema bump with alerts in the shared inventory or report JSON.
- A new ledger kind or field for imports (a contract change, not approved).
- A table or migration for alerts.
- Running ZAP, or any network access.
- Findings or contextual CVSS from alerts.
- Keeping URL paths (they can carry tokens).
- A ZAP parsing dependency.

## Backlog (none of these is done)
- BL-ZAP-1: add `import.zap_json` to `IMPORT_ADAPTERS` in `assets/provenance.py` (needs the pinned provenance test edited), then drop the local post-process.
- BL-ZAP-2: verify the parser against one real ZAP file; the owner reports only boolean facts, and a mismatch amends the allowlist rather than loosening the parser.
- ZAP XML and HTML formats are unsupported.
- The ADR-0017 follow-ups (import entries in a scanned engagement's chain, `job=` carrying a hash) still apply.
- BL-ZAP-3: a host that contains the reserved word (for example `unconfirmed.example.test`) passes the parser, then the document check refuses the whole import with the generic `report_json_check_failed`; refuse earlier with a dedicated code or drop and count, and pin it with a test.
- BL-ZAP-4: alert names are free printable ASCII, so a key-shaped or JWT-shaped string up to 120 characters can reach the HTML and JSON; add a pattern deny or a known-plugin-name allowlist. The charset also rejects `"` and `;` in real names (they fall back to the placeholder).
- BL-ZAP-5: the pre-write `check_zap_json` call in `devpath.zap_import` is not pinned (mutant M15 survives); test that a failing document never reaches `create_file`.
- BL-ZAP-6: TOCTOU between `_check_out_dir`, `mkdir` and `open`; open the directory once with `O_DIRECTORY|O_NOFOLLOW` and use `dir_fd`; create the files with mode 0600.
- BL-ZAP-7: "both files or neither" does not hold for SIGKILL, power loss or a full disk after the first file; document it or write temp names and `link()` them into place.
- BL-ZAP-8: equivalent or unpinned guards survive mutation (`_AUTHORITY_BAD` `@`/backslash term, the BOM check, percent and entity branches of `_reserved_word_present`, redundant pre-checks); unit-test them directly or remove the dead code.
- BL-ZAP-9: `report/zap_report.py` imports six private helpers from `json_report`; freeze a golden ZAP JSON for a fixed model or promote the helpers to a shared module.
- BL-ZAP-10: the hosts table shows rule `ALLOW` for an IP literal inside an allowed CIDR; render it as "label only" and add a test that no cell reads as bare `ALLOW`.
- BL-ZAP-11: the read-back compares against a model rebuilt from the same in-memory objects, so it proves the disk matches the render, not that the model is right; keep the independent key, provenance and word checks as the real guard.
