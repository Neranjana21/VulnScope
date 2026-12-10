# ADR-0017: Offline asset imports, derived inventory, provenance and how labels are ledgered
Status: accepted (owner decisions for PS-08 slice 2). A development spike only, not the security boundary.

This is not a Slice 1 result and not a Slice 1 pre-gate pass.

## Context
We want a first asset inventory without discovery. Operators already hold files from other tools. VulnScope must not run those tools, resolve names or open a socket to make an inventory (no gateway exists yet, and D3 forbids bundling or running Nmap here).

## Decision
**Inputs.** Three adapters in `src/vulnscope/adapters/` read operator-supplied FILES only: a CT log JSON export (`import.ct_json`), DNS record JSON (`import.dns_json`) and Nmap XML (`import.nmap_xml`). Nmap is never run, bundled or invoked; there is no subprocess, socket or resolver in these packages (a test scans the imports and patches the socket and resolver to fail).

**Everything from a file is hostile.**
- Caps: 2 MiB per file, 2000 list entries, 500 distinct hosts, 100 names per CT entry, JSON depth 6, XML depth 16 and 50 000 elements, 1024 ports per host. A cap breach refuses the whole file with a fixed code; items are never silently dropped to fit.
- Grammars: host names are ASCII letters, digits and hyphens only (IDN must be punycode), no trailing dot, no wildcard, no port, no userinfo, and the last label must not look numeric (`127.1`, `0x7f.1` and `2130706433` are refused). IP literals use the standard `ipaddress` module through a dotted-quad or IPv6-text filter (no brackets, scope id or prefix). Ports are ASCII digits 1 to 65535.
- Allowlisted fields only. CT: `common_name`, `name_value`. DNS: A, AAAA, CNAME, and TXT only in the fixed simulated-challenge shape. Nmap: addresses, host names and OPEN ports with protocol and a service name from a fixed set of eight (anything else becomes `other`). Banners, versions, script output, MAC addresses and free text are dropped unread. Dropped or invalid values are counted by code, never stored.
- Nmap XML uses the standard library only (no defusedxml, no new dependency). Before any parser sees the bytes, input must be ASCII-compatible UTF-8: a BOM, a NUL byte, a non-UTF-8 byte or a declared encoding other than UTF-8 or ASCII is refused, so a DOCTYPE cannot hide in UTF-16, UTF-7 or EBCDIC. Any `<!` other than a comment or CDATA section, any DOCTYPE or ENTITY text (even inside a comment, failing closed) and any processing instruction other than the XML declaration is refused. So there is no DTD and no entity for the parser to expand or fetch.
- **Known cost:** real Nmap output normally starts with `<!DOCTYPE nmaprun>` and an `xml-stylesheet` processing instruction (from memory, unverified here). The owner rule refuses any DOCTYPE, so such a file is refused until the operator removes those two lines. The adapter does not strip them for the operator.

**Derived, in-memory inventory.** No table and no migration. `build_inventory` merges the imports into one row per distinct host: names, plus every address a file mentions (an address is an asset of its own). Rows are rendered by `report/assets_section.py` (own escaping, same rules as the report) with one small optional hook (`ReportModel.inventory`) in the existing report.

**Scope labels and how they are ledgered (rule 8, no new ledger kind or field).** Each distinct host goes through the existing `decide_and_record`, so its decision is appended to the engagement chain as an ordinary `policy.decision` entry and the row keeps the returned `decision_seq`.
- Action kind `"dns"`, target the canonical host, adapter `import.<ct_json|dns_json|nmap_xml>|job=imp-<first 24 hex of the file's SHA-256>`. The adapter string is the only marker: a reader can tell the entry is a scope question about an imported name, and which file prompted it. The `job=` correlation key carries a file-hash prefix, not a job id.
- The resolver is `OfflineResolver`: it answers only from the supplied files (A/AAAA, CNAME chains and Nmap name-address pairs) and raises for anything else. A name that is in scope but has no address in the files is recorded as RESOLUTION_FAILED and labelled `unknown`. The recorded `resolved_ips` therefore come from files, not from a lookup.
- Policy's own order applies unchanged: exclusions first, then the always-deny list, then the allowlist, resolved addresses, private ranges and the rate limit. The engagement is built in the standard profile; the lab profile is refused. Decisions run once per distinct host against a rate store sized above the host cap.
- Label mapping (a read of the recorded decision, closed set): allowed -> `in-scope`; rule EXCLUDED -> `excluded`; DENY_ALWAYS_LIST or DENY_PRIVATE_RANGE -> `denied`; everything else (OUT_OF_SCOPE, RESOLUTION_FAILED, REVOKED, EXPIRED, RATE, and so on) -> `unknown`. The rule id is shown beside every label. Note that an IP literal outside `scope.allow` is `unknown` (policy checks coverage before the address deny list), not `denied`.
- **A label is not an ALLOW.** It says what a decision about the host as written said at import time. Any later action on that host needs its own decision, recorded by its own caller. Imported hosts never widen scope, and a recorded import decision is never reused as permission.

**Honesty about the recorded action.** The ledger entry says kind `dns`, but no DNS action took place. This is a policy decision about a hypothetical name-level action, the same kind of record as any denial for an action that never happened. The `import.*` adapter prefix, the fixed adapter list and the `OfflineResolver` are what distinguish it; the payload has no field that says "offline", and none was added. A reader who ignores the adapter could mistake an import decision for a DNS lookup.

**Provenance (derived, nothing stored).** `provenance(adapter_name, status)`: imported, detected, validated or confirmed. The three import adapters are a fixed list and always yield `imported`, whatever a status says, so an import can never read as validated or confirmed. For other adapters it follows the existing report wording (only a header finding is `confirmed`; an SQL finding is `validated`, meaning indicated; anything else unproven is `detected`). Imports never create findings.

**Command.** `python -m devpath.assets --scope scope.json [--ct f] [--dns f] [--nmap f] [--ownership-fixture f] [--challenge TOKEN] [--out DIR]` has no target, host, URL or port option and imports no sender code. The scope file is the engagement the labels are computed against. Its decisions go into an in-memory ledger that exists for the run only, so `decision_seq` refers to that run-local chain and the report says so. The Postgres backend works through the same function (integration test).

## Limits
- The inventory is only what the supplied files said and may be stale; nothing was discovered or probed.
- In-memory ledger in the command: decisions are not persisted there.
- Name matching is exact, lowercase ASCII; a hostile file can still list a real, in-scope name it does not control.
- Sizes and counts are bounded but the XML and JSON are parsed in memory.

## Alternatives rejected
- A new ledger kind or payload field for imports: needs a contract change, not approved.
- A table for assets: needs migration 0002, blocked.
- defusedxml: a new dependency, only if the stdlib route proved inadequate.

## Owner decision (2026-12-09)
Recording import scope checks with kind=dns is ACCEPTED for the development spike (decided 2026-12-09). No DNS lookup takes place; the import.* adapter prefix is the only marker that an entry is an offline scope question about an imported name.

## Backlog and follow-ups (none of these is done)
1. Not done: keep import entries out of a scanned engagement's chain, or filter them by adapter prefix.
2. Not done: stop using `job=` for a file-hash prefix in the import adapter name.
3. Not done: add a test that the report and reconciliation ignore `import.*` entries.
