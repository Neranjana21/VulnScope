# ADR-0020: JSON report beside the HTML report on the development path
Status: accepted (owner task PS-08 JSON report). A development spike only.

Label, unchanged: **STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary**.

This is not a Slice 1 result and not a Slice 1 pre-gate pass.

## Context
The HTML report is for people. A machine-readable form of the same result lets later tools and tests read it without parsing markup. It must not become a second source of truth, a new data source, or a way to leak what the HTML deliberately hides.

## Decision
**A rendering, not a source.** `vulnscope.report.json_report.build_report_json(model)` takes the same `ReportModel` as `render_report` and calls `render_report` first, so a model the HTML refuses (wrong label, unknown result code, over-size) is refused by the JSON too. No ledger kind or field, no dependency (standard `json`), no new data source. The assets-only command renders its `Inventory` the same way (`build_assets_json`).

**Closed whitelist.** Every key is written by name in the builder. There is no dataclass or pydantic dump, so a field added to the model, a finding or an evidence row later is not emitted until the builder and `TOP_LEVEL_KEYS` are changed on purpose (and `schema_version` raised).

**Schema.** Top-level `schema_version` is an integer, currently `1`. Top-level keys: `check`, `decisions`, `engagement`, `evidence`, `findings`, `integrity`, `inventory`, `kind`, `label`, `ledger_verification`, `limits`, `outcome`, `patch_directives`, `policy_version`, `schema_version`, `target_kind`, `top_fixes`. The assets document has `inventory`, `kind`, `label`, `schema_version`. `kind` is `vulnscope.step1.report` or `vulnscope.assets`. The version is raised when a key is removed, renamed or changes meaning, or when a key is added (the key set is closed).

**Same labels and limits as the HTML.** The displayed status label comes from the HTML renderer's own rule (`labels.status_label` by adapter name, only when the report check is ok, the evidence names the same adapter and the indicator is verified). The stored status is not a field. An SQL or exposed-files finding is never "confirmed". A score appears only when `scored_assessment` verifies it, base and contextual together, with the judgment note; otherwise `score.state` is `not_shown` (or `unscored`). Ownership is `simulated: true` with the note "SIMULATED, proves nothing"; an imported row carries "imported, not validated". `limits` is the same text the HTML section 7 shows for that run. `ledger_verification` carries result, records, first bad sequence and checkpoint, as the HTML does. The evidence excerpt is repeated only where its cross-check matches (the HTML shows it always); no body, header value, length or environment value exists in the model, so none can appear.

**Deterministic.** Keys sorted, two-space indent, ASCII with `\u` escapes, `<`, `>` and `&` also written as `\u` escapes so the text stays inert if pasted into markup, no `NaN`, a trailing newline. No timestamp beyond the ones the model already carries. The same model gives identical bytes. Every string is cleaned with the renderer's `_clean` first (4096-character cap; control, bidi and surrogate characters replaced) and the file is capped at the HTML size cap.

**Written by the same code path.** `devpath.step1b` and `devpath.exposed` use `write_reports`; `devpath.assets` writes `assets.json` with `assets.html`. Both files or neither: both are rendered and checked in memory first; the HTML is created first (exclusive create), then the JSON; if the JSON cannot be created, the HTML this call just made is removed; a read-back check that fails removes the pair this call made and the run refuses with `report_json_check_failed`. `check_out` also refuses an `--out` that already holds `report.json`, so an earlier report of either kind is never replaced and report.json is never written through a symlink. The assets command keeps its older, documented rule (it replaces its own earlier report after validation); the JSON follows the HTML there so the two files always come from one run.

**The report check also verifies the JSON** (`check_report_json`, `check_report_dir`). The JSON must parse (no duplicate keys, no `NaN`), carry `schema_version`, contain no unsafe or markup character, never label an SQL or exposed-files finding "confirmed", match the model byte for byte, and agree with the HTML on the verification result and the finding labels. A missing, malformed, over-size or symlinked JSON beside an HTML report is a failure.

**The "never confirmed" rule (fail-closed).** For a finding whose adapter is `devpath.sql_error` or `devpath.exposed_files`: (1) `status_label` must equal the fixed label from `report/labels.py` for that adapter, or the fixed "not verified" label, or the label derived from a stored status that is not "confirmed"; "confirmed" in any case or spacing fails with `confirmed_label`. (2) No field named `status`, `label` or `status_label` (any case, any depth inside that finding) may hold "confirmed"; that would be the raw stored status leaking, and fails with `confirmed_field`. Free text (a title, an excerpt) may contain the word and is not a status field, so a finding titled "SQLi confirmed" passes.

**The assets pair is replaced all or nothing.** `devpath.assets` checks both `assets.html` and `assets.json` first (absent or a regular file; a symlink, directory or special file is refused with `out_report_not_regular` and `report_written=false`), writes both new files in a private staging folder inside `--out`, then swaps them; if a swap fails the old HTML is put back and the old files stay as they were.

## Consequences
- The JSON is only as true as the model; it adds no evidence. Readers must treat it as untrusted target-derived text (rule 9), like the HTML.
- A consumer must check `schema_version` and ignore keys it does not know only if it accepts the risk; the key set is closed per version.
- Slice 1 replaces `devpath/`; the builder lives in `vulnscope.report` and survives.

## Backlog (from the review, not done here)
- BL-JSON-F3: a crash or full disk between creating `report.html` and `report.json` (step1b, exposed) leaves a lone HTML and the next run is refused; stage both and rename last.
- BL-JSON-F4: read the assets files back from disk after writing, as step1b does with `check_report_dir`.
- BL-JSON-F5: `json_report.py` imports about 16 private names from `render.py` and depends on its exact HTML cell text; expose a small public API there (owner approval) or pin the cells with a test.
- BL-JSON-F6: the assets JSON cleans strings at the report cap (4096) while the assets HTML caps at 2048, and `_strings` caps lists at 100 where the HTML does not; align both with the assets module.
