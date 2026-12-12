# ADR-0019: exposed-files and listing indicator on the development path (amends ADR-0016)
Status: accepted (owner decisions for slice 3). A development spike only.

Label, unchanged: **STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary**.

This is not a Slice 1 result and not a Slice 1 pre-gate pass. That pre-gate has been neither run nor passed. `devpath/` is still to be deleted when Step 2 lands.

## Context
ADR-0016 lets the sender send exactly three sealed requests. We want one more indicator: do three fixed paths (`/.git/HEAD`, `/.env`, `/ftp/`) respond distinctly from an unknown path? Reading a possible credential file (`/.env`) would put secret bytes in memory, which rule 6 forbids for no gain, so the check looks at headers only.

## Decision
**Method: HEAD, no body.** No body byte of a possible file ever reaches the process, and the body machinery of ADR-0016 is not touched. Cost: a server that answers HEAD differently from GET gives a false negative or `method_not_supported` (inconclusive).

**Requests.** Four new sealed `RequestShape` objects, compared by identity like ADR-0016's, to `JUICE_SHOP` only. With ADR-0014 and ADR-0016 the sender now has seven shapes.

| Shape object | Request |
|---|---|
| `FILE_CONTROL` | `HEAD /vs-nf-4c1d9e7a` (an unknown, random-looking path), always first |
| `FILE_GIT_HEAD` | `HEAD /.git/HEAD` |
| `FILE_ENV` | `HEAD /.env` |
| `FILE_FTP` | `HEAD /ftp/` |

Headers are `Host` and `Connection: close` only: no cookie, credential or body. No redirect is followed. `guarded_probe` accepts only these four objects; `guarded_head`, `guarded_get` and the HEAD of `/` refuse them, and `guarded_probe` refuses all older shapes. The path texts are constants of the sender; no path, query or method argument exists. The pin of ADR-0016 (the whole decided text must equal the one URL for the shape) is unchanged and is the only path control, because the policy restricts neither method nor path. The policy target parser accepts the dot paths (tested; it would have been a stop condition).

**Recording.** One recorded ALLOW per request through the existing path (fresh view, `decide_and_record`, re-check, revoke watcher). One adapter label `devpath.exposed_files@1|job=<run>` for all four. No new ledger kind, field or payload shape. A control request that fails in the sender (timeout, refused connection, ambiguous or oversize headers) or is refused, denied or revoked ends the run with that sender, policy or runner code and no path request. A control that was answered but is not a clean 200, 404 or 410 ends the run `inconclusive` / `control_unusable` with no path request. A failed, refused or revoked path request ends the run with no finding.

**What leaves the sender:** the status and one media class from the closed set `html, plain, json, octet, other, absent`. Parameters are stripped inside the transport; a duplicate or conflicting `Content-Type` is `headers_ambiguous` (a failure, no result); the value is never kept. **No length and no other header value is used or stored**: a length difference between pages is not evidence (dynamic pages), and `Content-Length` is deliberately ignored.

**Classification (pure, `vulnscope.validate.exposed_files`).** Per path: 3xx `redirect_not_followed`; 401/403 not_indicated `access_denied`; 404/410 not_indicated `not_found`; 405/501 inconclusive `method_not_supported`; other 5xx `server_error`; any other non-200 `unexpected_status`. A 200 is an indicator only if it is distinct from the control (the control is not a 200, or its media class differs) and, for `/.git/HEAD` and `/.env`, the media class is not HTML. The same class as a 200 control: `/.git/HEAD` and `/.env` are not_indicated `same_as_fallback`, `/ftp/` is inconclusive `indistinguishable_from_fallback`. A 200 HTML page for a dotfile that differs from the control is not_indicated `html_not_a_file`. Fail closed on the media class (review fix): a differing 200 is an indicator only if its class is recognised, that is `plain`, `octet` or `json` for `/.git/HEAD` and `/.env`, and `html`, `plain`, `octet` or `json` for `/ftp/`. A missing Content-Type (`absent`) or an unrecognised one (`other`) is inconclusive `media_type_unrecognised` and never an indicator on its own. The run is an indicator if any path is; otherwise inconclusive if any path is; otherwise not indicated. It is never a claim that the application is safe.

**Stored status and displayed label.** The stored status reuses what the SQL indicator stores (`confirmed`; no new status, field or schema change). The report and command display it, chosen by adapter name in `vulnscope.report.labels`, as **"indicated (path responds distinctly; contents not retrieved)"**. The word "confirmed" is never displayed for this adapter, and an unverified finding is displayed `not verified`. Backlog ADR: unify the stored status and the displayed label.

**Evidence and verification.** One finding per run if at least one path is indicated; CWE-538; **unscored** (the ADR-0012 placeholder; no vector is approved). The evidence excerpt is a constant built from the path constants and result codes (`/.git/HEAD: indicated`, `/.env: not_found`, `/ftp/: not_found`); no header value, length, body, listing name or hash of a response. `build_evidence` rejects any result outside the closed vocabulary, and the report check parses the stored excerpt (a tampered excerpt with a matching hash is a mismatch). The per-check table has `control_url` and `decision_urls`: the finding links the decision of the first indicated path, and an allow of the same run for the control URL must precede it. The report also shows per-path result codes only and static remediation (remove or block dotfiles and VCS/config paths from the web root, disable directory listing; the operator checks by hand whether the file was readable and rotates any secret).

**Scoring: off.**

**A separate command, its own run, its own rate-limit store (owner decision).** `python -m devpath.exposed [--out DIR]` (default `.reports/exposed`). `devpath.step1b`'s default run does **not** call this check. The policy burst is 5 requests per run, and the rate-limit store is created per run (backlog BL-S1-F4, unchanged by this slice). The four requests of this run are all allowed. The three requests of the default step1b run (the header HEAD and the two SQL GETs) plus these four in one store: with back-to-back requests, requests 6 and 7 are refused with `RuleId.RATE` (measured earlier; the committed unit test freezes the limiter's monotonic clock so it measures the burst, not the machine speed). With real time and a real database all seven were allowed in one integration run, because tokens refill at the engagement rate, so the refusal is not a guarantee in either direction. No pacing, policy edit or `rate_limit_rps` change was made.

## safe_proof
- **Method:** `HEAD` only, four fixed requests: one unknown path and three fixed paths.
- **Endpoint class:** static file or directory paths, expected only to be read.
- **Why it should not change state:** `HEAD` of a static path is expected to be read-only; no body is requested or read; no credential or cookie is sent.
- **Size cap:** 16 KiB of headers, no body read, 5 s per request.
- **What is not proven:** all of this is expectation, unverified against a real lab. Servers may mutate on `HEAD` (counters, logs). The sender cannot tell what listens on the port. Express answering `HEAD` like `GET` is from memory, unverified.

## Stated limits
- **Real Juice Shop is expected to give a negative or inconclusive result, and no positive on a real lab exists.** The owner's one hand check (Juice Shop 20.4.0-SNAPSHOT, `HEAD`): three paths answered 200 `text/html` with length 9984, and `/ftp/` answered 200 `text/html` with length 11323 (as the owner reported it; VulnScope itself has never run this check against a real Juice Shop). If an unknown-path control answers as those do, `/.git/HEAD` and `/.env` are `same_as_fallback` and `/ftp/` is `indistinguishable_from_fallback`. Headers alone cannot separate a real `/ftp/` listing from the SPA index (both HTML); lengths are deliberately not used.
- **The positive path is proven only by tests against an in-test stub** that this test process binds (a non-HTML 200 for `/.git/HEAD` and `/.env`). That shows the code, not that any real server behaves so.
- **Contents are not retrieved.** A distinct 200 is not proof that a file or listing is readable.
- One fixed path each; not a complete exposed-file scan. Port 3000 cannot identify Juice Shop. Lab isolation not verified. A server may answer `HEAD` differently from `GET`.
- The report does not check that the linked decision belongs to an indicated path of the excerpt (backlog); it checks that it is for one of the three fixed URLs, with an earlier allow for the control.
- The ledger does not record what a request was answered with. All limits of ADR-0013, ADR-0014 and ADR-0016 on enforcement, the re-check gap and the ledger apply. **SEC-6 and GR-SEC-9 remain open.**
- This is a **development spike, not the security boundary**.

## Alternatives rejected
- `GET` with a body marker: needs the body machinery and an app-specific marker; possible later, only as a separately approved step.
- Using `Content-Length` or any header value to tell pages apart: dynamic pages give false positives.
- Pacing the requests, raising the rate limit, or running the check inside the default step1b run: a policy or rate-limit change, or an untested burst failure.
- A new status such as `likely`: a schema and state-machine decision that the owner deferred to a backlog ADR.

## Backlog from the Slice 3 review (P3, not fixed in the review round)
- BL-EXP-1: a 200 of the same class as a 200 control that is `plain`, `json` or `octet` is reported not_indicated `same_as_fallback`, not inconclusive; two different files of the same class cannot be told apart by headers.
- BL-EXP-2: the command prints `result=not_indicated` for an inconclusive run; it should print `inconclusive` (the integration test pins the old text, so this needs a deliberate test change).
- BL-EXP-3: the finding title and the CWE-538 label overstate what a header-only indicator shows; reword to "path responds distinctly".
- BL-EXP-4: the test that step1b never calls the exposed check is a static name scan, not a behavioural test.
- BL-EXP-5: `devpath.step1` and `devpath.assets` still overwrite or delete an earlier report; only `step1b` and `exposed` refuse to.
- BL-EXP-6: a parent-directory race in the `--out` handling of `step1b` (check, then create).
