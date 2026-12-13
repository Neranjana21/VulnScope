# VulnScope

An open-source, authorization-first vulnerability assessment platform for web apps and APIs that the operator is permitted to test. **It is in early development and is not ready to assess any real system.**

## The problem
- A scanner can leave its permitted scope through a redirect, a DNS trick, URL parsing differences or a wrapped tool.
- A list of findings does not show which fix matters most.
- A reader needs to see what evidence supports a claim and what was permitted when it was collected.

## What VulnScope intends
Intended pipeline: find, prove with safe read-only validators, show the single fix that breaks the most attack paths, generate the fix, retest. Claims are to be backed by a hash-chained evidence ledger. Most of this pipeline is **planned, not built**.

Design principles: no network action without a policy decision; authorized targets only; read-only validators; minimal, redacted evidence; no exploit tooling; all target data is treated as hostile. These are goals for the finished system. The sections below say what is enforced today and how weakly.

The design is enterprise-grade in ambition; the implementation grows slice by slice.

## Status
| Capability | Status |
|---|---|
| Policy decision core (scope guard) and decision recording | Built (application code only) |
| Hash-chained ledger, verification, signed checkpoint support | Built, with limits (ADR-0003, ADR-0005) |
| Control API: API keys, idempotency, revoke | Built, with limits (ADR-0006); keep it on localhost |
| Database table grants applied by migrations | Built, with limits (ADR-0004) |
| One response-header check, one SQL error indicator check and an HTML report | Development spike only (ADR-0012, ADR-0013, ADR-0014, ADR-0016) |
| Egress gateway, workers, broker, job tokens, isolation | Planned (ADR-0002) |
| Tool adapters, discovery, further validators | Planned |
| Exposed-files and listing indicator (HEAD only, own command) | Development spike only, test-stub positives only (ADR-0019) |
| Contextual CVSS v4.0 score and separate priority for the SQL indicator only | Development spike, preliminary (ADR-0015) |
| Attack graph, fix generation, retest, web UI, PDF report | Planned |

**Keep the API bound to localhost.** It has no rate limiter, including no throttle on failed authentication.

## Architecture
**Target design:** a modular monolith control plane (ADR-0001) with isolated scan workers. Workers have no direct egress; all target traffic passes through a gateway that holds the engagement allowlist, resolves and pins IPs, re-checks redirects and fails closed (ADR-0002).

```
Operator -> Control plane -> signed jobs -> Scan workers -> Egress gateway -> Authorized targets
            (API, policy, ledger, PostgreSQL, reports)
```

**What exists today:** control-plane Python code (policy, ledger, models, API) with PostgreSQL, plus the Step 1 spike. There is no scan plane and no gateway, so **no network-layer enforcement of scope exists**.

See [architecture](docs/architecture.md) (it marks capabilities by phase and describes the target, not only what is built), [contracts](docs/io-contracts.md), [threat model](docs/threat-model.md) and the ADRs in [docs/adr](docs/adr/).

## Step 1 demo
**STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.**

The demo takes no target, host or port. It starts its own local stubs. Its only option is `--out`.
1. Checks its configuration (refusing before any engine, stub or socket is created), then seeds an engagement directly, not through the API.
2. Sends one HEAD, after a recorded policy decision, to a stub on `127.0.0.1` that lacks security headers. It reports five headers as `present` or `absent` and records a finding (`candidate` to `confirmed`) with redacted evidence.
3. Repeats against a stub that redirects. The result is `inconclusive` (`redirect_not_followed`), with no finding.
4. Verifies the ledger chain, lists entry sequence numbers and kinds, cross-checks evidence and writes `report.html`.

Revoke is **not** part of the demo. The command exits 0 only if the outcomes above, ledger verification and the evidence checks are as expected; 1 on an unexpected result or error; 2 on a usage error or configuration refusal.

### Running it (WSL2 Linux)
Prerequisites:
- the repository virtual environment (Python 3.12) with dependencies installed;
- the local development PostgreSQL container, already set up and running;
- an untracked `.env` for that database (never commit it).

From the repository root, with the virtual environment active:

```bash
PYTHONPATH=src:. python scripts/with_task_db.py --mode task --task s --lock-wait 120 -- \
  env VULNSCOPE_ENABLE_LAB=1 python -m devpath.step1 --out .reports/step1
```

The lab flag is set inside the child command, after `--`. The default output directory, `.reports/step1`, is git-ignored.

Not verified while writing this README: first-time setup (installing dependencies, creating the container, filling in `.env`), what the wrapper script requires and does internally, and this command on a fresh checkout. These steps are not a complete setup guide.

## Step 1b: two checks against a local lab app
**STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.** A development spike, not a Slice 1 result or pre-gate pass ([ADR-0014](docs/adr/0014-dev-path-lab-target-allowlist.md)).

`python -m devpath.step1b` runs two checks against `127.0.0.1:3000`, meant for a local OWASP Juice Shop, a deliberately vulnerable lab app. Its only option is `--out` (default `.reports/step1b`, git-ignored). It takes no target, host or port, and it pulls and starts nothing. It does not check cookies, server banners or `/ftp`. It can send these three requests and no others, each only after its own recorded policy decision:

1. `HEAD /`: the five-header presence check.
2. `GET /rest/products/search?q=vsctl7f3a`: a harmless control, sent only if the header check completed.
3. `GET /rest/products/search?q=')`: the probe, one fixed **raw** input, a quote and a closing parenthesis (`%27`, the old lone quote and every other spelling are refused), sent only if the control returned 200 without the error signature.

**SQL error check** ([ADR-0016](docs/adr/0016-dev-path-sql-error-check.md)). It reports an *error-based SQL injection indicator* (CWE-89, scored preliminarily as described below) only if the control returns 200 without one fixed database error signature and the probe returns 5xx with it. Otherwise it says *not indicated* with a fixed reason code, which does **not** mean the application is safe. **Exploitation is not tested**, and the check **cannot identify Juice Shop**. Each GET body is read in memory, up to 64 KiB, searched for the signature and then **discarded**: no body, body hash, excerpt, error text or length is stored, logged or printed. Discarding is not secure erasure, and the control response may carry application data while it is held. An encoded, over-cap, cut-short or close-delimited body gives no result, nor do bytes seen after a response's declared end (best effort). The finding is stored as `confirmed` but the report and command call it *indicated (likely injectable, exploitation not tested)*. `devpath.step1b` never removes or replaces an earlier report: if `--out` already holds `report.html`, is or lies below a symlink, is not a directory or cannot be created, it refuses (exit 2, `refused=out_...`, `report_written=false`), so choose a new `--out`. Observed once by the owner on 2026-12-09 against Juice Shop 20.4.0-SNAPSHOT (lone quote: 200 empty; `')`: 500 with the signature). Still one parameter, one input, one signature. Other versions or apps may differ. This is the owner's manual observation, not a run by VulnScope itself. The report shows a static line for reproducing the request and a static parameterised-query snippet.

**Contextual CVSS v4.0 score and priority** ([ADR-0015](docs/adr/0015-contextual-cvss-v4.md)). Only the SQL indicator is scored; header findings stay unscored. The report shows the base score (CVSS-B) beside the contextual score (named for the metrics actually set, for example CVSS-BTE), both vectors, the severity and the context fixture version. A priority band is kept separate from CVSS, from fixed rules with listed reasons and explicit unknown inputs (`kev` and `epss` are not applicable or unknown: there is no CVE and no live feed). It yields a patch directive. If the report check fails, or the stored score does not match what the code and fixture give, no score, priority or directive is shown. The context comes from `devpath/context_fixture.json`, a synthetic offline fixture; a missing, oversized, malformed or unknown-field fixture stops the command with `refused=context_...` before anything is sent.
- **Preliminary:** the base vector is assigned by the assessor, and the context (security requirements, modified metrics, threat E, exposure, asset criticality) is operator or our judgment, never observed or measured. There is no live threat intelligence. An unset E is scored as the worst case. Reconciliation checks scores against code and the fixture, not the ledger.
- **Supply chain:** the `cvss` wheel (3.6, unmodified) has no PyPI provenance attestation and was not compared with the GitHub tag; its files were verified identical to the sdist and to the wheel RECORD. `requirements-cvss.lock` hash-pins only `cvss`.
- **Checking:** nine FIRST example vectors reproduce in tests. No Base+Threat+Environmental example was obtained verbatim, and no comparison with the FIRST web calculator was done.

**Limits, read first**
- **Port 3000 cannot identify Juice Shop.** Whatever listens there receives the request, including your own development server. By running the command you attest that it is your local Juice Shop; the engagement statement records that.
- **Isolation:** lab isolation not verified. The settings below are lab hygiene, not the worker boundary.
- SEC-6 (structural log scrubbing) and GR-SEC-9 remain open, now including while response bodies are read.
- This is a development spike, not the security boundary.
- Only a fake listener bound by the tests has been exercised, not a real Juice Shop.

### Starting the lab app (you run these)
**All of these commands are unverified: they have not been tried.** Replace `<tag>` and `<digest>`: choose the release tag, take the digest from the inspect output, and check the image's licence yourself. First check that the container name `vulnscope-juice` and the network name `vulnscope-lab` are unused.

```bash
docker pull bkimminich/juice-shop:<tag>
docker image inspect --format '{{index .RepoDigests 0}}' bkimminich/juice-shop:<tag>
docker network create --driver bridge --opt com.docker.network.bridge.enable_ip_masquerade=false vulnscope-lab
docker run -d --rm --name vulnscope-juice --network vulnscope-lab -p 127.0.0.1:3000:3000 --cap-drop ALL --security-opt no-new-privileges --memory 1g --pids-limit 256 bkimminich/juice-shop@sha256:<digest>
docker port vulnscope-juice
```

`docker port` must print only `3000/tcp -> 127.0.0.1:3000`. If it prints anything else, stop the container. **Never publish on `0.0.0.0`.** Disabling IP masquerade is meant to block outbound NAT. Its effect on Docker Desktop and WSL2 and on port publishing is unverified, as are the hardening options with this image. It is not proof of isolation. If WSL cannot reach `127.0.0.1:3000`, stop; do not publish more widely.

When finished:

```bash
docker stop vulnscope-juice && docker network rm vulnscope-lab
```

### Running the checks
With the same prerequisites as the Step 1 demo:

```bash
PYTHONPATH=src:. python scripts/with_task_db.py --mode task --task s --lock-wait 120 -- \
  env VULNSCOPE_ENABLE_LAB=1 python -m devpath.step1b --out .reports/step1b
```

This command has not been run against a real lab app. It exits 0 when both checks complete (`issue` or `no_issue`) and the ledger and report checks are ok; 1 for anything else, such as nothing listening (`connection_error`, no finding), a redirect or an unusable response; 2 on a usage error or configuration refusal. If the header check does not complete, the SQL check is not run.

### Exposed-files and listing indicator (its own run)
A third check, [ADR-0019](docs/adr/0019-exposed-files-indicator.md), is a **separate command with its own rate-limit store and its own `--out` folder**. `devpath.step1b` does not call it, because the policy burst is 5 requests per run (the store resets per run, BL-S1-F4), and the three default requests plus these four in one store are refused from request 6:

```bash
PYTHONPATH=src:. python scripts/with_task_db.py --mode task --task s --lock-wait 120 -- \
  env VULNSCOPE_ENABLE_LAB=1 python -m devpath.exposed --out .reports/exposed
```

It sends four `HEAD` requests to `127.0.0.1:3000` and no others (an unknown path first, then `/.git/HEAD`, `/.env` and `/ftp/`), each after its own recorded decision. **Only the status and one media class of each response are used; no body, length or header value is read or stored, and file contents are never retrieved.** A path is an indicator only if it answers 200 distinctly from the unknown path (and, for the two dotfiles, is not HTML); the report and command word it *indicated (path responds distinctly; contents not retrieved)*, never "confirmed". It is unscored. **A real Juice Shop is expected to give a negative or inconclusive result:** the owner's one hand check (20.4.0-SNAPSHOT, `HEAD`) found three paths answering 200 `text/html` with length 9984 and `/ftp/` answering 200 `text/html` with length 11323, which the check treats as `same_as_fallback` / `indistinguishable_from_fallback`. **No positive on a real lab exists:** the positive path is shown only by tests against a stub that the test process binds. This check has not been run against a real lab app. Exit codes are as for `devpath.step1b`.

## Offline asset imports (development spike)

**OFFLINE ASSET IMPORT: nothing is sent, nothing is resolved; development spike, not the security boundary** ([ADR-0017](docs/adr/0017-offline-asset-imports.md), [ADR-0018](docs/adr/0018-simulated-ownership-check.md)).

`python -m devpath.assets --scope scope.json --ct ct.json --dns dns.json --nmap scan.xml --out .reports/assets` reads files you saved earlier (a CT log JSON export, DNS record JSON, Nmap XML) and writes `assets.html`. It never runs Nmap, resolves a name or opens a socket, and it has no target or port option. Each distinct host gets a scope label (`in-scope`, `excluded`, `denied`, `unknown`) from one recorded decision through the existing policy function; a label is not permission to act and imported hosts never widen scope. Provenance is "imported". Synthetic examples only (`.test` names and documentation address ranges).

- `scope.json` holds `engagement_id`, `org_id`, `allow`, `deny` and optionally `expected_ip_ranges`.
- `--ownership-fixture` plus optional `--challenge` runs a **SIMULATED** TXT challenge match against an offline fixture. It proves nothing and changes no label; authorization remains self-attested.
- Nmap XML containing a DOCTYPE or entity is refused. Real Nmap output usually starts with a DOCTYPE line (unverified), so remove it first.
- The command records decisions in an in-memory ledger for that run only.
- The inventory is only what the files said, possibly stale; nothing was discovered or probed.

## ZAP JSON import (development spike)

`python -m devpath.zap_import --scope scope.json --zap report.json --out .reports/zap` reads one OWASP ZAP "traditional JSON" report you saved earlier and writes `zap_import.html` and `zap_import.json` (create-only, both or neither, never replacing a file). It never runs ZAP or opens a socket and has no target option. Each host named gets a scope label through the existing decision (a label is not permission). Per alert it keeps only the name, plugin id, ZAP's own risk and confidence ratings, CWE/WASC ids, the host and an instance count; URL paths, attack strings, evidence and request data are dropped unread. Nothing is scored or called confirmed. The output says: imported from a ZAP report; not executed or validated by VulnScope. See [ADR-0021](docs/adr/0021-zap-json-import.md).

**Parser tested on synthetic fixtures; not verified against a real ZAP file; every structural assumption is from memory, unverified.**

## JSON report (development spike)

[ADR-0020](docs/adr/0020-json-report.md). `devpath.step1b` and `devpath.exposed` write `report.json` next to `report.html` in the same `--out` folder; `devpath.assets` writes `assets.json` next to `assets.html`. The JSON is a second rendering of the same report model, not a separate source of truth and not a new data source.

- It has a top-level integer `schema_version` (currently `1`) and a fixed, documented set of top-level keys. Keys are sorted, the text is ASCII with `\u` escapes, and the same model always gives identical bytes (no timestamp beyond those the model carries; a trailing newline).
- Each finding has one displayed `status_label`, chosen by adapter name exactly as in the HTML: an SQL or exposed-files finding is "indicated ...", never "confirmed". The stored status is not a field. A score (base and contextual) appears only when the report's own verification passes; otherwise `score.state` says it is not shown. Ownership is marked simulated, imports are marked "imported, not validated", and the limits text is carried. Ledger verification is carried as `ledger_verification`.
- Nothing the HTML hides is written: no body, header value, length or environment value. It is built by a closed whitelist, so a field added to the model later is not emitted unless someone adds it.
- Both files or neither. `--out` is refused (exit 2, `report_written=false`) if it holds `report.html` or `report.json` (any kind of entry), is or lies below a symlink, or is not a directory. Files are created exclusively. If the second file cannot be created, the first, which this run just made, is removed. The JSON is checked in memory against the model and the HTML before anything is written, and read back afterwards; a failure removes the pair this run made and prints `refused=report_json_check_failed`. The assets command keeps its older rule: it replaces its own earlier `assets.html` after validation, and now its `assets.json` with it.

## What this does not prove (development spike)
**Step 1 is a development spike. It is NOT the security boundary, NOT a Slice 1 result and NOT a Slice 1 pre-gate pass.** That pre-gate has been neither run nor passed, its blockers remain open, and the preceding Slice 0 is not closed by this work. `devpath/` is to be deleted when Step 2 lands (ADR-0013). It is a temporary exception to the target design: it opens a socket without a gateway, only to `127.0.0.1`, to its own stub or (ADR-0014) port 3000. The points below were written for the Step 1 demo; they apply to Step 1b too, except where they say only the stub is contacted or describe only the header check. The two GETs and the body reading of ADR-0016 exist only in Step 1b.

**Enforcement and isolation**
- There is no gateway, worker, queue, job token, process isolation or network isolation.
- Enforcement is in-process code. A code bug or other in-process code can bypass it: by patching the sender or its helpers, calling the private send function, opening its own socket, putting a different `127.0.0.1` listener (including a swapped, duplicated or inherited one) into a real stub object, or injecting a fake ledger or engagement view, which would satisfy the "recorded decision" requirement without a real record (requests still go only to the stub).
- The policy engine does not restrict ports. The lab profile would allow any loopback service, including the database; the sender pins `127.0.0.1` and either the stub's own port or the constant 3000.
- The policy engine also does not scope by method, path or query (its parser only rejects some characters, including `%`). The sender's pin on three fixed requests is the only such control.

**What is checked**
- Five headers, one HEAD per check: `content-security-policy`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy`.
- Literal `present` or `absent` only. Weak, empty or wrong values count as `present`. CSP `frame-ancestors` does not count as `X-Frame-Options`. The check can miss weaknesses and can report an issue where an equivalent control exists.
- Redirects are not followed.
- `devpath.step1` contacts only its own local stub; `devpath.step1b` contacts only `127.0.0.1:3000`. DNS, TLS and real targets are not exercised, and no real lab app has been exercised by tests.
- Header findings are unscored (ADR-0012): no CVSS score, and severity is not assessed. The SQL indicator carries a preliminary contextual score only when the offline context fixture loads (ADR-0015).
- SQL error check (Step 1b only): one parameter, one fixed raw input (quote, closing parenthesis) and one signature. Exploitation is not tested. The ledger does not record what a request was answered with.

**Evidence, ledger and operations**
- The demo creates no ledger checkpoint, so tail truncation or a rewritten chain is undetectable.
- The application database role can modify and delete evidence and finding rows, and can rewind chain heads.
- Structural log scrubbing is absent. The demo command disables logging and prints only an exception's class name on unexpected errors; other callers of the code receive raw exceptions.
- Revoke latency has not been measured. Revoke is covered only by tests, not the demo.
- Expiry of the authorization window while a request is in flight, or before findings are written, is not shown to be tested.
- Engagement creation bypasses the API. Authorization is self-attested; software cannot prove legal permission.
- That `devpath/` is excluded from the built package is shown from build configuration only; no wheel was built. The import-boundary scan does not detect non-literal dynamic imports.

**Review findings** (one review, one fix round and one verifier pass; none of these is independent proof of correctness)
- **F1, fixed with a remaining gap:** a request could be sent when a revoke committed while the allow decision was being recorded. The engagement status and window are now re-read after that record, just before any socket is created, and nothing is sent if the check refuses or fails. A revoke or expiry after that re-read but before the bytes leave is not prevented. A refusal at this point leaves the allow entry in the ledger, with nothing sent and no separate refusal entry. This is accepted for the development spike only; backlog BL-S1-F9: record the abort when Step 2 lands.
- **F2, fixed with limits:** the report now compares ledger and rows in both directions, shows a report-level mismatch, and says "check incomplete" when it cannot read enough of the ledger. Evidence hash, identifiers, policy version, adapter and finding status are compared with the ledger. Evidence kind, expected and observed text, the finding title and CWE are compared with fixed values in the code, chosen per check by the adapter name in the ledger, because the ledger does not record them. For the SQL check the ledger must also hold the allow decisions for the fixed control and probe URLs. Severity, CVSS and priority are compared with the code and the offline context fixture, not with the ledger (ADR-0015). Asset ID, taxonomy, identity label, timestamps and other unlisted fields are not compared. Deletion is detected, not prevented. Rows and ledger are read separately, so a report made during a run can show a false mismatch.
- **Edited score fields:** editing the severity of an unscored finding stops report generation with a validation error instead of showing a mismatch; the code suggests some CVSS or priority edits do the same.
- **F3:** only the database name is checked, not the database host.
- **F4:** each command run gets a new rate-limit store, so the request rate limit does not apply across command runs. Within one `devpath.step1b` run, its three requests share one store. The exposed-files check (ADR-0019) is therefore its own command with its own store; this slice does not change the per-run limit.
- **F5:** ADR-0013 does not mention that a caller can inject a fake ledger or engagement view.
- **F6:** window-expiry coverage is thin. No committed real-database test covers window expiry, or a failed or timed-out re-read, before sending.
- **F7:** the invisible-character source guard does not cover `docs/` or `scripts/` (nor migrations or the project file).
- **F8:** ledger entries are written before the database commit. If the commit fails, "confirmed" can exist only in the ledger. The report should now show the missing row as a mismatch, but the write is still not atomic.
