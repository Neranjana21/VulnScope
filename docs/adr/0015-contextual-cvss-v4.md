# ADR-0015: Contextual CVSS v4.0 scoring and a separate priority (development path)
Status: accepted (owner approved the slice, the dependency and the static base vector). A development spike only, not the security boundary. Amends ADR-0012 for one finding type.

Label, unchanged: **STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary**.

## Context
ADR-0012 left every finding unscored. A report that says only "unscored" cannot show business context. We want one end-to-end example of a CVSS v4.0 base score beside a contextual score, and a priority that is kept apart from CVSS, without a new table, column, ledger kind or payload field.

## Decision
**Library.** `cvss==3.6` (PyPI package `cvss`, LGPL-3.0-or-later, allowlisted, used unmodified; decision D16). It is added to `pyproject.toml` and to a separate `requirements-cvss.lock`, which hash-pins the wheel (sha256 `e342c6ad...833ea`). **The lock file pins only `cvss`.** It does not pin the other dependencies, which stay pinned by exact version in `pyproject.toml` only.

**What is scored.** Only the SQL error indicator (adapter `devpath.sql_error`). Header findings stay unscored: they are hardening observations and no impact was shown.

**Base vector.** Static and assigned by the assessor, limited to what the check showed:
`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` (CVSS-B 6.9, medium). `VC:L` is a judgment: the error alone does not prove data access.

**Context.** An offline, synthetic JSON fixture (`devpath/context_fixture.json`, at most 4 KiB, a `version` string, strict schema) gives optional security requirements CR, IR and AR, modified base metrics, threat metric E, and an exposure and an asset criticality label. Nothing in it is observed or measured: it is operator or our judgment. There is no network access and no live KEV or EPSS lookup. The vector is built in canonical order from the base vector plus whatever the fixture sets, and named by what is actually set: CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE. The report shows the base score beside the contextual score, both vectors, the severity and the fixture version.

**Fail closed.** The command loads the fixture before the database engine or any socket. A missing, unreadable, oversized, malformed, duplicate-key, unknown-field or invalid-value fixture is refused with a fixed code (`refused=context_...`, exit 2) that never echoes the input. Nothing is defaulted and presented as context. Without a context, `run_sql_check` still writes the ADR-0012 placeholder.

**Priority.** Separate from CVSS, from fixed rules over the facts given (`devpath-priority-1`): the band starts from the contextual severity (critical P1, high P2, medium P3, low or none P4) and rises one step if the fixture states internet exposure and high asset criticality. Reasons are listed, and `unknown_inputs` names `kev` and `epss` (no CVE, so not applicable or unknown) plus anything the fixture does not give (asset criticality, exposure, threat E, each of CR, IR and AR, modified metrics). The priority yields a patch directive: fixed text for the band, derived at display time and never stored.

**Storage (no contract change).** The score goes into the existing `findings.cvss` (`version` "4.0", `vector`, `score`, `source`, `snapshot` = the fixture version), `findings.priority` and `findings.severity`. D17's "every score stores the snapshot version" is met by `cvss.snapshot`. The ledger gets no new kind or payload field. The stored status stays `confirmed`; people see "indicated (likely injectable, exploitation not tested)", chosen by adapter name in `report/labels.py`. The contextual vector is stored; the base vector is the constant prefix of it.

**Verification and display.** `collect_report` compares each finding's stored severity, CVSS and priority with what this code and the fixture give and lists `finding_score_differs` otherwise. The renderer repeats the same comparison itself. A score, severity, priority or patch directive is shown only if the report check is ok, the SQL indicator verifies and the stored fields equal the computed ones; otherwise the report says "not shown". The command prints its `step=score` line under the same rule.

## Limits
- Preliminary; the vector and the context are operator or our judgment; the fixture is offline with no live threat intelligence; an unset E is scored as the worst case (A); reconciliation checks scores against code and the fixture, not the ledger.
- **Supply chain:** the `cvss` wheel has no PyPI provenance attestation and was not compared with the GitHub tag; its files were verified identical to the sdist and to the wheel RECORD. The lock file hash-pins only `cvss`.
- **Golden vectors:** nine vectors quoted verbatim from https://www.first.org/cvss/v4.0/examples are tested (CVE-2020-3549, with and without E:U; CVE-2023-3089, with and without environmental metrics; CVE-2022-41741; CVE-2021-44714; CVE-2022-21830; CVE-2022-22186; CVE-2023-21989). **No Base+Threat+Environmental example was obtained verbatim, and no comparison with the FIRST web calculator was done.** Our contextual vector (E plus CR, IR, AR and MAV) is therefore checked only against the library.
- A defensible-looking number from a judgment vector is the main risk: read it as an illustration of the method.
- The ledger does not record the score, so tampering with those columns is caught only by recomputation, and a changed fixture or code version changes what verifies.
- Exposure and asset criticality labels feed only the priority rule; they do not change the CVSS vector, and nothing checks them against the modified metrics.
- Rescans with a different fixture version are not comparable; no diff is built.
- No JSON report, no attack-path graph and no live KEV or EPSS.
