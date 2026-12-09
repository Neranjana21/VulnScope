# ADR-0018: SIMULATED offline ownership check
Status: accepted (owner decision for PS-08 slice 2). A development spike only, not the security boundary.

## Context
A TXT-record challenge is a common way to ask whether someone controls a domain. A real one needs live DNS, which would be new control-plane egress that D17 does not allow, and it would need a gateway that does not exist yet.

## Decision
We build only a **SIMULATED** check, and it is called simulated everywhere it appears: code (`SimulatedOwnership`, `simulate_ownership_check`), statuses (`simulated-matched`, `simulated-not-matched`, `simulated-not-checked`), the command (`--ownership-fixture`), the report ("SIMULATED, proves nothing") and this ADR.
- A random challenge (`vulnscope-simulated-ownership=` plus 32 random bytes, URL-safe) is compared with TXT values at `_vulnscope-challenge.<domain>`. The comparison is exact and constant-time.
- The TXT answers come from an INJECTED resolver (`OfflineTxtResolver`) fed from an offline, synthetic fixture. No live DNS, ever. There is no code path to a network resolver.
- A match says only that the fixture contained the token. **It proves nothing** about control of the domain.
- It never calls the policy, never writes the ledger, never turns a denial into an allow and never changes scope. It is shown beside the scope label and cannot change it. Hosts labelled `denied` or `excluded` are not checked at all. **Authorization remains self-attested.**
- Resolver failures, odd answers and malformed domains give "not matched" or "not checked", never an exception and never a match. Only valid names are checked (no IP literals).
- A DNS fixture TXT record is kept only in the challenge shape; any other TXT text is dropped unread.

## Why this exists at all
It lets the shape of the later real check (challenge, record name, matcher, result wording) be built and tested now without claiming anything. A later ADR must decide how a live check could run (gateway, egress allowlist, ledger records) and what, if anything, it may change.

## Limits
A fixture author can write any answer. The challenge in the command is random per run unless `--challenge` is given, so a pre-written fixture matches only when that token is supplied.
