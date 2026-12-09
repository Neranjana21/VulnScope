# ADR-0016: SQL error check on the development path (amends ADR-0014)
Status: accepted (owner decisions for phase S, including the later choice of a raw-quote probe). A development spike only.

Label, unchanged: **STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary**.

This is not a Slice 1 result and not a Slice 1 pre-gate pass. That pre-gate has been neither run nor passed. (ADR number 0015 is reserved for scoring.)

## Context
ADR-0014 allows one `HEAD /` to the sealed lab app target and reads no response body. We want one end-to-end indicator that needs a GET and a look at a response body: a database error after one fixed probe input.

## Decision
**Requests.** The sender can send exactly three requests and no others:

| Shape object | Request | Targets |
|---|---|---|
| `HEAD_ROOT` | `HEAD /` | own stub, `JUICE_SHOP` |
| `SQL_CONTROL` | `GET /rest/products/search?q=vsctl7f3a` | `JUICE_SHOP` only |
| `SQL_PROBE` | `GET /rest/products/search?q=')` | `JUICE_SHOP` only |

- Callers pass a **sealed shape object**, compared by identity. There is no method, path or query argument. Copies, new instances, subclasses, equal instances and strings are refused.
- **The probe is two raw characters, a quote (U+0027) then a closing parenthesis (U+0029), never percent-encoded.** On 2026-12-09 the owner found by hand that a lone quote returned 200 with an empty result on Juice Shop 20.4.0-SNAPSHOT, so the probe changed from the lone quote to `')`; the lone quote, raw or encoded, is now refused by the sender. The owner's manual test sent the characters raw, and the policy target parser accepts them raw (checked with the parser alone, no network). The first decision was `q=%27`. The policy target parser rejects any `%` anywhere in a target, so that probe was denied. The owner chose the raw quote rather than a policy change or a decision for a different URL than the one sent. The sender refuses `%27`, the old lone quote and every other spelling. The text decided, the text hashed in the ledger and the bytes sent are the same; a test rebuilds the URL from the wire bytes and compares its SHA-256 with the ledger's `target_sha256`.
- **The pin is the only method, path and query control.** The policy decides on scheme, host and port against scope; its only rule about the rest of the text is the character check above. The action has no method field, and the ledger stores scheme, host, port and the hash of the full URL, not the method.
- `GET` sends `Host`, `Accept-Encoding: identity` and `Connection: close`. No cookie, credential or request body. No redirect is followed.
- **One recorded ALLOW per request**, each followed by its own pre-send re-check and revoke watcher. The probe is sent only if the control returned exactly 200 without the signature. `devpath.step1b` runs the SQL check only if the header check completed, with one rate-limit store for all three requests. Policy limits are unchanged.

**Response bodies.**
- A GET body is read **in memory only, up to 64 KiB**, searched for the fixed bytes `SQLITE_ERROR` (case-sensitive), and **discarded**. Only the status and one boolean leave the sender.
- No body, body hash, snippet, error text, length or other derivative is stored, logged, printed, put in an exception or object representation, or written to the ledger, the report or command output. The signature present or absent is the one fact kept.
- Limits per request: 16 KiB of headers, 64 KiB of decoded body, 128 KiB read after the headers (chunk framing included), 5 s in total.
- A body counts only if the server declared its end and it arrived complete: `Content-Length` or chunked. A close-delimited body, any `Content-Encoding` other than `identity`, both framings at once, an over-cap, cut-short or malformed response, or a timeout gives a fixed reason code, **no finding and no claim of safety**. A 3xx is not followed and its body is not searched.
- Discarding is not secure erasure: copies may remain in process memory (including parser and socket buffers) until reused.

**Verdict and records.**
- "error-based SQL injection indicator" only if the control is exactly 200 without the signature **and** the probe is 5xx with it. Everything else is "not indicated" with a reason from a closed set.
- **Wording.** The stored status stays `confirmed` (no schema, state machine or ledger change), but the report and the command word it `indicated (likely injectable, exploitation not tested)`. `vulnscope.report.labels` makes that choice by adapter name. If the report check is not ok, the report words any `confirmed` status `not verified`, header findings included, because the rows naming the adapter cannot be relied on. The command then claims no indicator.
- The finding carries CWE-89, stays unscored (ADR-0012) and links the probe decision's ledger sequence. The control decision is in the ledger and is not linked.
- The evidence excerpt is a constant: control status class 2xx, signature absent; probe status class 5xx, signature present.
- A per-check table (`devpath/checks.py`) holds title, CWE, evidence kind, expected and observed text for each check. The report selects the row by the adapter name and version in the `evidence` ledger entry. An unknown adapter or a field from another check is a mismatch. For the SQL check the ledger must also hold an allow decision for the fixed probe URL and an earlier one, with the same run label, for the fixed control URL.
- No migration, raw SQL, new ledger event kind or new ledger payload field. The SQL result shown in the report summary is passed in memory.
- The report states that exploitation was not tested and that the check cannot identify Juice Shop, shows one static line for reproducing the fixed request, and gives a static, generic parameterised-query snippet.

## safe_proof
- **Method:** `GET` only, three fixed requests including the header check's `HEAD`.
- **Endpoint class:** a product search that is expected only to read.
- **Why it should not change state:** it is a search by a `GET`; the control value is a meaningless word; the probe is a quote and a closing parenthesis with no operator, comment, statement separator or second clause, so it is meant to break the quoting of a query, not to complete a different one. No credential or cookie is sent, so no user's session is involved.
- **Size cap:** one request each, 64 KiB of body held, then dropped.
- **What is not proven:** all of this is expectation. **It is unverified against the real application.** A `GET` can change state (for example logging, counters, or a badly written endpoint), and the app may record that a challenge was attempted. The sender cannot tell what listens on the port, so these requests could reach a different local server.
- **The control may return data.** A search can answer with product records or, on another server, anything at all. Up to 64 KiB of it is held in memory, searched for the signature and dropped.

## Stated limits
- **One fixed raw input only.** One parameter, one input and one signature are tried. "Not indicated" does not show that the application is safe.
- **Exploitation is not tested.** No data access or impact is shown. A server error that carries the signature can have other causes.
- **Port 3000 cannot identify Juice Shop.**
- **Lab isolation not verified.**
- Observed once by the owner on 2026-12-09 against Juice Shop 20.4.0-SNAPSHOT (lone quote: 200 empty; `')`: 500 with the signature). Still one parameter, one input, one signature. Other versions or apps may differ. The observation is the owner's manual curl; VulnScope itself has never run this check against a real Juice Shop. That the raw characters are valid in a URL query (RFC 3986 sub-delimiters) was not re-checked against the standard. Tests use only a fake listener that the test process binds.
- The ledger does not record what a request was answered with. The report cannot prove the verdict from the ledger; it compares the excerpt hash and the code constants. In-process code could record a false finding (ADR-0013).
- Bytes seen after the declared end of a GET response (control or probe) give `protocol_error` and no result. This is **best effort**: only bytes already read together with the response are seen. Later or still unread bytes are ignored.
- A control other than exactly 200 (for example 204 or 206) is `control_not_success`.
- All limits of ADR-0013 and ADR-0014 on enforcement, the re-check gap and the ledger apply. **SEC-6 (structural log scrubbing) and GR-SEC-9 (monotonic `chain_heads` trigger and DELETE-grant review) remain open**, and SEC-6 matters more now that bodies are read.
- This is a **development spike, not the security boundary**.

## Alternatives rejected
- Changing the policy parser to allow `%` in a path or query: a policy change with its own gate.
- Deciding on a URL without the query and sending one with it: the ledger would no longer attest the exact request.
- A path or query argument, or more probe strings: that is a payload generator and an open sender.
- Storing a redacted body excerpt or a body hash: more target data kept, for no gain in proof.
- Accepting close-delimited bodies: a cut connection would pass as a complete body.

`devpath/` is still to be deleted when Step 2 lands.
