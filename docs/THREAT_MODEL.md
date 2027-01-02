# QWED Threat Model

> **Last reviewed 14 December 2026.** Written from the
> source of each repository listed under *Scope*. Every statement names the file
> it rests on. This repository was read at `main` 4183871a; the SQL dialect rules come from 4a016575 (#556). Section 6 comes from one reading of each repository at the release named under *Scope*;
> for this repository, only the statements that later releases changed were updated since, up to 22.0.0: the rest was not read again;
> statements marked *(to confirm)* are the least certain. Nothing here was
> checked by running code.

## 1. What QWED promises, and what it does not

QWED sits between AI output and the action that output would start. It makes one
promise: **a result is admitted only when a deterministic check proved the
claim; anything it cannot prove is refused.** This is the fail-closed rule.

In the core server that rule is `admission_decision`: `ADMIT` only for a
`VERIFIED` result whose claim holds and that was not reached on a model's
translation of the question (`src/qwed_new/core/diagnostics.py`,
`control_plane.py`). Every other outcome (`UNVERIFIABLE`, `BLOCKED`, a proven
false claim, an engine error) is not admitted.

QWED does **not** promise:

- that an answer is useful, complete or what the user meant: only that a stated
  claim holds;
- that the integrator routes output through QWED at all (*complete mediation* is
  the integrator's duty, [Assurance case](ASSURANCE_CASE.md) §2);
- that a result decided from a model's own translation of a question is right:
  the natural-language and logic routes are never admitted;
- that the checks themselves are free of bugs. The project's advisories list
  each case so far where a check returned `VERIFIED` or admitted when it should
  not have ([Assurance case](ASSURANCE_CASE.md) §2).

## 2. Scope

| Component | Repository | Version read | Runs where |
|---|---|---|---|
| Core server, engines, SDKs (Python, TS, Go, Rust), GitHub Action | qwed-verification (this repository) | `main` 4183871a, updated for the changes up to 22.0.0 | Operator's server; integrator's process |
| MCP server | `qwed-mcp` | 0.3.0 | User's machine, beside an MCP client |
| Agent-to-agent gateway | `qwed-a2a` | 0.3.0 | Operator's server or in-process |
| Commerce checkout guards | `qwed-ucp` | 0.5.0 (PyPI; Express middleware on npm) | Merchant's web server |
| OpenAI Responses guards | `qwed-open-responses` | 0.6.2 (PyPI, npm) | Integrator's process |
| Finance checks | `qwed-finance` | 3.0.1 | Integrator's process |
| Legal checks | `qwed-legal` | 0.5.1 | Integrator's process |
| Tax checks | `qwed-tax` | 0.4.0 | Integrator's process |
| IaC checks | `qwed-infra` | 0.4.0 | Integrator's process or CI |
| Dashboard | `qwed-dashboard` | 0.2.0 (early work in progress) | Static site in the user's browser |

Out of scope here: QWED Security (the GitHub app), the website, the hosting of
any deployment. No repository above provisions the core server's database,
Redis, TLS or container runtime; `qwed-infra` checks infrastructure code written
by AI and does not deploy QWED (`qwed-infra/README.md`).

**One structural fact shapes the rest:** none of the integration or domain
packages imports `qwed` or calls a QWED server. Each decides locally with its own
engines. A fix in the core does not reach them, and their verdicts are not the
core's verdicts.

## 3. Reference flows

### Flow A: application → QWED API

```
model output ─▶ application ─▶ POST /verify/{math,code,sql,logic,...}  (x-api-key)
                                   │
                                   ├─ engine decides: VERIFIED / UNVERIFIABLE / BLOCKED
                                   ├─ VERIFIED is signed (ES256 attestation); if signing fails → BLOCKED
                                   ├─ admission: ADMIT or not
                                   └─ audit row (HMAC hash chain); if the write fails → HTTP 500, no result
application ◀──────────────────────┘
   acts only on ADMIT (and, to be sure, checks the attestation against /.well-known/jwks.json)
```

Sources: `src/qwed_new/api/main.py`, `src/qwed_new/core/trust.py`,
`src/qwed_new/core/attestation.py`, `src/qwed_new/core/audit_logger.py`.

Which routes carry an admission (`src/qwed_new/api/main.py`):

| Admission in the response | Routes |
|---|---|
| Yes | `/verify/code`, `/verify/math`, `/verify/sql`; `/verify/natural_language` and `/verify/logic` (never `ADMIT`) |
| No | `/verify/stats`, `/verify/fact`, `/verify/image`; `/verify/rag`, `/verify/process` (advisory); `/verify/consensus` (advisory, never `VERIFIED`) |

### Flow B: agent tool call

```
model response ─▶ qwed-open-responses guards ─▶ tool runs only if every guard passes
                      (in-process; strict_mode on by default)

MCP client ─▶ qwed-mcp ─▶ risk gateway ─▶ execute_python_code
                            (off unless QWED_MCP_TRUSTED_CODE_EXECUTION=true)
```

Hosted tools (web search, code interpreter) have already run when a Responses
output arrives; no guard can stop them (`qwed-open-responses/README.md`).

### Flow C: agent → agent

```
agent A ─▶ POST /a2a/intercept (API key bound to agent identity) ─▶ verdict + ES256 JWT
agent B ◀─ message delivered by the caller, who must check `admissible`
```

`qwed-a2a` returns a verdict; it does not forward the message
(`qwed-a2a/README.md`). Only `VERIFIED` is admissible, and only the finance
engine produces it (`protocol/schema.py`).

### Flow D: AI checkout

```
agent ─▶ merchant server ─▶ qwed-ucp middleware (POST/PUT/PATCH on /checkout, /cart, /payment)
                               └─ 422 on failure ─▶ payment provider only on pass
```

Paths that do not match are not checked (`qwed-ucp/README.md`).

### Flow E: domain checks in-process

```
application ─▶ qwed-finance / qwed-legal / qwed-tax / qwed-infra ─▶ result object
```

No server, no attestation from the core. Some results are signed or hashed by
the package itself (section 6).

## 4. Assets

| Asset | Where | Why it matters |
|---|---|---|
| **The admission decision** | Every component | The whole product. A wrong `ADMIT` lets an unproven action run. |
| Attestation signing key | `QWED_SIGNING_KEY` / `QWED_SIGNING_KEY_FILE` (core); `QWED_A2A_SIGNING_KEY_PEM`; `QWED_ATTESTATION_SECRET` (ucp, HS256) | Whoever holds it can mint "verified" results. |
| Audit chain key | `QWED_AUDIT_SECRET_KEY` | With database write access, the chain can be rewritten ([Assurance case](ASSURANCE_CASE.md) §3). |
| JWT and API-key lookup secrets | `QWED_JWT_SECRET_KEY`, `QWED_API_KEY_LOOKUP_SECRET` | Sessions and key lookup. |
| Tenant API keys, agent tokens | Database, stored as keyed hashes (`core/models.py`, `api/main.py`) | Access to verify routes and an org's data. |
| Verification log | `VerificationLog` table (`core/models.py`) | Holds full query text: code, SQL, claims, model output. **Can contain personal data.** |
| Agent activity | `AgentActivity` table | Inputs and outputs; not chained or signed. |
| LLM provider keys | Environment (`config.py`) | Spend and data sent to providers. |
| Reference tables | Domain packages | A stale rate, limit or statute turns a right check into a wrong `VERIFIED`. |

## 5. Actors

1. **The model.** Its output is untrusted: possibly wrong, possibly steered by a
   prompt injection to look right.
2. **An outside user of the integrator's product**, who shapes the model's input.
3. **A tenant** with a valid API key or session: may probe other orgs, burn
   resources or try to make a result look admitted.
4. **An unauthenticated client** of a public deployment: sign-up, health,
   JWKS, webhooks.
5. **An integrator who misconfigures QWED**: turns a fail-open flag on, gates on
   the wrong field, runs several workers with per-process state.
6. **An operator or insider** with database or key access.
7. **A compromised dependency or build** (PyPI, npm, container image, GitHub
   Action).

## 6. Threats by component

Status: **Held** (control in place) · **Partial** (in place with a
known limit). Findings from this review that are not yet fixed are reported
privately to each repository and are not listed here; they are added once fixed.

### 6.1 Core server (this repository)

The core's own countermeasures are listed in the
[Assurance case](ASSURANCE_CASE.md) §2–3 and are not repeated here. This table adds what that file does not cover. Paths in it are under `src/qwed_new/`.

| Threat | Control | Status |
|---|---|---|
| Server starts without its secrets and runs insecurely | Missing `QWED_JWT_SECRET_KEY`, `QWED_API_KEY_LOOKUP_SECRET` (or equal to the JWT secret), `QWED_AUDIT_SECRET_KEY` or `QWED_CORS_ORIGINS` stops start-up (`auth/security.py`, `api/main.py`) | Held |
| No signing key configured | Server logs a warning and generates an **ephemeral** key; attestations then fail after a restart and on other replicas (`core/attestation.py:605-633`). A configured but unusable key stops start-up. | Partial: fail-closed for the verifier of an old token, but a production deployment can run unnoticed on an ephemeral key |
| Engine error read as success | An engine exception on a verify route returns `BLOCKED` and writes an audit row; an audit write failure returns 500 with no result. A code or fact timeout, and a malformed request, return an HTTP error (503, 4xx) instead: no result and no audit row (`api/main.py`, `/verify/code`, `/verify/fact`). No server path returns `VERIFIED` or `ADMIT` on error was found. | Held: nothing is admitted on error, though a timeout leaves no audit row |
| SQL verdict for the wrong dialect | A `dialect` must be a known dialect's name, or the request gets 400 (a batch item fails with no verdict). Without one, the query is read as SQLite and the response carries a `sql.dialect_omitted` warning (`core/sql_dialects.py`, `api/main.py`, `core/batch.py`). | Partial: QWED does not check which dialect the database speaks; the verdict holds only for the dialect named |
| Timeouts | Math worker → `UNVERIFIABLE`; code and fact → 503; batch items marked failed | Held |
| Sandbox unavailable | Docker missing → `BLOCKED` for stats and consensus | Held |
| Cross-org access | Org comes from the key, never the request (`core/tenant_context.py`); admin and compliance routes are scoped to the caller's org | Held |
| Rate-limit bypass | Limits are per worker process (`core/rate_limiter.py:136-150`): N workers allow N times the limit. Redis is used only by the control-plane policy engine, with an in-memory fallback. | Partial |
| Open sign-up | Anyone can create an org and become its owner (`auth/routes.py:70-150`); per-IP limit only | By design for self-service; operators of a closed deployment need a way to turn it off *(to confirm whether one exists)* |
| Data sent to an LLM provider | natural_language, logic, consensus, agent verify, stats (code generation) and fact (when a provider is named) send query text to the configured provider (`core/router.py`, `core/stats_verifier.py`, `core/fact_verifier.py`) | Integrator's choice; documented here |
| Personal data at rest | Verification log keeps full query text and model output | Partial: retention and deletion are the operator's duty |
| Weakening switches | `QWED_SKIP_ENV_INTEGRITY_CHECK`, `QWED_CORS_ORIGINS=*`, `QWED_ENABLE_AUDIT_SEED=1`, `QWED_LEAK_FEEDBACK_SEND_RAW=true`, `require_attestation: false` on verification-context routes | Documented here; each is off by default |

### 6.2 Clients: SDKs, integrations, GitHub Action

| Threat | Control | Status |
|---|---|---|
| A client reports "verified" the server did not admit | TS, Go and Rust require `admission == ADMIT`, `VERIFIED` and a non-empty `proof_ref` (`sdk-ts/src/client.ts:947`, `sdk-go/qwed.go:278`, `sdk-rust/src/lib.rs:194`). | Held |
| Forged attestation accepted | SDKs verify against JWKS or pinned keys; JWKS only over https or loopback. No SDK checks the attestation in its default verify call. | Held, but opt-in in every SDK: the caller must call the check (`verifyAttestation` in TypeScript, `VerifyAttestation` in Go, `verify_attestation` in Rust and Python) |
| The GitHub Action's Verification Context is passed on as an admitted result | The Action has no issuer key, so its `verification_context` output is an unsigned v1.0 document, even when its `admission` is `ADMIT`. `action.yml` and the README say a consumer following the QWED Security integration contract treats it as `DENY`, and `qwed context resolve` refuses it (`attestation_required`) (#838). | Held for a consumer that follows the contract; one that trusts a resolvable `proof_ref` alone can still admit it |
| GitHub Action passes a refused result | Fails the step on a non-admitted result unless `fail_on_findings: false`. Exception: `verify-process` is a keyword lint, not an admission gate. It always reports `UNVERIFIABLE` and `DENY`, and fails the step only when an IRAC step or milestone is missing, so a passing step there does not mean an admitted result (`action_entrypoint.py`, `action.yml`). A completed scan with findings is `VERIFIED` and `DENY` (ADR-003, #841), so `action.yml` and the README say to gate on `admission == 'ADMIT'`, never on `verdict`. | Held by default, except `verify-process`, which never admits. A workflow that sets `fail_on_findings: false` and gates on `verdict` passes a scan with findings |
| An integration passes on an output QWED refused | With `block_on_failure=True`, the LangChain callback and the CrewAI agent raise `QWEDVerificationBlocked` for an output QWED did not verify or could not check, before the caller or the next task gets it; model streaming and tools that are not QWED tools are refused (`qwed_sdk/langchain.py`, `qwed_sdk/crewai.py`). Not gated in LangChain, which sends the callback no event for them: chunks a runnable that is not a model yields during `stream`, and a chat model's v3 event stream without token callbacks. Fixed in 18.0.0 (GHSA-fw54-g3rr-hvhm); earlier releases ignored the option | Held from 18.0.0 with `block_on_failure=True`. The gaps are listed in the CHANGELOG, among them CrewAI's event bus, a task guardrail of the caller's own, agents that are not QWED agents, and a LangChain completion served from its cache |
| API key and queries read on the network | The Python SDK makes a client only for `https://`, or `http://` to this machine, unless `allow_insecure_http=True` (`qwed_sdk/client.py:120`, #816, 18.0.0), and sends plain http to this machine straight there, whatever proxy is set (`qwed_sdk/attestation.py:137`, #852). The TypeScript SDK does the same unless `allowInsecureHttp: true`, checks each request's URL again and follows no redirect (`sdk-ts/src/client.ts:374`, #829); on Node it sends plain http to this machine with `node:http`, not `fetch`, so no proxy Node is told to use sees it (`sdk-ts/src/client.ts:119`, #856). The Go SDK checks each request's URL by the same rule unless `WithAllowInsecureHTTP()`, and follows no redirect (`sdk-go/transport.go:66`, #828). The Rust SDK does as the Go SDK does, unless `with_allow_insecure_http()` (`sdk-rust/src/transport.rs:57`, #830), and sends plain http to this machine straight there, whatever proxy the environment names | Held by default in TypeScript, Go and Rust from 19.0.0, and in Python too: 18.0.x checked only the URL a client was made with, and with a proxy set for plain http sent requests for this machine to it (the opt-in allows `http://` to another machine for requests, never another scheme and never the key fetch: such a client verifies attestations only with pinned keys). TypeScript up to 21.0.0, where Node was told to use `HTTP_PROXY` (`NODE_USE_ENV_PROXY=1` or `--use-env-proxy`) and `NO_PROXY` did not name this machine, sent requests to this machine to that proxy (#856) |
| QWEDLocal | Maths and logic never return `verified`, and a check that passes `engine_timeout` is `UNKNOWN`, neither consistent nor inconsistent (#716); code goes through `CodeVerifier` and `admission_decision`; cache answers only the exact stored text; a model's SymPy expression may call an allowed function but not pass one as a value (`src/qwed_new/core/model_expression.py:403`) | Held from 22.0.0: up to 21.0.0 a function passed as `cls=` ran the model's text as Python in the maths worker (GHSA-f779-mxc5-p58f) |

### 6.3 qwed-mcp

| Threat | Control | Status |
|---|---|---|
| Model runs arbitrary code on the user's machine | `execute_python_code` is off unless `QWED_MCP_TRUSTED_CODE_EXECUTION=true` (`security/risk_gateway.py:125-140`, `tools.py:128-130`). When it is on, code runs only if every module, builtin and attribute it reaches is on an allowlist (`engines/python_allowlist.py`), then in a subprocess in isolated mode with a stripped environment and a timeout (`tools.py:124-180`). That is a static check and process hygiene, not a sandbox: memory is not limited (`README.md:116`). | Held by default; trusted mode runs code on the host |

### 6.4 qwed-a2a

| Threat | Control | Status |
|---|---|---|
| Spoofed sender | Over HTTP the sender is taken from the API key, not the body (`protocol/endpoints.py:311-317`) | Held over HTTP; library callers must bind identity themselves |
| Untrusted agent | `QWED_A2A_TRUSTED_AGENTS` unset → every request denied; trust boundary `default_allow=False` | Held |
| Error or timeout read as pass | Timeout, saturated pool and engine exceptions return `ERROR`, not admissible; `block_on_error=False` is ignored | Held |
| Unsigned verdict | Signing failure → 503 | Held |
| Token replay across workers | The jti registry is per process by default (`crypto.py:537-541`) | Partial: multi-worker deployments need a shared registry |
| Code and logic checks | Known gaps documented (`README.md:185, 215`): string-matching logic, code guard misses some routes | Partial, documented; these payloads never reach `VERIFIED` |

### 6.5 qwed-ucp

| Threat | Control | Status |
|---|---|---|
| Malformed checkout passes | Python middleware answers empty, non-JSON and non-object bodies and guard exceptions with 422 (`middleware/fastapi.py:169-212`). Express answers those bodies with 422 and a guard exception with 500 (`middleware/express/qwed-ucp-middleware.js:60-103, 208-220`) | Held |
| Checkout totals that do not add up | Express parses amounts as exact decimals and refuses empty or non-array totals, a missing subtotal or total, and unknown or duplicate total types (`qwed-ucp-middleware.js:312-419`). Fixed in 0.5.0 (GHSA-mccg-p55f-q8fp); earlier versions passed such checkouts | Held from 0.5.0 |
| Fail-open by configuration | `block_on_failure=False` needs `acknowledge_fail_open=True` (`middleware/fastapi.py:118-131`); in Express `blockOnFailure: false` needs `acknowledgeFailOpen: true` (`qwed-ucp-middleware.js:43-55`) | Held |
| Path-gate bypass | Both gates match the path the router uses, plus its raw and prefixed spellings, without case, compatibility forms or zero-width characters; Python verifies a path it cannot read (`middleware/fastapi.py:32-64, 238-248`), Express checks the full `originalUrl` so a mount prefix changes nothing (`qwed-ucp-middleware.js:124-206`). Released in 0.5.0 (QWED-AI/qwed-ucp#40, QWED-AI/qwed-ucp#43, QWED-AI/qwed-ucp#45). Paths outside the configured fragments are not checked | Held from 0.5.0 |
| Attestation replay | Consume-once tokens. The default registry lives in one process and refuses new ids when full; guards in several processes or hosts must be given one shared `consumed_registry` (`guards/attestation.py:100-250`) | Held with a shared registry; per process by default |
| Insecure secret | No `QWED_ATTESTATION_SECRET` → random secret only with `allow_insecure` or `QWED_DEV_MODE=1` | Held |

### 6.6 qwed-open-responses

| Threat | Control | Status |
|---|---|---|
| Guard error lets a tool call through | Exceptions fail under `strict_mode` (default on); zero guards and unknown `*_call` items fail closed (`core.py`) | Held |
| Fail-open by configuration | `block_on_failure=False`; in streaming it turns the trust boundary off (`README.md:432-434`) | Documented; off by default |
| Forged result | `VerificationResult` has no signature; its binding hash only detects a mismatch (`README.md:420-427`, core #319) | Partial, documented |

### 6.7 Domain packages

| Threat | Package | Status |
|---|---|---|
| Caller-supplied facts trusted | `qwed-finance`: `verify_sanctions_check` trusts the caller's `is_on_sanctions_list` flag (`compliance_guard.py:538-570`) | Documented here |
| Forged `VERIFIED` | `qwed-tax`: `proof_ref` is an unkeyed hash (`diagnostics.py:52-61`, tracked in QWED-AI/qwed-tax#104). `qwed-finance`: receipts are HMAC-signed only when `QWED_RECEIPT_SIGNING_KEY` is set. | Partial, documented |
| Heuristic read as proof | `qwed-legal` marks citation, jurisdiction and IRAC heuristic and never `VERIFIED`; `qwed-tax` advisory checks are excluded from the verdict | Held |

### 6.8 qwed-infra

| Threat | Control | Status |
|---|---|---|
| Unprovable network path admitted | NetworkGuard models only subnets, route tables (internet gateway or local routes) and security groups, and returns `UNVERIFIABLE` for anything else, including NAT, NACLs, peering, transit gateways, endpoints and prefix lists (`guards/network_guard.py:40-58`) | Held |
| Forged attestation | Since 0.3.0, placeholder attestation strings no longer admit; callers must use `enforce_trust_decision()` | Held |
| Attestations after restart | Ephemeral in-memory key only; registry in memory (`attestation.py:53-155, 242`) | Partial, by design for now |

### 6.9 qwed-dashboard

| Threat | Control | Status |
|---|---|---|
| Session theft by script injection | Bearer token in `sessionStorage`; no `innerHTML` in `src`; **no script CSP in the repo**, headers depend on the host. The README asks the host to send `frame-ancestors 'none'` and `X-Frame-Options: DENY` against framing (`README.md:89-103`) | Partial |
| Role escalation in the UI | The UI does not gate by role; the server's 401/403 does | Held (server-side) |
| Key exposure | New key shown once, never stored; an admin key asked for on older servers stays in memory only | Held |

## 7. What an integrator must do

1. Route every model output that can start an action through QWED, and act only
   on `ADMIT` (core) or `admissible` (a2a). A status alone is not an admission.
2. Configure `QWED_SIGNING_KEY` in production; check attestations against
   pinned keys where results cross a trust boundary. Pass the original query
   and the expected audience to the check: every SDK compares the query hash
   and the audience only when the caller gives them, and without them a
   validly signed answer to another query, or one issued for another
   audience, passes.
3. API rate limits apply per worker process (`core/rate_limiter.py`) and have
   no shared store: N workers allow N times the limit. For a global limit,
   run one worker or put a shared limiter in front of the API. With more than
   one worker, use a shared replay registry where the component offers one
   (section 6). Batch jobs are held in each
   worker's memory (`core/batch.py`) with no shared store: a job's status is
   readable only on the worker that created it, and a poll that reaches
   another worker gets 404. Run batch verification on a single worker, or
   route a job's polls to the worker that created it.
4. Leave every fail-open option off (`block_on_failure=False`,
   `acknowledge_fail_open`, `QWED_MCP_TRUSTED_CODE_EXECUTION`,
   `fail_on_findings: false`, the SDKs' options that allow plain
   http, such as Python's `allow_insecure_http=True`).
5. Pin package versions and container digests; the supported core line is
   22.0.x only ([SECURITY.md](../SECURITY.md)).
6. Decide retention for the verification log: it holds query text.
7. Name the `dialect` your database speaks on every `/verify/sql` request and
   batch SQL item: the same query text can mean something else in another
   dialect.

## 8. Sources

- This repository: [Assurance case](ASSURANCE_CASE.md), [SECURITY.md](../SECURITY.md), `src/qwed_new/api/main.py`,
  `src/qwed_new/core/{diagnostics,control_plane,trust,attestation,audit_logger,rate_limiter,tenant_context,models}.py`,
  `src/qwed_new/auth/`, `qwed_sdk/{models,langchain,crewai,qwed_local,attestation}.py`,
  `sdk-ts/`, `sdk-go/`, `sdk-rust/`, `action_entrypoint.py`.
- Each other repository: its `README.md`, `CHANGELOG.md`, `SECURITY.md` where
  present, and the files named in section 6.
