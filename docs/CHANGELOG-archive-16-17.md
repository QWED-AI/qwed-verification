# Changelog archive: 16.0.0 to 17.0.3

Versions 16.0.0 to 17.0.3. Newer versions are in [CHANGELOG.md](../CHANGELOG.md),
15.0.0 to 15.0.1 in [CHANGELOG-archive-15.md](CHANGELOG-archive-15.md),
13.0.0 to 14.0.0 in [CHANGELOG-archive-13-14.md](CHANGELOG-archive-13-14.md),
11.0.0 to 12.0.0 in [CHANGELOG-archive-11-12.md](CHANGELOG-archive-11-12.md),
9.0.0 to 10.0.0 in [CHANGELOG-archive-9-10.md](CHANGELOG-archive-9-10.md),
and 8.0.0 and earlier in [CHANGELOG-archive.md](CHANGELOG-archive.md).

## [17.0.3] - 2026-12-16

A patch release. It fixes one advisory found in the project's own review:
about 16 slow requests at once, from any valid API key and below every rate
limit, stopped the whole server for every organisation. A request kept its
database connection while a model or an engine ran, and the next one waited
for a connection on the event loop. Read "Upgrading to 17.0.3" below. No
verdict changes, no `proof_ref` changes, and there is no new setting.

### Upgrading to 17.0.3

- **From 17.0.2:** nothing to change. There is no database change, no token
  format change and no new setting.
- **Three answers change,** all for requests that raced or were not yet
  recorded:
  - two sign-ups for one email or organisation name at the same time: the
    second is answered 400, as when the name was taken before (it was 500);
  - two re-issues of one agent's token at the same time: the one that lost
    is answered 409 (both were 200, and one token did not work). A library
    caller of `AgentRegistry.reissue_agent_token` gets None for it;
  - a poll of a batch (`GET /verify/batch/{job_id}`) shows an item as
    `pending` until its audit row is written.
- **From 16.0.0 or earlier:** "Upgrading to 17.0.0", below, applies as it
  is written. Install 17.0.3 where it says 17.0.0.
- **From before 16.0.0:** also read "Upgrading to 16.0.0", below. Upgrade
  every process that shares the database together, as an earlier server
  cannot verify an audit row a later one wrote; and if you keep `proof_ref`s
  as identifiers, follow its rules for them.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v17@v17.0.3`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v17.0.3`.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 17.0.3 is on PyPI, so its link opens from
then. It affects the server from 8.0.0, the oldest release measured, to
17.0.2, with SQLite and with PostgreSQL; upgrading is recommended.

- **Slow requests no longer stop the whole server
  ([GHSA-cxc2-m85p-hpmg](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-cxc2-m85p-hpmg),
  medium).** A request kept its database connection until it ended, the
  wait for a model or an engine included, and an API key was looked up on
  the event loop. The pool has 15 connections, so with about 16 slow
  requests at once the next one waited for a connection on the event loop,
  and nothing else ran: no request could finish and give its own back.
  `/health` did not answer for 30 seconds or more, and some requests were
  answered 500, for every organisation. Any valid API key could cause it,
  below every rate limit, and so could ordinary load with a slow model. No
  verdict was wrong and no data was disclosed.
  - The connection is given back once the caller is known, before an engine,
    a model or a password hash runs (`release_connection` in
    `core/database.py`).
  - No route waits for the database on the event loop: the key and session
    checks and the routes that only read or write the database run in worker
    threads, and none holds a connection while it waits for a thread. Audit
    entries are appended in a thread of their own, so a slow append does not
    keep other requests from being authenticated.
  - An agent's daily cost is added by the database. It was read and written
    back, so calls that end together, which now can, would have counted once.
  - Two sign-ups for one email or organisation name at the same time: the
    second is answered 400, as when the name was taken before. It was a 500.
  - Two re-issues of one agent's token at the same time: the one that lost is
    answered 409. Both were answered 200, and one of the tokens did not work.
    `AgentRegistry.reissue_agent_token` returns None for it.
  - A poll of a batch (`GET /verify/batch/{job_id}`) shows an item only once
    its audit row is written; until then it is `pending`. It was shown with
    its verdict while the row was still being written, and if that failed
    the verdict had already been given.
  - No other answer changes, and there is no new setting.
  - Regression tests: `tests/test_db_connections_released.py` holds every
    route that uses the database to both rules, and a new route has to be
    added to it.

## [17.0.2] - 2026-12-15

A patch release. It fixes one advisory found in the project's own review:
one authenticated request with a number or a boolean where the statement to
verify belongs (on PostgreSQL also a list) broke its organisation's audit
chain, and every later verification of that organisation was answered 500.
Such a request is now answered 400, and a chain that was broken this way
works again after upgrading, but for the few cases the entry below names.
Read "Upgrading to 17.0.2" below. No verdict on a statement that is text
changes, and no `proof_ref` changes. The soundness eval has 207
known-answer claims, 0 accepted wrongly.

### Upgrading to 17.0.2

- **From 17.0.1:** nothing to change if you send statements as text. There
  is no database change and no token format change.
- **Send the statement as text.** A number, a boolean, a list or an object
  as the `expression` of `/verify/math`, the `code` of `/verify/code`, the
  `query` or `schema_ddl` of `/verify/sql`, or the `claim` or `context` of
  `/verify/fact` is answered 400. A number or `true` as the statement was
  answered 200 with `BLOCKED` before. One `/verify/batch` item whose `query`
  is not text, or of an unknown `type`, refuses the whole batch. The
  `context` of `/verify/math` is still an object, under the rule of 17.0.0
  (#783).
- **If an organisation is answered 500, "audit persistence failed", for
  this reason:** upgrade every replica that shares the database. There is
  no repair to run. A replica still on 17.0.1 or earlier keeps refusing
  while the broken row is the newest in the chain, and can write another.
  An organisation whose broken row is one of the few cases named at the end
  of the entry below is still answered 500 after upgrading, and QWED has no
  tool that repairs it.
- **From 16.0.0 or earlier:** "Upgrading to 17.0.0", below, applies as it
  is written. Install 17.0.2 where it says 17.0.0.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v17@v17.0.2`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v17.0.2`.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 17.0.2 is on PyPI, so its link opens from
then. It affects the server from 8.0.0 to 17.0.1; upgrading is recommended.

- **A statement that is not text no longer breaks an organisation's audit
  chain
  ([GHSA-j4mp-cg2p-3fpf](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-j4mp-cg2p-3fpf),
  medium).** `/verify/math`, `/verify/code`, `/verify/sql`, `/verify/fact`
  and `/verify/batch` took the statement to verify from a plain object, so
  a number or a boolean could be sent there (on PostgreSQL also a list). The
  audit entry's hash covered that value; the text column stored its text.
  The row never verified again, and as the logger checks the chain's newest
  entry before each append, every later verification of that organisation
  was answered 500, "audit persistence failed", also after a restart. It
  needed one request with a valid API key. No verdict was forged; other
  organisations were not affected.
  - These routes answer 400, "'<field>' must be text", for a statement
    that is not text (`expression`, `code`, `query`, `schema_ddl`, and the
    `claim` and `context` of `/verify/fact`), and `/verify/batch` answers
    400 for an item whose `query` is not text. A missing, null or empty one
    is answered as before.
  - `/verify/batch` also answers 400 for an item of no known `type`; it
    was a 500.
  - The audit logger refuses a `query` or model output that is not text,
    whoever calls it, and reads each row back from the database and
    checks it before committing it: a row that does not give its own hash
    never becomes the head of a chain.
  - **A chain that was broken this way works again after upgrading, with
    no repair to run.** Such a row is verified as the value its stored
    text came from (`7` as the number, `true` or `1` as the boolean,
    `{1,2}` as the list), against the hash it already holds, which is
    under the HMAC. This covers every number and boolean either database
    stored, with each one's own spelling: integers of up to 4300 digits,
    and floats SQLite rounded to 15 digits (`1/3` as `0.333333333333333`).
  - **Edits this cannot detect.** In a row that was broken this way, a
    change from one database's spelling of the hashed value to another's
    still verifies: `0.333333333333333` to `0.3333333333333333` for `1/3`,
    or `1` to `true`. Any other change fails: the text must be, character
    for character, what SQLite or PostgreSQL writes for that value. A row
    whose `query` was text when it was written is not affected: any edit of
    it fails.
  - **Not recovered**, all on PostgreSQL through `psycopg2`: a list that
    mixed text with numbers, a list that mixed an integer with a float
    written without its exponent (`[1, 1e100]`) or beside an infinity
    (`[1, 2.0, Infinity]`), and a list that held `-0.0`. Their text does
    not say which value was sent.
  - **Two conditions.** An integer with more digits than
    `PYTHONINTMAXSTRDIGITS` allows is not read: if you set it below 4300,
    raise it. And SQLite's versions do not all round alike: a float next to
    a rounding tie (about one in 200) may not verify if SQLite was upgraded
    after the row was written.
  - Regression tests: `tests/test_ghsa_j4mp_audit_query_text.py`.

## [17.0.1] - 2026-12-15

A patch release with no code change. It is the first release of the 17 line
that has packages. 17.0.0 was published as a GitHub release before its
soundness eval report was attached, so the publishing workflows refused it
(the eval gate, #705), as they are meant to, and a published release cannot
be changed. No PyPI, npm or crates.io package, no image and no Go tag of
17.0.0 exists. 17.0.1 is the same code, released with its report.
Everything under 17.0.0 below applies to it, the fixes for the two
advisories included: **read "Upgrading to 17.0.0" before upgrading.** The
soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Upgrading to 17.0.1

- **From 16.0.0 or earlier:** "Upgrading to 17.0.0", below, applies as it
  is written. Install 17.0.1 where it says 17.0.0.
- **The advisories** GHSA-w56v-wqrj-8rxc and GHSA-crm4-94g6-xcxx are fixed
  in 17.0.1, the first version with the fixes that can be installed. They
  are published once 17.0.1 is on PyPI.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v17@v17.0.1`.
  There is no `v17.0.0` of the module.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v17.0.1`. The tag
  `v17.0.0` exists and has no image behind it.

## [17.0.0] - 2026-12-15

A major release. It fixes two advisories found in the project's own review:
the server confirmed a Verification Context document whose JSON text names a
key twice, and the Python SDK admitted a `VERIFIED` response that carried no
`proof_ref`. It carries the first part of the context integrity work (#789):
an input that changes a verdict is in its evidence or is refused, never
ignored. That covers the SQL dialect, a maths `context`, the options of the
library's code and schema verifiers, the statement a token signs, and the
environment a `QWEDLocal` result was cached in. The TypeScript, Go and Rust
SDKs rebuild an engine's `proof_ref`, and the TypeScript SDK resolves a
Verification Context document. The major version is for requests that were
accepted and are now refused (a body that names a JSON key twice, a SQL
dialect that is not a dialect's name, a maths `context` the engine does not
apply) and for `qwed_new.core.cache`, which is removed. The Go module path
ends in `/v17`. Read "Upgrading to 17.0.0" below. The soundness eval has 207
known-answer claims, 0 accepted wrongly.

### Upgrading to 17.0.0

- **Send each JSON key once (GHSA-w56v-wqrj-8rxc).** A request body in
  which any object names a key twice is answered 400 on every route that
  reads its body. It was read by its last value before. So is a body that
  holds more than 256 arrays and objects one inside another.
- **Name a real SQL dialect, or none (#556).** `/verify/sql` answers 400 for
  a `dialect` that is null, empty, not text or not a name sqlglot knows; a
  batch SQL item fails. `postgresql` is read as `postgres`, and a known name
  is read in any ASCII case. With no `dialect` the request still verifies as
  SQLite, and the answer carries the warning `sql.dialect_omitted`: say
  which database you mean.
- **Send a maths `context` only where it is applied (#783).** An identity
  (an expression with `=`) takes none; an expression without `=` takes
  `{"domain": "real"}`. Anything else is answered 400 on `/verify/math`,
  and fails a batch maths item. A batch maths item whose `params` is not an
  object fails too.
- **Python SDK: a response must carry a `proof_ref` to be verified
  (GHSA-crm4-94g6-xcxx).** `is_verified` is true only for a `VERIFIED`
  response with a `proof_ref`. Every QWED server from 8.0.0 sends one, so
  this changes nothing against a genuine server.
- **`qwed_new.core.cache` is removed (#788).** Nothing in QWED used it. If
  you imported it, call the engine, or cache its answer yourself under a
  key that names the engine, its inputs, the `qwed` version and the Python
  version (a code verdict depends on the Python that read the code; #782).
  `qwed_sdk.cache`, which `QWEDLocal` uses, is unchanged.
- **Library callers of `CodeVerifier` and `SchemaVerifier` (#785).** Every
  `SchemaVerifier` `proof_ref` changes, and so does a `CodeVerifier` one
  reached with `trusted_modules` or `bound_names`: the options are in the
  evidence now. A `CodeVerifier` name that is not text is a `TypeError`. No
  `proof_ref` a route returns changes for this.
- **`proof_ref` (ADR-006).** For a route's answers, only these change: a SQL
  query verified under a dialect spelled with whitespace around it now has
  the `proof_ref` the plain name gives. A batch maths item with whitespace
  around it keeps its `proof_ref` and has a new `query_hash`: the token
  signs the text that was evaluated (#784).
- **`QWEDLocal` cache (#782).** Entries written by an earlier release are
  not read; the first call after upgrading computes each answer again.
- **TypeScript SDK:** `verifySQL` sends `'postgres'` when no dialect is
  given (it sent `'postgresql'`, which the server refused), and an empty
  dialect is sent as it is and refused.
- **Go SDK:** the module path is
  `github.com/QWED-AI/qwed-verification/sdk-go/v17`. Change the import.
- **GitHub Action:** `fail_on_findings` given as anything but `false` fails
  the step on findings (#794).
- **No database change, and no token format change.** Tokens issued by
  16.0.0 still verify. The server and the SDKs can be upgraded in any order.

### Security fixes (advisories)

Two advisories, found in the project's own review. They are published on the
repository Security tab once 17.0.1 is on PyPI (17.0.0 has no packages), so
their links open from then. GHSA-w56v-wqrj-8rxc affects the server from 7.1.0 to 16.0.0, and
GHSA-crm4-94g6-xcxx the Python SDK from 8.0.0 to 16.0.0; upgrading is
recommended.

- **A request body that names a JSON key twice is refused
  ([GHSA-w56v-wqrj-8rxc](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-w56v-wqrj-8rxc),
  medium).** JSON lets an object name a key twice;
  Python's `json` keeps the last value and other readers keep the first.
  The routes read a body with `json.loads`, so a Verification Context
  document carrying a genuine attestation could have a second `object`
  written in front of the genuine one. `/verification-context/resolve` and
  `/validate` read the genuine members and answered `resolved: true` and
  `valid: true` for text that a first-wins reader reads as another
  statement. No token was forged and no engine verdict changed.
  - **Every route that reads its body now answers 400** for one in which
    any object names a key twice, before the route, its models, an engine
    or the audit trail see it, and before authentication, whatever its
    method and whatever content type it claims. A body that holds more
    than 256 arrays and objects one inside another is refused the same
    way; the bound is QWED's own, as how deep Python's `json` reads
    differs between Python versions. A body that is not JSON, a form or
    an upload among them, is passed on to its route as before, and a route
    that reads no body is not affected.
  - **A change for callers:** a request that named a key twice was read by
    its last value and is now refused. Send each key once.
  - `qwed context resolve` and `qwed context validate` refuse a document
    file that names a key twice (`invalid_document_file`), and
    `qwed context from-diagnostic` such a diagnostic file.
  - The shared document vectors and the TypeScript SDK's tests hold the
    same rule for a document read from text.
  - If you read a Verification Context document from text yourself, read
    it with a parser that refuses a repeated key, or with the SDK's
    functions that take text. In Python:
    `json.loads(text, object_pairs_hook=qwed_new.core.json_text.unique_keys)`.

- **The Python SDK admits nothing without a `proof_ref`
  ([GHSA-crm4-94g6-xcxx](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-crm4-94g6-xcxx),
  low).** `is_admitted`, which decides
  `VerificationResult.is_verified` for every response the SDK builds,
  admitted a `VERIFIED` response with `is_valid` true and no `admission`
  without asking for a `proof_ref`, and admitted `admission: "ADMIT"`
  whatever the status. The server's rule admits only a result with a
  `proof_ref`, and the TypeScript, Go and Rust SDKs already required
  `VERIFIED`, `ADMIT` and a `proof_ref` together.
  - Now nothing is admitted unless `status` is exactly `VERIFIED` and
    `proof_ref` is a non-empty string; an `admission` that is present must
    be exactly `ADMIT`.
  - A genuine server sends a `proof_ref` with every `VERIFIED` result, so
    its answers are read as before. What changes is a response that was
    altered or forged on its way, or that came from another kind of
    server: `is_verified` is now false for it, also in the LangChain and
    CrewAI tools, which follow `is_verified`.
  - A route that decides no admission (`/verify/image`) is still admitted
    by the server's rule when it carries a `proof_ref`.
  - New shared vectors, `sdk-fixtures/admission/is-admitted.json`, read by
    the Python and TypeScript SDKs' tests, so the rule cannot drift again.

### Added

- **TypeScript SDK: resolve a Verification Context document (#781).**
  `computeDocumentProofRef`, `computeDocumentHash` and
  `resolveDocumentProofRef` rebuild a document's `proof_ref` (spec v1.0
  section 3.3) and its document hash (v1.1 section 3) from the document's
  JSON text, read with the SDK's canonical reader. They are tested against
  the vectors the server's tests read
  (`sdk-fixtures/documents/verification-context.json`). Resolving shows
  that a document is whole, not who issued it, and does not check the
  spec's JSON Schema; the README says so.

- **The TypeScript SDK rebuilds a `proof_ref` (#773).** A consumer in
  TypeScript could read `qwed.proof_encoding` but not act on it: only the
  server and the Python SDK had the canonical encoding.
  - `canonicalJson(value)`, `canonicalJsonOfText(text)`,
    `computeProofRef(value)` and `proofRefOfJsonText(text)`, with
    `CanonicalJsonError` (a `reason`) and `PROOF_ENCODING`. Text is read by
    the SDK's own reader, not `JSON.parse`, which keeps the last value of a
    repeated key and rounds integers past 2^53.
  - The Go SDK has the same: `CanonicalJSON`, `CanonicalJSONOfText`,
    `ComputeProofRef`, `ProofRefOfJSONText` and
    `ProofEncodingCanonicalJSON`, refusals wrapping `ErrCanonicalJSON`
    (`ErrNotJSON`, `ErrNonFinite`, `ErrInexactInteger`, `ErrLoneSurrogate`,
    `ErrDuplicateKey`, `ErrUnsupportedValue`). Its own reader too:
    `encoding/json` keeps a repeated key's last value, replaces a lone
    surrogate with U+FFFD and rounds integers past 2^53 in a `float64`.
    A number of any length reads as its nearest double, rounded once:
    `strconv.ParseFloat` caps an exponent at 10,000, so it read
    `0.` + 99,999 zeros + `1e100000`, which is 1, as 0. A `float32` and a
    nil `[]any` or `map[string]any` are refused: each would say two
    things.
  - The Rust SDK has the same: `canonical_json`, `canonical_json_of_text`,
    `compute_proof_ref`, `proof_ref_of_json_text`,
    `PROOF_ENCODING_CANONICAL_JSON` and `CanonicalJsonError` (with
    `reason()`). Its own reader too: a `serde_json::Value` keeps a repeated
    key's last value and reads an integer past `u64` as an `f64`. A
    `Number` is read back from its own text, so a wide integer kept by
    `serde_json`'s `arbitrary_precision` feature is refused, not rounded.
    Rust's formatter can round a tie between two shortest forms up
    (`1000000000000000.25` as `...0.3`); the even one is chosen, as RFC 8785
    asks. Nesting is bounded at 128 arrays and objects, `serde_json`'s own
    limit, as the reader recurses.
  - Shared vectors, `sdk-fixtures/encoding/canonical-json.json`: 70 texts with their
    canonical encodings, written by hand from the spec and RFC 8785 (the
    RFC's own examples, numbers of 100,000 digits, a 768-digit midpoint
    between two doubles, and a tie between two shortest forms among them),
    and 29 texts to refuse. The server's
    tests and the TypeScript, Go and Rust SDKs' read the same file.

### Changed

- **An option that changes a library verifier's verdict is in its evidence
  (#785).** Hardening, for callers of the library; the server's routes use
  the default configuration and their answers are unchanged.
  - `CodeVerifier(trusted_modules=..., bound_names=...)` changes which code
    is admitted, and neither was in the evidence, so two configurations
    gave one `proof_ref` for verdicts reached under different rules. A
    configuration that is not the default is now named in the evidence of
    `verify_code`, `verify_python_deep` and `verify_batch`, under
    `configuration`, as sorted lists.
    A name that is not text is now a `TypeError` when the verifier is built:
    it named no module and no variable, and its text need not be the same
    twice. The code sandbox answers UNVERIFIABLE for a context whose key is
    not text.
  - `SchemaVerifier`'s evidence, and `verify_ucp_transaction`'s, name
    `strict`, `currency` and `enable_math_delegation`.
  - **`proof_ref` (ADR-006):** every `SchemaVerifier` `proof_ref` changes,
    and so does a `CodeVerifier` one reached with `trusted_modules` or
    `bound_names`. No route returns either: `SchemaVerifier` has no route,
    and the routes build `CodeVerifier` with neither option. A
    `CodeVerifier` `proof_ref` under the default configuration, and so
    every `proof_ref` of `/verify/code`, is unchanged.

- **What `QWEDLocal` caches is bound to the environment that computed it
  (#782).** Hardening; no supported release served a stale verdict. A cached
  answer was found by the exact query, the provider, the model and a policy
  constant bumped by hand, so a release that tightened `CodeVerifier`
  without the bump would have answered `SAFE` from the cache for up to 24
  hours, and 16.0.0 returned a `proof_ref` that 15.0.1 had cached, in the
  earlier encoding.
  - The cache key of `verify_code`, `verify_math` and `verify_logic` now
    also holds the Python version, implementation and platform, the installed
    `qwed_sdk` and `qwed_new` versions, and the engine's library (SymPy for
    maths, Z3 for logic). A change of any is a miss: after an upgrade or a
    downgrade, nothing cached before is read.
  - When one of those versions cannot be read, the answer is computed and
    not cached.
  - `verify_code`'s evidence has `proof_encoding`, which says how its
    `proof_ref` was computed.
  - Everything cached before this release is a miss once. No API change;
    the exact-query binding of 13.0.2 (GHSA-44m4-j26j-rg3w) is as it was.

- **A key named twice in one object is refused by the canonical encoding
  (#773).** `canonical_json_of_json_text` kept the last value, as
  `json.loads` does, so the hash was of text that says something else. RFC
  8785 reads I-JSON, which has no repeated keys. An engine's evidence text
  with one (none writes it) is hashed as given, with no encoding named, as
  for any text the encoding cannot hold. Every other `proof_ref` is
  unchanged.

### Removed

- **`qwed_new.core.cache` is removed (#788).** The module
  (`VerificationCache`, `RedisCache`, `get_cache`, `cached_verify`,
  `CacheBackendMode`) had no caller in the server, the SDKs, the
  integrations or any other QWED repository; only its own tests imported
  it, and no route served a result from it. Its key left out the engine,
  the result type and the QWED version, so a caller of the library could
  be answered with another engine's result for the same text, or with one
  from before an upgrade.
  - **Breaking for a library caller who imports it:** the import now
    fails. Nothing replaces it; call the engine, or cache its answer
    yourself under a key that names the engine, its inputs, the `qwed`
    version and the Python version.
  - Also removed from `qwed_new.core.redis_config`, which only that module
    used: `invalidate_redis_client`, `CacheKeys.verification_key` and
    `CacheKeys.VERIFICATION`, and the result lifetimes of `CacheTTL`. Rate
    limiting still uses Redis as before.
  - The SDK's own result cache, `qwed_sdk.cache` (used by `QWEDLocal`), is
    another module and is unchanged.

### Fixed

- **`fail_on_findings` fails closed (#794).** The action compared the input to
  `"true"` by exact match, and every other value turned the gate off: `no`,
  `0`, `off`, `False`, `yes`, `1`, an empty value. Only `false` turns it off
  now, in any case and with surrounding spaces ignored; any other value,
  including `no`, `0`, `off`, `yes`, `1` and an empty one, leaves the gate on.
- **A console that cannot show a status line no longer ends a `verify_*` call
  (#651).** `QWEDLocal` wrote its status lines with emoji; a redirected
  Windows stream under cp1252 raised `UnicodeEncodeError` from `print`, and
  the error left `verify_logic` instead of a result. The lines now go through
  `_status()`, which writes the same line with the characters the stream
  cannot take replaced, and drops the line when even that fails — a closed
  pipe (`OSError`), a bad encoding name (`LookupError`) or an invalid value
  (`ValueError`) included. It no longer takes the name of the builtin, so a
  later `print(..., file=sys.stderr)` keeps its arguments.
- **A maths `context` is applied or refused, never ignored (#783).**
  `/verify/math` read one key of `context` on one path and dropped the rest
  without a word. `sqrt(x**2) = x` with `{"assume": "x > 0"}` was answered
  disproven, with the same `proof_ref` as without it: true for unrestricted
  `x`, and not the problem asked. It failed closed: no claim was admitted
  that should not be.
  - No context is applied to an identity (an expression with `=`), which is
    decided for unrestricted symbols, so any key there is refused,
    `{"domain": "real"}` included. An expression without `=` applies
    `{"domain": "real"}` and refuses every other key and value. No context,
    `null` and `{}` are the same.
  - **A caller who sends a context the engine does not apply now gets a
    refusal.** `/verify/math` answers 400 and names the key; a
    `/verify/batch` maths item fails with no verdict;
    `/verification-context/from-diagnostic` answers `inputs_invalid`
    (`BLOCKED`) and does not run the engine; the engine called directly is
    `BLOCKED` with `math.unsupported_context`. No SDK sends a maths context.
  - A batch maths item applies `{"domain": "real"}` in `params.context`, as
    the route does; it was ignored there.
  - An answer reached under a context names it in
    `developer_fields.context_applied`.
  - QWED does not apply assumptions: a claim that holds only under one
    (`x > 0`) cannot be sent as an identity with the assumption beside it.
  - No `proof_ref` changes.

- **A token signs the statement its engine evaluated (#784).** A verdict
  token's `query_hash` is the SHA-256 of what the verdict is about.
  - **Batch maths:** a `/verify/batch` maths item was evaluated without the
    whitespace around it and signed with it. It signs the text it
    evaluates, as `/verify/math` does. **`query_hash` changes** for a batch
    maths item written with whitespace around it; a token issued for one
    before did not match the text evaluated. Its `proof_ref` is unchanged.
    To restate such a token on `/verification-context/from-diagnostic`,
    send the text evaluated, which the item's answer gives in
    `developer_fields.query`; the item's text with its whitespace is
    answered `BLOCKED`.
  - **Natural-language maths and logic:** the signed statement, and the
    logic evidence, were built from the response after it is made safe to
    display (markup removed, `& < > " '` escaped). No signed token was found
    with a changed statement, as the maths engine, the maths whitelist and
    the logic DSL each refuse text the sanitiser would change, but nothing
    else kept it so. Both now come from what the engine was given. What a
    response shows is made safe as before. No `proof_ref` or `query_hash`
    changes for a result these routes return today.

- **A SQL dialect that is not a dialect's name is refused, not read as
  another one (#556).** A SQL verdict holds for one dialect, and the dialect
  is in the evidence, but a `dialect` of `null` or `""` was read as
  sqlglot's generic dialect, which is no database's, and the verdict did not
  say so. Hardening and correctness: no query was found admitted that every
  one of SQLite, PostgreSQL and MySQL refuses.
  - `/verify/sql` answers 400 for a `dialect` that is null, empty, not text
    or not a name sqlglot knows; a `/verify/batch` SQL item fails with no
    verdict; `/verification-context/from-diagnostic` does not run the engine
    (`inputs_invalid`, `BLOCKED`). `SQLVerifier.verify_sql` returns `BLOCKED`
    with the new `sql_verifier.unsupported_dialect`; `verify_batch` is
    `BLOCKED` in its usual shape, each result with that constraint.
    `SQLGuard.verify_query` refuses with `UNSUPPORTED_DIALECT`.
  - A name is plain ASCII: a no-break or zero-width space beside it, a
    letter from another script (`ѕqlite` with a Cyrillic `ѕ`) and settings
    after it (`"mysql, normalization_strategy = lowercase"`) are refused.
    Some of these were read as the dialect before.
  - A known name is read in any ASCII case, with ASCII whitespace around it,
    and `postgresql` is read as `postgres`. `SQLITE`, `MySQL` and
    `postgresql` were refused before as unknown.
  - Every SQL answer has the dialect used in `developer_fields.dialect`.
  - Without `dialect`, `/verify/sql` and batch SQL items still verify as
    SQLite, and the answer now has `warnings` with the code
    `sql.dialect_omitted`: the verdict holds for SQLite only. A later major
    release requires `dialect`. `QWEDClient.verify_sql` sends `"sqlite"`
    unless told otherwise, so it gets no warning; pass your database's
    dialect. `SQLVerifier` and `SQLGuard` still default to `postgres`.
  - **TypeScript SDK:** `verifySQL` sent `'postgresql'` when no dialect was
    given, a name the server refused, so every such call was `BLOCKED`. It
    sends `'postgres'`, and an empty dialect is sent as it is and refused,
    not replaced by the default. A released TypeScript SDK still sends
    `'postgresql'` for a dialect that is missing or empty, and a server with
    this change verifies it as PostgreSQL.
  - **CrewAI and LangChain:** `QWEDSQLTool(dialect="")` and
    `QWEDVerificationCallback(sql_dialect="")` replaced an empty dialect
    with `"sqlite"`. It is sent as it is and refused; only `None` is
    `"sqlite"`.
  - **`proof_ref` (ADR-006):** the evidence holds the one name, so a query
    verified with `" sqlite"`, `"sqlite "` or another spelling with
    whitespace around it has a new `proof_ref`, the one `"sqlite"` gives; a
    token issued for such a spelling is `not_reproduced` on
    `from-diagnostic`. `SQLVerifier.verify_batch` is the same. A `proof_ref`
    for a dialect given by its exact name, or not given, is unchanged.

- **Badges escape every value they show (SnykCode `python/XSS`).**
  `qwed_new.api.badges` put the label, message, color, status and engine
  into its SVG as given, so `/badge/custom?message=<script>...` returned an
  SVG that runs script when a browser opens it, and a quote in the label or
  color added an `onload` attribute. The QWED server does not mount this
  router and never has, so no QWED deployment served it; an application that
  mounted `create_badge_router()`, or called the badge functions with
  untrusted values, did.
  - Text is XML-escaped, quotes too. A label, message, status or engine that
    is not a string, holds a character XML 1.0 cannot (a control character,
    U+FFFE, U+FFFF or a lone surrogate), or is longer than 100 characters
    (`MAX_BADGE_TEXT`) is refused (`BadgeError`). The limit is on the
    caller's value, before a badge lowercases a status or puts `QWED ` before
    an engine. The routes answer 400 with a fixed message, or 422 for
    `/badge/custom` text over the limit.
  - A color must be `#rgb` or `#rrggbb`; an empty one is refused, and only
    an omitted one gets the preset.
  - Every badge response carries `Content-Security-Policy: default-src
    'none'` and `X-Content-Type-Options: nosniff`.
  - Tests: `tests/test_badges_svg_escaping.py` (markup, quotes, comments,
    CDATA, entities, look-alikes, zero-width and control characters, the
    length limit, colors, and each route mounted in an application).

## [16.0.0] - 2026-12-11

A major release. It finishes #578: an audit record can be re-checked from the
record itself. Each row stores the engine releases of the server that wrote
it and the evidence its `proof_ref` hashes; every engine's `proof_ref` is in
one canonical encoding, named in the token; a stored token is checked at its
record's time; and a signed checkpoint of the chain head shows when the
newest entries were removed. The major version is for one change: **the same
evidence now gives a different `proof_ref` than in 15.0.1**, and
`proof_ref` is a public field. [ADR-006](adr/ADR-006-proof-ref-versioned-commitment.md)
records what a `proof_ref` is from now on: a commitment to evidence under a
named encoding, not a permanent identifier. SymPy and SQLGlot are capped
below their next major, and `API_KEY_SECRET` is no longer required. The Go
module path ends in `/v16`. Read "Upgrading to 16.0.0" below. No advisory is
fixed in this release. The soundness eval has 207 known-answer claims, 0
accepted wrongly.

### Upgrading to 16.0.0

- **`proof_ref` values change (#578).** An engine's `proof_ref` was SHA-256
  of `json.dumps(evidence, sort_keys=True)` (and, on the natural-language
  maths path, of a Python dict repr). It is now SHA-256 of the evidence in
  the canonical encoding of spec v1.0 section 3.3 (no whitespace, keys
  sorted by UTF-16 code units, non-ASCII kept, numbers as RFC 8785 writes
  them), and the verdict's token says so: `qwed.proof_encoding` is
  `"canonical-json-1"`. Almost every result with evidence gets a new value
  for the same evidence. Unchanged: evidence given as a string (hashed as
  given), evidence the canonical encoding cannot hold (hashed as before,
  with no `proof_encoding` in the token), and the `proof_ref` and
  `document_hash` of Verification Context documents (canonical since spec
  v1.0).
- **What a `proof_ref` is** ([ADR-006](adr/ADR-006-proof-ref-versioned-commitment.md)).
  A commitment to the evidence under the encoding its token names, immutable
  for its record. It is not a version-independent identifier: a later
  encoding or hash algorithm gives new values, under a new name, in a major
  release.
- **Records made before 16.0.0** are not rewritten and still verify:
  - an audit row keeps its `proof_ref`, and its entry hash still verifies;
  - a token keeps its `qwed.proof_hash`. With no `qwed.proof_encoding`, it
    is read as the earlier encoding: `/verification-context/from-diagnostic`
    re-runs the engine and compares in that encoding;
  - the SDKs of 15.0.1 and earlier verify 16.0.0 tokens: the token format
    is still 1.1, and they ignore the claim they do not know.
- **If you keep `proof_ref`s as identifiers** (deduplication, a lookup key,
  a join between systems): from 16.0.0 the same evidence has another value.
  - Identify a verification by its record: the audit entry's id, or the
    token's `jti`.
  - Compare a `proof_ref` only with its own token's `qwed.proof_hash`, or
    with a hash you compute from the evidence in the encoding the token
    names. Do not compare values of different encodings.
  - To link records of the same evidence across the change, recompute from
    the evidence. Rows written from 16.0.0 store it (`proof_evidence`) when
    it is at most 64,000 characters; for longer evidence the row records
    only its length (`proof_evidence_chars`), so keep that evidence yourself
    if you need to link it. Rows written before 16.0.0 store none, so their
    old values cannot be mapped to new ones.
- **Upgrade every process together.** Do not run 15.0.1 and 16.0.0 side by
  side behind one load balancer or on one database:
  - a 15.0.1 server cannot verify an audit row 16.0.0 wrote (its entry hash
    covers `engine_versions` and `proof_evidence`, as with #484, #307 and
    #528), so `verify-trail` reports it as failed;
  - a 15.0.1 server given a 16.0.0 token at
    `/verification-context/from-diagnostic` recomputes the `proof_ref` in
    the earlier encoding, finds it differs, and answers `BLOCKED`
    (fail-closed, never a looser match).
- **Database:** the new nullable columns `VerificationLog.engine_versions`,
  `proof_evidence` and `proof_evidence_chars` are added at startup; there is
  no migration to run.
- **Dependencies (#583):** `sympy>=1.13,<2` and `sqlglot>=28.0.0,<31`.
  Installing 16.0.0 into an environment with a release outside these ranges
  replaces it with one inside them. SymPy 1.12 is no longer allowed (it read a claimed `0.0` in a
  matrix as an exact zero).
- **`API_KEY_SECRET`** (#670) is ignored if set, and no longer required.
- **New, optional:** `GET /audit/checkpoint` and `POST /audit/checkpoint/check`
  (admins), the token type `qwed-checkpoint+jwt`, `at` on the Python, TypeScript,
  Go and Rust SDKs' attestation checks, and the CLI commands
  `qwed audit checkpoint` and `qwed audit check-checkpoint`. Nothing existing
  needs them.
- **Go:** import `github.com/QWED-AI/qwed-verification/sdk-go/v16`.
- **Docker:** images are signed, as from 15.0.0; `SECURITY.md`, "Verifying
  the server image", says how to check one.
- **Not yet:** the TypeScript, Go and Rust SDKs cannot rebuild a canonical
  `proof_ref` from evidence, or read a checkpoint (#773).

### Removed

- **`API_KEY_SECRET` is no longer required (#670).** `Settings` refused to
  load without it, and nothing read it: API keys and agent tokens are keyed
  with `QWED_API_KEY_LOOKUP_SECRET`, sessions with `QWED_JWT_SECRET_KEY` and
  the audit chain with `QWED_AUDIT_SECRET_KEY`, each still required where it
  is used. On a fresh install `qwed init` and `qwed doctor` import the
  settings first, so both stopped before init could generate the server's
  secrets. The variable is ignored if set, so an existing `.env`, Compose
  file or Kubernetes secret keeps working; it is gone from the examples,
  Compose, the Kubernetes secret example, the Dockerfile's notes, the README
  and CI.

- **The unused `passlib` dependency.** Nothing imports it: passwords are
  hashed with `bcrypt` directly, and API keys with keyed HMAC-SHA256
  (`hash_api_key`). Dependabot offered passlib 1.9.6, whose
  PyPI project now points to a fork (`notypecheck/passlib`) that published
  its first releases on that name in November 2026, after 1.7.4 in 2020. A
  password-hashing package that QWED does not use should not take that
  change into the server image.

### Added

- **A signed checkpoint of the audit chain head (#578).** The chain
  detected an edited, reordered or removed entry between the ones that
  remain, but not the removal of the newest ones: the shorter chain still
  verified, and nothing in QWED kept its head anywhere else.
  - `GET /audit/checkpoint` (admins) verifies the organisation's trail and
    signs its newest chained entry (id and hash) and the number of chained
    entries up to it, as a `qwed-checkpoint+jwt` token (format 1.0, ES256,
    the attestation key). A trail with a failed entry, or with no chained
    entry, gets none (409). Keep it outside the database.
  - `POST /audit/checkpoint/check` (admins) says whether the trail still
    holds one: the checkpoint verifies (now, or at `at`, its `issued_at`,
    for a kept one), names this organisation, and the trail still has its
    head entry, unchanged, and exactly its number of chained entries up to
    it. Otherwise `reason` says which failed; `trail_verifies` says whether
    every chained entry verifies now.
  - `qwed audit checkpoint --server URL --output FILE` (an admin's token in
    `--token` or `QWED_ACCESS_TOKEN`) saves one; it sends the token only over
    https or to this machine, and does not overwrite an existing file.
  - Offline: the Python SDK's `verify_checkpoint` and `checkpoint_holds`
    (against the rows of `/audit/export`), and `qwed audit check-checkpoint
    CHECKPOINT --export CSV (--jwks-file | --server)`. One export holds at
    most 1,000 rows, so a longer trail is checked on the server or with
    joined exports. The TypeScript, Go and Rust SDKs do not read checkpoints.

- **A token kept with a record can be checked after it has expired
  (#578).** Attestations live for 24 hours by default and 30 days at most,
  and every check refused an expired one, so a token stored with an audit
  row stopped verifying long before the row was read, even with the key
  that signed it.
  - The server's `verify_attestation`, the Python SDK's `verify_attestation`
    and `verify_document_attestation` (and the clients' methods), the
    TypeScript SDK's `verifyAttestation`, the Go SDK's `VerifyAttestation`
    and the Rust SDK's `verify_attestation` take a time to check the token
    at: `at` (Unix seconds, or a timezone-aware `datetime` or a `Date`),
    `AttestationOptions.At`, `AttestationOptions::at`, each kept as precise
    as given. `qwed context validate` and `resolve` take `--at` (Unix
    seconds, a fraction allowed, or an ISO 8601 time with its offset), and
    so do `/verification-context/validate` and `/resolve` (`at` in the body,
    a number) and the Python clients' `validate_verification_context` and
    `resolve_verification_context`, which check it locally and send it.
  - At that time the token must have been issued (`iat`), valid (`nbf`,
    where it has one) and not yet expired (`exp`), each widened by the
    leeway; and the time cannot be later than now, whatever the leeway. The
    signature, key, issuer, format and what the token binds are checked as
    without it. Check a stored token at its row's time, which the audit
    chain covers, never at a time the token or its holder gives.
  - Changed for callers that do not pass a time either: a leeway that is
    not a finite, non-negative number of seconds a float can hold is
    refused by the Python and TypeScript SDKs (a NaN leeway made every time
    check pass), a negative one by the Go SDK, and a `now` that is not a
    finite number by the TypeScript SDK.
  - The key that signed it must still be in the JWKS given: run the server
    with a configured signing key (`QWED_SIGNING_KEY`, the same on every
    replica), since an ephemeral one is replaced on every restart, and save
    its JWKS before rotating it. The four SDK READMEs say so.
  - The Python SDK compares these times exactly (as fractions), so no
    rounding moves a time across a bound and no number too large for a
    float raises; `--at` keeps up to nine decimal places as written.

- **An audit row stores what its `proof_ref` is the hash of (#578).** A row
  stored the result, with its `proof_ref`, but not the evidence the
  `proof_ref` is the SHA-256 of, so the `proof_ref` could not be rebuilt
  from the row; every string in the result was cut to 1,000 characters; and
  `/verify/code` stored the first 200 characters of the code as the row's
  query, though the `proof_ref` and the token bind all of it.
  - Every VERIFIED result carries the text its `proof_ref` hashes (the
    evidence in the encoding the token names, or the earlier one). The new
    nullable `VerificationLog.proof_evidence` stores it up to 64,000
    characters (`MAX_STORED_PROOF_EVIDENCE_CHARS`, the row's own bound, #339),
    and `proof_evidence_chars` its length either way, so a longer one is
    recorded as not stored, not missing. A row without a `proof_ref` has
    neither. Every route, the agent route and batch items store it; the
    natural-language routes take it from the control plane only if its
    SHA-256 is the `proof_ref`.
  - Both are covered by the entry hash. Rows hashed before still verify
    while both are null; setting either on such a row, or changing or
    clearing either on a newer one, fails verification. As before, an older
    release cannot verify a row hashed this way: upgrade every process
    together.
  - `/audit/logs/{log_id}` and both CSV exports return both. An existing
    database gets the columns at startup.
  - `/verify/code` stores the whole code as the row's query, as every other
    route stores its statement. The audit log, and its exports, now hold the
    whole code (and the evidence holds it too, up to the bound), where they
    held its first 200 characters: treat them as being as sensitive as the
    code sent to `/verify/code`.
  - Strings in the stored result are kept whole while the row fits its
    64,000 characters, and cut to 1,000 only when it does not, so the row
    keeps its structure (status, `proof_ref`) rather than becoming a
    preview.

- **Each audit row records the engine releases installed in the server
  that wrote it (#578).** A row carried QWED's own version
  (`verifier_version`, #484) and nothing about SymPy, SQLGlot or z3-solver,
  though within the ranges #583 allows one QWED version can run different
  releases of them, and they decide verdicts. The value is the process's
  inventory, the same on every row whether or not the route ran a given
  engine. It does not say which engine ran; nor does the row's `domain`,
  which is the label the writer passed (the route's verification type, or
  the audit seed's sample label), stored as given.
  - The new nullable `VerificationLog.engine_versions` holds the Python,
    SymPy, SQLGlot and z3-solver releases of the process that wrote the row
    (`core/engine_versions.py`), as canonical JSON text (sorted keys, no
    whitespace), with the distribution names `requirements-server.txt` and
    the eval report use; an engine that is not installed is null. Every
    writer gets it, in or outside a request.
  - The entry hash covers that text. Rows hashed before it was covered still
    verify while it is null; setting it on such a row, or changing or
    clearing it on a newer row, fails verification. As with #484, #307 and
    #528, an older release cannot verify a row hashed this way: upgrade
    every process together.
  - `/audit/logs` and `/audit/logs/{log_id}` return it as stored text, as
    they return `verification_result`, and both CSV exports have an
    `Engine Versions` column. It is null (an empty cell) on older rows.
  - An existing database gets the column at startup (`add_missing_columns`).
    Each column is now added in a transaction of its own: two workers
    starting together against a database that lacks a column could both
    try to add it, and the second `ALTER` stopped that worker's startup. A
    failed `ALTER` is not an error when the column is there after it; any
    other failure still stops startup.

### Changed

- **Every engine's `proof_ref` is in one canonical encoding, and the token
  names it (#578).** A `proof_ref` was SHA-256 of
  `json.dumps(evidence, sort_keys=True)`, whose separators, ASCII escaping
  and float spelling are Python's, and the natural-language maths path
  hashed `str(evidence)`, a Python dict repr. A checker in Go, Rust or
  TypeScript could not rebuild either without copying Python.
  - A dict of evidence is now hashed in the canonical encoding Verification
    Context documents already use (spec v1.0 section 3.3: no whitespace,
    keys sorted by UTF-16 code units, non-ASCII kept, numbers as RFC 8785
    writes them), `verification_context.canonical_json`. This covers maths,
    natural-language maths (no longer its repr), logic, code, SQL, schema
    and UCP, image, fact, the batch aggregate and the compliance export.
  - The verdict's token signs how: `qwed.proof_encoding` is
    `"canonical-json-1"`. It is an added claim of token format 1.1; a
    verifier that does not know it ignores it, and `qwed.proof_hash` is
    still the answer's `proof_ref`. The Rust (`QwedClaims`), Go
    (`QWEDClaims`) and TypeScript SDKs' verified claims have an optional
    `proof_encoding`, empty where the token names none; the four SDK
    READMEs say how a `proof_ref` is computed.
  - Evidence the encoding cannot hold (a non-finite number, an integer no
    IEEE-754 double holds exactly, a lone surrogate) keeps the earlier
    `json.dumps` hash, and its token names no encoding. No verdict changes:
    what was refused before is refused, what was VERIFIED stays VERIFIED.
    Evidence nested too deeply to encode is refused (schema and UCP verdicts
    are then BLOCKED, as for evidence they cannot normalize), never hashed
    the earlier way: how much stack is left depends on the caller.
  - `/verify/natural_language`, its agent route and its batch items name
    the encoding too: the control plane passes it beside the diagnostic
    dict, and the route takes only `canonical-json-1` from it.
  - **Values change.** The same request gives another `proof_ref` than
    before, and so does a compliance export regenerated for the same
    period. A stored `proof_ref` from an earlier release is SHA-256 of
    `json.dumps(evidence, sort_keys=True)` (of `str(evidence)` for
    natural-language maths). The SDK contract fixtures carry the new values,
    and a test now pins the maths and code ones.
  - Re-verification (`/verification-context/from-diagnostic`, #733) checks
    a token that names the encoding against the fresh result's canonical
    `proof_ref`, and one that names none (issued before this change, valid
    for up to 30 days) against the `proof_ref` the earlier encoding gives.
    A token that names any other value reproduces nothing. Mixing them
    (a canonical `proof_ref` under a token that names none, or the reverse)
    does not reproduce either.
  - Unchanged: a `proof_data` string is still hashed as given and names no
    encoding, so the agent-state guard's `proof_ref` is still the hash of
    the bytes it commits, and `LogicVerifier`'s library results still hash
    their assertion list.

- **SymPy and SQLGlot are bounded, and CI tests the releases the image runs
  (#583).** Both decide verdicts, and `pyproject.toml` let an install take
  any release from a floor upward, so two installs of the same QWED version
  could decide the same input differently, and CI, which installed from it,
  tested whatever was newest: sqlglot 30.39.0 failed every pull request the
  day it came out (#761).
  - `pyproject.toml` caps each below its next major: `sympy>=1.13,<2` and
    `sqlglot>=28.0.0,<31`.
  - CI's test jobs, CircleCI and the benchmarks install the releases
    `requirements-server.txt`, the server image's lock, pins (now sympy
    1.14.0 and sqlglot 30.35.0), read by `scripts/engine_versions.py`. A new
    release reaches CI and the image through its own Dependabot pull
    request; each engine is offered alone.
  - A new job, "Tests on the lowest SymPy and SQLGlot pyproject.toml
    allows", installs the floors and runs the evals and the suite.
  - The release's soundness eval (`eval.yml`) installs the commit with the
    releases its own lock pins, and its report (`eval-results.json`) names
    the installed SymPy, SQLGlot and z3-solver under `engines`.
  - **Behaviour change:** SymPy's floor is 1.13, not 1.12. SymPy 1.12 reads
    a claimed `0.0` in a matrix as the integer 0, so
    `verify_matrix_operation` decided such a claim as an exact zero: `DISPROVEN`
    for a non-zero result, where 1.13 and later give `INCONCLUSIVE`.
