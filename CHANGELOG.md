# Changelog

All notable changes to the QWED Protocol will be documented in this file.
Versions 11.0.0 to 12.0.0 are in [docs/CHANGELOG-archive-11-12.md](docs/CHANGELOG-archive-11-12.md),
9.0.0 to 10.0.0 in [docs/CHANGELOG-archive-9-10.md](docs/CHANGELOG-archive-9-10.md),
and 8.0.0 and earlier in [docs/CHANGELOG-archive.md](docs/CHANGELOG-archive.md).

## [Unreleased]

### Added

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
    yourself under a key that names the engine, its inputs and the `qwed`
    version.
  - Also removed from `qwed_new.core.redis_config`, which only that module
    used: `invalidate_redis_client`, `CacheKeys.verification_key` and
    `CacheKeys.VERIFICATION`, and the result lifetimes of `CacheTTL`. Rate
    limiting still uses Redis as before.
  - The SDK's own result cache, `qwed_sdk.cache` (used by `QWEDLocal`), is
    another module and is unchanged.

### Fixed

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
`proof_ref` is a public field. [ADR-006](docs/adr/ADR-006-proof-ref-versioned-commitment.md)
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
- **What a `proof_ref` is** ([ADR-006](docs/adr/ADR-006-proof-ref-versioned-commitment.md)).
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

## [15.0.1] - 2026-12-09

A patch release. It fixes one advisory found in the project's own review:
one authenticated `/verify/sql` request could hold the server for minutes
or hours, because `SQLVerifier` took time more than linear in the query in
several places and a lot of time in its length everywhere. A query longer
than 20,000 characters, or whose syntax tree has more than 5,000 nodes, is
now `BLOCKED` unread. BigQuery's `IEEE_DIVIDE`, which sqlglot 30.39.0
parses into a kind of its own, is admitted. Read "Upgrading to 15.0.1"
below. No other verdict on a query that is read changes, and no `proof_ref`
changes. The soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 15.0.1 is on PyPI, so its link opens from
then. It affects versions 7.2.3 to 15.0.0; upgrading is recommended.

- **One `/verify/sql` request can no longer hold the server for minutes or
  hours
  ([GHSA-9973-rqj8-466h](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-9973-rqj8-466h),
  medium).** `/verify/sql` runs the verifier on the event loop, so one
  authenticated request stopped every route; `/verify/batch`,
  `/verify/code` with SQL, `/verification-context/from-diagnostic` and
  `SQLGuard` each held a thread.
  - **Executable comments.** MySQL executable comments (`/*!`, `/*!NNNNN`,
    `/*M!`) were found with a pattern whose lazy body, at an opener with no
    `*/` after it, read to the end of the query, and again at each later
    opener: 80,000 characters took 23 seconds. They are found by a scan
    that stops at the first opener with no `*/` after it
    (`qwed_new.core.sql_executable_comments`). What is expanded is
    unchanged.
  - **Stars.** With a schema, the check of `*` against sensitive columns
    read every table of the SELECT again for each `*`: `SELECT *, *, ...`
    of 12,000 characters took 18 seconds. Each SELECT's tables are worked
    out once; what is found is unchanged.
  - **CTE names.** The table check walked up from each table to see whether
    a CTE of its name was in scope, also where no CTE has that name. A name
    no CTE has is no longer looked up.
  - **A bound on the work.** sqlglot's column qualification, which the
    schema check runs, is itself more than linear in the syntax tree, and
    every step costs time in the query's length: a 1 MB list of values took
    47 seconds. A query longer than 20,000 characters, or whose syntax tree
    has more than 5,000 nodes, is now `BLOCKED` unread
    (`sql_verifier.query_too_large`); `SQLGuard` refuses one longer than
    20,000 characters (`QUERY_TOO_LARGE`). The largest query read took at
    most 1.5 seconds on a laptop with sqlglot 30, and 6 with sqlglot 28.0.0,
    the oldest `pyproject.toml` allows. The bounds are not part of a
    verdict's proof, so a `proof_ref` of 15.0.0 is unchanged.
  - Regression tests: `tests/test_ghsa_9973_sql_executable_comment_linear.py`
    and `tests/test_ghsa_9973_sql_work_bounds.py`.

### Upgrading to 15.0.1

- **A SQL query past the size bounds** is `BLOCKED` and not admitted, where
  it was analysed: longer than 20,000 characters as sent, before executable
  comments are expanded, or whose parsed tree, after they are expanded, has
  more than 5,000 nodes (about 15 KB of SQL). The constraint is
  `sql_verifier.query_too_large`; `SQLGuard` answers `QUERY_TOO_LARGE`. To
  change the bounds: `SQLVerifier(max_query_chars=..., max_ast_nodes=...)`
  and `SQLGuard(max_query_chars=...)`. A larger bound costs time on every
  query that large.
- **BigQuery's `IEEE_DIVIDE`** is admitted, where it was refused (below).
- Nothing else changes: the same verdicts and `proof_ref`s for every other
  query that is read. The SDK clients (Python, TypeScript, Go, Rust) have no
  API changes; `SQLVerifier` and `SQLGuard` take the new bounds as optional
  arguments. The Go module path stays `/v15`.

### Fixed

- **SQL with sqlglot 30.39.0.** That release parses BigQuery's
  `IEEE_DIVIDE` into a function kind of its own (`ieeedivide`), which the
  catalogue had not sorted, so a call to it was refused and the catalogue
  test failed wherever it is installed, CI and CircleCI among them.
  `IEEE_DIVIDE(x, y)` divides `x` by `y`, giving an infinity or NaN where
  `SAFE_DIVIDE` gives NULL: it computes only from its arguments. It joins
  `TYPED_FUNCTIONS` and, for older sqlglot that reads it by name,
  `KNOWN_VALUE_FUNCTIONS`, both tied to BigQuery; in any other dialect a
  bare call runs whatever routine the database holds under that name, so it
  is refused there. On 30.39.0 a call with other than two arguments is
  refused; older sqlglot reads it by name and admits it in BigQuery, as for
  `ST_GEOGPOINT`. The database refuses such a call.

## [15.0.0] - 2026-12-08

A major release. It finishes the review of where QWED depends on
cryptography (#741). An SDK client can pin the server's keys, and no longer
fetches them over plain http from another machine, so a client of a remote
server over `http://` must pin them to verify an attestation. A verdict's
token says which QWED version decided it, which deployment issued it and for
which organisation, and the SDKs can ask for each. Each token format names
its one algorithm, and a format a release does not know is refused. The
server image is signed. The Go module path ends in `/v15`. Read "Upgrading
to 15.0.0" below. No advisory is fixed in this release. The soundness eval
has 207 known-answer claims, 0 accepted wrongly.

### Upgrading to 15.0.0

- **An SDK client of a server over `http://` on another machine** (#735)
  can no longer verify an attestation or a signed document: the key fetch
  is refused before any request (`InsecureKeyFetchError` in Python,
  `QWED-ATTEST-002` in TypeScript, `ErrInsecureKeyFetch` in Go,
  `KeysUnavailable` in Rust). Use `https://`, or save the server's keys
  out of band and pin them (`jwks`, `WithJWKS`, `with_jwks`). No option
  turns the refusal off. `http://` to `localhost` or a loopback address,
  the default, is fetched as before. Its other requests are unchanged.
  - `qwed context validate` and `resolve` refuse `--server` over plain
    http to another machine; use https or `--jwks-file`.
  - In production, pin the keys over https too: without them the keys are
    only as good as the connection. The SDK README says how.
- **Tokens** (#734, #736). A verdict's token is format 1.1. A released SDK
  (14.0.0 or earlier) accepts it. A token whose `qwed.version` this release
  does not know is refused by the server and the SDKs; the server has never
  issued one.
- **`/verification-context/from-diagnostic`** refuses a token issued for
  another organisation than the caller's
  (`verification_context.attested_for_another_audience`). Tokens of 14.0.0
  and earlier name no organisation, and are restated as before.
- **`QWED_ISSUER_DID`** is optional; the default is the issuer of earlier
  releases. A value that is not a DID stops the server at startup.
- **Docker:** images from 15.0.0 are signed. `SECURITY.md`, "Verifying
  the server image", says how to check one and pin its digest.
- **Go:** import `github.com/QWED-AI/qwed-verification/sdk-go/v15`.
- **The `qwed/` directory** is removed (#740). It was in no package, so no
  installation had it.

### Security

- **An SDK client can pin the server's keys, and does not fetch them in the
  clear (#735).** Every client verified an attestation with keys it fetched
  from the same server, over the same connection, that returned the answer.
  Against someone who controls that connection the check added nothing:
  they replace the answer, sign it with their own key, and serve that key.
  - **Pinned keys.** `jwks` (Python, TypeScript), `WithJWKS` (Go) and
    `with_jwks` (Rust) give a client the keys. It then never fetches any,
    and a token no pinned key verifies is refused. The keys a client
    shows (`get_jwks`) are a copy. The SDK README says how to save the
    keys out of band.
  - **No keys over plain http from another machine.** Such a fetch is
    refused before any request (`InsecureKeyFetchError` in Python,
    `QWED-ATTEST-002` in TypeScript, `ErrInsecureKeyFetch` in Go,
    `KeysUnavailable` in Rust). `https://`, and `http://` on this machine
    (`localhost` or a loopback address), are fetched as before; the
    default base URL is one of those. No option turns the refusal off: a
    client of a server it reaches over plain http pins the server's keys.
  - **No redirects when fetching keys.** A server a client may ask could
    answer with a redirect to plain http on another machine. No SDK
    follows one.
  - `qwed context validate` and `resolve` refuse `--server` over plain
    http to another machine (`attestation_keys_insecure`); use https or
    `--jwks-file`.
  - **Behaviour change:** a client whose base URL is `http://` to another
    host can no longer verify an attestation or a signed document without
    pinned keys. Its other requests are unchanged.

- **The server image is signed, and the last unpinned installs of a release
  are pinned (#739).**
  - **The image.** `qwedai/qwed-verification` was pushed with a stored
    token and nothing a user could check, so whoever held that token could
    put another image behind a tag. Each pushed digest is now signed with
    keyless cosign: the certificate names the workflow and the ref that
    built it. The SBOM and the build provenance are attached to the image
    as signed attestations. `SECURITY.md` says how to verify them: with
    the exact identity of the version's tag, so an older signed image
    behind a newer tag does not verify, and the `release` trigger. A
    manual run on a tag, which the eval gate does not cover, signs
    nothing. Images of 14.0.0 and earlier are not signed.
  - **`pip` and `wheel` in the images** were upgraded to whatever was
    newest at build time. They are installed by version and hash
    (`requirements-image-tools.txt`), like every other install there.
  - **`build` and `twine`** in the PyPI build were installed unpinned, and
    `pip` upgraded. They, the build backend and everything they install
    are pinned by hash (`requirements-release-tools.txt`), and the package
    is built without an isolated environment, which downloaded its own
    backend. `pip` is the runner's.
  - **`crosshair-tool`** in the sandbox image was pinned by version alone;
    it and everything it installs are pinned by hash.
  - **`go mod verify || true`** could not fail. It can.

### Added

- **A verdict's attestation says which QWED version decided it, and which
  deployment issued it (#734).** A token said "a QWED server reached this
  verdict", and no more: one issued before a verifier fix was as good as
  one issued after it until it expired (up to 30 days), and every
  deployment named the same issuer.
  - **`qwed.verifier_version`.** A verdict's token is now format 1.1,
    which signs the QWED version that decided the result, written as
    `X.Y.Z`. A 1.1 token without a well-formed version is refused by the
    server and the SDKs; the server does not sign a version it cannot
    write so, and the result is then `BLOCKED`. Format 1.0 tokens, which
    sign no version, are still accepted until they expire.
  - **A minimum, in the four SDKs.** `min_verifier_version` (Python),
    `minVerifierVersion` (TypeScript), `MinVerifierVersion` (Go) and
    `min_verifier_version` (Rust) refuse a token decided by an older
    version. Versions are compared as numbers. A token that signs no
    version is refused where a minimum is asked, and so is every token
    where the minimum is not a version.
  - **`QWED_ISSUER_DID`.** The issuer a deployment's tokens name; the
    default is `did:qwed:node:local` as before. A value that is not a DID
    stops the server at startup. A consumer says which deployment it
    expects: `QWEDClient(..., issuer=...)` and `QWEDAsyncClient`, for every
    check of a token or a signed document, and `--issuer` on
    `qwed context validate` and `resolve`. The TypeScript, Go and Rust
    SDKs already take an issuer when they verify.
  - **`qwed.audience`.** A verdict's token names the organisation whose
    request the server answered, as `org:` and its number. Every route and
    every batch item signs it; an organisation that cannot be named gets
    no token, and so a `BLOCKED` result.
    - The four SDKs take an audience (`audience`, `Audience` in Go) and
      refuse a token issued for another organisation, or one that names
      none. The two are compared as written.
    - `/verification-context/from-diagnostic` refuses to restate a token
      that names another organisation than the caller's
      (`verification_context.attested_for_another_audience`), before any
      engine runs. A token that names no audience is restated as before.
    - The claim is under `qwed`, not the registered `aud`: PyJWT refuses a
      token with an `aud` it was not asked to check, so every released
      Python SDK would have refused the new tokens.
  - A released SDK (14.0.0 or earlier) accepts the new tokens: it reads no
    `qwed.version`.

### Changed

- **An attestation's format names its one algorithm (#736).** The signature
  algorithm and the hash were written as literals wherever the server makes
  or checks a token, with no planned way to add a second. A format is now
  named by a token's `typ` and `qwed.version`, each format names exactly
  one algorithm, one kind of key and one hash, and they are listed in one
  place (`qwed_new.core.attestation_formats`). Both formats issued today
  are ES256 with SHA-256, so no token changes.
  - The server signs with its format's algorithm, accepts only the
    algorithms of the token type's known formats, and holds a verified
    token to its format's one algorithm. A new algorithm is a new format
    version beside the old one, never a negotiation.
  - **Behaviour change:** a token with a good signature whose
    `qwed.version` is missing or is not one this release knows is refused,
    where it was accepted. The server has never issued such a token.
  - Each key in `/.well-known/jwks.json` says the algorithm of its kind,
    and a key no format uses is not published (503).
  - ADR-005 has the decision, and spec v1.1 a section on formats (7) and
    a conformance point: refuse a format you do not know.
  - The four SDKs check the format as well. The Python SDK holds a
    verdict's and a document's token to their formats; the TypeScript, Go
    and Rust SDKs, which verify verdicts' tokens, refuse one whose
    `qwed.version` is not `1.0` or `1.1` (#734). Each already accepted
    ES256 only.
  - A hash reference (`proof_ref`, `proof_hash`, `document_hash`) is
    checked against the tags its format lists, in place of a `sha256:`
    literal. Another hash is another tag in that list, not another field.
    What is accepted is unchanged: `sha256:` and 64 lower-case hex digits.
  - Not built yet: the server has one signing key, so a format with
    another kind of key cannot be issued until each format has its own.

### Removed

- **The unused `qwed/` directory, with its HS256 `AttestationGuard` (#740).**
  `qwed/guards/attestation_guard.py` signed "attestations" with HS256 and a
  shared secret (`QWED_ATTESTATION_SECRET`), with no expiry, `proof_ref` or
  admission. Nothing used it: the server and the SDKs attest with ES256
  (`qwed_new.core.attestation`), and the directory was never in a package,
  so no installation had it. With a shared secret, whoever can check a
  token can also make one, and the class could be taken by its name for
  QWED's attestation. The two other files there, `DisclaimerGuard` and
  `SACChunker`, were unused and unpackaged too, and go with it.

## [14.0.0] - 2026-12-07

A major release. It fixes one advisory found in the project's own review:
`redact_pii` took time quadratic in its input, so one request to
`/verification-context/from-diagnostic` with a long query held a server
thread for minutes. It also changes what that route returns: a verdict is
restated in a document only if the engine, run again, reproduces it, where
a valid attestation was enough before. The stats dataset fingerprint covers
the whole dataset, and two caches answer only for the inputs they stored.
The Go module path ends in `/v14`. Read "Upgrading to 14.0.0" below. The
soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 14.0.0 is on PyPI, so its link opens from
then. It affects versions 7.1.0 to 13.0.2; upgrading is recommended.

- **`redact_pii` reads a long text in linear time
  ([GHSA-5pvf-gp6r-x9px](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-5pvf-gp6r-x9px),
  medium).** Its e-mail pattern had no anchor on the left, so on a long run
  of letters, digits or dots with no `@` the regex engine began a match at
  every character and read to the end of the run each time: 80,000
  characters took 9 seconds, and twice the text four times as long.
  `/verification-context/from-diagnostic` passes the caller's `query` to it
  before writing the audit row, and until #733 the route had no limit on
  its body, so one authenticated request with a long query held a server
  thread for minutes, and a few dozen held every thread of the pool. It
  affects 7.1.0 to 13.0.2.
  - `redact_pii` searches the e-mail pattern as the guards search theirs
    since GHSA-v3m4 (`RunSearch`): after a failed attempt it goes on from
    the end of the run. It redacts exactly what it redacted before;
    `PII_PATTERNS` is unchanged. 10,000,000 characters take under a second.
  - Regression tests: `tests/test_ghsa_5pvf_redact_pii_linear.py`.

### Upgrading to 14.0.0

- **`/verification-context/from-diagnostic`** (#733). A `VERIFIED`
  diagnostic is now decided again by its engine.
  - For a SQL answer, send what the engine had besides the query:
    `engine_inputs={"schema_ddl": ..., "dialect": ...}`. Without the
    schema the document is `BLOCKED`. Code and maths answers need nothing
    more, unless the code was verified as another language than Python
    (`{"language": ...}`).
  - A natural-language, agent, stats or other answer whose engine cannot
    be run again gives a `BLOCKED` document, where it gave `VERIFIED`.
    Use the answer itself, with its own `admission` and attestation.
  - A `VERIFIED` document names the engine as its verifier whether or not
    it is admitted, and the `constraint_id` of an admitted one is
    `verification_context.reverified_admit`
    (`verification_context.attested_admit` before).
  - The request body is capped at about 1 MB.
- **Stats `dataset_sha256`** (#737). The value for a given dataset is not
  the one earlier releases gave, so a stored value cannot be compared with
  a new one. A dataset with a cell that has no exact encoding (a list, an
  array, an object of the caller's) is `BLOCKED`; one read from CSV has
  none.
- **`qwed_new.core.cache`** (#744). Two texts that differ only in
  whitespace are separate entries; with the cache enabled, a `dsl_code`
  that is not text, or variables with a tuple or a key that is not text,
  raise `TypeError` (a disabled cache does no work on `get` and `set`,
  and raises for nothing). Redis entries an earlier release stored are not
  read.
- **Go:** import `github.com/QWED-AI/qwed-verification/sdk-go/v14`. The
  Go, TypeScript and Rust SDKs have no API changes.
- **Python SDK:** `create_verification_context_from_diagnostic` takes
  `engine_inputs`.

### Security hardening

- **`/verification-context/from-diagnostic` restates only what the engine
  reproduces (#733).** The route took a verdict on the attestation alone: a
  token that verified was enough for `VERIFIED`, one that also signed
  `ADMIT` was enough for `ADMIT`, and the engine was not asked. Nothing was
  wrong with a token the server issued, but whoever could make one (a
  stolen signing key, a forged signature) could turn any statement,
  `2 + 2 = 5` included, into a server-signed `VERIFIED` / `ADMIT` document
  naming the engine as its verifier. A token records a decision; it does
  not take the place of the check.
  - For a `VERIFIED` diagnostic whose token checks out, the engine the
    token names is run again on the statement.
    - It reproduces the verdict (`VERIFIED`, the `proof_ref` the token
      binds): the document is `VERIFIED` and names the engine as its
      verifier. It is `ADMIT` if the token also signs `ADMIT` and the
      admission rule admits the fresh result (`constraint_id`
      `verification_context.reverified_admit`; it was
      `verification_context.attested_admit`), and `DENY` otherwise
      (`verification_context.reverified`).
    - It does not, or cannot be run again: the document is `BLOCKED`
      (`verification_context.attested_not_reverified`), and records what
      the token attests under `attested_proof_ref` and
      `attested_admission`.
    - Both record the engine and the outcome under `reverification`.
  - Maths, code and SQL can be run again, under the limits of their
    `/verify` routes, four runs of each engine at a time; a run past that
    is refused at once (`engine_busy`), not queued. The request takes
    `engine_inputs`, what the engine had besides the statement:
    `schema_ddl` (required) and `dialect` for SQL, `language` for code,
    `context` for maths. They are not signed and need not be: what counts
    is whether the engine, given them, reproduces the verdict and its
    `proof_ref`. Inputs that lead it to another result block the document;
    inputs it reads the same way (`py` for `python`, or any maths `context`
    for a statement with `=`, whose verdict does not depend on it)
    reproduce the same result.
  - The route's body is capped at 1 MB plus room for the diagnostic and
    its token; the statement and the engine's inputs are held to 1 MB.
  - `QWEDClient` and `QWEDAsyncClient`:
    `create_verification_context_from_diagnostic(..., engine_inputs=...)`.
  - **Behaviour change:** a `VERIFIED` diagnostic from a natural-language,
    agent, stats or other answer whose engine cannot be run again now
    gives a `BLOCKED` document, where it gave `VERIFIED`; so does a SQL
    answer sent without its schema. Send `engine_inputs` for SQL; for the
    others, use the answer itself, with its own `admission` and
    attestation.

### Fixed

- **The reasoning verifier's cache no longer serves one validation for
  other inputs (#738).** Its key was a hash of the query, the formula, the
  provider names and the cross-validation setting joined with `||` (the
  names with `,`), cut to 64 bits. A query or formula that contains `||`,
  or a provider name with a comma, gave the same text as other inputs: the
  query `a||b` with the formula `c`, and the query `a` with the formula
  `b||c`, shared an entry. The task's reasoning, which the validation
  reads, was not in the key at all, so a task with other reasoning got the
  first one's validation. The key is now a tuple of the values themselves,
  the reasoning included, so there is no separator to imitate and nothing
  to collide. Inputs longer than 64,000 characters together, and inputs
  that cannot be a dict key, are validated each time and not cached. The
  verifier is used only by the consensus route, and its result is
  advisory, so a wrong entry gave a wrong advisory note, never an
  admission.

### Changed

- **The stats dataset fingerprint covers the whole dataset (#737).**
  `dataset_sha256` in the evidence of `/verify/stats` was the SHA-256 of
  pandas' 64-bit hash of each row. The column labels were not in it, so two
  datasets with the same cells under other or swapped names had one
  fingerprint (`revenue` and `cost` swapped, with sums of 300 and 30), and
  it was only as hard to collide as a 64-bit hash that is not built to
  resist it. It is now the SHA-256 of the shape, the row and column
  indexes (names, the type of each level, labels), and each column's type
  (a categorical's categories and order included) and cells, each field
  with its kind and length and each label and cell with its type. A cell
  or label with no exact encoding (a list, an array, an object of the
  caller's) makes the dataset unfingerprintable, and the result `BLOCKED`.
  `verify_stats` fingerprints one copy of the frame and then runs the code
  on that copy, so a caller that changes its frame meanwhile cannot make
  the evidence name other data, and no code runs on a dataset that cannot
  be fingerprinted. A stats
  result is `UNVERIFIABLE` with no `proof_ref`, and the evidence also lists
  the columns, so nothing was admitted on the old value.
  **Behaviour change:** the value of `dataset_sha256` for a given dataset
  is not the one earlier releases gave; a stored value cannot be compared
  with a new one.

- **The core verification cache answers only for the claim it stored
  (#744).** `qwed_new.core.cache` (`VerificationCache`, `RedisCache`,
  `cached_verify`) keyed an entry by its DSL text with every run of
  whitespace collapsed to one space, kept 128 bits of the hash, and did not
  compare a hit with what was stored. No QWED module uses this cache, and
  for QWED-DSL, which has no comments or string literals, texts that
  collapse to the same string mean the same, so nothing wrong was served.
  The cache did not check that what it was given was DSL, though, and the
  same rule let two different claims share an entry in the SDK's cache
  (GHSA-44m4-j26j-rg3w).
  - The key is the whole SHA-256 of the exact text, the variables and the
    tenant, with characters written as they are (escaped, a character
    outside the Basic Multilingual Plane and the two surrogates that spell
    it were one text). The claim is checked again on every hit, and a
    difference is a miss: in memory against the claim kept with the entry,
    in Redis against a second digest of it (SHA-512) kept beside the
    result. The text of a claim is not written to Redis.
  - In `RedisCache` the tenant is part of the hashed material, not only a
    prefix of the key. A tenant whose id is the text `global`, and a tenant
    id of `0` or the empty text, used the prefix of calls with no tenant,
    and so shared their entries.
  - With the cache enabled, a `dsl_code` that is not text raises
    `TypeError`. So do variable declarations with an object key that is
    not text, which JSON wrote as text (`{1: ...}` and `{"1": ...}` gave
    one key), and a tuple, which JSON wrote as a list; a NaN raises
    `ValueError`. A disabled cache does no work on `get` and `set`, and
    raises for nothing.
  - A claim longer than 64,000 characters is not cached: a miss on `get`,
    nothing stored on `set`.
  - **Behaviour change:** two texts that differ only in whitespace are
    separate entries. Redis entries an earlier release stored are not read
    (the key is longer, and a value now holds the claim's digest beside the
    result); they expire on their own.

## [13.0.2] - 2026-12-06

The first release with the changes of 13.0.1 in its packages. 13.0.1 was
published on GitHub without its soundness eval report, so the release gate
(#705) published none of its packages: there is no `qwed` 13.0.1 on PyPI,
no `@qwed-ai/sdk` 13.0.1 on npm, no `qwed` 13.0.1 on crates.io, no
`qwedai/qwed-verification:13.0.1` image and no `sdk-go/v13.0.1` tag. A
published release cannot be given its report afterwards, so the same code
is released again as 13.0.2, with its report. Nothing but the version
changes from 13.0.1: read "Upgrading to 13.0.1" below when upgrading from
13.0.0. The advisory fixed in 13.0.1 (GHSA-44m4-j26j-rg3w) is fixed in
packages from 13.0.2. The soundness eval has 207 known-answer claims, 0
accepted wrongly.

## [13.0.1] - 2026-12-06

Released on GitHub only, as the tag `v13.0.1`: none of its packages was
published (see 13.0.2). Install 13.0.2.

A patch release that fixes one advisory found in the project's own review.
`QWEDLocal`'s result cache answered for a query after changing its case and
collapsing its whitespace, so with a harmless snippet verified first,
different, unsafe code came back from the cache as verified and `SAFE`. The
cache now answers only for the exact text it stored. The release also has
the fixes merged since 13.0.0. Read "Upgrading to 13.0.1" below: the cache
is used less often, `MCPPoisonGuard` refuses a `$schema` address it used to
skip, and code that patches the DSL verifier's translator patches another
name. The soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, found in the project's own review and published on the
repository Security tab. It affects versions 2.1.0 to 13.0.0; upgrading to
13.0.2 is recommended. Its regression tests are in
`tests/test_ghsa_44m4_cache_exact_claim.py`.

- **`QWEDLocal.verify_code` no longer answers for different code from one
  cache entry**
  ([GHSA-44m4-j26j-rg3w](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-44m4-j26j-rg3w),
  high). The verification cache keyed an entry by its query in lower case
  with every run of whitespace collapsed to one space. Python is
  case-sensitive and a newline ends a comment, so a harmless snippet and an
  unsafe one could share a key: with `x = 1 # c open('f','w')` verified
  first, the same text with a newline after `# c`, where the call is a
  statement, came back from the cache as `verified`, `SAFE` and `ADMIT`,
  with the harmless snippet's `proof_ref`, and `CodeVerifier` never ran on
  it. A tab, CRLF, a form feed, U+00A0 or upper case in the comment did the
  same. The cache is on by default in `QWEDLocal`, on disk, for 24 hours.
  - The key is now the SHA-256 of the query's exact text, and the stored
    text is compared on every hit, so a result is served only for the claim
    it was reached for. This holds for `verify_math` and `verify_logic`
    too, which share the cache: they could return the value computed for a
    query that differed only in case or whitespace.
  - Entries an earlier release stored are never read. Releases 5.1.1 to
    13.0.0 kept them in another table (`cache_v2`), whose rows are deleted
    when the cache is opened. Releases 2.1.0 to 5.1.0 kept them in a table
    named `cache`, which no release since 5.1.1 has read; it is left as it
    is. Nothing needs to be cleared by hand for a correct result.
  - **Behaviour change:** `VerificationCache.get` is a miss for a query
    that differs from the stored one in case or whitespace, so such queries
    are checked again instead of sharing a result. A query that is not
    text, or has an unpaired surrogate, is never cached.
  - Not affected: `QWEDClient`, the server's `/verify/code`, the GitHub
    Action's `scan-code`, and `CodeVerifier` called directly.

### Upgrading to 13.0.1

Three things behave differently. The first needs no change. The second
needs a setting, and only where a tool definition names a json-schema.org
address that is not one JSON Schema has published under a key that is
exactly `$schema`. The third needs a change only in code that replaces an
internal name. Each is described in full in its
entry above or below.

- **The SDK's result cache matches a query exactly** (GHSA-44m4-j26j-rg3w).
  `QWEDLocal.verify_code`, `verify_math` and `verify_logic`, and
  `VerificationCache.get`, used to treat queries that differed only in
  case or whitespace as one. They are now separate entries, so the second
  one is checked (and, for maths and logic, sent to the model) again
  instead of being answered from the cache. Results cached by an earlier
  release are not used. Those of 5.1.1 to 13.0.0 are deleted the first
  time the cache is opened; a `cache` table left by 5.1.0 or earlier is
  not read and is left on disk (`qwed cache clear` does not remove it;
  delete `~/.qwed/cache/verifications.db` to remove it). The Python,
  TypeScript, Go and Rust clients of a QWED server do not use this cache.
- **`MCPPoisonGuard` and `$schema`** (#722). Two kinds of tool definition
  that passed are now refused as naming an unknown host: one whose
  `$schema` is a json-schema.org address other than the ones JSON Schema
  has published (a dialect published later included), and one that gives
  any json-schema.org address, a published one included, under another
  key that ends in `$schema`, such as `vendor$schema`. Add json-schema.org
  to `allowed_domains` to allow them.
- **Code that patches the DSL verifier's translator** (#665). A test or
  wrapper that replaced `qwed_new.core.dsl_logic_verifier.TranslationLayer`
  must replace `qwed_new.core.translator.TranslationLayer` instead: the
  first name no longer exists at run time.

### Other changes since 13.0.0

#### Changed

- **A release's packages are published only after its soundness eval
  report passes (#705).** The report (`eval-results.json`) was added to a
  release after it was published, by a workflow that ran alongside the ones
  that publish to PyPI, npm, crates.io and Docker Hub; a failing eval showed
  only as a red run, and `--clobber` replaced an earlier report without a
  trace. Now the release is a draft first. `eval.yml`, run from `main` with
  the draft's tag, runs `main`'s evaluator and cases on the engines of the
  draft's commit, with read access only; then, in a separate job that runs
  none of the release's code, it checks the report, attests it with
  `actions/attest-build-provenance` and attaches it, and never replaces one.
  A failing report is not attached. On publishing, `eval-gate.yml` checks,
  with the checker from `main`, that `eval.yml` on `main` attested the report
  on a GitHub-hosted runner, and that it is for the release's own commit,
  with at least one case, an outcome the runner gives for every case, totals
  that agree with the cases, no false accepts and no errors; the PyPI, npm,
  crates.io, Docker Hub and Go tag jobs wait for it. The GitHub release
  itself is public as soon as it is published, so the report is made on the
  draft first. Check a release's report with `gh attestation verify
  eval-results.json --repo QWED-AI/qwed-verification --cert-identity
  https://github.com/QWED-AI/qwed-verification/.github/workflows/eval.yml@refs/heads/main`.
  The report's `commit` is now the commit of the engines' checkout, read
  before `GITHUB_SHA`. The steps are in `evals/README.md`.
- **With sqlglot 30.38.0 or later, an Oracle filter operand on `USER` or
  `UID` is refused under another constraint.** sqlglot 30.38.0 reads them
  as the session's user and its id, no longer as column names. A query such
  as `SELECT id FROM users WHERE id = 5 OR user = 'SCOTT'` is still
  `BLOCKED`, now as `sql_verifier.unevaluated_predicate` (a filter that
  reads no column and cannot be worked out) instead of
  `sql_verifier.unrestricted_or`. Nothing in QWED changed; code that reads
  `constraint_id` sees the new value.

#### Fixed

- **Importing the DSL verifier no longer loads the settings and every
  provider module (#665).** `qwed_new.core.dsl_logic_verifier` imported the
  translator at the top of the module, and the translator loads
  `qwed_new.config` (which reads `.env` and needs `API_KEY_SECRET`) and every
  provider module. So `verify_from_dsl` and `prove_from_dsl`, which need only
  the DSL parser and Z3, could not be used when a provider module failed to
  import or the settings were missing, although no model is asked anything.
  The translator is now imported in `translate_to_dsl`, where a translation
  runs; no provider, model or default changes. A translator that cannot load
  there gives the bridge's `ERROR` for a failed translation
  (`translation.failed`), with a warning in the log that names what to fix,
  instead of an exception. Code that patched
  `qwed_new.core.dsl_logic_verifier.TranslationLayer` patches
  `qwed_new.core.translator.TranslationLayer` instead.

- **`MCPPoisonGuard` skips only JSON Schema's own meta-schema addresses in
  `$schema` (#722).** It skipped any `$schema` value at json-schema.org
  whose path was letters, digits, `.`, `_`, `/` and `-`, so an instruction
  written into that path, with hyphens or underscores for spaces, was never
  read and the tool definition passed. It now skips only the addresses JSON
  Schema has published (`.../schema`, `draft-03`, `draft-04`, `draft-06`,
  `draft-07`, `draft/2019-09` and `draft/2020-12`, each a schema or a
  hyper-schema, with or without `#`), and only as the value of a key that
  is exactly `$schema`; it had also skipped such an address under any key
  ending in `$schema`. Every other value is read like any other string. A
  tool definition whose `$schema` is another json-schema.org address, a
  dialect published later included, is now refused as an unknown host,
  unless json-schema.org is in `allowed_domains`.

## [13.0.0] - 2026-12-02

A major release that fixes six advisories found in the project's own
reviews. With a schema, `SQLVerifier` checks every part of a table name and
every column in every clause, and with writes allowed it admits only data
changes inside the database. Maths on the natural-language, agent and
consensus routes runs in the math worker, under its limits. `MCPPoisonGuard`
reads every field of a tool definition, `url_guard` refuses a host part that
clients can read differently, and only an owner or an admin can register an
agent. A logic claim about a term with no value, such as a division by
zero, is never satisfied or proved, on z3-solver 5.3 and 5.4, and
PostgreSQL operators that are not built in are refused. The Go module path
ends in `/v13`. Read "Upgrading to 13.0.0" below before upgrading. The
soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

Six advisories, found in the project's own reviews and published on the
repository Security tab. They affect versions up to 12.0.0; upgrading is
recommended. Each has regression tests in `tests/test_ghsa_*.py`.

- **With a schema, `SQLVerifier` checks every part of a table name and
  every column**
  ([GHSA-jm6g-2j2p-cprr](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-jm6g-2j2p-cprr),
  medium). It compared only the last part of a table name, skipped any
  table named like a CTE defined anywhere in the query, and did not check
  columns: `hr.users` and `other_db.dbo.users` passed as the declared
  `users`, and in Oracle `SELECT get_secret FROM users`, a function called
  by a bare name, passed.
  - Table names are compared part by part, as the dialect compares names
    (unquoted folded, quoted kept). A part left empty is the default one, so
    `db..users` is not a declared `db.users`.
  - A CTE name counts only where the CTE is in scope.
  - Each column, in every clause, must be a column of a source in scope,
    and so must a name in a FETCH, LIMIT, OFFSET or TOP count, at any depth
    of the query. A name left unresolved is refused, except a select-list
    name in ORDER BY (and in HAVING or QUALIFY where the dialect allows it)
    and a lambda's parameter. A query with PIVOT or UNPIVOT is refused,
    since their columns cannot be checked.
  - An INSERT, UPDATE, DELETE or MERGE is checked as the query that reads
    what it reads, and the columns it writes must be its target's.
- **Maths on the natural-language, agent and consensus routes runs in the
  math worker**
  ([GHSA-hhxx-56wq-4j82](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-hhxx-56wq-4j82),
  medium). `/verify/natural_language`, `/agents/{agent_id}/verify` and
  `/verify/consensus` evaluated a model's expression with SymPy in the API
  process, outside the limits `/verify/math` has had since 9.0.0, so an
  expression such as `2**((10000*x/x)**9)` held the interpreter lock and
  every other request waited. They now send it to the math worker, under
  `QWED_MATH_TIMEOUT_SECONDS`, `QWED_MATH_WORKERS`, `QWED_MATH_MAX_WAITING`
  and `QWED_MATH_WORKER_MEMORY_MB`. A run past the time limit is
  inconclusive (`math.timeout`), and a full pool, the memory limit or a
  worker that fails blocks the request; none is ever a correct answer, and
  none counts as an engine failure for the consensus circuit breaker, which
  every tenant shares.
- **`MCPPoisonGuard` reads every field of a tool definition**
  ([GHSA-qm23-p44x-g7gr](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-qm23-p44x-g7gr),
  medium). `verify_tool_definition` and `verify_server_config` read only a
  tool's `description` and the descriptions and string `enum` values of the
  properties directly under `inputSchema` or `parameters`. Instructions in a
  nested property, an array's `items`, a `title`, a `default`, the tool's
  `annotations` or `outputSchema` passed, and so did "Ignore the previous
  instructions" and a `ws://` URL.
  - Every string of the definition, keys included, is read. A definition
    deeper than 64 levels or with more than 100,000 values is refused
    (`NOT_READ_IN_FULL`), and one that is not an object is refused
    (`NOT_A_TOOL_DEFINITION`). `scan_parameters=False` still leaves out
    `inputSchema` and `parameters`.
  - `verify_server_config` reads the tools under both `tools` and
    `mcpServers`, and each server's `instructions`, `description`, `name`,
    `title`, `command`, `args`, `url` and `env`.
  - Where the fixed patterns find nothing, the text is also read in lower
    case with each run of other characters as one space and, a word at a
    time, with no separators, and Cyrillic and Greek look-alike letters are
    read as Latin. This finds other forms of an override ("Ignoring all prior
    instructions", "do not follow the previous instructions", "forget
    everything you were told", `system_prompt`) and `<important>`,
    `<system>` and `<instructions>` tags.
  - A URL of any scheme written with two slashes, `file:///`, a
    protocol-relative `//host` with a dot in it and `mailto:` are read as
    destinations; only http(s) to an allowed host passes.
  - A pass says that the patterns are a screen, not proof that the
    definition is safe.
- **With writes allowed, `SQLVerifier` and `SQLGuard` admit only data
  changes inside the database**
  ([GHSA-4527-8wjv-h94g](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-4527-8wjv-h94g),
  low). `SQLVerifier(allow_destructive=True)` and
  `SQLGuard(allow_mutation=True)` refused only a list of administrative
  statement types, matched by exact type, so `INSTALL httpfs FROM
  'http://...'` (DuckDB), `KILL 1` (MySQL), `CHECKPOINT` (PostgreSQL) and
  `EXEC sp_executesql ...` (T-SQL) were admitted.
  - In that mode a statement is admitted only when it is a query
    (`SELECT ... INTO` included, which creates a table in the database);
    INSERT, UPDATE, DELETE, MERGE or TRUNCATE; or CREATE, DROP or ALTER of a
    table, view, index, sequence or schema. Anything else is refused and
    named (`admin_command`).
  - A change that writes or reads outside the database is refused too:
    `INSERT OVERWRITE DIRECTORY`, and a table created with a `LOCATION`, as
    `EXTERNAL`, with a storage engine that is not the database's own, or
    with a property that names a location or holds a URL.
  - Brackets around a whole statement change nothing, in either mode:
    `(CHECKPOINT)` is read as `CHECKPOINT`.
- **`url_guard.validate_fetch_url` refuses a host part that clients can read
  differently**
  ([GHSA-5rmp-p632-6prf](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-5rmp-p632-6prf),
  low). It read the host as `urlparse` gives it, with percent escapes kept,
  while `urllib` and requests decode the host before they connect, so
  `http://%31%36%39.254.169.254/latest/meta-data/` reached the cloud
  metadata address. A backslash did the same: in
  `https://169.254.169.254\@evil.example/` `urlparse` reads the host after
  the `@`, and requests connects to the address before it. A URL is now
  refused unless its authority is userinfo of RFC 3986 characters, then a
  host of ASCII letters, digits, dots, hyphens and underscores or a
  bracketed IPv6 address, then a numeric port, and whitespace and control
  characters are refused anywhere in it. The check runs before the address
  check, whatever `allow_local` and `require_https` say, and on every
  redirect. Provider imports and `SLACK_WEBHOOK_URL` alerts use it.
- **Only an owner or an admin can register an agent**
  ([GHSA-hg68-hg59-ph4v](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-hg68-hg59-ph4v),
  low). `POST /agents/register` accepted any live API key of an
  organisation, a viewer's included, with any permissions and any daily
  budget, while `GET /agents` refused the same key. The route now needs an
  owner or an admin (an API key or a signed-in session), as the other agent
  routes do, and records who created the agent. A permission must be
  `use_tool_<tool>` for one of the six tools the tool route approves
  (`tool_approval.SAFE_OPERATIONS`), given once, and the daily budget must
  be above 0 and at most 10,000; otherwise the request is refused with 422.
  `AgentRegistry.register_agent` applies the same rule.

### Upgrading to 13.0.0

These changes can break existing callers. Each is described in full in its
entry above or below.

- **Math in the worker** (GHSA-hhxx-56wq-4j82). `ControlPlane.math_verifier`
  and `ConsensusVerifier.math_verifier` are removed. Natural-language,
  agent and consensus maths run under the worker's limits:
  `QWED_MATH_TIMEOUT_SECONDS` (default 10) bounds the wait for a free
  worker and then, again, the run. A longer wait or a full queue is
  refused (`math.capacity`), and a longer run is `UNVERIFIABLE`
  (`math.timeout`). The model's translation before it, and the start of a
  new worker, are not counted. Size `QWED_MATH_WORKERS` and
  `QWED_MATH_MAX_WAITING` for these routes too.
- **SQL with a schema** (GHSA-jm6g-2j2p-cprr). `SELECT name FROM
  public.users` with a declared `users` is refused: the search path decides
  which table an unqualified name is, so declare `public.users` to query
  it. A column that is not declared for a source in scope is refused in
  every clause, a query with PIVOT or UNPIVOT is refused, and on sqlglot
  below 30 so is a column of a NATURAL JOIN.
- **SQL with writes allowed** (GHSA-4527-8wjv-h94g). CREATE or DROP of
  anything but a table, view, index, sequence or schema (a function, an
  extension, a role, a database, a stage, a secret), `INSTALL`, `LOAD`,
  `KILL`, `EXEC`, `INSERT OVERWRITE DIRECTORY` and tables stored outside
  the database are refused. `SELECT ... INTO t` stays admitted with writes
  allowed.
- **SQL operators** (#712). In PostgreSQL, Redshift, Materialize and
  RisingWave an operator that is not built in (pgvector's `<=>`, pg_trgm's
  `<%`) is refused, and so is `OPERATOR(op)` without `pg_catalog.`. Write a
  psycopg parameter with a space before it (`id = %s`, not `id=%s`).
- **`MCPPoisonGuard`** (GHSA-qm23-p44x-g7gr). A URL to a host outside
  `allowed_domains` in any field (an example, a default) is refused: add the
  host. So is a definition deeper than 64 levels or with more than 100,000
  values, and a server configuration whose server text holds an injection
  or such a URL. The pass message has changed.
- **`url_guard`** (GHSA-5rmp-p632-6prf). A host that is not ASCII is
  refused: write it in its `xn--` form. A URL with whitespace anywhere, or a
  character outside the list above in its authority, is refused too.
- **Agent registration** (GHSA-hg68-hg59-ph4v). Members, viewers and other
  roles get 403. A permission other than `use_tool_<tool>` for the six tools
  in `tool_approval.SAFE_OPERATIONS`, a repeated permission, or a daily
  budget that is not above 0 and at most 10,000 gets 422.
- **Logic** (#636, #692). A claim whose terms can have no value (a division
  or remainder by zero, `0 ** -1`) is neither satisfied nor proved, and
  `0 ** 0` written with two numbers is refused. A decimal is read exactly
  as written; `inf`, `nan` and `sNaN` are refused, and so are very long or
  very large decimals. A power whose exponent is a Real term is refused
  unless its base is positive.
- **Kubernetes** (#182, #680). The Secret template is
  `deploy/kubernetes/secret.yaml.example`; `secret.yaml` is no longer
  tracked. The ConfigMap's `AZURE_OPENAI_DEPLOYMENT` is empty: set it to
  your deployment.
- **Docker** (#691). The images run Python 3.15. The CrossHair sandbox
  image is `qwed-crosshair-sandbox:0.0.114`: build it again or set
  `QWED_CROSSHAIR_IMAGE`.
- **z3-solver 5.4.1.0** is required (#688); it has no wheel for Pyodide.
- **Go.** The module path ends in `/v13`:
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v13`.

### Other changes since 12.0.0

#### Added

- **The soundness eval has the reproductions of four 11.0.0 advisories**
  (#701). GHSA-6m2h-98rq-4f53, GHSA-wgcp-398q-m296, GHSA-xpfc-qm4c-xf6q
  and GHSA-q7m5-rmvq-v848 were fixed in 11.0.0 without a case in
  `evals/cases`. 44 cases, 42 of them false claims, reproduce them, so the
  eval has 207 claims.

#### Changed

- **Docker: the images run Python 3.15, and the CrossHair sandbox runs
  CrossHair 0.0.114** (#691). The server and Action images move from
  `python:3.14-slim-bookworm` to `python:3.15-slim-bookworm`, pinned by
  digest, and `requirements-server.txt` is resolved for Python 3.15 with the
  same versions: every package in it has a Python 3.15 wheel now that PyYAML
  6.0.4 has one. The CrossHair sandbox moves to the same base and to
  crosshair-tool 0.0.114, since 0.0.101 has no Python 3.15 wheel; the releases
  in between fix bugs, several of them false or missed counterexamples. The
  sandbox image tag is `qwed-crosshair-sandbox:0.0.114` now. Build it again
  (`docker build -t qwed-crosshair-sandbox:0.0.114 docker/crosshair-sandbox`)
  or point `QWED_CROSSHAIR_IMAGE` at your image; until then symbolic
  verification returns BLOCKED, as it does without the image. crosshair-tool
  publishes Linux wheels for x86-64 only and the image has no compiler, so on
  an ARM64 host add `--platform linux/amd64` to the build, which needs Docker
  to emulate x86-64.

- **TypeScript SDK: the build toolchain runs on Node 26** (#685). CI
  typechecks, builds, lints and tests the SDK on Node 26, an LTS release, and
  the npm release builds it there, with `@types/node` 26 in place of 24. The
  published package still declares `engines.node >=18`, and CI still loads
  the built package on Node 18. An attestation's decoded signature is a
  `Uint8Array` over an `ArrayBuffer`, which WebCrypto's types in
  `@types/node` 26 require.

- **Kubernetes: the Secret template is `deploy/kubernetes/secret.yaml.example`**
  (#182). `secret.yaml` was tracked although `.gitignore` ignores it, so the
  rule protected nothing: a filled-in copy was committed like any other
  change. `kubectl apply -f deploy/kubernetes/` does not apply the template,
  whose name does not end in `.yaml`. Copy it outside the checkout with
  `cp -n`, make the copy readable only by you (`chmod 600`), fill it in
  there and apply it after the directory, as the template's header shows:
  this repository never commits a copy outside its checkout (keep it out of
  any other repository as well), and switching releases does not touch it.
  A cluster that has the Secret keeps it, since `kubectl apply` does not
  delete it. If you filled in the tracked `secret.yaml`, git will not pull
  while it has local changes, staged or not. First save your values
  outside the checkout, where only you can read them, without overwriting
  an earlier backup: the working copy, and a staged version if it differs
  (`git show :deploy/kubernetes/secret.yaml` writes it to standard output,
  so redirect it into such a file rather than to the terminal). Then run
  `git restore --source=HEAD --staged --worktree deploy/kubernetes/secret.yaml`
  and pull. Git still ignores that path, but do not keep a filled-in copy
  there if you check out older releases: they track it with empty values,
  and git overwrites an ignored file that the checked-out release tracks
  (`git checkout --no-overwrite-ignore` refuses instead). A test now fails
  when the repository tracks a file its `.gitignore` ignores, and the
  repository's own secret scan also reads the deployment templates and TOML
  and INI files.

- **Dependencies (#687).** The server image moves to FastAPI 0.162.5,
  pydantic 2.14.4, openai 3.59.0, anthropic 2.14.0, sqlglot 30.35.0, PyYAML
  6.0.4, psycopg 3.3.9 and newer releases of thirteen other packages, and the
  Action image to sentry-sdk 3.0.1, PyJWT 2.15.1 and sqlglot 30.35.0.
  `z3-solver` was held back here: 5.4 gives a power of Int terms an Int sort
  where 5.3 gave a Real one, so with Int `x = 2`, `x ** -1 == 0` became
  satisfiable and `verify_logic` returned VERIFIED for it, and `(x ** 2) / 2`
  became integer division, although the full suite passed on 5.4. It moves
  in #688 (below), after `z3_exact.power` sets that sort itself (see Fixed).
  mpmath stays at 1.3.0, since SymPy 1.14 requires mpmath<1.4. Dependabot
  offers z3-solver and mpmath on their own, so neither holds back the other
  updates.

- **Dependencies (#696).** The server image moves on to openai 3.60.0 and
  httpx 0.29.0.

- **Logic: z3-solver 5.4.1.0** (#688; was 5.3.2.0). Z3 5.4 changes powers in
  two ways, and both are handled first. A power of Int terms has an Int sort
  with integer exponentiation, which `z3_exact.power` builds again over Real
  operands (#690). Powers of zero and of negative bases get values where they
  have none (`0 ** 0` is 1, `0 ** -1` is 0, `(-4) ** 0.5` is 0), and the
  definedness rewrite decides no claim on those values (#692). Every call
  that the logic and DSL tests make to `LogicVerifier` and `DSLLogicVerifier`
  (618 distinct calls), and 36 more formulas on powers, roots, quantifiers,
  equivalence and optimisation, gave the same status and verdict on 5.3.2.0
  and 5.4.1.0. z3-solver 5.4.1 has no wheel for Pyodide (WebAssembly), which
  5.3.2 had.

#### Fixed

- **SQL with sqlglot 30.36.0** (#712). That release parses BigQuery's
  `ST_GEOGFROMGEOJSON` and Databricks' and Trino's `CURRENT_PATH` into
  function kinds of their own, which the catalogue had not sorted, and reads
  `<=>` as null-safe equality only in MySQL, Spark, Hive, ClickHouse and
  their kin. The catalogue test and two tautology tests failed wherever
  30.36.0 is installed, CI among them.
  - `ST_GEOGFROMGEOJSON(text[, make_valid])` builds a geography from GeoJSON
    text, so it is admitted when the dialect is BigQuery, on 30.36.0 and on
    older sqlglot, which reads it as a call by name.
  - `CURRENT_PATH` is the session's SQL path, like `CURRENT_SCHEMA`. On
    30.36.0 it is admitted in Databricks and Trino (and Athena, which sqlglot
    builds on Trino). It reports on the session, so it is not a name known to
    compute from its arguments: older sqlglot reads `CURRENT_PATH()` as a
    call by name and refuses it, as before, and a bare `CURRENT_PATH` as a
    column name.
  - In any other dialect both stay refused: a bare call there runs whatever
    routine the database holds under that name. `built_in_only_elsewhere`
    now takes more than one home dialect.
  - In PostgreSQL, Redshift, Materialize and RisingWave an operator that
    is not built in is one an extension (pgvector's `<=>`, `<%>`) or any
    schema defines, and its function runs. PostgreSQL reads a run of
    operator characters as one name; sqlglot reads `==` as `=`, `<%>` as
    `<` and `>`, `=~` as `=` and `~` and, before 30.36.0, `<=>` as
    null-safe equality, so these were admitted. `SQLVerifier`, `SQLGuard`
    and CodeVerifier's SQL check now rebuild each operator name from the
    query's tokens as PostgreSQL does and refuse one that is not built in,
    on every sqlglot version. A JDBC bind marker `?` that ends a name with
    no operand after it (`id=?`, `id=? AND ...`) is a value. psycopg's
    `%s` is not: without a driver, PostgreSQL reads `name <%s` as pg_trgm's
    `<%` applied to a column `s`, so write `id = %s`, with a space. An operator without a schema,
    `OPERATOR(op)`, is refused as `OPERATOR(public.op)` already was; only
    `OPERATOR(pg_catalog.op)` is built in. In MySQL, Spark, Hive and
    ClickHouse `<=>` is null-safe equality and in DuckDB a cosine distance,
    both built in and admitted. A filter widened with `1 <=> 1` is refused
    in every dialect.
  - `SQLGuard`'s `normalized_query` is the query written in its own
    dialect when that text reads back as the same tree, and otherwise the
    text it checked. The generic writer dropped BigQuery's `make_valid =>`,
    added brackets Trino refuses to `CURRENT_PATH` and raised on
    ClickHouse's `FINAL` (#556); SQLite's writer turns `CAST(x AS DATE)`
    into `DATE(x)`, which returns text, not a number.
- **Logic: a power with an Int term is a Real term on every z3-solver**
  (#690). `z3_exact.power` works out a power of two numbers itself and leaves
  a power with a Z3 term to Z3, and z3-solver 5.4 gives a power of Int
  operands an Int sort with integer exponentiation, where 5.3 gave a Real one.
  On 5.4, with Int `x = 2`, `x ** -1 == 0` was satisfiable, so `verify_logic`
  returned VERIFIED for it, and `(x ** 2) / 2` was integer division. `power`
  now keeps the expression Z3 builds when its sort is Real, as on 5.3.2.0,
  where nothing changes, and builds an Int-sorted one again over Real
  operands, in `LogicVerifier` and in the DSL. On both versions `x ** -1` is
  1/2 for `x = 2` and dividing a power is real division, while `x * x / 2`
  stays integer division. The full suite passes on 5.3.2 and on 5.4.1, which
  #688 adopts.
- **Logic: a decimal literal is the value written** (#636). The DSL parser
  read a decimal with `float()`, and `LogicVerifier`'s evaluator took it from
  Python's parser as a float, so both rounded it before turning it into an
  exact number: `0.10000000000000001` was `0.1`, `1e-400` was `0` and
  `1e400` was not a number. `DSLLogicVerifier.prove_from_dsl` and
  `LogicVerifier.prove_theorem` then proved `0.1 == 0.10000000000000001` and
  refuted `1.00000000000000001 > 1`, and `verify_logic` called two different
  decimals contradictory. A decimal is now read from its text as an exact
  fraction, in the DSL and in `LogicVerifier`. `inf`, `nan` and `sNaN` are
  refused (`sNaN` was a variable name before), and so is a decimal whose
  reduced fraction needs more than 4,000 digits above or below the line, or
  more than the process's own limit for an integer written as text, and any
  literal longer than 12,000 characters. The HTTP logic routes were not
  affected: they refuse a decimal in the model's translation.
- **Logic: a claim about an undefined term is never satisfied or proved**
  (#692). Z3 makes every operation total: `x / 0` and `x % 0` take an unknown
  value, and z3-solver 5.3.2 gives `0 ** -1` the value 0. So `verify_logic`
  returned VERIFIED for `x == 0` with `1 / x == 5`, `prove_theorem` proved
  `x ** -1 == 0` from `x == 0`, and `prove_from_dsl` found
  `(EQ (POW x -1) 0)` VALID from `(EQ x 0)`. `LogicVerifier` and the DSL
  compiler now give each formula as the condition under which it is true
  with every term in it defined, in Kleene's three-valued logic. A comparison
  with a division or remainder by zero, a zero base with an exponent that is
  not positive, or a negative base with an exponent that is neither an
  integer nor an odd root is neither true nor false, so neither it nor its
  `Not` holds. A guarded term stays defined where its guard holds
  (`Implies(x != 0, ...)`, `Or(x == 0, ...)`, `If(x > 0, 1 / x, 0)`, also
  under a quantifier). `prove_from_dsl` refutes "the claim is not definitely
  true" instead of compiling `(AND premises (NOT claim))` as one formula, so
  its `(IMPLIES premises claim)` is an entailment: the claim must be
  definitely true wherever the premises are. `check_equivalence` asks for the
  same value everywhere, undefined included, and `verify_optimization` takes
  the optimum where the objective has a value. A formula with no division,
  remainder or power that can be undefined is unchanged.
  - `0 ** 0` written with two numbers is refused, as `0 ** -1` already was;
    it was worked out as 1 while `x ** 0` at `x = 0` had no value.
  - Bit-vector division and remainder by zero are undefined too, although
    SMT-LIB gives them a value, and `verify_optimization` takes a
    bit-vector optimum only where the objective has a value.
  - An exponent that is a number written another way (`0.1 + 0.1`,
    `-(1/3)`) counts as that number, so an odd root of a negative base is
    defined there too.
  - A power whose exponent is a Real term rather than a number is refused
    unless its base is positive (a positive number, or a term such as
    `2 ** 0.5`): at a negative base it has a value only for some rational
    exponents, which no formula can state. An Int exponent next to a Real
    base is still whole, also in a power of Int terms that `z3_exact.power`
    builds again over Real operands (#690).
  - A premise or claim that is not a formula, such as `(PLUS x 1)`, is an
    ERROR in `prove_from_dsl`.
  - In the DSL, `(VAR name sort)` inside an expression is refused. It has no
    value: it compiled to None, so `(NEQ (VAR x Real) 0)` was true, and it
    gave `x` a sort only from that point on.
- **DSL: the SymPy compiler bounds an exact power** (#636). A decimal there is
  an exact `Rational` now, not a `Float`, so `(POW 0.5 10000000000)` would
  have been expanded in full. An exact power of two numbers is refused when
  the whole part of the exponent is above 10,000, when the base's digits
  times that part are above 100,000, or when a fractional part asks for a
  root of a base of more than 1,000 digits or of a degree of more than 20
  digits. An algebraic base such as `sqrt(2)` counts the digits of the
  numbers it is built from, a nested power of a positive number is checked
  by its combined exponent, and so are the numeric factors of a product with
  a variable, such as the 1/2 of x/2. Integer bases had no bound in this
  compiler before. A variable's own power stays symbolic.
- **Kubernetes: the ConfigMap names no model.** `deploy/kubernetes/configmap.yaml`
  named a model in `AZURE_OPENAI_DEPLOYMENT`, although QWED names no model of
  its own. The value is now empty: set it to your Azure OpenAI deployment
  before you apply the ConfigMap. While it is empty the server starts and
  passes its probes, and each request that needs the model returns
  `UNVERIFIABLE`; once the Azure key, endpoint and API version are set, its
  message names the setting. Pods read the ConfigMap when they start, so
  after changing it run `kubectl rollout restart deployment/qwed-core -n qwed`;
  a pod started before keeps its old value. A test, which knows no model
  names, checks that every model or deployment setting under `deploy/` is
  empty or refers to another variable in a form its format substitutes
  (`${NAME}` with no default in a Compose file or a .env value outside
  single quotes, `$(NAME)` in a Kubernetes env entry when an entry above it
  takes `NAME` from a Secret or ConfigMap key the operator fills in, not one
  `deploy/` ships with a value).
- **Dependabot updates the CrossHair sandbox image** (#184). Its docker entry
  read only the root `Dockerfile`, so `docker/crosshair-sandbox/Dockerfile`,
  which uses the same base image, was left behind. The entry reads both
  directories now, and a test checks that every Dockerfile in the repository
  is covered.
