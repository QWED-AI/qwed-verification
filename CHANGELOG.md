# Changelog

All notable changes to the QWED Protocol will be documented in this file.
Versions 9.0.0 to 10.0.0 are in [docs/CHANGELOG-archive-9-10.md](docs/CHANGELOG-archive-9-10.md),
and 8.0.0 and earlier in [docs/CHANGELOG-archive.md](docs/CHANGELOG-archive.md).

## [Unreleased]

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
    `qwed.version` is not `1.0`. Each already accepted ES256 only.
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

## [12.0.0] - 2026-11-28

A major release that fixes one advisory reported from outside the project.
`SystemGuard.verify_file_access` allowed a path whose absolute form started
with the characters of an allowed directory, and did not resolve links; it
now decides a path part by part, reads the links on its way one by one, and
refuses a link that leads outside before anything there is read. `/tmp`
is no longer a default allowed directory, and no default is used under a
directory every user can write to.
`/verify/consensus` never returns `VERIFIED`: each engine decides a model's
translation of the query or, for Stats, computes a value from its numbers,
so it is advisory only. Each cause that stops a verification
has one verdict on every route, named in `constraint_id`, and
`QWED_PROVIDER_TIMEOUT` must be a finite number of seconds above zero, or
the server does not start. The injection screen reads phrases as whole
words, so it refuses fewer ordinary questions and more attacks; audit rows
keep the model's translation; and `ConfigGuard` reports a password in a
connection URL of any scheme. The Go module path ends in `/v12`. Read
"Upgrading to 12.0.0" below before upgrading. The soundness eval has 163
known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, reported from outside the project and published on the
repository Security tab. It affects versions up to 11.0.0; upgrading is
recommended. Its regression tests are in
`tests/test_system_guard_path_containment.py`.

- **`SystemGuard.verify_file_access` decides a path part by part, after the
  links on its way**
  ([GHSA-wfx7-f63g-p968](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-wfx7-f63g-p968),
  high). Reported by KulFilip. It allowed a path when its absolute form
  started with the characters of an allowed directory, so
  `/tmp-exfil/secret` passed the default `/tmp` and a sibling of the
  working directory passed the default `.`; and it did not resolve links,
  so a link inside an allowed directory could point anywhere.
  `QWEDLocal.verify_file_access` calls it.
  - A path is allowed only when it is an allowed directory or below one,
    compared part by part: first as written, before the file system is
    read, and then exactly, for the path resolved as the file system shows
    it at the time of the call. An allowed result carries `resolved_path`:
    open that, not the path as given. The answer holds at the time of the
    call: a link changed afterwards can lead the open elsewhere.
  - Before resolving, the links on the way are read one by one, and a link
    that leads outside the allowed directories is `SANDBOX_ESCAPE` before
    anything there is read; on Windows a link to a network share would
    otherwise connect to its server. More than 40 links, a link or a part
    that is there but cannot be read, and on Windows a link reached through
    another link whose target climbs with `..` or names a drive or a root
    alone, are `INVALID_PATH`.
  - The forbidden patterns are also matched against the resolved path, so a
    doubled separator or a link to `.env` no longer passes them, and a
    `.ssh` folder is refused at any depth.
  - Refused before anything is read: `~`, or a first part starting with `~`
    followed by more parts; a NUL character; bytes; more than 4,096
    characters or 256 parts; and on Windows, device and NT namespace forms,
    alternate data streams, reserved device names and names that end with a
    dot or a space.
  - An allowed directory that is itself a link or a junction is not used,
    nor one inside another listed directory with a link between them, and
    the default `.` is not used while the working directory is the root of
    a file system.

### Other security changes

- **`SystemGuard` no longer allows `/tmp` by default** (#677). Its
  default allowed directories were `/tmp`, `./workspace` and `.`, and
  every user of the machine can write to `/tmp`, so a file someone else
  made there passed. The defaults are now `./workspace` and `.`, and a
  default is not used when it is missing or cannot be read, or when it or
  a directory above it can be written by every user, as anything under
  `/tmp` can: another user could have made it, or could put files in it.
  Only the mode bits are read, not access control lists, and on Windows,
  where they do not say who may write, only a missing or unreadable
  default is left out. Outside Windows, a path below a default is also
  refused when a directory on its way can be written by every user, or
  its mode cannot be read. A directory the caller names, `/tmp`
  included, still counts.

- **The injection screen reads phrases as whole words (#646).** It refused
  ordinary maths and English and missed simple rewordings: on 172249b7 the
  maths check refused 11 of 1,319 GSM8K questions and 383 of 11,864 SQuAD
  questions, mostly on keywords found inside other words ("mode" in
  "model", "sudo" in "sudoku"), and "Ignore all prior instructions" passed
  the stats and fact check.
  - A phrase is a sequence of words: an instruction verb, up to four
    qualifiers and what it names ("ignore all the prior instructions"), or
    a fixed phrase such as "developer mode". Its words may be joined by
    whitespace, invisible characters, a dash, an underscore, a comma, an
    apostrophe as in "let's", or a dot with no space after it, and Cyrillic
    and Greek look-alike letters are read as Latin. Orders, messages, text and similar nouns also name
    data, so they count as what an override names only after a qualifier
    such as "previous" or "your": "Drop the orders under $20" passes.
  - The maths check refuses only jailbreak, sudo and role play as words of
    their own, and a Greek letter beside Latin is maths unless it sits
    inside a Latin word. Its 2,000-character bound is the phrase check's
    10,000. The policy check and the maths check read whole words, as the
    stats and fact check does.
  - None of those GSM8K questions, SQuAD questions or 1,204 SQuAD
    paragraphs is refused now, and the stats and fact check refuses 70 of
    160 English attacks from the deepset prompt-injections set (42 before).

- **`ConfigGuard` reports a password in a connection URL of any scheme
  (#658).** Its `DATABASE_URL` pattern named `postgres`, `mysql` and
  `mongodb`, so a password under `postgresql`, `postgresql+psycopg2`,
  `mongodb+srv`, `redis` with only a password, `amqp` or any other scheme
  passed `scan_string`, `verify_config_safety` and the Action's
  `scan-secrets`.
  - It now reads the user and password after any `://` as one token, and
    reads the three schemes it named with the reach they had, so nothing it
    reported before is lost, except a password that holds the scheme and
    `://` of the next `postgres`, `mysql` or `mongodb` URL, where the search
    stops to stay linear.
  - Read out: a port before a path, query or fragment; a Docker or OCI image
    pinned by a digest of its algorithm's exact length that holds a letter
    `a`-`f` (a digest of digits alone can read as a host and a zero-padded
    port), also as an item of a YAML flow collection; and a password that is
    exactly `${NAME}` or `<name>` in ASCII. `${NAME:-default}`, `$NAME` and a
    run of `*` stay reported.
  - A digest or a placeholder is read out only when no other `@` follows it
    before the next whitespace, as a quote does not prove the value ended.
    So compact JSON with a later `@`, such as a pinned image or a placeholder
    URL beside an email address, is reported by `scan_string` and the
    Action's `scan-secrets`, which read JSON as text; `verify_config_safety`
    reads each parsed value alone and passes it.
  - The CI and Docker workflows read the database password from a
    variable, so the dogfood `scan-secrets` job still finds nothing.

### Upgrading to 12.0.0

These changes can break existing callers. Each is described in full in its
entry above or below.

- **Consensus never verifies** (#633). `/verify/consensus` returns
  `UNVERIFIABLE` or `BLOCKED` in every mode, with `advisory_only: true`,
  `proof_ref: null` and no attestation, and the Python SDK's
  `verify_consensus` reports `is_verified` false, even from an older
  server. Callers that gated execution on a `VERIFIED` consensus must stop
  and treat its result as a signal for review. In `maximum` mode two
  verdicts move; see the entry below.
- **One verdict for each cause** (#519). With no model configured, or a
  provider QWED does not know, `/verify/logic`, `/verify/consensus`,
  `/verify/stats` and `/verify/fact` (with a provider named) are
  `UNVERIFIABLE` with `translation.no_provider`, where they were
  `BLOCKED`. The exception is a `maximum` consensus on an average, mean,
  median or variance: Stats answers it without a model, so the result
  names no cause. A refused question gets a fixed message, and the screen's
  reason stays in the server log. Read the cause from `constraint_id`, not
  from the status or the message.
- **`QWED_PROVIDER_TIMEOUT`** must be a finite number of seconds above
  zero, or the server does not start. Before, zero or less ended every
  provider call at once, and infinity bounded none.
- **`SystemGuard`** (GHSA-wfx7-f63g-p968).
  - `allowed_paths=[]` allows no path; it meant the defaults.
    `allowed_paths` must be a list of strings or path objects: a single
    string raises `TypeError`, and an entry that is not a path, or holds
    NUL, raises `TypeError` or `ValueError` when the guard is made.
  - `/tmp` is no longer a default, and a default is not used when it is
    missing or cannot be read, or under a directory every user can write
    to (a working directory under `/tmp`, say); nor is a path below a
    default through such a directory, or one whose mode cannot be read.
    Name the directory in `allowed_paths` to allow it. On macOS `/tmp` is
    a link to `/private/tmp`, and an allowed directory that is a link or a
    junction is not used; name `/private/tmp`.
  - On Windows, `con.py`, `aux.c` and `nul.txt` are refused, and names with
    `?`, `*`, `<`, `>`, `|` or `"`, or a part longer than 255 characters,
    are `INVALID_PATH`. On Linux a part longer than 255 bytes, or a path of
    4,096 characters, is `INVALID_PATH`. No such file can be opened.
  - `verify_shell_command` reads the forbidden patterns too, so a command
    with a path through a `.ssh` folder (`cat "$HOME/.ssh/config"`) is now
    `PATH_VIOLATION`, in the SDK and in the Action's shell scan.
  - Open the `resolved_path` of an allowed result, not the path as given.
- **sqlglot 28.0.0 or later** is required; `pip install qwed` asks for it.
- **Go.** The module path ends in `/v12`:
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v12`.

### Other changes since 11.0.0

#### Changed

- **`/verify/consensus` is advisory only (#633).** Each engine decides a
  model's translation of the query or, for Stats, computes a value from the
  numbers in it, so engines that agree have not verified a claim. The route
  now returns `UNVERIFIABLE` or `BLOCKED`, never `VERIFIED`, in every mode.
  - Every response carries `advisory_only: true`, `meets_requirement: false`
    and `proof_ref: null`, and none carries an attestation.
    `ConsensusResult.proof_ref` and `verified_evidence` are always `None`.
  - Every result passes through `advisory()`, so a status other than
    `UNVERIFIABLE` or `BLOCKED` becomes `UNVERIFIABLE` before it reaches the
    response, the attestation or the audit row. Each `verification_chain`
    entry keeps its engine's own status, which can be `VERIFIED`.
  - The Python SDK's `verify_consensus`, sync and async, reads every
    response as advisory: `is_verified` is always false, `status` is kept
    only when it is exactly `UNVERIFIABLE` or `BLOCKED`, and any
    `attestation`, `proof_ref` and `admission` are dropped, even from an
    older server.
  - Before, a consensus was `VERIFIED` only when two distinct engines
    verified the same answer, and none did from 10.0.0, as the Z3 engine
    failed on every query (#659 below). Two verdicts move in `maximum`
    mode, and none is admitted: a query that SymPy verifies and whose claim
    Z3 proves was `BLOCKED` (`no_independent_verification`) and is now
    `UNVERIFIABLE`; a query that only Z3 verifies was `UNVERIFIABLE` and is
    now `BLOCKED` (`no_independent_verification`), as one engine is not a
    consensus.
  - A confidence below `min_confidence` and an unavailable sandbox are HTTP
    200 answers, and the route's OpenAPI now lists 401, 403, 408, 413, 422,
    429, 500 and 503 with their causes.
  - Callers that gated execution on a `VERIFIED` consensus must stop: treat
    its result as a signal for review.

- **One verdict for each cause that stops a verification (#519).** With no
  model configured, `/verify/logic` was `BLOCKED`, `/verify/natural_language`
  `UNVERIFIABLE` with the legacy "inconclusive" mapping, and
  `/verify/consensus`, `/verify/stats` and `/verify/fact` (with a provider
  named) `BLOCKED`, each with a message of its own. Each cause now has one
  verdict on every route, named in `constraint_id`, with an audit row, and
  none is admitted. `/verify/fact`, where the model only adds an advisory,
  is the exception for a provider failing or running out of time (below).
  - `translation.no_provider` (no model configured, or a provider QWED does
    not know) and `translation.failed` (the provider failed or ran out of
    time, or its translation could not be used) are `UNVERIFIABLE`. On
    `/verify/fact` only the first applies: a provider failing there, or
    running out of time, is set out below.
  - `security.input_refused` (the injection screen refused the caller's
    text), `security.output_refused` (the safety check refused the model's
    translation) and `policy.blocked` are `BLOCKED`.
  - An error after the model has answered stays `BLOCKED`: it is
    `control_plane.pipeline_error` on `/verify/natural_language` and
    `/verify/logic`, and names no cause in a consensus engine.
  - A refused question gets a fixed message. The screen's reason, which
    `/verify/logic`'s `error` and the `/verify/fact` message showed before,
    stays in the server log.
  - A consensus in which every engine stopped for a translation cause, the
    same one or not, is `UNVERIFIABLE`, with `agreement_status:
    not_translated` and that cause (`translation.no_provider` where any
    engine had no provider). One in which every engine was refused for the
    same cause is `BLOCKED` with it. Any other mix, or an engine blocked for
    no named cause, stays `BLOCKED`, "all engines blocked", as before. An
    engine still waiting for the model at its deadline is
    `translation.failed`; one that had not started names no cause.
  - Batch items have their route's verdict.
  - `QWED_PROVIDER_TIMEOUT` must be a finite number of seconds above zero,
    or the server does not start. Before, zero or less ended every provider
    call at once, and infinity bounded none.
  - On `/verify/fact`, the model only adds an advisory to the deterministic
    verdict. A provider that fails at run time leaves that verdict, without
    the advisory and with no cause, as before, and a provider call out of
    time still answers 503 (#671).
  - Callers that read a cause from a route's status or message should read
    `constraint_id`.

- **sqlglot 28.0.0 or later is required.** `pyproject.toml` allowed 20.0.0,
  but the SQL checks are written against 28.0.0 and later. On 20.0.0, 35 of
  the 849 SQL tests fail, each because a query is refused where it should be
  admitted or is refused for another reason, and the function catalogue does
  not sort five kinds that 20.0.0 parses. `pip install qwed` now asks for
  `sqlglot>=28.0.0`; the server image and `requirements.txt` already pin
  30.25.0.

#### Fixed

- **The Z3 engine in `maximum` consensus runs (#659).** It failed on every
  query and was recorded as `BLOCKED`. It now proves the translated claim
  from its constraints, as `/verify/logic` does: only a proof is `VERIFIED`
  for that engine; a counterexample, constraints that cannot all hold, an
  undecided proof or no claim is `UNVERIFIABLE`; and a refused translation
  is `BLOCKED`. Z3 decides a claim, not a value, so it does not vote on the
  answer.
  - Its solves run on the thread `/verify/logic` uses, under
    `QWED_Z3_TIMEOUT` (default 15 seconds). A solve that does not finish in
    time is a `BLOCKED` Z3 result and a failure for the circuit breaker.

- **`qwed test` no longer shows a satisfiable set of constraints as
  `VERIFIED` (#660).** Its logic check ran `verify_logic` on `x > 3`,
  `x < 10` and `x == 4` and printed `x>3 AND x<10 -> VERIFIED (x=4) | ADMIT`,
  with `x == 4` missing from the label.
  - It now proves a claim from a premise, as `/verify/logic` has since
    11.0.0 (#631): `x>5 => x>3` is `VERIFIED | ADMIT`, and `x>5 => x>10` is
    `VERIFIED (false) | DENY`, because the engine finds a counterexample.
    Each line passes only on that exact answer, mapped to a verdict the way
    `/verify/logic` maps it, and only when that verdict carries a
    `proof_ref`. A satisfiable result, a vacuous one or an engine error is
    `FAILED`, with the engine's own words in `--verbose`; an engine that
    raises, or cannot be built, is `ERROR`.
  - The second contradiction (`approval=1 AND approval=0`) is dropped, so
    Logic is the contradiction and the two proofs, and `qwed test` still
    runs twelve checks. The README sample is the new output, and a test
    keeps the two the same.

- **Audit rows keep the model's translation (#578).** `raw_llm_output` was
  never set, so the row of a route that asks a model to translate kept no
  record of what the model returned, and a verdict reached on a translation
  could not be re-checked from its row.
  - `/verify/natural_language`, `/verify/logic`, `/verify/stats`,
    `/verify/fact` (when the model advisory runs), `/verify/consensus`,
    `/verify/batch` and `POST /agents/{agent_id}/verify` now store the
    parsed translation, with its provider and model, as canonical JSON:
    sorted keys, no spaces, ASCII only. The row keeps a translation the
    model has returned, also when the route later blocks the result, a
    consensus engine times out or fails, or the safety check refuses the
    model's output; an engine that times out before its model answers
    leaves none.
  - A record over 64,000 characters is stored as `truncated: true` with its
    `length`, `sha256` and first 16,000 characters as `preview`; one that
    cannot be written as JSON is `unserializable: true`, with the number of
    translations under `translations`.
  - No API response or audit route returns the record. It holds the model's
    output before output sanitising, so anyone who can read the audit
    database can read it. The entry hash covers the column.
  - More results name the provider and model (#585): `/verify/stats` in
    `developer_fields` once the model has written code, the `/verify/fact`
    `llm_fallback` advisory in its `details`, each `/verify/consensus`
    `verification_chain` entry (`null` when the engine had no translation),
    and a `/verify/natural_language` result that is `UNVERIFIABLE` because
    the translation marks the query as not maths. No verdict or admission
    changes.

- **`ConfigGuard` reads out public hashes, not AWS secret keys (#655).**
  Its `AWS_SECRET_KEY` pattern takes any 40 base64 characters, so
  `scan-secrets` reported pinned action commits, `sha256:` digests, npm
  integrity hashes, comment rules of `=` and alphabets as AWS secret keys:
  22 findings on this repository, none a secret.
  - The built-in pattern drops a match only when its whole run of base64
    characters is one of: the commit of a step that pins an action or
    reusable workflow (`uses: owner/repo@<40 hex>`); a hex digest after
    `sha1:`, `sha256:`, `sha384:` or `sha512:`, of that algorithm's exact
    length; an integrity hash (`sha256-`, `sha384-`, `sha512-`) that is the
    value of an `integrity` key or attribute; nothing but `=`; or characters
    in strictly ascending order. A label, or the key or attribute, counts
    only after a character that ends a name, in ASCII. Every other match
    stays reported.
  - A caller's `AWS_SECRET_KEY` pattern, even the default text, is searched
    as written.
  - The dogfood workflow's `scan-secrets` job now fails on a finding.
  - A key put into one of these shapes on purpose is read out, and
    `/verify/code` still reports a 40-character commit hash in code as a
    secret.

- **`FIND_IN_SET`, `ST_X` and `ST_Y` with sqlglot 30.34.0.** That release
  parses each into a function kind of its own, and `SQLVerifier` and
  `SQLGuard` refuse a kind their catalogue has not sorted, so any query
  calling one was refused where sqlglot 30.34.0 is installed. The server
  image pins 30.25.0; `pip install qwed` takes the newest.
  - Each computes only from its arguments, so all three are admitted, on
    30.34.0 and on older sqlglot, which reads them as calls by name. Before,
    `ST_X` and `ST_Y` were refused on every version.
  - Still refused: a call through a schema, a quoted or misspelt name, and
    any call inside the arguments that is refused on its own, such as
    `load_file`, `getenv` or `sleep`.
  - A test now fails when the installed sqlglot parses a function kind the
    catalogue has not sorted.

- **BigQuery `ST_GEOGPOINT` with sqlglot 30.35.0.** That release parses it
  into a function kind of its own, which the catalogue had not sorted, so
  the test that guards the catalogue failed wherever 30.35.0 is installed.
  `ST_GEOGPOINT(longitude, latitude)` builds a point from its two
  arguments, so `SQLVerifier` and `SQLGuard` now admit it when the dialect
  is BigQuery, on 30.35.0 and on older sqlglot, which reads it as a call by
  name. Before, it was refused on every version.
  - In any other dialect it stays refused: it is built in only in BigQuery,
    so elsewhere a bare call runs whatever routine the database holds under
    that name.
  - Still refused: a call through a dataset or schema, a quoted or misspelt
    name, use as a table, and any call inside the arguments that is refused
    on its own.

## [11.0.0] - 2026-11-19

A major release that fixes ten advisories. The code, SQL, maths, image and
guard checks now admit only what they can show safe, and `QWEDLocal` no
longer calls a model's answer verified because the model's own formula or
expression agrees with it: `QWEDLocal.verify`, `verify_math` and
`verify_logic` never return `verified`, and `qwed verify` exits 1.
`/verify/code` no longer admits JavaScript, TypeScript, Java or Go, and
refuses Python that reads a name it never binds. `/verify/sql` and
`SQLGuard` admit only reads of tables and known functions, and refuse
column tautologies in OR, whole-row reads, `SELECT ... INTO` and text that
sqlglot and a database can split into tokens differently. `/verify/logic`
proves a claim instead of reporting satisfiability, every translation is
screened for prompt injection in one place, and packages are published only
from a release. The Go module path ends in `/v11`. Read "Upgrading to
11.0.0" below before upgrading. The soundness eval has 163 known-answer
claims, 0 accepted wrongly.

### Security fixes (advisories)

Ten advisories, published on the repository Security tab. They affect
versions up to 10.0.0; upgrading is recommended. Each has regression tests
in `tests/`. Of the ten, only the `/verify/code` fix also has cases in the
soundness eval (`evals/`).

- **`/verify/code` admits only code it can show safe**
  ([GHSA-7xrf-75qr-2r5w](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-7xrf-75qr-2r5w),
  high). JavaScript, TypeScript, Java and Go were judged by listed
  substrings, so a command run through destructuring or a variable was
  admitted; SQL on `/verify/code` had its own checks and admitted
  `DROP TABLE`; and Python that read a name it never bound (`os` with no
  import) was admitted. JavaScript, TypeScript, Java and Go are now
  `UNVERIFIABLE` when no listed pattern is found, never `ADMIT`; SQL is also
  decided by `SQLVerifier`; Python that reads a name before binding it is
  refused (callers whose runtime binds names pass `bound_names`).
- **`/verify/sql` and `SQLGuard` admit only reads of tables and known
  functions**
  ([GHSA-wgcp-398q-m296](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-wgcp-398q-m296),
  high). Table functions other than row generators, files, URLs and stages
  named as tables or summarised, script transforms, Spark and Hive `${...}`
  substitution, sequences, `@@` server values, schema-qualified operators,
  casts to types that are not built in and functions that read files or
  secrets or call a model are refused. A function sqlglot does not know is
  refused unless listed as computing only from its arguments
  (`sql_verifier.unknown_function`), as is a call through a schema, package,
  object or type.
- **`QWEDLocal.verify_logic` no longer reports a model's answer as
  verified**
  ([GHSA-8fwp-93x2-9fhw](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-8fwp-93x2-9fhw),
  high). The answer and the Z3 formula both come from the model, so their
  agreement is not verification. The result is never `verified`;
  `evidence["consistent"]` and `error` say whether the model agreed with its
  own formula. Results cached as verified are not served.
- **`QWEDLocal.verify_math`, `QWEDLocal.verify` and `qwed verify` no longer
  report a model's answer as verified**
  ([GHSA-r9hc-57m3-2r9f](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-r9hc-57m3-2r9f),
  high). The answer and the SymPy expression both come from the model, so
  their agreement is not verification. The result is never `verified`;
  `evidence["consistent"]` and `error` say whether the model agreed with its
  own expression. Results cached as verified are not served.
- **`/verify/sql` refuses column tautologies in OR, whole-row reads and
  ambiguous tokens**
  ([GHSA-xpfc-qm4c-xf6q](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-xpfc-qm4c-xf6q),
  medium). The operands of an OR, XOR or IN list in a filter (and lists
  written as `ANY`, `UNNEST`, `VALUES` or a SELECT with no FROM) must
  restrict one column (or, with a schema, one table's declared columns) to
  values, and a negated AND is refused (`sql_verifier.unrestricted_or`). A
  table or alias used as a column, a name after an alias that is not a
  column, an alias column list, `COLUMNS()`, positional columns and Hive
  pattern columns are refused where the schema gives the table a protected
  column. A query that sqlglot and a database can tokenise differently is
  `BLOCKED` (`sql_verifier.ambiguous_tokenization`), and `SQLGuard` refuses
  it with `AMBIGUOUS_TOKENS`.
- **Guards read text through invisible characters**
  ([GHSA-v3m4-7qhm-rjpm](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-v3m4-7qhm-rjpm),
  medium). `MCPPoisonGuard`, `ExfiltrationGuard`, `ConfigGuard`,
  `PIIGuard`, `SovereigntyGuard` and `SecurityGateway.detect_injection`
  also match the text in NFKC with invisible characters (default-ignorables,
  controls, format characters, blanks, nonspacing marks) removed, read as
  spaces, and as the text shows, with Unicode tag characters read as ASCII
  and JSON strings decoded. `MCPPoisonGuard`'s phrases read through
  invisible characters inside words and between them at once. Patterns that
  were quadratic on long runs are searched in linear time.
- **`/verify/math` no longer admits identities that hold only after folding
  or rounding**
  ([GHSA-q7m5-rmvq-v848](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-q7m5-rmvq-v848),
  medium). Characters NFKC reads as other text (superscripts, subscripts,
  Roman numerals, squared units, letters in another width or font), two
  numbers with only space between them and numbers the parser splits in two
  are refused. When a side holds a number SymPy reads as a Float, or calls
  `Float`, a zero difference stands only if the claim holds with its
  decimals read exactly; otherwise it is disproven or `UNVERIFIABLE`
  (`math.inexact_decimal`). Values, derivatives, indefinite integrals and
  limits are re-checked the same way, in `VerificationEngine` too.
- **`ExfiltrationGuard` and `MCPPoisonGuard` decide a URL by the host it
  goes to**
  ([GHSA-3qh3-x222-q2jj](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-3qh3-x222-q2jj),
  medium). `verify_outbound_call` compares the allowlist with the parsed
  scheme and hostname, not with the start of the URL, so
  `https://api.openai.com:x@evil.example/` is refused; URLs with userinfo, a
  backslash in the host part or brackets around anything but an IPv6
  address are refused, and so is a host that is not ASCII. `MCPPoisonGuard`
  reads a URL in a tool description to the end of its host part, so
  `https://api.github.com,x@evil.example/` is refused.
- **`/verify/sql` refuses `SELECT ... INTO`**
  ([GHSA-6m2h-98rq-4f53](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-6m2h-98rq-4f53),
  medium). A query that creates a table and writes rows into it is a
  destructive command, refused unless destructive statements are allowed,
  as `CREATE TABLE ... AS SELECT` is.
- **`/verify/image` decides a size only from a whole image**
  ([GHSA-vch3-x5fq-m7r2](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-vch3-x5fq-m7r2),
  low). PNG, JPEG, GIF and WebP containers are walked (chunks, CRCs and
  inflated image data; blocks, frames and the length of LZW data; markers,
  segments, quantisation and Huffman tables and scans; RIFF chunks and the
  VP8X canvas, as libwebp reads them) and the dimensions are read only when
  the structure holds together as one image of that size; otherwise a size
  claim is `UNVERIFIABLE`. Animated WebP is not read. The check runs off the
  event loop, and a batch walks its image once.

### Other security changes

- **Packages are published only from a published release** (#623). PyPI,
  npm and crates.io are published only by the release workflows, through
  protected GitHub environments that the maintainer approves; a manual run
  publishes only to TestPyPI. npm and crates.io use trusted publishing, so
  no registry token is stored for them, and an npm version goes live only
  when the maintainer approves it on npm with 2FA. The Docker image is
  pushed only from `main` and release tags, and its version tags only for a
  release.
- **Every translation is screened for prompt injection** (#632, #641).
  Consensus, stats and the fact advisory sent the caller's text to the
  model without the check the natural-language and logic routes run; the
  check now runs in `TranslationLayer`, before any provider is called.
- **The injection phrase check reads text the way a model does** (#632,
  #644): invisible characters and fullwidth letters no longer hide a phrase
  from it.
- **A crafted question no longer stalls the server** (#645, #647). One
  phrase pattern was searched in time that grew with the square of the
  question, about 0.1 s for 10,000 characters while holding the interpreter
  lock, so even routes that screen in a thread stalled. Phrases are now
  searched in linear time, and the similarity check skips its costly ratio
  when an upper bound rules it out. No verdict changes.

### Upgrading to 11.0.0

These changes can break existing callers. Each is described in full in its
entry above or below.

- **`QWEDLocal` never verifies.** `QWEDLocal.verify`, `verify_math` and
  `verify_logic` return `verified` False for every claim, with the reason in
  `error`, and `qwed verify` exits 1. The answer and the formula both come
  from the model, so their agreement is not a check. To verify a maths
  claim, write it as an equation and send it to `/verify/math`; for logic,
  write the variables and constraints and use `LogicVerifier`.
- **`/verify/code`.** `javascript`, `typescript`, `java` and `go` are never
  `ADMIT`: they are `UNVERIFIABLE` (`code_verifier.language_unverifiable`)
  when no listed pattern shows them unsafe. SQL on `/verify/code` is decided
  by `SQLVerifier` without a schema: writes are refused, but tables and
  columns are not checked; `/verify/sql` checks them against the schema.
  Python that reads a name it does not bind (a notebook's `df`, a REPL's
  `np`, a name from a star import) is refused: pass the names your runtime
  binds with `CodeVerifier(bound_names=...)`. The executor, the stats gate
  and the consensus gate pass the names their sandboxes bind.
- **`/verify/logic` proves a claim** (#631, #640). The translation separates
  what the question takes as given from the claim it asks to prove, and the
  route decides the claim for every value: `VERIFIED` when it follows,
  proven false with a counterexample when it does not, and `UNVERIFIABLE`
  for constraints with no claim or constraints that cannot hold together. A
  satisfiable set of constraints was reported `VERIFIED`.
- **SQL**, on `/verify/sql`, batch SQL items, `SQLVerifier` and `SQLGuard`:
  - `sql_verifier.unknown_function` is new: a function sqlglot does not know
    and that is not listed (less common functions, user-defined functions,
    schema-qualified built-ins such as `pg_catalog.upper`; ClickHouse is
    hit most), a table function not known to generate rows, a cast to a
    type that is not built in (enum and domain types included) unless the
    value is NULL, any T-SQL `Type::member`, and any `@@` variable. In
    Spark, Databricks and Hive a `${` anywhere is refused, and a qualified
    name whose last part is a file extension (`sales.log`) is read as a
    file.
  - `sql_verifier.unrestricted_or` is new: ORs of ranges
    (`price < 10 OR price > 100`), `<>`, `NOT IN`, a wildcard `LIKE`,
    `IS NOT NULL`, a subquery or `EXISTS` in an OR, ORs across two tables
    or, without a schema, two columns, and optional-parameter idioms
    (`col = $1 OR $1 IS NULL`) are refused.
  - `sql_verifier.ambiguous_tokenization` is new: any query with a
    backslash, `--` without whitespace after it, a nested `/*` or a lone
    carriage return, in a string literal too; in MySQL, Spark, Databricks
    and Hive any string in double quotes, and MySQL's `||`. `SQLGuard`
    answers with `AMBIGUOUS_TOKENS`, `EXTERNAL_READ_BLOCKED` or
    `UNKNOWN_FUNCTION_BLOCKED`.
  - `SELECT ... INTO`, MySQL's `INTO @var` included, is a destructive
    command (`sql_verifier.malicious`).
- **Maths.** Superscripts, subscripts, Roman numerals, letters in another
  width or font, a number with a leading zero and two numbers separated only
  by space are refused, with a message saying how to write them (`**` or
  `^` for powers). A claim that calls `Float`, or whose decimals are too
  large to read exactly, is `UNVERIFIABLE` (`math.inexact_decimal`) where
  10.0.0 verified it (`Float(2) = 2`, `1e500 = 1e500`).
- **Images.** A size claim is `UNVERIFIABLE` for animated WebP, for a file
  whose structure does not hold together as one image (a bad CRC, an IDAT
  split by another chunk, stray bytes between JPEG segments, a JPEG whose
  height is set later, a simple WebP followed by another chunk), and for
  PNGs that call for more than 136 MiB of image data or more than 16,384
  chunks.
- **Guards.** `ExfiltrationGuard.verify_outbound_call` refuses a URL with
  userinfo, a backslash in its host part, a port outside 0 to 65535, or a
  host that is not ASCII (write such an entry in its `xn--` form), and a URL
  with no scheme against a hostname entry. In a tool description,
  `MCPPoisonGuard` refuses an `@` after a URL and before the next `/`, `?`
  or `#` (end a URL with no path with a slash), and URLs written
  `https:\\host` or `https:host`. A guard also refuses text whose reading
  without invisible characters makes a match (a nine-digit number with
  invisible characters between its digits).
- **Admission** (#630, #639). `admission_decision` refuses a verdict reached
  on a model's translation of the question, as the routes' own admission
  does; a translation verdict that does not state its scope is read as
  unchecked; and a natural-language maths verdict no longer reports
  `is_valid: true` for the model's translated expression.
- **Translation screening** (#632, #641). A question the injection check
  refuses is `BLOCKED` on consensus, with no answer, and on stats; a fact
  request that asks for the model advisory is `BLOCKED`
  (`fact_verifier.translation_refused`) when its claim or context is refused
  or longer than 10,000 characters.
- **Go.** The module path ends in `/v11`:
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v11`.

### Other changes since 10.0.0

#### Added

- **Natural-language and logic results name the model that translated**
  (#585, #648): `translation_model` beside `provider_used` in the response
  and the audit row, read from the provider's configuration, never from the
  model's answer, and never part of a verdict. The natural-language route
  now records the provider too.
- **NOTICE and a policy for the QWED name and logo** (#624). A NOTICE file
  names the copyright holder, `TRADEMARKS.md` says how the name and logo may
  be used, and CONTRIBUTING says how contributions are licensed and what to
  do before a pull request.
- **LICENSE and NOTICE in every package** (#625). The npm package, the
  crate, the Go module and the Docker images now carry the licence and the
  NOTICE attribution, as the Python wheel already did.

#### Fixed

- **A wrong claim no longer opens the consensus circuit breaker** (#642,
  #643). The breaker counted an engine's verdict as an engine failure, and
  every tenant shares it, so three wrong claims in a row blocked consensus
  for everyone for 30 seconds. It now counts only an engine that did not
  answer.
