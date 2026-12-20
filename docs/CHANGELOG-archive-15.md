# Changelog archive: 15.0.0 to 15.0.1

Versions 15.0.0 to 15.0.1. Newer versions are in [CHANGELOG.md](../CHANGELOG.md),
13.0.0 to 14.0.0 in [CHANGELOG-archive-13-14.md](CHANGELOG-archive-13-14.md),
11.0.0 to 12.0.0 in [CHANGELOG-archive-11-12.md](CHANGELOG-archive-11-12.md),
9.0.0 to 10.0.0 in [CHANGELOG-archive-9-10.md](CHANGELOG-archive-9-10.md),
and 8.0.0 and earlier in [CHANGELOG-archive.md](CHANGELOG-archive.md).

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
