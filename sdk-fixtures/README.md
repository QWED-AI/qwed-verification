# SDK contract fixtures

Responses captured from the QWED server (FastAPI `TestClient`) for the
requests the SDKs send. The Rust (`sdk-rust/tests/contract.rs`), Go
(`sdk-go/contract_test.go`) and TypeScript (`sdk-ts/tests/contract.test.ts`)
contract tests parse them, and `tests/test_issue_468_rust_sdk_contract.py`
fails if the server's answers to the deterministic requests drift from them.

| File | Request | `status` · `admission` |
|------|---------|------------------------|
| `math_verified.json` | `/verify/math` `2 + 2 = 4` | `VERIFIED · ADMIT` |
| `math_false.json` | `/verify/math` `2 + 2 = 5` | `VERIFIED · BLOCKED` |
| `math_ambiguous.json` | `/verify/math` `1/2(3+1)` | `BLOCKED · BLOCKED` |
| `code_safe.json` | `/verify/code` `x = 1 + 1` | `VERIFIED · ADMIT` |
| `code_unsafe.json` | `/verify/code`, Python code with a shell call | `VERIFIED · BLOCKED` |
| `sql.json` | `/verify/sql` `SELECT id FROM users` | `VERIFIED · ADMIT` |
| `natural_language.json` | `/verify/natural_language`, no provider | `UNVERIFIABLE · BLOCKED` |
| `logic.json` | `/verify/logic`, no provider | `BLOCKED · BLOCKED` |
| `fact.json` | `/verify/fact` | `UNVERIFIABLE`, no admission |
| `batch.json` | `/verify/batch`, two math items | job `completed`; items `VERIFIED · ADMIT` and `VERIFIED · BLOCKED` (proven false, as `/verify/math`; #530) |

The natural-language, logic and fact answers depend on the configured LLM
provider, so the Python test checks only their envelope rules.

## The canonical encoding (`encoding/canonical-json.json`, #773)

Not a response, so in its own directory: vectors for the canonical JSON encoding of spec v1.0 section 3.3 (RFC 8785),
the one an engine's `proof_ref` names as `qwed.proof_encoding`
`"canonical-json-1"`. The server's tests
(`tests/test_issue_773_canonical_vectors.py`), the TypeScript SDK's
(`sdk-ts/tests/canonical.test.ts`), the Go SDK's
(`sdk-go/canonical_test.go`) and the Rust SDK's (`sdk-rust/tests/canonical.rs`)
read the same file.

- A vector's JSON text is `json`, or `json_parts` built from it: each
  `[text, times]` repeated and joined. A run of 40 or more letters or digits in
  the file reads as a key to secret scanners, so long numbers are written that
  way.
- `encodes`: JSON text (`json`), its canonical encoding (`canonical`) and the
  SHA-256 of that (`proof_ref`). Each expected encoding is written by hand
  from the spec and RFC 8785 (`source` says which), not produced by an
  encoder: implementations that agree with each other but not with the spec
  fail. `canonical_reads_back` is false where the canonical text, read again,
  is refused (below).
- `refuses`: JSON text that must be refused, never encoded another way, and
  why: `not_json`, `non_finite`, `inexact_integer`, `lone_surrogate`,
  `duplicate_key`.

What the vectors fix, beyond the spec's own examples:

- **Numbers.** `1` and `1.0` encode alike, `-0` is `0`, and exponents start
  below `1e-6` and from `1e21`. A number of any length is the double nearest
  it, rounded once, half to even: 1 + 2^-53 is `1`, and the same followed 900
  digits later by a `1` is `1.0000000000000002`; `0.` + 99,999 zeros +
  `1e100000` is `1`; the 768-digit midpoint (2^54 - 1) x 2^-1075 rounds to
  even, so no implementation may drop its last digit. Of two shortest forms
  equally close to a double, the even one is written:
  `1000000000000000.25` is `1000000000000000.2`. A number written without a fraction or
  exponent is an integer and must be exact (`9007199254740993` is refused);
  with either it is rounded to the nearest double, as in every language
  (`9007199254740993.0` is `9007199254740992`).
- **Canonical text is not always input.** The canonical encoding of 2^64 is
  `18446744073709552000`, which, read back, is an integer no double holds
  exactly. Hash stored canonical text as it is.
- **Strings.** No Unicode normalization (NFC and NFD encode apart); only
  characters below U+0020, `"` and `\` are escaped; lone surrogates are
  refused.
- **Objects.** Keys sort by UTF-16 code units, not code points; an explicit
  `null` differs from an omitted key; a key named twice, even once
  unescaped, is refused (RFC 8785 reads I-JSON); keys such as `__proto__`
  are keys like any other.

Regenerate nothing: edit the file by hand, from the spec, and the tests
check each `proof_ref` against its `canonical`.

## The admission rule (`admission/is-admitted.json`, GHSA-crm4-94g6-xcxx)

Response bodies and whether an SDK must admit each. The Python SDK's tests
(`tests/test_ghsa_crm4_is_admitted_proof_ref.py`) and the TypeScript SDK's
(`sdk-ts/tests/contract.test.ts`) read it; the Go and Rust SDKs' tests are
to read the same file.

- The rule the four SDKs share: nothing is admitted but a response whose
  `status` is exactly `VERIFIED` and whose `proof_ref` is a non-empty
  string; and where the response carries an `admission`, only exactly
  `ADMIT` admits.
- **Where they differ, on purpose.** A route that decides no admission
  (`/verify/image`, for one) can still answer `VERIFIED` with a
  `proof_ref`. The Python SDK admits it by the server's own rule
  (`is_valid` true, not reached on a model's translation); the TypeScript,
  Go and Rust SDKs admit nothing without `admission: "ADMIT"`. That case is
  not in the file.

## Verification Context documents (`documents/verification-context.json`, #781)

Vectors for resolving a whole Verification Context document: its `proof_ref`
(spec v1.0 section 3.3) and its `document_hash` (v1.1 section 3). The
server's tests read them (`tests/test_issue_781_document_vectors.py`), and
so do the TypeScript SDK's (`sdk-ts/tests/document.test.ts`); the Go and
Rust SDKs' tests are to read the same file.

- `json` is the document as JSON text. It is read with the canonical reader,
  whose own vectors are in `encoding/canonical-json.json`, not with the
  language's default parser.
- `proof_ref` is the SHA-256 of the canonical encoding of
  `{"formal_statement": object.formal_statement, "context": context}` with
  `context.evidence.proof_ref` left out. Only that one member is left out: a
  `proof_ref` deeper in the evidence, or beside it, is bound.
- `document_hash` is the SHA-256 of the canonical encoding of the whole
  document with the top-level `attestation` left out. It means something
  only under the server's signature.
- Each is given as `{"canonical": ..., "value": ...}`, the canonical text
  and its SHA-256, or as `{"refused": reason}`. The reasons are listed in
  the file's `refusals`. Text the reader refuses is refused for both, and
  that includes text in which any object names a key twice, wherever the
  key is (GHSA-w56v-wqrj-8rxc): two readers would read two documents. A
  document with no bound payload has no `proof_ref` and still has a
  `document_hash`.
- `resolves` is whether the stored `context.evidence.proof_ref` resolves:
  the verdict is `VERIFIED`, and the stored `proof_ref` is the computed one,
  character for character. Resolving never fails: a document that cannot be
  read or computed does not resolve.
- Where `resolves` is true, `schema_valid` says whether the document is also
  valid under the spec's JSON Schema. The server's resolve checks the schema
  as well, and answers false where it is not; an implementation that does
  not check the schema must say so.

What the vectors pin down: key order and whitespace change neither value;
the stored `proof_ref`, the verdict, the spec version and the formalization
are in the `document_hash` and not in the `proof_ref`; the attestation is in
neither.

As above, the canonical texts are written by hand from the spec. Edit the
file by hand; the tests check each value against its canonical text with
`hashlib` alone.

## Documents signed by another issuer (`documents/signed-by-another-issuer.json`, #840)

Vectors for checking a v1.1 document's `attestation` (spec v1.1 section 4)
when the issuer is not a QWED server. The Python tests read them
(`tests/test_issue_840_another_issuer.py`); the TypeScript, Go and Rust SDKs'
tests are to read the same file when those SDKs check a document's
attestation.

- `issuer` and `jwks` are what the consumer pins. The JWKS holds two ES256
  keys, as during a rotation, and an RSA key, which verifies nothing in this
  format (section 7). `not_pinned` holds the key of somebody else, for the
  tests to check signatures with; never pass it to the code under test as a
  key to trust.
- `json` is the document's text without its `attestation`. `attestation` is
  the token in parts, or `null` for a document with none. Put it together as
  `base64url(header) + "." + base64url(claims) + "." + signature`, without
  padding, where `header` and `claims` are the exact text signed (encode them
  as they are, do not parse and write them again) and `signature` is its
  parts joined. A whole token in the repository would read as a leaked secret
  to secret scanners.
- `verifies` is whether the attestation shows that the pinned issuer signed
  this document. Where it is false, `refused` is the reason, from the file's
  `refusals`. Each such document is wrong in that one way, but an
  implementation may check in another order and name another reason: what it
  must do is refuse.
- `admitted` is whether a consumer may act on the document after every check
  of `docs/integration/qwed-security.md`. Two documents verify and are not
  admitted: a signed `DENY`, and one whose `proof_ref` does not resolve.
- `signed_with` says what made the signature, whatever the header says: the
  `kid` of a key in `jwks` or `not_pinned`, or `HMAC` for the HS256 vector
  and `nothing` for the `alg` `none` one. A document with no attestation has
  no `signed_with`.

Tokens that are not expired last until 2100, so an SDK needs no way to set the
clock.

Do not edit `signed-by-another-issuer.json` by hand: a signature cannot be
written by hand. Add the vector to `scripts/make_signed_document_vectors.py`
and run it. It uses no QWED code and
no JWT library, keeps no private key, and so replaces every key and signature
each time.

Every `VERIFIED` answer carries `attestation`, its signed token (an ES256
JWT, #319). Here it is a placeholder string, not a token: the fixtures pin
where the field is and that it is a string, and a real JWT in the repository
reads as a leaked secret to secret scanners. Tests that need a real token
issue one at test time (`tests/test_issue_319_deliver_attestations.py`) and
verify it against `/.well-known/jwks.json`.
