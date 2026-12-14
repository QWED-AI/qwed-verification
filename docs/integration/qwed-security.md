# QWED Security Integration Contract v1.0

This contract defines how the QWED Security GitHub App / GitHub Action must consume
QWED Verification Context documents: v1.0, and v1.1, which a QWED server
returns signed (see [spec v1.1](../../spec/v1.1/verification-context.md)).

## Output envelope

QWED Security surfaces should render this envelope:

```json
{
  "verification_context": { },
  "verdict": "VERIFIED | UNVERIFIABLE | BLOCKED",
  "admission": "ADMIT | DENY",
  "proof_ref": "sha256:<64-hex> or null",
  "resolved": true
}
```

`verification_context` MUST be a schema-valid Verification Context document
(v1.0, or v1.1 with its `attestation`).

## Fail-closed rules

- Gate execution/shipping **exclusively** on `admission == "ADMIT"`.
- `VERIFIED` requires a resolvable `proof_ref`. If `proof_ref` is missing,
  malformed, or does not resolve, treat the result as fail-closed and `DENY`.
- `UNVERIFIABLE` and `BLOCKED` MUST always map to `DENY`.
- Schema validation failure MUST fail closed.
- Canonical encoding failure MUST fail closed.
- Never expose `UNVERIFIABLE` or `BLOCKED` as `ADMIT`.
- A resolvable `proof_ref` does not show who issued a document: anyone can
  compute one. Trust an `ADMIT` only from a v1.1 document whose
  `attestation` verifies against the issuing server's JWKS and signs this
  document; a document without one, or whose attestation fails, MUST be
  treated as `DENY`.

## QWED verification surfaces

- API:
  - `POST /verification-context/from-diagnostic`
  - `POST /verification-context/validate`
  - `POST /verification-context/resolve`
- Python SDK:
  - `QWEDClient.create_verification_context_from_diagnostic(...)`
  - `QWEDClient.validate_verification_context(...)`
  - `QWEDClient.resolve_verification_context(...)`
- CLI:
  - `qwed context validate [--jwks-file <jwks> | --server <url>] <file>`
  - `qwed context resolve [--jwks-file <jwks> | --server <url>] <file>`
  - `qwed context from-diagnostic --diagnostic-file <file> --query <query> --verifier <verifier>`

`POST /verification-context/from-diagnostic` records a diagnostic the caller
supplies; it does not vouch for it. The document's verdict is the
diagnostic's status (a `VERIFIED` one needs an attestation token that binds
the status, `proof_ref` and query, or the document is `BLOCKED`). The
caller's message and developer fields are kept under
`developer_fields.caller_supplied` and decide nothing.

The token records the decision; it does not take the place of the check, so
a signature alone vouches for nothing. For a `VERIFIED` diagnostic whose
token checks out, the engine that signed it is run again on the query:

- It reproduces the verdict (`VERIFIED`, the same `proof_ref`): the document
  is `VERIFIED` and names the engine as its verifier. Its admission is
  `ADMIT` if the token also signs `ADMIT` (`qwed.admission`) and the
  admission rule admits the fresh result, and `DENY` otherwise.
- It does not, or cannot be run again: the document is `BLOCKED`, and
  records what the token attests (`attested_proof_ref`,
  `attested_admission`).

Maths, code and SQL can be run again, with the inputs the engine had besides
the query in `engine_inputs` (`schema_ddl` and `dialect` for SQL, `language`
for code, `context` for maths); a verdict of any other engine cannot.
`developer_fields.reverification` says which engine was asked and what came
of it. Every document the route returns is v1.1, signed by the server
(`attestation`).

`QWEDClient.validate_verification_context(...)` and
`QWEDClient.resolve_verification_context(...)` verify that attestation
against the server's JWKS before asking the server, by default: a document
with none is `{"valid": false, "error": "attestation_required"}` (or
`"resolved": false`), and one whose attestation does not verify or is not
this document's is `"attestation_invalid"`. Keys that cannot be fetched raise
`KeysUnavailableError`. Pass `require_attestation=False` to check the schema
or `proof_ref` alone.

`POST /verification-context/validate` and `/resolve` check the attestation
the same way by default, with the server's own key; send
`"require_attestation": false` to skip it. `qwed context validate` and
`qwed context resolve` check it with the keys of `--jwks-file` or `--server`;
a signed document with neither is `attestation_keys_required`, and
`--no-require-attestation` skips the check.

## Read a document's text once, and strictly

JSON lets an object name a key twice, and readers disagree on what that
means: Python's `json` and JavaScript's `JSON.parse` keep the last value,
others keep the first. A document that names a key twice can therefore say
one thing to QWED and another to you (GHSA-w56v-wqrj-8rxc).

- The server answers 400 for a request body in which an object names a
  key twice, on every route that reads its body.
- `qwed context resolve` and `qwed context validate` refuse such a file.
- If you hold a document as text, read it with a reader that refuses a
  repeated key, and act on what that same reader returned. In Python:
  `json.loads(text, object_pairs_hook=qwed_new.core.json_text.unique_keys)`.
  The TypeScript SDK's `resolveDocumentProofRef`, `computeDocumentProofRef`
  and `computeDocumentHash` take text and refuse it.
- Do not have one component check a document and another parse the same
  text again with a different reader.

## Conformance expectations for other language SDKs

Other SDKs MUST:

1. Validate Verification Context documents against the JSON Schema of their
   `spec_version` (v1.0 or v1.1).
2. Derive and resolve `proof_ref` using the normative canonical encoding.
   The vectors in `sdk-fixtures/documents/verification-context.json` are the
   test (#781): for each document, its `proof_ref`, its document hash, or
   the reason it is refused, and whether its stored `proof_ref` resolves.
3. Reject unpaired UTF-16 surrogates, non-string object keys, non-finite numbers,
   integers that do not round-trip through IEEE-754 doubles, and, in JSON text,
   a key named twice in one object (#773). The vectors in
   `sdk-fixtures/encoding/canonical-json.json` are the test: every `encodes`
   entry must give its `canonical` text, and every `refuses` entry must be refused.
4. Fail closed on any validation or resolution error.
5. Never admit execution/shipping unless `admission == "ADMIT"`.
6. Verify a v1.1 document's `attestation` as spec v1.1 §4 describes before
   trusting its admission.

Where the SDKs in this repository stand:

| SDK | 1. Schema | 2. Resolve a document | 3. Encoding | 6. Document attestation |
|---|---|---|---|---|
| Python | yes | yes | yes | yes |
| TypeScript | no | yes (#781) | yes | no |
| Go | no | no | yes | no |
| Rust | no | no | yes | no |

An SDK that resolves a document without checking its schema or its
attestation has shown that the document is whole, not that it is valid
under the spec or that the server issued it. Until an SDK does all of 1, 2
and 6, have the server check the document
(`POST /verification-context/resolve`), or use the Python SDK.
