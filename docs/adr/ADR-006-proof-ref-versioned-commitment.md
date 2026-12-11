# ADR-006: proof_ref Is a Versioned Evidence Commitment

**Status:** Accepted (16.0.0)

## Context

[ADR-002](ADR-002-verification-context.md) defines `proof_ref` as an
immutable commitment to the verification evidence: it provides evidence
integrity and reproducibility, and it is not the proof.

ADR-002 does not say whether the same evidence must give the same `proof_ref`
in every release. Until 16.0.0 an engine's `proof_ref` was SHA-256 of
`json.dumps(evidence, sort_keys=True)`, whose separators, ASCII escaping and
float spelling are Python's, and the natural-language maths path hashed a
Python dict repr. A checker in another language could not rebuild either.
16.0.0 hashes the evidence in the canonical encoding Verification Context
documents already used (spec v1.0, section 3.3), and the verdict's token
names it (`qwed.proof_encoding: "canonical-json-1"`, #578). So the same
evidence gives a different `proof_ref` in 16.0.0 than in 15.0.1.

That change was released as a major version: a public field's value changed
for the same input. This ADR records the rule it followed, so the next change
of encoding or hash algorithm does not reopen the question.

## Decision

> **A `proof_ref` is a commitment to evidence under a named encoding and hash.
> It is not a permanent, version-independent identifier of the evidence or of
> the verification.**

1. **What a `proof_ref` means.** `sha256:<hex>` is a hash in one encoding.
   What it hashes depends on the artifact, and a checker rebuilds the one it
   holds:
   - **An engine's `proof_ref`** (on a `/verify` answer, in its token as
     `qwed.proof_hash`, on its audit row) hashes the engine's evidence
     (`diagnostics.compute_proof_ref`). It says "this record's evidence is
     these bytes".
   - **A Verification Context document's `proof_ref`** hashes the formal
     statement together with the context, its own `proof_ref` left out
     (`verification_context.compute_document_proof_ref`, spec section 3.3).
     The document's `document_hash` is a third, over the whole document
     except its `attestation`, and means something only under the server's
     signature.

   Neither names the claim, the verdict or the verification, and neither is
   rebuilt by the other's rule.
2. **It is immutable for its record.** A stored `proof_ref`, the token that
   signs it as `qwed.proof_hash` and the audit row that holds it are never
   rewritten. A record keeps verifying under the encoding it was made with.
3. **The encoding is named.** A token says how its `proof_ref` was computed
   (`qwed.proof_encoding`). A token with no such claim used the encoding of
   releases before 16.0.0. A checker recomputes with the encoding the token
   names, and never guesses another.
4. **The value may change between releases.** A new encoding or hash
   algorithm gives new values for the same evidence. Such a change:
   - gets a new name in the token (a new `qwed.proof_encoding` value, or a
     new hash tag in the reference, such as `sha3-256:`);
   - leaves records made before it valid under their own encoding;
   - is released as a major version, with an "Upgrading" note that says
     which values change.
5. **Compare a `proof_ref` only with its own record.** Compare it with the
   token of the same answer, or with a hash you compute from the evidence in
   the encoding that token names. Do not compare `proof_ref`s from different
   encodings, and do not use one as a key that must survive an upgrade.

## Consequences

- **Integrators.** To identify a verification over time, key it by its
  record (the audit entry's id, the token's `jti`), not by its `proof_ref`.
  To link records of the same evidence across encodings, keep the evidence
  (an audit row stores it as `proof_evidence` from 16.0.0) and recompute.
- **Mixed versions.** A server re-checks a token's `proof_ref` only in an
  encoding it knows. An older server that meets a newer token refuses it
  (fail-closed); it never accepts it by a looser comparison.
- **Verification Context documents.** Their `proof_ref` and `document_hash`
  have used the canonical encoding since spec v1.0. A change to it is a new
  spec version (`spec/README.md`).
- **Cryptographic migration.** A move to another hash, for example a
  post-quantum one, follows point 4: a new tag, old records valid, a major
  release.

## Rejected alternatives

- **"A `proof_ref` is a stable identifier."** It would freeze the encoding
  and the hash algorithm forever, Python's `json.dumps` included, and no
  other language could rebuild it.
- **"Re-hash old records in the new encoding."** It rewrites signed and
  chained records: their tokens and audit chains would no longer verify, and
  a record's history would depend on the release that read it.
- **"Accept both encodings without naming them."** A checker would try one
  encoding and then the other, so a value would match by either. The token
  names the encoding so that exactly one is checked.
