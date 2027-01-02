# @qwed-ai/sdk

> TypeScript/JavaScript SDK for QWED Verification Protocol

[![npm version](https://img.shields.io/npm/v/@qwed-ai/sdk.svg)](https://www.npmjs.com/package/@qwed-ai/sdk)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0%2B-blue.svg)](https://www.typescriptlang.org/)

## Installation

```bash
npm install @qwed-ai/sdk
# or
yarn add @qwed-ai/sdk
# or
pnpm add @qwed-ai/sdk
```

## Quick Start

```typescript
import { QWEDClient, isAdmitted } from '@qwed-ai/sdk';

const client = new QWEDClient({
  apiKey: 'qwed_your_api_key',
  baseUrl: 'http://localhost:8000', // optional
});

const result = await client.verifyMath('2 + 2 = 4');
console.log(result.status);       // 'VERIFIED'
console.log(result.admission);    // 'ADMIT'
console.log(isAdmitted(result));  // true
```

## Reading a result

Every verification returns the server's DiagnosticResult envelope:

| Field | Meaning |
|-------|---------|
| `status` | `VERIFIED`, `UNVERIFIABLE` or `BLOCKED` (`UNKNOWN` for a missing value or one this SDK does not know) |
| `rawStatus` | The server's status text exactly as sent, such as `SAT` where `status` is `UNKNOWN`; never used for admission |
| `admission` | `ADMIT` or `BLOCKED` where the endpoint decides (`UNKNOWN` for a value this SDK does not know); absent where it does not, as on `/verify/fact` and batch fact items |
| `proof_ref` | Set only when `status` is `VERIFIED` |
| `attestation` | The server's signed token on a `VERIFIED` answer (see [Attestations](#attestations)) |
| `agent_message`, `developer_fields`, `is_authoritative`, `constraint_id` | Explanation and detail |
| any other key | The endpoint's own fields, such as `is_valid`, `issues` or `error`. Numbers come from `JSON.parse`, so an integer above 2^53 or a long decimal is rounded |

**Gate on `isAdmitted(result)`, not on `status`.** `VERIFIED` means the engine reached a deterministic answer, not that the claim holds: `2 + 2 = 5` is `VERIFIED · BLOCKED` (proven false), and unsafe code is `VERIFIED · BLOCKED` (proven unsafe). `isAdmitted()` is true only for `ADMIT` together with `VERIFIED` and a `proof_ref`; a missing or unknown admission is never admitted.

`verified` and `isVerified()` are deprecated. The parser always sets `verified` to `isAdmitted(result)`, whatever the body says, and `isVerified()` returns `isAdmitted()`. Endpoints that make no admission decision (`/verify/fact`, `/verify/rag`, `/verify/process`, and batch fact items) are therefore never admitted. `/verify/logic` and batch logic items decide one as `/verify/natural_language` does: their verdict covers the constraints an LLM translated the question into, so the admission is `BLOCKED` until QWED verifies the translation itself ([#585](https://github.com/QWED-AI/qwed-verification/issues/585)). `/verify/rag` and `/verify/process` return `UNVERIFIABLE`: what their guards check comes from the request itself, so the guard's result is advisory only, in `developer_fields.advisory_checks` ([#320](https://github.com/QWED-AI/qwed-verification/issues/320)). An older server also sent the guard's result as a top-level `verified`; the parser replaces it, and the guard's value stays in `developer_fields.verified`. If you fetch responses yourself, pass the parsed JSON to `parseVerificationResponse()` or `parseBatchResponse()`.

## Verification Methods

### Natural Language

```typescript
const result = await client.verify('Is 15% of 200 equal to 30?');
```

### Math Expressions

```typescript
const result = await client.verifyMath('x**2 + 2*x + 1 = (x+1)**2');
console.log(isAdmitted(result)); // true for a true identity
console.log(result.is_valid);
```

### Logic (QWED-DSL)

```typescript
const result = await client.verifyLogic('(AND (GT x 5) (LT y 10))');
// The verdict covers the translated constraints only: admission is BLOCKED
// and isAdmitted() is false, whatever the status.
console.log(result.status, result.admission);
```

### Code Security

```typescript
const result = await client.verifyCode(`
  import os
  os.system('rm -rf /')
`, { language: 'python' });

console.log(result.status, result.admission); // 'VERIFIED', 'BLOCKED'
console.log(isAdmitted(result));              // false
console.log(result.issues);                   // what was found
```

### Fact Verification

```typescript
const result = await client.verifyFact(
  'Paris is the capital of France',
  'France is a country in Europe. Its capital city is Paris.'
);
// A heuristic match is not a proof: UNVERIFIABLE, with no admission.
console.log(result.status);                // 'UNVERIFIABLE'
console.log(result.deterministic_verdict); // 'SUPPORTED'
```

### SQL Validation

```typescript
const result = await client.verifySQL(
  'SELECT * FROM users WHERE id = 1',
  'CREATE TABLE users (id INT PRIMARY KEY, name TEXT)',
  { dialect: 'postgres' }
);
```

The verdict holds for the dialect you pass, and no other: the same text can
mean something else in another database (`||` joins text in SQLite and
PostgreSQL, and is OR in MySQL). **Pass the dialect your database speaks**
(`'postgres'`, `'mysql'`, `'sqlite'`, ...; sqlglot's names). Without one,
`verifySQL` sends `'postgres'`, so the verdict is for PostgreSQL only. A
dialect the server does not know, an empty one included, is refused with
HTTP 400. QWED does not check which dialect your database speaks.

## Batch Verification

```typescript
const batch = await client.verifyBatch([
  { query: '2+2=4', type: VerificationType.Math },
  { query: '3*3=9', type: VerificationType.Math },
  { query: '(AND (GT x 5))', type: VerificationType.Logic },
]);

console.log(batch.job_id, batch.status); // job state, such as 'completed' or 'partial'
console.log(batch.completed_items, batch.failed_items, batch.total_items);
for (const item of batch.items) {
  // item.status is the item's state (`completed`, `failed`);
  // item.result is its verification answer.
  console.log(item.query, item.result?.status, isAdmitted(item.result));
}
```

## Attestations

Every `VERIFIED` answer carries `attestation`: an ES256 JWT the server signed
after checking the verdict (no request option is needed). Verifying it shows
that server issued a VERIFIED verdict for this answer's `proof_ref` (and,
when you pass the query, for that statement). On a route that decides an
admission (maths, code, SQL and natural language, the agent route, and
their batch items), the token signs that too,
and `client.verifyAttestation` checks it is the answer's `admission`. It
covers only what the token signs, not other fields of the response such as
`agent_message`:

```typescript
const result = await client.verifyMath('2 + 2 = 4');
if (result.attestation) {
  // Fetches the server's keys from /.well-known/jwks.json (cached for five
  // minutes) and checks the signature, issuer, expiry (and any nbf), a
  // VERIFIED status, and that the token is this answer's (its proof_hash is
  // result.proof_ref). If the key the token names is missing or does not
  // verify it, the keys are fetched once more, at most every 30 s.
  const claims = await client.verifyAttestation(result, '2 + 2 = 4');
  console.log(claims.exp); // when the token expires
}
```

The `proof_ref` is SHA-256 of the engine's evidence in the canonical encoding of the Verification Context spec (v1.0, section 3.3) when the token's `qwed.proof_encoding` is `canonical-json-1`; a token without that claim has one from Python's `json.dumps(evidence, sort_keys=True)` (evidence that encoding cannot hold, and tokens issued before it), except a natural-language maths token issued before it, whose `proof_ref` is SHA-256 of `str(evidence)`, a Python dict repr. A proof an engine already holds as text (the agent-state guard's committed bytes) is hashed as that text.

### Rebuild a `proof_ref`

When the token names `canonical-json-1`, rebuild the `proof_ref` from the evidence instead of trusting it (#773):

```typescript
import { proofRefOfJsonText, statementHash, PROOF_ENCODING } from '@qwed-ai/sdk';

// Only a proof_ref in this encoding can be rebuilt here; refuse any other.
if (claims.qwed.proof_encoding !== PROOF_ENCODING) {
  throw new Error('the token names no encoding this check rebuilds');
}
let rebuilt: string;
if (row) {
  // An audit row's proof_evidence is already the canonical text: hash it as it is.
  rebuilt = await statementHash(row.proof_evidence);
} else if (evidenceJson !== undefined) {
  // Evidence you hold as ordinary JSON text: encode it, then hash (throws CanonicalJsonError).
  rebuilt = await proofRefOfJsonText(evidenceJson);
} else {
  throw new Error('no evidence to rebuild the proof_ref from');
}
if (rebuilt !== claims.qwed.proof_hash) {
  throw new Error('the evidence is not what the token signed');
}
```

`statementHash(text)` is `sha256:<hex>` of the text's UTF-8 bytes, nothing more.

- `canonicalJsonOfText(text)` reads JSON text as the server does, and `canonicalJson(value)` encodes a JavaScript value: keys sorted by UTF-16 code units, no whitespace, non-ASCII kept as it is (no Unicode normalization), numbers as RFC 8785 writes them (`1.0` is `1`, `-0` is `0`). `computeProofRef(value)` and `proofRefOfJsonText(text)` return `sha256:<hex>` of it.
- Read text with `canonicalJsonOfText`, not `JSON.parse`: `JSON.parse` keeps the last value of a key named twice and reads `9007199254740993` as `9007199254740992`, so it would hash text that says something else.
- Anything the encoding cannot hold is refused with `CanonicalJsonError` (its `reason`): a number that is not finite, an integer no double holds exactly, a lone UTF-16 surrogate, a key named twice in one object, text that is not JSON, or a value JSON has not (`undefined`, a `Date`, a `Map`, a cycle). It is never encoded another way.
- Hash stored canonical text, such as an audit row's `proof_evidence`, as it is: read back, the canonical encoding of 2^64 (`18446744073709552000`) is an integer no double holds exactly, and is refused.
- A token without `qwed.proof_encoding` has a `proof_ref` in the earlier, Python-specific encoding: these functions do not rebuild it. A `proof_ref` is a commitment under its encoding, not an identifier to compare across encodings ([ADR-006](../docs/adr/ADR-006-proof-ref-versioned-commitment.md)).

### Resolve a Verification Context document

A Verification Context document (spec v1.0 and v1.1) carries two commitments. Both can be rebuilt from the document's JSON text (#781):

```typescript
import { computeDocumentHash, computeDocumentProofRef, resolveDocumentProofRef } from '@qwed-ai/sdk';

// text: the document as JSON text, as it was received. Not a parsed object.
if (!(await resolveDocumentProofRef(text))) {
  throw new Error('the document does not resolve');
}
const proofRef = await computeDocumentProofRef(text);
const documentHash = await computeDocumentHash(text);
```

- `computeDocumentProofRef(text)` is SHA-256 of the canonical encoding of the document's formal statement and context, without the stored `context.evidence.proof_ref`.
- `computeDocumentHash(text)` is SHA-256 of the canonical encoding of the whole document without its top-level `attestation`. It is the `document_hash` a v1.1 attestation signs.
- `resolveDocumentProofRef(text)` is true when the verdict is `VERIFIED` and the stored `proof_ref` is the computed one, character for character. Nothing about the text makes it throw: text that cannot be read does not resolve.
- All three hash with Web Crypto (global in browsers and Node 19+, `node:crypto` on Node 18). Where there is none, such as a browser page served over plain `http://` from anything but localhost, they reject with the runtime's error, `resolveDocumentProofRef` included: that is not an answer about the document, so it is not `false`.
- All three take JSON text and read it with the canonical reader, for the reasons given above for `JSON.parse`. The first two throw `DocumentError`, whose `reason` says why.

What resolving does not show:

- **Who issued the document.** Anyone can compute a `proof_ref` and a document hash, an attacker included. A document is the server's only if its attestation verifies against the server's keys and names this document hash. This SDK does not yet check a document's attestation; the Python SDK's `verify_document_attestation` does.
- **That the document is valid under the spec's JSON Schema.** The server's `/verification-context/resolve` also checks the schema; these functions do not.

To verify offline, or against keys you pinned, call
`verifyAttestation(token, jwks, { proofRef, query, admission })` with the JWKS you
hold. A failure throws `AttestationError`. A token says the server reached
the verdict; whether to act on it is still `isAdmitted(result)`.
`parseAttestation` only decodes a token, without checking it.

A token lives for 24 hours by default (30 days at most). To check one kept with a record after it has expired, give `at` (Unix seconds, or a `Date`), the record's time: the token must have been issued by then and not yet expired then, and the time cannot be later than now; everything else is checked as usual. The leeway widens the token's bounds, as it does for the current time: a token that expired within the leeway of that time still verifies. Take the time from the record itself (an audit row's `timestamp`, which the audit chain covers), never from the token or from whoever hands it to you. The key that signed it must still be in the JWKS you give: run the server with a configured signing key (`QWED_SIGNING_KEY`, the same on every replica), since an ephemeral one is replaced on every restart, and save the server's JWKS before you rotate that key (#578).

## Agent Verification

```typescript
// Register an agent
const agent = await client.registerAgent({
  agent: {
    name: 'CustomerBot',
    type: 'supervised',
    principal_id: 'org_123',
  },
  permissions: {
    allowed_engines: [VerificationType.SQL, VerificationType.Math],
    allowed_tools: ['database_read'],
  },
  budget: {
    max_daily_cost_usd: 50,
  },
});

// Verify agent action
const decision = await client.verifyAgentAction({
  agent_id: agent.agent_id,
  agent_token: agent.agent_token,
  action: {
    type: 'execute_sql',
    query: 'SELECT * FROM customers',
  },
});

if (decision.decision === 'APPROVED') {
  // Safe to execute
}
```

## Error Handling

```typescript
import { QWEDClient, QWEDError, QWEDAuthError, QWEDRateLimitError } from '@qwed-ai/sdk';

try {
  const result = await client.verify('test');
} catch (error) {
  if (error instanceof QWEDAuthError) {
    console.error('Invalid API key');
  } else if (error instanceof QWEDRateLimitError) {
    console.error(`Rate limited. Retry after ${error.retryAfter}s`);
  } else if (error instanceof QWEDError) {
    console.error(`Error ${error.code}: ${error.message}`);
  }
}
```

`new QWEDClient(...)` itself throws `InsecureTransportError` (a
`QWEDError`, code `QWED-TRANSPORT-001`) for a `baseUrl` that would send the
API key in clear text to another machine; see [Configuration](#configuration).
An API request answered with a redirect throws `QWEDError` with code
`QWED-TRANSPORT-002`: the client does not follow it. A redirect on the
attestation key fetch is a key fetch failure, `QWED-ATTEST-001`.

## Types

All types are exported and fully documented:

```typescript
import {
  VerificationType,
  VerificationStatus,
  Admission,
  VerificationResponse,
  BatchResponse,
  BatchItemResult,
  AgentVerificationResponse,
  // ... and more
} from '@qwed-ai/sdk';
```

## Configuration

```typescript
const client = new QWEDClient({
  apiKey: 'qwed_...',          // Required
  baseUrl: 'http://localhost:8000', // Optional, your local QWED server (the default)
  timeout: 30000,              // Optional, default: 30000ms
  headers: {                   // Optional custom headers
    'X-Custom-Header': 'value',
  },
});
```

`baseUrl` is an `https://` URL, or `http://` to this machine (`localhost`, a
loopback address). Any other, such as `http://qwed.example.com`, would send
the API key and every query in clear text, so the client throws
`InsecureTransportError` when it is made, before any request (#829). The
URL is read as `fetch` reads it, so the host checked is the host asked, and
each request is sent to the URL checked. Write it in full, with `//`: a
browser reads `/qwed` against the page it is on, and `https:host` too when
that page is https, so both are refused. For a path on the page's own
server, pass `new URL('/qwed', location.href).href`.
Where the network to the server is trusted (a private or container
network), pass `allowInsecureHttp: true`. It opens `http://` only; other
schemes are still refused. The attestation keys are still never fetched
over plain http from another machine, so to verify attestations such a
client must be given them pinned as `jwks`: without it, `getJwks()` and
`verifyAttestation()` reject. The client does not follow redirects, which
could take the key elsewhere, and nothing is sent on: an API request
answered with a redirect throws `QWEDError` with code `QWED-TRANSPORT-002`,
and a redirect on the attestation key fetch is a key fetch failure
(`QWED-ATTEST-001`).

## Building from source

Working on the SDK itself needs Node 26. The dev toolchain declares
`eslint` 10 (`^20.19.0 || ^22.13.0 || >=24`) and `vitest` 5
(`^22.12.0 || ^24.0.0 || >=26.0.0`, peer `@types/node ^22 || >=24`):
Node 26 satisfies both, and matches CI (`sdk-tests.yml`) and
`@types/node ^26`. Node 21, Node 23, and Node 25 are outside the
vitest range, so they are not supported for development.

That is a build-tooling floor, not a runtime one. The published package keeps
`engines.node: ">=18.0.0"`, because the APIs this client uses (`fetch`,
`AbortController`, `atob`) are present in Node 18.0.0 and consumers install
nothing from `devDependencies`. Raising `engines.node` to match the lint
toolchain would reject real Node 18 users for a constraint that cannot affect
them.

Two TypeScript compilers are installed. `npm run typecheck` runs TypeScript 7,
installed as `@typescript/native`. TypeScript 7 has no JavaScript API, and
`tsup`, which writes the `.d.ts` files, and `typescript-eslint` still need it,
so `typescript` stays on 6.0, the last line `typescript-eslint` accepts. Both
read `tsconfig.json`; `types: ["node"]` is set because TypeScript 6 and later
no longer load every `@types` package by themselves.

```bash
npm ci
npm run typecheck   # TypeScript 7: src/, then src/ and tests/ together
npm run lint        # eslint src tests consumer-check
npm run build       # tsup -> dist/ (cjs + esm + .d.ts)
npm run typecheck:consumer  # TypeScript 7 compiles consumer-check/ against dist/
npx vitest run      # contract and client tests; tests/proxy.test.ts runs dist/
```

`npm run typecheck:consumer` compiles `consumer-check/consumer.ts` as a
project that installs the package would, through `package.json`'s `types`,
with module resolution `bundler` and `NodeNext`, and without Node's types, as
in a browser. Build first.

`npm test` builds `dist/` first. With `npx vitest run`, build first: the proxy
tests start Node processes that import `dist/index.mjs`.

The contract tests in `tests/contract.test.ts` parse responses captured from
the server, stored in `sdk-fixtures/` at the repository root. The Go and Rust
SDKs parse the same files, and `tests/test_issue_468_rust_sdk_contract.py`
fails if the server's answers drift from them.

## License

Apache 2.0

