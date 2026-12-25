# qwed

> Rust SDK for QWED Verification Protocol

[![crates.io](https://img.shields.io/crates/v/qwed.svg)](https://crates.io/crates/qwed)
[![Rust 1.70+](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org/)

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
qwed = "19.0.0"
tokio = { version = "1.0", features = ["rt-multi-thread", "macros"] }
```

## Quick Start

```rust
use qwed::QWEDClient;

#[tokio::main]
async fn main() -> Result<(), qwed::Error> {
    let client = QWEDClient::new("qwed_your_api_key");

    let result = client.verify_math("2 + 2 = 4").await?;
    println!("Status: {:?}", result.status);       // Verified
    println!("Admitted: {}", result.is_admitted()); // true

    Ok(())
}
```

## Reading a result

Every verification returns the server's DiagnosticResult envelope:

| Field | Meaning |
|-------|---------|
| `status` | `Verified`, `Unverifiable` or `Blocked` (`Unknown` for a value this SDK does not know) |
| `raw_status` | The server's status text exactly as sent, such as `SAT` where `status` is `Unknown`; never used for admission |
| `admission` | `Some(Admit)` or `Some(Blocked)` where the endpoint decides; `None` where it does not |
| `proof_ref` | Set only when `status` is `Verified`: SHA-256 of the engine's evidence in the canonical encoding of the Verification Context spec (v1.0, section 3.3) when the token's `qwed.proof_encoding` is `canonical-json-1`; a token without that claim has one from Python's `json.dumps(evidence, sort_keys=True)` (evidence that encoding cannot hold, and tokens issued before it), except a natural-language maths token issued before it, whose `proof_ref` is SHA-256 of `str(evidence)`, a Python dict repr. A proof an engine already holds as text (the agent-state guard's committed bytes) is hashed as that text |
| `attestation` | On a `Verified` answer, the server's signed token: an ES256 JWT whose header `kid` names a key at `GET /.well-known/jwks.json`, and whose `qwed.proof_hash` claim is the answer's `proof_ref`. Verify it with `client.verify_attestation` (below). |
| `agent_message`, `developer_fields`, `is_authoritative`, `constraint_id` | Explanation and detail |
| `extra` | Endpoint-specific fields, such as `is_valid` or `issues` |

**Gate on `is_admitted()`, not on `status`.** `Verified` means the engine reached a deterministic answer, not that the claim holds: `2 + 2 = 5` is `Verified` (proven false) with admission `Blocked`, and unsafe code is `Verified` (proven unsafe) and `Blocked`. `is_admitted()` is true only for `Admit` together with `Verified` and a `proof_ref`; a missing or unknown admission is never admitted.

Endpoints that make no admission decision (`/verify/fact`, `/verify/rag`, `/verify/process`, and batch fact items) are therefore never admitted. `/verify/logic` and batch logic items decide one as `/verify/natural_language` does: their verdict covers the constraints an LLM translated the question into, so the admission is `Blocked` until QWED verifies the translation itself ([#585](https://github.com/QWED-AI/qwed-verification/issues/585)). `/verify/rag` and `/verify/process` return `Unverifiable`: what their guards check comes from the request itself, so the guard's result is advisory only, in `developer_fields.advisory_checks` ([#320](https://github.com/QWED-AI/qwed-verification/issues/320)). An older server also sent the guard's result as a `verified` field, which is not an admission; it is in `extra["verified"]` and `developer_fields`. The deprecated `is_verified()` returns `is_admitted()`.

### Verifying the attestation

Every `Verified` answer carries `attestation`, an ES256 JWT the server
signed after checking the verdict. Verifying it shows that server issued a
VERIFIED verdict for this answer's `proof_ref` (and, when you pass the
query, for that statement). On a route that decides an admission (maths,
code, SQL and natural language, the agent route, and their batch items), the
token signs that too, and
`verify_attestation` checks it is the answer's `admission`. It covers only
what the token signs, not other fields of the response such as
`agent_message`:

```rust
use qwed::{AttestationError, AttestationOptions};

let result = client.verify_math("2+2=4").await?;
// Fetches /.well-known/jwks.json (cached for five minutes), then checks the
// signature, issuer, expiry (and any nbf), a VERIFIED status, and that the
// token is this answer's (its proof_hash is result.proof_ref). If no cached
// key verifies it, the keys are fetched once more, at most once every 30 s,
// to pick up a rotated key or a restarted server's new one.
match client.verify_attestation(&result, &AttestationOptions::new().query("2+2=4")).await {
    Ok(claims) => println!("attested by {}", claims.iss),
    Err(error) => println!("attestation does not verify for this answer: {error}"),
}
```

`AttestationError::KeysUnavailable` says the keys could not be fetched; that
failure is returned to every caller for 30 seconds after the fetch ends,
without another request (a token the cached keys do not verify gets it too),
and keys past their five minutes are not used instead. To verify offline, or
against keys you pinned, call `qwed::verify_attestation(token, &jwks,
proof_ref, &options)` with the JWKS you hold (`options.at(time)` checks a
token kept with a record at that time, after it has expired; see below) (`options.admission(...)` checks
the admission too; for an answer without one, `qwed::check_admission(&claims,
None)` requires that the token signs none). A token says the server reached
the verdict; whether to act on it is still `is_admitted()`. The checks use
the RustCrypto `p256` crate.

A token lives for 24 hours by default (30 days at most). To check one kept with a record after it has expired, give `options.at(time)`, the record's time: the token must have been issued by then and not yet expired then, and the time cannot be later than now; everything else is checked as usual. The leeway widens the token's bounds, as it does for the current time: a token that expired within the leeway of that time still verifies. Take the time from the record itself (an audit row's `timestamp`, which the audit chain covers), never from the token or from whoever hands it to you. The key that signed it must still be in the JWKS you give: run the server with a configured signing key (`QWED_SIGNING_KEY`, the same on every replica), since an ephemeral one is replaced on every restart, and save the server's JWKS before you rotate that key (#578).

### Rebuilding a `proof_ref`

When the token names `canonical-json-1`, rebuild the `proof_ref` from the evidence instead of trusting it (#773):

```rust
// Only a proof_ref in this encoding can be rebuilt here; refuse any other.
if claims.qwed.proof_encoding.as_deref() != Some(qwed::PROOF_ENCODING_CANONICAL_JSON) {
    return Err("the token names no encoding this check rebuilds".into());
}
let rebuilt = if let Some(row) = &row {
    // An audit row's proof_evidence is already the canonical text: hash it as it is.
    qwed::statement_hash(&row.proof_evidence)
} else if let Some(text) = &evidence_json {
    // Evidence you hold as ordinary JSON text: encode it, then hash.
    qwed::proof_ref_of_json_text(text)?
} else {
    return Err("no evidence to rebuild the proof_ref from".into());
};
if rebuilt != claims.qwed.proof_hash {
    return Err("the evidence is not what the token signed".into());
}
```

- `canonical_json_of_text(text)` reads JSON text as the server does, and `canonical_json(&value)` encodes a `serde_json::Value`: keys sorted by UTF-16 code units, no whitespace, non-ASCII kept as it is (no Unicode normalization), numbers as RFC 8785 writes them (`1.0` is `1`, `-0` is `0`). `compute_proof_ref` and `proof_ref_of_json_text` return `sha256:<hex>` of it.
- Read text with `canonical_json_of_text`, not `serde_json::from_str`: a `Value` it parses keeps the last value of a key named twice and reads an integer past `u64` as the nearest `f64`, so it can hash text that says something else. A number of any length reads as the double nearest it, rounded once, as Python and JavaScript read it.
- Each refusal is a `CanonicalJsonError`, whose `reason()` names it as the shared vectors do: `NotJson`, `NonFinite`, `InexactInteger` (also for a `u64` or `i64` no double holds exactly), `LoneSurrogate`, `DuplicateKey`, or `TooDeep` (more than 128 arrays and objects nested in one another, `serde_json`'s own limit, so a small thread stack never overflows; the values inside do not count). Nothing is encoded another way.
- Hash stored canonical text, such as an audit row's `proof_evidence`, as it is: read back, the canonical encoding of 2^64 (`18446744073709552000`) is an integer no double holds exactly, and is refused.
- A token without `proof_encoding` has a `proof_ref` in the earlier, Python-specific encoding: these functions do not rebuild it. A `proof_ref` is a commitment under its encoding, not an identifier to compare across encodings ([ADR-006](../docs/adr/ADR-006-proof-ref-versioned-commitment.md)).

## Verification Methods

### Natural Language

```rust
let result = client.verify("Is 15% of 200 equal to 30?").await?;
```

### Math Expressions

```rust
let result = client.verify_math("x**2 + 2*x + 1 = (x+1)**2").await?;
```

### Logic (QWED-DSL)

```rust
let result = client.verify_logic("(AND (GT x 5) (LT y 10))").await?;
// The verdict covers the translated constraints only: admission is Blocked,
// so is_admitted() is false.
```

### Code Security

```rust
let result = client.verify_code(r#"
import os
os.system('rm -rf /')
"#, "python").await?;
```

### Fact Verification

```rust
let result = client.verify_fact(
    "Paris is the capital of France",
    "France is a country in Europe. Its capital city is Paris.",
).await?;
```

### SQL Validation

```rust
let result = client.verify_sql(
    "SELECT * FROM users WHERE id = 1",
    "CREATE TABLE users (id INT PRIMARY KEY, name TEXT)",
    "postgres",
).await?;
```

## Batch Verification

```rust
use qwed::{BatchItem, VerificationType};

let items = vec![
    BatchItem { query: "2+2=4".into(), r#type: Some(VerificationType::Math) },
    BatchItem { query: "3*3=9".into(), r#type: Some(VerificationType::Math) },
];

let batch = client.verify_batch(items).await?;
println!("Job {} is {}", batch.job_id, batch.status);
for item in &batch.items {
    if let Some(result) = &item.result {
        println!("{}: {:?}, admitted={}", item.id, result.status, item.is_admitted());
    }
}
```

## Client Configuration

```rust
use std::time::Duration;

let client = QWEDClient::with_options(
    "qwed_...",
    "http://localhost:8000", // your local QWED server
    Duration::from_secs(60),
);
```

By default the base URL is an `https://` URL, or `http://` to this machine
(`localhost`, a loopback address). Any other, such as
`http://qwed.example.com`, would send the API key and every query in clear
text, so each request returns `Error::InsecureTransport` and nothing is sent
(#830). The URL is read as `reqwest` reads it, so the host checked is the host
asked.

Where the network to the server is trusted (a private or container network),
add `.with_allow_insecure_http()`. It opens `http://` only; other schemes are
still refused. The attestation keys are still never fetched over plain http
from another machine, so to verify attestations such a client must be given
them with `.with_jwks(jwks)`.

The client does not follow redirects, which could take the key elsewhere.
Plain http to this machine does not go through the proxy that `HTTP_PROXY` or
`ALL_PROXY` names; other requests do.

## Error Handling

```rust
use qwed::{QWEDClient, Error};

match client.verify("test").await {
    Ok(result) => println!("Admitted: {}", result.is_admitted()),
    Err(Error::Auth) => eprintln!("Invalid API key"),
    Err(Error::RateLimit) => eprintln!("Rate limit exceeded"),
    Err(Error::Api { code, message }) => eprintln!("Error {}: {}", code, message),
    Err(e) => eprintln!("Error: {}", e),
}
```

Unless the client was made with `with_allow_insecure_http()`, an API request to
a base URL that would send the key in clear text to another machine gives
`Error::InsecureTransport`; the attestation key fetch from such a URL gives
`AttestationError::KeysUnavailable`, with or without it. An API request
answered with a redirect gives `Error::Api` with code `QWED-TRANSPORT-002`, and
nothing is sent on. A redirect on the attestation key fetch is
`AttestationError::KeysUnavailable`.

## Types

| Type | Description |
|------|-------------|
| `VerificationType` | Enum: Math, Logic, Stats, Fact, Code, Sql, etc. |
| `VerificationStatus` | Enum: Verified, Unverifiable, Blocked, Unknown |
| `Admission` | Enum: Admit, Blocked, Unknown |
| `VerificationResponse` | The DiagnosticResult envelope, with `is_admitted()` |
| `BatchResponse`, `BatchResult` | A batch job and its items; each item (`BatchResult`) has `is_admitted()` |
| `Error` | Error enum with Http, Auth, RateLimit, Api, Serialization and InsecureTransport variants |
| `AttestationOptions` | How to verify an attestation: `AttestationOptions::new()`, then `.query(...)`, `.issuer(...)`, `.leeway(...)` |
| `AttestationClaims` | A verified token's claims: `iss`, `sub`, `iat`, `exp`, `nbf`, `jti` and `qwed` (`QwedClaims`, with the attested `AttestedResult`) |
| `AttestationError` | Why an attestation was not accepted: `Rejected`, `KeyMismatch` (fetching the keys again may help) or `KeysUnavailable` |
| `Jwks`, `Jwk` | A server's public keys, read from `/.well-known/jwks.json` or from JSON you hold |

## Async Runtime

This crate requires `tokio` as the async runtime:

```rust
#[tokio::main]
async fn main() {
    // ...
}
```

## License

Apache 2.0

