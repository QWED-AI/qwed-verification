# QWED Go SDK

Official Go SDK for the [QWED Verification Protocol](https://github.com/QWED-AI/qwed-verification).

[![Go Reference](https://pkg.go.dev/badge/github.com/QWED-AI/qwed-verification/sdk-go/v18.svg)](https://pkg.go.dev/github.com/QWED-AI/qwed-verification/sdk-go/v18)
[![Go Report Card](https://goreportcard.com/badge/github.com/QWED-AI/qwed-verification/sdk-go/v18)](https://goreportcard.com/report/github.com/QWED-AI/qwed-verification/sdk-go/v18)
[![CI](https://github.com/QWED-AI/qwed-verification/actions/workflows/ci.yml/badge.svg)](https://github.com/QWED-AI/qwed-verification/actions)

## Installation

```bash
go get github.com/QWED-AI/qwed-verification/sdk-go/v18
```

The module lives in the `sdk-go/` subdirectory and tracks the main QWED version
line, so it carries the `/v18` major-version suffix and is released under
`sdk-go/vX.Y.Z` tags, such as `go get github.com/QWED-AI/qwed-verification/sdk-go/v18@v18.0.0`.

## Quick Start

```go
package main

import (
    "context"
    "fmt"
    "log"

    qwed "github.com/QWED-AI/qwed-verification/sdk-go/v18"
)

func main() {
    // Create client
    client := qwed.NewClient("your-api-key")

    // Verify math
    result, err := client.VerifyMath(context.Background(), "2 + 2 = 4")
    if err != nil {
        log.Fatal(err)
    }
    
    fmt.Println(result.Status, result.Admission) // VERIFIED ADMIT
    fmt.Println(result.IsAdmitted())             // true
}
```

## Reading a result

Every verification returns the server's DiagnosticResult envelope:

| Field | Meaning |
|-------|---------|
| `Status` | `StatusVerified`, `StatusUnverifiable` or `StatusBlocked` (`StatusUnknown` for a missing value or one this SDK does not know) |
| `RawStatus` | The server's status text exactly as sent, such as `SAT` where `Status` is `StatusUnknown`; never used for admission |
| `Admission` | `AdmissionAdmit` or `AdmissionBlocked` where the endpoint decides (`AdmissionUnknown` for a value this SDK does not know); empty where it does not, as on `/verify/fact` and batch fact items |
| `ProofRef` | Set only when `Status` is `StatusVerified`: SHA-256 of the engine's evidence in the canonical encoding of the Verification Context spec (v1.0, section 3.3) when the token's `qwed.proof_encoding` is `canonical-json-1`; a token without that claim has one from Python's `json.dumps(evidence, sort_keys=True)` (evidence that encoding cannot hold, and tokens issued before it), except a natural-language maths token issued before it, whose `proof_ref` is SHA-256 of `str(evidence)`, a Python dict repr. A proof an engine already holds as text (the agent-state guard's committed bytes) is hashed as that text |
| `Attestation` | On a `StatusVerified` answer, the server's signed token: an ES256 JWT whose header `kid` names a key at `GET /.well-known/jwks.json`, and whose `qwed.proof_hash` claim is the answer's `ProofRef`. Verify it with `client.VerifyAttestation` (below). |
| `AgentMessage`, `DeveloperFields`, `IsAuthoritative`, `ConstraintID` | Explanation and detail |
| `Extra` | The endpoint's own fields, such as `is_valid`, `issues` or `error`. Numbers here and in `DeveloperFields` are `json.Number`, so they keep their exact text |

**Gate on `IsAdmitted()`, not on `Status`.** `VERIFIED` means the engine reached a deterministic answer, not that the claim holds: `2 + 2 = 5` is `VERIFIED · BLOCKED` (proven false), and unsafe code is `VERIFIED · BLOCKED` (proven unsafe). `IsAdmitted()` is true only for `ADMIT` together with `VERIFIED` and a `ProofRef`; a missing or unknown admission is never admitted.

The `Verified` field and `IsVerified()` are deprecated. Decoding always sets `Verified` to `IsAdmitted()`, whatever the body says, and `IsVerified()` returns `IsAdmitted()`. Endpoints that make no admission decision (`/verify/fact`, `/verify/rag`, `/verify/process`, and batch fact items) are therefore never admitted. `/verify/logic` and batch logic items decide one as `/verify/natural_language` does: their verdict covers the constraints an LLM translated the question into, so the admission is `AdmissionBlocked` until QWED verifies the translation itself ([#585](https://github.com/QWED-AI/qwed-verification/issues/585)). `/verify/rag` and `/verify/process` return `StatusUnverifiable`: what their guards check comes from the request itself, so the guard's result is advisory only, in `developer_fields.advisory_checks` ([#320](https://github.com/QWED-AI/qwed-verification/issues/320)). An older server also sent the guard's result as a top-level `verified`; it is kept in `Extra["verified"]` and `DeveloperFields["verified"]`.

### Verifying the attestation

Every `StatusVerified` answer carries `Attestation`, an ES256 JWT the server
signed after checking the verdict. Verifying it shows that server issued a
VERIFIED verdict for this answer's `ProofRef` (and, when you pass `Query`,
for that statement). On a route that decides an admission (maths, code,
SQL and natural language, the agent route, and their batch items), the
token signs that too, and `VerifyAttestation`
checks it is the answer's `Admission`. It covers only what the token signs,
not other fields of the response such as `AgentMessage`:

```go
result, err := client.VerifyMath(ctx, "2+2=4")
if err != nil {
    log.Fatal(err)
}
// Fetches /.well-known/jwks.json (cached for five minutes), then checks the
// signature, issuer, expiry (and any nbf), a VERIFIED status, and that the
// token is this answer's (its proof_hash is result.ProofRef). If no cached
// key verifies it, the keys are fetched once more, at most once every 30 s,
// to pick up a rotated key or a restarted server's new one.
claims, err := client.VerifyAttestation(ctx, result, qwed.AttestationOptions{Query: "2+2=4"})
if err != nil {
    log.Printf("attestation does not verify for this answer: %v", err)
} else {
    log.Printf("attested by %s", claims.Issuer)
}
```

Every error wraps `ErrAttestation`. `ErrKeysUnavailable` says the keys could
not be fetched; that failure is returned to every caller for 30 seconds
after the fetch ends, without another request (a token the cached keys do
not verify gets it too), and keys past their five minutes are not used
instead. A caller waiting for another's fetch stops when its own context
ends. `GetJWKS` returns a copy of the keys. To verify offline, or against
keys you pinned, call
`qwed.VerifyAttestation(token, &jwks, proofRef, opts)` (set `opts.Admission` to check the
admission; for an answer without one, `qwed.CheckAdmission(claims, "")` requires
that the token signs none) with the JWKS you
hold. A token says the server reached the verdict; whether to act on it is
still `IsAdmitted()`.

A token lives for 24 hours by default (30 days at most). To check one kept with a record after it has expired, give `opts.At`, the record's time: the token must have been issued by then and not yet expired then, and the time cannot be later than now; everything else is checked as usual. The leeway widens the token's bounds, as it does for the current time: a token that expired within the leeway of that time still verifies. Take the time from the record itself (an audit row's `timestamp`, which the audit chain covers), never from the token or from whoever hands it to you. The key that signed it must still be in the JWKS you give: run the server with a configured signing key (`QWED_SIGNING_KEY`, the same on every replica), since an ephemeral one is replaced on every restart, and save the server's JWKS before you rotate that key (#578).

### Rebuilding a `proof_ref`

When the token names `canonical-json-1`, rebuild the `proof_ref` from the evidence instead of trusting it (#773):

```go
// Only a proof_ref in this encoding can be rebuilt here; refuse any other.
if claims.QWED.ProofEncoding != qwed.ProofEncodingCanonicalJSON {
    return errors.New("the token names no encoding this check rebuilds")
}
var rebuilt string
switch {
case haveRow:
    // An audit row's proof_evidence is already the canonical text: hash it as it is.
    rebuilt = qwed.StatementHash(row.ProofEvidence)
case haveJSON:
    // Evidence you hold as ordinary JSON text: encode it, then hash.
    var err error
    if rebuilt, err = qwed.ProofRefOfJSONText(evidenceJSON); err != nil {
        return err
    }
default:
    return errors.New("no evidence to rebuild the proof_ref from")
}
if rebuilt != claims.QWED.ProofHash {
    return errors.New("the evidence is not what the token signed")
}
```

- `CanonicalJSONOfText(text)` reads JSON text as the server does, and `CanonicalJSON(value)` encodes a Go value (`nil`, `bool`, `string`, `float64`, the integer kinds, `[]any`, `map[string]any`): keys sorted by UTF-16 code units, no whitespace, non-ASCII kept as it is (no Unicode normalization), numbers as RFC 8785 writes them (`1.0` is `1`, `-0` is `0`). `ComputeProofRef` and `ProofRefOfJSONText` return `sha256:<hex>` of it.
- Read text with `CanonicalJSONOfText`, not `encoding/json`: it keeps the last value of a key named twice, replaces a lone surrogate with U+FFFD, and reads `9007199254740993` into a `float64` as `9007199254740992`, so it would hash text that says something else. To encode a struct, marshal it to JSON text first. A `float32` and a nil `[]any` or `map[string]any` are refused: each would say two things (`float32(0.1)` is not the double `0.1`, and `encoding/json` writes a nil slice as `null`).
- Every refusal wraps `ErrCanonicalJSON`, and one of `ErrNotJSON`, `ErrNonFinite`, `ErrInexactInteger`, `ErrLoneSurrogate`, `ErrDuplicateKey` or `ErrUnsupportedValue`. Text that is not UTF-8, given to `CanonicalJSONOfText`, is `ErrNotJSON`; a Go string or key that is not UTF-8, given to `CanonicalJSON`, is `ErrUnsupportedValue`, as is a value JSON has not, or more than 10,000 arrays and objects nested in one another (the values inside do not count). Nothing is encoded another way.
- A number of any length reads as the double nearest it, rounded once, as Python and JavaScript read it: `strconv.ParseFloat` is not used on a literal whose exponent it would cap.
- Hash stored canonical text, such as an audit row's `proof_evidence`, as it is: read back, the canonical encoding of 2^64 (`18446744073709552000`) is an integer no double holds exactly, and is refused.
- A token without `ProofEncoding` has a `proof_ref` in the earlier, Python-specific encoding: these functions do not rebuild it. A `proof_ref` is a commitment under its encoding, not an identifier to compare across encodings ([ADR-006](../docs/adr/ADR-006-proof-ref-versioned-commitment.md)).

## Features

- **Zero Dependencies** - Uses only Go standard library, attestation checks included
- **Context Support** - All methods accept `context.Context` for cancellation
- **Mockable** - Implements `Verifier` interface for easy testing
- **Type Safe** - Full type definitions for all requests/responses

## Available Methods

| Method | Description |
|--------|-------------|
| `Health(ctx)` | Check API health status |
| `Verify(ctx, query)` | Natural language verification |
| `VerifyMath(ctx, expr)` | Mathematical expression verification |
| `VerifyLogic(ctx, query)` | Logic/reasoning verification (Z3) |
| `VerifyCode(ctx, code, lang)` | Code security scanning |
| `VerifyFact(ctx, claim, context)` | Fact verification |
| `VerifySQL(ctx, query, schema, dialect)` | SQL validation |
| `VerifyBatch(ctx, items, opts)` | Batch verification |

## Client Options

```go
client := qwed.NewClient("api-key",
    qwed.WithBaseURL("http://localhost:8000"), // your local QWED server
    qwed.WithTimeout(30 * time.Second),
    qwed.WithHTTPClient(customClient),
)
```

By default the base URL is an `https://` URL, or `http://` to this machine
(`localhost`, a loopback address). Any other, such as
`http://qwed.example.com`, would send the API key and every query in clear
text, so each request returns an error that wraps `ErrInsecureTransport` and
nothing is sent (#828). `NewClient` itself returns no error. The URL is read as `net/http` reads it, so the host
checked is the host asked.

Where the network to the server is trusted (a private or container network),
add `qwed.WithAllowInsecureHTTP()`. It opens `http://` only; other schemes are
still refused. The attestation keys are still never fetched over plain http
from another machine, so to verify attestations such a client must be given
them with `WithJWKS`.

The client does not follow redirects, which could take the key elsewhere,
whatever the `CheckRedirect` of a client given with `WithHTTPClient`. Its
`Transport` is used as it is: a proxy you set there also gets plain http
requests to this machine. The proxy named by `HTTP_PROXY` does not.

## Testing with Mocks

The SDK provides a `Verifier` interface for easy mocking:

```go
type Verifier interface {
    Health(ctx context.Context) (map[string]interface{}, error)
    Verify(ctx context.Context, query string) (*VerificationResponse, error)
    VerifyMath(ctx context.Context, expression string) (*VerificationResponse, error)
    // ... other methods
}

// In your tests:
type MockVerifier struct{}

func (m *MockVerifier) VerifyMath(ctx context.Context, expr string) (*qwed.VerificationResponse, error) {
    return &qwed.VerificationResponse{
        Status:    qwed.StatusVerified,
        Admission: qwed.AdmissionAdmit,
        ProofRef:  "sha256:...",
    }, nil
}

// Use mock in your code that accepts Verifier interface
func ProcessData(v qwed.Verifier, data string) error {
    result, err := v.VerifyMath(context.Background(), data)
    // ...
}
```

## Error Handling

```go
result, err := client.VerifyMath(ctx, "invalid")
if err != nil {
    if qwedErr, ok := err.(*qwed.QWEDError); ok {
        fmt.Printf("QWED Error [%s]: %s\n", qwedErr.Code, qwedErr.Message)
        fmt.Printf("HTTP Status: %d\n", qwedErr.StatusCode)
    }
}
```

Without `WithAllowInsecureHTTP`, a base URL that would send the API key in
clear text to another machine gives each API request an error for which
`errors.Is(err, qwed.ErrInsecureTransport)` is true; see
[Client Options](#client-options). The attestation key fetch from
such a URL (`GetJWKS`, or `VerifyAttestation` with no pinned keys) gives
`ErrInsecureKeyFetch` instead, with or without the option. An API request answered with a redirect
gives a `*QWEDError` with code `QWED-TRANSPORT-002`, and nothing is sent on.
(If its `Location` is not a URL, the error is `net/http`'s own, without that
code.) A redirect on the attestation key fetch is `ErrKeysUnavailable`.

## Response Types

```go
type VerificationResponse struct {
    Status          VerificationStatus     // VERIFIED, UNVERIFIABLE, BLOCKED or UNKNOWN
    RawStatus       string                 // the server's status text, such as SAT
    Admission       Admission              // ADMIT, BLOCKED, UNKNOWN, or "" for no decision
    ProofRef        string                 // set only for VERIFIED
    AgentMessage    string
    IsAuthoritative *bool
    ConstraintID    string
    DeveloperFields map[string]interface{}
    Extra           map[string]interface{} // the endpoint's own fields
    Verified        bool                   // Deprecated: set to IsAdmitted()
}

func (r *VerificationResponse) IsAdmitted() bool
```

A batch job:

```go
batch, err := client.VerifyBatch(ctx, []qwed.BatchItem{
    {Query: "2 + 2 = 4", Type: qwed.TypeMath},
    {Query: "2 + 2 = 5", Type: qwed.TypeMath},
}, nil)
if err != nil {
    log.Fatal(err)
}
// batch.Status is the job state: completed, partial, failed, ...
fmt.Println(batch.JobID, batch.Status, batch.CompletedItems, batch.FailedItems, batch.TotalItems)
for _, item := range batch.Items {
    // item.Status is the item state; item.Result is its verification answer.
    fmt.Println(item.Query, item.Status, item.IsAdmitted())
}
```

## Tests

```bash
go test ./...
```

`contract_test.go` parses responses captured from the server, stored in
`sdk-fixtures/` at the repository root, so run the tests from a checkout of
the whole repository. The Rust and TypeScript SDKs parse the same files, and
`tests/test_issue_468_rust_sdk_contract.py` fails if the server's answers
drift from them.

## Examples

See the [examples](./examples/) directory for complete usage examples.

## License

Apache 2.0 - See [LICENSE](../LICENSE)

## Related

- [QWED Main Repository](https://github.com/QWED-AI/qwed-verification)
- [Python SDK](https://pypi.org/project/qwed/)
- [TypeScript SDK](https://www.npmjs.com/package/@qwed-ai/sdk)
- [Documentation](https://docs.qwedai.tech)
