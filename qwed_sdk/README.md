# QWED SDK

> Python SDK for the QWED Verification Platform

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

## Installation

```bash
pip install qwed
```

---

## Quick Start

```python
from qwed_sdk import QWEDClient

client = QWEDClient(
    api_key="qwed_your_api_key",
    base_url="http://localhost:8000"  # or your production URL
)

# Verify a math query
result = client.verify("What is 15% of 200?")
print(result.status)  # "VERIFIED"
```

---

## Client Classes

### QWEDClient (Synchronous)

For standard Python applications.

```python
from qwed_sdk import QWEDClient

client = QWEDClient(api_key="qwed_...", base_url="http://localhost:8000")

# Use context manager for automatic cleanup
with QWEDClient(api_key="qwed_...") as client:
    result = client.verify("2+2=4")
```

### QWEDAsyncClient (Asynchronous)

For async/await applications (FastAPI, asyncio, etc.)

```python
from qwed_sdk import QWEDAsyncClient

async with QWEDAsyncClient(api_key="qwed_...") as client:
    result = await client.verify("Is 2+2=4?")
```

---

## Methods

### `verify(query, provider=None)`

Verify a natural language math query.

```python
result = client.verify("What is 15% of 200?")
print(result.status)       # "VERIFIED"
print(result.is_verified)  # True
print(result.result)       # {"answer": 30, ...}
```

### `verify_math(expression)`

Verify a mathematical expression or identity.

```python
result = client.verify_math("x**2 + 2*x + 1 = (x+1)**2")
print(result.is_verified)  # True (algebraic identity)

result = client.verify_math("2+2=5")
print(result.is_verified)  # False
```

### `verify_logic(query)`

Check whether a claim follows from the conditions a question states. The configured model translates the question into constraints and a claim, and Z3 decides the claim for every value of the variables.

```python
result = client.verify_logic("x is greater than 5. Is x greater than 3?")
print(result.status)       # "VERIFIED": the claim follows from the constraints
print(result.is_verified)  # False: the translation is not verified, so it is not admitted

result = client.verify_logic("x is greater than 5. Is x greater than 10?")
print(result.status, result.result["is_valid"])  # "VERIFIED" False: proven false
print(result.result["model"])                    # the counterexample, such as {"x": "6"}
```

Constraints with no claim are `UNVERIFIABLE`: one satisfying assignment proves nothing.

### `verify_code(code, language="python")`

Check code for security vulnerabilities.

```python
result = client.verify_code("import os; os.system('rm -rf /')")
print(result.is_verified)  # False - dangerous!
print(result.result)       # {"vulnerabilities": [...]}

# From file
with open("script.py") as f:
    result = client.verify_code(f.read())
```

### `verify_fact(claim, context)`

Verify a factual claim against provided context.

```python
result = client.verify_fact(
    claim="Paris is the capital of France",
    context="France is a country in Europe. Its capital city is Paris."
)
print(result.result["verdict"])  # "SUPPORTED"
```

### `verify_sql(query, schema_ddl, dialect="sqlite")`

Validate SQL query against a schema, read in one dialect.

```python
result = client.verify_sql(
    query="SELECT * FROM users WHERE id = 1",
    schema_ddl="CREATE TABLE users (id INT, name TEXT)",
    dialect="sqlite"
)
print(result.is_verified)  # True
```

The verdict holds for the dialect you pass, and no other: the same text can
mean something else in another database (`||` joins text in SQLite and
PostgreSQL, and is OR in MySQL). **Pass the dialect your database speaks**
(`"postgres"`, `"mysql"`, ...; sqlglot's names, in any case, and
`"postgresql"` is read as `"postgres"`). The default, `"sqlite"`, means
SQLite semantics only. A dialect the server does not know is refused with
HTTP 400, not read as another one. QWED does not check which dialect your
database speaks.

### `verify_batch(items)`

Process multiple verifications concurrently.

```python
result = client.verify_batch([
    {"query": "2+2=4", "type": "math"},
    {"query": "3*3=9", "type": "math"},
    {"query": "(AND (GT x 5))", "type": "logic"},
    {"query": "x**2 - y**2 = (x-y)*(x+y)", "type": "math"}
])

print(f"Total: {result.total_items}")
print(f"Success rate: {result.success_rate}%")

for item in result.items:
    print(f"{item.id}: {item.status} - {item.query[:30]}")
```

### `health()`

Check API health status.

```python
status = client.health()
print(status)  # {"status": "healthy", "version": "1.0.0"}
```

---

## Response Models

### VerificationResult

```python
@dataclass
class VerificationResult:
    status: str           # "VERIFIED", "FAILED", "ERROR", "BLOCKED"
    is_verified: bool     # True if verification passed
    result: dict          # Full response data
    error: str | None     # Error message if any
    latency_ms: float     # Request latency
    attestation: str | None  # The server's signed token, on a VERIFIED answer
    proof_ref: str | None    # The proof the token binds
```

### Verifying the attestation

Every `VERIFIED` answer carries `attestation`, an ES256 JWT the server
signed after checking the verdict. Verifying it shows that server issued a
VERIFIED verdict for this answer's `proof_ref` (and, when you pass `query`,
for that statement). On a route that decides an admission (maths, code,
SQL and natural language, the agent route, and their batch items), the
token signs that too, and `verify_attestation`
checks it is the answer's `admission`. It covers only what the token signs,
not other fields of the response such as `agent_message`:

```python
from qwed_sdk import AttestationError

result = client.verify_math("2+2=4")
if result.attestation:
    try:
        # Fetches /.well-known/jwks.json (cached for five minutes), then
        # checks the signature, issuer, expiry (and any nbf), a VERIFIED
        # status, and that the token is this answer's (its proof_hash is
        # result.proof_ref). If no cached key verifies it, the keys are
        # fetched once more, at most once every 30 s, to pick up a rotated
        # key or a restarted server's new one. If the keys cannot be
        # fetched it raises KeysUnavailableError (an AttestationError).
        claims = client.verify_attestation(result, query="2+2=4")
    except AttestationError as exc:
        print("attestation does not verify for this answer:", exc)
```

To verify offline, or against keys you pinned, use
`qwed_sdk.verify_attestation(token, jwks, proof_ref=..., query=..., admission=...)` with the
JWKS you hold. A token says the server reached the verdict; whether to act
on it is still the answer's admission.

A token lives for 24 hours by default (30 days at most). To check one kept with a record after it has expired, give `at=` (Unix seconds, or a timezone-aware `datetime`), the record's time: the token must have been issued by then and not yet expired then, and the time cannot be later than now; everything else is checked as usual. The leeway widens the token's bounds, as it does for the current time: a token that expired within the leeway of that time still verifies. Take the time from the record itself (an audit row's `timestamp`, which the audit chain covers), never from the token or from whoever hands it to you. The key that signed it must still be in the JWKS you give: run the server with a configured signing key (`QWED_SIGNING_KEY`, the same on every replica), since an ephemeral one is replaced on every restart, and save the server's JWKS before you rotate that key (#578). `qwed context validate` and
`qwed context resolve` take `--at` the same way (Unix seconds, a fraction allowed, or an ISO 8601 time with its offset).

The `proof_ref` is SHA-256 of the engine's evidence in the canonical encoding of the Verification Context spec (v1.0, section 3.3) when the token's `qwed.proof_encoding` is `canonical-json-1`; a token without that claim has one from Python's `json.dumps(evidence, sort_keys=True)` (evidence that encoding cannot hold, and tokens issued before it), except a natural-language maths token issued before it, whose `proof_ref` is SHA-256 of `str(evidence)`, a Python dict repr. A proof an engine already holds as text (the agent-state guard's committed bytes) is hashed as that text.

#### Keep a checkpoint of the audit trail

The audit trail is a hash chain: an edited, reordered or removed entry
breaks it, but removing the newest entries leaves a shorter chain that still
verifies. Keep a checkpoint outside the server's database, and check the
trail against it later:

```bash
# An admin's access token. The trail is verified first; one that does not verify gets no checkpoint.
CHECKPOINT=checkpoint-$(date +%F).json
QWED_ACCESS_TOKEN=$TOKEN qwed audit checkpoint --server https://qwed.example.com --output "$CHECKPOINT"
# (or: curl -H "Authorization: Bearer $TOKEN" https://qwed.example.com/audit/checkpoint > "$CHECKPOINT")

# Later: does the trail still hold it? On the server...
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -X POST https://qwed.example.com/audit/checkpoint/check \
     -d "$(jq '{checkpoint, at: .issued_at}' "$CHECKPOINT")"

# ...or offline, against an export (every entry up to the checkpoint's head) and the keys you hold.
qwed audit check-checkpoint "$CHECKPOINT" --export audit.csv --jwks-file qwed-jwks.json
```

A checkpoint signs the newest chained entry (its id and hash) and how many
chained entries the trail had up to it. It holds while the trail still has
that entry, unchanged, and exactly that many chained entries up to it.
`qwed audit checkpoint` sends the token only over https (or plain http to
this machine) and never overwrites a file. `qwed_sdk.verify_checkpoint` and
`checkpoint_holds` do the offline check in code. A kept checkpoint is checked at its `issued_at`, so
as for any kept token the server needs a configured signing key (#578).

#### Pin the server's keys in production

By default the client fetches the keys from the server it asked, so the
check is as good as that connection: whoever controls it can replace the
answer, sign it with their own key, and serve that key. Give the client the
keys instead, and it never fetches any:

```python
import json

# Saved once, over a path you trust: when the server was deployed, or from
# the public half of its QWED_SIGNING_KEY.
#   curl https://qwed.example.com/.well-known/jwks.json > qwed-jwks.json
with open("qwed-jwks.json") as handle:
    client = QWEDClient(api_key="qwed_...", base_url="https://qwed.example.com", jwks=json.load(handle))
```

A token no pinned key verifies is refused, and so is every token after the
server's key changes, until you pin the new one.

Keys are not fetched over plain `http://` from another machine: the check
fails with `InsecureKeyFetchError` and nothing is requested. `https://`, and
`http://` on this machine (`localhost`, a loopback address), are fetched as
before, and a redirect is never followed. No option turns the refusal off: a
client of a server it reaches over plain http pins the server's keys.

A token also says which QWED version decided the result
(`qwed.verifier_version`) and which deployment issued it (`iss`):

```python
# Refuse a verdict decided before a fix you depend on. A token from a server
# of 14.0.0 or earlier signs no version, and is refused where a minimum is asked.
claims = client.verify_attestation(result, min_verifier_version="14.0.1")

# A server that sets QWED_ISSUER_DID names itself in its tokens and signed
# documents. Tell the client which deployment it talks to: every check then
# expects that issuer, and a token or document from another is refused.
client = QWEDClient(api_key="qwed_...", base_url="https://qwed.example.com", issuer="did:web:qwed.example.com")
```

A token also names the organisation it was issued for (`qwed.audience`,
`org:` and the organisation's number, which you can read from any token the
server issued to you). A service that is handed tokens can refuse those
issued for someone else:

```python
claims = client.verify_attestation(result, audience="org:42")
```

The CLI takes the issuer too: `qwed context validate document.json --server https://qwed.example.com --issuer did:web:qwed.example.com`.

### Plain http to another machine

The client sends your API key with every request, so it is made only for
`https://`, or `http://` to this machine (`localhost`, a loopback address).
Any other `base_url` raises `InsecureTransportError` when the client is made,
before anything is sent. Where the network to the server is trusted (a
private network, a container network), say so:

```python
client = QWEDClient(api_key="qwed_...", base_url="http://qwed:8000", allow_insecure_http=True)
```

That client still fetches no keys in the clear: to verify attestations, pin
them (`jwks=`, above). The LangChain, LlamaIndex and CrewAI integrations
take `https://` or this machine only.

Plain http to this machine does not go through a proxy: the clients and the
CLI ignore `HTTP_PROXY`, `ALL_PROXY` and the system's proxy settings for it
(#852). Requests over `https://` use the proxy as before.

A client keeps the `base_url` it was made with: `client.base_url` can be read,
not changed, since these checks were made for that URL. Make another client for
another server.

### Verification Context documents

A document's `proof_ref` is a commitment anyone can compute, so it does not
show who issued the document. The server returns spec v1.1 documents, which
carry `attestation`: its signature over every other field of the document
(the token cannot sign itself). By default
`validate_verification_context` and `resolve_verification_context` verify
it against the server's keys before asking the server:

```python
# The maths answer above, restated as a document: its own query and token.
document = client.create_verification_context_from_diagnostic(
    diagnostic, query="2+2=4", verifier="math", attestation_token=result.attestation,
)
# For a SQL answer, send what the engine had besides the query as well:
#   engine_inputs={"schema_ddl": schema_ddl}
client.resolve_verification_context(document)        # {"resolved": True}
client.resolve_verification_context(forged_document) # {"resolved": False, "error": "attestation_invalid"}
client.validate_verification_context(local_v1_0)     # {"valid": False, "error": "attestation_required"}
client.validate_verification_context(local_v1_0, require_attestation=False)  # the schema alone
```

A token records a decision and does not take the place of the check: the
server runs the engine again on the query. If it reproduces the verdict, the
document is `VERIFIED`, and `ADMIT` if the token also signs `ADMIT` and the
fresh result is admitted. If it does not, or cannot be run again, the
document is `BLOCKED`. Maths, code and SQL answers can be run again
(`engine_inputs`: `schema_ddl` and `dialect` for SQL, `language` for code,
`context` for maths); any other answer cannot. An identity is decided with
no context, so its `engine_inputs` name none, or an empty one.

The server's routes and the CLI check it too, by default:

```bash
qwed context resolve --server http://localhost:8000 document.json
qwed context validate --jwks-file jwks.json document.json
qwed context validate --no-require-attestation local_v1_0.json
```

`client.verify_document_attestation(document)` returns the claims or raises
`AttestationError`; offline, use
`qwed_sdk.verify_document_attestation(document, jwks)`. Keys that cannot be
fetched raise `KeysUnavailableError` rather than report a document invalid.
The signature authenticates the document; it adds nothing to its verdict or
admission. A server without a configured signing key (`QWED_SIGNING_KEY` or
`QWED_SIGNING_KEY_FILE`) signs with a key generated per process, so its
documents stop verifying after a restart, or on another replica.

### BatchResult

```python
@dataclass
class BatchResult:
    job_id: str
    status: str                # "completed", "partial", "failed"
    total_items: int
    completed_items: int
    failed_items: int
    items: List[BatchItem]
    
    @property
    def success_rate(self) -> float  # Percentage of successful items
```

---

## Error Handling

```python
import httpx
from qwed_sdk import QWEDClient

client = QWEDClient(api_key="qwed_...")

try:
    result = client.verify("What is 2+2?")
except httpx.HTTPStatusError as e:
    if e.response.status_code == 401:
        print("Invalid API key")
    elif e.response.status_code == 429:
        print("Rate limit exceeded")
    else:
        print(f"API error: {e.response.status_code}")
except httpx.RequestError as e:
    print(f"Network error: {e}")
```

---

## Environment Variables

`QWEDClient` and `QWEDAsyncClient` read no environment variables: pass `api_key` and `base_url` when you create them.

---

## CLI Usage

The SDK includes the `qwed` command:

```bash
qwed init      # set up a model provider and its model, and a local API key
qwed doctor    # health check: engines, provider, server, database
qwed test      # the built-in engine checks; needs no model or server

# Verify with a model provider, from this machine
qwed verify "What is 2+2?"
qwed verify "derivative of x^2" --provider openai --model <model> --api-key <openai-key>
qwed verify "5!" --base-url http://localhost:11434/v1 --model <model>
qwed interactive

qwed cache stats    # or: qwed cache clear
qwed pii "My email is john@example.com"    # needs qwed[pii]
```

`qwed verify` and `qwed interactive` call the model provider directly, with no QWED server.

- **Model.** QWED names no model. They use `--model`, else the selected provider's model variable (`OLLAMA_MODEL`, `CUSTOM_MODEL`, `OPENAI_MODEL`, `ANTHROPIC_MODEL` or `GEMINI_MODEL`), and stop with a message naming it when neither is set.
- **Provider.** Without `--provider` (or `--base-url`, for `qwed verify`), they run the provider `ACTIVE_PROVIDER` selects: the one `qwed init` saved, and Ollama when it is unset. Its key comes from its own variable (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `CUSTOM_API_KEY`, or for Gemini `GOOGLE_API_KEY`, else `GEMINI_API_KEY`), never from `QWED_API_KEY`. `qwed verify --api-key` overrides it. `qwed interactive` has no `--api-key`: for OpenAI, Anthropic or Gemini it asks for the key when the variable is unset.
- **Key with `--provider`.** `qwed verify --provider` takes the key from `--api-key` or `QWED_API_KEY`; `qwed interactive --provider` asks for it.

### `qwed verify` options

| Option | Description |
|--------|-------------|
| `-p, --provider` | `openai`, `anthropic` or `gemini` |
| `-m, --model` | The model to run |
| `--base-url` | An OpenAI-compatible endpoint, such as Ollama's |
| `--api-key` | The provider's API key |
| `--no-cache` | Do not use the result cache |
| `-q, --quiet` | Minimal output |
| `--mask-pii` | Mask emails, phone numbers and similar before the question goes to the model |

Run `qwed <command> --help` for the other commands' options.

---

## Examples

### Integration with FastAPI

```python
from fastapi import FastAPI
from qwed_sdk import QWEDAsyncClient

app = FastAPI()
client = QWEDAsyncClient(api_key="qwed_...")

@app.on_event("startup")
async def startup():
    await client.__aenter__()

@app.on_event("shutdown")
async def shutdown():
    await client.__aexit__(None, None, None)

@app.post("/verify")
async def verify(query: str):
    result = await client.verify(query)
    return {"verified": result.is_verified, "result": result.result}
```

### Bulk Verification Script

```python
import json
from qwed_sdk import QWEDClient

client = QWEDClient(api_key="qwed_...")

# Load queries from file
with open("queries.json") as f:
    queries = json.load(f)

# Process in batch
result = client.verify_batch(queries)

# Save results
with open("results.json", "w") as f:
    json.dump({
        "success_rate": result.success_rate,
        "items": [
            {"id": item.id, "status": item.status, "result": item.result}
            for item in result.items
        ]
    }, f, indent=2)

print(f"Processed {result.total_items} queries")
print(f"Success rate: {result.success_rate:.1f}%")
```

---

## License

Apache 2.0

