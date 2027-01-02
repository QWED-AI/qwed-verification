# QWED Roadmap

What is being worked on, grouped by priority rather than by date. Every item links to the issue where progress is tracked; the issues are the source of truth.

## Now: verification correctness and security hardening

- [Verification correctness and engine hardening](https://github.com/QWED-AI/qwed-verification/issues/433) (tracker)
- [External audit remediation](https://github.com/QWED-AI/qwed-verification/issues/342) (tracker) and [source-only audit, run 2](https://github.com/QWED-AI/qwed-verification/issues/394) (tracker)
- [Fail-closed boundaries across execution, graph, reasoning and logic engines](https://github.com/QWED-AI/qwed-verification/issues/167) (tracker)
- Attestations on every authoritative `VERIFIED` result: [#320](https://github.com/QWED-AI/qwed-verification/issues/320)
- SDK paths that still return two-state results: [#327](https://github.com/QWED-AI/qwed-verification/issues/327)

## Next: engines

- Deterministic statistical claims for the Stats engine: [#298](https://github.com/QWED-AI/qwed-verification/issues/298), [#299](https://github.com/QWED-AI/qwed-verification/issues/299)
- Bounded model checking for loops: [#16](https://github.com/QWED-AI/qwed-verification/issues/16)

## Later: protocol

- Verification Context v1.2: attempt identity and retry provenance ([#381](https://github.com/QWED-AI/qwed-verification/issues/381), tracker [#385](https://github.com/QWED-AI/qwed-verification/issues/385))
- Execution-outcome feedback for agents: [#382](https://github.com/QWED-AI/qwed-verification/issues/382)

## Done

Release history is in [CHANGELOG.md](CHANGELOG.md) and on [GitHub Releases](https://github.com/QWED-AI/qwed-verification/releases). Recent milestones:

- `DiagnosticResult` on every engine API endpoint (v7.0.0)
- Verification Context v1.0 (v7.1.0)
- Attestations delivered with every `VERIFIED` result, a JWKS to verify them, and Verification Context v1.1, signed by the issuing server (v8.0.0)
- QWED names no model: each provider runs the model you configure (v9.0.0)
- CodeVerifier admits only listed modules, module names, builtins and special attributes in Python (v9.1.0)
- Logic, consensus, RAG, process and image routes stop verifying or admitting claims they have not proved (v10.0.0)
- Code, SQL, maths, image and guard checks admit only what they can show safe, and QWEDLocal stops calling a model's agreement with itself verified (v11.0.0)
- File paths are checked part by part after their links, and consensus is advisory only (v12.0.0)
- SQL schemas checked by every name part and column, write mode limited to data changes, maths on every route in the math worker, and every field of an MCP tool definition read (v13.0.0)
- The SDK's verification cache answers only for the exact claim it stored (v13.0.1, in packages from v13.0.2)
- A verdict is restated in a Verification Context document only if its engine reproduces it; the stats dataset fingerprint covers the whole dataset (v14.0.0)
- Attestations sign the deciding version, the issuer and the organisation; SDKs pin the server's keys; the server image is signed (v15.0.0)
- One SQL check's work is bounded, and its quadratic paths are linear (v15.0.1)
- Audit records re-checkable from the record: canonical proof_ref, stored evidence, engine versions, stored tokens checked at their time, signed chain checkpoints (v16.0.0)
- Context integrity, first part: an input that changes a verdict is in its evidence or is refused (SQL dialect, maths context, library verifier options, the signed statement, the local cache's environment); a request body that names a JSON key twice is refused (v17.0.0, in packages from v17.0.1)
- The statement a route verifies must be text, and an audit row is checked as the database stored it before it is committed (v17.0.2)
- Slow requests no longer stop the server: no database connection is held while an engine or a model runs, and nothing waits for the database on the event loop (v17.0.3)
- Integration gates that block: the LangChain and CrewAI `block_on_failure` options stop an output QWED refused; claimed amounts are never rounded in `SchemaVerifier`; by default the Python SDK sends its API key over https or to this machine only, and `allow_insecure_http=True` turns that off (v18.0.0)
- `ExfiltrationGuard` finds card numbers, SSNs, IBANs, AWS keys and JWTs in ordinary text, not only on their own; the CHANGELOG lists the forms still missed (v18.0.1)
- A protected column read by a join, an array path in `FROM`, a slice or a date unit is refused; by default the TypeScript, Go and Rust SDKs send the API key over https or to this machine only, each with an opt-in that turns that off, and the Python SDK sends requests for this machine past any proxy; a completed GitHub Action scan with findings is `VERIFIED` with admission `DENY` (v19.0.0)
- `ConfigGuard` and `MCPPoisonGuard` verify nothing they have not read; QWEDLocal runs a model's maths and logic under a time limit; `SchemaVerifier` reads numbers, equality and formats as JSON Schema does (v20.0.0)
- A protected column read through the alias of a bracketed join (with a schema), or after a keyword such as `SQL_CACHE`, is refused; `verify_invoice_total` compares totals exactly, at each currency's minor unit (v21.0.0)
- A model's maths in QWEDLocal may call an allowed SymPy function but not pass one as a value; on Node the TypeScript SDK sends plain http for this machine past any proxy; `SchemaVerifier` stops at a work bound on a reused container; an agent tool's daily limit holds (v22.0.0)
- Security and soundness fixes (v7.2.0 to v22.0.0)
- OpenSSF Best Practices: Gold
- SDKs for TypeScript, Go and Rust

## Get involved

- Suggest features or report bugs in [Issues](https://github.com/QWED-AI/qwed-verification/issues)
- Discuss ideas in [Discussions](https://github.com/QWED-AI/qwed-verification/discussions)
