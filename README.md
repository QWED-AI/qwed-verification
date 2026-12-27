<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/qwed-lockup-white.svg">
    <img src="assets/qwed-lockup.svg" alt="QWED" height="56">
  </picture>

  <p><b>Open-source verification for LLM and AI-agent output.</b></p>

  [![PyPI](https://img.shields.io/pypi/v/qwed.svg)](https://pypi.org/project/qwed/)
  [![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
  [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11903/badge)](https://www.bestpractices.dev/projects/11903)
  [![Docker Hub](https://img.shields.io/badge/Docker_Hub-Sponsored_OSS-blue.svg?logo=docker&logoColor=white)](https://hub.docker.com/r/qwedai/qwed-verification)
  [![codecov](https://codecov.io/gh/QWED-AI/qwed-verification/branch/main/graph/badge.svg)](https://codecov.io/gh/QWED-AI/qwed-verification)
  [![DOI](https://zenodo.org/badge/1115581942.svg)](https://doi.org/10.5281/zenodo.18111675)

  [Website](https://qwedai.tech) · [Documentation](https://docs.qwedai.tech) · [Common uses](#common-uses) · [Install](#install) · [Engines](#engines-and-guards) · [Dashboard](#dashboard) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)
</div>

---

QWED is an open-source (Apache-2.0) verification layer that checks claims in LLM and AI-agent output with deterministic engines, including SymPy, Z3, SQLGlot and Python AST analysis. It is designed to fail closed: a claim it cannot check should not be reported as verified. A known exception: the logic route reports `VERIFIED` for a claim it proves from the constraints a model translated the question into, and does not admit that result; it is tracked in [#320](https://github.com/QWED-AI/qwed-verification/issues/320) and [#581](https://github.com/QWED-AI/qwed-verification/issues/581). It runs in your own environment as a Python library, a CLI, a self-hosted API or a Docker image, with SDKs for TypeScript, Go and Rust.

This repository is the reference implementation of the QWED verification protocol and of [Verification Context v1.0 and v1.1](spec/), the record format for a verification result. A v1.1 document carries the issuing server's signature.

## How a result reads

Every verification API endpoint except `/verify/batch` returns a `DiagnosticResult` with a `status`. `/verify/math`, `/verify/code`, `/verify/sql`, `/verify/logic`, `/verify/natural_language` and `/agents/{agent_id}/verify` also return a separate `admission`; the other routes do not yet ([#581](https://github.com/QWED-AI/qwed-verification/issues/581)):

| Field | Values | Meaning |
|---|---|---|
| `status` | `VERIFIED`, `UNVERIFIABLE`, `BLOCKED` | Whether QWED could establish the result deterministically. `VERIFIED` always carries a `proof_ref`, a SHA-256 commitment to the evidence. |
| `admission` | `ADMIT`, `BLOCKED` | Whether the checked output may be acted on. In a Verification Context document this is `ADMIT` or `DENY`. |

`/verify/batch` returns a job whose `status` is the job's state (`pending`, `processing`, `completed`, `partial` or `failed`). Each item has its own `status` and `error`, and its `result` is null when the item failed. Check those first: a math, code, SQL, natural-language or logic item's admission is in its `result`, as `result.admission`.

In Python, a `DiagnosticResult` has no `admission` field; `admission_decision(result)` applies the rule of the math, code and SQL routes. `SQLVerifier.verify_sql` and `CodeVerifier.verify_code` return one; `VerificationEngine.verify_math()` returns a dict with its own `status` values. An engine called in process runs without some of the server's limits, such as the time and memory limits of `/verify/math`, so send untrusted input through the API. A natural-language or logic result is admitted by `natural_language_admission`, which blocks unless the query's meaning was verified (`query_semantics_verified`); QWED does not verify that yet ([#585](https://github.com/QWED-AI/qwed-verification/issues/585)), so such a result is not admitted, even when its translated expression or constraints are verified.

The two are independent. Proving that a SQL statement is destructive is a verified result that must not run:

```python
from qwed_new.core.sql_verifier import SQLVerifier
from qwed_new.core.diagnostics import admission_decision

result = SQLVerifier().verify_sql(
    "DELETE FROM users WHERE id = 1 OR 1 = 1",
    schema_ddl="CREATE TABLE users (id INT)",
)
print(result.status.value, admission_decision(result).value)
# VERIFIED BLOCKED
print(sorted({issue["type"] for issue in result.developer_fields["issues"]}))
# ['destructive_command', 'injection_or_true', 'injection_tautology', 'unrestricted_or_operand']
```

## What QWED does not do

- **It does not check intent.** QWED verifies the formal statement it is given or extracts, not whether that statement is what the user meant.
- **It does not cover every domain.** Claims outside a supported engine come back `UNVERIFIABLE`.
- **It is only as sound as its engines.** Results depend on SymPy, Z3, SQLGlot, CrossHair and QWED's own rule sets. Past soundness bugs are listed in the [security advisories](https://github.com/QWED-AI/qwed-verification/security/advisories); each advisory in which an engine returned VERIFIED for a false claim is reproduced in the [soundness eval](evals/README.md), which runs at every release.
- **Natural-language checks use an LLM to translate.** `/verify/natural_language` and `/verify/logic` ask the model you configure to turn text into a formal statement; that translation is not itself verified. Prompts go to that provider unless you run a local model (for example with Ollama).
- **Advisory engines do not decide.** Fact, Graph, Image, Reasoning and Consensus produce signals for review. Graph and Image can still return `VERIFIED` on a deterministic sub-path that carries a `proof_ref` (see [#320](https://github.com/QWED-AI/qwed-verification/issues/320)): treat that as evidence, not proof. Consensus never returns `VERIFIED` ([#633](https://github.com/QWED-AI/qwed-verification/issues/633)).

## Common uses

- **Checking LLM-generated SQL (text-to-SQL) before it runs.** `SQLVerifier` parses the query with SQLGlot and checks it for destructive statements, injection patterns and blocked column names (`password`, `api_key` and others by default). Pass the schema as `schema_ddl`: without it, tables and columns are not checked against a schema and `SELECT *` is not expanded, so `SELECT password FROM users` is blocked but `SELECT * FROM users` is admitted even when `users` has a `password` column. Through the API, which requires a schema and blocks a `VERIFIED` result it cannot sign, run the query only when the response's `admission` is `ADMIT`; in process, `admission_decision(result)` applies the same rule without those server checks. `SQLGuard` (`qwed_new.guards.sql_guard`) is a lighter pre-filter for one statement, read-only unless `allow_mutation=True`: it can refuse a query, and its pass is not an admission. See the [SQL guide](https://qwedai.tech/guides/ai-sql).
- **Checking LLM-generated Python before it runs.** The Code engine admits Python only when the standard-library modules and module names, builtins and special attributes it uses are all on QWED's lists, which hold computation and leave out the network, the file system and the OS. Other Python is not admitted. A caller whose own runtime confines further modules, as QWED's code sandbox does, can name them in `trusted_modules`: those modules are then not checked against the lists, and the other checks still apply (the `/verify/code` route names none). A verdict reached with `trusted_modules` or `bound_names` names them in its evidence, so its `proof_ref` is not the one the default rules give. For JavaScript, TypeScript, Java and Go it reports known dangerous calls and patterns and never admits: code with no finding is `UNVERIFIABLE`. See the [code guide](https://qwedai.tech/guides/ai-code).
- **Checking an AI agent's tool calls and MCP tool definitions.** `SystemGuard` checks a shell command or a file path before an agent uses it. `MCPPoisonGuard` scans the strings of an MCP tool definition for known injection patterns and for URLs outside `allowed_domains` (a short default list when you pass none); it skips the parameters when `scan_parameters=False`, and the value of a `$schema` key when it is one of the meta-schema addresses JSON Schema publishes, such as `https://json-schema.org/draft/2020-12/schema`. Both are policy guards that apply fixed rules: a pass (`"verified": True`) means no rule or known pattern matched in what was checked, not that the command or tool is safe. See the [agent tool calls guide](https://qwedai.tech/guides/agent-tool-calls).

### QWED and LLM guardrails

QWED's proof engines decide with parsers and solvers and deny what they cannot prove, but each proves only what it checks (SQL without a schema, above, is one example); its policy guards apply fixed rules. QWED has no topic, tone or toxicity checks, and it does not decide whether free text is a hallucination: the Fact engine's checks of a claim against a text are advisory. Its prompt-injection checks match known patterns: the screen that runs before a model translates a question refuses one that matches, and a question that passes is not shown to be safe. The [compare pages](https://qwedai.tech/compare) set QWED beside Guardrails AI, NeMo Guardrails and other tools, and say which checks each one is for.

## Install

Python 3.10 or newer:

```bash
pip install qwed
```

This installs the core engines (Math, Logic with Z3, SQL with SQLGlot, Code, Schema, Fact, Stats) and the `qwed` CLI. Optional extras:

| Extra | Adds |
|---|---|
| `qwed[server]` | The FastAPI server and its dependencies |
| `qwed[symbolic]` | CrossHair for the Symbolic engine |
| `qwed[pii]` | PII masking with Microsoft Presidio |
| `qwed[langchain]` | LangChain integration (`qwed_sdk.langchain`), tested in CI against langchain-core 0.3.0, langchain 1.0.0 and the newest release |
| `qwed[crewai]` | CrewAI integration (`qwed_sdk.crewai`, `qwed_sdk.integrations.crewai`), tested in CI against crewai 1.0.0 and the newest release |
| `qwed[llamaindex]` | LlamaIndex integration (experimental, not covered by CI) |

Other languages and runtimes:

| | Install | Notes |
|---|---|---|
| TypeScript | `npm install @qwed-ai/sdk` | Published on each release; pin a version, e.g. `npm install @qwed-ai/sdk@20.0.0` |
| Go | `go get github.com/QWED-AI/qwed-verification/sdk-go/v20` | Released under `sdk-go/vX.Y.Z` tags; pin a version, e.g. `@v20.0.0`. From 20.0.0 the module path ends in `/v20` |
| Rust | `cargo add qwed` | |
| Docker | `docker pull qwedai/qwed-verification` | The API server on port 8000, from 8.0.0 (earlier tags ran the GitHub Action). It needs `QWED_CORS_ORIGINS`, `QWED_JWT_SECRET_KEY`, `QWED_API_KEY_LOOKUP_SECRET` and `QWED_AUDIT_SECRET_KEY`; set `QWED_SIGNING_KEY` (an EC P-256 key) too, or attestations stop verifying after a restart or on another replica. With Postgres, Redis and monitoring: `docker compose -f deploy/docker-compose.yml up -d` after filling in `deploy/.env` from `deploy/.env.example`. See [self-hosting](https://docs.qwedai.tech/advanced/self-hosting) |

From source:

```bash
git clone https://github.com/QWED-AI/qwed-verification.git
cd qwed-verification
pip install -e ".[server,dev]"
```

## First run

```bash
qwed init     # checks the engines, sets up a model provider, creates a local API key
qwed doctor   # health check: engines, provider, server, database
qwed test     # runs the built-in engine tests
```

`qwed init` supports `--provider nvidia | openai | anthropic | gemini | custom` (any OpenAI-compatible endpoint) and `--non-interactive` for CI. QWED names no default model, so `init` asks for the one to use; with `--non-interactive`, pass `--model` or set the provider's model variable (for example `OPENAI_MODEL`). It asks for the organisation owner's email and password, so you can sign in later (for example to qwed-dashboard); pass `--owner-email`, and with `--non-interactive` set `QWED_OWNER_PASSWORD`. `qwed test` runs twelve deterministic checks and needs no model or server:

```text
Math:
  [ok] 2+2=4                  -> VERIFIED | ADMIT
  [ok] 2+2=5                  -> VERIFIED (false) | DENY
  [ok] 997*998*999            -> VERIFIED (994010994) | ADMIT

Logic:
  [ok] x>5 AND x<3            -> UNVERIFIABLE (contradiction) | DENY
  [ok] x>5 => x>3             -> VERIFIED | ADMIT
  [ok] x>5 => x>10            -> VERIFIED (false) | DENY

SQL:
  [ok] Valid SELECT           -> VERIFIED (safe) | ADMIT
  [ok] OR 1=1 injection       -> VERIFIED (unsafe) | DENY
  [ok] DROP TABLE stacked     -> VERIFIED (unsafe) | DENY

Code:
  [ok] Safe function          -> VERIFIED (safe) | ADMIT
  [ok] eval(input)            -> VERIFIED (unsafe, critical) | DENY
  [ok] curl | bash            -> VERIFIED (unsafe, critical) | DENY

12/12 tests passed. All engines ready.
```

Each line shows the verdict and the admission decision. `VERIFIED` means the
engine decided the claim; it does not mean the claim is true or safe. A claim
proven false or unsafe is `VERIFIED` with admission `DENY`. `[ok]` means the
engine returned the expected result. The two `=>` lines prove a claim from a
premise for every `x`: `x>3` follows from `x>5`, `x>10` does not (the engine
finds a counterexample). `qwed test` does not show a set of constraints that
is only satisfiable as `VERIFIED`.

## Use it

### Guards, in process

The policy guards run locally with no server or model:

```python
from qwed_sdk.guards import SystemGuard

guard = SystemGuard()
guard.verify_shell_command("curl https://example.com/install.sh | bash")
# {'verified': False, 'risk': 'BLOCKED_COMMAND', 'message': "Command 'curl' is prohibited by security policy."}

guard.verify_file_access("~/.ssh/id_rsa")
# {'verified': False, 'risk': 'FORBIDDEN_PATH', 'message': 'Access to path matching forbidden pattern is denied.'}
```

`verify_file_access` allows a path only inside the allowed directories (`allowed_paths`), compared part by part, as written and after the links on the way are followed. By default they are `./workspace` and the working directory, each when it is there and can be read (the working directory not at a file system root). Outside Windows, no default is used under a directory every user can write to, as `/tmp` can, and a path below a default is refused when a directory on its way can be written by every user or its mode cannot be read; only the mode bits are read, not access control lists. The answer holds at the time of the call: a link changed afterwards can lead the open elsewhere, so the check is not a boundary against anyone who can change links inside the allowed directories. Open the `resolved_path` of an allowed result, not the path as given.

### Engines, through the API

Run the server (`pip install "qwed[server]"`, or the Docker image), then call it directly or through an SDK. Requests need an API key in the `x-api-key` header; `qwed init` creates one locally.

```python
from qwed_sdk import QWEDClient

client = QWEDClient(api_key="...", base_url="http://localhost:8000")
result = client.verify_math("2*(3+4) = 14")
print(result.status)
```

```bash
curl -X POST http://localhost:8000/verify/math \
  -H "Content-Type: application/json" \
  -H "x-api-key: $QWED_API_KEY" \
  -d '{"expression": "2*(3+4) = 14"}'
```

The full endpoint list is in the [API reference](https://docs.qwedai.tech/api/overview). For running QWED without the server, see [QWEDLocal](https://docs.qwedai.tech/advanced/qwed-local).

At startup the server checks the `.pth` startup hooks in `site-packages` and refuses to start if one is unknown or holds a suspicious pattern. In a Python 3.11 venv, setuptools' `distutils-precedence.pth` and coverage's `a1_coverage.pth` both trip it. Allow such a file by the SHA-256 of its exact contents, in `QWED_ALLOWED_STARTUP_PTH_FILES` (comma-separated):

```bash
python -c "import hashlib,os,sys; p=sys.argv[1]; print(os.path.basename(p) + ':sha256:' + hashlib.sha256(open(p,'rb').read()).hexdigest())" path/to/site-packages/distutils-precedence.pth
```

Put the printed `NAME.pth:sha256:<hex>` in the variable. A pinned file is allowed only while its contents match; when the package that wrote it is upgraded, take the digest again. A plain file name there allows an unknown file, but it is still scanned for suspicious patterns. `QWED_SKIP_ENV_INTEGRITY_CHECK=true` turns the whole check off.

## Engines and guards

QWED has 13 engines and 9 policy guards. What an engine may claim depends on its tier ([details](https://docs.qwedai.tech/engines/overview)).

**Proof engines.** All except Symbolic can return `VERIFIED`, always with a `proof_ref`.

| Engine | Uses | Checks |
|---|---|---|
| Math | SymPy | Arithmetic and algebraic identities |
| Logic | Z3 | A claim proved from premises (QWED DSL) |
| SQL | SQLGlot | Query structure, destructive statements, injection patterns, schema |
| Code | Python AST and lists | Python: admits only listed standard-library modules and module names, listed builtins and listed special attributes, with no attribute's value read by a name made at run time; other languages: dangerous calls and patterns |
| Schema | JSON Schema | Structure of JSON output |
| Symbolic | CrossHair, in the Docker sandbox | Searches for counterexamples; returns `UNVERIFIABLE` or `BLOCKED`, not proofs |

CrossHair imports, and so executes, the code it analyses, so the Symbolic engine runs it only inside the Docker sandbox, with no network, a read-only filesystem and an unprivileged user. Build the image with `docker build -t qwed-crosshair-sandbox:0.0.114 docker/crosshair-sandbox` (or set `QWED_CROSSHAIR_IMAGE`); without Docker or the image, the engine returns `BLOCKED` and never runs the code on the host. crosshair-tool publishes Linux wheels for x86-64 only and the image has no compiler, so the build fails on an ARM64 host; there, add `--platform linux/amd64`, which needs Docker to emulate x86-64.

The Stats engine executes statistical code in a sandbox and returns `UNVERIFIABLE`: running code successfully is not treated as verification ([#298](https://github.com/QWED-AI/qwed-verification/issues/298)). SecureCodeExecutor runs code; it does not verify it.

**Policy guards** apply deterministic rules and return block or hold decisions, never `VERIFIED`: SystemGuard (shell commands, file paths), ConfigGuard (secrets in configuration), RAGGuard (retrieved context), MCPPoisonGuard (MCP tool definitions), ExfiltrationGuard (outbound data), SelfInitiatedCoTGuard (reasoning flow), SovereigntyGuard (data residency and routing), StartupHookGuard (startup hooks), ProcessVerifier (process milestones such as IRAC).

**Advisory engines** add signals for review: Fact (TF-IDF and entity matching), Graph, Image, Reasoning and Consensus. Heuristic and model-based results are recorded as `advisory_checks`. Graph and Image can return `VERIFIED` only on a deterministic sub-path that carries a `proof_ref`. `/verify/consensus` is advisory only: its engines decide a model's translations of the question, so it returns `UNVERIFIABLE` or `BLOCKED` with `advisory_only: true`, never `VERIFIED`, in every mode.

## GitHub Action

```yaml
- uses: QWED-AI/qwed-verification@v20.0.0
  with:
    action: scan-secrets        # or scan-code, verify-shell
    paths: "**/*.py,**/*.env"
    output_format: sarif
```

A passing scan means no known dangerous pattern was found, not that the code is safe. `scan-code` also reports attribute access by a computed name (`getattr(obj, name)`) as a warning: it cannot be checked, and it does not fail the scan.

A scan that completes is `VERIFIED` whether or not it found something: with a finding its `admission` is `DENY` and its `proof_ref` commits to what was found and where. A scan that could not complete is `UNVERIFIABLE`. Gate on `admission == 'ADMIT'` or `verified == 'true'`, never on `verdict`, and always compare: every output is text, so `DENY` and `false` count as true in a bare `if:` ([ADR-003](docs/adr/ADR-003-truth-vs-admission.md)).

With `output_format: sarif` the action writes `qwed-results.sarif`; add [`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action) to show the findings in the Security tab. The `verify` action calls a QWED API and needs `api_key` and a reachable server.

Every action that reaches a result sets the `verdict`, `admission` and `proof_ref` outputs, even when the result then fails the step; one that stops on a missing input or an error does not set them. `action.yml` lists every output. `admission` is whether the action admits the result; `fail_on_findings` decides whether a result that is not admitted fails the step (`verify-process` always reports `DENY` and fails the step only on a missing IRAC step or milestone). With `output_format: json` or `verification-context` the action also writes a `verification_context` output. That document is unsigned v1.0: the action has no issuer key, so a consumer following the [QWED Security integration contract](docs/integration/qwed-security.md) treats it as `DENY`, whatever its admission. Do not pass it on as an admitted result. A signed Action result would be a separate feature.

### Action or QWED Security?

[QWED Security](https://github.com/marketplace/qwed-security) is a separate GitHub App built on QWED that checks pull requests. Use it to gate a pull request on what that pull request adds. Use the Action's scan modes to check files you choose, whether or not they changed: on a push, on a schedule or before a release. You can run both. With either, only `admission` `ADMIT` is a pass.

| | The Action's scan modes | QWED Security |
|---|---|---|
| Where it runs | A step in your workflow, on your Linux runner | A GitHub App you install; it scans pull requests without a workflow |
| What it reads | The files in the checked-out workspace that match `paths` and are of a kind the mode scans (see Languages); others are left out. It does not look at the diff | The files the pull request changes |
| What it refuses | Any finding in those files, old or new | What the pull request adds; findings that were there before are advisory |
| Languages | `scan-code`: Python (`.py`). `verify-shell`: shell scripts (`.sh`). `scan-secrets`: any text file you name, and by default `.env`, JSON, YAML, TOML and INI | JavaScript, TypeScript, Python, Go, Rust and Dockerfile |
| Repository policy | None: suppressions in a `.qwed.yml` have no effect | `.qwed.yml`, which can suppress a reviewed warning |
| Signed result | No: the document is unsigned, so it does not show who issued it | Yes, for `VERIFIED` results: an RS256 signature that anyone can check against its public key |
| Cost and account | Free; the scan modes need no API key or QWED account | Free for public and private repositories; you install it from the Marketplace |

The QWED Security column is from its [Marketplace listing](https://github.com/marketplace/qwed-security), which is the place to check for changes.

## Dashboard

[QWED Dashboard](https://github.com/QWED-AI/qwed-dashboard) is an open-source web app for your QWED server: sign-in, API keys, members, agents, an overview, the decision ledger, and each record with its attestation and audit chain checks. It shows what the server stored and never works out a verdict or an admission itself. It needs qwed-verification 9.0.0 or later, and signs in with the owner account that `qwed init` creates. Try it with sample data at [demo.qwedai.tech](https://demo.qwedai.tech); the sample data stays in your browser.

<p align="center">
  <img src="https://raw.githubusercontent.com/QWED-AI/qwed-dashboard/v0.2.0/docs/media/qwed-dashboard-demo.gif" alt="QWED Dashboard with sample data: signing in, the Overview, the decision ledger, and a BLOCKED record with its checks" width="800">
</p>

## Domain packages

| Package | Verifies |
|---|---|
| [qwed-finance](https://github.com/QWED-AI/qwed-finance) | Banking and payment calculations, ISO 20022 |
| [qwed-legal](https://github.com/QWED-AI/qwed-legal) | Deadlines, amounts and legal claims |
| [qwed-tax](https://github.com/QWED-AI/qwed-tax) | Tax compliance and withholding |
| [qwed-infra](https://github.com/QWED-AI/qwed-infra) | Terraform, IAM and cloud cost |
| [qwed-open-responses](https://github.com/QWED-AI/qwed-open-responses) | Agent tool calls, before they run |
| [qwed-mcp](https://github.com/QWED-AI/qwed-mcp) | MCP server for MCP clients |
| [qwed-a2a](https://github.com/QWED-AI/qwed-a2a) | Agent-to-agent messages |
| [qwed-ucp](https://github.com/QWED-AI/qwed-ucp) | Universal Commerce Protocol transactions |

## Privacy

QWED runs in your own environment. It does not send data anywhere by itself. Checks that use an LLM send the prompt to the provider you configure; with a self-hosted model nothing leaves your infrastructure. Optional PII masking (`qwed[pii]`, `mask_pii=True`) redacts credit-card numbers, SSNs and email addresses before the LLM call.

## Development

```bash
pip install -e ".[server,dev]"
pytest tests/ -v
```

`python -m evals.run` runs the [soundness eval](evals/README.md): claims with a known answer, checked by the engines, with zero wrongly accepted claims required. GitHub Actions runs the test suite with coverage on Python 3.11 for pull requests to `main`, and CircleCI runs it on Python 3.10, 3.11 and 3.12. CodeQL, SonarCloud and Snyk scan the repository. `scripts/check_boundary.py` blocks raw `eval`, `exec`, `sympify` and shell calls outside approved wrappers. See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and the [good first issues](https://github.com/QWED-AI/qwed-verification/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

## Security

Report vulnerabilities privately through [GitHub](https://github.com/QWED-AI/qwed-verification/security/advisories/new) or rahul@qwedai.tech; see [SECURITY.md](SECURITY.md). Published advisories, with affected and fixed versions, are on the [Security tab](https://github.com/QWED-AI/qwed-verification/security/advisories) and at [qwedai.tech/security/advisories](https://qwedai.tech/security/advisories). Only the latest release receives security fixes.

## Project

- [Governance](GOVERNANCE.md): QWED has one maintainer, Rahul Dass ([@rahuldass19](https://github.com/rahuldass19)).
- [Roadmap](ROADMAP.md) and [open issues](https://github.com/QWED-AI/qwed-verification/issues)
- [Contributors](https://github.com/QWED-AI/qwed-verification/graphs/contributors)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- Supported by the GitHub Technology Partner program and Docker Sponsored Open Source.

## Citation

To cite the software (all versions):

```bibtex
@software{qwed_verification,
  author    = {Dass, Rahul and Crocetti, Valerio and Ibrahim, Fares},
  title     = {QWED-AI/qwed-verification},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.18111675},
  url       = {https://github.com/QWED-AI/qwed-verification}
}
```

The QWED protocol technical note is [10.5281/zenodo.18075234](https://doi.org/10.5281/zenodo.18075234) (all versions; errata for v1.1.0 are in [docs/WHITEPAPER.md](docs/WHITEPAPER.md)). See also [CITATION.cff](CITATION.cff).

## License

[Apache License 2.0](https://github.com/QWED-AI/qwed-verification/blob/main/LICENSE). Apache-2.0 comes with no warranty; see sections 7 and 8 of the license. Redistributions keep the attribution in [NOTICE](https://github.com/QWED-AI/qwed-verification/blob/main/NOTICE), and [TRADEMARKS.md](https://github.com/QWED-AI/qwed-verification/blob/main/TRADEMARKS.md) says how the QWED name and logo may be used.
