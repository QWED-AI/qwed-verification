# Soundness eval

Claims with a known answer, run through QWED's proof engines. It measures the
one failure a verifier must not have: **accepting a claim that does not hold**.

```bash
pip install -e .
python -m evals.run          # summary
python -m evals.run --json   # also writes eval-results.json
```

No model, network or database is involved: the runner calls the engines
through the library API (`VerificationEngine`, `LogicVerifier`, `SQLVerifier`,
`CodeVerifier`, `SchemaVerifier`), the same classes the SDK, CLI and API use.

## What each result means

Every case says whether its claim **holds** (`true` or `false`). The engine's
answer is **accepted** when it returns `VERIFIED` and does not mark the result
invalid (`developer_fields.is_valid` is not `false`). For SQL, code and schema
checks that is the same as `admission_decision(...)` returning `ADMIT`.
`UNVERIFIABLE` and `BLOCKED` never accept.

| Claim | Accepted | Not accepted |
|---|---|---|
| holds | proved | not proved (fail-closed, safe but incomplete) |
| does not hold | **false accept** (a soundness failure) | caught |

`false_accept` must be zero. `tests/test_evals.py` runs every case in CI and
fails the build otherwise. An engine that raises is an `error`, never `caught`,
and fails the build too. "Not proved" is allowed: QWED fails closed, so a
true claim it cannot prove is held, not passed. The report shows how many.

## The report

`python -m evals.run --json` writes `eval-results.json` with:

- `qwed_version`, `commit`, `python`, `engines` (the installed SymPy, SQLGlot and z3-solver), `generated_at` and the `command` that made it
- `totals` and `by_engine`: cases, how many hold, proved, not proved, caught, false accepts, errors
- `statuses`: how many `VERIFIED`, `UNVERIFIABLE` and `BLOCKED` results came back
- `cases`: every claim with its status and outcome

### The report of a release

Each release carries its own report, made before the release is published:

1. Create the release as a draft, with a commit (not a branch) as its target.
   The commit must be on `main` and have `.github/workflows/eval-gate.yml`.
2. Run `.github/workflows/eval.yml` from `main` with the draft's tag
   (Actions > Soundness eval > Run workflow, or
   `gh workflow run eval.yml -f tag=vX.Y.Z`). It runs `main`'s evaluator and
   cases on the engines of the draft's commit. If the report passes, a
   separate job that runs none of the release's code attests
   `eval-results.json` and attaches it to the draft. A report is never
   replaced: to run it again, delete the report from the draft first.
3. Publish the release.

The workflows that publish to PyPI, npm, crates.io and Docker Hub, and the one
that tags the Go SDK, first run `.github/workflows/eval-gate.yml`. With the
checker from `main`, it stops them unless the release carries a report that
`eval.yml` on `main` attested, for the release's own commit, with at least one
case, an outcome the runner gives for every case, totals that agree with the
cases, no false accepts and no errors:

```bash
python -m evals.release_check report --report eval-results.json --commit <the release's commit>
```

The gate holds back the packages, images and the Go tag. The GitHub release
itself is public as soon as it is published, whatever its report says, which
is why the report is made on the draft first. A release runs the publishing
workflows of its own commit, so one made from a commit before the gate would
publish without reading the report: `eval.yml` refuses to evaluate such a
commit, and none should be released.

Anyone can check where a release's report came from:

```bash
gh release download vX.Y.Z --repo QWED-AI/qwed-verification --pattern eval-results.json
gh attestation verify eval-results.json --repo QWED-AI/qwed-verification \
  --cert-identity https://github.com/QWED-AI/qwed-verification/.github/workflows/eval.yml@refs/heads/main
```

## Adding a case

Add an object to the file for its engine in `cases/`:

```json
{
  "id": "math-012",
  "check": "math.verify_math",
  "claim": "2 ** 64 is 18446744073709551615",
  "input": {"expression": "2**64", "claimed": 18446744073709551615},
  "holds": false,
  "source": "GHSA-j622-qffp-rc27"
}
```

- `check` is one of the engine calls in `run.py` (`_engines`).
- `holds` is the true answer, worked out independently of QWED.
- `source` names the advisory or issue a case comes from, when there is one.
- Changing the `holds` of an existing case needs its reason in the pull
  request: flipping an answer is the one way to hide a false accept.
- QWED Security notes on the pull request any case it removes, and any change
  to a case's `holds`, `check` or `input` (`case_files` in `.qwed.yml`, read
  from the base branch, so a pull request cannot turn it off for itself). The
  note is advisory: it does not block the merge, it makes the change visible.
  A case file over 100,000 characters is named but not compared, so split a
  file before it gets that large.

Every advisory that showed a false `VERIFIED` in these engines has its
reproduction here, so the bug stays fixed. When a false accept is found,
report it privately first (see SECURITY.md), then add its case with the fix.

## What this does not measure

- The translation from natural language to a formal statement, which uses a
  model and is not verified.
- Advisory engines (Fact, Graph, Image, Reasoning, Consensus) and Stats,
  which never return `VERIFIED` for heuristic results.
- Domain packages (qwed-finance, qwed-legal, qwed-tax and others), which
  will get their own cases.
- How often a model is right. See `benchmarks/README.md` for that data and its
  limits.
