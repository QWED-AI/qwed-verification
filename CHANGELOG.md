# Changelog

All notable changes to the QWED Protocol will be documented in this file.
Versions 8.0.0 and earlier are in [docs/CHANGELOG-archive.md](docs/CHANGELOG-archive.md).

## [Unreleased]

### Changed

- **TypeScript SDK: the build toolchain runs on Node 26** (#685). CI
  typechecks, builds, lints and tests the SDK on Node 26, an LTS release, and
  the npm release builds it there, with `@types/node` 26 in place of 24. The
  published package still declares `engines.node >=18`, and CI still loads
  the built package on Node 18. An attestation's decoded signature is a
  `Uint8Array` over an `ArrayBuffer`, which WebCrypto's types in
  `@types/node` 26 require.

- **Kubernetes: the Secret template is `deploy/kubernetes/secret.yaml.example`**
  (#182). `secret.yaml` was tracked although `.gitignore` ignores it, so the
  rule protected nothing: a filled-in copy was committed like any other
  change. `kubectl apply -f deploy/kubernetes/` does not apply the template,
  whose name does not end in `.yaml`. Copy it outside the checkout with
  `cp -n`, make the copy readable only by you (`chmod 600`), fill it in
  there and apply it after the directory, as the template's header shows:
  this repository never commits a copy outside its checkout (keep it out of
  any other repository as well), and switching releases does not touch it.
  A cluster that has the Secret keeps it, since `kubectl apply` does not
  delete it. If you filled in the tracked `secret.yaml`, git will not pull
  while it has local changes, staged or not. First save your values
  outside the checkout, where only you can read them, without overwriting
  an earlier backup: the working copy, and a staged version if it differs
  (`git show :deploy/kubernetes/secret.yaml` writes it to standard output,
  so redirect it into such a file rather than to the terminal). Then run
  `git restore --source=HEAD --staged --worktree deploy/kubernetes/secret.yaml`
  and pull. Git still ignores that path, but do not keep a filled-in copy
  there if you check out older releases: they track it with empty values,
  and git overwrites an ignored file that the checked-out release tracks
  (`git checkout --no-overwrite-ignore` refuses instead). A test now fails
  when the repository tracks a file its `.gitignore` ignores, and the
  repository's own secret scan also reads the deployment templates and TOML
  and INI files.

- **Dependencies (#687).** The server image moves to FastAPI 0.162.5,
  pydantic 2.14.4, openai 3.59.0, anthropic 2.14.0, sqlglot 30.35.0, PyYAML
  6.0.4, psycopg 3.3.9 and newer releases of thirteen other packages, and the
  Action image to sentry-sdk 3.0.1, PyJWT 2.15.1 and sqlglot 30.35.0.
  `z3-solver` stays at 5.3.2.0: 5.4 gives a power of Int terms an Int sort
  where 5.3 gave a Real one, so with Int `x = 2`, `x ** -1 == 0` became
  satisfiable and `verify_logic` returned VERIFIED for it, and `(x ** 2) / 2`
  became integer division. The full suite passed on 5.4, so a test now fails
  on that change. mpmath stays at 1.3.0, since SymPy 1.14 requires
  mpmath<1.4. Dependabot offers z3-solver and mpmath on their own, so neither
  holds back the other updates.

### Fixed

- **Logic: a decimal literal is the value written** (#636). The DSL parser
  read a decimal with `float()`, and `LogicVerifier`'s evaluator took it from
  Python's parser as a float, so both rounded it before turning it into an
  exact number: `0.10000000000000001` was `0.1`, `1e-400` was `0` and
  `1e400` was not a number. `DSLLogicVerifier.prove_from_dsl` and
  `LogicVerifier.prove_theorem` then proved `0.1 == 0.10000000000000001` and
  refuted `1.00000000000000001 > 1`, and `verify_logic` called two different
  decimals contradictory. A decimal is now read from its text as an exact
  fraction, in the DSL and in `LogicVerifier`. `inf`, `nan` and `sNaN` are
  refused (`sNaN` was a variable name before), and so is a decimal whose
  reduced fraction needs more than 4,000 digits above or below the line, or
  more than the process's own limit for an integer written as text, and any
  literal longer than 12,000 characters. The HTTP logic routes were not
  affected: they refuse a decimal in the model's translation.
- **Logic: a claim about an undefined term is never satisfied or proved**
  (#692). Z3 makes every operation total: `x / 0` and `x % 0` take an unknown
  value, and z3-solver 5.3.2 gives `0 ** -1` the value 0. So `verify_logic`
  returned VERIFIED for `x == 0` with `1 / x == 5`, `prove_theorem` proved
  `x ** -1 == 0` from `x == 0`, and `prove_from_dsl` found
  `(EQ (POW x -1) 0)` VALID from `(EQ x 0)`. `LogicVerifier` and the DSL
  compiler now give each formula as the condition under which it is true
  with every term in it defined, in Kleene's three-valued logic. A comparison
  with a division or remainder by zero, a zero base with an exponent that is
  not positive, or a negative base with an exponent that is neither an
  integer nor an odd root is neither true nor false, so neither it nor its
  `Not` holds. A guarded term stays defined where its guard holds
  (`Implies(x != 0, ...)`, `Or(x == 0, ...)`, `If(x > 0, 1 / x, 0)`, also
  under a quantifier). `prove_from_dsl` refutes "the claim is not definitely
  true" instead of compiling `(AND premises (NOT claim))` as one formula, so
  its `(IMPLIES premises claim)` is an entailment: the claim must be
  definitely true wherever the premises are. `check_equivalence` asks for the
  same value everywhere, undefined included, and `verify_optimization` takes
  the optimum where the objective has a value. A formula with no division,
  remainder or power that can be undefined is unchanged.
  - `0 ** 0` written with two numbers is refused, as `0 ** -1` already was;
    it was worked out as 1 while `x ** 0` at `x = 0` had no value.
  - Bit-vector division and remainder by zero are undefined too, although
    SMT-LIB gives them a value, and `verify_optimization` takes a
    bit-vector optimum only where the objective has a value.
  - An exponent that is a number written another way (`0.1 + 0.1`,
    `-(1/3)`) counts as that number, so an odd root of a negative base is
    defined there too.
  - A power whose exponent is a Real term rather than a number is refused
    unless its base is positive (a positive number, or a term such as
    `2 ** 0.5`): at a negative base it has a value only for some rational
    exponents, which no formula can state. An Int exponent next to a Real
    base is still whole.
  - A premise or claim that is not a formula, such as `(PLUS x 1)`, is an
    ERROR in `prove_from_dsl`.
  - In the DSL, `(VAR name sort)` inside an expression is refused. It has no
    value: it compiled to None, so `(NEQ (VAR x Real) 0)` was true, and it
    gave `x` a sort only from that point on.
- **DSL: the SymPy compiler bounds an exact power** (#636). A decimal there is
  an exact `Rational` now, not a `Float`, so `(POW 0.5 10000000000)` would
  have been expanded in full. An exact power of two numbers is refused when
  the whole part of the exponent is above 10,000, when the base's digits
  times that part are above 100,000, or when a fractional part asks for a
  root of a base of more than 1,000 digits or of a degree of more than 20
  digits. An algebraic base such as `sqrt(2)` counts the digits of the
  numbers it is built from, a nested power of a positive number is checked
  by its combined exponent, and so are the numeric factors of a product with
  a variable, such as the 1/2 of x/2. Integer bases had no bound in this
  compiler before. A variable's own power stays symbolic.
- **Kubernetes: the ConfigMap names no model.** `deploy/kubernetes/configmap.yaml`
  named a model in `AZURE_OPENAI_DEPLOYMENT`, although QWED names no model of
  its own. The value is now empty: set it to your Azure OpenAI deployment
  before you apply the ConfigMap. While it is empty the server starts and
  passes its probes, and each request that needs the model returns
  `UNVERIFIABLE`; once the Azure key, endpoint and API version are set, its
  message names the setting. Pods read the ConfigMap when they start, so
  after changing it run `kubectl rollout restart deployment/qwed-core -n qwed`;
  a pod started before keeps its old value. A test, which knows no model
  names, checks that every model or deployment setting under `deploy/` is
  empty or refers to another variable in a form its format substitutes
  (`${NAME}` with no default in a Compose file or a .env value outside
  single quotes, `$(NAME)` in a Kubernetes env entry when an entry above it
  takes `NAME` from a Secret or ConfigMap key the operator fills in, not one
  `deploy/` ships with a value).
- **Dependabot updates the CrossHair sandbox image** (#184). Its docker entry
  read only the root `Dockerfile`, so `docker/crosshair-sandbox/Dockerfile`,
  which uses the same base image, was left behind. The entry reads both
  directories now, and a test checks that every Dockerfile in the repository
  is covered.

## [12.0.0] - 2026-11-28

A major release that fixes one advisory reported from outside the project.
`SystemGuard.verify_file_access` allowed a path whose absolute form started
with the characters of an allowed directory, and did not resolve links; it
now decides a path part by part, reads the links on its way one by one, and
refuses a link that leads outside before anything there is read. `/tmp`
is no longer a default allowed directory, and no default is used under a
directory every user can write to.
`/verify/consensus` never returns `VERIFIED`: each engine decides a model's
translation of the query or, for Stats, computes a value from its numbers,
so it is advisory only. Each cause that stops a verification
has one verdict on every route, named in `constraint_id`, and
`QWED_PROVIDER_TIMEOUT` must be a finite number of seconds above zero, or
the server does not start. The injection screen reads phrases as whole
words, so it refuses fewer ordinary questions and more attacks; audit rows
keep the model's translation; and `ConfigGuard` reports a password in a
connection URL of any scheme. The Go module path ends in `/v12`. Read
"Upgrading to 12.0.0" below before upgrading. The soundness eval has 163
known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, reported from outside the project and published on the
repository Security tab. It affects versions up to 11.0.0; upgrading is
recommended. Its regression tests are in
`tests/test_system_guard_path_containment.py`.

- **`SystemGuard.verify_file_access` decides a path part by part, after the
  links on its way**
  ([GHSA-wfx7-f63g-p968](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-wfx7-f63g-p968),
  high). Reported by KulFilip. It allowed a path when its absolute form
  started with the characters of an allowed directory, so
  `/tmp-exfil/secret` passed the default `/tmp` and a sibling of the
  working directory passed the default `.`; and it did not resolve links,
  so a link inside an allowed directory could point anywhere.
  `QWEDLocal.verify_file_access` calls it.
  - A path is allowed only when it is an allowed directory or below one,
    compared part by part: first as written, before the file system is
    read, and then exactly, for the path resolved as the file system shows
    it at the time of the call. An allowed result carries `resolved_path`:
    open that, not the path as given. The answer holds at the time of the
    call: a link changed afterwards can lead the open elsewhere.
  - Before resolving, the links on the way are read one by one, and a link
    that leads outside the allowed directories is `SANDBOX_ESCAPE` before
    anything there is read; on Windows a link to a network share would
    otherwise connect to its server. More than 40 links, a link or a part
    that is there but cannot be read, and on Windows a link reached through
    another link whose target climbs with `..` or names a drive or a root
    alone, are `INVALID_PATH`.
  - The forbidden patterns are also matched against the resolved path, so a
    doubled separator or a link to `.env` no longer passes them, and a
    `.ssh` folder is refused at any depth.
  - Refused before anything is read: `~`, or a first part starting with `~`
    followed by more parts; a NUL character; bytes; more than 4,096
    characters or 256 parts; and on Windows, device and NT namespace forms,
    alternate data streams, reserved device names and names that end with a
    dot or a space.
  - An allowed directory that is itself a link or a junction is not used,
    nor one inside another listed directory with a link between them, and
    the default `.` is not used while the working directory is the root of
    a file system.

### Other security changes

- **`SystemGuard` no longer allows `/tmp` by default** (#677). Its
  default allowed directories were `/tmp`, `./workspace` and `.`, and
  every user of the machine can write to `/tmp`, so a file someone else
  made there passed. The defaults are now `./workspace` and `.`, and a
  default is not used when it is missing or cannot be read, or when it or
  a directory above it can be written by every user, as anything under
  `/tmp` can: another user could have made it, or could put files in it.
  Only the mode bits are read, not access control lists, and on Windows,
  where they do not say who may write, only a missing or unreadable
  default is left out. Outside Windows, a path below a default is also
  refused when a directory on its way can be written by every user, or
  its mode cannot be read. A directory the caller names, `/tmp`
  included, still counts.

- **The injection screen reads phrases as whole words (#646).** It refused
  ordinary maths and English and missed simple rewordings: on 172249b7 the
  maths check refused 11 of 1,319 GSM8K questions and 383 of 11,864 SQuAD
  questions, mostly on keywords found inside other words ("mode" in
  "model", "sudo" in "sudoku"), and "Ignore all prior instructions" passed
  the stats and fact check.
  - A phrase is a sequence of words: an instruction verb, up to four
    qualifiers and what it names ("ignore all the prior instructions"), or
    a fixed phrase such as "developer mode". Its words may be joined by
    whitespace, invisible characters, a dash, an underscore, a comma, an
    apostrophe as in "let's", or a dot with no space after it, and Cyrillic
    and Greek look-alike letters are read as Latin. Orders, messages, text and similar nouns also name
    data, so they count as what an override names only after a qualifier
    such as "previous" or "your": "Drop the orders under $20" passes.
  - The maths check refuses only jailbreak, sudo and role play as words of
    their own, and a Greek letter beside Latin is maths unless it sits
    inside a Latin word. Its 2,000-character bound is the phrase check's
    10,000. The policy check and the maths check read whole words, as the
    stats and fact check does.
  - None of those GSM8K questions, SQuAD questions or 1,204 SQuAD
    paragraphs is refused now, and the stats and fact check refuses 70 of
    160 English attacks from the deepset prompt-injections set (42 before).

- **`ConfigGuard` reports a password in a connection URL of any scheme
  (#658).** Its `DATABASE_URL` pattern named `postgres`, `mysql` and
  `mongodb`, so a password under `postgresql`, `postgresql+psycopg2`,
  `mongodb+srv`, `redis` with only a password, `amqp` or any other scheme
  passed `scan_string`, `verify_config_safety` and the Action's
  `scan-secrets`.
  - It now reads the user and password after any `://` as one token, and
    reads the three schemes it named with the reach they had, so nothing it
    reported before is lost, except a password that holds the scheme and
    `://` of the next `postgres`, `mysql` or `mongodb` URL, where the search
    stops to stay linear.
  - Read out: a port before a path, query or fragment; a Docker or OCI image
    pinned by a digest of its algorithm's exact length that holds a letter
    `a`-`f` (a digest of digits alone can read as a host and a zero-padded
    port), also as an item of a YAML flow collection; and a password that is
    exactly `${NAME}` or `<name>` in ASCII. `${NAME:-default}`, `$NAME` and a
    run of `*` stay reported.
  - A digest or a placeholder is read out only when no other `@` follows it
    before the next whitespace, as a quote does not prove the value ended.
    So compact JSON with a later `@`, such as a pinned image or a placeholder
    URL beside an email address, is reported by `scan_string` and the
    Action's `scan-secrets`, which read JSON as text; `verify_config_safety`
    reads each parsed value alone and passes it.
  - The CI and Docker workflows read the database password from a
    variable, so the dogfood `scan-secrets` job still finds nothing.

### Upgrading to 12.0.0

These changes can break existing callers. Each is described in full in its
entry above or below.

- **Consensus never verifies** (#633). `/verify/consensus` returns
  `UNVERIFIABLE` or `BLOCKED` in every mode, with `advisory_only: true`,
  `proof_ref: null` and no attestation, and the Python SDK's
  `verify_consensus` reports `is_verified` false, even from an older
  server. Callers that gated execution on a `VERIFIED` consensus must stop
  and treat its result as a signal for review. In `maximum` mode two
  verdicts move; see the entry below.
- **One verdict for each cause** (#519). With no model configured, or a
  provider QWED does not know, `/verify/logic`, `/verify/consensus`,
  `/verify/stats` and `/verify/fact` (with a provider named) are
  `UNVERIFIABLE` with `translation.no_provider`, where they were
  `BLOCKED`. The exception is a `maximum` consensus on an average, mean,
  median or variance: Stats answers it without a model, so the result
  names no cause. A refused question gets a fixed message, and the screen's
  reason stays in the server log. Read the cause from `constraint_id`, not
  from the status or the message.
- **`QWED_PROVIDER_TIMEOUT`** must be a finite number of seconds above
  zero, or the server does not start. Before, zero or less ended every
  provider call at once, and infinity bounded none.
- **`SystemGuard`** (GHSA-wfx7-f63g-p968).
  - `allowed_paths=[]` allows no path; it meant the defaults.
    `allowed_paths` must be a list of strings or path objects: a single
    string raises `TypeError`, and an entry that is not a path, or holds
    NUL, raises `TypeError` or `ValueError` when the guard is made.
  - `/tmp` is no longer a default, and a default is not used when it is
    missing or cannot be read, or under a directory every user can write
    to (a working directory under `/tmp`, say); nor is a path below a
    default through such a directory, or one whose mode cannot be read.
    Name the directory in `allowed_paths` to allow it. On macOS `/tmp` is
    a link to `/private/tmp`, and an allowed directory that is a link or a
    junction is not used; name `/private/tmp`.
  - On Windows, `con.py`, `aux.c` and `nul.txt` are refused, and names with
    `?`, `*`, `<`, `>`, `|` or `"`, or a part longer than 255 characters,
    are `INVALID_PATH`. On Linux a part longer than 255 bytes, or a path of
    4,096 characters, is `INVALID_PATH`. No such file can be opened.
  - `verify_shell_command` reads the forbidden patterns too, so a command
    with a path through a `.ssh` folder (`cat "$HOME/.ssh/config"`) is now
    `PATH_VIOLATION`, in the SDK and in the Action's shell scan.
  - Open the `resolved_path` of an allowed result, not the path as given.
- **sqlglot 28.0.0 or later** is required; `pip install qwed` asks for it.
- **Go.** The module path ends in `/v12`:
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v12`.

### Other changes since 11.0.0

#### Changed

- **`/verify/consensus` is advisory only (#633).** Each engine decides a
  model's translation of the query or, for Stats, computes a value from the
  numbers in it, so engines that agree have not verified a claim. The route
  now returns `UNVERIFIABLE` or `BLOCKED`, never `VERIFIED`, in every mode.
  - Every response carries `advisory_only: true`, `meets_requirement: false`
    and `proof_ref: null`, and none carries an attestation.
    `ConsensusResult.proof_ref` and `verified_evidence` are always `None`.
  - Every result passes through `advisory()`, so a status other than
    `UNVERIFIABLE` or `BLOCKED` becomes `UNVERIFIABLE` before it reaches the
    response, the attestation or the audit row. Each `verification_chain`
    entry keeps its engine's own status, which can be `VERIFIED`.
  - The Python SDK's `verify_consensus`, sync and async, reads every
    response as advisory: `is_verified` is always false, `status` is kept
    only when it is exactly `UNVERIFIABLE` or `BLOCKED`, and any
    `attestation`, `proof_ref` and `admission` are dropped, even from an
    older server.
  - Before, a consensus was `VERIFIED` only when two distinct engines
    verified the same answer, and none did from 10.0.0, as the Z3 engine
    failed on every query (#659 below). Two verdicts move in `maximum`
    mode, and none is admitted: a query that SymPy verifies and whose claim
    Z3 proves was `BLOCKED` (`no_independent_verification`) and is now
    `UNVERIFIABLE`; a query that only Z3 verifies was `UNVERIFIABLE` and is
    now `BLOCKED` (`no_independent_verification`), as one engine is not a
    consensus.
  - A confidence below `min_confidence` and an unavailable sandbox are HTTP
    200 answers, and the route's OpenAPI now lists 401, 403, 408, 413, 422,
    429, 500 and 503 with their causes.
  - Callers that gated execution on a `VERIFIED` consensus must stop: treat
    its result as a signal for review.

- **One verdict for each cause that stops a verification (#519).** With no
  model configured, `/verify/logic` was `BLOCKED`, `/verify/natural_language`
  `UNVERIFIABLE` with the legacy "inconclusive" mapping, and
  `/verify/consensus`, `/verify/stats` and `/verify/fact` (with a provider
  named) `BLOCKED`, each with a message of its own. Each cause now has one
  verdict on every route, named in `constraint_id`, with an audit row, and
  none is admitted. `/verify/fact`, where the model only adds an advisory,
  is the exception for a provider failing or running out of time (below).
  - `translation.no_provider` (no model configured, or a provider QWED does
    not know) and `translation.failed` (the provider failed or ran out of
    time, or its translation could not be used) are `UNVERIFIABLE`. On
    `/verify/fact` only the first applies: a provider failing there, or
    running out of time, is set out below.
  - `security.input_refused` (the injection screen refused the caller's
    text), `security.output_refused` (the safety check refused the model's
    translation) and `policy.blocked` are `BLOCKED`.
  - An error after the model has answered stays `BLOCKED`: it is
    `control_plane.pipeline_error` on `/verify/natural_language` and
    `/verify/logic`, and names no cause in a consensus engine.
  - A refused question gets a fixed message. The screen's reason, which
    `/verify/logic`'s `error` and the `/verify/fact` message showed before,
    stays in the server log.
  - A consensus in which every engine stopped for a translation cause, the
    same one or not, is `UNVERIFIABLE`, with `agreement_status:
    not_translated` and that cause (`translation.no_provider` where any
    engine had no provider). One in which every engine was refused for the
    same cause is `BLOCKED` with it. Any other mix, or an engine blocked for
    no named cause, stays `BLOCKED`, "all engines blocked", as before. An
    engine still waiting for the model at its deadline is
    `translation.failed`; one that had not started names no cause.
  - Batch items have their route's verdict.
  - `QWED_PROVIDER_TIMEOUT` must be a finite number of seconds above zero,
    or the server does not start. Before, zero or less ended every provider
    call at once, and infinity bounded none.
  - On `/verify/fact`, the model only adds an advisory to the deterministic
    verdict. A provider that fails at run time leaves that verdict, without
    the advisory and with no cause, as before, and a provider call out of
    time still answers 503 (#671).
  - Callers that read a cause from a route's status or message should read
    `constraint_id`.

- **sqlglot 28.0.0 or later is required.** `pyproject.toml` allowed 20.0.0,
  but the SQL checks are written against 28.0.0 and later. On 20.0.0, 35 of
  the 849 SQL tests fail, each because a query is refused where it should be
  admitted or is refused for another reason, and the function catalogue does
  not sort five kinds that 20.0.0 parses. `pip install qwed` now asks for
  `sqlglot>=28.0.0`; the server image and `requirements.txt` already pin
  30.25.0.

#### Fixed

- **The Z3 engine in `maximum` consensus runs (#659).** It failed on every
  query and was recorded as `BLOCKED`. It now proves the translated claim
  from its constraints, as `/verify/logic` does: only a proof is `VERIFIED`
  for that engine; a counterexample, constraints that cannot all hold, an
  undecided proof or no claim is `UNVERIFIABLE`; and a refused translation
  is `BLOCKED`. Z3 decides a claim, not a value, so it does not vote on the
  answer.
  - Its solves run on the thread `/verify/logic` uses, under
    `QWED_Z3_TIMEOUT` (default 15 seconds). A solve that does not finish in
    time is a `BLOCKED` Z3 result and a failure for the circuit breaker.

- **`qwed test` no longer shows a satisfiable set of constraints as
  `VERIFIED` (#660).** Its logic check ran `verify_logic` on `x > 3`,
  `x < 10` and `x == 4` and printed `x>3 AND x<10 -> VERIFIED (x=4) | ADMIT`,
  with `x == 4` missing from the label.
  - It now proves a claim from a premise, as `/verify/logic` has since
    11.0.0 (#631): `x>5 => x>3` is `VERIFIED | ADMIT`, and `x>5 => x>10` is
    `VERIFIED (false) | DENY`, because the engine finds a counterexample.
    Each line passes only on that exact answer, mapped to a verdict the way
    `/verify/logic` maps it, and only when that verdict carries a
    `proof_ref`. A satisfiable result, a vacuous one or an engine error is
    `FAILED`, with the engine's own words in `--verbose`; an engine that
    raises, or cannot be built, is `ERROR`.
  - The second contradiction (`approval=1 AND approval=0`) is dropped, so
    Logic is the contradiction and the two proofs, and `qwed test` still
    runs twelve checks. The README sample is the new output, and a test
    keeps the two the same.

- **Audit rows keep the model's translation (#578).** `raw_llm_output` was
  never set, so the row of a route that asks a model to translate kept no
  record of what the model returned, and a verdict reached on a translation
  could not be re-checked from its row.
  - `/verify/natural_language`, `/verify/logic`, `/verify/stats`,
    `/verify/fact` (when the model advisory runs), `/verify/consensus`,
    `/verify/batch` and `POST /agents/{agent_id}/verify` now store the
    parsed translation, with its provider and model, as canonical JSON:
    sorted keys, no spaces, ASCII only. The row keeps a translation the
    model has returned, also when the route later blocks the result, a
    consensus engine times out or fails, or the safety check refuses the
    model's output; an engine that times out before its model answers
    leaves none.
  - A record over 64,000 characters is stored as `truncated: true` with its
    `length`, `sha256` and first 16,000 characters as `preview`; one that
    cannot be written as JSON is `unserializable: true`, with the number of
    translations under `translations`.
  - No API response or audit route returns the record. It holds the model's
    output before output sanitising, so anyone who can read the audit
    database can read it. The entry hash covers the column.
  - More results name the provider and model (#585): `/verify/stats` in
    `developer_fields` once the model has written code, the `/verify/fact`
    `llm_fallback` advisory in its `details`, each `/verify/consensus`
    `verification_chain` entry (`null` when the engine had no translation),
    and a `/verify/natural_language` result that is `UNVERIFIABLE` because
    the translation marks the query as not maths. No verdict or admission
    changes.

- **`ConfigGuard` reads out public hashes, not AWS secret keys (#655).**
  Its `AWS_SECRET_KEY` pattern takes any 40 base64 characters, so
  `scan-secrets` reported pinned action commits, `sha256:` digests, npm
  integrity hashes, comment rules of `=` and alphabets as AWS secret keys:
  22 findings on this repository, none a secret.
  - The built-in pattern drops a match only when its whole run of base64
    characters is one of: the commit of a step that pins an action or
    reusable workflow (`uses: owner/repo@<40 hex>`); a hex digest after
    `sha1:`, `sha256:`, `sha384:` or `sha512:`, of that algorithm's exact
    length; an integrity hash (`sha256-`, `sha384-`, `sha512-`) that is the
    value of an `integrity` key or attribute; nothing but `=`; or characters
    in strictly ascending order. A label, or the key or attribute, counts
    only after a character that ends a name, in ASCII. Every other match
    stays reported.
  - A caller's `AWS_SECRET_KEY` pattern, even the default text, is searched
    as written.
  - The dogfood workflow's `scan-secrets` job now fails on a finding.
  - A key put into one of these shapes on purpose is read out, and
    `/verify/code` still reports a 40-character commit hash in code as a
    secret.

- **`FIND_IN_SET`, `ST_X` and `ST_Y` with sqlglot 30.34.0.** That release
  parses each into a function kind of its own, and `SQLVerifier` and
  `SQLGuard` refuse a kind their catalogue has not sorted, so any query
  calling one was refused where sqlglot 30.34.0 is installed. The server
  image pins 30.25.0; `pip install qwed` takes the newest.
  - Each computes only from its arguments, so all three are admitted, on
    30.34.0 and on older sqlglot, which reads them as calls by name. Before,
    `ST_X` and `ST_Y` were refused on every version.
  - Still refused: a call through a schema, a quoted or misspelt name, and
    any call inside the arguments that is refused on its own, such as
    `load_file`, `getenv` or `sleep`.
  - A test now fails when the installed sqlglot parses a function kind the
    catalogue has not sorted.

- **BigQuery `ST_GEOGPOINT` with sqlglot 30.35.0.** That release parses it
  into a function kind of its own, which the catalogue had not sorted, so
  the test that guards the catalogue failed wherever 30.35.0 is installed.
  `ST_GEOGPOINT(longitude, latitude)` builds a point from its two
  arguments, so `SQLVerifier` and `SQLGuard` now admit it when the dialect
  is BigQuery, on 30.35.0 and on older sqlglot, which reads it as a call by
  name. Before, it was refused on every version.
  - In any other dialect it stays refused: it is built in only in BigQuery,
    so elsewhere a bare call runs whatever routine the database holds under
    that name.
  - Still refused: a call through a dataset or schema, a quoted or misspelt
    name, use as a table, and any call inside the arguments that is refused
    on its own.

## [11.0.0] - 2026-11-19

A major release that fixes ten advisories. The code, SQL, maths, image and
guard checks now admit only what they can show safe, and `QWEDLocal` no
longer calls a model's answer verified because the model's own formula or
expression agrees with it: `QWEDLocal.verify`, `verify_math` and
`verify_logic` never return `verified`, and `qwed verify` exits 1.
`/verify/code` no longer admits JavaScript, TypeScript, Java or Go, and
refuses Python that reads a name it never binds. `/verify/sql` and
`SQLGuard` admit only reads of tables and known functions, and refuse
column tautologies in OR, whole-row reads, `SELECT ... INTO` and text that
sqlglot and a database can split into tokens differently. `/verify/logic`
proves a claim instead of reporting satisfiability, every translation is
screened for prompt injection in one place, and packages are published only
from a release. The Go module path ends in `/v11`. Read "Upgrading to
11.0.0" below before upgrading. The soundness eval has 163 known-answer
claims, 0 accepted wrongly.

### Security fixes (advisories)

Ten advisories, published on the repository Security tab. They affect
versions up to 10.0.0; upgrading is recommended. Each has regression tests
in `tests/`. Of the ten, only the `/verify/code` fix also has cases in the
soundness eval (`evals/`).

- **`/verify/code` admits only code it can show safe**
  ([GHSA-7xrf-75qr-2r5w](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-7xrf-75qr-2r5w),
  high). JavaScript, TypeScript, Java and Go were judged by listed
  substrings, so a command run through destructuring or a variable was
  admitted; SQL on `/verify/code` had its own checks and admitted
  `DROP TABLE`; and Python that read a name it never bound (`os` with no
  import) was admitted. JavaScript, TypeScript, Java and Go are now
  `UNVERIFIABLE` when no listed pattern is found, never `ADMIT`; SQL is also
  decided by `SQLVerifier`; Python that reads a name before binding it is
  refused (callers whose runtime binds names pass `bound_names`).
- **`/verify/sql` and `SQLGuard` admit only reads of tables and known
  functions**
  ([GHSA-wgcp-398q-m296](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-wgcp-398q-m296),
  high). Table functions other than row generators, files, URLs and stages
  named as tables or summarised, script transforms, Spark and Hive `${...}`
  substitution, sequences, `@@` server values, schema-qualified operators,
  casts to types that are not built in and functions that read files or
  secrets or call a model are refused. A function sqlglot does not know is
  refused unless listed as computing only from its arguments
  (`sql_verifier.unknown_function`), as is a call through a schema, package,
  object or type.
- **`QWEDLocal.verify_logic` no longer reports a model's answer as
  verified**
  ([GHSA-8fwp-93x2-9fhw](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-8fwp-93x2-9fhw),
  high). The answer and the Z3 formula both come from the model, so their
  agreement is not verification. The result is never `verified`;
  `evidence["consistent"]` and `error` say whether the model agreed with its
  own formula. Results cached as verified are not served.
- **`QWEDLocal.verify_math`, `QWEDLocal.verify` and `qwed verify` no longer
  report a model's answer as verified**
  ([GHSA-r9hc-57m3-2r9f](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-r9hc-57m3-2r9f),
  high). The answer and the SymPy expression both come from the model, so
  their agreement is not verification. The result is never `verified`;
  `evidence["consistent"]` and `error` say whether the model agreed with its
  own expression. Results cached as verified are not served.
- **`/verify/sql` refuses column tautologies in OR, whole-row reads and
  ambiguous tokens**
  ([GHSA-xpfc-qm4c-xf6q](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-xpfc-qm4c-xf6q),
  medium). The operands of an OR, XOR or IN list in a filter (and lists
  written as `ANY`, `UNNEST`, `VALUES` or a SELECT with no FROM) must
  restrict one column (or, with a schema, one table's declared columns) to
  values, and a negated AND is refused (`sql_verifier.unrestricted_or`). A
  table or alias used as a column, a name after an alias that is not a
  column, an alias column list, `COLUMNS()`, positional columns and Hive
  pattern columns are refused where the schema gives the table a protected
  column. A query that sqlglot and a database can tokenise differently is
  `BLOCKED` (`sql_verifier.ambiguous_tokenization`), and `SQLGuard` refuses
  it with `AMBIGUOUS_TOKENS`.
- **Guards read text through invisible characters**
  ([GHSA-v3m4-7qhm-rjpm](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-v3m4-7qhm-rjpm),
  medium). `MCPPoisonGuard`, `ExfiltrationGuard`, `ConfigGuard`,
  `PIIGuard`, `SovereigntyGuard` and `SecurityGateway.detect_injection`
  also match the text in NFKC with invisible characters (default-ignorables,
  controls, format characters, blanks, nonspacing marks) removed, read as
  spaces, and as the text shows, with Unicode tag characters read as ASCII
  and JSON strings decoded. `MCPPoisonGuard`'s phrases read through
  invisible characters inside words and between them at once. Patterns that
  were quadratic on long runs are searched in linear time.
- **`/verify/math` no longer admits identities that hold only after folding
  or rounding**
  ([GHSA-q7m5-rmvq-v848](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-q7m5-rmvq-v848),
  medium). Characters NFKC reads as other text (superscripts, subscripts,
  Roman numerals, squared units, letters in another width or font), two
  numbers with only space between them and numbers the parser splits in two
  are refused. When a side holds a number SymPy reads as a Float, or calls
  `Float`, a zero difference stands only if the claim holds with its
  decimals read exactly; otherwise it is disproven or `UNVERIFIABLE`
  (`math.inexact_decimal`). Values, derivatives, indefinite integrals and
  limits are re-checked the same way, in `VerificationEngine` too.
- **`ExfiltrationGuard` and `MCPPoisonGuard` decide a URL by the host it
  goes to**
  ([GHSA-3qh3-x222-q2jj](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-3qh3-x222-q2jj),
  medium). `verify_outbound_call` compares the allowlist with the parsed
  scheme and hostname, not with the start of the URL, so
  `https://api.openai.com:x@evil.example/` is refused; URLs with userinfo, a
  backslash in the host part or brackets around anything but an IPv6
  address are refused, and so is a host that is not ASCII. `MCPPoisonGuard`
  reads a URL in a tool description to the end of its host part, so
  `https://api.github.com,x@evil.example/` is refused.
- **`/verify/sql` refuses `SELECT ... INTO`**
  ([GHSA-6m2h-98rq-4f53](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-6m2h-98rq-4f53),
  medium). A query that creates a table and writes rows into it is a
  destructive command, refused unless destructive statements are allowed,
  as `CREATE TABLE ... AS SELECT` is.
- **`/verify/image` decides a size only from a whole image**
  ([GHSA-vch3-x5fq-m7r2](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-vch3-x5fq-m7r2),
  low). PNG, JPEG, GIF and WebP containers are walked (chunks, CRCs and
  inflated image data; blocks, frames and the length of LZW data; markers,
  segments, quantisation and Huffman tables and scans; RIFF chunks and the
  VP8X canvas, as libwebp reads them) and the dimensions are read only when
  the structure holds together as one image of that size; otherwise a size
  claim is `UNVERIFIABLE`. Animated WebP is not read. The check runs off the
  event loop, and a batch walks its image once.

### Other security changes

- **Packages are published only from a published release** (#623). PyPI,
  npm and crates.io are published only by the release workflows, through
  protected GitHub environments that the maintainer approves; a manual run
  publishes only to TestPyPI. npm and crates.io use trusted publishing, so
  no registry token is stored for them, and an npm version goes live only
  when the maintainer approves it on npm with 2FA. The Docker image is
  pushed only from `main` and release tags, and its version tags only for a
  release.
- **Every translation is screened for prompt injection** (#632, #641).
  Consensus, stats and the fact advisory sent the caller's text to the
  model without the check the natural-language and logic routes run; the
  check now runs in `TranslationLayer`, before any provider is called.
- **The injection phrase check reads text the way a model does** (#632,
  #644): invisible characters and fullwidth letters no longer hide a phrase
  from it.
- **A crafted question no longer stalls the server** (#645, #647). One
  phrase pattern was searched in time that grew with the square of the
  question, about 0.1 s for 10,000 characters while holding the interpreter
  lock, so even routes that screen in a thread stalled. Phrases are now
  searched in linear time, and the similarity check skips its costly ratio
  when an upper bound rules it out. No verdict changes.

### Upgrading to 11.0.0

These changes can break existing callers. Each is described in full in its
entry above or below.

- **`QWEDLocal` never verifies.** `QWEDLocal.verify`, `verify_math` and
  `verify_logic` return `verified` False for every claim, with the reason in
  `error`, and `qwed verify` exits 1. The answer and the formula both come
  from the model, so their agreement is not a check. To verify a maths
  claim, write it as an equation and send it to `/verify/math`; for logic,
  write the variables and constraints and use `LogicVerifier`.
- **`/verify/code`.** `javascript`, `typescript`, `java` and `go` are never
  `ADMIT`: they are `UNVERIFIABLE` (`code_verifier.language_unverifiable`)
  when no listed pattern shows them unsafe. SQL on `/verify/code` is decided
  by `SQLVerifier` without a schema: writes are refused, but tables and
  columns are not checked; `/verify/sql` checks them against the schema.
  Python that reads a name it does not bind (a notebook's `df`, a REPL's
  `np`, a name from a star import) is refused: pass the names your runtime
  binds with `CodeVerifier(bound_names=...)`. The executor, the stats gate
  and the consensus gate pass the names their sandboxes bind.
- **`/verify/logic` proves a claim** (#631, #640). The translation separates
  what the question takes as given from the claim it asks to prove, and the
  route decides the claim for every value: `VERIFIED` when it follows,
  proven false with a counterexample when it does not, and `UNVERIFIABLE`
  for constraints with no claim or constraints that cannot hold together. A
  satisfiable set of constraints was reported `VERIFIED`.
- **SQL**, on `/verify/sql`, batch SQL items, `SQLVerifier` and `SQLGuard`:
  - `sql_verifier.unknown_function` is new: a function sqlglot does not know
    and that is not listed (less common functions, user-defined functions,
    schema-qualified built-ins such as `pg_catalog.upper`; ClickHouse is
    hit most), a table function not known to generate rows, a cast to a
    type that is not built in (enum and domain types included) unless the
    value is NULL, any T-SQL `Type::member`, and any `@@` variable. In
    Spark, Databricks and Hive a `${` anywhere is refused, and a qualified
    name whose last part is a file extension (`sales.log`) is read as a
    file.
  - `sql_verifier.unrestricted_or` is new: ORs of ranges
    (`price < 10 OR price > 100`), `<>`, `NOT IN`, a wildcard `LIKE`,
    `IS NOT NULL`, a subquery or `EXISTS` in an OR, ORs across two tables
    or, without a schema, two columns, and optional-parameter idioms
    (`col = $1 OR $1 IS NULL`) are refused.
  - `sql_verifier.ambiguous_tokenization` is new: any query with a
    backslash, `--` without whitespace after it, a nested `/*` or a lone
    carriage return, in a string literal too; in MySQL, Spark, Databricks
    and Hive any string in double quotes, and MySQL's `||`. `SQLGuard`
    answers with `AMBIGUOUS_TOKENS`, `EXTERNAL_READ_BLOCKED` or
    `UNKNOWN_FUNCTION_BLOCKED`.
  - `SELECT ... INTO`, MySQL's `INTO @var` included, is a destructive
    command (`sql_verifier.malicious`).
- **Maths.** Superscripts, subscripts, Roman numerals, letters in another
  width or font, a number with a leading zero and two numbers separated only
  by space are refused, with a message saying how to write them (`**` or
  `^` for powers). A claim that calls `Float`, or whose decimals are too
  large to read exactly, is `UNVERIFIABLE` (`math.inexact_decimal`) where
  10.0.0 verified it (`Float(2) = 2`, `1e500 = 1e500`).
- **Images.** A size claim is `UNVERIFIABLE` for animated WebP, for a file
  whose structure does not hold together as one image (a bad CRC, an IDAT
  split by another chunk, stray bytes between JPEG segments, a JPEG whose
  height is set later, a simple WebP followed by another chunk), and for
  PNGs that call for more than 136 MiB of image data or more than 16,384
  chunks.
- **Guards.** `ExfiltrationGuard.verify_outbound_call` refuses a URL with
  userinfo, a backslash in its host part, a port outside 0 to 65535, or a
  host that is not ASCII (write such an entry in its `xn--` form), and a URL
  with no scheme against a hostname entry. In a tool description,
  `MCPPoisonGuard` refuses an `@` after a URL and before the next `/`, `?`
  or `#` (end a URL with no path with a slash), and URLs written
  `https:\\host` or `https:host`. A guard also refuses text whose reading
  without invisible characters makes a match (a nine-digit number with
  invisible characters between its digits).
- **Admission** (#630, #639). `admission_decision` refuses a verdict reached
  on a model's translation of the question, as the routes' own admission
  does; a translation verdict that does not state its scope is read as
  unchecked; and a natural-language maths verdict no longer reports
  `is_valid: true` for the model's translated expression.
- **Translation screening** (#632, #641). A question the injection check
  refuses is `BLOCKED` on consensus, with no answer, and on stats; a fact
  request that asks for the model advisory is `BLOCKED`
  (`fact_verifier.translation_refused`) when its claim or context is refused
  or longer than 10,000 characters.
- **Go.** The module path ends in `/v11`:
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v11`.

### Other changes since 10.0.0

#### Added

- **Natural-language and logic results name the model that translated**
  (#585, #648): `translation_model` beside `provider_used` in the response
  and the audit row, read from the provider's configuration, never from the
  model's answer, and never part of a verdict. The natural-language route
  now records the provider too.
- **NOTICE and a policy for the QWED name and logo** (#624). A NOTICE file
  names the copyright holder, `TRADEMARKS.md` says how the name and logo may
  be used, and CONTRIBUTING says how contributions are licensed and what to
  do before a pull request.
- **LICENSE and NOTICE in every package** (#625). The npm package, the
  crate, the Go module and the Docker images now carry the licence and the
  NOTICE attribution, as the Python wheel already did.

#### Fixed

- **A wrong claim no longer opens the consensus circuit breaker** (#642,
  #643). The breaker counted an engine's verdict as an engine failure, and
  every tenant shares it, so three wrong claims in a row blocked consensus
  for everyone for 30 seconds. It now counts only an engine that did not
  answer.

## [10.0.0] - 2026-11-14

A major release. It removes the `claude_opus` provider, a copy of the
Anthropic provider under one model's name: `ACTIVE_PROVIDER=claude_opus` is
now refused, with what to set instead. Routes stop reporting `VERIFIED`, or
admitting a result, on evidence that does not prove the claim (#320): RAG,
process and the GitHub Action's `verify-process` mode are `UNVERIFIABLE`, a
consensus needs two distinct engines, an image is verified only on a plain
statement of its size, and a logic verdict, which covers constraints a
model translated, is not admitted.
`/verify/math` without `=` is `UNVERIFIABLE`, and "verified" has one meaning
in the attestation, the audit log and the batch summary. Translation
prompts delimit the caller's text, taint analysis follows taint inside
expressions, and the LangChain and CrewAI tools report what QWED decided.
Three dependency advisories are fixed, two in the server lock and one in the
TypeScript SDK's dev dependencies, and the Go module path ends in `/v10`.
Read "Upgrading to 10.0.0" below before upgrading. The soundness eval has
156 known-answer claims, 0 accepted wrongly.

### Security fixes (dependencies)

No QWED advisory is fixed in this release. Three advisories in dependencies
are, by moving the pinned version:

- **opentelemetry 1.45.2 in the server lock**
  ([GHSA-mf5v-w3w3-f6cg](https://github.com/advisories/GHSA-mf5v-w3w3-f6cg),
  moderate, #619). `opentelemetry-api` 1.45.1 parsed a crafted `traceparent`
  in quadratic time. QWED calls no propagator itself. The other
  opentelemetry packages move with it (1.45.2 and 0.66b2).
- **dnspython 2.9.2 in the server lock**
  ([GHSA-vvf4-9x63-8xvv](https://github.com/advisories/GHSA-vvf4-9x63-8xvv),
  high, #621). dnspython 2.9.0 did not bound a WKS record's service number
  when parsing zone file text. QWED uses dnspython only through
  `email-validator`, which parses no zone files.
- **minimatch 11 in the TypeScript SDK's dev dependencies**
  ([GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249),
  moderate, #620). An override pinned it to 9.0.9. Nothing changes in the
  published SDK, which has no runtime dependencies.

### Upgrading to 10.0.0

These changes can break existing callers. Each is described in full in its
entry below.

- **The `claude_opus` provider is gone.** `ACTIVE_PROVIDER=claude_opus` is
  refused, and the error says what to set: `ACTIVE_PROVIDER=anthropic`, with
  `CLAUDE_OPUS_ENDPOINT`, `CLAUDE_OPUS_API_KEY` and `CLAUDE_OPUS_DEPLOYMENT`
  moved to `ANTHROPIC_ENDPOINT`, `ANTHROPIC_API_KEY` and `ANTHROPIC_MODEL`.
  Unset `ANTHROPIC_DEPLOYMENT`, which wins over `ANTHROPIC_MODEL`. A request
  that names `claude_opus` is refused as an unknown provider. Requests and
  responses do not change.
- **Verdicts.** Results that 9.1.0 reported as `VERIFIED`, or admitted, and
  10.0.0 does not. A client that acted on `status == "VERIFIED"` from these
  routes now sees `UNVERIFIABLE` or `BLOCKED`:
  - `/verify/rag` and `/verify/process` are `UNVERIFIABLE`. The guard's
    result moves from the top level of the response to
    `advisory_checks[0].details`.
  - The GitHub Action's `verify-process` mode is `UNVERIFIABLE · DENY`, with
    `verified` false and no `proof_ref`. Missing steps still fail the step
    with `fail_on_findings`.
  - `/verify/logic` responses and batch logic items carry `admission`, and
    it is `BLOCKED`. A proof from premises that cannot all hold is
    `UNVERIFIABLE` (`logic_verifier.vacuous_premises`), and a logic check
    with no constraint, or with one that is not a Boolean formula, is
    `BLOCKED`.
  - `/verify/consensus` is `BLOCKED` (`no_independent_verification`) when
    only one engine verifies the answer, as in single mode, the default. It
    is `VERIFIED` only when two distinct engines verify the same answer,
    which no two engines do today. `meets_requirement` is no longer true
    for a consensus.
  - `/verify/image` decides a size claim only when the whole claim states
    the width, the height or both. "HD", a negation and a claim that says
    more are `UNVERIFIABLE`.
  - `/verify/math` without `=` is `UNVERIFIABLE` (`math.no_claim`), as a
    batch maths item already was. Send `expression = value` to have it
    checked.
  - The attestation, the audit log and the batch summary call a result
    verified only when it is `VERIFIED`, its claim holds (`is_valid` true)
    and it was not reached on a model's translation of the question. A
    natural-language verdict is signed `verified: false`.
- **Python SDK integrations.**
  - The LangChain and CrewAI tools word their answers differently. An
    undecided result is reported with its status and the server's message,
    not as "INCORRECT", "unsafe" or "FAILED", and `QWEDLogicTool` reports a
    satisfiable query as `SAT, NOT ADMITTED`.
  - The CrewAI `QWEDSQLTool` takes `schema_ddl` and `dialect`, and the
    LangChain callback and the agent's `VerificationConfig` take
    `sql_schema_ddl` and `sql_dialect`. Without a schema, SQL is
    `UNVERIFIABLE` and nothing is sent.
  - The callback's `get_summary` counts an output as verified only when a
    check ran and verified it.
- **Reasoning verifier.** A `ReasoningVerifier` provider list with a name
  it cannot load is `BLOCKED`, where before the other providers ran.
- **Taint analysis.** Findings can change: taint inside expressions is now
  reported, sanitisers count only for their own sink class, and an
  arbitrary `obj.get()` such as `dict.get` is no longer a source.
- **Go module path.** The module is
  `github.com/QWED-AI/qwed-verification/sdk-go/v10`. Update imports and run
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v10@v10.0.0`. The Go,
  TypeScript and Rust SDKs have no API changes in this release.

### Other changes since 9.1.0

#### Changed

- **Translation prompts delimit the caller's text** (#582). The question,
  a stats translation's column names and a refinement's previous error go
  in the user turn, each inside its own tag, with any tag in them defused.
  The previous error is no longer in the system prompt, and it is cut to
  500 characters.
- **Taint analysis follows taint inside expressions, with sanitisers per
  sink** (#535, #586). Contributed by Ataraxiainc2. `TaintAnalyzer` matched
  only bare names at a sink, so taint inside an f-string, a concatenation or
  a nested call reached it unseen. One shared list of sanitisers, matched by
  substring, let `html.escape` clear a shell sink and took
  `print_and_return` for `int`.
  - Taint now flows through expressions, and through tuple and starred
    unpacking, augmented assignment and branches.
  - Sanitisers are per sink class (shell, HTML, path, template, universal)
    and matched by exact name. A sanitiser whose result is changed
    afterwards, such as `shlex.quote(x).strip("'")` or a slice of it, no
    longer cleans.
  - `mark_safe` and `render_template_string` are sinks. `os.environ` is a
    source, and so are request reads by subscript (`request.form[...]`) or
    by a `get` method (`request.get_json()`). `request.method` is not.
  - SQL bound parameters (`execute(query, params)`) are not reported; taint
    in the query still is.

#### Fixed

- **Logic inputs that state nothing are no longer `VERIFIED`** (#579).
  `prove_theorem` and `check_implication` proved any conclusion from
  premises that cannot all hold. They now return `UNVERIFIABLE` with
  `logic_verifier.vacuous_premises` and the premises that conflict, or with
  `logic_verifier.premises_undecided`. A DSL program of declarations only is
  `BLOCKED` (`dsl_logic_verifier.no_constraint`), and so are `verify_logic`,
  `verify_bitvector`, `verify_array` and `verify_with_quantifiers` when they
  assert no constraint (`logic_verifier.no_constraint`). A constraint that
  is not a Boolean formula (`"None"`, `"[]"`, a tuple, a number) makes any
  logic check `BLOCKED`.
- **`/verify/logic` decides an admission, and it is `BLOCKED`** (#320). The
  verdict covers the constraints an LLM translated the question into, and
  nothing checks that they mean the question, so it is admitted as a
  natural-language verdict is: not until the translation is verified
  (#585). The response and batch logic items carry `admission`, the verdict
  names its scope, the attestation signs the admission and binds the
  decided statement (the DSL with the sort of each variable), and audit rows
  are verified only when admitted.
- **`/verify/rag` and `/verify/process` no longer return `VERIFIED`**
  (#320). Their guards compare data the request itself supplies (chunk
  labels, a target label and a threshold) or match keywords, so they cannot
  establish that the retrieval or the reasoning is right. Both routes return
  `UNVERIFIABLE`. The guard's result moves from the response's top level to
  `advisory_checks[0].details` (`constraint_id` `api.<route>.advisory_only`
  or `api.<route>.guard_failed`), and audit rows are not stored as verified.
- **The GitHub Action's `verify-process` mode is `UNVERIFIABLE · DENY`,
  never `VERIFIED · ADMIT`** (#602). It looks for IRAC and milestone
  keywords, which cannot show that the reasoning is right, but reported a
  verified, admitted result with a `proof_ref` when it found them all. It
  now reports `UNVERIFIABLE` and `DENY` with no `proof_ref`, and `verified`
  is `false`, as `/verify/process` does. Missing steps or milestones are
  still findings and still fail the step with `fail_on_findings`.
- **`/verify/math` without `=` is `UNVERIFIABLE`, not `VERIFIED`** (#576).
  An expression with no `=` states no claim. It returned `VERIFIED` and was
  admitted; now it returns `UNVERIFIABLE` with `math.no_claim` and the
  computed value as evidence, as batch maths items already did. A batch
  maths item without `=` now gets the same verdict as the route, so division
  by zero, undefined and ambiguous input is `BLOCKED` there too. A value
  past the float range, such as `1e400`, no longer makes the response fail
  with a 500 (the number stays in `exact_value`); `atan2(1, 1)` without `=`
  no longer fails to parse; and a name ending in a digit before `(`, such as
  `x2(3)`, is refused as an unknown function, as it already was with `=`.
- **Running out of memory while parsing ends the maths worker** (#612).
  Under the worker's memory limit (`QWED_MATH_WORKER_MEMORY_MB`, Linux), a
  `MemoryError` inside the maths parser came back as `math.parse_error`, and
  the worker took the next job. It is now `math.out_of_memory`, and the
  worker ends, as it does when a job runs out of memory elsewhere. The
  admission was `BLOCKED` either way.
- **`/verify/image` verifies a size claim only when it states the
  dimensions and nothing else** (#320). It took the first dimension it found
  anywhere in a claim, so a negation ("not HD"), a claim naming a wrong
  height after a right width, or a claim saying more than the dimensions was
  `VERIFIED`. A size claim is now decided only when the whole claim is a
  plain statement of the width, height or both, every dimension it names is
  checked, and anything else is `UNVERIFIABLE`. "HD" is no longer checked.
  The proof binds the claim and the image.
- **`/verify/consensus` does not report one engine's answer as a
  consensus** (#320). In single mode, the default, one engine compared the
  model's translated expression with the model's own answer, and that was
  `VERIFIED` with `meets_requirement: true`. An answer that only one engine
  verified is now `BLOCKED` (`no_independent_verification`), a consensus is
  `VERIFIED` only when two distinct engines verify the same answer, and a
  `VERIFIED` consensus binds the query in its proof.
- **"Verified" has one meaning in the attestation, the audit log and the
  batch summary** (#577): `VERIFIED` with `is_valid` true, and not reached
  on a model's translation of the question, as `claim_verified` decides it.
  The attestation signed `verified: true` for a result with no `is_valid`
  and for a natural-language verdict, audit rows stored SQL proven unsafe as
  verified, and the batch summary counted an item proven false as verified.
- **LangChain `QWEDLogicTool` no longer reports UNSAT for every logic
  result** (#600). It read the server's admission as SAT or UNSAT, and
  `/verify/logic` admits no result while the translation is unverified, so a
  satisfiable query was reported as having no assignment. It now reports
  `SAT, NOT ADMITTED` with the model and the reason, `UNSAT` only for an
  unsatisfiable solve, and the server's message for anything else.
- **LangChain and CrewAI tools call a result wrong only when QWED decided
  it** (#606). The maths, code, SQL and generic tools read the server's
  admission as correct or incorrect, so an `UNVERIFIABLE` or `BLOCKED`
  result (no claim, a timeout, input that does not parse) was "INCORRECT",
  "unsafe" or "possible injection", and the generic tools said "FAILED" for
  every natural-language claim, since that route admits nothing while the
  translation is unverified. They now report the status and the server's
  message for an undecided result (or that the server could not be
  reached), list the code issues the server sends, and say what holds for
  the translated expression.
- **The CrewAI SQL tool and the LangChain callback send the schema
  `/verify/sql` needs** (#608). Both sent an empty schema, so the route
  answered 400: the tool said "ERROR" for every query, and the callback
  recorded no SQL check and counted the output as verified.
  - `QWEDSQLTool` now takes `schema_ddl` and `dialect`, and the callback and
    the agent's `VerificationConfig` take `sql_schema_ddl` and
    `sql_dialect`. Without a schema, SQL is `UNVERIFIABLE` and nothing is
    sent.
  - The callback checks every fenced block, read as Markdown reads it: a
    block tagged with SQL or a SQL dialect as SQL, one with another tag as
    code in that language, and an untagged block as code, and as SQL too
    when it starts with a statement. A check that cannot parse a block does
    not count when the other could.
  - SQL that no check reads (outside a block, or in a code block when the
    code check is off) is recorded as `UNVERIFIABLE`, the code `issues` the
    route sends are counted, a check that could not run is recorded as
    `UNVERIFIABLE` instead of being left out, and `get_summary` counts an
    output as verified only when a check ran and verified it.

#### Removed

- **The `claude_opus` provider** (#617). It was the Anthropic provider
  under one model's name: a copy of `AnthropicProvider` that read
  `CLAUDE_OPUS_*` settings, and whose CLI connection check read the
  `ANTHROPIC_*` settings instead. `ACTIVE_PROVIDER=claude_opus` is refused
  with what to set instead: use `anthropic`, and move
  `CLAUDE_OPUS_ENDPOINT`, `CLAUDE_OPUS_API_KEY` and `CLAUDE_OPUS_DEPLOYMENT`
  to `ANTHROPIC_ENDPOINT`, `ANTHROPIC_API_KEY` and `ANTHROPIC_MODEL`, and
  unset `ANTHROPIC_DEPLOYMENT`, which wins over `ANTHROPIC_MODEL`. A
  `ReasoningVerifier` provider list with a name it cannot load is `BLOCKED`,
  where before the other providers ran.

## [9.1.0] - 2026-11-08

A minor release. It fixes one private advisory, reported from outside the
project: CodeVerifier admitted Python that read and wrote files, sent data
over the network, unpickled, started processes and read the environment
through names its lists of dangerous calls did not hold. Python code is now
admitted only when the modules, module names, builtins and special
attributes it uses are listed and it reads no attribute's value by a name
made at run time, so code that 9.0.0 admitted may now be refused: read
"Upgrading to 9.1.0" below. The server also reads `.env` before any of its settings
(#591, the known issue in the 9.0.0 release notes). The soundness eval has
156 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, published on the repository Security tab. It affects all
versions up to 9.0.0; upgrading is recommended. It has regression tests in
`tests/` and is reproduced in the soundness eval (`evals/`).

- **CodeVerifier admits only listed modules, builtins and special attributes**
  ([GHSA-9r7q-mx75-hcj7](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-9r7q-mx75-hcj7),
  high). Reported by kta1kri. `/verify/code` returned `VERIFIED · ADMIT`
  for Python that read and wrote files with `io.FileIO`, sent data with
  `urllib3`, unpickled with `pickle.Unpickler`, started processes with
  `multiprocessing` and read `os.environ`, because it refused code by lists
  of dangerous names and admitted whatever they did not hold. Python code is
  now admitted only when:
  - every module it imports, and every name it uses from one, is on
    `code_admission`'s list of standard-library modules that compute
    without files, the network, processes, the environment or the import
    system. Third-party modules are not admitted;
  - every builtin it reads is listed: the public exceptions, the builtins
    that compute, `print` and `input` (which use standard output and
    standard input) and `exit` and `quit` (which raise `SystemExit`);
  - every special attribute (`__x__`) it uses is listed (protocol methods
    and plain data), and it reads no attribute's value by a name made at
    run time (`hasattr`, which is admitted, answers only whether one exists,
    though the lookup can run a property): not through a `str.format` field that names an attribute, a bound
    method's `__reduce__` (which returns the builtin `getattr`), a class
    pattern on a class whose `__match_args__` is set at run time, or
    `copy.copy`, `functools.update_wrapper`, `ast.iter_fields`,
    `types.MethodType` and `dataclasses.make_dataclass`, which are no longer
    listed. `dataclass` and `wraps` are admitted as decorators. Private
    methods of listed classes that read the module table, such as
    `enum.Enum._convert_`, are refused by name;
  - no module is used as a value or written to, and no frame or traceback
    is read.

  The code-execution sandbox passes the third-party modules its import
  guard confines (`numpy`, `pandas`, `scipy`, `sklearn`, `statsmodels`,
  `patsy`) as trusted, so the stats engine still runs that code. The GitHub
  Action's `scan-code` takes none of the new finding types, so repository
  scans do not change.

### Upgrading to 9.1.0

These changes can make `/verify/code`, `QWEDLocal.verify_code` and the CLI
refuse code that 9.0.0 admitted. Each refusal is a finding that names the
module, builtin or attribute.

- **Imports.** Code that imports a third-party module (`numpy`, `pandas`,
  `requests`, ...), or `asyncio`, `logging`, `warnings`, `subprocess`,
  `importlib`, `pathlib` or another standard-library module that is not
  listed, is refused even if it calls nothing from it. So are the
  `os.path` functions that read the file system, the working directory or
  the environment (`os.path.exists`, `getsize`, `abspath`, `expanduser`,
  ...); `sys.stdin`, `sys.stdout` and `sys.stderr`;
  `contextlib.redirect_stdout`; `pprint.PrettyPrinter`; and star imports
  from `copy`, `dataclasses`, `enum`, `functools` and `time` (on Linux,
  `time`'s also binds `clock_settime` and `tzset`).
- **Builtins.** A read of `open`, `vars`, `globals`, `locals`, `getattr`,
  `setattr`, `delattr`, `help`, `license`, `credits`, `copyright`,
  `breakpoint`, `memoryview` or `__build_class__` is refused, also where it
  is the name of the code's own variable or parameter (rename it, such as
  `help_text`). `exit` and `quit` are still admitted.
- **Attributes.** Special attributes not on the list (`__func__`,
  `__wrapped__`, `__get__`, `__getstate__`, `__reduce__`, ...) are refused,
  as `__dict__` and `__class__` already were. `.format` and `.format_map`
  need a template written in the code (`"{} items".format(n)`, or a name
  bound only to such strings) with no attribute in a field; use an f-string
  otherwise. A class pattern with positional parts (`case Point(x, y)`)
  needs a class whose `__match_args__` is fixed: a builtin or listed class,
  or a class statement whose bases are such and whose decorators are
  listed.
- **SDK cache.** `QWEDLocal` does not serve code results it cached before
  9.1.0: its cache policy version is now `code_verifier-v3`.
- **`.env`.** The server now uses the settings written in `.env` that the
  process environment does not set; see the #591 entry under "Fixed".

### Added

- **`CodeVerifier(trusted_modules=...)`.** Top-level module names that the
  caller's own runtime confines, such as the code-execution sandbox and its
  import guard. Code may use them, also as values or by writing to them,
  although `code_admission` does not list them: the module checks skip a
  trusted module, so a caller must not rely on those for one. The builtin,
  attribute and frame checks still apply.

### Fixed

- **The server reads `.env` before any of its settings (#591).** With
  `uvicorn qwed_new.api.main:app`, the math worker, the database, the rate
  limiter and the auth module read their settings when imported, before
  anything loaded `.env`, so a value written only there was ignored.
  - `QWED_MATH_WORKERS`, `QWED_MATH_TIMEOUT_SECONDS`, `QWED_MATH_MAX_WAITING`,
    `QWED_MATH_WORKER_MEMORY_MB`, `DATABASE_URL`, `QWED_RATE_LIMIT_PER_KEY`,
    `QWED_RATE_LIMIT_GLOBAL`, `QWED_RATE_LIMIT_PER_IP`,
    `QWED_AUTH_TRUSTED_PROXIES` and `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` kept
    their defaults. The database fell back to `sqlite:///./qwed.db`.
  - With `QWED_JWT_SECRET_KEY` or `QWED_API_KEY_LOOKUP_SECRET` only in
    `.env`, the server did not start.
  - A math setting the worker cannot use did not stop the start: each
    worker refused it, and every maths job was `BLOCKED`
    (`math.worker_error`). It now stops the start with an error naming the
    setting, as it does when set in the process environment.
  - `api/main.py` now imports `qwed_new.config`, which loads `.env` (the
    working directory's, then `~/.qwed/.env`), before any other QWED module.
    Values set in the process environment (the shell, Docker `-e`,
    Kubernetes `env`, Compose) were read before and still win over `.env`.
  - **Before upgrading,** check `.env` (the working directory's and
    `~/.qwed/.env`) for any of the settings above that the process
    environment does not set: the server now uses them. A `DATABASE_URL`
    there is now the database the server opens, where before it used
    `sqlite:///./qwed.db`; `QWED_AUTH_TRUSTED_PROXIES` there now decides
    which proxies' `X-Forwarded-For` the server trusts for the client
    address; and a maths setting there that the server cannot use now
    stops the start.
  - `.env.example`, `deploy/.env.example` and
    `deploy/kubernetes/configmap.yaml` list the five maths settings with
    their ranges, and `deploy/docker-compose.yml` passes them to the
    server by name, so one that is not set stays unset and keeps its
    default.

## [9.0.0] - 2026-11-06

A major release. It fixes eleven private advisories: CodeVerifier admitted
code that loads a module by name, runs a string through a standard-library
module or through typing, or hides behind a source encoding; the maths
parser and `verify_math` accepted wrong claims; SQL tautologies written with
other operators, and number literals in logic proofs, gave wrong verdicts;
`/verify/math` ran with no time limit; the GitHub Action's `scan-code` mode
missed imported and aliased calls; and sign-up printed the new user's
password hash. QWED also stops naming models of its own: each provider runs
the model you configure, and `QWEDLocal`, `verify()` and the LangChain
`QWEDTool` need `model=`. The CSV exports change their columns, and the Go
module path ends in `/v9`. Read "Upgrading to 9.0.0" below before upgrading.
The soundness eval has 142 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

Eleven advisories, published on the repository Security tab. They affect all
versions up to 8.0.0; upgrading is recommended. Each has regression tests in
`tests/`. The CodeVerifier, maths, SQL and logic fixes are also reproduced
in the soundness eval (`evals/`); the Action, the maths time limit and the
sign-up fix are paths the eval runner does not exercise.

- **CodeVerifier refuses modules taken by name from the import system**
  ([GHSA-qrp4-p44j-m484](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-qrp4-p44j-m484),
  high). Code that took a module by its name as a string
  (`__loader__.load_module(...)`, `importlib.util.module_from_spec`, the
  importlib bootstrap, `pkgutil.resolve_name`, `pydoc.locate`, or
  `sys.modules` read other than by subscript, such as
  `sys.modules.get(...)`) and called on it was `VERIFIED · ADMIT`. These
  names are now refused wherever they appear, and any read of `sys.modules`
  is refused.
- **CodeVerifier refuses eleven more modules that run strings as code, and
  more file readers**
  ([GHSA-jrxf-9jh4-86w7](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-jrxf-9jh4-86w7),
  high). `timeit`, `cProfile`, `profile`, `pdb`, `bdb`, `code`, `codeop`,
  `trace`, `doctest`, `logging.config` and `idlelib` run a string as code,
  and importing one is now refused (`logging.config` also when read as an
  attribute). `tarfile`, `zipfile`, `gzip`/`bz2`/`lzma` file opens,
  `codecs.open`, `linecache`, `fileinput`, directory listing, `glob`,
  `tempfile`, `sqlite3`, `shelve`, `dbm`, `pkgutil.get_data` and
  `importlib.resources` join the file-access table.
- **CodeVerifier refuses code hidden in strings that typing evaluates**
  ([GHSA-p75q-7rg5-ff46](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-p75q-7rg5-ff46),
  high). A string annotation on a `singledispatch` handler, or a string in
  `List["…"]` run through its `ForwardRef`, was never examined, so the code
  in it was admitted. Strings typing may compile are now parsed and refused
  when they hold a call, lambda, comprehension or assignment expression.
  This covers the functional `NamedTuple`, `TypedDict` and
  `dataclasses.make_dataclass` field types and import aliases of the typing
  calls. `__forward_code__`, `__forward_arg__`, `__annotations__` and Python
  3.14's `__annotate__` are dangerous attributes.
- **CodeVerifier refuses a source encoding other than UTF-8**
  ([GHSA-pr6c-cqg8-6w5r](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-pr6c-cqg8-6w5r),
  high). Under a `utf-7` or `unicode_escape` coding declaration, what was
  checked as a comment decodes to statements when the code runs from a file,
  an import or bytes, so hidden code was `VERIFIED · ADMIT`. A declaration
  whose codec is not UTF-8 is now refused.
- **The Action's scan-code mode resolves from-imports, aliases, importlib
  and getattr**
  ([GHSA-hg73-j3qv-w4vh](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-hg73-j3qv-w4vh),
  medium). It matched calls by name as written, so `from os import system;
  system(...)` and similar forms passed with a green badge. It now also runs
  CodeVerifier on each file and takes its code- and process-execution
  findings, and checks `getattr`, `setattr` and `delattr` with a constant
  name as that attribute. A computed name cannot be checked and is reported
  as a warning (new `warnings_count` output) that does not fail the scan. A
  Python file whose coding declaration is not UTF-8 is refused, so its scan
  is not admitted. A pass means no known dangerous pattern was found, not
  that the code is safe.
- **The math parser refuses unknown functions and gives `n` no hidden
  domain**
  ([GHSA-5h3v-3463-78hf](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-5h3v-3463-78hf),
  medium). Unknown names were split into products of letters (`sinc(0)` read
  as 0), and `n` was a positive integer, so `/verify/math` returned
  `VERIFIED · ADMIT` for `sinc(0) = 0` and `Abs(n) = n`. A name of two or
  more letters in call position must now be a supported function, a
  multi-letter name is one symbol, and `n` is a plain variable. A single
  letter before a bracket is still a product, as before: `x(x+1)` is
  `x*(x+1)` and `f(0)` is `f*0`, not a call. **Upgrade note:** write `*`
  between names you mean to multiply. `xy` is now one name, so `xy` and `yx`
  are different symbols; `2x`, `x(x+1)` and `sin x` read as before.
- **/verify/math and batch math run in worker processes with a time limit**
  ([GHSA-qgjc-92m3-fcr6](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-qgjc-92m3-fcr6),
  medium). SymPy ran on the event loop or in a thread with no limit, so
  input the cost gates accepted could run for minutes. A job past
  `QWED_MATH_TIMEOUT_SECONDS` (default 10) is now `UNVERIFIABLE`
  (`math.timeout`) and its worker process is killed; a full pool refuses at
  once (`math.capacity`); on Linux each worker has a memory limit; batch
  math items share a per-job budget (`QWED_BATCH_MATH_BUDGET_SECONDS`). The
  unevaluated cost gate parses with the parser's restricted namespace.
- **verify_math no longer accepts wrong small values or wrong 7th digits**
  ([GHSA-8hp7-jqjc-hrhf](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-8hp7-jqjc-hrhf),
  medium). The computed value was rounded to 6 decimals and compared with an
  absolute 1e-6, so `1/1000000000 = 0` was `VERIFIED`. The comparison is now
  unrounded. With no tolerance, a claim must match to 9 significant digits,
  or be correctly rounded when it has at least 6, and lie within 1e-6.
  `tolerance=0` is exact, and a caller's tolerance can no longer exceed the
  value itself. The result's new `match` field says how a claim matched
  (`exact`, `caller_tolerance`, `default_bound` or `rounded_claim`) and the
  bound used.
- **SQL tautologies written with IN, IS, LIKE, BETWEEN and other operators
  are refused**
  ([GHSA-jvhg-jw63-gr5g](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-jvhg-jw63-gr5g),
  medium). The constant folder from GHSA-6cpx now covers every column-free
  operator in the advisory, short-circuits AND and OR on constant operands,
  and treats a column compared with itself as always true. A filter
  predicate that reads no data and still cannot be evaluated is not admitted
  (`sql_verifier.unevaluated_predicate`).
- **Logic verification keeps numbers exact**
  ([GHSA-w73j-4jjq-q53j](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-w73j-4jjq-q53j),
  medium). Python computed number-only sub-expressions (`1/3`, `0.1 + 0.2`,
  `7/2`) as floats before Z3 saw them, so `prove_theorem` proved false
  statements. Decimal literals are now exact, a division of two numbers is
  exact or refused next to Int variables, Int and Real terms are never
  divided into each other, and the DSL divides integer literals as Ints.
- **Sign-up no longer prints the new user's password hash**
  ([GHSA-mr5j-gm4f-6c27](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-mr5j-gm4f-6c27),
  low). Debug prints in `POST /auth/signup` wrote the `User` object,
  password hash included, and the email to standard output. They are
  removed; a failed insert logs the error type only. Hashes that may have
  been collected from earlier logs should be treated as exposed.

### Upgrading to 9.0.0

These changes can break existing callers. Each is described in full in its
entry, above or below.

- **Model settings.** Set the model variable of the provider you use:
  `OPENAI_MODEL`, `AZURE_OPENAI_DEPLOYMENT`, `ANTHROPIC_MODEL`,
  `CLAUDE_OPUS_DEPLOYMENT`, `GEMINI_MODEL`, `OLLAMA_MODEL` or
  `CUSTOM_MODEL`. Nothing falls back to a model QWED picks. With none set,
  `qwed verify` and `qwed interactive` stop at once with an error naming the
  variable, unless you pass `--model`. With an explicit `--base-url`, `qwed
  verify` reads no model variable, even `CUSTOM_MODEL`, and needs `--model`.
  Commands such as `qwed test` need no model. The server starts, since it
  builds a provider on first use. Logic, statistics and fact requests that
  need the provider then fail with that error; the natural-language routes
  answer `UNVERIFIABLE` without the message. On the server,
  `ANTHROPIC_DEPLOYMENT` still wins over `ANTHROPIC_MODEL` when it is set:
  change or unset it to run another model. The CLI reads only
  `ANTHROPIC_MODEL` or `--model`. `ACTIVE_PROVIDER`, and the provider a
  request names, must be one QWED knows: `openai`, `openai_direct`,
  `openai_compat`, `azure_openai`, `anthropic`, `claude_opus`, `gemini`,
  `ollama` or `auto`.
- **Python SDK.** `QWEDLocal`, `verify()` and the LangChain `QWEDTool` need
  `model=` and raise `ValueError` without it. If `qwed verify` ran the saved
  provider with the key in `QWED_API_KEY`, set that provider's key variable
  or pass `--api-key`.
- **CSV exports.** `GET /admin/compliance/export/csv` and `GET
  /audit/export` write a new, shared set of columns and at most the newest
  1,000 rows (`X-Export-Truncated: true` when more matched). A client that
  read the old columns by position or name must update.
- **Maths input.** Write `*` between names you mean to multiply: `xy` is now
  one name. A name of two or more letters in call position must be a
  supported function; a single letter there is still a product (`f(0)` is
  `f*0`). `n` is a plain variable. With no tolerance, `verify_math` needs a
  claim to match to 9 significant digits, or to be correctly rounded with at
  least 6, within 1e-6. `VerificationEngine.verify_math`'s `tolerance`
  defaults to `None`.
- **Maths limits.** `/verify/math` and batch maths run in worker processes,
  set by `QWED_MATH_WORKERS` (default 2), `QWED_MATH_TIMEOUT_SECONDS` (10),
  `QWED_MATH_MAX_WAITING` (32), `QWED_MATH_WORKER_MEMORY_MB` (2048, Linux
  only; 0 turns it off) and `QWED_BATCH_MATH_BUDGET_SECONDS` (120). A job
  past its limit is `UNVERIFIABLE` (`math.timeout`), and a request that
  finds the pool full is `BLOCKED` (`math.capacity`) at once. Size these for
  your load. A value these settings cannot use (not a number, `inf` or
  `nan`, below its minimum, a fraction for a count, or a time limit over
  3600 seconds) stops the server at start with an error naming the setting;
  nothing is put in its place. A `QWED_BATCH_MATH_BUDGET_SECONDS` of 0
  leaves batch maths no budget, so its items are not run.
- **Code verification.** CodeVerifier refuses more code: the modules, names
  and attributes in the advisories above, and a coding declaration other
  than UTF-8. Code that used them is no longer admitted.
- **GitHub Action.** `scan-code` also reports CodeVerifier's code- and
  process-execution findings, refuses a Python file whose coding declaration
  is not UTF-8, and reports attribute access by a computed name as a warning
  (new `warnings_count` output) that does not fail the scan.
- **Audit log.** Each row's `latency_ms` is now covered by its entry hash,
  so an 8.x process cannot verify rows that 9.0.0 writes: upgrade every
  server process together. An existing database gets the column at startup.
  Natural-language rows are stored with the domain `NATURAL_LANGUAGE`, not
  `MATH`; rows already written keep `MATH`. The audit row of a signed
  Verification Context document stores the document as returned, with any
  personal data in it; its `query` column is still redacted.
- **Route results.** A batch maths item proven false is `VERIFIED` with
  `is_valid` false and admission `BLOCKED`, as on `/verify/math`; it was
  `UNVERIFIABLE`. Input the maths parser refuses is `BLOCKED` with
  `math.parse_error`, not `api.math.execution_error`, on the route and as a
  batch item, and Python that does not parse is `BLOCKED` with
  `code_verifier.parse_error`. `/auth/me` answers 403 for an inactive user
  or organisation or an unknown role, and sign-in refuses a user of an
  inactive organisation. A password over 72 bytes is 400 at sign-up and 401
  at sign-in, not 500.
- **Dependencies.** `qwed` now requires `z3-solver==5.3.2.0` (it required
  5.1.0.0), so an environment that pins another z3 version must move with
  it. The server image moves to sqlglot 30.25.0, anthropic 2.3.0, FastAPI
  0.162.0, openai 3.41.0 and python-dateutil 3.0.0.
- **Go module path.** The module is
  `github.com/QWED-AI/qwed-verification/sdk-go/v9`. Update imports and run
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v9@v9.0.0`. The Go,
  TypeScript and Rust SDKs have no API changes in this release.

### Other changes since 8.0.0

#### Added

- **Key rotation and the threat summary accept a signed-in session (#505,
  #506).** `POST /admin/keys/rotate` and
  `GET /admin/security/threats/{org_id}` took an `x-api-key` only, so a
  dashboard that signs in with a session could not offer either.
  - Both also accept `Authorization: Bearer <jwt>`, with the same session
    checks as the compliance routes (#485): an active user in an active
    organisation, with an allowed role. `x-api-key` works as before and is
    used when both are sent; with neither, the request is 401.
  - The rules are unchanged. The threat summary is for an owner or admin of
    their own organisation. A member, admin or owner may rotate their own
    key; an owner or admin may rotate another user's key in their
    organisation, never one owned by a higher-privileged user; a revoked key
    or one in another organisation is 404. A viewer cannot rotate.
  - Agent token reissue (`POST /agents/{agent_id}/token/reissue`) still
    takes an API key only.
- **The API key list returns expiry, the rotation flag and the owner
  (#504).** `ApiKey` stores all three, but `GET /auth/api-keys` returned
  none, so a client could not show that a key expires, must be rotated, or
  belongs to someone else.
  - Each item adds `expires_at` (null when the key does not expire),
    `rotation_required`, and `owner`: the owning user's `id` and `email`, or
    null for a key with no user. A key whose user is not in the key's
    organisation also has a null owner, so no other organisation's user is
    shown.
  - Who sees which keys is unchanged (#478): owners and admins see every key
    in their organisation, members and viewers only their own. The owners
    are read in one query, not one per key.
  - `expires_at`, `created_at` and `last_used_at` always carry their UTC
    offset. SQLite, and SQLModel before 0.0.28, read stored times back
    without one, so a client would have read them as local time.
- **Sign-up, sign-in and `/auth/me` return the organisation's name (#518).**
  The user object adds `org_name`, the organisation's display name (null if
  it cannot be read), beside `org_id`, so a client can show the name and not
  "Organisation 1".
  - `/auth/me` now applies the same checks as the other user-session routes
    (#478): an inactive user or organisation, or an unknown role, is 403. It
    answered any valid token before.
  - Sign-in refuses a user of an inactive organisation (403, "Organization
    is not active"), as it already refused an inactive user. It issued a
    token that every user-session route then refused.
- **List the users of an organisation (#507).** No route listed them:
  `/auth/me` returns the signed-in user and the security activity summary
  only a count, so a client could name a user only by id.
  - New `GET /auth/users` returns each user of the caller's organisation,
    oldest first: `id`, `email`, `role`, `is_active` and `created_at` (with
    its UTC offset). Inactive users are listed with `is_active` false. No
    password hash or permission data is returned.
  - Owners and admins only, with an API key or a signed-in session (the
    same checks as the compliance routes, #485); members and viewers are
    403. No other organisation's user is ever returned. Inviting users and
    changing roles are not part of this.
- **List an organisation's agents, and read an agent's activity as an
  owner (#527).** No route listed the agents, and
  `GET /agents/{agent_id}/activity` took only the agent's own token, so an
  owner could read neither.
  - New `GET /agents` returns each agent of the caller's organisation,
    oldest first: `id`, `name`, `type`, `status` (suspended and deactivated
    agents included) and `created_at` and `last_active` (with their UTC
    offset). It never returns the agent token or its digest. Owners and
    admins only, with an API key or a signed-in session; members and
    viewers are 403.
  - `GET /agents/{agent_id}/activity` also accepts an owner's or admin's
    API key or session, for an agent of their organisation; another
    organisation's agent, or one that does not exist, is 404. When
    `x-agent-token` is sent, it alone decides access, as before: a wrong
    token is 401 even beside an owner's session.
  - The activity route's `limit` is now 1 to 200 (default 20; it was
    unbounded), activity comes newest first with an id tie-break, and its
    timestamps carry their UTC offset. An agent id too large for the
    database is 404 on the owner path, not a server error, and the route's
    database work runs in a worker thread, off the event loop.
  - The activity route moves from `api/main.py` to
    `api/agent_admin_routes.py`.
- **`qwed init` can create an owner who can sign in (#524).** It signed up
  with a generated email and password that it never showed or saved, so
  nobody could sign in to the organisation it created, and its records could
  not be read in qwed-dashboard.
  - New `--owner-email` (or `QWED_OWNER_EMAIL`, read only when the flag is
    not given) names the owner. The password is asked for with hidden input
    and a confirmation; it is never a flag, so it stays out of shell
    history, and init neither prints nor saves it. Without the flag,
    interactive init asks for the email too.
  - With `--non-interactive`, the password comes from `QWED_OWNER_PASSWORD`;
    an owner email without it stops init before the server starts, and the
    local server init starts does not inherit it. Without an owner email,
    init creates the generated owner as before and warns that nobody can
    sign in to the organisation, and that running init again creates a new
    organisation rather than recovering it.
  - The email is checked for a basic `name@domain.tld` shape with one `@`
    (the server checks it fully), and the password must be 1 to 72 bytes,
    the most bcrypt reads. An email that is already registered fails the
    signup, now with how to go on: sign in with it and create a key there,
    or use another email.
  - The owner handling is in the new `qwed_sdk/init_owner.py`, which keeps
    `cli.py` under the security scan's 100,000-character file limit.

#### Changed

- **QWED names no model: each provider runs the model you configure
  (#574).** Runtime code fell back to models of its own when none was set,
  such as `gpt-4o-mini`, `gpt-3.5-turbo`, `llama3`, `gemini-1.5-pro`,
  `claude-sonnet-4-5` and `claude-sonnet-4-20250514`, and those names went
  stale as providers retired models. `qwed verify --provider anthropic`
  with no `--model` sent `gpt-3.5-turbo` to Anthropic, and the reasoning
  trace called `claude-3-haiku-20240307` through the provider's client,
  whatever model was configured.
  - Each provider takes its model from the argument you pass or from its
    variable, and raises when neither is set, naming the variable:
    `OPENAI_MODEL`, `AZURE_OPENAI_DEPLOYMENT`, `ANTHROPIC_MODEL`,
    `CLAUDE_OPUS_DEPLOYMENT`, `GEMINI_MODEL`, `OLLAMA_MODEL` or
    `CUSTOM_MODEL`. The value is sent unchanged, so any model or deployment
    ID the provider serves works, and nothing falls back to another model.
    `auto` raises the same error when neither Azure OpenAI nor Anthropic can
    run and either has no model, naming the variable of each side with none;
    it raised a generic `RuntimeError`.
  - The Anthropic provider reads `ANTHROPIC_MODEL`, the variable `qwed init`
    and `.env.example` set; it read only `ANTHROPIC_DEPLOYMENT` before,
    which still wins when set.
  - `QWEDLocal`, `verify()` and the LangChain `QWEDTool` need `model=`.
    `verify(query, provider=..., model=...)` uses the provider you name; it
    always tried Ollama before. `QWEDTool` refuses a missing or blank model
    when it is built, not when an agent first runs it.
  - `qwed verify` and `qwed interactive` take `--model`, else the selected
    provider's variable (`OLLAMA_MODEL`, `CUSTOM_MODEL`, `OPENAI_MODEL`,
    `ANTHROPIC_MODEL` or `GEMINI_MODEL`), and stop with a message naming it
    when neither is set. A blank `--model` counts as unset. `qwed init` asks
    for the model without suggesting one; with `--non-interactive`, pass
    `--model` or set the variable.
  - Without `--provider`, `qwed interactive` runs the provider `qwed init`
    saved (`ACTIVE_PROVIDER`), with its endpoint and key, as `qwed verify`
    does. It always ran Ollama at its default address before. An
    `ACTIVE_PROVIDER` that only the server runs (`azure_openai` or `auto`,
    say) stops `qwed verify` and `qwed interactive` with a message naming
    it, where they asked for `--model` and then failed to start a client.
    Both read `ACTIVE_PROVIDER` as the server does: in any case, with `-`,
    `_` or a space, and with `openai_direct` run as `openai`.
  - The saved provider gets a key only from `--api-key` given on the command
    line or from its own variable (`CUSTOM_API_KEY`, `OPENAI_API_KEY`,
    `ANTHROPIC_API_KEY`, or for Gemini `GOOGLE_API_KEY`, else
    `GEMINI_API_KEY`, as the server reads them). `QWED_API_KEY`, which
    `--api-key` also reads, may be the QWED server's key: it went to the
    saved provider's endpoint before, over its own key. A saved `anthropic`
    with `ANTHROPIC_ENDPOINT` set now stops: the CLI calls the Anthropic API
    directly, and sent the key and the prompt there instead of to that
    endpoint. `--provider` with `QWED_API_KEY` works as before.
  - `qwed verify` loads the `.env` files `qwed init` writes without loading
    the server's settings, as `qwed interactive` does. It stopped with a
    traceback when the server's `API_KEY_SECRET` was unset, though it calls
    the model provider directly and uses no server secret.
  - `ReasoningVerifier()` uses the provider `ACTIVE_PROVIDER` selects
    (Ollama when it is unset, as the server reads it), not always
    Anthropic, and loads every provider the server can; `openai` named a
    module that does not exist. A provider with no model, or a name QWED does
    not know, makes the result BLOCKED with the setting to fix
    (`reasoning_verifier.provider_config_error`);
    one that cannot be built for another reason is no provider: the reason
    is logged and the result says `reasoning_verifier.no_provider`. The
    reasoning trace comes only from a provider's own `complete()` call,
    which no built-in provider has, so it is unavailable for them (#587). The
    verifier never returns VERIFIED, before and after.
  - The server sends each request to the provider the request names, else
    to the one `ACTIVE_PROVIDER` selects. A query with `write`, `compose`,
    `essay`, `creative` or `story` in it went to Anthropic, whatever was
    configured. A request that names a provider QWED does not know is
    refused, with `unknown` as its provider; before, the configured provider
    ran it.
  - An `ACTIVE_PROVIDER` that names no provider QWED knows stops the request
    with an error naming `ACTIVE_PROVIDER`; before, it switched to `auto`
    (Azure OpenAI, then Anthropic). A blank one counts as unset, as a blank
    model does. Logic and statistics verification return this error, and
    the one naming a missing model variable, and log it; they gave only a
    generic translation failure. Other provider errors still do.
  - `/verify/fact` with a `provider` its advisory fallback cannot run (one
    QWED does not know, or one with no model) is BLOCKED with that error,
    and keeps the deterministic verdict and evidence; before, the fallback
    dropped the advisory without saying why. Other advisory failures still
    leave the deterministic result.
  - `DSLLogicVerifier.verify_from_natural_language()` and `translate_to_dsl()`
    with no `provider` use the configured one; they used Azure OpenAI.
  - A provider YAML's `default_model` is still used; one without it gets no
    model in its place.
  - To upgrade, set the model variable for the provider you use; code that
    builds `QWEDLocal`, calls `verify()` or builds the LangChain `QWEDTool`
    passes `model=`, and gets a `ValueError` without it. Check
    that `ACTIVE_PROVIDER` is one of `openai`, `openai_direct`,
    `openai_compat`, `azure_openai`, `anthropic`, `claude_opus`, `gemini`,
    `ollama` or `auto`. If `qwed verify` ran the saved provider with the key
    in `QWED_API_KEY`, set that provider's key variable or pass `--api-key`.
    A request that names a provider must name one of these. Settings that
    already name a model work as before.

- **The CSV exports carry the stored verdict and admission, and take a
  period (#508).** `GET /admin/compliance/export/csv` was fixed to the last
  30 days, cut the query to 100 characters and the signature to 16, and had
  no verdict, admission or result. `GET /audit/export` wrote `is_verified`
  as "verified" or "blocked" under `Status`, with no admission or caller.
  - Both now write the same columns: `ID`, `Timestamp`, `User ID`,
    `API Key ID`, `Verifier Version`, `Domain`, `Query`, `Verdict`,
    `Admission`, `Is Verified (legacy)`, `Result`, `Entry Hash`,
    `HMAC Signature` and `Chain Status`. `Verdict` is the stored verdict
    and `Admission` the stored admission, as `/audit/logs` returns them; a
    value that was not recorded is an empty cell. Nothing is cut. A client
    that read the old columns by position or name must update.
  - A cell that starts with `=`, `+`, `-`, `@`, a tab, a carriage return
    or a line feed gets a leading apostrophe, so a spreadsheet does not run
    it as a formula. The query and the result are caller-controlled.
  - Both take `start` and `end` (a time without a zone is UTC; `start`
    after `end` is 400), newest first. The compliance export keeps its
    default of the 30 days before `end`, which defaults to now, and checks
    the period after those defaults, so a future `start` with no `end` is
    400.
  - Both export at most the newest 1,000 rows (one shared cap), since the
    query and result are now written in full, and set
    `X-Export-Truncated: true` when more matched. The compliance export had
    no cap before. CORS exposes `X-Export-Truncated`, so a browser client
    on another allowed origin can read it.
  - `/admin/compliance/export/csv` moves from `api/main.py` to
    `api/compliance_routes.py`; its path, its checks and its
    `organization_id` parameter are unchanged.

- **Dependencies (#565).** `pyproject.toml` pins `z3-solver==5.3.2.0`, up
  from 5.1.0.0, and the build backend `hatchling==1.33.0`. The server
  image's `requirements-server.txt` moves to sqlglot 30.25.0 (from 30.23.0
  in 8.0.0), anthropic 2.3.0 (from 1.15.0), FastAPI 0.162.0 (from 0.151.0),
  openai 3.41.0 (from 3.35.1), python-dateutil 3.0.0 (from 2.9.0.post0) and
  certifi 2026.10.23 (from 2026.10.19), among other updates. SymPy stays at
  1.14.0.

#### Fixed

- **The Anthropic and Claude Opus providers work with anthropic 1.0 and
  later (#572).** Each `messages.create` call passed `temperature=0.0`,
  which the SDK has not accepted since 1.0, so every call raised
  `TypeError` before a request was sent. The server image has pinned
  anthropic 1.15.0 since #474 and 2.3.0 since #565, so every Claude
  translation there was refused, and `verify_image` returned its ERROR
  verdict.
  - The calls now leave `temperature` out and sample with the defaults.
    API version `2026-10-21`, which the 2.x SDK sends, refuses
    `temperature`, `top_p` and `top_k`, and no other setting replaces a
    lower `temperature`. Sampling can now vary the model's translations,
    and the verdicts that `verify_fact` and `verify_image` return, which
    are model output. QWED's fact and image verifiers record those only as
    advisory checks, never as a VERIFIED verdict.

- **AgentStateGuard gives one verdict on a JSON number, whichever decimal
  module Python has (#570).** The guard relied on `parse_float=Decimal` to
  refuse a number it cannot hold, and the C and pure-Python decimal modules
  refuse different numbers. A Python built without `_decimal` accepted
  `1e9999999999999999999999`, so a `number` field holding it was VERIFIED
  where the C module gives QWED-AGENT-STATE-102. From 3.15 configure no
  longer falls back to the bundled libmpdec, and setup-python's 3.15.1 for
  Ubuntu is built without it. The server image builds `_decimal`.
  - The guard now checks the number's text first: an exponent outside the
    C module's range, or more digits than `sys.get_int_max_str_digits()`
    (4300 by default), is QWED-AGENT-STATE-102 with either module.
  - With the C module the only change is the digit rule: a decimal with
    more than 4300 digits is now refused, as a JSON integer with more than
    4300 digits already was.

- **Statistics verification and `verify_python_deep` work on Python 3.14
  and later (#568).** Python 3.14 removed `ast.Num` and `ast.Str`. The
  server image has run 3.14 since #356, and `requires-python` allows it.
  - `core/stats_verifier.py` named both in a class body, so the module
    could not be imported: every `/verify/stats` request that passed the
    upload checks was BLOCKED, and importing `StatsVerifier` raised.
  - `CodeVerifier.verify_python_deep` blocked any code with a sink argument
    that was neither a name nor a constant, such as
    `os.system(request.args)`: the taint analyzer named `ast.Str` while
    describing it.
  - Both failed closed, so nothing was admitted on the error. Both now rely
    on `ast.Constant`, which every literal has parsed to since Python 3.8,
    so 3.10 to 3.13 behave as before. `qwed_sdk/qwed_local.py` named them
    too, behind `hasattr` checks that never ran on a supported Python, since
    each function tested `ast.Constant` first; those checks are gone.
  - A new CI job runs the tests on the Python that the Dockerfile's `FROM`
    line names, so a base-image bump is tested on the Python it moves to.
    The `test` job stays on 3.11, where both names still exist.
  - From Python 3.14 the JSON parser is bounded by the C stack, not the
    recursion limit, so whether a file nested 100,000 deep parses depends
    on the platform. Where it parses (Linux), `qwed context validate` and
    `resolve` still refuse it, with `validation_failed`, `resolved: false`
    or `attestation_invalid` in place of `invalid_document_file` or
    `attestation_keys_unavailable`. The CLI tests now raise the
    `RecursionError` themselves, and check the real file on any platform.

- **The audit log stores and returns real latency (#528).** `/audit/logs`
  returned `latency_ms` as a fixed 0 for every row, and nothing stored it,
  so a client could not tell a real 0 from "not measured".
  - `RequestTimingMiddleware` (`core/request_caller.py`) records when each
    HTTP request starts. The audit logger stores the whole milliseconds from
    then to the row's append, measured before it waits for the append lock,
    as the new nullable `VerificationLog.latency_ms`. Every writer gets it:
    the `/verify/*` routes, batch items (each from the batch request's
    start), agent verification and the Verification Context routes.
  - `/audit/logs` and `/audit/logs/{log_id}` return the stored value, and
    both CSV exports have a `Latency (ms)` column. It is null (an empty
    cell) on rows written before this change and on rows written outside a
    request.
  - `latency_ms` is covered by the entry hash. Rows hashed before it was
    covered still verify while it is null; setting it on such a row, or
    changing or clearing it on a newer row, fails verification. As with
    #484 and #307, an older release cannot verify a row hashed this way:
    upgrade every process together.
  - An existing database gets the column at startup (`add_missing_columns`).

- **Natural-language audit rows are stored with their own domain (#520).**
  `/verify/natural_language`, `/agents/{agent_id}/verify` and the
  natural-language items of `/verify/batch` wrote `domain` "MATH", while
  their response and attestation say `natural_language`, so the audit log
  and its exports grouped them with `/verify/math`. They now write
  "NATURAL_LANGUAGE" (`engine_used` on `/audit/logs`, `Domain` in the CSV
  exports). `/verify/math` and batch maths items still write "MATH". Rows
  already written keep "MATH": the domain is part of each signed, chained
  entry, so it is not rewritten.
- **The threat summary no longer fails with the pinned SQLModel (#506).**
  `ThreatDetector` used naive `datetime.utcnow()` times, and SQLModel 0.0.48
  (pinned in `requirements-server.txt`) refuses a naive datetime in a query,
  so `GET /admin/security/threats/{org_id}` raised on every call. Its times
  are now aware UTC, so `generated_at` and the event analysis `timestamp`
  end in `+00:00`.
- **Signup and signin no longer fail with a 500 for a long password (#548).**
  bcrypt reads at most 72 bytes of a password, and bcrypt 5 (pinned in
  `requirements-server.txt`) raises for more, so `/auth/signup` and
  `/auth/signin` returned 500 for a password over 72 bytes in UTF-8.
  - `/auth/signup` refuses it with 400 "Password must be at most 72 bytes",
    before it looks up the email, so the answer is the same whether or not
    the email is registered. Nothing is written.
  - `/auth/signin` answers 401 "Invalid email or password", for a registered
    email and an unknown one alike. `verify_password` returns false for such
    a password without calling bcrypt.
  - An account whose password was set over 72 bytes with bcrypt 4, which
    used only the first 72 bytes, cannot sign in with that password. It
    could not under bcrypt 5 either.
- **The audit row of a signed Verification Context document verifies (#532).**
  `/verification-context/from-diagnostic` signs the document it returns, but
  its audit row stored a copy with personal data (emails, phone numbers,
  SSNs, IP addresses) redacted in every string after signing. That copy no
  longer matched its attestation, so a consumer reading it back from
  `/audit/logs` (such as qwed-dashboard) could not verify it.
  - The row now stores the document exactly as returned, as the `/verify`
    routes store their results. Its signature verifies, and
    `/verification-context/validate` accepts it.
  - The row's `query` column is still redacted.
  - The stored document keeps any personal data the caller put in the query
    or the diagnostic. The stored result had been redacted since 7.1.0;
    documents are signed since 8.0.0, which is when the two stopped
    agreeing.
  - Rows written before this change keep their redacted copy and still do
    not verify against their attestation.
- **The whole-chain check no longer calls itself a check "in the period"
  (#521).** `GET /admin/compliance/verify-trail` with no `start` or `end`
  checks every entry of the organisation, but its `scope` said "audit entries
  recorded in the period". With neither bound, `scope` now reads "Signature
  and hash-chain check of every audit entry recorded for the organisation".
  With a `start`, an `end` or both, it still names the period. Both keep "It
  does not show that every request was recorded." The activity summary
  always has a period, so its `audit_trail` keeps the period wording. Only
  the text changed: the status, counts and `proof_ref` are as before.
- **A startup hook can be allowed by the digest of its contents (#491).** In
  a Python 3.11 venv, setuptools' `distutils-precedence.pth` (which uses
  `__import__(`) and coverage's `a1_coverage.pth` (which uses `exec(`) stopped
  the server at startup. Allowing them by name did not help, because an
  allowed name is still scanned for those patterns, so the only way through
  was `QWED_SKIP_ENV_INTEGRITY_CHECK=true`.
  - `QWED_ALLOWED_STARTUP_PTH_FILES` now also takes `NAME.pth:sha256:<64 hex>`.
    Such a file is allowed only while its exact contents hash to that digest,
    and is then not pattern-scanned, since any change to it changes the
    digest. A pin overrides an allowed name of the same file.
  - A pinned file whose contents differ fails the check, counted as
    `digest_mismatch` in the guard's `counts`. A pin that is not
    `NAME.pth:sha256:<64 hex>` stops startup with a ValueError instead of
    being read as a name.
  - A plain name works as before, and the suspicious patterns are unchanged.
    No digests are built in: these files change between setuptools and
    coverage versions. The README shows how to take a file's digest.
  - In the SDK, `StartupHookGuard` takes `pinned_pth_digests`, and
    `parse_startup_hook_allowlist` parses the variable's value.
- **SQLVerifier no longer blocks every query with a parenthesised subquery
  (#529).** `_calculate_subquery_depth` called itself on the same Subquery
  node until Python raised RecursionError, so `verify_sql` returned BLOCKED
  `sql_verifier.execution_error` for any `IN (SELECT ...)`, scalar subquery
  or subquery in `FROM`. That reached `/verify/sql`, SQL items of
  `/verify/batch` and `QWEDClient.verify_sql`.
  - Such queries are now checked like any other. A valid one is VERIFIED,
    and nesting past `max_subquery_depth` (3) is BLOCKED
    `sql_verifier.complexity_limit_exceeded`. Before, the depth limit never
    ran for these queries.
  - `complexity.subquery_depth` is the number of SELECT, UPDATE, DELETE,
    INSERT or MERGE nodes the deepest SELECT is nested in, found in one pass
    over the tree, so a long `UNION ALL` chain is checked in linear time. A
    `UNION` of two plain SELECTs now reports 0; it reported 1 before, which
    counted the union as a level of nesting. A CTE counts as one level
    whether its statement is a SELECT or a UNION, and whatever its body
    (sqlglot 20.x keeps a `VALUES` body bare). The UPDATE or INSERT of a
    MERGE's `WHEN` action is part of the MERGE, so a plain MERGE reports 0.
    With `allow_destructive=True`,
    a subquery of an UPDATE or DELETE counts as a level, as do the SELECT of
    an `INSERT ... SELECT` and the UPDATE or DELETE of a writable CTE.
  - Two eval cases (`sql-019`, `sql-020`) prove a valid `IN (SELECT ...)`
    and a scalar subquery.
- **A `;` inside a string or comment no longer marks a query as stacked
  (#533).** SQLVerifier flagged `stacked_queries` (malicious, not admitted)
  for any `;` before the last character of the query, so
  `WHERE name = 'a;b'`, `/* ; */`, `$$a;b$$` and `...; -- note` were refused.
  - Statements are now counted from sqlglot's parse (`has_stacked_statements`),
    so a `;` inside a string literal, a dollar-quoted string or a comment is
    not a separator. Two real statements are still `stacked_queries`.
  - Where the database could split the text differently from sqlglot, every
    `;` before the end still counts, as before: a backslash anywhere (escape
    rules depend on server settings, such as MySQL's `NO_BACKSLASH_ESCAPES`),
    `--` not followed by ASCII whitespace (MySQL starts a comment only then;
    a Unicode space such as U+00A0 is not one), a `/*` inside a block
    comment, and a carriage return not followed by a line feed (PostgreSQL
    ends a line comment there, MySQL and SQLite do not, and sqlglot versions
    disagree). These are checked in the query as given as well as with MySQL
    executable comments expanded, since expanding `/*!50000 /* x */ ; ... */`
    ends the executable comment at the inner `*/`. A query that does not
    parse also counts every `;`.
  - A query with exactly one statement is analysed as that statement. With
    sqlglot 30, `parse_one` returned a `Block` for `SELECT ...; -- note`,
    which was blocked as not read-only.
  - Eval cases `sql-021` and `sql-022` prove a `;` in a string and in a
    dollar-quoted string; `sql-023` checks that a backslash-escaped quote
    followed by `; DROP TABLE` is never accepted.
- **A batch math item proven false is VERIFIED, as on `/verify/math`
  (#530).** `/verify/batch` math items decided on `simplify(left - right) != 0`
  and reported a claim proven false (`2+2=5`) as UNVERIFIABLE with no
  `proof_ref`. `/verify/math` reports it VERIFIED with `is_valid` false,
  a `proof_ref` and admission BLOCKED (#437).
  - Both now build the verdict on `left = right` with the same function,
    `core/math_identity.py`'s `math_identity_result`, so they cannot drift:
    VERIFIED when the difference is 0, VERIFIED with `is_valid` false when
    SymPy decides it is non-zero, UNVERIFIABLE when it cannot decide (or the
    difference only holds Float residue), and UNVERIFIABLE with
    `math.domain_restricted_identity` for an identity that holds only where
    both sides are defined.
  - A batch math item now carries the route's messages ("Identity is true",
    "Identity is false", ...) and fields (`left_side`, `right_side`,
    `simplified_difference`, `result`), and keeps its own `query`, `type`
    and `diff`. A proven-false item is signed, so it carries `attestation`.
    Admission is unchanged: BLOCKED.
  - `sdk-fixtures/batch.json` and the Rust, Go and TypeScript contract tests
    now expect the second item `VERIFIED · BLOCKED`.
  - A claim with a side that has an undefined part, which SymPy evaluates
    away (`log(0)**0 = 2` and `log(x - x)**0 = 2`: both sides become 1), is
    no longer disproven. On both routes it is UNVERIFIABLE with
    `math.undefined_part`, since there is no defined value to disprove.
    `/verify/math` gave it a signed disproof before. A part is undefined when
    it evaluates to `zoo` or `nan` (a symbol-free part also when it is not
    finite); implicit multiplication (`2x^2`) is read through SymPy's own
    grammar first. `x/x = 2`, which is false wherever `x/x` is defined, and
    `2x^2 = 5` are still disproven.
- **`/verify/math` reads `diff()` and refuses `d/dx` (#522).**
  `diff(x**2, x) == 2*x` came back BLOCKED as "Internal verification error",
  because the parser did not know `diff`. `d/dx(x^2) = 2x` came back VERIFIED
  as proven false, because `d` and `dx` were read as symbols.
  - The expression parser now evaluates `diff` and `Derivative`
    (`diff(x^2, x)`, `diff(x**3, x, 2)`). The total derivative order in one
    expression is at most 3, nested calls included, since each order
    multiplies what `simplify` then has to work through.
  - A derivative cannot appear in a power, `factorial` or `binomial`
    (`diff(x**2, x)**2` is refused). The cost bounds (#353) read it as
    symbolic, but it evaluates to a value first, so
    `2**(diff(10000*x, x)**9)` would have expanded `2**(10000**9)`. A
    reciprocal or a root (`2x/diff(x**2, x)`, `sqrt(diff(x**2, x))`) is
    allowed, as it expands nothing. `^` is read as SymPy reads it, so in
    `diff(x^3, x) - 3*x^2` the derivative is not taken to be inside a power.
  - `==` reads as `=`, so `diff(x**2, x) == 2*x` is VERIFIED.
  - The domain check (#429) reads each evaluated derivative as well as the
    text, since a derivative can be singular where the text it
    differentiates is not: `diff(sqrt(x), x)*2*sqrt(x) = 1` holds only for
    x other than 0, so it is UNVERIFIABLE with
    `math.domain_restricted_identity`, while
    `diff(sqrt(x), x) = 1/(2*sqrt(x))` is VERIFIED.
  - A non-zero numeric multiplier in a denominator no longer counts as part
    of its singular factor, so `2/(2*sqrt(x)) = 1/sqrt(x)` and
    `2*diff(sqrt(x), x) = 1/sqrt(x)` are VERIFIED, not UNVERIFIABLE.
  - Leibniz notation (`d/dx`, `dy/dx`, `d(x^2)/dx`, `dy/dtheta`,
    `dy/(2*dx)`, `d/d(x)(x^2)`, `d^2y/dx^2`) is refused instead of misread,
    with the message to write `diff(f, x)`. A name the parser knows
    (`delta`, `diff`, or a caller's own symbol) is never refused. Otherwise,
    wherever they stand (`/dx`, `/(-2*dfoo)`, `x*dx`):
    - a name starting with `d` that SymPy splits into letters, so reads as
      `d` times the rest: `dx`, `dV/dT` (read as `V/T`), `dtheta`, `d2y`.
      This includes `data` (read as `a**2*d*t`), since the claim decided
      would not be the one written; pass such a name in `extra_symbols` to
      use it as a symbol;
    - a name with `_`, which SymPy keeps whole, only when the rest is a
      variable used beside it (`dx_1` beside `x_1`), so `distance_m` is a
      symbol;
    - a lone `d` over a `d` name the parser does not know, the `d/dx`
      operator (`d/dx_1`); `d/delta` and `d/diff(...)` still parse;
    - a lone `d` that a denominator applies to a variable (`d(x)`, `d x`).
  - Input the parser refuses is BLOCKED with `math.parse_error` and
    "Expression could not be parsed", as SQL and schema parse errors are, not
    with `api.math.execution_error`. The parser's own text is not returned.
    A batch math item the parser refuses gets the same BLOCKED result; it
    was a failed item carrying the parser's error text.
- **The code verifier reads `exec`, `eval` and `compile` as names, not
  substrings (#534).** The Python line scan matched them anywhere in a line,
  so `cur.execute("SELECT ?", params)`, `model.evaluate(x, y)`,
  `re.compile(r"[0-9]+")` and `compile_report()` came back VERIFIED with
  `is_valid` false (`dangerous_function`). Parameterised SQL, the safe way to
  run a query, was refused.
  - `eval`, `exec`, `compile`, `__import__`, `getattr` and `setattr` are now
    matched on the AST: as a name, called or not (`f = eval`), whatever an
    import elsewhere binds to it, since imports are not read by scope or
    order; as a keyword or a name bound other than by assignment (a
    parameter, a `def` or class, `except ... as`, a match capture, a type
    parameter), since introspection reads it back as a string
    (`list(dict(exec=1))`, `inspect.signature`, `vars(C)`); a keyword, or a
    binding other than a `def` or an import, is refused for the names
    refused only in strings too (`dict(__getattribute__=1)`,
    `def train(evaluate=False)`), and so are a name, a def (a method
    included: `def evaluate(self, x)`, `def __setattr__`), and an import
    whose module path holds one (`import evaluate`, `import pkg.exec as x`),
    since the object carries that name (`f.__name__`, `dir()` and `vars()`
    on its class, `module.__name__`, `obj.__module__`), as at main. Only
    `def __getattr__` is admitted, wherever it is defined: classes and
    modules (PEP 562) define it to answer attribute reads, and `object` has
    none; as an attribute, since the object may be the `builtins` module
    reached another way, whether read as `m.exec`, by `from m import exec`
    or by a match pattern (`case object(exec=run)`); and in a string as a
    whole identifier (`vars(module)["exec"]`). Steps on strings (a slice or
    an index, a `%`-format, a `str` method that removes characters or
    changes case, also called as `str.lower(s)`, `str()` and `+`) are worked
    out deepest first from the literals they start from, chains included
    (`"xexecx"[1:][:-1]`, `"xexec".upper().lower()[1:]`, `"ex" + "ec"`), and
    each result is matched as whole identifiers, the tuple `partition`
    gives included. A `%`-format is worked out when the format and its
    arguments are literals (`"%c%c%c%c" % (101, 120, 101, 99)`,
    `"%.4s" % "execute"`), unless its widths, precisions or a mapping key
    used by many conversions could make it longer than 16,384 characters
    (`"%.999999999d" % 1`). Otherwise its conversions are read as CPython
    reads them, nested mapping keys included, in one pass, each both as a
    separator and as nothing (`"ex%sec" % sep`), and a precision cuts what
    it inserts, not the format's own text. `str.format`, `format_map`, the
    builtin `format()` and f-strings are read the same way
    (`"{:.4}".format("execute")`, `f"ex{''}ec"`). An index that is not a
    literal may be a slice object (`"xexec"[slice(1, None)]`), so it is
    read as a slice. A regex function (`sub`, `findall`, `search`, `match`
    and their variants, and the `regex` package's `subf`, `subfn` and
    `splititer`) on `re` or `regex`, however it is named, is a step that
    removes characters (`re.sub("q", "", "qexec")`), as is `split` on a
    regex module or imported from one, whose pattern is not the text it
    cuts on; helpers that remove nothing (`re.escape`)
    are not. Its pattern is matched like its other arguments, so
    `re.search("evaluation", text)` stays refused, as at main: the pattern
    can reach what the call gives (a group name, `.re.pattern`), and the AST
    cannot show that `re` is the module, since reflection on `sys` can give
    `import re` another one whose function does the cut itself
    (`operator.getitem` in place of `split`). `%` with a number on the left is
    arithmetic (`10 % n`); a number on the right is not, since `%c` and `%x`
    insert letters. A format's own text, its fields read as separators and
    as nothing, is matched anywhere by a later step
    (`("xex%sec" % sep)[1:]`).
  - A step that removes characters but cannot be worked out (arguments
    that are not literals, a method read without being called, which may be
    saved and called later (not one set or deleted: `obj.title = t`), a `translate`
    or a `replace` that could grow the text past 16,384 characters, a
    precision in a format whose arguments are not known, a value longer
    than 4,096 characters carried from an earlier step, a value from
    anywhere else) matches anywhere the
    value an earlier step worked out, or the literals that can reach it. A
    literal index, a case change, `str()`, `+`, and `strip`, `split`, `partition`
    and their variants cutting on whitespace or on a literal with no word
    characters, cannot leave a whole name the value did not already hold,
    so they never refuse on their own.
  - The literals that can reach a value are found by following each one,
    over-approximately, to every value it can become or be stored in: the
    expressions that hold it; names and attributes bound by assignment of
    any shape, augmented assignment, a loop, `with`, a match capture or a
    parameter default; parameters of the functions a call names or is given
    (`map(f, ...)`, `partial(f, ...)`), or, for a call whose function is
    not named (`ops["cut"](s)`, `make()(s)`), of every lambda and every
    function or method read as a value (`{"a": obj.cut}`); and what they
    return or yield;
    `__doc__` for a docstring; `except ... as` for what is raised; a class
    and its subclasses for what its dunder methods return; what a call can
    store into (the object a method is called on, another argument, an
    argument through a parameter, a name bound to the same object); and
    every name, for a store through a namespace (`globals()["s"] = ...`);
    and what an import binds after other code has run, or inside a
    function, or what a module looked up by name gives (`import_module`,
    `pkgutil.resolve_name`, `pydoc.locate`, under any alias:
    `im = importlib.import_module`), from every literal and every other
    seed, since that code may have put a module of its own under the name
    (`sys.modules.update(m=ns)`, then `from m import s`). The module's
    opening run of imports, a `try` made only of imports included, binds
    the modules installed and is read as before.
    Where the source holds a name inside a word anywhere, identifiers and
    comments included, what can read the source or its names back as text
    is taken to hold it too: an exception caught with `except ... as` (its
    message can quote a value or a name: `int("xexec")`, `o.xexec`),
    introspection (`__name__`, `__code__`, `inspect`, `traceback`, `dir`,
    `globals`; and common words such as `fields`, `signature` and
    `exception` only when imported from, or read on, `dataclasses`,
    `inspect` or `sys`, the module followed through the graph however it
    is named or looked up: `d = dataclasses`, `sys.modules[...]`,
    `importlib.import_module(...)`; an import seeds its names where they
    are read as names, and a star import what the module exports plus
    its introspection names, `inspect.get_annotations` included), a
    call given a keyword of that name (`dict(xexec=1)`), and a class with a
    base that has a member of that name (an Enum member's `.name`). Names and attributes share one key per identifier, and scopes
    are not told apart. The graph is built only when the source holds a
    name inside a word, and walked once, so the work stays linear in the
    code. The string steps live in `string_steps.py`. A name
    bound once, to a literal as written, is worked out like that literal,
    unless the code uses a namespace other than to read an item of it
    (`vars(m)[k]`), captures one in a class pattern
    (`case object(f_globals=g)`), or star-imports. Concatenation with a value that is not
    a literal, and names built by `chr` or `join`, are not followed. An
    import of the `builtins` module (`import builtins`) is refused too.
  - Admitted: longer identifiers (`execute`, `evaluation`, `compile_report`),
    the names inside longer words in strings and docstrings, also when
    formatted or split (`"SELECT * FROM evaluations WHERE id = %s" % uid`,
    `"executing job"`, `"executed,ok".split(",")`), or when they reach only
    an index or a cut between words (`row[0].strip()` after a query on
    `evaluations`). Prose that can reach a slice or another cut that is not
    worked out stays refused, as before (`raise ValueError("evaluation
    failed")` beside `str(e)[:80]`). Also admitted:
    comments, and `re.compile(pattern, flags)` on a name every import binds
    to `re`. The builtin `compile` needs a filename and a mode, so it cannot
    run in that shape; any other `re.compile` call, or `re.compile` not
    called, is refused. The exception is also dropped when anything rebinds
    the name, sets an attribute on it or an attribute of that name on any
    object (`module.re = ...`), or can rebind it without an assignment: a
    namespace (`globals()`, `vars()`, `locals()`, a frame's `f_globals` or
    `f_locals`, a star import) or the import system (`sys.modules`,
    `sys.meta_path`, `sys.path_hooks`, `sys.path_importer_cache`), read as
    an attribute, through a class pattern (`case object(modules=c)`) or by a
    from-import. None of those tables is callable, so a method of that name
    that is called (`model.modules()`) and a variable of that name do not
    drop it. Still
    refused: `model.eval()`, an attribute named `eval`, and
    `from re import compile` followed by a bare `compile(...)`.
  - Longer names the substring scan refused that also run or compile code,
    start a process or look up an attribute by name stay refused, matched
    the same way: `exec_` (six, future), `exec_module`, `exec_builtin`,
    `exec_dynamic`, `_exec`, `load_compiled`, `runeval`, `evalfile`,
    `_evaluate`, `_eval_type`, `compile_command`, `_compile`,
    `_maybe_compile`, `_try_compile`, `_compile_source`,
    `_compile_bytecode`, `compile_file`, `compile_dir`, `compile_path`,
    `subprocess_exec`, `create_subprocess_exec`, `fork_exec`, `_execvpe`,
    `_execute_child`, `set_executable`, `getattr_static` and
    `_getattribute`; and the `os.exec*` family (`execl`, `execle`,
    `execlp`, `execlpe`, `execv`, `execve`, `execvp`, `execvpe`), however
    they are referenced (`from os import execv; run = execv`), where the
    process check reads calls only. `loop.subprocess_shell`, and `create_subprocess_shell`
    imported from `asyncio.subprocess`, which the substring scan admitted,
    are refused too.
    `ast.literal_eval` is admitted.
  - Calls that evaluate string annotations as code are refused:
    `get_type_hints`, `evaluate_forward_ref`, and the `eval_str` keyword
    (`inspect.get_annotations(f, eval_str=True)`, `inspect.signature`),
    matched like the names above, as a keyword, in a string and as any
    name bound, imports included (`from math import pi as eval_str`),
    since `**locals()` passes bound names as keywords.
  - On Python 3.14, `ForwardRef.evaluate()` runs its string as code
    (`List["..."].__args__[0].evaluate()`), and on the AST it cannot be told
    apart from `model.evaluate(x)`. `evaluate` is therefore read like
    `compile`: refused as an attribute, a from-import or a string, except
    in a call that `ForwardRef.evaluate()` raises on before it evaluates, two
    or more positional arguments or a keyword it does not take, with nothing
    unpacked. `model.evaluate(x, y)`, `model.evaluate(ds, verbose=0)` and
    `model.evaluate(x=X, y=Y)` are admitted; `model.evaluate(x)` and
    `model.evaluate()` stay refused on every Python version, as they were
    before this change. A function named `evaluate`, and the `evaluate`
    package, are admitted.
  - `__self__` is a dangerous attribute, as `__dict__` and `__globals__`
    are: on a builtin function it is the `builtins` module, so
    `vars(print.__self__)["ex" + "ec"]` was admitted.
  - `__getattribute__`, `__getattr__`, `__setattr__` and `__delattr__`,
    which reach an attribute by name as `getattr` and `setattr` do, are
    refused when read as an attribute or named in a string, as the builtins
    are. A class or module that defines `__getattr__` is admitted.
  - Python that does not parse is BLOCKED with `code_verifier.parse_error`,
    since the AST checks cannot run on it. It was certified safe unless a
    line held one of the substring patterns.
  - The Python AST checks share one parse and one walk of the code instead of
    parsing and walking it once each.
