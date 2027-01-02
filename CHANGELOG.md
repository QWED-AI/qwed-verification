# Changelog

All notable changes to the QWED Protocol will be documented in this file.
Versions 16.0.0 to 17.0.3 are in [docs/CHANGELOG-archive-16-17.md](docs/CHANGELOG-archive-16-17.md),
15.0.0 to 15.0.1 in [docs/CHANGELOG-archive-15.md](docs/CHANGELOG-archive-15.md),
13.0.0 to 14.0.0 in [docs/CHANGELOG-archive-13-14.md](docs/CHANGELOG-archive-13-14.md),
11.0.0 to 12.0.0 in [docs/CHANGELOG-archive-11-12.md](docs/CHANGELOG-archive-11-12.md),
9.0.0 to 10.0.0 in [docs/CHANGELOG-archive-9-10.md](docs/CHANGELOG-archive-9-10.md),
and 8.0.0 and earlier in [docs/CHANGELOG-archive.md](docs/CHANGELOG-archive.md).

## [Unreleased]

### Changed

- **`Money.round()` and `Money.__str__()` use each currency's minor unit
  (#876).** `Money.round()` without a precision rounded every currency to
  `Decimal("0.01")`, so `JPY` was rounded to a cent and `KWD` lost its third
  place; it now rounds to the minor unit from
  `qwed_new.core.currency_minor_units` and raises `ValueError` for an
  unlisted currency. Passing an explicit `Decimal` or `int` `precision`
  (not `bool`) still works for any currency (including `Decimal("0")`, which
  is no longer treated as unset). The rounding quantum and context
  precision/exponent bounds are computed without relying on the ambient
  `Decimal` context (bounded to `_INVOICE_DECIMAL_PRECISION` digits and
  `_INVOICE_EXPONENT_BOUND` exponent magnitude), so high-precision currencies
  such as `ETH` round reliably even for large amounts or tight caller
  contexts. `Money.__str__()` now rounds with the same `ROUND_HALF_UP` helper
  and formats with the currency's minor unit, or as given when the currency
  is not listed, non-finite, or outside the rounding bounds. Contributed by
  @Akifali-1.
  - **Upgrading:** to keep the old two-decimal rounding behaviour, pass
    `precision=Decimal("0.01")` to `Money.round()`; `str(m)` changes too, and
    `f"{m.currency} {m.amount:.2f}"` gives the old text.
  - Regression tests: `tests/test_money_round_and_str.py`.

## [22.0.0] - 2027-01-02

A major release, with one advisory. `QWEDLocal.verify_math` no longer runs
Python code that a model writes into `symbols(..., cls=...)`
(GHSA-f779-mxc5-p58f, high). The TypeScript SDK on Node sends plain http for
this machine past any proxy (#856), `SchemaVerifier` stops at a work bound on
a value that reuses a container (#834), and an agent tool's daily limit holds
(#804). The major version is for answers that change for the same input:
QWEDLocal refuses some expressions it evaluated, a daily limit of 0 refuses
every use, and `SchemaVerifier` refuses some values it verified. The Go module
path ends in `/v22`. Read "Upgrading to 22.0.0" below.

### Upgrading to 22.0.0

- **`QWEDLocal.verify_math` (GHSA-f779-mxc5-p58f):** a model's SymPy
  expression may call an allowed function but not pass one as a value, so
  `cls=sympy.simplify`, `simplify(x, measure=sympy.expand)` or a bare
  `sympy.simplify` is refused. `Symbol`, `symbols`, `Rational` and
  `Integer` take a string only as a positional argument, and keyword values
  only `True` or `False` (`real=True`). Such an answer now fails with "the
  expression is not allowed". The constants `sympy.pi`, `E`, `oo`, `zoo`
  and `nan` are values as before.
- **Agent tools, for code that calls the registry (#804):** a
  `max_uses_per_day` of 0 refuses every use; it was read as no limit. Leave
  it `None` for no limit. A tool's uses are today's `ToolCall` rows for
  its exact name, which `ToolApprovalSystem.approve_tool_call` writes
  whether or not the tool then runs. `check_permission` records nothing: a
  caller that uses it alone must call `approve_tool_call` after it, in the
  same session, or the use is not counted. The server's tool-call route
  calls both.
- **`SchemaVerifier`, for library callers (#834):** a Python value that
  reuses a container so that, with every route expanded, it passes 100,000
  nodes is `BLOCKED` with a work-limit reason. A cyclic value is refused as
  before, now with `error_type` `CyclicStructure`. Parsed JSON is not
  affected.
- **TypeScript SDK (#856):** on Node, a test that replaces
  `globalThis.fetch` to answer a client whose base URL is
  `http://localhost` no longer sees its requests. Run a local server, or
  give the client an `https://` base URL.
- **SQL:** the server image and `requirements.txt` move to sqlglot 30.41.0.
  With it, `ARRAY_UNION`, `ZIP_WITH` and `MAP_VALUES` are admitted only in
  the dialects where they are built in. The package still allows sqlglot
  from 28.0.0, and before 30.41.0 all three are refused in every dialect.
- **A stored `proof_ref`:** no server route refuses an answer 21.0.0 gave.
  Audit records and signed tokens are not affected.
- **Not fixed yet:** a schema's `pattern` has no time limit (#868).
  (`Money.round()` and `str(Money)` still round to a cent and show two
  places in 22.0.0; fixed under `[Unreleased]`, #876.)

### Security

- **`QWEDLocal.verify_math` no longer runs Python code from the model's
  expression through `symbols(..., cls=...)`
  ([GHSA-f779-mxc5-p58f](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-f779-mxc5-p58f),
  high).** The allow-list let a string through as an argument of `Symbol`,
  `symbols`, `Rational` or `Integer`, keyword values included, and let an
  allowed function be a keyword value. `symbols()` calls `cls` on each
  name, so `sympy.symbols("<code>", cls=sympy.simplify)` sent the string to
  `simplify()` and on to `eval()`, and the code ran in the maths worker as
  the calling user. A model steered by a prompt injection in the query could
  send it. A function may now only be called, never passed as a value, and
  the evaluator refuses one too; a string may only be a positional argument
  of those four constructors, and their keyword values must be `True` or
  `False` (`real=True`). No server route evaluates a model's expression.
  Reported by @RXCommit.
  - Regression tests: `tests/test_ghsa_f779_sympy_function_as_value.py`.
- **The TypeScript SDK no longer sends requests for this machine to a proxy
  Node is told to use (#856).** With `NODE_USE_ENV_PROXY=1` or
  `--use-env-proxy`, and `HTTP_PROXY` set, Node's `fetch` sent a request for
  `http://localhost`, and the fetch of the attestation keys, to that proxy in
  clear text, API key and query included, unless `NO_PROXY` named this
  machine. On Node, plain http to this machine (`localhost`, a loopback
  address) now goes straight there through `node:http`, whatever
  `globalThis.fetch` is, an application's wrapper around it included.
  `https://` requests, and plain http to another machine with
  `allowInsecureHttp: true`, still go through `fetch` and the proxy. In a
  browser nothing changes. Contributed by @volkan-creator.
  - That path reads at most 64 MiB of an answer, before and after undoing
    `gzip`, `deflate` or `br`, and undoes at most five codings; past that the request fails. A redirect
    is refused as before.
  - **Upgrading:** a test that replaces `globalThis.fetch` to answer a client
    whose base URL is `http://localhost` no longer sees its requests on Node:
    run a local server, or give the client an `https://` base URL.
  - Regression tests: `sdk-ts/tests/proxy.test.ts`.

### Fixed

- **The December 2025 finance and hard benchmark scores are corrected
  (#539).** Six reference answers were wrong, and the hard suite's grader read
  the first number of an answer instead of the last. Graded again from the
  stored answers, finance is 9/15 (was 11/15), hard is 37/40 (was 32/40) and
  the total is 196/215 (was 193/215). `scripts/rescore_benchmarks.py` repeats
  this without calling a model.
- **`SchemaVerifier` no longer takes exponential time on an instance or a
  schema that reuses a container (#834).** A Python value that holds one
  dict, list, tuple or set at several places was walked once for each
  route to it: 18 levels of `{"a": node, "b": node}` took about 2 s and was
  `VERIFIED`, and each further level doubled the time. Now, when a
  container is reached more than once in the instance, the schema or a UCP
  transaction, its size with every route expanded is counted in one pass,
  and past 100,000 nodes `verify` and `verify_ucp_transaction` answer
  `BLOCKED` with a work-limit reason. Parsed JSON never reuses a container,
  so it meets no new bound, and small reuse such as `[{}] * 90` stays
  verified. A cyclic instance or transaction is refused as before, now
  with a reason that names the cycle (`error_type` `CyclicStructure`). No
  server route uses `SchemaVerifier`; this is for library callers.
  Contributed by @satuo761156030-afk.
  - Regression tests: `tests/test_issue_834_reused_object_work_bound.py`.

- **Agent tools: a permission's daily limit now holds on the tool-call route
  (#804).** `max_uses_per_day` was never reached there: the count looked for
  the permission's name inside activity types the route never writes, so it
  was always 0. Uses are now today's `ToolCall` rows for exactly that tool,
  so `send_email_bulk` no longer counts for `send_email`, and every attempt
  the permission let through counts, whether or not the tool then ran. A
  permission that is not a tool counts activities of exactly its name, not
  those whose type contains it. A limit of 0 refuses every use; it was read
  as no limit. The permission is read under a lock held until the attempt
  is recorded, so two calls at once cannot both pass a limit of 1, and a
  limit another session has just lowered is the one applied. No route sets
  the limit; only code that calls the registry can. Contributed by
  @volkan-creator.
  - Regression tests: `tests/test_issue_804_permission_daily_limit.py`.
- **SQL with sqlglot 30.40.0 and 30.41.0.** They parse four functions into
  kinds of their own, which the catalogue had not sorted, so a call to any
  of them was refused and the catalogue test failed wherever they are
  installed. Each computes only from its arguments:
  - `CARDINALITY`, the number of elements of an array or map (30.40.0). It
    was read by name before and admitted as a listed name; it is admitted
    again, in the same dialects;
  - `ARRAY_UNION` and `ZIP_WITH` (30.41.0), admitted only in Spark 3,
    Databricks, Presto and Trino, where they are built in;
  - `MAP_VALUES` (30.41.0), admitted only in Hive, Spark, Databricks,
    DuckDB, Presto and Trino.

  In any other dialect a bare call runs whatever routine the database holds
  under that name, so it is refused there. A call with another number of
  arguments is read by name and refused, and a function in `ZIP_WITH`'s
  lambda is checked as anywhere else. Older sqlglot reads the last three by
  name and refuses them everywhere, as before. 30.41.0 also reads Presto's
  and Trino's `AT_TIMEZONE` and `WITH_TIMEZONE`, and Spark's `BIGINT(x)`, as
  the expressions they are, so they are admitted there when what they hold
  is. The server image and `requirements.txt` move to sqlglot 30.41.0.
  - Regression tests: `tests/test_sql_function_catalogue.py`.

## [21.0.0] - 2026-12-29

A major release, with one advisory. `SQLVerifier` refuses a protected column
read through the alias of a bracketed join, with a schema, or after a keyword
SQLGlot does not know, such as `SQL_CACHE` (GHSA-f3fw-p8jx-g9vp). `money.verify_invoice_total`
compares totals exactly, at each currency's minor unit (#833). The major
version is for answers that change for the same input: SQL refuses some
queries it admitted, among them a bare column given a protected column's name
as its alias, and `verify_invoice_total` refuses totals it passed. The Go
module path ends in `/v21`. Read "Upgrading to 21.0.0" below.

### Upgrading to 21.0.0

- **SQL: `/verify/sql`, batch SQL items, and the SDKs' `verify_sql` with the
  LangChain and CrewAI tools built on it (GHSA-f3fw-p8jx-g9vp):**
  - a bare column given a protected column's name as its alias is refused,
    in every dialect, with a schema and without: `SELECT name AS
    password_hash` and `SELECT name password_hash`. Give it another alias;
  - with a schema, a column list after the alias of a bracketed join, or of
    a subquery that selects `*`, is refused when a table in it has a
    protected column, as one after a table's alias already was;
  - for that check a subquery that selects `*` passes on every table in it,
    those in its `WHERE` included, so with a schema `SELECT x FROM (SELECT *
    FROM t WHERE id IN (SELECT id FROM users)) j(x)` is refused although `x`
    is `t.id`. Name the columns in the subquery instead.
- **`money.verify_invoice_total`, for library callers (#833):** totals are
  compared exactly unless you pass a tolerance. The subtotal, tax and total
  must be in a currency with a known minor unit, with no more places than it
  allows; an unknown currency, or an amount such as `JPY 108.01`, is refused
  even with a tolerance. To keep the old answers for amounts in cents, pass
  `tolerance=Decimal("0.01")`. No server route uses it.
- **A stored `proof_ref`:** `/verification-context/from-diagnostic` runs the
  engine again, so it refuses an answer 20.0.0 gave to a query this release
  refuses. Audit records and signed tokens are not affected.
- **Not fixed yet:** `Money.round()` rounds to a cent, and `str(Money)` shows
  two places, whatever the currency (#876). A schema's `pattern` has no time
  limit (#868). What "Upgrading to 19.0.0" says about the TypeScript SDK where
  Node uses `HTTP_PROXY` still holds (#856).
- **Nothing else to do on the server:** there is no database change, no token
  format change and no new setting.
- **From 19.0.0 or earlier:** read "Upgrading to 20.0.0", below, and the
  sections of the releases before it too, and for older versions the archives
  linked above.
- **Go:** the module path ends in `/v21`: change your imports and run
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v21@v21.0.0`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v21.0.0`.

### Security fixes (advisories)

- **SQL: a protected column read through a bracketed join's alias, or after a
  keyword SQLGlot does not know, is refused
  ([GHSA-f3fw-p8jx-g9vp](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-f3fw-p8jx-g9vp),
  medium).** With a schema, `SELECT x FROM (users CROSS JOIN t) AS j(a, b, x, d)`
  renamed `password_hash` to `x`, and `SELECT j.* FROM ((SELECT id FROM t) q
  CROSS JOIN users) AS j` and `SELECT j FROM ...` read every column of
  `users`; PostgreSQL returns the value. A column list after the alias of a
  bracketed join or subquery is now checked like one after a table's, and the
  alias of a bracketed join stands for every table joined in it, whichever
  side comes first. Without a schema, `SELECT SQL_CACHE password_hash FROM
  users` was admitted: MariaDB reads a keyword and the column, and SQLGlot a
  column `SQL_CACHE` with the alias `password_hash`.
  - **Also refused:** any bare name given a protected column's name as its
    alias, in every dialect, with a schema or without: `SELECT UNIQUE
    password`, `SELECT DISTINCTROW salary` and `SELECT name AS password_hash`.
    The tree does not say whether `AS` was written, so the alias is taken as
    the column. An expression (`lower(name) AS password_hash`), a qualified
    name (`u.name password_hash`) and a literal are still admitted.
  - Regression tests: `tests/test_ghsa_f3fw_join_alias_and_keyword.py`.

### Changed

- **`money.verify_invoice_total` compares totals exactly (#833).** It
  admitted a total wrong by up to 0.01 in any currency, so a KWD total wrong
  by 9 fils, or a JPY total with a fraction of a yen, was correct. The
  default is now an exact comparison, done without rounding whatever the
  caller's `Decimal` context is. The subtotal, tax and total must be in a
  currency with a known minor unit and have no more places than it allows;
  an unknown currency, or an amount such as `JPY 108.01`, is refused, with or
  without a tolerance. A tolerance applies only when passed, and an answer
  within it names it. A "Math error" message shows the amounts as given
  (`KWD 108.251`), not to two places. To keep the old behaviour, pass
  `tolerance=Decimal("0.01")`. Contributed by @volkan-creator.

## [20.0.0] - 2026-12-27

A major release, with no advisory. `ConfigGuard` and `MCPPoisonGuard` no
longer say `verified` about a value they have not read (#664), and
`SchemaVerifier` reads numbers, equality and formats as JSON Schema does
(#538). `QWEDLocal` runs a model's maths and logic under a time limit (#716).
Alerts about expiring API keys name every key and no longer write the Slack
webhook to the log (#870). The major version is for answers that change for
the same input: the two guards refuse data they passed, and `SchemaVerifier`
admits some data it refused and refuses some it admitted. The Go module path
ends in `/v20`. The API's `/verify` routes admit and refuse what they did
before; only `/verification-context/from-diagnostic` can refuse an answer
19.0.0 gave to some SQL set operations (#863). Read "Upgrading to 20.0.0"
below.

### Upgrading to 20.0.0

- **`SchemaVerifier`, for library callers (#538):**
  - 1.0 is an `integer` now, 0.3 is a multiple of 0.1, and a tuple is an
    array, so such data is admitted;
  - 1 where `enum` or `const` says `true`, 0 where it says `false`, and a
    large integer that only looked like a multiple after rounding are refused;
  - a `date` or `date-time` that does not exist, or a `date-time` without a
    zone, gets a `format_violation` warning, and the data stays valid.
- **`ConfigGuard`, `QWEDLocal.verify_config` and `MCPPoisonGuard` (#664):**
  pass an object as a dict (`dataclasses.asdict`, `model_dump()`) and leave
  binary data out, or the answer is not `verified`. A key of the configuration
  is checked for secrets as a value is.
- **`QWEDLocal` (#716):** the value is `UNKNOWN` when SymPy or Z3 works longer
  than `engine_timeout` (10 seconds unless you set it), or when no maths worker
  gets free in time. The limit is not for the whole call: the model's calls and
  starting a worker come on top. The first `verify_math` starts a worker
  process, so a program frozen with PyInstaller must call
  `multiprocessing.freeze_support()` first.
- **Server, Slack alerts (#536, #870):** if an alert has failed before, look
  for `Failed to send Slack alert` in your logs: the line had the webhook's
  URL, which is a secret, so replace the webhook if others can read them. A
  webhook URL that names an internal address in another form is ignored now.
- **Server, alerts by email:** set `ALERT_EMAIL_TO` to get high and critical
  alerts by email. It has no default any more.
- **A stored `proof_ref`:** some differ from the one the same input gets now:
  those of `SchemaVerifier` where one of the rules above applies, and those of
  a SQL `UNION`, `INTERSECT` or `EXCEPT` with two or more of `ORDER BY`,
  `LIMIT` and `OFFSET` (#863). `/verification-context/from-diagnostic` runs
  the engine again, so it can refuse an answer 19.0.0 gave to such a query:
  verify the query again. Audit records and signed tokens are not affected.
- **Not fixed yet:** a schema's `pattern` has no time limit, so a costly one
  can keep `SchemaVerifier` running (#868). What "Upgrading to 19.0.0" says
  about the TypeScript SDK where Node uses `HTTP_PROXY` still holds (#856).
- **Nothing else to do on the server:** there is no database change and no
  token format change.
- **From 18.0.1 or earlier:** read "Upgrading to 19.0.0", below, and the
  sections of the releases before it too, and for older versions the archives
  linked above.
- **Go:** the module path ends in `/v20`: change your imports and run
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v20@v20.0.0`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v20.0.0`.

### Fixed

- **SQL: the `proof_ref` of a `UNION` with `ORDER BY` and `LIMIT` is the same
  in every process (#863).** For a set operation (`UNION`, `INTERSECT`,
  `EXCEPT`) followed by two or more of `ORDER BY`, `LIMIT` and `OFFSET`, it
  followed the order of a Python set inside sqlglot, which differs from one
  process to the next. `/verification-context/from-diagnostic` could then
  refuse a genuine verdict after a restart or on another worker. The order is
  fixed now, also in a CTE or a subquery. With sqlglot 30 this covers the
  clauses it moves in Hive, Spark, T-SQL and ClickHouse too. No verdict
  changes. No other query's `proof_ref` changes, except where the last part of
  a set operation is `VALUES`, a `FROM` without a `SELECT`, or an `INTERSECT`,
  and these clauses are not written in the order above.
  - **Upgrading:** a stored `proof_ref` of such a query may not be the one it
    has now, as it may not have been in another process before.
- **`ConfigGuard` and `MCPPoisonGuard` do not pass a value they have not read
  (#664).** `ConfigGuard.verify_config_safety` and `QWEDLocal.verify_config`
  answered `verified: True` for a secret in a mapping's key, a tuple, a set,
  bytes or a mapping that is not a `dict`, and for any other object.
  `MCPPoisonGuard` did so for text in bytes, in a mapping that is not a `dict`
  and in other objects, and for a server's `tools` when they were not a list.
  Both read all of these containers now, and bytes as text. A value of any
  other type, such as a dataclass or a generator, is not read and not
  verified, nor are bytes that are not UTF-8, or UTF-16 or UTF-32 with a byte
  order mark. `ConfigGuard` then lists where it is under a new field, `unread`,
  with the risk `NOT_READ_IN_FULL` if it found no secret in the rest, and
  `QWEDLocal.verify_config` gives the value `NOT_READ`. A report no longer
  repeats a secret that is a key. The Action's secret scan and `scan_string`
  read text, so they were not affected.
  - **Upgrading:** pass an object as a dict (`dataclasses.asdict`,
    `model_dump()`), and leave binary data out. A key of 40 or more letters,
    digits, `/`, `+` or `=` in a row is now reported as a possible AWS secret
    key, as a value is, unless it is public by its shape (such as a digest
    after `sha256:`).
- **`QWEDLocal` runs a model's maths and logic under a time limit (#716).**
  `verify_math` evaluated the model's SymPy expression in the caller's process
  and `verify_logic` ran Z3 on its formula, both with no limit, so a costly
  expression kept the call running, and with it the caller's other threads.
  SymPy now runs in the maths worker process that the API server uses, which
  is stopped at the limit, and Z3 has a timeout. The new setting
  `engine_timeout` is the number of seconds (default 10) that SymPy or Z3 may
  work. It is not a deadline for the whole check: the model's calls, starting
  a maths worker, waiting for a busy one (at most as long again) and reading a
  formula before Z3 gets it come on top. A run that does not finish is not
  decided: the value is `UNKNOWN`, `evidence["consistent"]` is `None`, and for
  maths `evidence["reason"]` says why. Other answers do not change, and
  neither method reports `verified`, as before. When a maths expression is
  refused or fails, `error` no longer has the text of the exception, except
  what Python says about its syntax.
  - **Upgrading:** the first `verify_math` in a program starts a worker, which
    takes a second or two, and the program keeps up to two of them until it
    ends. `QWED_MATH_WORKERS` and, on Linux, `QWED_MATH_WORKER_MEMORY_MB` set
    their number and their memory. A daemonic `multiprocessing` process cannot
    start one, so the value is `UNKNOWN` there. A program frozen with
    PyInstaller must call `multiprocessing.freeze_support()` first.
- **`SchemaVerifier` reads numbers, equality and formats as JSON Schema does
  (#538).** It used Python's own rules, which refused valid data and called
  some data valid that is not.
  - `multipleOf` is exact, on the decimal a float is written with: 0.3 is a
    multiple of 0.1. (Data is parsed before it gets here, so a text with more
    digits than a float holds, such as 0.30000000000000001, is 0.3.) A large
    integer is no longer rounded to a float first: 100000000000000001 was
    taken as a multiple of 10.0. `minimum`, `maximum` and the exclusive bounds
    compare a large integer and a float the same way.
  - A number with no fractional part is an `integer`, so 1.0 is one.
  - `enum`, `const` and `uniqueItems` tell `true` from 1 and `false` from 0,
    also inside lists and objects. `uniqueItems` finds `[0]` and `[0.0]` equal.
  - Data and schema are copied once, and the checks and the evidence read
    that copy: a change made meanwhile is in neither. A tuple is an array, and
    a set is one sorted by the `repr` of its items, so `{2, 10}` is `[10, 2]`:
    `type: array` refused both, and `maxItems` and `uniqueItems` did not look
    at them. An array whose items could not be compared got a
    `uniqueness_validation_error`, which made `not: {uniqueItems: true}` valid.
    It is `BLOCKED` now, or compared if it holds sets. A subclass of a Python
    type is read as that type.
  - The formats `date` and `date-time` check the calendar, the time and the
    zone (RFC 3339), and `ipv4` the range of each part. `email`, `uuid` and
    `ipv4` no longer take a last newline, nor `ipv4` digits of other scripts,
    and `uri` is read by RFC 3986, for `http` and `https`: it needs a host,
    and a space, a `[` that opens no IP address as the host, or a `%` that
    starts no `%20` or the like is not taken.
    A format is still advisory: a wrong one is a `WARNING`, and the data stays
    valid. As before, a warning is not reported from a branch of `anyOf` or
    `oneOf` that the data matches.
  - **Upgrading:** data with 1.0 where the schema says `integer` is valid now,
    and so is no longer a match for `not: {type: integer}`. Data with 1 where
    `enum` or `const` says `true` (or 0 for `false`, and the reverse) is not
    valid now. Text that is not a real date or date-time, or that has no zone,
    gets a `format_violation` warning. The `proof_ref` changes where one of
    these rules now reads the data or a branch of the schema differently.
- **`url_guard` refuses an internal IPv4 address inside an IPv6 one, or with a
  dot at the end (#536).** `validate_fetch_url` knew only the `::ffff:a.b.c.d`
  form, so `http://[64:ff9b::a9fe:a9fe]/` (cloud metadata) and
  `http://127.0.0.1./` passed. It now judges the IPv4 address in an
  IPv4-compatible, IPv4-translated, NAT64 (`64:ff9b::/96`), 6to4, Teredo or
  ISATAP address too, and refuses `64:ff9b:1::/48`, the NAT64 range for local
  use. Metadata addresses in these forms are refused with `allow_local=True`
  as well. It checks the Slack webhook and the URL of `qwed provider import`,
  which the operator sets; no API route reaches it. `0x` without digits is
  read as 0, as a WHATWG URL parser reads it (`127.0x.0x.1`).
  - **Upgrading:** a `SLACK_WEBHOOK_URL` that is refused now is ignored, with a
    warning in the log when the server starts, and no Slack alerts are sent.
- **The Slack alert for expiring API keys names all of them (#870).** When the
  server started, it sent an alert for the first expiring key of an
  organisation and dropped the others as repeats. It now sends one alert for
  each organisation, with its expiring keys in the order they expire (the first
  25, and how many more). An alert that no channel delivered was logged and
  recorded as sent, so a second try within 15 minutes was dropped; it is
  neither now, and `AlertManager.send_alert` returns whether it was delivered.
  Two alerts with one title and different messages are both sent.
- **A failed Slack alert no longer writes the webhook's URL to the log (#870).**
  The URL is a secret: who has it can post to the channel. The log now has the
  kind of error and the HTTP status.
  - **Upgrading:** if an alert has failed before, look for `Failed to send Slack
    alert` in your logs, and replace the webhook if others can read them.
- **Security alerts by email have no default recipient (#872).** With SMTP set and
  `ALERT_EMAIL_TO` not, a high or critical alert was sent to the maintainer of
  QWED, not to the operator of the server. It is no longer sent by email then,
  and the log says that `ALERT_EMAIL_TO` is missing. No code in QWED sends
  alerts of these severities; one that calls `AlertManager.send_alert` can.
  - **Upgrading:** set `ALERT_EMAIL_TO` to get high and critical alerts by
    email. `.env.example` lists the settings for alerts.

### Changed

- **SQL checks walk the query fewer times.** The checks added in 19.0.0 do
  about half the work they did there. Their answers do not change.

## [19.0.0] - 2026-12-25

A major release. It fixes one advisory found in the project's own review:
`SQLVerifier` admitted queries that read a protected column through a join,
or in a form that looks like something else. By default the TypeScript, Go and
Rust SDKs no longer send the API key over plain http to another machine
(#829, #828, #830). The Python SDK got that check in 18.0.0, but only for the
URL a client was made with; now that URL cannot be changed. The Python SDK
and the CLI no longer send requests for this machine to a proxy (#852). The
TypeScript SDK still does where Node is told to use one: see "Upgrading to
19.0.0" (#856). The major version is for calls that worked and now fail or
read differently: a remote `http://` base URL in those three SDKs, a
`NATURAL JOIN` checked without a schema, the `verdict` of a completed GitHub
Action scan with findings, and three uses of the Python SDK. The Go module
path ends in `/v19`. Of the server's verification engines, only the SQL
engine's answers change. Read "Upgrading to 19.0.0" below.

### Upgrading to 19.0.0

- **SQL (GHSA-p7q5-qh55-p85x, #652, #650):**
  - a `NATURAL JOIN` of two tables is refused without a schema
    (`unknown_join_columns`): write it with `ON` or `USING`, or pass
    `schema_ddl`. With one it is refused only when it compares a protected
    column, or may;
  - a bound parameter named like a protected column is refused inside an
    array index (`arr[:password]`, DuckDB's `arr[$password]`), because it is
    written like a slice that ends at that column: give it another name;
  - a source called like a protected column (`FROM u.password` in a BigQuery
    or Redshift subquery) and a statement other than a query in a CTE or
    subquery are refused;
  - `SELECT count(*)` on a table with a protected column is admitted now.
- **GitHub Action (#841):** a workflow that reads `verdict` must change. A
  completed scan with findings is `VERIFIED` with admission `DENY`, not
  `UNVERIFIABLE`. Use `admission == 'ADMIT'` or `verified == 'true'`.
- **TypeScript, Go and Rust SDKs over plain http (#829, #828, #830):** a
  client of a remote server at `http://` fails. Move to `https://`. The
  opt-ins `allowInsecureHttp: true`, `WithAllowInsecureHTTP()` and
  `.with_allow_insecure_http()` send the API key and every query in clear
  text, so use them only where the network to the server is trusted, and give
  the client the server's attestation keys pinned. A server that answers with
  a redirect is an error now: set the base URL to the server itself.
- **Python and Rust SDKs and the CLI behind a proxy (#852, #830):** a request
  for `http://` on this machine goes straight there, not to the proxy.
  **Whatever listens on that port of this machine now gets the request and
  the API key**, so check that it is your QWED server
  (`http://localhost:8000` is the Python SDK's default). If the server was
  reached only through the proxy, give its own URL, over https.
- **TypeScript SDK where Node uses `HTTP_PROXY` (#856, not fixed yet):** with
  `NODE_USE_ENV_PROXY=1` or `--use-env-proxy`, a request for `http://` on this
  machine still goes to that proxy, API key and query in clear text. Set
  `NO_PROXY=localhost,127.0.0.1`, and add the address you use if it is another.
  The [threat model](docs/THREAT_MODEL.md#62-clients-sdks-integrations-github-action)
  says how each SDK protects the key and queries in transit.
- **Python SDK, `base_url` and `issuer` (#852, #840):** setting
  `client.base_url` raises `AttributeError`: make another client. `issuer=None`
  now means the default issuer (`did:qwed:node:local`), and a list of issuers
  is refused: verify with one issuer and its keys at a time.
- **Python SDK, `ExfiltrationGuard`:** it, and the agent routes of the API
  that use it, refuse some JSON Web Tokens they let through before.
- **Rust:** a `match` on `Error` that names every variant needs an arm for
  `InsecureTransport`.
- **Nothing else to do on the server:** there is no database change, no token
  format change and no new setting. Tokens issued by 18.0.1 still verify.
- **From 18.0.0 or earlier:** read "Upgrading to 18.0.1" and "Upgrading to
  18.0.0", below, too, and for older versions the archives linked above.
- **Go:** the module path ends in `/v19`: change your imports and run
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v19@v19.0.0`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v19.0.0`.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 19.0.0 is on PyPI, so its link opens from then.
It affects versions up to 18.0.1; upgrading is recommended.

- **SQL: a protected column read by a join is refused
  ([GHSA-p7q5-qh55-p85x](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-p7q5-qh55-p85x),
  medium).** `SQLVerifier` looked for protected columns only where a query
  names one as a column, so `JOIN g USING (password)` and `NATURAL JOIN` on a
  shared `password` were admitted, with a schema and without one. Such a
  query tells its reader whether a guessed value is right, and for a value
  that can be listed, such as a salary, the value itself. Both are refused
  now. For a `NATURAL JOIN` the shared columns are worked out from the schema
  and the select lists; without a schema nothing says which columns it
  compares, so one of two tables is refused.
  - **Also refused:** `(u).password`; a field of a protected column
    (`password.hash`); an array path (`FROM u.password` in a subquery,
    BigQuery and Redshift); the end of a slice (`arr[:password]`); and the
    unit of a date function (`date_trunc(password, at)`).
  - **Still admitted without a schema:** reads that name no protected column,
    such as `SELECT *` or `SELECT x.c FROM users AS x(a, b, c)`. With a schema
    both are refused. A key inside a JSON value, such as
    `data->>'password'`, is not a column and is admitted either way.
  - Regression tests: `tests/test_ghsa_p7q5_join_columns.py`.

### Security

- **SQL: only a query may stand in a CTE or subquery (#652).** `SQLVerifier`
  and `SQLGuard` checked the type of the top statement, so another statement
  inside a CTE was admitted: `WITH c AS (COMMIT) SELECT 1`, and the same with
  `INSTALL httpfs`, `KILL 1` or `REFRESH TABLE users`. No database is known to
  run these there. The body of a CTE, each side of a `UNION` and the body of a
  subquery must now be a query (or `VALUES`, or in a `FROM` the tables of a
  bracketed join). ClickHouse's `WITH 1 AS x`, DuckDB's `PIVOT`, `SUMMARIZE`
  and `DESCRIBE`, and a writable CTE in the write mode stay allowed.
  `DESCRIBE`, `EXPLAIN` and `PIVOT ... ON` as a subquery are refused in the
  other dialects, and so is Trino's `WITH FUNCTION`.

### Changed

- **The TypeScript SDK no longer sends the API key over plain http to
  another machine (#829).** `QWEDClient` took any `baseUrl` and sent the
  key, and every query, to it: to `http://qwed.example.com` in clear text,
  for anyone on the path to read. A client is now made only for
  `https://`, or for `http://` to this machine (`localhost`, a loopback
  address), the rule its key fetch already used (#735), now shared
  (`transportIsProtected`); any other `baseUrl` throws
  `InsecureTransportError` (a `QWEDError`, code `QWED-TRANSPORT-001`) when
  the client is made, before any request. The URL is read as `fetch` reads
  it, so the host checked is the host asked, whatever userinfo, case,
  tabs, Unicode or numeric form it has (`127.1` is `127.0.0.1` to both),
  and the request is sent to the URL checked. A `baseUrl` that a browser's
  `fetch` can read against the page it is on is refused: with a scheme
  and no `//`, `https:host` is a path on the page's own server to an https
  page and the server `host` to any other reader. Each request's
  URL is checked again, so a `baseUrl` changed after the client was made
  sends nothing. The error names only the URL's scheme, host and port.
  Requests no longer follow redirects, which could take the
  key and a POST body elsewhere; the Python SDK does not follow them
  either. An API request answered with a redirect (301, 302, 303, 307 or
  308) throws `QWEDError` with code `QWED-TRANSPORT-002`, and nothing is
  sent on; a redirect on the attestation key fetch is, as before, a key
  fetch failure (`QWED-ATTEST-001`). The spaces around `baseUrl` are
  trimmed.
  - **Upgrading:** a client of a remote server over plain http either
    moves to https, or passes `allowInsecureHttp: true` (only `true` or
    `false`; anything else throws `TypeError`) where the network to the
    server is trusted. That client still does not fetch the server's
    attestation keys in the clear: to verify attestations it must be given
    them pinned (`jwks`), and without them `getJwks()` and
    `verifyAttestation()` reject, as before. A server that answers with a
    redirect is now an error. A `baseUrl` with a scheme and no
    `//` (`https:host`, `https:/host`) or with no scheme (`/qwed`) throws,
    with or without the opt-in: write it in full (`https://host`), or, for
    a path on the page's own server, pass
    `new URL('/qwed', location.href).href`. `keyFetchRefusal` read any
    value as text; it now takes, as `transportIsProtected` does, only a
    string or a `URL` of the SDK's own realm, and refuses any other value,
    such as a `URL` made in another realm, one of a subclass or one with
    its own `toString`: pass its `href`.
  - Regression tests: `sdk-ts/tests/transport.test.ts`.
- **The Go SDK no longer sends the API key over plain http to another
  machine (#828).** The client took any base URL and sent the key, and every
  query, to it. A request is now sent only over `https://`, or `http://` to
  this machine (`localhost`, a loopback address), the rule its key fetch
  already used (#735), now shared. Any other returns an error that wraps the
  new `ErrInsecureTransport`, before anything is sent; it names only the URL's
  scheme, host and port. `NewClient` is unchanged and returns no error.
  - **Redirects are not followed.** `net/http` sent the key, and with a 307 or
    308 the query too, on to any host a redirect named. An API request answered
    with a redirect (301, 302, 303, 307 or 308) now returns a `*QWEDError` with
    code `QWED-TRANSPORT-002`, whatever the `CheckRedirect` of a client given
    with `WithHTTPClient`. One whose `Location` is not a URL is `net/http`'s
    own error, without that code. A redirect on the attestation key fetch is
    still `ErrKeysUnavailable`.
  - **`http://LOCALHOST` no longer goes to the proxy.** With `HTTP_PROXY` set,
    `net/http` keeps requests to `localhost` from the proxy, but only when the
    name is in lower case. In capitals the key, and the fetch of the
    attestation keys, went to the proxy in clear text. The name is now sent in
    lower case.
  - `KeyFetchRefusal` no longer takes `localhost` spelt with a long s (U+017F)
    for `localhost`.
  - **Upgrading:** a client of a remote server over plain http either moves to
    https, or adds `WithAllowInsecureHTTP()` where the network to the server is
    trusted. That client still does not fetch the server's attestation keys in
    the clear: give it them with `WithJWKS`. A server that answers with a
    redirect is now an error: set the base URL to the server itself.
  - Regression tests: `sdk-go/transport_test.go`.
- **The Rust SDK no longer sends the API key over plain http to another
  machine (#830).** The client took any base URL and sent the key, and every
  query, to it. A request is now sent only over `https://`, or `http://` to
  this machine (`localhost`, a loopback address), the rule its key fetch
  already used (#735), now shared. Any other returns the new
  `Error::InsecureTransport`, before anything is sent; it names only the URL's
  scheme, host and port. `new` and `with_options` still return `Self`.
  - **Redirects are not followed.** `reqwest` sent the key, and with a 307 or
    308 the query too, on to any host a redirect named. An API request answered
    with a redirect (301, 302, 303, 307 or 308) now returns `Error::Api` with
    code `QWED-TRANSPORT-002`. A redirect on the attestation key fetch is still
    `AttestationError::KeysUnavailable`.
  - **`http://localhost` no longer goes to the proxy.** With `HTTP_PROXY` or
    `ALL_PROXY` set, `reqwest` sent requests to this machine, and the fetch of
    the attestation keys, to that proxy in clear text. They now go straight to
    this machine. Other requests still use the proxy.
  - **A base URL with no host is refused.** `https://` or `https:/` took a host
    from the path: the key went to a host named `verify`.
  - **Upgrading:** a client of a remote server over plain http either moves to
    https, or adds `.with_allow_insecure_http()` where the network to the
    server is trusted. That client still does not fetch the server's
    attestation keys in the clear: give it them with `.with_jwks(...)`. A
    server that answers with a redirect is now an error: set the base URL to
    the server itself. A `match` on `Error` that names every variant needs an
    arm for `InsecureTransport`.
  - Regression tests: `sdk-rust/tests/transport.rs`,
    `sdk-rust/src/transport.rs`.
- **The Python SDK and the CLI no longer send requests for this machine to a
  proxy (#852).** With `HTTP_PROXY` or `ALL_PROXY` set, or a proxy in the
  system settings of Windows or macOS, `httpx` sent a request for
  `http://localhost:8000`, the default `base_url`, to that proxy in clear
  text, API key and query included. The proxy could also answer it, and serve
  its own attestation keys. Plain http to this machine (`localhost`, a
  loopback address) now goes straight there, from `QWEDClient`,
  `QWEDAsyncClient` and the integrations that use them, and from `qwed init`
  (the signup password), `qwed doctor`, `qwed context` and `qwed audit` (the
  access token). `https://` requests still use the proxy, which sees only the
  tunnel, and so does plain http to another machine with
  `allow_insecure_http=True`.
  - **`base_url` cannot be changed on a client.** Code that set
    `client.base_url` got past the check of #816, and would get past this one:
    the API key went in clear text to the new URL. It also kept the first
    server's attestation keys. It now raises `AttributeError`.
  - **Upgrading:** make another client for another server, where code changed
    `client.base_url`. A server at `http://localhost` that was reached only
    through a proxy no longer is: give its own URL, over https.
  - Regression tests: `tests/test_issue_852_local_proxy.py`.
- **GitHub Action: a completed scan with findings is `VERIFIED` and `DENY`,
  not `UNVERIFIABLE` (#841).** `scan-code`, `scan-secrets` and `verify-shell`
  now follow ADR-003 as `/verify/code` does: what the rules matched is proven,
  and it is not admitted. Like every `VERIFIED` result, it has a `proof_ref`,
  which commits to the statement and the scan's evidence, findings included;
  the `verification_context` document lists each one's file, type and, where the
  scan has one, line (`scan-secrets` never does): the first 100, with
  `findings_sha256` over all of them. It never holds the matched text. `admission`, `verified`,
  `findings_count`, the badge and the exit status do not change. A scan that
  could not complete is `UNVERIFIABLE`, as before, even with findings.
  **A workflow that reads `verdict` must change:** one that treats `VERIFIED`
  as a pass would now pass a scan with findings when `fail_on_findings` is
  `false`, and one that looks for `UNVERIFIABLE` would miss them. Use
  `admission == 'ADMIT'` or `verified == 'true'`.
- **ADR-003 says what `VERIFIED` means for engines that match patterns
  (#841).** A rule matched, or none did, in the input that was read; not that
  code can be exploited, or is safe.

### Fixed

- **SQL: `SELECT count(*)` is no longer refused when the table has a protected
  column (#650).** It counts rows and reads no column. `SELECT *`,
  `count(password)`, `count(users.*)` and `count(DISTINCT u.*)` stay refused.
- **`SQLGuard(allow_mutation=True)` says "One data change ..." when it passes a
  write (#721),** not "One read-only statement ...". The decision is the same.
- **`ExfiltrationGuard` finds a JWT by its header.** Right after a letter or a
  digit, a token was found only when its claims start as compact JSON, so one
  with the claims `{}`, or claims with a space or a line break first, passed.
  A first part that holds a JSON member named `alg` now makes it a token,
  whatever its claims are. This also finds an encrypted token with an empty
  second part, an unsecured token (`header.claims.`, with no signature), and a
  header with white space or JSON escapes. Text such as
  `surveyJson.items.first`, or a header alone, still passes.
- **GitHub Action: the `verification_context` document says what was checked
  (#841).** Its formal statement read "passed with no findings" for every
  `VERIFIED` result of the `verify` action, a claim proven false included.
  It now says whether the result was admitted, and a scan's says how many
  files were scanned and how many findings of each type were reported. The `proof_ref` of a
  clean scan changes with it.
- **GitHub Action: declared outputs, and the release as the verifier
  version (#838).** `action.yml` now declares every output the Action
  writes: `verdict`, `admission`, `proof_ref` and `verification_context`,
  and `irac_score`, `process_rate` and `findings` from `verify-process`.
  `output_format` lists `verification-context`. The descriptions and the
  README say that the `verification_context` document is unsigned v1.0, so
  a consumer following the QWED Security integration contract treats it as
  `DENY`, and what `admission` and `fail_on_findings` each decide. The
  document's `verifier_version`, which `proof_ref` commits to, and the
  SARIF tool version are now the package version rather than a fixed
  "3.1.0" and "3.0.0", so documents from two releases can be told apart;
  the log banners no longer say "v3.0". A clean scan's `proof_ref` changes
  with the release. `docs/THREAT_MODEL.md` §6.2 names the risk of passing
  the document on as an admitted result.
- **The Python SDK always checks the issuer (#840).** `verify_attestation`,
  `verify_document_attestation` and `verify_checkpoint` given `issuer=None`,
  and a client made with it, checked no issuer at all: a token of any issuer
  passed, if a key in the JWKS signed it. `None` is now the default issuer
  (`did:qwed:node:local`), as in the TypeScript, Go and Rust SDKs. A list or
  other collection of issuers, which accepted any one of them, is refused, as
  is any other value that is not text: verify with one issuer and its keys at
  a time.
- **The Python SDK compares the issuer itself (#840).** It left that to PyJWT,
  and PyJWT 2.10.0, which the SDK's requirements allow, takes any part of the
  expected issuer for it (CVE-2024-53861): with `did:web:issuer.example`
  expected, a token signed by a pinned key passed with `did:web:issuer` or an
  empty `iss`. The two must now be equal, whatever the PyJWT version.
- **A Verification Context document nested too deeply is refused, not an error
  (#840).** The schema check needs more of the stack than signing does, so a
  document of some depths could be signed and then raise `RecursionError` in
  `validate_document`, `is_valid_document` and `resolve_document_proof_ref`: a
  500 from `/verification-context/validate` and `/resolve`, and a traceback
  from `qwed context`. It is now not valid, and does not resolve.
- **The QWED Security integration contract says what it admits (#839).** It
  was titled v1.0 and accepted "v1.0, or v1.1 with its `attestation`", while
  its rules admit only a signed v1.1 document. It now says so throughout, and
  that it is stricter than spec v1.1 §4 on purpose.

### Added

- **README: when to use the Action's scan modes and when QWED Security
  (#842).** A table sets the two side by side: where each runs, what it reads
  and refuses, languages, repository policy, whether the result is signed, and
  cost.
- **How to verify a document from an issuer that is not a QWED server
  (#840).** The integration contract has a section on it: pin the issuer's
  JWKS and its `iss`, hold each issuer's keys apart, and the calls that verify
  such a document. `sdk-fixtures/documents/signed-by-another-issuer.json` holds
  signed documents to test with: 4 that verify and 40 that must be refused,
  each with its reason. The Python tests run them; the other SDKs are to use
  them when they check a document's attestation.

## [18.0.1] - 2026-12-24

A patch release. It fixes one advisory found in the project's own review:
`ExfiltrationGuard` let a card number inside a sentence through, and other
data next to a letter or `_`. It has the code of 18.0.0 and this fix, and
nothing else: the other changes merged since 18.0.0 are not in it. Read
"Upgrading to 18.0.1" below. No verdict of a verification engine changes, and
none of their `proof_ref`s does. A Verification Context document made by the
API names the QWED version, so its `proof_ref` differs, as after every release.

### Upgrading to 18.0.1

- **From 18.0.0:** nothing to change in your code. There is no database
  change, no token format change and no new setting.
- **More is refused.** `ExfiltrationGuard`, and the agent routes of the API
  that use it, refuse some text they let through before. Most of it holds
  the data the guard looks for. Some does not: a list of four-digit numbers
  with only spaces between them is refused when four in a row read as a valid
  card number. Commas between the numbers avoid it.
- **`SovereigntyGuard`** keeps text with an SSN written with hyphens or spaces
  next to a letter or `_` with a local provider. It could go to an external
  one before.
- **From 17.0.3 or earlier:** "Upgrading to 18.0.0", below, applies as it is
  written. Install 18.0.1 where it says 18.0.0.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v18@v18.0.1`.
  The Go, TypeScript and Rust SDKs change only their version.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v18.0.1`.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 18.0.1 is on PyPI, so its link opens from then.
It affects versions 4.0.0 to 18.0.0; upgrading is recommended.

- **`ExfiltrationGuard` finds card numbers and other data next to ordinary
  text ([GHSA-gx5x-fj2c-cg2h](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-gx5x-fj2c-cg2h),
  medium).** A card number was found only alone or after
  punctuation: "charge my card 4111 1111 1111 1111 today" passed. So did a US
  SSN with hyphens, an AWS access key, an IBAN or a JWT next to a letter or
  `_`, and an IBAN in its printed groups of four. `verify_outbound_call`,
  `scan_payload` and the API's agent routes now refuse them, but for the cases
  under "Still missed". Card numbers and
  IBANs found this way must have valid check digits. MasterCard's 2221 to 2720
  range is new. `SovereigntyGuard` also keeps an SSN written with hyphens or
  spaces next to a letter or `_` with a local provider.
  - **Upgrading:** some payloads that passed are now refused. One is a list of
    four-digit numbers with only spaces between them, when four in a row read
    as a valid card number.
  - **Still missed:** an IBAN right after a capital letter; an AWS access key
    right before a capital letter or a digit; a card number or an SSN with a
    digit right next to it, and an IBAN right after one. `ExfiltrationGuard`
    looks for an SSN only with hyphens, not with spaces or as nine digits
    together; `SovereigntyGuard` finds the nine digits only with no letter,
    digit or `_` next to them.
  - Encoded data and data in the destination URL are still not read.
  - Regression tests: `tests/test_exfiltration_guard_data_in_text.py`.

## [18.0.0] - 2026-12-20

A major release. It fixes two advisories found in the project's own review.
The LangChain and CrewAI integrations of the Python SDK took
`block_on_failure` and never read it, so an output QWED refused carried on.
`SchemaVerifier` rounded a claimed tax or total before comparing it, so a
wrong amount was admitted. The Python SDK also no longer sends the API key
over plain http to another machine (#816). The major version is for calls
that worked and now raise or are refused: a `block_on_failure` gate that
raises, a remote `http://` base URL, and `SchemaVerifier` verdicts. The
`langchain` and `crewai` extras now need LangChain 1.x and CrewAI 1.x. The
Go module path ends in `/v18`. No server route's answer changes. Read
"Upgrading to 18.0.0" below.

### Upgrading to 18.0.0

- **Python SDK over plain http (#816):** a `QWEDClient` or
  `QWEDAsyncClient` whose `base_url` is `http://` to another machine raises
  `InsecureTransportError` (a `ValueError`) when it is made. Move to
  `https://`. `allow_insecure_http=True` turns the check off: the client
  then sends the API key and every query in clear text, so pass it only
  where the network to the server is trusted. The LangChain, LlamaIndex and
  CrewAI integrations take `https://` or this machine only.
- **LangChain (GHSA-fw54-g3rr-hvhm):** install with `qwed[langchain]`, which
  now needs `langchain-core>=0.3.0` and `langchain>=1.0.0`. With
  `block_on_failure=True` the callback raises `QWEDVerificationBlocked` for
  an output QWED did not verify, and for an output with no check. Streaming
  from a model is refused, and so is a call of a tool that is not a QWED
  tool. A `with_fallbacks` runnable catches the exception by default: pass
  `exceptions_to_handle` without it if a refusal must stop the run. Not
  gated, as LangChain sends the callback no event for them: chunks a
  runnable that is not a model yields during `stream`, a chat model's v3
  event stream without token callbacks, and a completion from LangChain's
  cache for a model run on its own (see the advisory entry below).
  `QWEDVerifiedChain(auto_correct=True)` warns and has no effect.
- **CrewAI (same advisory):** install with `qwed[crewai]`, which now needs
  `crewai>=1.0.0`. With `block_on_failure=True` a `QWEDVerifiedAgent` raises
  `QWEDVerificationBlocked` for an output QWED did not verify. It may use
  only the QWED tools; another tool, `mcps`, `apps`, delegation, code
  execution, streaming, a `step_callback` or `callbacks`, and memory raise.
  A structured output's field declared with `exclude=True` is sent to the
  server only with `send_excluded_fields=True`; without it the gate raises.
  `auto_correct=True` warns and has no effect.
- **`SchemaVerifier` (GHSA-wmqm-r7m7-wqfm), for library callers:**
  - refused now: a claimed tax or total that matched only after rounding;
    an amount finer than the currency's minor unit (an `ERROR`, where it was
    a `WARNING` for floats only); `tax` and `tax_amount` that differ; a
    wrong amount inside `not`, `oneOf` or a later `anyOf` branch;
  - a currency with no numeric minor unit in ISO 4217 List One, other than
    BTC and ETH, is `UNVERIFIABLE` (`schema_verifier.unknown_currency`):
    a code outside the list, a listed code with none (XAU, XTS, XXX), one
    that is not text, and one written in another case or with spaces;
  - valid now: a UCP transaction whose total counts its `tax_amount`, and a
    sum longer than 28 digits that adds up;
  - with a currency, the evidence names the rounding of the computed tax
    (`tax_rounding`), so those `proof_ref`s change. With no currency they do
    not;
  - `CURRENCY_PRECISION` is a read-only table and is no longer read from an
    instance or a subclass.
- **Go:** the module path ends in `/v18`:
  `go get github.com/QWED-AI/qwed-verification/sdk-go/v18@v18.0.0`, and
  change each import from `.../sdk-go/v17` to `.../sdk-go/v18`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v18.0.0`.
- **Not changed:** no server route's answer, no database column, no token
  format and no server `proof_ref`. The server image changes only its
  version. Tokens issued by 17.0.3 still verify.
- **From 17.0.2 or earlier:** read "Upgrading to 17.0.3" in
  [the archive](docs/CHANGELOG-archive-16-17.md), too, and the guides it points to.

### Security fixes (advisories)

Two advisories, found in the project's own review. They are published on
the repository Security tab once 18.0.0 is on PyPI, so their links open
from then. GHSA-fw54-g3rr-hvhm affects the Python SDK's LangChain and
CrewAI integrations from 2.0.0 to 17.0.3. GHSA-wmqm-r7m7-wqfm affects
`SchemaVerifier`, a library class that no server route uses, from 2.4.0 to
17.0.3. Upgrading is recommended.

- **The LangChain callback's `block_on_failure` blocks
  ([GHSA-fw54-g3rr-hvhm](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-fw54-g3rr-hvhm),
  low).** `QWEDVerificationCallback` took `block_on_failure`, stored it and
  never read it, since the module was added (2.0.0): with it set, an output
  QWED refused was recorded and then carried on to the caller (#795). Now,
  with it set, the callback is a gate: an output passes only if it had a
  check and QWED verified every check. Otherwise the callback raises
  `QWEDVerificationBlocked`, which carries the output's record, and
  `raise_error` makes LangChain pass it to the caller: `invoke` returns
  nothing.
  - **Blocked:** a failed, BLOCKED or UNVERIFIABLE check, a check that could
    not run, an output with no check (such as prose with no math, code or
    SQL in it), and a value in a run's output that is not text.
  - **Streaming from a model is refused:** a streamed token reaches the
    consumer before the output can be checked, so the first one raises.
    Call `invoke` on a model that does not stream. A runnable that is not a
    model and yields its own chunks is not gated during `stream`: LangChain
    gives a callback no event for them, so they reach the consumer before
    the run's output is checked.
  - **What is read:** in a model's own output, the message's text (as
    LangChain extracts it) and its tool calls; other content blocks there
    (an image, a model's reasoning) are not checked. In a run's output, a
    message whose content is not a string is UNVERIFIABLE, as a whole. A
    `with_fallbacks` runnable catches `QWEDVerificationBlocked` by default
    and runs its fallback; pass `exceptions_to_handle` without it if a
    refusal must stop the run. LangChain sends a callback no event for a
    completion from its LLM cache, or for a chat model's v3 event stream
    without token callbacks, so a cached answer from a model run on its
    own, and such a stream, are not gated; a model inside a chain is
    covered by the chain's check.
  - **Tools:** a model may call the QWED tools (`qwed_verify`,
    `qwed_math`, `qwed_logic`, `qwed_code`), which check their own input. A
    call of any other tool is UNVERIFIABLE, as no check reads its
    arguments, and blocks before the tool runs. A message that only calls
    tools has no text to check. The QWED tools carry the tag
    `qwed:verifier` (`QWED_TOOL_TAG`); a tool registered under one of their
    names without it is stopped when it starts.
  - **Where outputs are checked:** every model's output in `on_llm_end`;
    every run's output in `on_chain_end`, read through messages, dicts and
    lists. The outermost run the callback sees is the gate. A nested run is
    checked too, so a step cannot act on refused output, but a nested text
    with no check passes. A user, system or tool message that is a run's
    result, sits in a result field, or makes up a list with no model's
    message in it is UNVERIFIABLE. In a list with a model's message in it (a
    transcript) only the messages after the last user message are read, so
    a conversation's history is not sent again.
    Within one outermost run, text whose checks passed and the run's own
    input are not sent again; runs that share the callback share nothing.
  - Regression tests: `tests/test_langchain_1x.py`.
- **CrewAI's `block_on_failure` blocks (same advisory).**
  `qwed_sdk.crewai.VerificationConfig` took `block_on_failure` and
  `auto_correct` and never read them, since the module was added (2.0.0):
  `QWEDVerifiedAgent` built a plain CrewAI agent, so nothing it produced
  was checked, and `verify_output` only recorded a failure. Now, under
  `block_on_failure=True`, the agent is a gate (the agent keeps a copy of
  its config, so a config shared with other agents and changed later
  does not change it):
  - **Outputs:** every output of its tasks (`Crew.kickoff`, `akickoff`,
    `kickoff_for_each`) and of the agent's own `kickoff`, `kickoff_async`
    and `akickoff` is sent to QWED. One QWED did not verify (BLOCKED,
    UNVERIFIABLE, an error) raises `QWEDVerificationBlocked`, which carries
    its record, before the output reaches the next task or a task callback.
    `verify_output` raises the same way.
  - **Tools:** only the QWED tools may run (the exact classes, not a
    subclass or a tool with the same name). An agent built with another
    tool, `mcps`, `apps`, delegation or code execution, or with
    `enabled=False`, raises `ValueError`. A tool given later (by a task, by
    the crew, or added by CrewAI itself) blocks before the model runs, and,
    on CrewAI releases with tool hooks, a call of any other tool does not
    run and blocks the output.
  - **Streaming is refused:** a model or crew that streams raises before it
    runs, since a streamed token reaches the caller before the output can
    be checked. So is a `step_callback` or `callbacks` on the agent (a
    crew's `step_callback` is set on its agents when it starts): they get
    the model's text during the run. So are memory (the agent's, or the
    crew's) and a `kickoff(artifact=...)`: CrewAI saves the output to them
    before it returns it, so before it is checked.
  - **Structured output:** the structured value CrewAI keeps beside the
    text (`pydantic`, `json_dict`), which another model call may have made,
    is checked too, every field of it: extra and computed fields, root
    models, dataclass fields, and the text a serializer adds in Python or
    JSON mode. A field declared with `exclude=True` (or an `exclude_if`
    that is true for its value, or raises), in the model's class or in a
    pydantic base class whose schema a parent model may serialize it by,
    which the model's normal serialization leaves out and which may hold what should not
    leave the process, is sent to the QWED server only with
    `send_excluded_fields=True` (`VerificationConfig`, `verified_task`, the
    integrations agent's config). A standard dataclass's exclusions are
    read from pydantic's schema for it (through any validator around its
    fields) and from that of every model it is read in; one that no schema
    describes is refused without consent, and the next check asks again. Without it the gate and a blocking
    `verified_task` raise, since the output cannot be checked in full, the
    integrations agent replaces the output with an error message, and a
    `verified_task` that only records sends neither the field nor any
    serialized form of a model that holds it, at any depth; it sends that
    model's other fields, and not the output's text or `json_dict`, which
    may hold the same value; beside a structured value it cannot read, it
    sends nothing (#821). Known limitation: with `output_json`, CrewAI's
    `json_dict` already leaves excluded fields out, but the output carries
    no model class, so a value the model wrote for such a field into the
    text is not recognized.
    QWED reads a bounded set of
    types: text, numbers, booleans, `None`, lists, tuples, sets, `dict`s,
    pydantic models, dataclasses, enums, `bytes`, dates and times,
    `Decimal`, `UUID`, paths, IP addresses and pydantic URLs. A value of
    any other type (a plain object, a lock, a NumPy array, a mapping that
    is not a `dict`, a pydantic secret, of which only the mask could be
    checked, a value that contains itself), or a value that raises while
    it is read (a computed field, a serializer), cannot be shown to
    be checked: the output blocks with `UNVERIFIABLE` or `ERROR`, the
    original error on the exception chain (`UnreadableOutput`). A task with `output_pydantic` or `output_json` whose
    agent returns text blocks, since the task makes that value after the
    check. A set gives one text in every process. What a serializer
    returns keeps its order, which is the order the caller gets, in any
    mode (a serializer can read the mode), wherever it is attached (an
    item type, a type alias) and under an alias; so a set a serializer returns may
    give a different text in another process. The original
    value is handed on. A computed field or serializer is read while the
    output is checked, and more than once (a computed field when the
    fields are read and in each serialization mode, a serializer in each
    mode it runs in): one that has side effects, or reads state that
    changes, can give other text afterwards.
  - `QWEDVerifiedCrew(block_on_failure=...)` (by default on when an agent
    blocks) raises when QWED did not verify the crew's final output, and
    `verified_task(block_on_failure=True)` raises before the callback runs.
    Both take `base_url`, the QWED server (by default
    `http://localhost:8000`), as the agent does. The crew uses only the
    server and key it is given, never its agents': its output holds the
    whole crew's work. A blocking crew whose agents use another server
    than the default, given no `base_url`, raises `ValueError`; an output
    it cannot read raises `QWEDVerificationBlocked` with `ERROR`.
  - From CrewAI 1.5, whose `kickoff` gives the model tools of its own,
    the gate needs CrewAI's tool hooks; a release that should have them
    and does not is refused. Releases before 1.5 give the model only the
    agent's tools and those of `mcps` and `apps`, which are checked before
    each run.
  - `auto_correct=True` warns (`DeprecationWarning`) and has no effect.
  - Not covered: an output a task guardrail of the caller's own replaces
    after the check; the outputs of agents that are not QWED agents (in a
    hierarchical crew, the manager's), where `QWEDVerifiedCrew` checks the
    crew's final output; and CrewAI's event bus, whose listeners (tracing,
    the caller's own) get events with the model's text during a run, as
    LangChain's callbacks do.
  - Regression tests: `tests/test_crewai_block_on_failure.py`.

- **`SchemaVerifier` no longer rounds a claimed amount before comparing it
  ([GHSA-wmqm-r7m7-wqfm](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-wmqm-r7m7-wqfm),
  low, #818).** `verify_ucp_transaction`, and `verify(..., currency=...)`
  for `total`, `tax` and `tax_amount`, rounded the claimed tax and total
  half even to the currency's precision, and only then compared them with
  the computed values. Every currency outside USD, EUR, GBP, INR, JPY, KRW,
  BTC and ETH was read at two decimal places. So a wrong tax or total was
  `VERIFIED`, valid and admitted: below a cent in dollars, and up to 4 fils
  in Kuwaiti dinars (KWD has three decimal places).
  - **No claim is rounded.** An amount finer than the currency's minor unit
    (`subtotal`, `tax`, `tax_amount`, `discount`, `total`) is an `ERROR`,
    whether written as an integer or a float; it was a `WARNING`, and only
    for floats. With a currency, every such field in the instance is
    checked, at any depth and whether or not the schema declares it, with
    `enable_math_delegation=False` too, in both `verify` and
    `verify_ucp_transaction`. A string is not read as an amount by any
    check, so it is not checked against the minor unit.
  - **Only the computed tax is rounded,** once: `subtotal x tax_rate` to the
    minor unit, half even. That is QWED's choice, not the Universal
    Commerce Protocol's, which leaves rounding to the business. The
    verdict's evidence names it (`tax_rounding`) whenever a currency is
    set; with no currency the evidence is as before. The UCP check applies
    it with math delegation off too, as it already did for the total, and
    reads `tax_amount` when there is no `tax`, as the generic total check
    does: a transaction with `tax_amount` was refused with delegation on
    and its tax unchecked with it off. Its schema declares `tax_amount` as
    it does `tax`: a number, not negative. When a transaction gives both
    and they agree, each is checked against the rate (two that differ are
    refused, as below).
  - **Two tax claims must agree.** With a currency, an object anywhere in
    the instance that gives `tax` and `tax_amount` as numbers that differ
    is refused, in `verify` and `verify_ucp_transaction`, with math
    delegation on or off: a total check reads only one of them.
  - **The caller's decimal context does not change a verdict.** The money
    arithmetic runs in a context of its own (exact sums with `Inexact`
    trapped; the one permitted rounding of a computed tax without it), so
    an ambient context that traps `Inexact` or has a small precision no
    longer blocks a valid transaction or rounds a sum.
  - **Totals are added exactly.** The sum is no longer rounded to the
    default 28-digit decimal context, where `10**30 + 1` was read as
    `10**30` (in `verify` with no currency too). A sum too long to add
    exactly is `BLOCKED`, never rounded.
  - **Every ISO 4217 currency with a numeric minor unit is known** (List
    One, published 2026-09-17), with BTC and ETH as before. Any other code,
    including one with no minor unit (XAU, XTS, XXX), one written
    differently (`usd`, `USD `, a look-alike letter, a zero-width
    character), a `str` subclass (the lookup matches the exact type, so the
    subclass's own equality is never called) or a currency that is not
    text, is `UNVERIFIABLE`
    (`schema_verifier.unknown_currency`) when it is the currency the
    amounts would be read in. In `verify` that is the `currency` argument,
    and `None` is still no currency; `verify` read a currency that is not
    text as none (#785). In `verify_ucp_transaction` a currency the
    transaction declares as text takes precedence over the argument, as
    before. A currency that is not text is named by its type only, so no
    method of it runs. `CURRENCY_PRECISION` is that read-only table and is
    no longer read from an instance or subclass.
  - **A wrong amount inside `not`, `oneOf` or `anyOf` is no longer
    discarded.** A wrong total or tax, or an amount finer than the minor
    unit, made the subschema whose property ran the check fail: inside
    `not` that satisfied `not`, and in `oneOf` or `anyOf` another branch
    could then match, so `subtotal` 1 + `tax` 1 with `total` 5 under
    `{"not": {"properties": {"total": ...}}}` was valid and admitted. Such
    an issue now states a fact about the data: when its check runs, it is
    always reported, and whether a subschema matches is decided by its
    other issues only. (In `verify`, the total and tax arithmetic runs only
    with `enable_math_delegation=True`, as before; the minor-unit check,
    the agreement of `tax` and `tax_amount`, and the UCP total and tax
    checks run either way.)
    After the first `anyOf` branch that matches, the later branches run
    only their total and tax checks, so a wrong amount there is still
    reported, and no other validator (a pattern, a bound) runs on a branch
    that cannot change the match. That walk enters keywords under the same
    gates as validation (the type dispatch, an unresolved `$ref`) and
    visits each pair of a value and a subschema once, so a schema that
    reuses a subschema stays linear.
  - **Changed verdicts, refused now:** a total or tax that was rounded to
    match (USD `subtotal` 1.005 with `total` 1.00, CLP `tax` 190.4 with
    `total` 1190); two tax claims that differ; a wrong amount inside `not`,
    `oneOf` or a later `anyOf` branch; and a currency the old table did not
    list now has its own minor unit or is `UNVERIFIABLE`.
  - **Changed verdicts, valid now:** a UCP transaction whose total counts
    its `tax_amount` (the UCP total check read it as 0 and refused it), and
    a sum longer than 28 digits that adds up (it was rounded and refused).
  - **Not changed:** item prices are not checked against the minor unit (a
    unit price can be finer, such as fuel at 3.999), and the input is still
    QWED's flat format in major units, not a UCP checkout's `totals[]` in
    minor units; the docstring now says so.
  - Regression tests: `tests/test_issue_818_ucp_claims_not_rounded.py`.

### Fixed

- **`qwed_sdk.langchain` works on LangChain 1.x (#795).** It imported
  `langchain.callbacks.base` and `langchain.schema`, which LangChain 1.x
  removed, so every class fell back to `object`: the tools were not
  LangChain tools, and passing the callback made `invoke` raise
  `AttributeError`.
  - It imports from `langchain-core` (`tools`, `callbacks`, `outputs`,
    `agents`), tested with langchain-core 0.3.0, langchain 1.0.0 and the
    newest release (langchain 1.7.0, langchain-core 1.9.5, langgraph 1.3.4).
  - Without LangChain the module still imports, but building a tool or the
    callback raises `ImportError` naming `qwed[langchain]`: it never builds
    an object that looks like a guard and checks nothing.
  - `QWEDVerifiedChain` calls `invoke` and `ainvoke`, which runnables have,
    and keeps `run` and `arun` as other names for them. It returns the
    runnable's output as it is (a message keeps its tool calls) and
    verifies its text: a string, or a message whose content is text.
    Anything else is `verified=False`, `UNVERIFIABLE`, and is not sent.
    `ainvoke` sends the QWED request from a thread, off the event loop.
  - `QWEDVerifiedChain(auto_correct=True)` no longer replaces the output: it
    swapped in a `corrected` text that QWED had not verified, and no route
    returns one. It warns (`DeprecationWarning`) and has no effect.
  - Results are logged through `logging`, not printed, so a console that
    cannot encode them no longer makes the callback fail.
  - `QWEDMathTool` and `QWEDCodeTool` take their own arguments
    (`expression=`, `code=`) through `ainvoke` too.
  - The QWED tools of both modules carry the tag `qwed:verifier`, exported
    as `qwed_sdk.langchain.QWED_TOOL_TAG`, kept with any tags the caller
    passes. `qwed_sdk.integrations.langchain.QWEDTool` is otherwise
    unchanged.
  - The `langchain` extra is `langchain-core>=0.3.0` and `langchain>=1.0.0`,
    the releases tested. The docstrings use `create_agent` and `invoke`.
  - CI runs the LangChain tests in a job of their own against those three
    releases, through LangChain itself: a tool in an agent, the callback on
    a model, and the chain wrapper on a runnable. `langchain-core` is in the
    `dev` extra, so the test job builds real LangChain classes too.
- **`qwed_sdk.integrations.crewai.QWEDVerifiedAgent` builds on CrewAI 1.x.**
  CrewAI's `Agent` is a pydantic model, which takes only declared fields,
  so setting `client` raised `ValueError` and the agent could not be built.
  Its fields are declared, and a copy (`Crew.kickoff_for_each`) keeps the
  API key. Its check, which replaces an output QWED did not verify with an
  error message, also runs on `aexecute_task` (`Crew.akickoff`) and on the
  agent's own `kickoff`, which it skipped. On `kickoff` it checks the
  structured answer too (one it cannot read is replaced as well), and a
  refused result keeps no text of the model (its messages, a plan, the
  structured answer). With verification off, `kickoff` returns the result
  as it is.
- The `crewai` extra is `crewai>=1.0.0`, the oldest release tested. CI runs
  the CrewAI tests in a job of their own against crewai 1.0.0 and the
  newest release, through a real crew.

### Changed

- **The Python SDK no longer sends the API key over plain http to another
  machine (#816).** `QWEDClient` and `QWEDAsyncClient` took any `base_url`
  and sent the key, and every query, schema and snippet, as it said: to
  `http://qwed.example.com` in clear text, for anyone on the path to read.
  A client is now made only for `https://`, or for `http://` to this
  machine (`localhost`, a loopback address), the rule the key fetch already
  used (#735); any other `base_url` raises `InsecureTransportError` (a
  `ValueError`, exported from `qwed_sdk`) when the client is made, before
  any request. The host checked is the one httpx asks, so userinfo
  (`http://localhost@evil.example`) and short or numeric loopback forms
  (`127.1`, `2130706433`) do not pass for this machine. The error names
  only the URL's scheme, host and port, never its userinfo, path or query.
  `allow_insecure_http` takes `True` or `False` only.
  - **Upgrading:** a client of a remote server over plain http either moves
    to https, or passes `allow_insecure_http=True` where the network to the
    server is trusted (a private network, a container network). That
    client still does not fetch the server's attestation keys in the clear;
    it pins them (`jwks=`), as before.
  - The integrations (LangChain, LlamaIndex, CrewAI) build their client from
    the `base_url` they are given, so they take `https://` or this machine
    only, and take no `allow_insecure_http`.
