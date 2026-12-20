# Changelog

All notable changes to the QWED Protocol will be documented in this file.
Versions 13.0.0 to 14.0.0 are in [docs/CHANGELOG-archive-13-14.md](docs/CHANGELOG-archive-13-14.md),
11.0.0 to 12.0.0 in [docs/CHANGELOG-archive-11-12.md](docs/CHANGELOG-archive-11-12.md),
9.0.0 to 10.0.0 in [docs/CHANGELOG-archive-9-10.md](docs/CHANGELOG-archive-9-10.md),
and 8.0.0 and earlier in [docs/CHANGELOG-archive.md](docs/CHANGELOG-archive.md).

## [Unreleased]

### Security fixes (advisories)

Two advisories, found in the project's own review. Each is published on
the repository Security tab with the release that carries the fix, so its
link opens from then.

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

## [17.0.3] - 2026-12-16

A patch release. It fixes one advisory found in the project's own review:
about 16 slow requests at once, from any valid API key and below every rate
limit, stopped the whole server for every organisation. A request kept its
database connection while a model or an engine ran, and the next one waited
for a connection on the event loop. Read "Upgrading to 17.0.3" below. No
verdict changes, no `proof_ref` changes, and there is no new setting.

### Upgrading to 17.0.3

- **From 17.0.2:** nothing to change. There is no database change, no token
  format change and no new setting.
- **Three answers change,** all for requests that raced or were not yet
  recorded:
  - two sign-ups for one email or organisation name at the same time: the
    second is answered 400, as when the name was taken before (it was 500);
  - two re-issues of one agent's token at the same time: the one that lost
    is answered 409 (both were 200, and one token did not work). A library
    caller of `AgentRegistry.reissue_agent_token` gets None for it;
  - a poll of a batch (`GET /verify/batch/{job_id}`) shows an item as
    `pending` until its audit row is written.
- **From 16.0.0 or earlier:** "Upgrading to 17.0.0", below, applies as it
  is written. Install 17.0.3 where it says 17.0.0.
- **From before 16.0.0:** also read "Upgrading to 16.0.0", below. Upgrade
  every process that shares the database together, as an earlier server
  cannot verify an audit row a later one wrote; and if you keep `proof_ref`s
  as identifiers, follow its rules for them.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v17@v17.0.3`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v17.0.3`.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 17.0.3 is on PyPI, so its link opens from
then. It affects the server from 8.0.0, the oldest release measured, to
17.0.2, with SQLite and with PostgreSQL; upgrading is recommended.

- **Slow requests no longer stop the whole server
  ([GHSA-cxc2-m85p-hpmg](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-cxc2-m85p-hpmg),
  medium).** A request kept its database connection until it ended, the
  wait for a model or an engine included, and an API key was looked up on
  the event loop. The pool has 15 connections, so with about 16 slow
  requests at once the next one waited for a connection on the event loop,
  and nothing else ran: no request could finish and give its own back.
  `/health` did not answer for 30 seconds or more, and some requests were
  answered 500, for every organisation. Any valid API key could cause it,
  below every rate limit, and so could ordinary load with a slow model. No
  verdict was wrong and no data was disclosed.
  - The connection is given back once the caller is known, before an engine,
    a model or a password hash runs (`release_connection` in
    `core/database.py`).
  - No route waits for the database on the event loop: the key and session
    checks and the routes that only read or write the database run in worker
    threads, and none holds a connection while it waits for a thread. Audit
    entries are appended in a thread of their own, so a slow append does not
    keep other requests from being authenticated.
  - An agent's daily cost is added by the database. It was read and written
    back, so calls that end together, which now can, would have counted once.
  - Two sign-ups for one email or organisation name at the same time: the
    second is answered 400, as when the name was taken before. It was a 500.
  - Two re-issues of one agent's token at the same time: the one that lost is
    answered 409. Both were answered 200, and one of the tokens did not work.
    `AgentRegistry.reissue_agent_token` returns None for it.
  - A poll of a batch (`GET /verify/batch/{job_id}`) shows an item only once
    its audit row is written; until then it is `pending`. It was shown with
    its verdict while the row was still being written, and if that failed
    the verdict had already been given.
  - No other answer changes, and there is no new setting.
  - Regression tests: `tests/test_db_connections_released.py` holds every
    route that uses the database to both rules, and a new route has to be
    added to it.

## [17.0.2] - 2026-12-15

A patch release. It fixes one advisory found in the project's own review:
one authenticated request with a number or a boolean where the statement to
verify belongs (on PostgreSQL also a list) broke its organisation's audit
chain, and every later verification of that organisation was answered 500.
Such a request is now answered 400, and a chain that was broken this way
works again after upgrading, but for the few cases the entry below names.
Read "Upgrading to 17.0.2" below. No verdict on a statement that is text
changes, and no `proof_ref` changes. The soundness eval has 207
known-answer claims, 0 accepted wrongly.

### Upgrading to 17.0.2

- **From 17.0.1:** nothing to change if you send statements as text. There
  is no database change and no token format change.
- **Send the statement as text.** A number, a boolean, a list or an object
  as the `expression` of `/verify/math`, the `code` of `/verify/code`, the
  `query` or `schema_ddl` of `/verify/sql`, or the `claim` or `context` of
  `/verify/fact` is answered 400. A number or `true` as the statement was
  answered 200 with `BLOCKED` before. One `/verify/batch` item whose `query`
  is not text, or of an unknown `type`, refuses the whole batch. The
  `context` of `/verify/math` is still an object, under the rule of 17.0.0
  (#783).
- **If an organisation is answered 500, "audit persistence failed", for
  this reason:** upgrade every replica that shares the database. There is
  no repair to run. A replica still on 17.0.1 or earlier keeps refusing
  while the broken row is the newest in the chain, and can write another.
  An organisation whose broken row is one of the few cases named at the end
  of the entry below is still answered 500 after upgrading, and QWED has no
  tool that repairs it.
- **From 16.0.0 or earlier:** "Upgrading to 17.0.0", below, applies as it
  is written. Install 17.0.2 where it says 17.0.0.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v17@v17.0.2`.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v17.0.2`.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 17.0.2 is on PyPI, so its link opens from
then. It affects the server from 8.0.0 to 17.0.1; upgrading is recommended.

- **A statement that is not text no longer breaks an organisation's audit
  chain
  ([GHSA-j4mp-cg2p-3fpf](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-j4mp-cg2p-3fpf),
  medium).** `/verify/math`, `/verify/code`, `/verify/sql`, `/verify/fact`
  and `/verify/batch` took the statement to verify from a plain object, so
  a number or a boolean could be sent there (on PostgreSQL also a list). The
  audit entry's hash covered that value; the text column stored its text.
  The row never verified again, and as the logger checks the chain's newest
  entry before each append, every later verification of that organisation
  was answered 500, "audit persistence failed", also after a restart. It
  needed one request with a valid API key. No verdict was forged; other
  organisations were not affected.
  - These routes answer 400, "'<field>' must be text", for a statement
    that is not text (`expression`, `code`, `query`, `schema_ddl`, and the
    `claim` and `context` of `/verify/fact`), and `/verify/batch` answers
    400 for an item whose `query` is not text. A missing, null or empty one
    is answered as before.
  - `/verify/batch` also answers 400 for an item of no known `type`; it
    was a 500.
  - The audit logger refuses a `query` or model output that is not text,
    whoever calls it, and reads each row back from the database and
    checks it before committing it: a row that does not give its own hash
    never becomes the head of a chain.
  - **A chain that was broken this way works again after upgrading, with
    no repair to run.** Such a row is verified as the value its stored
    text came from (`7` as the number, `true` or `1` as the boolean,
    `{1,2}` as the list), against the hash it already holds, which is
    under the HMAC. This covers every number and boolean either database
    stored, with each one's own spelling: integers of up to 4300 digits,
    and floats SQLite rounded to 15 digits (`1/3` as `0.333333333333333`).
  - **Edits this cannot detect.** In a row that was broken this way, a
    change from one database's spelling of the hashed value to another's
    still verifies: `0.333333333333333` to `0.3333333333333333` for `1/3`,
    or `1` to `true`. Any other change fails: the text must be, character
    for character, what SQLite or PostgreSQL writes for that value. A row
    whose `query` was text when it was written is not affected: any edit of
    it fails.
  - **Not recovered**, all on PostgreSQL through `psycopg2`: a list that
    mixed text with numbers, a list that mixed an integer with a float
    written without its exponent (`[1, 1e100]`) or beside an infinity
    (`[1, 2.0, Infinity]`), and a list that held `-0.0`. Their text does
    not say which value was sent.
  - **Two conditions.** An integer with more digits than
    `PYTHONINTMAXSTRDIGITS` allows is not read: if you set it below 4300,
    raise it. And SQLite's versions do not all round alike: a float next to
    a rounding tie (about one in 200) may not verify if SQLite was upgraded
    after the row was written.
  - Regression tests: `tests/test_ghsa_j4mp_audit_query_text.py`.

## [17.0.1] - 2026-12-15

A patch release with no code change. It is the first release of the 17 line
that has packages. 17.0.0 was published as a GitHub release before its
soundness eval report was attached, so the publishing workflows refused it
(the eval gate, #705), as they are meant to, and a published release cannot
be changed. No PyPI, npm or crates.io package, no image and no Go tag of
17.0.0 exists. 17.0.1 is the same code, released with its report.
Everything under 17.0.0 below applies to it, the fixes for the two
advisories included: **read "Upgrading to 17.0.0" before upgrading.** The
soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Upgrading to 17.0.1

- **From 16.0.0 or earlier:** "Upgrading to 17.0.0", below, applies as it
  is written. Install 17.0.1 where it says 17.0.0.
- **The advisories** GHSA-w56v-wqrj-8rxc and GHSA-crm4-94g6-xcxx are fixed
  in 17.0.1, the first version with the fixes that can be installed. They
  are published once 17.0.1 is on PyPI.
- **Go:** `go get github.com/QWED-AI/qwed-verification/sdk-go/v17@v17.0.1`.
  There is no `v17.0.0` of the module.
- **GitHub Action:** pin `QWED-AI/qwed-verification@v17.0.1`. The tag
  `v17.0.0` exists and has no image behind it.

## [17.0.0] - 2026-12-15

A major release. It fixes two advisories found in the project's own review:
the server confirmed a Verification Context document whose JSON text names a
key twice, and the Python SDK admitted a `VERIFIED` response that carried no
`proof_ref`. It carries the first part of the context integrity work (#789):
an input that changes a verdict is in its evidence or is refused, never
ignored. That covers the SQL dialect, a maths `context`, the options of the
library's code and schema verifiers, the statement a token signs, and the
environment a `QWEDLocal` result was cached in. The TypeScript, Go and Rust
SDKs rebuild an engine's `proof_ref`, and the TypeScript SDK resolves a
Verification Context document. The major version is for requests that were
accepted and are now refused (a body that names a JSON key twice, a SQL
dialect that is not a dialect's name, a maths `context` the engine does not
apply) and for `qwed_new.core.cache`, which is removed. The Go module path
ends in `/v17`. Read "Upgrading to 17.0.0" below. The soundness eval has 207
known-answer claims, 0 accepted wrongly.

### Upgrading to 17.0.0

- **Send each JSON key once (GHSA-w56v-wqrj-8rxc).** A request body in
  which any object names a key twice is answered 400 on every route that
  reads its body. It was read by its last value before. So is a body that
  holds more than 256 arrays and objects one inside another.
- **Name a real SQL dialect, or none (#556).** `/verify/sql` answers 400 for
  a `dialect` that is null, empty, not text or not a name sqlglot knows; a
  batch SQL item fails. `postgresql` is read as `postgres`, and a known name
  is read in any ASCII case. With no `dialect` the request still verifies as
  SQLite, and the answer carries the warning `sql.dialect_omitted`: say
  which database you mean.
- **Send a maths `context` only where it is applied (#783).** An identity
  (an expression with `=`) takes none; an expression without `=` takes
  `{"domain": "real"}`. Anything else is answered 400 on `/verify/math`,
  and fails a batch maths item. A batch maths item whose `params` is not an
  object fails too.
- **Python SDK: a response must carry a `proof_ref` to be verified
  (GHSA-crm4-94g6-xcxx).** `is_verified` is true only for a `VERIFIED`
  response with a `proof_ref`. Every QWED server from 8.0.0 sends one, so
  this changes nothing against a genuine server.
- **`qwed_new.core.cache` is removed (#788).** Nothing in QWED used it. If
  you imported it, call the engine, or cache its answer yourself under a
  key that names the engine, its inputs, the `qwed` version and the Python
  version (a code verdict depends on the Python that read the code; #782).
  `qwed_sdk.cache`, which `QWEDLocal` uses, is unchanged.
- **Library callers of `CodeVerifier` and `SchemaVerifier` (#785).** Every
  `SchemaVerifier` `proof_ref` changes, and so does a `CodeVerifier` one
  reached with `trusted_modules` or `bound_names`: the options are in the
  evidence now. A `CodeVerifier` name that is not text is a `TypeError`. No
  `proof_ref` a route returns changes for this.
- **`proof_ref` (ADR-006).** For a route's answers, only these change: a SQL
  query verified under a dialect spelled with whitespace around it now has
  the `proof_ref` the plain name gives. A batch maths item with whitespace
  around it keeps its `proof_ref` and has a new `query_hash`: the token
  signs the text that was evaluated (#784).
- **`QWEDLocal` cache (#782).** Entries written by an earlier release are
  not read; the first call after upgrading computes each answer again.
- **TypeScript SDK:** `verifySQL` sends `'postgres'` when no dialect is
  given (it sent `'postgresql'`, which the server refused), and an empty
  dialect is sent as it is and refused.
- **Go SDK:** the module path is
  `github.com/QWED-AI/qwed-verification/sdk-go/v17`. Change the import.
- **GitHub Action:** `fail_on_findings` given as anything but `false` fails
  the step on findings (#794).
- **No database change, and no token format change.** Tokens issued by
  16.0.0 still verify. The server and the SDKs can be upgraded in any order.

### Security fixes (advisories)

Two advisories, found in the project's own review. They are published on the
repository Security tab once 17.0.1 is on PyPI (17.0.0 has no packages), so
their links open from then. GHSA-w56v-wqrj-8rxc affects the server from 7.1.0 to 16.0.0, and
GHSA-crm4-94g6-xcxx the Python SDK from 8.0.0 to 16.0.0; upgrading is
recommended.

- **A request body that names a JSON key twice is refused
  ([GHSA-w56v-wqrj-8rxc](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-w56v-wqrj-8rxc),
  medium).** JSON lets an object name a key twice;
  Python's `json` keeps the last value and other readers keep the first.
  The routes read a body with `json.loads`, so a Verification Context
  document carrying a genuine attestation could have a second `object`
  written in front of the genuine one. `/verification-context/resolve` and
  `/validate` read the genuine members and answered `resolved: true` and
  `valid: true` for text that a first-wins reader reads as another
  statement. No token was forged and no engine verdict changed.
  - **Every route that reads its body now answers 400** for one in which
    any object names a key twice, before the route, its models, an engine
    or the audit trail see it, and before authentication, whatever its
    method and whatever content type it claims. A body that holds more
    than 256 arrays and objects one inside another is refused the same
    way; the bound is QWED's own, as how deep Python's `json` reads
    differs between Python versions. A body that is not JSON, a form or
    an upload among them, is passed on to its route as before, and a route
    that reads no body is not affected.
  - **A change for callers:** a request that named a key twice was read by
    its last value and is now refused. Send each key once.
  - `qwed context resolve` and `qwed context validate` refuse a document
    file that names a key twice (`invalid_document_file`), and
    `qwed context from-diagnostic` such a diagnostic file.
  - The shared document vectors and the TypeScript SDK's tests hold the
    same rule for a document read from text.
  - If you read a Verification Context document from text yourself, read
    it with a parser that refuses a repeated key, or with the SDK's
    functions that take text. In Python:
    `json.loads(text, object_pairs_hook=qwed_new.core.json_text.unique_keys)`.

- **The Python SDK admits nothing without a `proof_ref`
  ([GHSA-crm4-94g6-xcxx](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-crm4-94g6-xcxx),
  low).** `is_admitted`, which decides
  `VerificationResult.is_verified` for every response the SDK builds,
  admitted a `VERIFIED` response with `is_valid` true and no `admission`
  without asking for a `proof_ref`, and admitted `admission: "ADMIT"`
  whatever the status. The server's rule admits only a result with a
  `proof_ref`, and the TypeScript, Go and Rust SDKs already required
  `VERIFIED`, `ADMIT` and a `proof_ref` together.
  - Now nothing is admitted unless `status` is exactly `VERIFIED` and
    `proof_ref` is a non-empty string; an `admission` that is present must
    be exactly `ADMIT`.
  - A genuine server sends a `proof_ref` with every `VERIFIED` result, so
    its answers are read as before. What changes is a response that was
    altered or forged on its way, or that came from another kind of
    server: `is_verified` is now false for it, also in the LangChain and
    CrewAI tools, which follow `is_verified`.
  - A route that decides no admission (`/verify/image`) is still admitted
    by the server's rule when it carries a `proof_ref`.
  - New shared vectors, `sdk-fixtures/admission/is-admitted.json`, read by
    the Python and TypeScript SDKs' tests, so the rule cannot drift again.

### Added

- **TypeScript SDK: resolve a Verification Context document (#781).**
  `computeDocumentProofRef`, `computeDocumentHash` and
  `resolveDocumentProofRef` rebuild a document's `proof_ref` (spec v1.0
  section 3.3) and its document hash (v1.1 section 3) from the document's
  JSON text, read with the SDK's canonical reader. They are tested against
  the vectors the server's tests read
  (`sdk-fixtures/documents/verification-context.json`). Resolving shows
  that a document is whole, not who issued it, and does not check the
  spec's JSON Schema; the README says so.

- **The TypeScript SDK rebuilds a `proof_ref` (#773).** A consumer in
  TypeScript could read `qwed.proof_encoding` but not act on it: only the
  server and the Python SDK had the canonical encoding.
  - `canonicalJson(value)`, `canonicalJsonOfText(text)`,
    `computeProofRef(value)` and `proofRefOfJsonText(text)`, with
    `CanonicalJsonError` (a `reason`) and `PROOF_ENCODING`. Text is read by
    the SDK's own reader, not `JSON.parse`, which keeps the last value of a
    repeated key and rounds integers past 2^53.
  - The Go SDK has the same: `CanonicalJSON`, `CanonicalJSONOfText`,
    `ComputeProofRef`, `ProofRefOfJSONText` and
    `ProofEncodingCanonicalJSON`, refusals wrapping `ErrCanonicalJSON`
    (`ErrNotJSON`, `ErrNonFinite`, `ErrInexactInteger`, `ErrLoneSurrogate`,
    `ErrDuplicateKey`, `ErrUnsupportedValue`). Its own reader too:
    `encoding/json` keeps a repeated key's last value, replaces a lone
    surrogate with U+FFFD and rounds integers past 2^53 in a `float64`.
    A number of any length reads as its nearest double, rounded once:
    `strconv.ParseFloat` caps an exponent at 10,000, so it read
    `0.` + 99,999 zeros + `1e100000`, which is 1, as 0. A `float32` and a
    nil `[]any` or `map[string]any` are refused: each would say two
    things.
  - The Rust SDK has the same: `canonical_json`, `canonical_json_of_text`,
    `compute_proof_ref`, `proof_ref_of_json_text`,
    `PROOF_ENCODING_CANONICAL_JSON` and `CanonicalJsonError` (with
    `reason()`). Its own reader too: a `serde_json::Value` keeps a repeated
    key's last value and reads an integer past `u64` as an `f64`. A
    `Number` is read back from its own text, so a wide integer kept by
    `serde_json`'s `arbitrary_precision` feature is refused, not rounded.
    Rust's formatter can round a tie between two shortest forms up
    (`1000000000000000.25` as `...0.3`); the even one is chosen, as RFC 8785
    asks. Nesting is bounded at 128 arrays and objects, `serde_json`'s own
    limit, as the reader recurses.
  - Shared vectors, `sdk-fixtures/encoding/canonical-json.json`: 70 texts with their
    canonical encodings, written by hand from the spec and RFC 8785 (the
    RFC's own examples, numbers of 100,000 digits, a 768-digit midpoint
    between two doubles, and a tie between two shortest forms among them),
    and 29 texts to refuse. The server's
    tests and the TypeScript, Go and Rust SDKs' read the same file.

### Changed

- **An option that changes a library verifier's verdict is in its evidence
  (#785).** Hardening, for callers of the library; the server's routes use
  the default configuration and their answers are unchanged.
  - `CodeVerifier(trusted_modules=..., bound_names=...)` changes which code
    is admitted, and neither was in the evidence, so two configurations
    gave one `proof_ref` for verdicts reached under different rules. A
    configuration that is not the default is now named in the evidence of
    `verify_code`, `verify_python_deep` and `verify_batch`, under
    `configuration`, as sorted lists.
    A name that is not text is now a `TypeError` when the verifier is built:
    it named no module and no variable, and its text need not be the same
    twice. The code sandbox answers UNVERIFIABLE for a context whose key is
    not text.
  - `SchemaVerifier`'s evidence, and `verify_ucp_transaction`'s, name
    `strict`, `currency` and `enable_math_delegation`.
  - **`proof_ref` (ADR-006):** every `SchemaVerifier` `proof_ref` changes,
    and so does a `CodeVerifier` one reached with `trusted_modules` or
    `bound_names`. No route returns either: `SchemaVerifier` has no route,
    and the routes build `CodeVerifier` with neither option. A
    `CodeVerifier` `proof_ref` under the default configuration, and so
    every `proof_ref` of `/verify/code`, is unchanged.

- **What `QWEDLocal` caches is bound to the environment that computed it
  (#782).** Hardening; no supported release served a stale verdict. A cached
  answer was found by the exact query, the provider, the model and a policy
  constant bumped by hand, so a release that tightened `CodeVerifier`
  without the bump would have answered `SAFE` from the cache for up to 24
  hours, and 16.0.0 returned a `proof_ref` that 15.0.1 had cached, in the
  earlier encoding.
  - The cache key of `verify_code`, `verify_math` and `verify_logic` now
    also holds the Python version, implementation and platform, the installed
    `qwed_sdk` and `qwed_new` versions, and the engine's library (SymPy for
    maths, Z3 for logic). A change of any is a miss: after an upgrade or a
    downgrade, nothing cached before is read.
  - When one of those versions cannot be read, the answer is computed and
    not cached.
  - `verify_code`'s evidence has `proof_encoding`, which says how its
    `proof_ref` was computed.
  - Everything cached before this release is a miss once. No API change;
    the exact-query binding of 13.0.2 (GHSA-44m4-j26j-rg3w) is as it was.

- **A key named twice in one object is refused by the canonical encoding
  (#773).** `canonical_json_of_json_text` kept the last value, as
  `json.loads` does, so the hash was of text that says something else. RFC
  8785 reads I-JSON, which has no repeated keys. An engine's evidence text
  with one (none writes it) is hashed as given, with no encoding named, as
  for any text the encoding cannot hold. Every other `proof_ref` is
  unchanged.

### Removed

- **`qwed_new.core.cache` is removed (#788).** The module
  (`VerificationCache`, `RedisCache`, `get_cache`, `cached_verify`,
  `CacheBackendMode`) had no caller in the server, the SDKs, the
  integrations or any other QWED repository; only its own tests imported
  it, and no route served a result from it. Its key left out the engine,
  the result type and the QWED version, so a caller of the library could
  be answered with another engine's result for the same text, or with one
  from before an upgrade.
  - **Breaking for a library caller who imports it:** the import now
    fails. Nothing replaces it; call the engine, or cache its answer
    yourself under a key that names the engine, its inputs, the `qwed`
    version and the Python version.
  - Also removed from `qwed_new.core.redis_config`, which only that module
    used: `invalidate_redis_client`, `CacheKeys.verification_key` and
    `CacheKeys.VERIFICATION`, and the result lifetimes of `CacheTTL`. Rate
    limiting still uses Redis as before.
  - The SDK's own result cache, `qwed_sdk.cache` (used by `QWEDLocal`), is
    another module and is unchanged.

### Fixed

- **`fail_on_findings` fails closed (#794).** The action compared the input to
  `"true"` by exact match, and every other value turned the gate off: `no`,
  `0`, `off`, `False`, `yes`, `1`, an empty value. Only `false` turns it off
  now, in any case and with surrounding spaces ignored; any other value,
  including `no`, `0`, `off`, `yes`, `1` and an empty one, leaves the gate on.
- **A console that cannot show a status line no longer ends a `verify_*` call
  (#651).** `QWEDLocal` wrote its status lines with emoji; a redirected
  Windows stream under cp1252 raised `UnicodeEncodeError` from `print`, and
  the error left `verify_logic` instead of a result. The lines now go through
  `_status()`, which writes the same line with the characters the stream
  cannot take replaced, and drops the line when even that fails — a closed
  pipe (`OSError`), a bad encoding name (`LookupError`) or an invalid value
  (`ValueError`) included. It no longer takes the name of the builtin, so a
  later `print(..., file=sys.stderr)` keeps its arguments.
- **A maths `context` is applied or refused, never ignored (#783).**
  `/verify/math` read one key of `context` on one path and dropped the rest
  without a word. `sqrt(x**2) = x` with `{"assume": "x > 0"}` was answered
  disproven, with the same `proof_ref` as without it: true for unrestricted
  `x`, and not the problem asked. It failed closed: no claim was admitted
  that should not be.
  - No context is applied to an identity (an expression with `=`), which is
    decided for unrestricted symbols, so any key there is refused,
    `{"domain": "real"}` included. An expression without `=` applies
    `{"domain": "real"}` and refuses every other key and value. No context,
    `null` and `{}` are the same.
  - **A caller who sends a context the engine does not apply now gets a
    refusal.** `/verify/math` answers 400 and names the key; a
    `/verify/batch` maths item fails with no verdict;
    `/verification-context/from-diagnostic` answers `inputs_invalid`
    (`BLOCKED`) and does not run the engine; the engine called directly is
    `BLOCKED` with `math.unsupported_context`. No SDK sends a maths context.
  - A batch maths item applies `{"domain": "real"}` in `params.context`, as
    the route does; it was ignored there.
  - An answer reached under a context names it in
    `developer_fields.context_applied`.
  - QWED does not apply assumptions: a claim that holds only under one
    (`x > 0`) cannot be sent as an identity with the assumption beside it.
  - No `proof_ref` changes.

- **A token signs the statement its engine evaluated (#784).** A verdict
  token's `query_hash` is the SHA-256 of what the verdict is about.
  - **Batch maths:** a `/verify/batch` maths item was evaluated without the
    whitespace around it and signed with it. It signs the text it
    evaluates, as `/verify/math` does. **`query_hash` changes** for a batch
    maths item written with whitespace around it; a token issued for one
    before did not match the text evaluated. Its `proof_ref` is unchanged.
    To restate such a token on `/verification-context/from-diagnostic`,
    send the text evaluated, which the item's answer gives in
    `developer_fields.query`; the item's text with its whitespace is
    answered `BLOCKED`.
  - **Natural-language maths and logic:** the signed statement, and the
    logic evidence, were built from the response after it is made safe to
    display (markup removed, `& < > " '` escaped). No signed token was found
    with a changed statement, as the maths engine, the maths whitelist and
    the logic DSL each refuse text the sanitiser would change, but nothing
    else kept it so. Both now come from what the engine was given. What a
    response shows is made safe as before. No `proof_ref` or `query_hash`
    changes for a result these routes return today.

- **A SQL dialect that is not a dialect's name is refused, not read as
  another one (#556).** A SQL verdict holds for one dialect, and the dialect
  is in the evidence, but a `dialect` of `null` or `""` was read as
  sqlglot's generic dialect, which is no database's, and the verdict did not
  say so. Hardening and correctness: no query was found admitted that every
  one of SQLite, PostgreSQL and MySQL refuses.
  - `/verify/sql` answers 400 for a `dialect` that is null, empty, not text
    or not a name sqlglot knows; a `/verify/batch` SQL item fails with no
    verdict; `/verification-context/from-diagnostic` does not run the engine
    (`inputs_invalid`, `BLOCKED`). `SQLVerifier.verify_sql` returns `BLOCKED`
    with the new `sql_verifier.unsupported_dialect`; `verify_batch` is
    `BLOCKED` in its usual shape, each result with that constraint.
    `SQLGuard.verify_query` refuses with `UNSUPPORTED_DIALECT`.
  - A name is plain ASCII: a no-break or zero-width space beside it, a
    letter from another script (`ѕqlite` with a Cyrillic `ѕ`) and settings
    after it (`"mysql, normalization_strategy = lowercase"`) are refused.
    Some of these were read as the dialect before.
  - A known name is read in any ASCII case, with ASCII whitespace around it,
    and `postgresql` is read as `postgres`. `SQLITE`, `MySQL` and
    `postgresql` were refused before as unknown.
  - Every SQL answer has the dialect used in `developer_fields.dialect`.
  - Without `dialect`, `/verify/sql` and batch SQL items still verify as
    SQLite, and the answer now has `warnings` with the code
    `sql.dialect_omitted`: the verdict holds for SQLite only. A later major
    release requires `dialect`. `QWEDClient.verify_sql` sends `"sqlite"`
    unless told otherwise, so it gets no warning; pass your database's
    dialect. `SQLVerifier` and `SQLGuard` still default to `postgres`.
  - **TypeScript SDK:** `verifySQL` sent `'postgresql'` when no dialect was
    given, a name the server refused, so every such call was `BLOCKED`. It
    sends `'postgres'`, and an empty dialect is sent as it is and refused,
    not replaced by the default. A released TypeScript SDK still sends
    `'postgresql'` for a dialect that is missing or empty, and a server with
    this change verifies it as PostgreSQL.
  - **CrewAI and LangChain:** `QWEDSQLTool(dialect="")` and
    `QWEDVerificationCallback(sql_dialect="")` replaced an empty dialect
    with `"sqlite"`. It is sent as it is and refused; only `None` is
    `"sqlite"`.
  - **`proof_ref` (ADR-006):** the evidence holds the one name, so a query
    verified with `" sqlite"`, `"sqlite "` or another spelling with
    whitespace around it has a new `proof_ref`, the one `"sqlite"` gives; a
    token issued for such a spelling is `not_reproduced` on
    `from-diagnostic`. `SQLVerifier.verify_batch` is the same. A `proof_ref`
    for a dialect given by its exact name, or not given, is unchanged.

- **Badges escape every value they show (SnykCode `python/XSS`).**
  `qwed_new.api.badges` put the label, message, color, status and engine
  into its SVG as given, so `/badge/custom?message=<script>...` returned an
  SVG that runs script when a browser opens it, and a quote in the label or
  color added an `onload` attribute. The QWED server does not mount this
  router and never has, so no QWED deployment served it; an application that
  mounted `create_badge_router()`, or called the badge functions with
  untrusted values, did.
  - Text is XML-escaped, quotes too. A label, message, status or engine that
    is not a string, holds a character XML 1.0 cannot (a control character,
    U+FFFE, U+FFFF or a lone surrogate), or is longer than 100 characters
    (`MAX_BADGE_TEXT`) is refused (`BadgeError`). The limit is on the
    caller's value, before a badge lowercases a status or puts `QWED ` before
    an engine. The routes answer 400 with a fixed message, or 422 for
    `/badge/custom` text over the limit.
  - A color must be `#rgb` or `#rrggbb`; an empty one is refused, and only
    an omitted one gets the preset.
  - Every badge response carries `Content-Security-Policy: default-src
    'none'` and `X-Content-Type-Options: nosniff`.
  - Tests: `tests/test_badges_svg_escaping.py` (markup, quotes, comments,
    CDATA, entities, look-alikes, zero-width and control characters, the
    length limit, colors, and each route mounted in an application).

## [16.0.0] - 2026-12-11

A major release. It finishes #578: an audit record can be re-checked from the
record itself. Each row stores the engine releases of the server that wrote
it and the evidence its `proof_ref` hashes; every engine's `proof_ref` is in
one canonical encoding, named in the token; a stored token is checked at its
record's time; and a signed checkpoint of the chain head shows when the
newest entries were removed. The major version is for one change: **the same
evidence now gives a different `proof_ref` than in 15.0.1**, and
`proof_ref` is a public field. [ADR-006](docs/adr/ADR-006-proof-ref-versioned-commitment.md)
records what a `proof_ref` is from now on: a commitment to evidence under a
named encoding, not a permanent identifier. SymPy and SQLGlot are capped
below their next major, and `API_KEY_SECRET` is no longer required. The Go
module path ends in `/v16`. Read "Upgrading to 16.0.0" below. No advisory is
fixed in this release. The soundness eval has 207 known-answer claims, 0
accepted wrongly.

### Upgrading to 16.0.0

- **`proof_ref` values change (#578).** An engine's `proof_ref` was SHA-256
  of `json.dumps(evidence, sort_keys=True)` (and, on the natural-language
  maths path, of a Python dict repr). It is now SHA-256 of the evidence in
  the canonical encoding of spec v1.0 section 3.3 (no whitespace, keys
  sorted by UTF-16 code units, non-ASCII kept, numbers as RFC 8785 writes
  them), and the verdict's token says so: `qwed.proof_encoding` is
  `"canonical-json-1"`. Almost every result with evidence gets a new value
  for the same evidence. Unchanged: evidence given as a string (hashed as
  given), evidence the canonical encoding cannot hold (hashed as before,
  with no `proof_encoding` in the token), and the `proof_ref` and
  `document_hash` of Verification Context documents (canonical since spec
  v1.0).
- **What a `proof_ref` is** ([ADR-006](docs/adr/ADR-006-proof-ref-versioned-commitment.md)).
  A commitment to the evidence under the encoding its token names, immutable
  for its record. It is not a version-independent identifier: a later
  encoding or hash algorithm gives new values, under a new name, in a major
  release.
- **Records made before 16.0.0** are not rewritten and still verify:
  - an audit row keeps its `proof_ref`, and its entry hash still verifies;
  - a token keeps its `qwed.proof_hash`. With no `qwed.proof_encoding`, it
    is read as the earlier encoding: `/verification-context/from-diagnostic`
    re-runs the engine and compares in that encoding;
  - the SDKs of 15.0.1 and earlier verify 16.0.0 tokens: the token format
    is still 1.1, and they ignore the claim they do not know.
- **If you keep `proof_ref`s as identifiers** (deduplication, a lookup key,
  a join between systems): from 16.0.0 the same evidence has another value.
  - Identify a verification by its record: the audit entry's id, or the
    token's `jti`.
  - Compare a `proof_ref` only with its own token's `qwed.proof_hash`, or
    with a hash you compute from the evidence in the encoding the token
    names. Do not compare values of different encodings.
  - To link records of the same evidence across the change, recompute from
    the evidence. Rows written from 16.0.0 store it (`proof_evidence`) when
    it is at most 64,000 characters; for longer evidence the row records
    only its length (`proof_evidence_chars`), so keep that evidence yourself
    if you need to link it. Rows written before 16.0.0 store none, so their
    old values cannot be mapped to new ones.
- **Upgrade every process together.** Do not run 15.0.1 and 16.0.0 side by
  side behind one load balancer or on one database:
  - a 15.0.1 server cannot verify an audit row 16.0.0 wrote (its entry hash
    covers `engine_versions` and `proof_evidence`, as with #484, #307 and
    #528), so `verify-trail` reports it as failed;
  - a 15.0.1 server given a 16.0.0 token at
    `/verification-context/from-diagnostic` recomputes the `proof_ref` in
    the earlier encoding, finds it differs, and answers `BLOCKED`
    (fail-closed, never a looser match).
- **Database:** the new nullable columns `VerificationLog.engine_versions`,
  `proof_evidence` and `proof_evidence_chars` are added at startup; there is
  no migration to run.
- **Dependencies (#583):** `sympy>=1.13,<2` and `sqlglot>=28.0.0,<31`.
  Installing 16.0.0 into an environment with a release outside these ranges
  replaces it with one inside them. SymPy 1.12 is no longer allowed (it read a claimed `0.0` in a
  matrix as an exact zero).
- **`API_KEY_SECRET`** (#670) is ignored if set, and no longer required.
- **New, optional:** `GET /audit/checkpoint` and `POST /audit/checkpoint/check`
  (admins), the token type `qwed-checkpoint+jwt`, `at` on the Python, TypeScript,
  Go and Rust SDKs' attestation checks, and the CLI commands
  `qwed audit checkpoint` and `qwed audit check-checkpoint`. Nothing existing
  needs them.
- **Go:** import `github.com/QWED-AI/qwed-verification/sdk-go/v16`.
- **Docker:** images are signed, as from 15.0.0; `SECURITY.md`, "Verifying
  the server image", says how to check one.
- **Not yet:** the TypeScript, Go and Rust SDKs cannot rebuild a canonical
  `proof_ref` from evidence, or read a checkpoint (#773).

### Removed

- **`API_KEY_SECRET` is no longer required (#670).** `Settings` refused to
  load without it, and nothing read it: API keys and agent tokens are keyed
  with `QWED_API_KEY_LOOKUP_SECRET`, sessions with `QWED_JWT_SECRET_KEY` and
  the audit chain with `QWED_AUDIT_SECRET_KEY`, each still required where it
  is used. On a fresh install `qwed init` and `qwed doctor` import the
  settings first, so both stopped before init could generate the server's
  secrets. The variable is ignored if set, so an existing `.env`, Compose
  file or Kubernetes secret keeps working; it is gone from the examples,
  Compose, the Kubernetes secret example, the Dockerfile's notes, the README
  and CI.

- **The unused `passlib` dependency.** Nothing imports it: passwords are
  hashed with `bcrypt` directly, and API keys with keyed HMAC-SHA256
  (`hash_api_key`). Dependabot offered passlib 1.9.6, whose
  PyPI project now points to a fork (`notypecheck/passlib`) that published
  its first releases on that name in November 2026, after 1.7.4 in 2020. A
  password-hashing package that QWED does not use should not take that
  change into the server image.

### Added

- **A signed checkpoint of the audit chain head (#578).** The chain
  detected an edited, reordered or removed entry between the ones that
  remain, but not the removal of the newest ones: the shorter chain still
  verified, and nothing in QWED kept its head anywhere else.
  - `GET /audit/checkpoint` (admins) verifies the organisation's trail and
    signs its newest chained entry (id and hash) and the number of chained
    entries up to it, as a `qwed-checkpoint+jwt` token (format 1.0, ES256,
    the attestation key). A trail with a failed entry, or with no chained
    entry, gets none (409). Keep it outside the database.
  - `POST /audit/checkpoint/check` (admins) says whether the trail still
    holds one: the checkpoint verifies (now, or at `at`, its `issued_at`,
    for a kept one), names this organisation, and the trail still has its
    head entry, unchanged, and exactly its number of chained entries up to
    it. Otherwise `reason` says which failed; `trail_verifies` says whether
    every chained entry verifies now.
  - `qwed audit checkpoint --server URL --output FILE` (an admin's token in
    `--token` or `QWED_ACCESS_TOKEN`) saves one; it sends the token only over
    https or to this machine, and does not overwrite an existing file.
  - Offline: the Python SDK's `verify_checkpoint` and `checkpoint_holds`
    (against the rows of `/audit/export`), and `qwed audit check-checkpoint
    CHECKPOINT --export CSV (--jwks-file | --server)`. One export holds at
    most 1,000 rows, so a longer trail is checked on the server or with
    joined exports. The TypeScript, Go and Rust SDKs do not read checkpoints.

- **A token kept with a record can be checked after it has expired
  (#578).** Attestations live for 24 hours by default and 30 days at most,
  and every check refused an expired one, so a token stored with an audit
  row stopped verifying long before the row was read, even with the key
  that signed it.
  - The server's `verify_attestation`, the Python SDK's `verify_attestation`
    and `verify_document_attestation` (and the clients' methods), the
    TypeScript SDK's `verifyAttestation`, the Go SDK's `VerifyAttestation`
    and the Rust SDK's `verify_attestation` take a time to check the token
    at: `at` (Unix seconds, or a timezone-aware `datetime` or a `Date`),
    `AttestationOptions.At`, `AttestationOptions::at`, each kept as precise
    as given. `qwed context validate` and `resolve` take `--at` (Unix
    seconds, a fraction allowed, or an ISO 8601 time with its offset), and
    so do `/verification-context/validate` and `/resolve` (`at` in the body,
    a number) and the Python clients' `validate_verification_context` and
    `resolve_verification_context`, which check it locally and send it.
  - At that time the token must have been issued (`iat`), valid (`nbf`,
    where it has one) and not yet expired (`exp`), each widened by the
    leeway; and the time cannot be later than now, whatever the leeway. The
    signature, key, issuer, format and what the token binds are checked as
    without it. Check a stored token at its row's time, which the audit
    chain covers, never at a time the token or its holder gives.
  - Changed for callers that do not pass a time either: a leeway that is
    not a finite, non-negative number of seconds a float can hold is
    refused by the Python and TypeScript SDKs (a NaN leeway made every time
    check pass), a negative one by the Go SDK, and a `now` that is not a
    finite number by the TypeScript SDK.
  - The key that signed it must still be in the JWKS given: run the server
    with a configured signing key (`QWED_SIGNING_KEY`, the same on every
    replica), since an ephemeral one is replaced on every restart, and save
    its JWKS before rotating it. The four SDK READMEs say so.
  - The Python SDK compares these times exactly (as fractions), so no
    rounding moves a time across a bound and no number too large for a
    float raises; `--at` keeps up to nine decimal places as written.

- **An audit row stores what its `proof_ref` is the hash of (#578).** A row
  stored the result, with its `proof_ref`, but not the evidence the
  `proof_ref` is the SHA-256 of, so the `proof_ref` could not be rebuilt
  from the row; every string in the result was cut to 1,000 characters; and
  `/verify/code` stored the first 200 characters of the code as the row's
  query, though the `proof_ref` and the token bind all of it.
  - Every VERIFIED result carries the text its `proof_ref` hashes (the
    evidence in the encoding the token names, or the earlier one). The new
    nullable `VerificationLog.proof_evidence` stores it up to 64,000
    characters (`MAX_STORED_PROOF_EVIDENCE_CHARS`, the row's own bound, #339),
    and `proof_evidence_chars` its length either way, so a longer one is
    recorded as not stored, not missing. A row without a `proof_ref` has
    neither. Every route, the agent route and batch items store it; the
    natural-language routes take it from the control plane only if its
    SHA-256 is the `proof_ref`.
  - Both are covered by the entry hash. Rows hashed before still verify
    while both are null; setting either on such a row, or changing or
    clearing either on a newer one, fails verification. As before, an older
    release cannot verify a row hashed this way: upgrade every process
    together.
  - `/audit/logs/{log_id}` and both CSV exports return both. An existing
    database gets the columns at startup.
  - `/verify/code` stores the whole code as the row's query, as every other
    route stores its statement. The audit log, and its exports, now hold the
    whole code (and the evidence holds it too, up to the bound), where they
    held its first 200 characters: treat them as being as sensitive as the
    code sent to `/verify/code`.
  - Strings in the stored result are kept whole while the row fits its
    64,000 characters, and cut to 1,000 only when it does not, so the row
    keeps its structure (status, `proof_ref`) rather than becoming a
    preview.

- **Each audit row records the engine releases installed in the server
  that wrote it (#578).** A row carried QWED's own version
  (`verifier_version`, #484) and nothing about SymPy, SQLGlot or z3-solver,
  though within the ranges #583 allows one QWED version can run different
  releases of them, and they decide verdicts. The value is the process's
  inventory, the same on every row whether or not the route ran a given
  engine. It does not say which engine ran; nor does the row's `domain`,
  which is the label the writer passed (the route's verification type, or
  the audit seed's sample label), stored as given.
  - The new nullable `VerificationLog.engine_versions` holds the Python,
    SymPy, SQLGlot and z3-solver releases of the process that wrote the row
    (`core/engine_versions.py`), as canonical JSON text (sorted keys, no
    whitespace), with the distribution names `requirements-server.txt` and
    the eval report use; an engine that is not installed is null. Every
    writer gets it, in or outside a request.
  - The entry hash covers that text. Rows hashed before it was covered still
    verify while it is null; setting it on such a row, or changing or
    clearing it on a newer row, fails verification. As with #484, #307 and
    #528, an older release cannot verify a row hashed this way: upgrade
    every process together.
  - `/audit/logs` and `/audit/logs/{log_id}` return it as stored text, as
    they return `verification_result`, and both CSV exports have an
    `Engine Versions` column. It is null (an empty cell) on older rows.
  - An existing database gets the column at startup (`add_missing_columns`).
    Each column is now added in a transaction of its own: two workers
    starting together against a database that lacks a column could both
    try to add it, and the second `ALTER` stopped that worker's startup. A
    failed `ALTER` is not an error when the column is there after it; any
    other failure still stops startup.

### Changed

- **Every engine's `proof_ref` is in one canonical encoding, and the token
  names it (#578).** A `proof_ref` was SHA-256 of
  `json.dumps(evidence, sort_keys=True)`, whose separators, ASCII escaping
  and float spelling are Python's, and the natural-language maths path
  hashed `str(evidence)`, a Python dict repr. A checker in Go, Rust or
  TypeScript could not rebuild either without copying Python.
  - A dict of evidence is now hashed in the canonical encoding Verification
    Context documents already use (spec v1.0 section 3.3: no whitespace,
    keys sorted by UTF-16 code units, non-ASCII kept, numbers as RFC 8785
    writes them), `verification_context.canonical_json`. This covers maths,
    natural-language maths (no longer its repr), logic, code, SQL, schema
    and UCP, image, fact, the batch aggregate and the compliance export.
  - The verdict's token signs how: `qwed.proof_encoding` is
    `"canonical-json-1"`. It is an added claim of token format 1.1; a
    verifier that does not know it ignores it, and `qwed.proof_hash` is
    still the answer's `proof_ref`. The Rust (`QwedClaims`), Go
    (`QWEDClaims`) and TypeScript SDKs' verified claims have an optional
    `proof_encoding`, empty where the token names none; the four SDK
    READMEs say how a `proof_ref` is computed.
  - Evidence the encoding cannot hold (a non-finite number, an integer no
    IEEE-754 double holds exactly, a lone surrogate) keeps the earlier
    `json.dumps` hash, and its token names no encoding. No verdict changes:
    what was refused before is refused, what was VERIFIED stays VERIFIED.
    Evidence nested too deeply to encode is refused (schema and UCP verdicts
    are then BLOCKED, as for evidence they cannot normalize), never hashed
    the earlier way: how much stack is left depends on the caller.
  - `/verify/natural_language`, its agent route and its batch items name
    the encoding too: the control plane passes it beside the diagnostic
    dict, and the route takes only `canonical-json-1` from it.
  - **Values change.** The same request gives another `proof_ref` than
    before, and so does a compliance export regenerated for the same
    period. A stored `proof_ref` from an earlier release is SHA-256 of
    `json.dumps(evidence, sort_keys=True)` (of `str(evidence)` for
    natural-language maths). The SDK contract fixtures carry the new values,
    and a test now pins the maths and code ones.
  - Re-verification (`/verification-context/from-diagnostic`, #733) checks
    a token that names the encoding against the fresh result's canonical
    `proof_ref`, and one that names none (issued before this change, valid
    for up to 30 days) against the `proof_ref` the earlier encoding gives.
    A token that names any other value reproduces nothing. Mixing them
    (a canonical `proof_ref` under a token that names none, or the reverse)
    does not reproduce either.
  - Unchanged: a `proof_data` string is still hashed as given and names no
    encoding, so the agent-state guard's `proof_ref` is still the hash of
    the bytes it commits, and `LogicVerifier`'s library results still hash
    their assertion list.

- **SymPy and SQLGlot are bounded, and CI tests the releases the image runs
  (#583).** Both decide verdicts, and `pyproject.toml` let an install take
  any release from a floor upward, so two installs of the same QWED version
  could decide the same input differently, and CI, which installed from it,
  tested whatever was newest: sqlglot 30.39.0 failed every pull request the
  day it came out (#761).
  - `pyproject.toml` caps each below its next major: `sympy>=1.13,<2` and
    `sqlglot>=28.0.0,<31`.
  - CI's test jobs, CircleCI and the benchmarks install the releases
    `requirements-server.txt`, the server image's lock, pins (now sympy
    1.14.0 and sqlglot 30.35.0), read by `scripts/engine_versions.py`. A new
    release reaches CI and the image through its own Dependabot pull
    request; each engine is offered alone.
  - A new job, "Tests on the lowest SymPy and SQLGlot pyproject.toml
    allows", installs the floors and runs the evals and the suite.
  - The release's soundness eval (`eval.yml`) installs the commit with the
    releases its own lock pins, and its report (`eval-results.json`) names
    the installed SymPy, SQLGlot and z3-solver under `engines`.
  - **Behaviour change:** SymPy's floor is 1.13, not 1.12. SymPy 1.12 reads
    a claimed `0.0` in a matrix as the integer 0, so
    `verify_matrix_operation` decided such a claim as an exact zero: `DISPROVEN`
    for a non-zero result, where 1.13 and later give `INCONCLUSIVE`.

## [15.0.1] - 2026-12-09

A patch release. It fixes one advisory found in the project's own review:
one authenticated `/verify/sql` request could hold the server for minutes
or hours, because `SQLVerifier` took time more than linear in the query in
several places and a lot of time in its length everywhere. A query longer
than 20,000 characters, or whose syntax tree has more than 5,000 nodes, is
now `BLOCKED` unread. BigQuery's `IEEE_DIVIDE`, which sqlglot 30.39.0
parses into a kind of its own, is admitted. Read "Upgrading to 15.0.1"
below. No other verdict on a query that is read changes, and no `proof_ref`
changes. The soundness eval has 207 known-answer claims, 0 accepted wrongly.

### Security fixes (advisories)

One advisory, found in the project's own review. It is published on the
repository Security tab once 15.0.1 is on PyPI, so its link opens from
then. It affects versions 7.2.3 to 15.0.0; upgrading is recommended.

- **One `/verify/sql` request can no longer hold the server for minutes or
  hours
  ([GHSA-9973-rqj8-466h](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-9973-rqj8-466h),
  medium).** `/verify/sql` runs the verifier on the event loop, so one
  authenticated request stopped every route; `/verify/batch`,
  `/verify/code` with SQL, `/verification-context/from-diagnostic` and
  `SQLGuard` each held a thread.
  - **Executable comments.** MySQL executable comments (`/*!`, `/*!NNNNN`,
    `/*M!`) were found with a pattern whose lazy body, at an opener with no
    `*/` after it, read to the end of the query, and again at each later
    opener: 80,000 characters took 23 seconds. They are found by a scan
    that stops at the first opener with no `*/` after it
    (`qwed_new.core.sql_executable_comments`). What is expanded is
    unchanged.
  - **Stars.** With a schema, the check of `*` against sensitive columns
    read every table of the SELECT again for each `*`: `SELECT *, *, ...`
    of 12,000 characters took 18 seconds. Each SELECT's tables are worked
    out once; what is found is unchanged.
  - **CTE names.** The table check walked up from each table to see whether
    a CTE of its name was in scope, also where no CTE has that name. A name
    no CTE has is no longer looked up.
  - **A bound on the work.** sqlglot's column qualification, which the
    schema check runs, is itself more than linear in the syntax tree, and
    every step costs time in the query's length: a 1 MB list of values took
    47 seconds. A query longer than 20,000 characters, or whose syntax tree
    has more than 5,000 nodes, is now `BLOCKED` unread
    (`sql_verifier.query_too_large`); `SQLGuard` refuses one longer than
    20,000 characters (`QUERY_TOO_LARGE`). The largest query read took at
    most 1.5 seconds on a laptop with sqlglot 30, and 6 with sqlglot 28.0.0,
    the oldest `pyproject.toml` allows. The bounds are not part of a
    verdict's proof, so a `proof_ref` of 15.0.0 is unchanged.
  - Regression tests: `tests/test_ghsa_9973_sql_executable_comment_linear.py`
    and `tests/test_ghsa_9973_sql_work_bounds.py`.

### Upgrading to 15.0.1

- **A SQL query past the size bounds** is `BLOCKED` and not admitted, where
  it was analysed: longer than 20,000 characters as sent, before executable
  comments are expanded, or whose parsed tree, after they are expanded, has
  more than 5,000 nodes (about 15 KB of SQL). The constraint is
  `sql_verifier.query_too_large`; `SQLGuard` answers `QUERY_TOO_LARGE`. To
  change the bounds: `SQLVerifier(max_query_chars=..., max_ast_nodes=...)`
  and `SQLGuard(max_query_chars=...)`. A larger bound costs time on every
  query that large.
- **BigQuery's `IEEE_DIVIDE`** is admitted, where it was refused (below).
- Nothing else changes: the same verdicts and `proof_ref`s for every other
  query that is read. The SDK clients (Python, TypeScript, Go, Rust) have no
  API changes; `SQLVerifier` and `SQLGuard` take the new bounds as optional
  arguments. The Go module path stays `/v15`.

### Fixed

- **SQL with sqlglot 30.39.0.** That release parses BigQuery's
  `IEEE_DIVIDE` into a function kind of its own (`ieeedivide`), which the
  catalogue had not sorted, so a call to it was refused and the catalogue
  test failed wherever it is installed, CI and CircleCI among them.
  `IEEE_DIVIDE(x, y)` divides `x` by `y`, giving an infinity or NaN where
  `SAFE_DIVIDE` gives NULL: it computes only from its arguments. It joins
  `TYPED_FUNCTIONS` and, for older sqlglot that reads it by name,
  `KNOWN_VALUE_FUNCTIONS`, both tied to BigQuery; in any other dialect a
  bare call runs whatever routine the database holds under that name, so it
  is refused there. On 30.39.0 a call with other than two arguments is
  refused; older sqlglot reads it by name and admits it in BigQuery, as for
  `ST_GEOGPOINT`. The database refuses such a call.

## [15.0.0] - 2026-12-08

A major release. It finishes the review of where QWED depends on
cryptography (#741). An SDK client can pin the server's keys, and no longer
fetches them over plain http from another machine, so a client of a remote
server over `http://` must pin them to verify an attestation. A verdict's
token says which QWED version decided it, which deployment issued it and for
which organisation, and the SDKs can ask for each. Each token format names
its one algorithm, and a format a release does not know is refused. The
server image is signed. The Go module path ends in `/v15`. Read "Upgrading
to 15.0.0" below. No advisory is fixed in this release. The soundness eval
has 207 known-answer claims, 0 accepted wrongly.

### Upgrading to 15.0.0

- **An SDK client of a server over `http://` on another machine** (#735)
  can no longer verify an attestation or a signed document: the key fetch
  is refused before any request (`InsecureKeyFetchError` in Python,
  `QWED-ATTEST-002` in TypeScript, `ErrInsecureKeyFetch` in Go,
  `KeysUnavailable` in Rust). Use `https://`, or save the server's keys
  out of band and pin them (`jwks`, `WithJWKS`, `with_jwks`). No option
  turns the refusal off. `http://` to `localhost` or a loopback address,
  the default, is fetched as before. Its other requests are unchanged.
  - `qwed context validate` and `resolve` refuse `--server` over plain
    http to another machine; use https or `--jwks-file`.
  - In production, pin the keys over https too: without them the keys are
    only as good as the connection. The SDK README says how.
- **Tokens** (#734, #736). A verdict's token is format 1.1. A released SDK
  (14.0.0 or earlier) accepts it. A token whose `qwed.version` this release
  does not know is refused by the server and the SDKs; the server has never
  issued one.
- **`/verification-context/from-diagnostic`** refuses a token issued for
  another organisation than the caller's
  (`verification_context.attested_for_another_audience`). Tokens of 14.0.0
  and earlier name no organisation, and are restated as before.
- **`QWED_ISSUER_DID`** is optional; the default is the issuer of earlier
  releases. A value that is not a DID stops the server at startup.
- **Docker:** images from 15.0.0 are signed. `SECURITY.md`, "Verifying
  the server image", says how to check one and pin its digest.
- **Go:** import `github.com/QWED-AI/qwed-verification/sdk-go/v15`.
- **The `qwed/` directory** is removed (#740). It was in no package, so no
  installation had it.

### Security

- **An SDK client can pin the server's keys, and does not fetch them in the
  clear (#735).** Every client verified an attestation with keys it fetched
  from the same server, over the same connection, that returned the answer.
  Against someone who controls that connection the check added nothing:
  they replace the answer, sign it with their own key, and serve that key.
  - **Pinned keys.** `jwks` (Python, TypeScript), `WithJWKS` (Go) and
    `with_jwks` (Rust) give a client the keys. It then never fetches any,
    and a token no pinned key verifies is refused. The keys a client
    shows (`get_jwks`) are a copy. The SDK README says how to save the
    keys out of band.
  - **No keys over plain http from another machine.** Such a fetch is
    refused before any request (`InsecureKeyFetchError` in Python,
    `QWED-ATTEST-002` in TypeScript, `ErrInsecureKeyFetch` in Go,
    `KeysUnavailable` in Rust). `https://`, and `http://` on this machine
    (`localhost` or a loopback address), are fetched as before; the
    default base URL is one of those. No option turns the refusal off: a
    client of a server it reaches over plain http pins the server's keys.
  - **No redirects when fetching keys.** A server a client may ask could
    answer with a redirect to plain http on another machine. No SDK
    follows one.
  - `qwed context validate` and `resolve` refuse `--server` over plain
    http to another machine (`attestation_keys_insecure`); use https or
    `--jwks-file`.
  - **Behaviour change:** a client whose base URL is `http://` to another
    host can no longer verify an attestation or a signed document without
    pinned keys. Its other requests are unchanged.

- **The server image is signed, and the last unpinned installs of a release
  are pinned (#739).**
  - **The image.** `qwedai/qwed-verification` was pushed with a stored
    token and nothing a user could check, so whoever held that token could
    put another image behind a tag. Each pushed digest is now signed with
    keyless cosign: the certificate names the workflow and the ref that
    built it. The SBOM and the build provenance are attached to the image
    as signed attestations. `SECURITY.md` says how to verify them: with
    the exact identity of the version's tag, so an older signed image
    behind a newer tag does not verify, and the `release` trigger. A
    manual run on a tag, which the eval gate does not cover, signs
    nothing. Images of 14.0.0 and earlier are not signed.
  - **`pip` and `wheel` in the images** were upgraded to whatever was
    newest at build time. They are installed by version and hash
    (`requirements-image-tools.txt`), like every other install there.
  - **`build` and `twine`** in the PyPI build were installed unpinned, and
    `pip` upgraded. They, the build backend and everything they install
    are pinned by hash (`requirements-release-tools.txt`), and the package
    is built without an isolated environment, which downloaded its own
    backend. `pip` is the runner's.
  - **`crosshair-tool`** in the sandbox image was pinned by version alone;
    it and everything it installs are pinned by hash.
  - **`go mod verify || true`** could not fail. It can.

### Added

- **A verdict's attestation says which QWED version decided it, and which
  deployment issued it (#734).** A token said "a QWED server reached this
  verdict", and no more: one issued before a verifier fix was as good as
  one issued after it until it expired (up to 30 days), and every
  deployment named the same issuer.
  - **`qwed.verifier_version`.** A verdict's token is now format 1.1,
    which signs the QWED version that decided the result, written as
    `X.Y.Z`. A 1.1 token without a well-formed version is refused by the
    server and the SDKs; the server does not sign a version it cannot
    write so, and the result is then `BLOCKED`. Format 1.0 tokens, which
    sign no version, are still accepted until they expire.
  - **A minimum, in the four SDKs.** `min_verifier_version` (Python),
    `minVerifierVersion` (TypeScript), `MinVerifierVersion` (Go) and
    `min_verifier_version` (Rust) refuse a token decided by an older
    version. Versions are compared as numbers. A token that signs no
    version is refused where a minimum is asked, and so is every token
    where the minimum is not a version.
  - **`QWED_ISSUER_DID`.** The issuer a deployment's tokens name; the
    default is `did:qwed:node:local` as before. A value that is not a DID
    stops the server at startup. A consumer says which deployment it
    expects: `QWEDClient(..., issuer=...)` and `QWEDAsyncClient`, for every
    check of a token or a signed document, and `--issuer` on
    `qwed context validate` and `resolve`. The TypeScript, Go and Rust
    SDKs already take an issuer when they verify.
  - **`qwed.audience`.** A verdict's token names the organisation whose
    request the server answered, as `org:` and its number. Every route and
    every batch item signs it; an organisation that cannot be named gets
    no token, and so a `BLOCKED` result.
    - The four SDKs take an audience (`audience`, `Audience` in Go) and
      refuse a token issued for another organisation, or one that names
      none. The two are compared as written.
    - `/verification-context/from-diagnostic` refuses to restate a token
      that names another organisation than the caller's
      (`verification_context.attested_for_another_audience`), before any
      engine runs. A token that names no audience is restated as before.
    - The claim is under `qwed`, not the registered `aud`: PyJWT refuses a
      token with an `aud` it was not asked to check, so every released
      Python SDK would have refused the new tokens.
  - A released SDK (14.0.0 or earlier) accepts the new tokens: it reads no
    `qwed.version`.

### Changed

- **An attestation's format names its one algorithm (#736).** The signature
  algorithm and the hash were written as literals wherever the server makes
  or checks a token, with no planned way to add a second. A format is now
  named by a token's `typ` and `qwed.version`, each format names exactly
  one algorithm, one kind of key and one hash, and they are listed in one
  place (`qwed_new.core.attestation_formats`). Both formats issued today
  are ES256 with SHA-256, so no token changes.
  - The server signs with its format's algorithm, accepts only the
    algorithms of the token type's known formats, and holds a verified
    token to its format's one algorithm. A new algorithm is a new format
    version beside the old one, never a negotiation.
  - **Behaviour change:** a token with a good signature whose
    `qwed.version` is missing or is not one this release knows is refused,
    where it was accepted. The server has never issued such a token.
  - Each key in `/.well-known/jwks.json` says the algorithm of its kind,
    and a key no format uses is not published (503).
  - ADR-005 has the decision, and spec v1.1 a section on formats (7) and
    a conformance point: refuse a format you do not know.
  - The four SDKs check the format as well. The Python SDK holds a
    verdict's and a document's token to their formats; the TypeScript, Go
    and Rust SDKs, which verify verdicts' tokens, refuse one whose
    `qwed.version` is not `1.0` or `1.1` (#734). Each already accepted
    ES256 only.
  - A hash reference (`proof_ref`, `proof_hash`, `document_hash`) is
    checked against the tags its format lists, in place of a `sha256:`
    literal. Another hash is another tag in that list, not another field.
    What is accepted is unchanged: `sha256:` and 64 lower-case hex digits.
  - Not built yet: the server has one signing key, so a format with
    another kind of key cannot be issued until each format has its own.

### Removed

- **The unused `qwed/` directory, with its HS256 `AttestationGuard` (#740).**
  `qwed/guards/attestation_guard.py` signed "attestations" with HS256 and a
  shared secret (`QWED_ATTESTATION_SECRET`), with no expiry, `proof_ref` or
  admission. Nothing used it: the server and the SDKs attest with ES256
  (`qwed_new.core.attestation`), and the directory was never in a package,
  so no installation had it. With a shared secret, whoever can check a
  token can also make one, and the class could be taken by its name for
  QWED's attestation. The two other files there, `DisclaimerGuard` and
  `SACChunker`, were unused and unpackaged too, and go with it.
