"""#556: the SQL dialect is part of what is verified.

A dialect that is named must be a dialect's name: null, "", a value that is
not text and an unknown name are refused on every entry point, never read as
another dialect. A known name is read without regard to ASCII case or
surrounding ASCII whitespace, ``postgresql`` is read as ``postgres``, and one
name enters the evidence, so spellings of one dialect share a proof_ref. A
route asked without a dialect still verifies as SQLite, and says so.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

import qwed_new.api.main as api_main
from qwed_new.core import attestation
from qwed_new.core.attestation import SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV
from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.reverification import (
    INPUTS_INVALID,
    NOT_REPRODUCED,
    REPRODUCED,
    reverify,
)
from qwed_new.core.sql_dialects import (
    CONSTRAINT_UNSUPPORTED_DIALECT,
    DEFAULT_ROUTE_DIALECT,
    OMITTED_DIALECT_WARNING,
    UNSUPPORTED_DIALECT_MESSAGE,
    UnsupportedDialect,
    dialect_or_none,
    resolve_dialect,
)
from qwed_new.core.sql_verifier import SQLVerifier
from qwed_new.guards.sql_guard import SQLGuard

DDL = "CREATE TABLE orders (id INT, total INT, user_id INT)"
SQL = "SELECT id, total FROM orders WHERE user_id = 5"
# MySQL reads || as OR, so this returns every row there; SQLite and
# PostgreSQL read it as joining text.
PIPES = "SELECT id, total FROM orders WHERE user_id = 5 || 1 = 1"

CYRILLIC_S = "\u0455"
# Each is refused: none is a dialect's name.
NOT_A_DIALECT = {
    "null": None,
    "empty": "",
    "one space": " ",
    "only whitespace": " \t\r\n",
    "a number": 7,
    "zero": 0,
    "true": True,
    "a list": ["sqlite"],
    "an object": {"name": "sqlite"},
    "bytes": b"sqlite",
    "unknown": "nosuch",
    "the word dialect": "dialect",
    "sqlglot's enum member name": "Dialects.SQLITE",
    "alias pg": "pg",
    "alias postgre": "postgre",
    "alias postgres-sql": "postgres-sql",
    "alias postgres_sql": "postgres_sql",
    "alias postgre sql": "postgre sql",
    "alias my_sql": "my_sql",
    "alias mariadb": "mariadb",
    "alias mssql": "mssql",
    "alias sqlserver": "sqlserver",
    "alias sqlite3": "sqlite3",
    "plural": "sqlites",
    "inner space": "sq lite",
    "inner tab": "sql\tite",
    "inner newline": "sqlite\nmysql",
    "two names": "sqlite mysql",
    "two names with a comma": "sqlite,mysql",
    "a name with settings": "sqlite, normalization_strategy=lowercase",
    "a name with a trailing comma": "sqlite,",
    "a name with a semicolon": "sqlite;",
    "a quoted name": "'sqlite'",
    "a no-break space after": "sqlite\u00a0",
    "a no-break space before": "\u00a0sqlite",
    "an ideographic space after": "sqlite\u3000",
    "a zero-width space inside": "sql\u200bite",
    "a zero-width space after": "sqlite\u200b",
    "a byte order mark before": "\ufeffsqlite",
    "a NUL after": "sqlite\x00",
    "a Cyrillic s": CYRILLIC_S + "qlite",
    "a Greek omicron": "p\u03bfstgres",
    "fullwidth": "\uff53\uff51\uff4c\uff49\uff54\uff45",
    "a fullwidth s": "\uff53qlite",
    "a long s, which upper-cases to S": "\u017fqlite",
    "a dotted capital I, which lower-cases to i and a mark": "SQL\u0130TE",
    "a Kelvin sign, which lower-cases to k": "duc\u212adb",
    "a combining mark": "sqlite\u0301",
    "a name over the length bound": "s" * 33,
    "a very long name": "sqlite" * 20_000,
}
# (what the caller writes, the one name it is read as)
SPELLINGS = [
    ("sqlite", "sqlite"),
    ("SQLITE", "sqlite"),
    ("SQLite", "sqlite"),
    (" sqlite", "sqlite"),
    ("sqlite ", "sqlite"),
    ("\tsqlite\r\n", "sqlite"),
    ("\x0b\x0csqlite", "sqlite"),
    ("postgres", "postgres"),
    ("Postgres", "postgres"),
    ("postgresql", "postgres"),
    ("PostgreSQL", "postgres"),
    (" POSTGRESQL\n", "postgres"),
    ("mysql", "mysql"),
    ("MySQL", "mysql"),
    ("tsql", "tsql"),
    ("BigQuery", "bigquery"),
    ("spark2", "spark2"),
]
REFUSED = [pytest.param(value, id=name) for name, value in NOT_A_DIALECT.items()]


def _blocked_for_the_dialect(result):
    return (
        result.status.value,
        result.proof_ref,
        admission_decision(result).value,
        result.developer_fields["constraint_id"],
    ) == ("BLOCKED", None, "BLOCKED", CONSTRAINT_UNSUPPORTED_DIALECT)


# ---------------------------------------------------------------------------
# The one helper
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", REFUSED)
def test_what_is_not_a_dialects_name_is_refused(value):
    assert dialect_or_none(value) is None


@pytest.mark.parametrize("value", REFUSED)
def test_the_refusal_is_one_fixed_message(value):
    with pytest.raises(UnsupportedDialect) as refused:
        resolve_dialect(value)
    assert str(refused.value) == UNSUPPORTED_DIALECT_MESSAGE


@pytest.mark.parametrize("written, name", SPELLINGS)
def test_a_spelling_is_read_as_the_one_name(written, name):
    assert resolve_dialect(written) == name


def test_the_name_bound_is_thirty_two_characters():
    # No dialect has so long a name; the bound keeps a long value from sqlglot.
    with patch("qwed_new.core.sql_dialects._known", return_value=True) as known:
        assert dialect_or_none("s" * 32) == "s" * 32
        assert dialect_or_none("s" * 33) is None
    known.assert_called_once_with("s" * 32)


def test_every_dialect_of_the_installed_sqlglot_is_accepted_by_its_name():
    from sqlglot.dialects.dialect import Dialect

    names = sorted(name for name in Dialect.classes if name)
    assert {"sqlite", "postgres", "mysql"} <= set(names)
    assert [resolve_dialect(name) for name in names] == names
    assert [resolve_dialect(name.upper()) for name in names] == names


def test_the_default_of_the_routes_is_sqlite():
    assert DEFAULT_ROUTE_DIALECT == "sqlite"


@settings(max_examples=300, deadline=None)
@given(value=st.one_of(
    st.text(max_size=40),
    st.sampled_from([written for written, _ in SPELLINGS]).flatmap(
        lambda name: st.tuples(st.text(max_size=3), st.just(name), st.text(max_size=3)).map("".join)
    ),
    st.none(), st.integers(), st.booleans(), st.lists(st.text(max_size=5), max_size=2),
))
def test_property_only_a_plain_ascii_spelling_of_a_known_name_is_accepted(value):
    name = dialect_or_none(value)
    if name is None:
        return
    # What was accepted is the name itself, in some case, with only ASCII
    # whitespace around it, or the one alias.
    assert isinstance(value, str)
    assert value.isascii()
    assert value.strip(" \t\r\n\f\v").lower() in {name, "postgresql" if name == "postgres" else name}
    assert resolve_dialect(name) == name


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", REFUSED)
def test_the_engine_blocks_what_is_not_a_dialects_name(value):
    assert _blocked_for_the_dialect(SQLVerifier().verify_sql(SQL, DDL, dialect=value))


@pytest.mark.parametrize("value", REFUSED)
def test_the_engine_blocks_it_without_a_schema_too(value):
    assert _blocked_for_the_dialect(SQLVerifier().verify_sql(SQL, None, dialect=value))


@pytest.mark.parametrize("value", REFUSED)
def test_a_batch_of_the_engine_is_blocked_in_the_shape_of_a_batch(value):
    batch = SQLVerifier().verify_batch([SQL, PIPES], DDL, dialect=value)
    fields = batch.developer_fields
    assert (batch.status.value, batch.proof_ref, admission_decision(batch).value) == ("BLOCKED", None, "BLOCKED")
    assert (fields["constraint_id"], fields["is_valid"]) == ("sql_verifier.batch_blocked", False)
    assert [item["developer_fields"]["constraint_id"] for item in fields["results"]] == [CONSTRAINT_UNSUPPORTED_DIALECT] * 2
    assert [item["proof_ref"] for item in fields["results"]] == [None, None]
    summary = fields["summary"]
    assert (summary["total"], summary["safe"], summary["unsafe"], summary["blocked"]) == (2, 0, 0, 2)
    assert "dialect" not in fields


def test_an_empty_batch_of_the_engine_is_still_an_empty_batch():
    for value in (None, "nosuch", "sqlite"):
        assert SQLVerifier().verify_batch([], DDL, dialect=value).developer_fields["constraint_id"] == (
            "sql_verifier.empty_batch"
        )


@pytest.mark.parametrize("written, name", SPELLINGS)
def test_a_batch_of_the_engine_commits_to_the_one_name(written, name):
    # Its evidence held the spelling as written, so one batch had as many
    # proof_refs as its dialect has spellings.
    batch = SQLVerifier().verify_batch([SQL, SQL + " AND id = 1"], DDL, dialect=written)
    assert batch.status.value == "VERIFIED"
    assert batch.developer_fields["dialect"] == name
    assert json.loads(batch.proof_evidence)["dialect"] == name
    assert batch.proof_ref == SQLVerifier().verify_batch([SQL, SQL + " AND id = 1"], DDL, dialect=name).proof_ref


def test_the_dialect_is_read_however_it_is_passed():
    by_name = SQLVerifier().verify_sql(query=SQL, schema_ddl=DDL, dialect="MySQL", check_complexity=False)
    by_position = SQLVerifier().verify_sql(SQL, DDL, "MySQL", False)
    assert by_name.developer_fields["dialect"] == by_position.developer_fields["dialect"] == "mysql"
    assert by_name.proof_ref is not None
    assert by_name.proof_ref == by_position.proof_ref
    assert _blocked_for_the_dialect(SQLVerifier().verify_sql(SQL, DDL, ""))
    assert SQLVerifier().verify_batch(queries=[SQL], schema_ddl=DDL, dialect=None).status.value == "BLOCKED"


def test_the_library_default_is_still_postgres():
    assert SQLVerifier().verify_sql(SQL, DDL).developer_fields["dialect"] == "postgres"
    assert SQLVerifier().verify_batch([SQL], DDL).developer_fields["dialect"] == "postgres"


@pytest.mark.parametrize("written, name", SPELLINGS)
def test_the_engine_says_which_dialect_it_used(written, name):
    result = SQLVerifier().verify_sql(SQL, DDL, dialect=written)
    assert result.status.value == "VERIFIED"
    assert result.developer_fields["dialect"] == name
    # The evidence the proof_ref commits to holds the one name.
    assert json.loads(result.proof_evidence)["dialect"] == name


@pytest.mark.parametrize("written, name", SPELLINGS)
def test_spellings_of_one_dialect_share_a_proof_ref(written, name):
    assert SQLVerifier().verify_sql(SQL, DDL, dialect=written).proof_ref == (
        SQLVerifier().verify_sql(SQL, DDL, dialect=name).proof_ref
    )


def test_dialects_do_not_share_a_proof_ref():
    refs = {name: SQLVerifier().verify_sql(SQL, DDL, dialect=name).proof_ref for name in ("sqlite", "postgres", "mysql")}
    assert None not in refs.values()
    assert len(set(refs.values())) == 3


def test_a_blocked_answer_names_its_dialect_too():
    result = SQLVerifier().verify_sql("SELECT id FROM secrets", DDL, dialect="MySQL")
    assert result.status.value == "BLOCKED"
    assert result.developer_fields["dialect"] == "mysql"


@pytest.mark.parametrize("dialect, admission", [
    ("sqlite", "ADMIT"), ("postgres", "ADMIT"), ("postgresql", "ADMIT"), ("mysql", "BLOCKED"), ("MYSQL", "BLOCKED"),
    (" mysql\n", "BLOCKED"),
])
def test_pipes_are_judged_as_the_declared_dialect_reads_them(dialect, admission):
    assert admission_decision(SQLVerifier().verify_sql(PIPES, DDL, dialect=dialect)).value == admission


@pytest.mark.parametrize("value", [None, "", "nosuch", CYRILLIC_S + "qlite"])
def test_pipes_are_not_judged_in_no_dialect(value):
    # On main, null and "" were read as sqlglot's generic dialect and admitted.
    assert _blocked_for_the_dialect(SQLVerifier().verify_sql(PIPES, DDL, dialect=value))


# ---------------------------------------------------------------------------
# SQLGuard
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", REFUSED)
def test_the_guard_refuses_what_is_not_a_dialects_name(value):
    assert SQLGuard().verify_query("SELECT 1", dialect=value) == {
        "verified": False, "risk": "UNSUPPORTED_DIALECT", "message": UNSUPPORTED_DIALECT_MESSAGE,
    }


@pytest.mark.parametrize("written, name", SPELLINGS)
def test_the_guard_reads_a_spelling_as_the_one_name(written, name):
    answer = SQLGuard().verify_query("SELECT 1", dialect=written)
    assert (answer["verified"], answer["dialect"]) == (True, name)


@pytest.mark.parametrize("dialect", ["clickhouse", "ClickHouse", " clickhouse "])
def test_the_guard_answers_for_clickhouse_final(dialect):
    answer = SQLGuard().verify_query("SELECT * FROM users FINAL", dialect=dialect)
    assert (answer["verified"], answer["dialect"], answer["normalized_query"]) == (
        True, "clickhouse", "SELECT * FROM users FINAL",
    )


def test_the_guard_still_refuses_a_write_in_any_spelling():
    for dialect in ("postgres", "POSTGRES", "postgresql", " sqlite "):
        assert SQLGuard().verify_query("DROP TABLE users", dialect=dialect)["verified"] is False


# ---------------------------------------------------------------------------
# Running the engine again (from-diagnostic)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", REFUSED)
def test_running_again_refuses_what_is_not_a_dialects_name(value):
    attested = SQLVerifier().verify_sql(SQL, DDL, dialect="sqlite").proof_ref
    outcome = reverify("sql", SQL, {"schema_ddl": DDL, "dialect": value}, attested)
    assert (outcome.outcome, outcome.reproduced) == (INPUTS_INVALID, False)


def test_running_again_does_not_run_the_engine_for_it():
    attested = SQLVerifier().verify_sql(SQL, DDL, dialect="sqlite").proof_ref
    with patch("qwed_new.core.sql_verifier.SQLVerifier.verify_sql") as engine:
        reverify("sql", SQL, {"schema_ddl": DDL, "dialect": "nosuch"}, attested)
    engine.assert_not_called()


@pytest.mark.parametrize("verified_as, run_as, outcome", [
    ("sqlite", None, REPRODUCED),
    ("sqlite", "sqlite", REPRODUCED),
    ("sqlite", "SQLITE", REPRODUCED),
    ("sqlite", " sqlite\n", REPRODUCED),
    ("SQLite", "sqlite", REPRODUCED),
    ("postgres", "postgresql", REPRODUCED),
    ("postgresql", "postgres", REPRODUCED),
    ("postgres", None, NOT_REPRODUCED),
    ("postgres", "sqlite", NOT_REPRODUCED),
    ("sqlite", "postgres", NOT_REPRODUCED),
    ("sqlite", "mysql", NOT_REPRODUCED),
])
def test_running_again_reproduces_only_in_the_dialect_verified(verified_as, run_as, outcome):
    attested = SQLVerifier().verify_sql(SQL, DDL, dialect=verified_as).proof_ref
    inputs = {"schema_ddl": DDL, **({} if run_as is None else {"dialect": run_as})}
    assert reverify("sql", SQL, inputs, attested).outcome == outcome


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------

TENANT = MagicMock(organization_id=123, api_key=MagicMock(name="tenant_api_key"), user_id=456)


def _mock_session():
    return MagicMock()


@pytest.fixture
def client(isolated_audit_chain, monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: TENANT
    api_main.app.dependency_overrides[api_main.get_session] = _mock_session
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


def _json_values():
    """NOT_A_DIALECT, as JSON can carry it."""
    return [
        pytest.param(value, id=name) for name, value in NOT_A_DIALECT.items()
        if not isinstance(value, bytes) and name != "a very long name"
    ]


@pytest.mark.parametrize("value", _json_values())
def test_the_route_answers_400_for_what_is_not_a_dialects_name(client, value):
    response = client.post("/verify/sql", json={"query": PIPES, "schema_ddl": DDL, "dialect": value})
    assert response.status_code == 400
    assert response.json() == {"detail": UNSUPPORTED_DIALECT_MESSAGE}


def test_the_route_does_not_repeat_the_value_it_refuses(client):
    response = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": "<script>nosuch</script>"})
    assert response.status_code == 400
    assert "script" not in response.text


def test_the_route_runs_no_engine_and_keeps_no_record_of_a_refused_dialect(client):
    with patch("qwed_new.core.sql_verifier.SQLVerifier.verify_sql") as engine, patch.object(
        api_main, "_safe_commit_log"
    ) as record:
        response = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": None})
    assert response.status_code == 400
    engine.assert_not_called()
    record.assert_not_called()


@pytest.mark.parametrize("written, name", SPELLINGS)
def test_the_route_says_which_dialect_it_used(client, written, name):
    answer = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": written}).json()
    assert (answer["status"], answer["admission"]) == ("VERIFIED", "ADMIT")
    assert answer["developer_fields"]["dialect"] == name
    assert "warnings" not in answer


def test_the_route_gives_spellings_of_one_dialect_one_proof_ref(client):
    refs = {
        written: client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": written}).json()["proof_ref"]
        for written in ("postgres", "POSTGRES", " postgres ", "postgresql")
    }
    assert None not in refs.values()
    assert len(set(refs.values())) == 1


def test_the_route_without_a_dialect_verifies_as_sqlite_and_says_so(client):
    omitted = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL}).json()
    named = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": "sqlite"}).json()
    assert (omitted["status"], omitted["admission"]) == ("VERIFIED", "ADMIT")
    assert omitted["developer_fields"]["dialect"] == "sqlite"
    assert omitted["proof_ref"] == named["proof_ref"]
    assert omitted["warnings"] == [OMITTED_DIALECT_WARNING]
    assert OMITTED_DIALECT_WARNING["code"] == "sql.dialect_omitted"
    assert "SQLite" in OMITTED_DIALECT_WARNING["message"]


@pytest.mark.parametrize("dialect, expected", [
    ("sqlite", (200, "ADMIT")), ("postgres", (200, "ADMIT")), ("postgresql", (200, "ADMIT")),
    ("mysql", (200, "BLOCKED")), ("MySQL", (200, "BLOCKED")),
    (None, (400, None)), ("", (400, None)), ("nosuch", (400, None)),
])
def test_the_route_judges_pipes_as_the_declared_dialect_reads_them(client, dialect, expected):
    status, admission = expected
    response = client.post("/verify/sql", json={"query": PIPES, "schema_ddl": DDL, "dialect": dialect})
    assert response.status_code == status
    assert response.json().get("admission") == admission


def _from_diagnostic(client, answer, engine_inputs):
    response = client.post("/verification-context/from-diagnostic", json={
        "query": SQL,
        "verifier": "QWED",
        "diagnostic": {"status": answer["status"], "agent_message": "m", "proof_ref": answer["proof_ref"]},
        "attestation_token": answer["attestation"],
        "engine_inputs": engine_inputs,
    })
    assert response.status_code == 200, response.text
    document = response.json()
    return document["verdict"], document["context"]["decision"]["admission"]


@pytest.mark.parametrize("run_as, decision", [
    ("postgres", ("VERIFIED", "ADMIT")),
    ("POSTGRES", ("VERIFIED", "ADMIT")),
    ("postgresql", ("VERIFIED", "ADMIT")),
    (" postgres ", ("VERIFIED", "ADMIT")),
    ("sqlite", ("BLOCKED", "DENY")),
    ("nosuch", ("BLOCKED", "DENY")),
    ("", ("BLOCKED", "DENY")),
    (None, ("BLOCKED", "DENY")),
    (CYRILLIC_S + "qlite", ("BLOCKED", "DENY")),
])
def test_a_verdict_is_restated_only_in_the_dialect_verified(client, run_as, decision):
    answer = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": "postgres"}).json()
    assert _from_diagnostic(client, answer, {"schema_ddl": DDL, "dialect": run_as}) == decision


def _batch(client, params):
    response = client.post("/verify/batch", json={"items": [{"query": PIPES, "type": "sql", "params": params}]})
    assert response.status_code == 200, response.text
    return response.json()["items"][0]


@pytest.mark.parametrize("value", [None, "", " ", 7, ["sqlite"], "nosuch", "pg", "sqlite\u00a0", CYRILLIC_S + "qlite"])
def test_a_batch_item_fails_for_what_is_not_a_dialects_name(client, value):
    item = _batch(client, {"schema_ddl": DDL, "dialect": value})
    assert (item["status"], item["result"], item["error"]) == ("failed", None, UNSUPPORTED_DIALECT_MESSAGE)


@pytest.mark.parametrize("written, name, admission", [
    ("sqlite", "sqlite", "ADMIT"), ("SQLITE", "sqlite", "ADMIT"), ("postgresql", "postgres", "ADMIT"),
    (" MySQL\n", "mysql", "BLOCKED"),
])
def test_a_batch_item_is_judged_in_its_dialect_and_names_it(client, written, name, admission):
    item = _batch(client, {"schema_ddl": DDL, "dialect": written})
    assert item["status"] == "completed"
    assert (item["result"]["admission"], item["result"]["developer_fields"]["dialect"]) == (admission, name)
    assert "warnings" not in item["result"]


def test_a_batch_item_without_a_dialect_verifies_as_sqlite_and_says_so(client):
    item = _batch(client, {"schema_ddl": DDL})
    assert item["status"] == "completed"
    assert item["result"]["developer_fields"]["dialect"] == "sqlite"
    assert item["result"]["warnings"] == [OMITTED_DIALECT_WARNING]


def test_a_job_run_again_with_a_refused_dialect_does_not_keep_its_earlier_verdict(isolated_audit_chain):
    import asyncio

    from qwed_new.core.batch import (
        BatchItem,
        BatchJob,
        BatchVerificationService,
        VerificationType,
    )

    item = BatchItem(id="j-0", query=SQL, verification_type=VerificationType.SQL, params={"schema_ddl": DDL})
    job = BatchJob(job_id="j", organization_id=1, items=[item])
    service = BatchVerificationService()

    asyncio.run(service.process_job(job))
    assert (item.status, item.result["admission"]) == ("completed", "ADMIT")

    item.params["dialect"] = "nosuch"
    asyncio.run(service.process_job(job))
    assert (item.status, item.result, item.error) == ("failed", None, UNSUPPORTED_DIALECT_MESSAGE)

    # And the other way: an attempt that completes does not keep the error.
    item.params["dialect"] = "SQLite"
    asyncio.run(service.process_job(job))
    assert (item.status, item.result["admission"], item.error) == ("completed", "ADMIT", None)


# ---------------------------------------------------------------------------
# The || cases of the issue, on its own schema
# ---------------------------------------------------------------------------

USERS_DDL = (
    "CREATE TABLE users (id INT, name TEXT, tenant INT, password TEXT); "
    "CREATE TABLE orders (id INT, user_id INT, total INT)"
)


@pytest.mark.parametrize("query", [
    "SELECT id, total FROM orders WHERE user_id = 5 || 1 = 1",
    "SELECT id FROM users WHERE tenant = 2 || tenant = tenant",
])
@pytest.mark.parametrize("dialect, admission", [
    ("sqlite", "ADMIT"), ("postgres", "ADMIT"), ("postgresql", "ADMIT"), ("mysql", "BLOCKED"),
    (None, "BLOCKED"), ("", "BLOCKED"), ("nosuch", "BLOCKED"),
])
def test_the_pipes_of_the_issue_under_each_dialect(query, dialect, admission):
    assert admission_decision(SQLVerifier().verify_sql(query, USERS_DDL, dialect=dialect)).value == admission


@pytest.mark.parametrize("query", [
    "SELECT id, total FROM orders WHERE user_id = 5 OR 1 = 1",
    "SELECT id FROM users WHERE tenant = 2 OR tenant = tenant",
])
@pytest.mark.parametrize("dialect", ["sqlite", "postgres", "postgresql", "mysql", "MySQL", None, "", "nosuch"])
def test_the_same_written_with_or_is_blocked_under_each(query, dialect):
    assert admission_decision(SQLVerifier().verify_sql(query, USERS_DDL, dialect=dialect)).value == "BLOCKED"


# ---------------------------------------------------------------------------
# The CrewAI tool and the LangChain callback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("given, sent_as", [
    ({}, "sqlite"), ({"dialect": None}, "sqlite"), ({"dialect": "postgres"}, "postgres"),
    # Sent as it is, for the server to refuse: once replaced by "sqlite".
    ({"dialect": ""}, ""), ({"dialect": " "}, " "),
])
def test_the_crewai_tool_sends_the_dialect_it_was_given(client, monkeypatch, given, sent_as):
    from tests.test_issue_608_sql_schema import _sql_tool

    tool, sent = _sql_tool(client, monkeypatch, schema_ddl=DDL, **given)
    answer = tool._run(SQL)

    assert [body["dialect"] for body in sent] == [sent_as]
    assert answer.startswith("✅ SAFE") is (sent_as.strip() != "")


@pytest.mark.parametrize("given, sent_as", [
    ({}, "sqlite"), ({"sql_dialect": None}, "sqlite"), ({"sql_dialect": "postgres"}, "postgres"),
    ({"sql_dialect": ""}, ""), ({"sql_dialect": " "}, " "),
])
def test_the_langchain_callback_sends_the_dialect_it_was_given(client, monkeypatch, given, sent_as):
    from tests.test_issue_608_sql_schema import _callback

    callback, sent = _callback(client, monkeypatch, sql_schema_ddl=DDL, **given)
    record = callback._verify_output("```sql\n" + SQL + "\n```")

    assert [body["dialect"] for body in sent] == [sent_as]
    assert [check["verified"] for check in record["verifications"]] == [sent_as.strip() != ""]
