"""Only a query where a query belongs (#652), COUNT(*) reads no column (#650),
and SQLGuard's pass message says what passed (#721)."""
import pytest
import sqlglot
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlglot import exp

from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.sql_statement_bodies import nested_statements
from qwed_new.core.sql_verifier import SQLVerifier
from qwed_new.guards.sql_guard import SQLGuard

DDL = "CREATE TABLE users (id INT, name TEXT, password TEXT);"


def _admission(query, dialect="postgres", schema=None, writes=False):
    result = SQLVerifier(allow_destructive=writes).verify_sql(query, schema, dialect=dialect)
    return admission_decision(result).value


# --- #652 ------------------------------------------------------------------

STATEMENTS = [
    ("postgres", "COMMIT"),
    ("postgres", "ROLLBACK"),
    ("mysql", "KILL 1"),
    ("mysql", "KILL QUERY 1"),
    ("mysql", "SHOW TABLES"),
    ("mysql", "EXPLAIN SELECT 1"),
    ("duckdb", "INSTALL httpfs"),
    ("duckdb", "FORCE INSTALL httpfs"),
    ("duckdb", "INSTALL httpfs FROM 'http://example.invalid/repo'"),
    ("spark", "REFRESH TABLE users"),
    ("snowflake", "DESCRIBE users"),
    ("postgres", "SUMMARIZE users"),
    # sqlglot reads a statement it does not know as a name.
    ("postgres", "CHECKPOINT"),
]
CTE_PLACES = [
    "WITH c AS ({}) SELECT 1",
    "WITH c AS (({})) SELECT 1",
    "with c as (\n\t{}\n) select 1",
    "WITH c AS ( /* note */ {} ) SELECT 1",
    "WITH a AS (SELECT 1), c AS ({}) SELECT 1",
    "WITH RECURSIVE c AS ({}) SELECT 1",
    "WITH c AS (WITH d AS ({}) SELECT 1) SELECT 1",
    "SELECT 1 FROM (WITH c AS ({}) SELECT 1) t",
    "SELECT 1 WHERE EXISTS (WITH c AS ({}) SELECT 1)",
    "WITH c AS ({}) SELECT 1 UNION SELECT 2",
]


@pytest.mark.parametrize("place", CTE_PLACES)
@pytest.mark.parametrize("dialect, statement", STATEMENTS)
def test_a_statement_in_a_cte_is_refused(dialect, statement, place):
    for text in (statement, statement.lower()):
        query = place.format(text)
        assert _admission(query, dialect) == "BLOCKED", query
        assert _admission(query, dialect, writes=True) == "BLOCKED", query
        for writes in (False, True):
            assert SQLGuard(allow_mutation=writes).verify_query(query, dialect=dialect)["verified"] is False, query


@pytest.mark.parametrize("dialect, query", [
    ("mysql", "SELECT * FROM (EXPLAIN SELECT 1) t"),
    ("mysql", "SELECT 1 UNION EXPLAIN SELECT 1"),
    ("postgres", "SELECT * FROM (DESCRIBE users) t"),
    ("postgres", "SELECT (DESCRIBE users)"),
    ("postgres", "SELECT 1 UNION DESCRIBE users"),
    ("postgres", "SELECT * FROM (PIVOT users ON name USING SUM(id)) t"),
    ("trino", "WITH FUNCTION f() RETURNS INTEGER RETURN 1 SELECT 1"),
    ("bigquery", "SELECT ARRAY(COMMIT)"),
    ("bigquery", "SELECT ARRAY(KILL 1)"),
    # DuckDB runs these as a query body only, never as a value.
    ("duckdb", "SELECT (DESCRIBE users)"),
    ("duckdb", "SELECT (SUMMARIZE users)"),
    ("duckdb", "SELECT id FROM users WHERE id IN (SUMMARIZE users)"),
    # ClickHouse names a value with "WITH x AS c", not with "WITH c AS (x)".
    ("clickhouse", "WITH c AS (CHECKPOINT) SELECT 1"),
    ("clickhouse", "WITH c AS ((CHECKPOINT)) SELECT 1"),
    ("clickhouse", "WITH c AS (1) SELECT 1"),
    ("clickhouse", "WITH (KILL 1) AS c SELECT 1"),
    ("clickhouse", "WITH c AS (1, 2) SELECT 1"),
    ("clickhouse", "WITH c AS (CHECKPOINT, 2) SELECT 1"),
    ("clickhouse", "WITH (1, (DESCRIBE users)) AS c SELECT 1"),
    ("clickhouse", "WITH (1, (SELECT * FROM (DESCRIBE users))) AS c SELECT 1"),
    ("clickhouse", "WITH * AS c SELECT 1 FROM users"),
    ("clickhouse", "WITH 1 AS x, c AS (CHECKPOINT) SELECT 1"),
])
def test_a_statement_in_a_subquery_or_a_value_is_refused(dialect, query):
    assert _admission(query, dialect) == "BLOCKED"
    assert SQLGuard().verify_query(query, dialect=dialect)["verified"] is False


@pytest.mark.parametrize("body", [
    "COMMIT_", "_COMMIT", "COMMIT1", "COMMIT-1", "COMMITTED", "COMMITS", "COMMIT WORK", "COMMIT TRANSACTION",
    "COMMIT AND CHAIN", "COMMIT\u200b", "\u200bCOMMIT", "COM\u200bMIT", "\u0421OMMIT", "COMM\u0399T",
    "\uff23\uff2f\uff2d\uff2d\uff29\uff34", "\u00a0COMMIT\u00a0", '"COMMIT"', "", " ", "users", "1", "f()",
])
def test_a_body_that_is_not_a_query_is_refused_however_it_is_written(body):
    """The body must be a query, so no spelling of a statement needs listing."""
    query = f"WITH c AS ({body}) SELECT 1"
    assert _admission(query) == "BLOCKED"
    assert _admission(query, writes=True) == "BLOCKED"
    assert SQLGuard().verify_query(query)["verified"] is False


def test_the_refusal_names_the_statement():
    result = SQLVerifier().verify_sql("WITH c AS (COMMIT) SELECT 1")
    assert result.developer_fields["constraint_id"] == "sql_verifier.malicious"
    assert any("'Commit' stands where only a query may" in issue["description"]
               for issue in result.developer_fields["issues"])
    guard = SQLGuard().verify_query("WITH c AS (COMMIT) SELECT 1")
    assert guard["risk"] == "ADMIN_COMMAND_BLOCKED"
    assert "Commit" in guard["message"]


@pytest.mark.parametrize("query, reason", [
    ("WITH d AS (DELETE FROM users WHERE id = 1 RETURNING id) SELECT id FROM d", "Destructive command 'Delete' blocked."),
    ("WITH c AS (USE other) SELECT 1", "Administrative command 'Use' blocked."),
])
def test_a_statement_reported_already_keeps_that_reason_only(query, reason):
    descriptions = [issue["description"] for issue in SQLVerifier().verify_sql(query).developer_fields["issues"]]
    assert any(description.startswith(reason) for description in descriptions)
    assert not any("stands where only a query may" in description for description in descriptions)


@pytest.mark.parametrize("dialect, query", [
    ("postgres", "WITH c AS (VALUES (1)) SELECT 1"),
    ("postgres", "WITH c AS (SELECT 1 UNION SELECT 2) SELECT 1"),
    ("postgres", "WITH c AS ((SELECT 1)) SELECT 1"),
    ("postgres", "WITH RECURSIVE t(n) AS (VALUES (1) UNION ALL SELECT n + 1 FROM t WHERE n < 5) SELECT n FROM t"),
    ("postgres", "SELECT id FROM (users)"),
    ("postgres", "SELECT a.id FROM (users a JOIN users b ON a.id = b.id)"),
    ("postgres", "(SELECT 1) UNION (SELECT 2)"),
    ("postgres", "SELECT 1 FROM (VALUES (1)) t(x)"),
    # Names that are also statements are names.
    ("postgres", 'WITH "commit" AS (SELECT 1 AS id) SELECT id FROM "commit"'),
    ("duckdb", "WITH c AS (FROM users) SELECT 1"),
    ("duckdb", "SELECT * FROM (SUMMARIZE SELECT id FROM users)"),
    ("duckdb", "SELECT * FROM (DESCRIBE users)"),
    ("duckdb", "WITH c AS (PIVOT users ON name USING SUM(id)) SELECT 1"),
    ("clickhouse", "WITH 1 AS x SELECT x"),
    ("clickhouse", "WITH id AS x SELECT x FROM users"),
    ("clickhouse", "WITH (id + 1) AS x, now() AS n, [1, 2] AS a SELECT x FROM users"),
    ("clickhouse", "WITH (SELECT 1) AS x SELECT x"),
    ("duckdb", "SELECT * FROM ((SUMMARIZE users))"),
    ("oracle", "SELECT id FROM users START WITH id = 1 CONNECT BY PRIOR id = parent_id"),
    ("bigquery", "(SELECT 1 AS a) FULL UNION ALL BY NAME (SELECT 2 AS a)"),
    ("snowflake", "SELECT * FROM (TABLE(GENERATOR(ROWCOUNT => 5)) JOIN other ON 1 = 1)"),
])
def test_queries_stay_allowed(dialect, query):
    assert nested_statements(sqlglot.parse_one(query, read=dialect), dialect) == []


@pytest.mark.parametrize("value", [
    "(1, 2)", "((1, 2))", "(id, name)", "(1, (SELECT 2))", "tuple(1, 2)", "[(1, 2), (3, 4)]", "map('a', 1)",
    "INTERVAL 1 DAY", "INTERVAL '1' DAY", "now() - INTERVAL 1 DAY", "-1", "NULL", "NOT true", "id IN (1, 2)",
    "CASE WHEN id = 1 THEN 1 ELSE 2 END", "id ? 1 : 2", "1::UInt8", "sum(id) OVER ()", "x -> x + 1", "{p:UInt32}",
    "'a' || 'b'", "EXISTS(SELECT 1)", "(SELECT 1 UNION ALL SELECT 2)",
])
def test_clickhouse_names_any_value(value):
    query = f"WITH {value} AS c SELECT c FROM users"
    assert _admission(query, "clickhouse") == "ADMIT"
    assert SQLGuard().verify_query(query, dialect="clickhouse")["verified"] is True


@pytest.mark.parametrize("dialect, query", [
    ("postgres", "WITH c AS (VALUES (1)) SELECT 1"),
    ("postgres", "WITH c AS (SELECT 1 UNION SELECT 2) SELECT 1"),
    ("clickhouse", "WITH 1 AS x SELECT x"),
    ("duckdb", "SELECT * FROM (SUMMARIZE SELECT id FROM users)"),
])
def test_queries_are_still_admitted(dialect, query):
    assert _admission(query, dialect) == "ADMIT"
    assert SQLGuard().verify_query(query, dialect=dialect)["verified"] is True


def test_a_writable_cte_needs_the_write_mode():
    query = "WITH d AS (DELETE FROM users WHERE id = 1 RETURNING id) SELECT id FROM d"
    assert _admission(query) == "BLOCKED"
    assert _admission(query, writes=True) == "ADMIT"
    assert SQLGuard().verify_query(query)["risk"] == "DATA_MUTATION_BLOCKED"
    assert SQLGuard(allow_mutation=True).verify_query(query)["verified"] is True


def test_a_data_change_stands_only_in_a_cte():
    """sqlglot parses none of these from text today, so the trees are built."""
    change = sqlglot.parse_one("DELETE FROM users WHERE id = 1 RETURNING id", read="postgres")
    select = sqlglot.parse_one("SELECT 1", read="postgres")
    for tree in (
        exp.select("*").from_(exp.Subquery(this=change.copy(), alias="x")),
        exp.Union(this=select.copy(), expression=change.copy()),
        exp.Union(this=change.copy(), expression=select.copy()),
    ):
        assert nested_statements(tree, "postgres", writes=True) == ["Delete"]
    writable = sqlglot.parse_one(f"WITH d AS ({change.sql('postgres')}) SELECT 1", read="postgres")
    assert nested_statements(writable, "postgres", writes=True) == []
    assert nested_statements(writable, "postgres") == ["Delete"]


@settings(max_examples=60, deadline=None)
@given(
    st.sampled_from(STATEMENTS),
    st.lists(st.sampled_from(CTE_PLACES[:2] + CTE_PLACES[6:8]), min_size=1, max_size=3),
    st.sampled_from([" ", "\n", "\t", "\r\n", "/* x */"]),
)
def test_no_nesting_hides_a_statement(pair, places, space):
    dialect, query = pair
    query = f"{space}{query}{space}"
    for place in places:
        query = place.format(query)
    assert _admission(query, dialect) == "BLOCKED"
    assert SQLGuard().verify_query(query, dialect=dialect)["verified"] is False


# --- #650 ------------------------------------------------------------------

@pytest.mark.parametrize("query", [
    "SELECT count(*) FROM users",
    "SELECT COUNT( * ) FROM users WHERE id > 5",
    "SELECT name, count(*) FROM users GROUP BY name",
    "SELECT name FROM users GROUP BY name HAVING count(*) > 1",
    "SELECT count(*) FILTER (WHERE id > 1) FROM users",
    "SELECT n FROM (SELECT count(*) AS n FROM users) t",
])
def test_counting_rows_reads_no_column(query):
    assert _admission(query, schema=DDL) == "ADMIT"


@pytest.mark.parametrize("dialect, query", [
    ("postgres", "SELECT * FROM users"),
    ("postgres", "SELECT count(*), * FROM users"),
    ("postgres", "SELECT count(*), users.* FROM users"),
    ("postgres", "SELECT count(*) FROM (SELECT * FROM users) t"),
    ("postgres", "SELECT count(password) FROM users"),
    ("postgres", "SELECT count(*) FROM users WHERE password LIKE 'a%'"),
    ("postgres", "SELECT count(*) FROM users GROUP BY password"),
    ("postgres", "SELECT count(users.*) FROM users"),
    ("postgres", "SELECT count(DISTINCT u.*) FROM users u"),
    ("postgres", "SELECT count(DISTINCT *) FROM users"),
    ("postgres", "SELECT count((users)) FROM users"),
    ("postgres", "SELECT x.count(*) FROM users"),
    # Quoted, or called with a schema, it may be another function.
    ("postgres", 'SELECT "count"(*) FROM users'),
    ("postgres", 'SELECT "COUNT"(*) FROM users'),
    ("postgres", "SELECT pg_catalog.count(*) FROM users"),
    ("postgres", "SELECT count(*) FILTER (WHERE password > 'a') FROM users"),
    ("postgres", "SELECT count(*) OVER (PARTITION BY password) FROM users"),
    ("postgres", "SELECT count((*)) FROM users"),
    ("postgres", "SELECT sum(*) FROM users"),
    ("snowflake", "SELECT count(* ILIKE 'pass%') FROM users"),
    ("snowflake", "SELECT count(* RENAME id AS x) FROM users"),
    ("bigquery", "SELECT count(* EXCEPT (id)) FROM users"),
    ("bigquery", "SELECT count(* REPLACE (1 AS id)) FROM users"),
    ("duckdb", "SELECT count(COLUMNS('pass.*')) FROM users"),
    ("clickhouse", "SELECT count(* APPLY(toString)) FROM users"),
    ("postgres", "SELECT row_to_json(users.*) FROM users"),
    ("duckdb", "SELECT count(* EXCLUDE (id)) FROM users"),
    ("duckdb", "SELECT count(COLUMNS(*)) FROM users"),
    ("snowflake", "SELECT count(*, password) FROM users"),
    ("snowflake", "SELECT hash(*) FROM users"),
])
def test_reading_the_row_is_still_refused(dialect, query):
    assert _admission(query, dialect, schema=DDL) == "BLOCKED"


# --- #721 ------------------------------------------------------------------

@pytest.mark.parametrize("query, says", [
    ("SELECT id FROM users", "One read-only statement"),
    ("WITH c AS (SELECT 1) SELECT 1", "One read-only statement"),
    ("UPDATE users SET name = 'x' WHERE id = 1", "One data change"),
    ("INSERT INTO users (id) VALUES (2)", "One data change"),
    ("DELETE FROM users WHERE id = 1", "One data change"),
    ("DROP TABLE users", "One data change"),
    ("SELECT id INTO copy FROM users", "One data change"),
    ("WITH d AS (DELETE FROM users WHERE id = 1 RETURNING id) SELECT id FROM d", "One data change"),
])
def test_the_pass_message_says_what_passed(query, says):
    result = SQLGuard(allow_mutation=True).verify_query(query)
    assert result["verified"] is True
    assert result["message"].startswith(says)


def test_the_read_mode_message_is_unchanged():
    result = SQLGuard().verify_query("SELECT id FROM users")
    assert result["message"] == (
        "One read-only statement with no blocked function. "
        "A pre-filter; the server's SQLVerifier decides admission."
    )


# The words that start a statement in sqlglot 28.0.0, 29.0.1 and 30.38.0, over
# all dialects.
STATEMENT_KEYWORDS = frozenset("""
    ALTER ANALYZE ATTACH BEGIN CACHE COMMENT COMMIT CONNECT COPY CREATE DATABASE DECLARE DELETE DESC
    DESCRIBE DETACH DISCONNECT DROP ELSE END EXECUTE EXPORT FOR FORCE GET GRANT INSERT INSTALL KILL LIST
    LOAD LOCK MERGE OPTIMIZE PIVOT PRAGMA PUT REFRESH REPLACE REVOKE ROLLBACK SEMICOLON SET SHOW TRUNCATE
    UNCACHE UNDROP UNPIVOT UPDATE USE USING
""".split())


def test_a_new_kind_of_statement_in_sqlglot_is_looked_at():
    """A statement below the top is refused by its type, except where a query
    must stand. When this fails, sqlglot reads a statement it did not before:
    check that its type is refused as a value (``SELECT ARRAY(...)``), add it to
    _STATEMENTS if not, then add its word here."""
    words = {
        token.name
        for dialect in sqlglot.Dialect.classes.values()
        for token in dialect.parser_class.STATEMENT_PARSERS
    }
    assert words - STATEMENT_KEYWORDS == set()


def test_every_listed_statement_type_is_no_part_of_a_plain_query():
    """CONNECT BY is a clause; a list that names a clause would refuse queries."""
    tree = sqlglot.parse_one("SELECT id FROM t START WITH id = 1 CONNECT BY PRIOR id = p", read="oracle")
    assert tree.find(exp.Connect) is not None
    assert nested_statements(tree, "oracle") == []
