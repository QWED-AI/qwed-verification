"""Protected columns read through a bracketed join's alias, or after a keyword
SQLGlot does not know (GHSA-f3fw-p8jx-g9vp).

- A column list after the alias of a bracketed join renames the columns of
  every table in it: ``(users CROSS JOIN t) AS j(a, b, x, d)``. It was looked
  for on tables only.
- When a subquery comes first in the brackets, ``((SELECT id FROM t) q CROSS
  JOIN users) AS j`` gives ``j`` every column of ``users``, but only the
  subquery was looked at, so ``j.*`` and ``j`` were admitted.
- MariaDB reads ``SELECT SQL_CACHE password_hash`` as the column after a
  keyword, and SQLGlot as a column ``SQL_CACHE`` called ``password_hash``. The
  alias of a bare name is now taken as the column, whatever the keyword and the
  dialect.
"""
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlglot import parse_one

from qwed_new.core import sql_star_columns
from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.sql_verifier import SQLVerifier

SCHEMA = "CREATE TABLE users (id INT, name TEXT, password_hash TEXT); CREATE TABLE t (id INT);"


def check(query, schema=SCHEMA, dialect="postgres"):
    result = SQLVerifier().verify_sql(query, schema, dialect=dialect)
    issues = result.developer_fields.get("issues", [])
    return admission_decision(result).value, {i["type"] for i in issues if i["severity"] == "CRITICAL"}


def refused_as_a_read(query, schema=SCHEMA, dialect="postgres"):
    decision, types = check(query, schema, dialect)
    assert decision == "BLOCKED", query
    assert "sensitive_column_access" in types, query


# --- The advisory --------------------------------------------------------------

@pytest.mark.parametrize("query, schema, dialect", [
    ("SELECT x FROM (users CROSS JOIN t) AS j(a, b, x, d)", SCHEMA, "postgres"),
    ("SELECT j.* FROM ((SELECT id FROM t) q CROSS JOIN users) AS j", SCHEMA, "postgres"),
    ("SELECT j FROM ((SELECT id FROM t) q CROSS JOIN users) AS j", SCHEMA, "postgres"),
    ("SELECT SQL_CACHE password_hash FROM users", "", "mysql"),
])
def test_the_queries_of_the_advisory_are_refused(query, schema, dialect):
    refused_as_a_read(query, schema, dialect)


# --- A bracketed join ----------------------------------------------------------

REFUSED_JOINS = [
    "SELECT x FROM ((users CROSS JOIN t)) AS j(a, b, x, d)",
    "SELECT x FROM (users JOIN t ON true) j(a, b, x, d)",
    "SELECT x FROM t, (users CROSS JOIN t) AS j(a, b, x, d)",
    "SELECT x FROM t JOIN (users CROSS JOIN t) AS j(a, b, x, d) ON true",
    "SELECT x FROM (t CROSS JOIN users) AS j(a, b, c, x)",
    "SELECT x FROM (users JOIN t USING (id)) AS j(a, b, x)",
    "SELECT X FROM (USERS cross join T) as J(A, B, X, D)",
    'SELECT "x" FROM (users CROSS JOIN t) AS "j"("a", "b", "x", "d")',
    "SELECT x FROM (users\tCROSS\nJOIN t) AS j(a,b,x,d)",
    "SELECT x FROM ((SELECT id FROM t) q CROSS JOIN users) AS j(a, b, c, x)",
    "SELECT j.* FROM ((SELECT id FROM t) q CROSS JOIN (users CROSS JOIN t)) AS j",
    "SELECT j FROM (((SELECT id FROM t) q CROSS JOIN t) CROSS JOIN users) AS j",
    "SELECT row_to_json(j) FROM ((SELECT id FROM t) q CROSS JOIN users) AS j",
    "SELECT j.* FROM ((SELECT id FROM t UNION SELECT id FROM t) q CROSS JOIN users) AS j",
    "SELECT j.* FROM ((SELECT id FROM t) q JOIN users ON true) AS j",
    "SELECT j.* FROM ((SELECT id FROM t) q LEFT JOIN users ON true) AS j",
    "SELECT j.* FROM ((SELECT id FROM t) AS q(z) CROSS JOIN users) AS j",
    "SELECT j.* FROM ((VALUES (1)) v CROSS JOIN users) AS j",
    "SELECT J.* FROM ((SELECT id FROM t) Q CROSS JOIN USERS) AS J",
    "SELECT id FROM t WHERE id IN (SELECT j.id FROM ((SELECT id FROM t) q CROSS JOIN users) AS j WHERE j = j)",
    "WITH c AS (SELECT j.* FROM ((SELECT id FROM t) q CROSS JOIN users) AS j) SELECT id FROM c",
    "SELECT id FROM t UNION SELECT x FROM (users CROSS JOIN t) AS j(a, b, x, d)",
    "SELECT x FROM (users) AS j(a, b, x)",
    "SELECT x FROM ((users)) j(a, b, x)",
    "SELECT x FROM (users NATURAL JOIN t) AS j(a, b, x)",
    "SELECT x FROM (users u CROSS JOIN t) j(a, b, x, d)",
    "SELECT x FROM (users CROSS JOIN LATERAL (SELECT 1) s) j(a, b, x, d)",
    "SELECT x FROM (t CROSS JOIN (users CROSS JOIN t)) j(a, b, c, x, e)",
]


@pytest.mark.parametrize("query", REFUSED_JOINS)
def test_a_bracketed_join_s_alias_stands_for_every_table_joined_in_it(query):
    refused_as_a_read(query)


@pytest.mark.parametrize("query", [
    "INSERT INTO t (id) SELECT x FROM (users CROSS JOIN t) AS j(a, b, x, d)",
    "UPDATE t SET id = 1 FROM ((SELECT id FROM t) q CROSS JOIN users) AS j WHERE j IS NOT NULL",
])
def test_a_data_change_is_held_to_the_same_rule(query):
    result = SQLVerifier(allow_destructive=True).verify_sql(query, SCHEMA)
    assert admission_decision(result).value == "BLOCKED"
    assert "sensitive_column_access" in {i["type"] for i in result.developer_fields["issues"]}


@pytest.mark.parametrize("query", [
    "SELECT j.id FROM (users CROSS JOIN t) AS j",
    "SELECT j.* FROM ((SELECT id FROM users) q CROSS JOIN t) AS j",
    "SELECT j.* FROM ((SELECT name FROM users) q CROSS JOIN t) AS j",
    "SELECT a FROM (SELECT id FROM users) AS j(a)",
    "SELECT a, b FROM (t CROSS JOIN (SELECT name FROM users) u) AS j(a, b)",
    "SELECT j.* FROM (t CROSS JOIN t AS t2) AS j",
])
def test_a_join_that_passes_no_protected_column_is_admitted(query):
    assert check(query) == ("ADMIT", set())


@pytest.mark.parametrize("sql, tables", [
    ("(users CROSS JOIN t)", {"users", "t"}),
    ("((SELECT id FROM t) q CROSS JOIN users)", {"users"}),
    ("((SELECT id FROM users) q CROSS JOIN t)", {"t"}),
    ("((SELECT * FROM users) q CROSS JOIN t)", {"users", "t"}),
    ("(((SELECT id FROM t) q CROSS JOIN t) CROSS JOIN users)", {"t", "users"}),
    ("((SELECT id FROM t) q CROSS JOIN (users CROSS JOIN t))", {"users", "t"}),
    ("(SELECT id FROM users)", set()),
    ("(SELECT id FROM users UNION SELECT * FROM t)", {"t"}),
])
def test_the_tables_a_bracketed_join_passes_through(sql, tables):
    subquery = parse_one(f"SELECT 1 FROM {sql} AS j", read="postgres").args["from_"].this
    assert sql_star_columns.passed_tables(subquery.this) == tables


# What a bracketed join with a subquery first gives its alias, at any depth.
FIRST = st.sampled_from(["(SELECT id FROM t) q", "(SELECT id FROM users) q", "(VALUES (1)) v", "t"])
SIDES = st.sampled_from(["t", "users", "(SELECT id FROM t) s", "(SELECT id FROM users) s", "(SELECT * FROM users) s"])
JOINS = st.sampled_from(["CROSS JOIN {}", "JOIN {} ON true", "LEFT JOIN {} ON true", "cross\tjoin\n{}"])
READS = st.sampled_from(["j.*", "j", "row_to_json(j)", "J.*"])


@st.composite
def bracketed(draw):
    passes = False
    sql = draw(FIRST)
    for _ in range(draw(st.integers(1, 3))):
        side = draw(SIDES)
        passes |= side == "users" or "SELECT *" in side
        sql = "(" + sql + " " + draw(JOINS).format(side) + ")"
    return f"SELECT {draw(READS)} FROM {sql} AS j", passes


@settings(max_examples=300, deadline=None)
@given(bracketed())
def test_a_bracketed_join_is_refused_exactly_when_it_passes_users_through(case):
    query, passes = case
    if passes:
        refused_as_a_read(query)
    else:
        assert "sensitive_column_access" not in check(query)[1], query


# --- A keyword SQLGlot does not know -------------------------------------------

KEYWORDS = [
    "SQL_CACHE", "sql_cache", "Sql_Cache", "SQL_NO_CACHE", "HIGH_PRIORITY", "STRAIGHT_JOIN", "SQL_SMALL_RESULT",
    "SQL_BIG_RESULT", "SQL_BUFFER_RESULT", "SQL_CALC_FOUND_ROWS", "DISTINCTROW", "UNIQUE",
]
DIALECTS = ["mysql", "postgres", "sqlite", "tsql", "oracle", "duckdb", "bigquery", "snowflake", "clickhouse", "spark"]


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("keyword", KEYWORDS)
def test_a_protected_name_after_any_keyword_is_a_read_in_every_dialect(keyword, dialect):
    refused_as_a_read(f"SELECT {keyword} password_hash FROM users", None, dialect)


@pytest.mark.parametrize("query", [
    "SELECT SQL_CACHE password FROM users",
    "SELECT SQL_CACHE salary FROM users",
    "SELECT SQL_CACHE PASSWORD_HASH FROM users",
    "SELECT SQL_CACHE `password_hash` FROM users",
    "SELECT SQL_CACHE\tpassword_hash FROM users",
    "SELECT SQL_CACHE\npassword_hash FROM users",
    "SELECT SQL_CACHE password_hash, name FROM users",
    "SELECT HIGH_PRIORITY SQL_CACHE password_hash FROM users",
    "SELECT DISTINCT SQL_CACHE password_hash FROM users",
    "SELECT id FROM (SELECT SQL_CACHE password_hash FROM users) s",
    "SELECT id FROM users WHERE EXISTS (SELECT SQL_CACHE password_hash FROM users)",
    "SELECT /*! SQL_CACHE */ password_hash FROM users",
    "SELECT /*!40000 SQL_CACHE password_hash */ FROM users",
    "SELECT name password_hash FROM users",
    "SELECT name AS password_hash FROM users",
])
def test_the_alias_of_a_bare_name_is_taken_as_the_column(query):
    """The tree does not say whether AS was written, so a bare name renamed to
    a protected column is refused too."""
    refused_as_a_read(query, None, "mysql")


@pytest.mark.parametrize("query, dialect", [
    ('SELECT name AS "password_hash" FROM users', "postgres"),
    ("SELECT name AS [password_hash] FROM users", "tsql"),
    ("SELECT password_hash = name FROM users", "tsql"),
    ("SELECT SQL_CACHE\u00a0password_hash FROM users", "mysql"),
])
def test_the_alias_of_a_bare_name_is_taken_as_the_column_in_other_spellings(query, dialect):
    refused_as_a_read(query, None, dialect)


@pytest.mark.parametrize("query", [
    "SELECT SQL_CACHE password_hash FROM users",
    "SELECT UNIQUE password FROM users",
])
def test_the_code_check_without_a_schema_refuses_it(query):
    from qwed_new.core.code_languages import sql_verdict

    assert admission_decision(sql_verdict(query)).value == "BLOCKED"


def test_with_a_schema_the_keyword_is_still_refused():
    refused_as_a_read("SELECT SQL_CACHE password_hash FROM users", SCHEMA, "mysql")


@pytest.mark.parametrize("query", [
    "SELECT lower(name) AS password_hash FROM users",
    "SELECT u.name password_hash FROM users u",
    "SELECT 1 password_hash FROM users",
    "SELECT 'x' AS password FROM users",
    "SELECT SQL_CACHE name FROM users",
    "SELECT name display_name FROM users",
])
def test_what_is_not_a_bare_name_renamed_to_a_protected_column_is_admitted(query):
    assert check(query, None, "mysql") == ("ADMIT", set())
