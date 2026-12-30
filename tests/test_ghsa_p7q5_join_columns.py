"""Protected columns read without a column reference (GHSA-p7q5-qh55-p85x).

USING names a column in a list, NATURAL JOIN names none, and ``(u).password``
keeps the name after a dot: none is a ``Column`` node, so the check of named
columns did not see them. Nor is the name in an array path, in an array's slice
or in the unit of a date function.
"""
import sqlite3

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.sql_join_columns import _Sources
from qwed_new.core.sql_verifier import SQLVerifier

SCHEMA = (
    "CREATE TABLE users (id INT, name TEXT, password TEXT);"
    "CREATE TABLE orders (id INT, user_id INT, total INT);"
    "CREATE TABLE guesses (n INT, guess TEXT);"
)
READS = {"sensitive_column_access", "unknown_join_columns"}

REFUSED = [
    'SELECT a.id FROM users a JOIN users b USING (PassWord)',
    'SELECT a.id FROM users a JOIN users b USING ("PASSWORD")',
    'SELECT a.id FROM users a join\n users b\tusing\n(\tpassword\n)',
    'SELECT a.id FROM users a JOIN users b USING (id, password)',
    'SELECT a.id FROM users a LEFT JOIN users b USING (password)',
    'SELECT a.id FROM users a RIGHT JOIN users b USING (password)',
    'SELECT a.id FROM users a FULL OUTER JOIN users b USING (password)',
    'SELECT 1 FROM (users a JOIN users b USING (password))',
    'SELECT 1 FROM orders o JOIN (users a JOIN users b USING (password)) ON o.id = a.id',
    'WITH c AS (SELECT a.id FROM users a JOIN users b USING (password)) SELECT id FROM c',
    'SELECT id FROM orders WHERE id IN (SELECT a.id FROM users a JOIN users b USING (password))',
    'SELECT id FROM orders UNION SELECT a.id FROM users a JOIN users b USING (password)',
    'SELECT a.id FROM users a natural\njoin (SELECT guess AS password FROM guesses) g',
    'SELECT a.id FROM users a NATURAL JOIN (SELECT guess AS "PassWord" FROM guesses) g',
    'SELECT a.id FROM users a NATURAL LEFT JOIN (SELECT guess AS password, 1 AS hit FROM guesses) g WHERE hit IS NULL',
    'SELECT g.n FROM (SELECT n, guess AS password FROM guesses) g NATURAL JOIN users',
    'SELECT a.id FROM users a NATURAL JOIN (SELECT * FROM (SELECT guess AS password FROM guesses) x) g',
    'SELECT a.id FROM users a NATURAL JOIN (SELECT x.* FROM (SELECT guess AS password FROM guesses) x) g',
    'WITH g AS (SELECT guess AS password FROM guesses) SELECT a.id FROM users a NATURAL JOIN g',
    'WITH g(password) AS (SELECT guess FROM guesses) SELECT a.id FROM users a NATURAL JOIN g',
    'WITH g(password) AS (SELECT guess FROM guesses), h AS (SELECT * FROM g) SELECT a.id FROM users a NATURAL JOIN h',
    "SELECT a.id FROM users a NATURAL JOIN (VALUES ('x')) AS g(password)",
    'SELECT a.id FROM users a NATURAL JOIN guesses AS g(id, password)',
    'SELECT a.id FROM users a NATURAL JOIN (SELECT guess FROM guesses) AS g(password)',
    "SELECT a.id FROM users a NATURAL JOIN (SELECT 1 AS id, 'a' AS p UNION SELECT 1, 'x' AS password) g",
    "SELECT a.id FROM users a NATURAL JOIN (SELECT 'x' AS password UNION SELECT 'y') g",
    "SELECT a.id FROM users a NATURAL JOIN (guesses x JOIN (SELECT 'x' AS password) y ON 1 = x.n)",
    "SELECT 1 FROM orders o JOIN (users a NATURAL JOIN (SELECT 'x' AS password) g) ON o.id = a.id",
    "SELECT a.id FROM users a CROSS JOIN orders NATURAL JOIN (SELECT 'x' AS password) g",
    "SELECT a.id FROM (SELECT 'x' AS password) g CROSS JOIN orders NATURAL JOIN users a",
    'SELECT a.id FROM users a NATURAL JOIN (SELECT (SELECT guess AS password FROM guesses)) g',
    "SELECT a.id FROM users a NATURAL JOIN LATERAL (SELECT 'x' AS password) g",
    "SELECT id FROM orders WHERE EXISTS (SELECT 1 FROM users a NATURAL JOIN (SELECT 'x' AS password) g)",
    'SELECT a.id FROM users a NATURAL JOIN users b',
    "WITH RECURSIVE g(password) AS (SELECT 'a' UNION ALL SELECT 'b' FROM g) SELECT a.id FROM users a NATURAL JOIN g",
    "SELECT a.id FROM users a NATURAL JOIN (SELECT 'x' AS id2, 'y' AS password) g NATURAL JOIN orders",
    "SELECT a.id FROM orders NATURAL JOIN users a NATURAL JOIN (SELECT 'x' AS password) g",
    'WITH users2 AS (SELECT 1 AS id) SELECT a.id FROM users a NATURAL JOIN users b WHERE EXISTS (WITH users AS (SELECT 1 AS id) SELECT 1 FROM users)',
    'SELECT (u).password FROM users u',
    'SELECT (u).PASSWORD FROM users u',
    'SELECT (u)."password" FROM users u',
    "SELECT id FROM users u WHERE (u).password = 'x'",
    'SELECT ((u)).password FROM users u',
    'SELECT password.hash FROM users',
]

ADMITTED = [
    'SELECT a.id FROM users a JOIN orders b USING (id)',
    'SELECT id, name FROM users JOIN orders USING (id) WHERE id = 5',
    'SELECT a.id FROM users a NATURAL JOIN orders o',
    'SELECT o.id FROM orders o NATURAL JOIN guesses g',
    'SELECT a.id FROM users a NATURAL JOIN (SELECT id, total FROM orders) o',
    'WITH o AS (SELECT id FROM orders) SELECT a.id FROM users a NATURAL JOIN o',
    'SELECT a.id FROM users a NATURAL LEFT JOIN orders o WHERE a.id = 5',
    'SELECT a.id FROM users a NATURAL JOIN orders o NATURAL JOIN guesses g',
    'SELECT o.id FROM orders o NATURAL JOIN (SELECT count(*) FROM guesses) g',
    # A bare name renamed so is refused (GHSA-f3fw-p8jx-g9vp); an expression is not.
    'SELECT id + 0 AS password FROM orders',
    'SELECT a.id FROM users a NATURAL JOIN (SELECT * FROM orders) o',
]


def check(query, schema=SCHEMA, dialect="postgres"):
    result = SQLVerifier().verify_sql(query, schema, dialect=dialect)
    issues = result.developer_fields.get("issues", [])
    return admission_decision(result).value, {i["type"] for i in issues if i["severity"] == "CRITICAL"}


@pytest.mark.parametrize("schema", [SCHEMA, None], ids=["schema", "no-schema"])
@pytest.mark.parametrize("query", REFUSED)
def test_a_protected_column_read_without_a_column_node_is_refused(query, schema):
    decision, types = check(query, schema)
    assert decision == "BLOCKED"
    assert types & READS


@pytest.mark.parametrize("query", ADMITTED)
def test_a_join_that_reads_no_protected_column_is_admitted(query):
    assert check(query) == ("ADMIT", set())


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "sqlite", "tsql", "snowflake", "bigquery", "duckdb"])
@pytest.mark.parametrize("schema", [SCHEMA, None], ids=["schema", "no-schema"])
@pytest.mark.parametrize("join", [
    "JOIN users b USING (password)",
    "NATURAL JOIN (SELECT 'x' AS password) b",
])
def test_every_dialect_refuses_both_joins(join, schema, dialect):
    decision, types = check(f"SELECT a.id FROM users a {join}", schema, dialect)
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


@pytest.mark.parametrize("query, dialect", [
    ("SELECT id FROM users JOIN guesses USING ('password')", "sqlite"),
    ("SELECT id FROM users JOIN guesses USING (`PassWord`)", "mysql"),
    ("SELECT id FROM users JOIN guesses USING ([password])", "tsql"),
    ("SELECT id FROM users ANY LEFT JOIN guesses USING password", "clickhouse"),
    ("SELECT id FROM users JOIN (SELECT 'x' AS password) g USING *", "clickhouse"),
    ("SELECT id FROM users SEMI JOIN guesses USING (password)", "duckdb"),
    ("SELECT id FROM users ANTI JOIN guesses USING (password)", "duckdb"),
    ("SELECT id FROM users ASOF JOIN guesses USING (password, n)", "duckdb"),
])
def test_how_a_dialect_writes_the_names_of_using(query, dialect):
    for schema in (SCHEMA, None):
        decision, types = check(query, schema, dialect)
        assert decision == "BLOCKED"
        assert "sensitive_column_access" in types


def test_a_natural_join_of_unknown_tables_is_refused_but_not_called_malicious():
    """Without a schema nothing says which columns two tables share."""
    result = SQLVerifier().verify_sql("SELECT o.id FROM orders o NATURAL JOIN guesses g")
    assert admission_decision(result).value == "BLOCKED"
    assert result.developer_fields["constraint_id"] == "sql_verifier.unknown_join_columns"
    assert result.developer_fields["malicious_classification"] is False


def test_the_sources_of_a_select_are_worked_out_once_for_all_its_stars(monkeypatch):
    calls = []
    sources = _Sources._sources
    monkeypatch.setattr(_Sources, "_sources", lambda self, *args: calls.append(1) or sources(self, *args))
    stars = ", ".join(["*"] * 50)
    assert check(f"SELECT a.id FROM users a NATURAL JOIN (SELECT {stars} FROM orders, guesses) g") == ("ADMIT", set())
    assert len(calls) == 1


def test_a_source_nested_too_deep_is_unknown_not_clean():
    nested = "SELECT 'x' AS password"
    for i in range(60):
        nested = f"SELECT * FROM ({nested}) t{i}"
    result = SQLVerifier().verify_sql(f"SELECT a.id FROM users a NATURAL JOIN ({nested}) g", SCHEMA, check_complexity=False)
    assert admission_decision(result).value == "BLOCKED"


@pytest.mark.parametrize("query", [
    "SELECT password.id FROM orders AS password",
    "SELECT password.id FROM password",
    "WITH password AS (SELECT 1 AS id) SELECT password.id FROM password",
    "SELECT password.id FROM (SELECT 1 AS id) AS password",
    "SELECT password.orders.id FROM password.orders",
    "SELECT x.id FROM hr.password.orders AS x",
    "SELECT data.owner FROM orders",
])
def test_a_source_named_like_a_protected_column_is_no_read(query):
    assert check(query, None) == ("ADMIT", set())


@pytest.mark.parametrize("query", [
    "SELECT password.hash FROM users WHERE EXISTS (SELECT 1 FROM orders AS password)",
    "SELECT id FROM orders AS password WHERE EXISTS (SELECT password.hash FROM users)",
    "WITH password AS (SELECT 1 AS id) SELECT password.hash FROM users",
    "SELECT password.hash FROM password.users",
    "SELECT password.hash FROM password AS p, users",
    "SELECT password.hash.salt FROM users",
    "SELECT password.* FROM users",
    "SELECT id FROM users ORDER BY PassWord.hash",
])
def test_a_source_elsewhere_does_not_hide_a_field_of_a_protected_column(query):
    decision, types = check(query, None, "bigquery")
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


@pytest.mark.parametrize("schema", [SCHEMA, None], ids=["schema", "no-schema"])
@pytest.mark.parametrize("query", [
    "DELETE FROM orders USING users a JOIN guesses g USING (password) WHERE orders.id = a.id",
    "DELETE FROM orders USING users a NATURAL JOIN (SELECT guess AS password FROM guesses) g WHERE orders.id = a.id",
    "UPDATE orders SET total = 1 FROM users a NATURAL JOIN (SELECT 'x' AS password) g WHERE orders.id = a.id",
    "INSERT INTO orders (id) SELECT a.id FROM users a JOIN users b USING (password)",
])
def test_a_data_change_is_held_to_the_same_rule(query, schema):
    result = SQLVerifier(allow_destructive=True).verify_sql(query, schema)
    assert admission_decision(result).value == "BLOCKED"
    assert "sensitive_column_access" in {i["type"] for i in result.developer_fields["issues"]}


@pytest.mark.parametrize("query, schema, dialect", [
    ("SELECT a.id FROM users a NATURAL JOIN (SELECT * RENAME (guess AS password) FROM guesses) g", SCHEMA, "snowflake"),
    ("SELECT a.id FROM (SELECT (SELECT guess AS password FROM guesses)) g NATURAL JOIN users a", SCHEMA, "postgres"),
    ("SELECT a.id FROM users a NATURAL JOIN unnest(ARRAY['x']) AS password", SCHEMA, "postgres"),
    ("SELECT a.id FROM users a NATURAL JOIN generate_series(1, 9) AS password", SCHEMA, "postgres"),
    (
        "WITH g AS (SELECT 1 AS id) SELECT a.id FROM users a "
        "NATURAL JOIN g PIVOT(MAX(id) FOR id IN ('x' AS password)) AS p", None, "snowflake",
    ),
    (
        "WITH g AS (SELECT 1 AS id) SELECT a.id FROM users a NATURAL JOIN "
        "(SELECT * FROM g LATERAL VIEW explode(array('x')) t AS password) h", None, "spark",
    ),
    (
        "WITH g AS (SELECT 1 AS id) SELECT a.id FROM g LATERAL VIEW explode(array('x')) t AS password "
        "NATURAL JOIN users a", None, "spark",
    ),
])
def test_a_source_whose_columns_cannot_be_worked_out_is_refused(query, schema, dialect):
    decision, types = check(query, schema, dialect)
    assert decision == "BLOCKED"
    assert "unknown_join_columns" in types


def test_every_source_before_a_natural_join_is_its_left_side():
    decision, types = check("SELECT a.id FROM guesses CROSS JOIN users a NATURAL JOIN users b")
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


def test_a_cte_is_matched_as_the_database_compares_names():
    query = "WITH Ids AS (SELECT 1 AS id), Two AS (SELECT 1 AS id) SELECT 1 FROM IDS NATURAL JOIN two"
    assert check(query, None) == ("ADMIT", set())


ARRAY_PATHS = [
    "SELECT ARRAY(SELECT p FROM u.password p) FROM users u",
    "SELECT ARRAY(SELECT p FROM u.PassWord AS p) FROM users AS U",
    "SELECT ARRAY(SELECT p FROM\n users.password\tp) FROM users",
    "SELECT ARRAY(SELECT p FROM users.password p) FROM USERS",
    "SELECT ARRAY(SELECT p.x FROM u.password.items p) FROM users u",
    "SELECT ARRAY(SELECT p FROM u.data.password p) FROM users u",
    "SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM u.password p WHERE p = 'x')",
    "SELECT id FROM users u WHERE 'x' IN (SELECT p FROM u.password p)",
    "SELECT (SELECT max(p) FROM u.password p) FROM users u",
    "SELECT id FROM orders o JOIN users u ON EXISTS (SELECT 1 FROM u.password)",
    "WITH c AS (SELECT * FROM users) SELECT ARRAY(SELECT p FROM c.password p) FROM c",
    "SELECT ARRAY(SELECT p FROM password.items p) FROM users",
    "SELECT ARRAY(SELECT p FROM PASSWORD.items p) FROM users u",
    "SELECT id FROM users u, u.password p",
]


@pytest.mark.parametrize("schema", [SCHEMA, None], ids=["schema", "no-schema"])
@pytest.mark.parametrize("dialect", ["bigquery", "redshift"])
@pytest.mark.parametrize("query", ARRAY_PATHS)
def test_an_array_path_in_from_is_a_read(query, dialect, schema):
    decision, types = check(query, schema, dialect)
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


@pytest.mark.parametrize("query", [
    "SELECT ARRAY(SELECT p FROM `u`.`password` p) FROM users u",
    "SELECT ARRAY(SELECT p FROM `u.password` p) FROM users u",
    "SELECT ARRAY(SELECT AS STRUCT p.* FROM u.password p) FROM users u",
    "SELECT ARRAY(SELECT p FROM i.password p) FROM users u, u.items i",
    "SELECT `p.d.users`.password.hash FROM `p.d.users`",
    "SELECT `p.d.users`.`PassWord`.hash.salt FROM `p.d.users`",
    "SELECT `p.d.users`.data.password.salt FROM `p.d.users`",
])
def test_how_bigquery_writes_an_array_path_or_a_field(query):
    decision, types = check(query, None, "bigquery")
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


@pytest.mark.parametrize("query, dialect", [
    ("SELECT x.id FROM app.password x", "bigquery"),
    ("SELECT o.id FROM orders o JOIN app.password x ON o.id = x.id", "bigquery"),
    ("SELECT o.id FROM orders o JOIN password.items x ON o.id = x.id", "postgres"),
    ("SELECT o.id FROM orders o JOIN password x ON o.id = x.id", "bigquery"),
    ("SELECT id FROM password.items", "bigquery"),
    ("SELECT id FROM password.password", "bigquery"),
    ("WITH app AS (SELECT 1 AS id) SELECT x.id FROM app.password x", "bigquery"),
    ("SELECT ARRAY(SELECT i FROM u.items i) FROM users u", "bigquery"),
    ("SELECT arr[%(password)s] FROM users", "postgres"),
    ("SELECT arr[{password: UInt32}] FROM users", "clickhouse"),
    ("SELECT id FROM users WHERE name = :password", "postgres"),
    ("SELECT arr[:n], arr[1:2] FROM users", "postgres"),
    ("SELECT INTERVAL '1' password", "postgres"),
    ("SELECT date_trunc('month', at), extract(year FROM at) FROM users", "postgres"),
    ("SELECT datediff(day, a, b) FROM users", "snowflake"),
])
def test_what_only_looks_like_these_is_admitted(query, dialect):
    assert check(query, None, dialect) == ("ADMIT", set())


def test_a_unit_named_like_a_blocked_column_is_a_unit():
    result = SQLVerifier(blocked_columns={"month"}).verify_sql("SELECT date_trunc('month', at) FROM users")
    assert admission_decision(result).value == "ADMIT"


def test_the_schema_of_a_function_is_not_a_field():
    """Refused as an unknown function, not as a read of the column."""
    assert "sensitive_column_access" not in check("SELECT password.f(id) FROM users", None)[1]


WITH_ARRAY = "CREATE TABLE users (id INT, name TEXT, password TEXT, arr INT[], at TIMESTAMP);"


@pytest.mark.parametrize("schema", [WITH_ARRAY, None], ids=["schema", "no-schema"])
@pytest.mark.parametrize("query", [
    "SELECT arr[:password] FROM users",
    "SELECT arr[ : PassWord ] FROM users",
    'SELECT arr[:"password"] FROM users',
    "SELECT arr[:password:2] FROM users",
    "SELECT arr[:password + 1] FROM users",
    "SELECT (arr)[1:2][:password] FROM users",
    "SELECT arr[:u.password] FROM users u",
    "SELECT arr[password:] FROM users",
    "SELECT arr[1:password] FROM users",
    "SELECT array_length(arr[:password], 1) FROM users",
    "SELECT id FROM users ORDER BY arr[:password]",
    "SELECT date_trunc(password, at) FROM users",
    "SELECT date_trunc(PassWord, at) FROM users",
    'SELECT date_trunc("password", at) FROM users',
    "SELECT date_trunc(u.password, at) FROM users u",
    "SELECT date_part(password, at) FROM users",
    "SELECT id FROM users WHERE date_trunc(password, at) IS NOT NULL",
])
def test_a_slice_and_the_unit_of_a_date_function_are_reads(query, schema):
    decision, types = check(query, schema)
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


@pytest.mark.parametrize("query, dialect", [
    ("SELECT arr[:password] FROM users", "duckdb"),
    ("SELECT date_trunc(password, at) FROM users", "duckdb"),
    ("SELECT date_diff(password, at, at) FROM users", "duckdb"),
    ("SELECT date_trunc(password, at) FROM users", "trino"),
    ("SELECT date_add(password, 1, at) FROM users", "trino"),
    ("SELECT date_trunc(password, at) FROM users", "clickhouse"),
    ("SELECT dateDiff(password, at, at) FROM users", "clickhouse"),
    ("SELECT date_trunc(password, at) FROM users", "databricks"),
    ("SELECT trunc(at, password) FROM users", "spark"),
    ("SELECT date_part(password, at) FROM users", "redshift"),
    ("SELECT last_day(at, password) FROM users", "snowflake"),
])
def test_a_slice_and_a_unit_in_the_other_dialects(query, dialect):
    decision, types = check(query, None, dialect)
    assert decision == "BLOCKED"
    assert "sensitive_column_access" in types


def test_a_table_name_of_four_parts_is_not_a_field():
    """Refused for another reason, so not reported as a read of the column."""
    assert "sensitive_column_access" not in check("SELECT x.id FROM srv.db.hr.password AS x", None)[1]


# --- What the query returns must not depend on a protected column -----------

NAMES = st.sampled_from(["id", "password", "PASSWORD"])
SOURCES = st.one_of(
    st.sampled_from(["users", "users2", "orders"]),
    st.tuples(st.sampled_from(["guess", "n", "'p1'"]), NAMES).map(
        lambda c: f"(SELECT {c[0]} AS {c[1]} FROM guesses)"
    ),
    st.tuples(st.sampled_from(["guess", "'p1'"]), NAMES).map(
        lambda c: f"(SELECT * FROM (SELECT {c[0]} AS {c[1]}, n AS hit FROM guesses))"
    ),
    st.sampled_from(["g", "(SELECT * FROM g)", "(SELECT id, name FROM users)", "(SELECT id FROM orders)"]),
)
JOINS = st.one_of(
    st.sampled_from(["NATURAL JOIN {}", "natural left join {}", "NATURAL\tINNER\nJOIN {}", "CROSS JOIN {}"]),
    st.lists(NAMES, min_size=1, max_size=2, unique_by=str.lower).map(
        lambda names: "JOIN {} USING (" + ", ".join(names) + ")"
    ),
)


@st.composite
def joined(draw):
    parts = [draw(st.sampled_from(["users", "users2"])) + " AS t0"]
    for i in range(1, draw(st.integers(2, 3))):
        parts.append(draw(JOINS).format(draw(SOURCES) + f" AS t{i}"))
    cte = draw(st.sampled_from(["g(password)", "g(id)", "g(x)"]))
    return f"WITH {cte} AS (SELECT guess FROM guesses) SELECT count(*) FROM {' '.join(parts)}"


DATABASE_SCHEMA = SCHEMA + "CREATE TABLE users2 (id INT, password TEXT);"


def rows(query, passwords):
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(DATABASE_SCHEMA)
        db.executemany("INSERT INTO users VALUES (?, ?, ?)", [(1, "ann", passwords[0]), (2, "bob", passwords[1])])
        db.executemany("INSERT INTO users2 VALUES (?, ?)", [(1, passwords[2]), (2, "p1")])
        db.executemany("INSERT INTO orders VALUES (?, ?, ?)", [(1, 1, 5), (2, 2, 6)])
        db.executemany("INSERT INTO guesses VALUES (?, ?)", [(1, "p1"), (2, "p2")])
        return db.execute(query).fetchall()
    except sqlite3.OperationalError:
        return None  # not a query SQLite runs
    finally:
        db.close()


SECRETS = [("p1", "p2", "p1"), ("p1", "p1", "z"), ("q", "r", "s"), ("p2", "p2", "p2")]


@settings(max_examples=400, deadline=None)
@given(joined())
def test_an_admitted_join_returns_the_same_whatever_the_passwords_are(query):
    if len({str(rows(query, secret)) for secret in SECRETS}) > 1:
        assert check(query, DATABASE_SCHEMA, "sqlite")[0] == "BLOCKED"
        assert check(query, None, "sqlite")[0] == "BLOCKED"


def test_the_property_can_fail():
    """The control: these reads change what SQLite returns."""
    for join in ("JOIN users AS b USING (password)", "NATURAL JOIN (SELECT guess AS password FROM guesses)"):
        query = f"SELECT count(*) FROM users AS a {join}"
        assert len({str(rows(query, secret)) for secret in SECRETS}) > 1
