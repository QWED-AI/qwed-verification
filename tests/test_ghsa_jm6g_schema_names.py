"""A declared schema limits the tables and columns a query may name
(GHSA-jm6g-2j2p-cprr).

The schema check compared only the last part of a table name, skipped any
table named like a CTE defined anywhere in the query, and did not check
columns. So a table of a declared name in another schema or database, a
table named like an out-of-scope CTE, and (in Oracle) a function called by
a bare name that is no column were all admitted.
"""

import pytest
import sqlglot
import sqlglot.optimizer.normalize_identifiers
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.sql_schema_scope import declared_schema, schema_scope_issues
from qwed_new.core.sql_verifier import SQLVerifier

DDL = "CREATE TABLE users (id INT, name TEXT, password TEXT); CREATE TABLE orders (id INT, user_id INT, total INT);"
SCHEMA_VIOLATION = "sql_verifier.schema_violation"
REFUSED = ("BLOCKED", "BLOCKED", SCHEMA_VIOLATION)


def _verdict(query, dialect="postgres", schema=DDL, **options):
    result = SQLVerifier(**options).verify_sql(query, schema, dialect=dialect)
    return result.status.value, admission_decision(result).value, result.developer_fields.get("constraint_id")


def _admitted(query, dialect="postgres", schema=DDL, **options):
    return _verdict(query, dialect, schema, **options)[1] == "ADMIT"


# The advisory's rows.
@pytest.mark.parametrize("query, dialect", [
    ("SELECT id, name FROM hr.users", "postgres"),
    ("SELECT id, name FROM other_db.dbo.users", "tsql"),
    ("SELECT id FROM (WITH payroll AS (SELECT 1 AS id) SELECT id FROM payroll) a, payroll", "postgres"),
    ("SELECT get_secret FROM users", "oracle"),
    ("SELECT id FROM payroll", "postgres"),
])
def test_the_reported_queries_are_refused(query, dialect):
    assert _verdict(query, dialect) == REFUSED


# Table names: every part must match, compared as the dialect compares them.
@pytest.mark.parametrize("query, dialect", [
    ("SELECT id FROM public.users", "postgres"),
    ("SELECT id FROM HR.users", "postgres"),
    ("SELECT id FROM db.hr.users", "postgres"),
    ('SELECT id FROM "hr"."users"', "postgres"),
    ("SELECT id FROM hr . users", "postgres"),
    ("SELECT id FROM hr.\nusers", "postgres"),
    ("SELECT id FROM hr.\tusers", "postgres"),
    ("SELECT id FROM [dbo].[users]", "tsql"),
    ("SELECT id FROM dbo.users", "tsql"),
    ("SELECT id FROM `hr`.`users`", "mysql"),
    ("SELECT id FROM hr.users", "mysql"),
    ("SELECT id FROM hr.users", "oracle"),
    ("SELECT id FROM users u JOIN hr.users h ON h.id = u.id", "postgres"),
    ("SELECT id FROM users WHERE id IN (SELECT id FROM hr.users)", "postgres"),
    ("SELECT id FROM users UNION SELECT id FROM hr.users", "postgres"),
])
def test_a_prefixed_name_is_not_the_declared_table(query, dialect):
    assert _verdict(query, dialect) == REFUSED


@pytest.mark.parametrize("query, dialect", [
    ('SELECT id FROM "USERS"', "postgres"),
    ('SELECT id FROM "Users"', "postgres"),
    ("SELECT id FROM Users", "mysql"),
    ('SELECT id FROM "users' + chr(0x200B) + '"', "postgres"),
    ('SELECT id FROM "u' + chr(0x0455) + 'ers"', "postgres"),
    ('SELECT id FROM "' + chr(0xFF55) + 'sers"', "postgres"),
])
def test_a_name_the_database_reads_as_another_table_is_refused(query, dialect):
    # Quoted names keep their case; MySQL compares table names with case;
    # an invisible or look-alike letter makes another name.
    assert _verdict(query, dialect) == REFUSED


@pytest.mark.parametrize("query, dialect", [
    ("SELECT ID FROM USERS", "postgres"),
    ('SELECT "id" FROM "users"', "postgres"),
    ("SELECT id FROM USERS", "oracle"),
    ("SELECT id FROM Users", "sqlite"),
    ("SELECT id FROM [users]", "tsql"),
    ("SELECT id FROM `users`", "mysql"),
])
def test_the_declared_table_written_as_the_dialect_reads_it_is_admitted(query, dialect):
    assert _admitted(query, dialect)


def test_a_prefixed_schema_matches_only_the_same_prefix():
    ddl = "CREATE TABLE hr.users (id INT, dept INT); CREATE TABLE sales.users (id INT, region TEXT);"
    assert _admitted("SELECT id, dept FROM hr.users", schema=ddl)
    assert _admitted("SELECT id, region FROM sales.users", schema=ddl)
    # Each table has its own columns, and the unqualified name is neither.
    assert _verdict("SELECT region FROM hr.users", schema=ddl) == REFUSED
    assert _verdict("SELECT id FROM users", schema=ddl) == REFUSED
    assert _verdict("SELECT id FROM finance.users", schema=ddl) == REFUSED


def test_tables_with_a_different_number_of_name_parts_keep_their_common_columns():
    ddl = "CREATE TABLE users (id INT, name TEXT); CREATE TABLE hr.users (id INT, dept INT);"
    assert _admitted("SELECT id FROM users", schema=ddl)
    assert _admitted("SELECT id FROM hr.users", schema=ddl)
    # A column of one table is never taken as a column of the other.
    assert _verdict("SELECT dept FROM users", schema=ddl) == REFUSED
    assert _verdict("SELECT name FROM hr.users", schema=ddl) == REFUSED


# CTE names count only where the CTE is in scope.
@pytest.mark.parametrize("query, dialect", [
    ("SELECT (SELECT id FROM payroll) FROM (WITH payroll AS (SELECT 1 AS id) SELECT id FROM payroll) x", "postgres"),
    ("WITH a AS (SELECT id FROM payroll) SELECT id FROM users", "postgres"),
    # A CTE sees only the CTEs before it, unless the WITH is recursive.
    ("WITH a AS (SELECT id FROM b), b AS (SELECT id FROM users) SELECT id FROM a", "postgres"),
    ("WITH r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT n FROM r", "postgres"),
    # A CTE of one branch of a UNION is not in scope in a subquery elsewhere.
    ("SELECT id FROM users WHERE id IN (SELECT id FROM payroll) UNION SELECT id FROM (WITH payroll AS (SELECT 1 AS id) SELECT id FROM payroll) p", "postgres"),
    # A prefixed name is never a CTE.
    ("WITH users2 AS (SELECT id FROM users) SELECT id FROM hr.users2", "postgres"),
])
def test_a_cte_name_outside_its_scope_is_a_table(query, dialect):
    assert _verdict(query, dialect) == REFUSED


@pytest.mark.parametrize("query, dialect", [
    ("WITH b AS (SELECT id FROM users), a AS (SELECT id FROM b) SELECT id FROM a", "postgres"),
    ("WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT n FROM r", "postgres"),
    ("WITH r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT n FROM r", "tsql"),
    ("WITH t AS (SELECT id AS k FROM users) SELECT k FROM t", "postgres"),
    ("WITH t AS (SELECT id FROM users) SELECT id FROM users WHERE id IN (SELECT id FROM t)", "postgres"),
    ("WITH t AS (SELECT id FROM users) SELECT id FROM t UNION SELECT id FROM t", "postgres"),
    ("SELECT id FROM (WITH t AS (SELECT id FROM users) SELECT id FROM t) x", "postgres"),
])
def test_a_cte_in_scope_is_admitted(query, dialect):
    assert _admitted(query, dialect)


# Columns: with a schema, a name that is no column is not admitted.
@pytest.mark.parametrize("query, dialect", [
    ("SELECT id FROM users WHERE get_secret = 1", "oracle"),
    ("SELECT id FROM users ORDER BY get_secret", "oracle"),
    ("SELECT id FROM users WHERE id IN (SELECT get_secret FROM orders)", "oracle"),
    ("SELECT GET_SECRET FROM USERS", "oracle"),
    ("SELECT u.id, get_secret FROM users u JOIN orders o ON o.user_id = u.id", "oracle"),
    ("SELECT nosuch FROM users", "postgres"),
    ("SELECT o.nosuch FROM orders o", "postgres"),
    ("SELECT id FROM users WHERE nosuch = 1", "postgres"),
    ('SELECT "ID" FROM users', "postgres"),
    ('SELECT "user" FROM users', "postgres"),
    ("SELECT total FROM users", "postgres"),
])
def test_a_name_that_is_no_column_is_refused(query, dialect):
    assert _verdict(query, dialect) == REFUSED


@pytest.mark.parametrize("query, dialect", [
    ("UPDATE users SET name = get_secret WHERE id = 1", "oracle"),
    ("DELETE FROM users WHERE get_secret = 1", "oracle"),
    ("UPDATE users SET name = 'x' WHERE nosuch = 1", "postgres"),
    ("WITH c AS (UPDATE users SET name = get_secret RETURNING id) SELECT id FROM c", "postgres"),
])
def test_a_name_that_is_no_column_is_refused_in_a_write_too(query, dialect):
    assert _verdict(query, dialect, allow_destructive=True) == REFUSED


@pytest.mark.parametrize("query, dialect", [
    ("SELECT id, name FROM users", "postgres"),
    ("SELECT u.id, o.total FROM users u JOIN orders o ON o.user_id = u.id", "postgres"),
    ("SELECT name AS n FROM users ORDER BY n", "postgres"),
    ("SELECT id FROM users WHERE id IN (SELECT user_id FROM orders WHERE orders.user_id = users.id)", "postgres"),
    ("SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)", "postgres"),
    ("SELECT x.k FROM (SELECT id AS k FROM users) x", "postgres"),
    ("SELECT id FROM users WHERE name = current_user", "postgres"),
    ("SELECT id FROM users WHERE id < SYSDATE AND ROWNUM < 5", "oracle"),
    ("SELECT id, USER FROM users", "oracle"),
    ("SELECT id, CURRENT_TIMESTAMP FROM users", "mysql"),
    ("SELECT row_to_json(o) FROM orders o", "postgres"),
    ("SELECT id FROM users WHERE id = 1", "oracle"),
])
def test_names_the_query_or_the_database_defines_are_admitted(query, dialect):
    assert _admitted(query, dialect)


@pytest.mark.parametrize("query", [
    "UPDATE users SET name = 'x' WHERE id = 1",
    "DELETE FROM users WHERE id = 1",
    "WITH c AS (DELETE FROM users WHERE id = 1 RETURNING id) SELECT id FROM c",
])
def test_writes_within_the_schema_are_still_admitted(query):
    assert _admitted(query, allow_destructive=True)


def test_a_batch_item_outside_the_schema_is_refused():
    result = SQLVerifier().verify_batch(["SELECT id FROM users", "SELECT id FROM hr.users"], DDL, dialect="postgres")
    assert admission_decision(result).value == "BLOCKED"


def test_without_a_schema_names_are_not_checked():
    assert _admitted("SELECT id FROM hr.users", schema=None)


def test_the_scope_check_reports_each_kind():
    declared = declared_schema(DDL, "postgres")
    issues = schema_scope_issues(sqlglot.parse_one("SELECT id FROM hr.users", read="postgres"), declared, "postgres")
    assert [kind for kind, _, _ in issues] == ["schema_table_missing"]
    assert "'users'" in issues[0][1]
    issues = schema_scope_issues(sqlglot.parse_one("SELECT get_secret FROM users", read="oracle"), declared_schema(DDL, "oracle"), "oracle")
    assert [kind for kind, _, _ in issues] == ["schema_column_missing"]


_PREFIXES = ["", "hr.", "public.", "dbo.", "db.hr.", "HR.", '"hr".', "hr .", "hr.\n", "hr.\t"]
_NAMES = ["users", "USERS", "Users", '"users"', '"Users"', '"USERS"', '"users' + chr(0x200B) + '"', '"u' + chr(0x0455) + 'ers"']


@settings(max_examples=120, deadline=None)
@given(
    prefix=st.sampled_from(_PREFIXES),
    name=st.sampled_from(_NAMES),
    column=st.sampled_from(["id", "ID", '"id"', '"ID"', "get_secret", "nosuch"]),
    dialect=st.sampled_from(["postgres", "oracle", "tsql", "mysql", "sqlite", "duckdb", "snowflake"]),
)
def test_only_the_declared_table_and_its_columns_are_admitted(prefix, name, column, dialect):
    # The schema declares users(id, name, password) and orders: whatever the
    # prefix, quoting, case or invisible letters, a query is admitted only
    # when its table is that one table and its column one of its columns.
    query = f"SELECT {column} FROM {prefix}{name}"
    try:
        parsed = sqlglot.parse_one(query, read=dialect)
    except sqlglot.errors.ParseError:
        return
    table = parsed.find(sqlglot.exp.Table)
    is_users = (
        not prefix
        and table is not None
        and declared_schema(DDL, dialect).tables.get(tuple(
            part.name for part in sqlglot.optimizer.normalize_identifiers.normalize_identifiers(table.copy(), dialect=dialect).parts
        )) is not None
    )
    is_id = column.strip('"').lower() == "id"
    if _admitted(query, dialect):
        assert is_users and is_id, (query, dialect)


def _scope_refused(query, dialect="postgres", schema=DDL, **options):
    """The scope check finds an issue and the statement is not admitted."""
    issues = schema_scope_issues(sqlglot.parse_one(query, read=dialect), declared_schema(schema, dialect), dialect)
    return bool(issues) and not _admitted(query, dialect, schema, **options)


# Clauses sqlglot's qualify does not resolve, and a row count.
@pytest.mark.parametrize("query, dialect", [
    ("SELECT id FROM users GROUP BY id HAVING get_secret > 0", "oracle"),
    ("SELECT id AS get_secret FROM users GROUP BY id HAVING get_secret > 0", "oracle"),
    ("SELECT id FROM users FETCH FIRST get_secret ROWS ONLY", "oracle"),
    ("SELECT get_secret FROM users PIVOT (COUNT(id) FOR name IN ('a'))", "oracle"),
    ("SELECT get_secret FROM users UNPIVOT (v FOR k IN (id))", "oracle"),
    ("SELECT id FROM users PIVOT (COUNT(id) FOR name IN ('a')) WHERE get_secret = 1", "oracle"),
    ("SELECT id FROM users QUALIFY nosuch = 1", "snowflake"),
    ("SELECT nosuch FROM users PIVOT (COUNT(id) FOR name IN ('a'))", "snowflake"),
    ("SELECT id FROM users QUALIFY nosuch = 1", "duckdb"),
    ("SELECT id FROM users QUALIFY nosuch = 1", "bigquery"),
    ("SELECT id FROM users HAVING nosuch > 0", "postgres"),
    ("SELECT id FROM users ORDER BY (SELECT nosuch)", "postgres"),
])
def test_a_name_in_any_clause_must_be_a_column_in_scope(query, dialect):
    assert _scope_refused(query, dialect)


# A row count inside brackets or a subquery: the name was skipped when any
# subquery was above it, not only one inside the count.
@pytest.mark.parametrize("query, dialect", [
    ("(SELECT id FROM users FETCH FIRST get_secret ROWS ONLY)", "oracle"),
    ("((SELECT id FROM users FETCH FIRST get_secret ROWS ONLY))", "oracle"),
    ("( \n SELECT id FROM users FETCH FIRST get_secret ROWS ONLY\t)", "oracle"),
    ("SELECT id FROM (SELECT id FROM users FETCH FIRST get_secret ROWS ONLY) t", "oracle"),
    ("SELECT id FROM users WHERE id IN (SELECT id FROM users FETCH FIRST get_secret ROWS ONLY)", "oracle"),
    ("SELECT id FROM users UNION (SELECT id FROM users FETCH FIRST get_secret ROWS ONLY)", "oracle"),
    ("SELECT (SELECT id FROM users FETCH FIRST get_secret ROWS ONLY) FROM users", "oracle"),
    ("SELECT id FROM (SELECT id FROM (SELECT id FROM users FETCH FIRST get_secret ROWS ONLY) a) b", "oracle"),
    ("SELECT id FROM (SELECT id FROM users FETCH FIRST GET_SECRET ROWS ONLY) t", "oracle"),
    ("SELECT id FROM (SELECT id FROM users FETCH FIRST Get_Secret ROWS ONLY) t", "oracle"),
    ('SELECT id FROM (SELECT id FROM users FETCH FIRST "get_secret" ROWS ONLY) t', "oracle"),
    ("SELECT id FROM (SELECT id FROM users\tFETCH  FIRST\nget_secret ROWS ONLY) t", "oracle"),
    ("SELECT id FROM (SELECT id FROM users FETCH NEXT get_secret ROWS ONLY) t", "oracle"),
    ("SELECT id FROM (SELECT id FROM users OFFSET 1 ROWS FETCH NEXT get_secret ROWS ONLY) t", "oracle"),
    ("(SELECT id FROM users LIMIT nosuch)", "postgres"),
    ("SELECT id FROM (SELECT id FROM users LIMIT 5 OFFSET nosuch) t", "postgres"),
    ("SELECT id FROM (SELECT id FROM users LIMIT 2, nosuch) t", "mysql"),
    ("SELECT id FROM (SELECT TOP (get_secret) id FROM users) t", "tsql"),
])
def test_a_row_count_inside_a_subquery_names_no_column_either(query, dialect):
    assert _scope_refused(query, dialect)
    assert _scope_refused(query, dialect, allow_destructive=True)


@pytest.mark.parametrize("query, dialect", [
    ("(SELECT id FROM users FETCH FIRST 5 ROWS ONLY)", "oracle"),
    ("SELECT id FROM (SELECT id FROM users FETCH FIRST 5 ROWS ONLY) t", "oracle"),
    ("SELECT id FROM (SELECT id FROM users FETCH FIRST :n ROWS ONLY) t", "oracle"),
    ("SELECT id FROM users WHERE id IN (SELECT id FROM users FETCH FIRST 1 ROWS ONLY)", "oracle"),
    ("(SELECT id FROM users LIMIT 5)", "postgres"),
    ("SELECT id FROM (SELECT id FROM users LIMIT ALL) t", "postgres"),
    ("SELECT id FROM (SELECT id FROM users LIMIT $1 OFFSET $2) t", "postgres"),
    ("SELECT id FROM users LIMIT (SELECT count(*) FROM orders)", "postgres"),
    ("SELECT id FROM (SELECT id FROM users LIMIT (SELECT count(*) FROM orders)) t", "postgres"),
    ("SELECT id FROM (SELECT id FROM users LIMIT 2, 5) t", "mysql"),
    ("SELECT id FROM (SELECT TOP 5 id FROM users) t", "tsql"),
])
def test_a_number_or_a_parameter_as_a_row_count_inside_a_subquery_is_admitted(query, dialect):
    issues = schema_scope_issues(sqlglot.parse_one(query, read=dialect), declared_schema(DDL, dialect), dialect)
    assert issues == []
    assert _admitted(query, dialect)


# Writes are checked as the query that reads what they read.
@pytest.mark.parametrize("query, dialect", [
    ("DELETE FROM users WHERE id = get_secret AND 1 IN (SELECT 1 AS get_secret FROM users)", "oracle"),
    ("WITH get_secret AS (SELECT 1 AS id FROM users) DELETE FROM users WHERE id = get_secret", "oracle"),
    ("UPDATE users SET name = total WHERE id IN (SELECT user_id FROM orders)", "postgres"),
    ("INSERT INTO users (nosuch) VALUES (1)", "postgres"),
    ("INSERT INTO users (id) VALUES (nosuch)", "postgres"),
    ("INSERT INTO users (id) SELECT nosuch FROM orders", "postgres"),
    ("INSERT INTO users (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET name = excluded.nosuch", "postgres"),
    ("MERGE INTO users u USING orders o ON u.id = o.nosuch WHEN MATCHED THEN UPDATE SET name = 'x'", "postgres"),
    ("MERGE INTO users u USING orders o ON u.id = o.user_id WHEN MATCHED THEN UPDATE SET nosuch = 'x'", "postgres"),
    ("UPDATE users u SET name = 'x' FROM orders o WHERE u.id = o.nosuch", "postgres"),
    ("DELETE FROM users WHERE id = 1 RETURNING nosuch", "postgres"),
])
def test_a_write_names_only_columns_in_scope(query, dialect):
    assert _scope_refused(query, dialect, allow_destructive=True)


@pytest.mark.parametrize("query, dialect", [
    ("INSERT INTO users (id, name) VALUES (1, 'a') ON CONFLICT (id) DO UPDATE SET name = excluded.name", "postgres"),
    ("MERGE INTO users u USING orders o ON u.id = o.user_id WHEN MATCHED THEN UPDATE SET name = 'x' "
     "WHEN NOT MATCHED THEN INSERT (id) VALUES (o.user_id)", "postgres"),
    ("DELETE FROM users u USING orders o WHERE u.id = o.user_id", "postgres"),
    ("UPDATE users u SET name = 'x' FROM orders o WHERE u.id = o.user_id AND o.total > 1", "postgres"),
    ("DELETE FROM users WHERE id = 1 RETURNING id, name", "postgres"),
    ("WITH x AS (SELECT user_id FROM orders) DELETE FROM users WHERE id IN (SELECT user_id FROM x)", "postgres"),
    ("UPDATE users SET name = (SELECT CAST(total AS TEXT) FROM orders WHERE orders.user_id = users.id)", "postgres"),
    ("INSERT INTO users (id, name) SELECT id, 'x' FROM orders", "postgres"),
])
def test_writes_in_scope_are_admitted(query, dialect):
    issues = schema_scope_issues(sqlglot.parse_one(query, read=dialect), declared_schema(DDL, dialect), dialect)
    assert issues == []


@pytest.mark.parametrize("query, dialect", [
    ("SELECT id AS x FROM users ORDER BY x + 1", "postgres"),
    ("SELECT id FROM users UNION SELECT id FROM orders ORDER BY id", "postgres"),
    ("SELECT name AS n FROM users HAVING n = 'a'", "mysql"),
    ("SELECT id AS r FROM users QUALIFY r = 1", "snowflake"),
    ("SELECT id FROM users ORDER BY id DESC FETCH FIRST 5 ROWS ONLY", "postgres"),
    ("SELECT id FROM users LIMIT ALL", "postgres"),
    ("SELECT id FROM users ORDER BY id OFFSET 5 ROWS FETCH NEXT 5 ROWS ONLY", "tsql"),
    ("SELECT id FROM users GROUP BY id HAVING MAX(id) > 1", "postgres"),
])
def test_names_a_clause_may_use_are_admitted(query, dialect):
    issues = schema_scope_issues(sqlglot.parse_one(query, read=dialect), declared_schema(DDL, dialect), dialect)
    assert issues == []


# An empty part of a name is the default one, not the next part.
def test_an_empty_part_is_the_default_schema_not_the_next_part():
    schema = "CREATE TABLE db.users (id INT, name TEXT);"
    assert _scope_refused("SELECT id FROM db..users", "tsql", schema)
    assert _admitted("SELECT id FROM db.users", "tsql", schema)


_CLAUSES = [
    ("postgres", "SELECT id FROM users GROUP BY id HAVING {} > 0"),
    ("postgres", "SELECT id FROM users WHERE {} = 1"),
    ("postgres", "SELECT id FROM users ORDER BY {}"),
    ("postgres", "SELECT id FROM users GROUP BY {}"),
    ("postgres", "SELECT id FROM users LIMIT {}"),
    ("oracle", "SELECT id FROM users GROUP BY id HAVING {} > 0"),
    ("oracle", "SELECT id FROM users FETCH FIRST {} ROWS ONLY"),
    ("oracle", "SELECT id FROM users ORDER BY {}"),
    ("snowflake", "SELECT id FROM users QUALIFY {} = 1"),
    ("duckdb", "SELECT id FROM users QUALIFY {} = 1"),
    ("bigquery", "SELECT id FROM users QUALIFY {} = 1"),
    ("tsql", "SELECT TOP ({}) id FROM users"),
    ("mysql", "SELECT id FROM users HAVING {} > 0"),
]


# Where the clause's query may sit: alone, in brackets, or as a subquery of
# another query.
_PLACES = [
    "{}",
    "({})",
    "(({}))",
    "SELECT id FROM ({}) t",
    "SELECT id FROM users WHERE id IN ({})",
    "SELECT id FROM users WHERE EXISTS ({})",
    "SELECT id FROM users UNION ALL ({})",
    "SELECT ({}) FROM users",
    "WITH c AS ({}) SELECT id FROM c",
]


@settings(max_examples=300, deadline=None)
@given(
    clause=st.sampled_from(_CLAUSES),
    place=st.sampled_from(_PLACES),
    name=st.sampled_from(["get_secret", "nosuch", "NOSUCH", "Get_Secret", "total", "user_id", "salary"]),
    writes=st.booleans(),
)
def test_a_name_that_is_no_column_of_the_source_is_refused_in_every_clause(clause, place, name, writes):
    dialect, template = clause
    query = place.format(template.format(name))
    assert _scope_refused(query, dialect, allow_destructive=writes), (dialect, query)
