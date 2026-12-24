"""SQLVerifier's other quadratic paths, and a bound on the work it does for
one query (GHSA-9973-rqj8-466h).

The fix for the executable-comment pattern left the time after it: on the
sqlglot CI installs, one /verify/sql request still took minutes.

1. The star check walked every table of the SELECT again for each ``*``, and
   walked up to the SELECT from each star and each table: ``SELECT *, *, ...``
   of 12 KB took 18 seconds. Each SELECT's tables are now worked out once.
2. The table check walked up from each table to see whether a CTE of that
   name was in scope, also where no CTE has the name: 2,000 UNIONs took
   seconds there. A name no CTE has is now skipped.
3. sqlglot's column qualification, which the schema check runs, is itself
   more than linear in the syntax tree, and every step costs time in the
   query's length: a 1 MB list of values took 47 seconds. A query longer
   than ``MAX_QUERY_CHARS``, or whose tree has more than ``MAX_AST_NODES``
   nodes, is now refused unread, fail-closed. The bounds are not part of a
   verdict's proof.
"""

import os
import sys
import time
from unittest.mock import MagicMock, patch

import pytest
import sqlglot
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlglot import exp

from qwed_new.core import code_languages, reverification, sql_schema_scope
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticStatus,
    admission_decision,
)
from qwed_new.core.sql_schema_scope import (
    _is_cte_in_scope,
    _table_issues,
    declared_schema,
)
from qwed_new.core.sql_star_columns import aliases_to_tables
from qwed_new.core.sql_verifier import SQLVerifier, _parse_query
from qwed_new.core.sql_work_bounds import (
    CONSTRAINT_QUERY_TOO_LARGE,
    MAX_AST_NODES,
    MAX_QUERY_CHARS,
    enclosing_selects,
    tree_too_large,
)
from qwed_new.guards.sql_guard import SQLGuard

SCHEMA = "CREATE TABLE t (a INT, b INT, password TEXT); CREATE TABLE u (a INT, c INT, token TEXT);"
BOUND_SECONDS = 2.0
# The largest query read took 1.5 seconds with sqlglot 30 and 6 with sqlglot
# 28, the oldest pyproject.toml allows; the quadratic paths took 25 and more.
READ_BOUND_SECONDS = 10.0
if "coverage" in sys.modules:
    # GitHub CI measures coverage, which makes the analysis three to five
    # times slower; the quadratic paths still fail.
    READ_BOUND_SECONDS *= 4
NL, ZWSP = chr(10), chr(0x200B)
E_ACUTE, EMOJI, CYRILLIC_A = chr(0xE9), chr(0x1F600), chr(0x430)


def _seconds(function, *args, **kwargs):
    start = time.perf_counter()
    function(*args, **kwargs)
    return time.perf_counter() - start


def _fields(query, schema=SCHEMA, dialect="mysql", **bounds):
    return SQLVerifier(**bounds).verify_sql(query, schema, dialect).developer_fields


def _string_query(length, fill="x"):
    """A cheap query of exactly *length* characters: one long string."""
    head, tail = "SELECT '", "' FROM t"
    return head + fill * (length - len(head) - len(tail)) + tail


def _nodes(query, dialect="mysql"):
    """The parsed tree's size; a tree too deep for this sqlglot to parse
    counts as past the bound (verify_sql refuses it as a parse error)."""
    try:
        return sum(1 for _ in _parse_query(query, dialect).walk())
    except RecursionError:
        return MAX_AST_NODES + 1


# ---------------------------------------------------------------------------
# The bounds
# ---------------------------------------------------------------------------

def test_the_bounds_are_the_documented_ones():
    assert MAX_QUERY_CHARS == 20_000
    assert MAX_AST_NODES == 5_000
    verifier = SQLVerifier()
    assert (verifier.max_query_chars, verifier.max_ast_nodes) == (MAX_QUERY_CHARS, MAX_AST_NODES)
    assert SQLGuard().max_query_chars == MAX_QUERY_CHARS


@pytest.mark.parametrize("fill", ["x", E_ACUTE, EMOJI, ZWSP, CYRILLIC_A, NL], ids=["ascii", "e-acute", "emoji", "zwsp", "cyrillic", "newline"])
def test_a_query_of_the_bound_is_read_and_one_more_character_is_not(fill):
    """The bound counts characters, not bytes: a character outside ASCII,
    or outside the Basic Multilingual Plane, is one."""
    at_bound, past_it = _string_query(MAX_QUERY_CHARS, fill), _string_query(MAX_QUERY_CHARS + 1, fill)
    assert len(at_bound) == MAX_QUERY_CHARS

    assert _fields(at_bound)["constraint_id"] != CONSTRAINT_QUERY_TOO_LARGE
    assert _fields(past_it)["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE
    assert SQLGuard().verify_query(at_bound, "mysql").get("risk") != "QUERY_TOO_LARGE"
    assert SQLGuard().verify_query(past_it, "mysql")["risk"] == "QUERY_TOO_LARGE"


@pytest.mark.parametrize("dialect", ["mysql", "postgres", "sqlite"])
def test_a_tree_of_the_bound_is_read_and_one_more_node_is_not(dialect):
    query = "SELECT a" + ", a" * 300 + " FROM t"
    size = _nodes(query, dialect)

    assert _fields(query, dialect=dialect, max_ast_nodes=size)["constraint_id"] != CONSTRAINT_QUERY_TOO_LARGE
    assert _fields(query, dialect=dialect, max_ast_nodes=size - 1)["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE


def test_the_tree_is_counted_after_executable_comments_are_expanded():
    """What is analysed is the expanded query, so that is what is counted."""
    hidden = "SELECT a FROM t /*! WHERE a = 1" + " AND a = 1" * 200 + " */"

    assert _nodes("SELECT a FROM t") < 100
    assert _fields(hidden, max_ast_nodes=100)["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE


def test_counting_the_tree_stops_past_the_bound():
    tree = sqlglot.parse_one("SELECT a" + ", a" * 10_000 + " FROM t")
    seen = 0
    walk = exp.Expression.walk

    def counting(self, *args, **kwargs):
        nonlocal seen
        for node in walk(self, *args, **kwargs):
            seen += 1
            yield node

    with patch.object(exp.Expression, "walk", counting):
        assert tree_too_large(tree, 100) is True
    assert seen == 101


def test_a_refused_query_is_blocked_with_no_proof_and_no_echo():
    query = "SELECT a FROM t WHERE a IN (" + ", ".join(["1"] * 10_000) + ")"
    result = SQLVerifier().verify_sql(query, SCHEMA, "mysql")
    fields = result.developer_fields

    assert result.status is DiagnosticStatus.BLOCKED
    assert admission_decision(result) is AdmissionDecision.BLOCKED
    assert result.proof_ref is None
    assert fields["is_valid"] is False
    assert fields["issues"][0]["severity"] == "CRITICAL"
    assert fields["issues"][0]["type"] == "query_too_large"
    assert "1, 1" not in str(fields) and "1, 1" not in result.agent_message


def test_the_bounds_hold_with_the_complexity_check_off():
    query = _string_query(MAX_QUERY_CHARS + 1)
    result = SQLVerifier().verify_sql(query, SCHEMA, "mysql", check_complexity=False)

    assert result.developer_fields["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE


def test_a_deployment_may_raise_or_lower_the_bounds():
    long = _string_query(MAX_QUERY_CHARS + 1)
    short = "SELECT a FROM t"

    assert _fields(long, max_query_chars=MAX_QUERY_CHARS + 1)["constraint_id"] != CONSTRAINT_QUERY_TOO_LARGE
    assert _fields(short, max_query_chars=5)["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE
    assert SQLGuard(max_query_chars=5).verify_query(short)["risk"] == "QUERY_TOO_LARGE"
    assert SQLGuard(max_query_chars=MAX_QUERY_CHARS + 1).verify_query(long).get("risk") != "QUERY_TOO_LARGE"


def test_the_bounds_are_not_part_of_the_proof():
    """A verdict's proof_ref hashes the policy (limits, blocked columns); the
    bounds decide only whether a query is read, so a proof issued by 15.0.0
    is reproduced (#733)."""
    query = "SELECT a FROM t WHERE a = 1"
    default = SQLVerifier().verify_sql(query, SCHEMA, "mysql")
    raised = SQLVerifier(max_query_chars=10**6, max_ast_nodes=10**6).verify_sql(query, SCHEMA, "mysql")

    assert default.status is DiagnosticStatus.VERIFIED
    assert default.proof_ref == raised.proof_ref
    assert set(SQLVerifier.DEFAULT_LIMITS) == {
        "max_tables", "max_joins", "max_subquery_depth", "max_columns", "max_conditions", "max_estimated_cost",
    }


@pytest.mark.parametrize("value", [None, 7, ["SELECT 1"]], ids=repr)
def test_a_value_that_is_not_text_is_refused_as_before(value):
    with pytest.raises(TypeError):
        SQLVerifier().verify_sql(value, SCHEMA, "mysql")
    assert SQLGuard().verify_query(value)["verified"] is False


def test_long_bytes_are_refused_as_bytes_not_as_too_large():
    """Only text is measured; bytes are refused as before, whatever their length."""
    value = b"x" * (MAX_QUERY_CHARS + 1)

    with pytest.raises(TypeError):
        SQLVerifier().verify_sql(value, SCHEMA, "mysql")
    assert "error" in SQLGuard().verify_query(value)


def test_an_empty_query_is_read_as_before():
    assert _fields("")["constraint_id"] != CONSTRAINT_QUERY_TOO_LARGE


# ---------------------------------------------------------------------------
# Every caller of the verifier is bounded
# ---------------------------------------------------------------------------

HUGE = "SELECT a FROM t WHERE a IN (" + ", ".join(["1"] * 300_000) + ")"


@pytest.mark.serial
def test_every_caller_refuses_a_huge_query_in_time():
    """/verify/sql, /verify/batch, /verify/code (sql_verdict),
    /verification-context/from-diagnostic (the SQL engine run again) and
    SQLGuard. A list of values this long took 47 seconds."""
    assert len(HUGE) > 900_000
    assert _seconds(SQLVerifier().verify_sql, HUGE, SCHEMA, "mysql") < BOUND_SECONDS
    assert _seconds(code_languages.sql_verdict, HUGE) < BOUND_SECONDS
    assert _seconds(reverification._run_sql, HUGE, {"schema_ddl": SCHEMA, "dialect": "mysql"}) < BOUND_SECONDS
    assert _seconds(SQLGuard().verify_query, HUGE, "mysql") < BOUND_SECONDS
    assert code_languages.sql_verdict(HUGE).developer_fields["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from qwed_new.api.main import app, get_current_tenant, get_session

    tenant = MagicMock(organization_id=1, user_id=None, api_key=os.environ.get("QWED_TEST_API_KEY", "sentinel"),
                       organization_name="Test Org")
    app.dependency_overrides[get_current_tenant] = lambda: tenant
    app.dependency_overrides[get_session] = lambda: MagicMock(add=MagicMock(), commit=MagicMock())
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_current_tenant, None)
        app.dependency_overrides.pop(get_session, None)


@pytest.mark.serial
def test_the_route_answers_a_query_at_the_body_limit_in_time(client):
    with patch("qwed_new.api.main.check_rate_limit"):
        began = time.perf_counter()
        response = client.post("/verify/sql", json={"query": HUGE, "schema_ddl": SCHEMA, "dialect": "mysql"})
        elapsed = time.perf_counter() - began

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "BLOCKED"
    assert body["admission"] == "BLOCKED"
    assert body["developer_fields"]["constraint_id"] == CONSTRAINT_QUERY_TOO_LARGE
    assert elapsed < 3 * BOUND_SECONDS


# ---------------------------------------------------------------------------
# The largest query that is read is read in bounded time
# ---------------------------------------------------------------------------

def _fill(make, limit=MAX_QUERY_CHARS):
    """The largest n with make(n) no longer than *limit*."""
    n = 1
    while len(make(2 * n)) <= limit:
        n *= 2
    step = n
    while step:
        if len(make(n + step)) <= limit:
            n += step
        step //= 2
    return make(n)


SHAPES = {
    "stars": lambda n: "SELECT " + "*, " * n + "* FROM t",
    "qualified stars": lambda n: "SELECT " + "t.*, " * n + "t.* FROM t",
    "COUNT(*)": lambda n: "SELECT " + "COUNT(*), " * n + "COUNT(*) FROM t",
    "1 *!* (an executable comment's leftovers)": lambda n: "SELECT 1 " + "*!* " * n,
    "a * a": lambda n: "SELECT a" + " * a" * n + " FROM t",
    "ORDER BY a + a": lambda n: "SELECT a FROM t ORDER BY a" + " + a" * n,
    "UNIONs": lambda n: " UNION ".join(["SELECT a FROM t"] * n),
    "UNIONs of stars": lambda n: " UNION ".join(["SELECT * FROM t"] * n),
    "a CTE named t, and UNIONs": lambda n: "WITH t AS (SELECT 1 AS a) " + " UNION ".join(["SELECT a FROM t"] * n),
    "CTEs": lambda n: "WITH " + ", ".join(f"c{i} AS (SELECT a FROM t)" for i in range(n)) + " SELECT a FROM c0",
    "scalar subqueries": lambda n: "SELECT " + ", ".join(["(SELECT a FROM t)"] * n) + " FROM t",
    "star subqueries": lambda n: "SELECT " + ", ".join(["(SELECT * FROM t)"] * n) + " FROM t",
    "tables": lambda n: "SELECT a FROM " + ", ".join(["t"] * n),
    "joins": lambda n: "SELECT 1 FROM t" + "".join(f" JOIN t x{i} ON x{i}.a = t.a" for i in range(n)),
    "a list of values": lambda n: "SELECT a FROM t WHERE a IN (" + ", ".join(["1"] * n) + ")",
    "aliased stars": lambda n: "SELECT " + "x.*, " * n + "x.* FROM t x",
}


@pytest.mark.serial
@pytest.mark.parametrize("make", SHAPES.values(), ids=SHAPES.keys())
def test_the_largest_query_that_is_read_is_read_in_time(make):
    query = _fill(make)

    assert _seconds(SQLVerifier().verify_sql, query, SCHEMA, "mysql") < READ_BOUND_SECONDS
    assert _seconds(SQLVerifier().verify_sql, query, None, "mysql") < READ_BOUND_SECONDS
    assert _seconds(SQLGuard().verify_query, query, "mysql") < READ_BOUND_SECONDS


@pytest.mark.serial
@pytest.mark.parametrize("make", SHAPES.values(), ids=SHAPES.keys())
def test_the_largest_tree_that_is_read_is_read_in_time(make):
    """Just under the node bound, where the whole analysis runs."""
    def read(n):
        return len(make(n)) <= MAX_QUERY_CHARS and _nodes(make(n)) <= MAX_AST_NODES

    n = 1
    while read(2 * n):
        n *= 2
    step = n
    while step:
        if read(n + step):
            n += step
        step //= 2
    query = make(n)
    assert read(n) and not read(n + 1)

    assert _seconds(SQLVerifier().verify_sql, query, SCHEMA, "mysql") < READ_BOUND_SECONDS


# ---------------------------------------------------------------------------
# The star check: each SELECT's tables once
# ---------------------------------------------------------------------------

def _old_enclosing_select(node):
    parent = node.parent
    while parent is not None and not isinstance(parent, exp.Select):
        parent = parent.parent
    return parent


def _old_star_issues(verifier, parsed, tables_in_schema):
    """What _check_star_sensitive_columns found before: the descriptions,
    without the star of a plain COUNT(*), which reads no column (#650)."""
    alias_to_tables = aliases_to_tables(parsed)
    found = []
    for star in parsed.find_all(exp.Star):
        parent = star.parent
        if parent is not None and parent.sql().upper() == "COUNT(*)" and not isinstance(parent.parent, exp.Dot):
            continue
        if isinstance(parent, exp.Column) and parent.table:
            covered = sorted(alias_to_tables.get(parent.table.lower(), set()))
        else:
            select = _old_enclosing_select(star)
            scope = select if select is not None else parsed
            covered = sorted({
                name
                for t in scope.find_all(exp.Table)
                if select is None or _old_enclosing_select(t) is select
                for name in {t.name.lower()} | alias_to_tables.get((t.alias or t.name).lower(), set())
            })
        for t_name in covered:
            schema_cols = tables_in_schema.get(t_name) if t_name else None
            if schema_cols is None:
                continue
            for col in sorted(schema_cols & verifier.blocked_columns):
                found.append(f"Star selection over '{t_name}' exposes sensitive column '{col}'.")
    return found


def _star_issues(query, dialect="postgres"):
    verifier = SQLVerifier()
    parsed = sqlglot.parse_one(query, read=dialect)
    tables = declared_schema(SCHEMA, dialect).by_name
    new = [issue.description for issue in verifier._check_star_sensitive_columns(parsed, tables)]
    return new, _old_star_issues(verifier, parsed, tables)


STAR_QUERIES = [
    "SELECT * FROM t",
    "SELECT t.* FROM t",
    "SELECT x.* FROM t x",
    "SELECT * FROM t x",
    "SELECT * FROM u",
    "SELECT a FROM t",
    "SELECT COUNT(*) FROM t",
    "SELECT COUNT(* EXCLUDE (a)) FROM t",
    "SELECT COUNT(*, a) FROM t",
    "SELECT COUNT(a, *) FROM t",
    "SELECT x.COUNT(*) FROM t",
    "SELECT * FROM t JOIN u ON t.a = u.a",
    "SELECT * FROM t, u",
    "SELECT * FROM (SELECT * FROM t) s",
    "SELECT s.* FROM (SELECT * FROM u) s",
    "SELECT (SELECT * FROM u) FROM t",
    "SELECT a FROM t WHERE a IN (SELECT * FROM u)",
    "SELECT a FROM t WHERE EXISTS (SELECT * FROM u)",
    "WITH c AS (SELECT * FROM t) SELECT * FROM c",
    "WITH t AS (SELECT * FROM u) SELECT * FROM t",
    "SELECT * FROM t UNION SELECT * FROM u",
    "SELECT * FROM t AS u",
    "SELECT u.* FROM t AS u JOIN u AS t ON 1 = 1",
    "SELECT * FROM t x JOIN t y ON x.a = y.a",
    "INSERT INTO t SELECT * FROM u",
    "DELETE FROM t RETURNING *",
    "UPDATE t SET a = (SELECT COUNT(*) FROM u)",
    "SELECT * FROM (SELECT * FROM (SELECT * FROM t) a) b",
    "SELECT t.*, u.* FROM t, u",
    "SELECT * FROM other",
    "SELECT nothing.* FROM t",
]


@pytest.mark.parametrize("query", STAR_QUERIES)
def test_the_star_check_finds_what_it_found(query):
    new, old = _star_issues(query)

    assert new == old


_SELECT_ITEMS = st.sampled_from(["*", "t.*", "u.*", "x.*", "COUNT(*)", "COUNT(t.*)", "COUNT(DISTINCT *)",
                                "COUNT(* EXCLUDE (a))", "COUNT(*, a)", "x.COUNT(*)", "a",
                                "(SELECT * FROM u)", "(SELECT * FROM t) AS s"])
_SOURCES = st.sampled_from([
    "t", "u", "t x", "u x", "t AS u", "t JOIN u ON 1 = 1", "(SELECT * FROM t) x", "(SELECT * FROM u) x",
    "(SELECT a FROM t) x", "t, u",
])


@st.composite
def _star_query(draw):
    def select():
        items = ", ".join(draw(st.lists(_SELECT_ITEMS, min_size=1, max_size=4)))
        return f"SELECT {items} FROM {draw(_SOURCES)}"

    query = select()
    if draw(st.booleans()):
        query += f" UNION {select()}"
    if draw(st.booleans()):
        query = f"WITH {draw(st.sampled_from(['c', 't', 'u']))} AS ({select()}) {query}"
    return query


@settings(max_examples=300, deadline=None)
@given(_star_query())
def test_the_star_check_finds_what_it_found_on_any_query(query):
    new, old = _star_issues(query)

    assert new == old


def _visits(function, *args):
    """How many nodes' children were listed while *function* ran."""
    seen = 0
    listed = exp.Expression.iter_expressions

    def counting(self, *a, **k):
        nonlocal seen
        seen += 1
        return listed(self, *a, **k)

    with patch.object(exp.Expression, "iter_expressions", counting):
        function(*args)
    return seen


@pytest.mark.parametrize("query", [
    "SELECT " + "*, " * 2000 + "* FROM t",
    "SELECT " + "COUNT(*), " * 2000 + "COUNT(*) FROM t",
    "SELECT 1 " + "*!* " * 2000,
    " UNION ".join(["SELECT * FROM t"] * 500),
], ids=["stars", "COUNT(*)", "1 *!*", "UNIONs of stars"])
def test_the_star_check_reads_the_tree_a_few_times_not_once_per_star(query):
    """Deterministic, whatever the machine: before, each star read its SELECT
    again (millions of nodes here)."""
    try:
        parsed = sqlglot.parse_one(query, read="mysql")
    except RecursionError:
        # sqlglot 28 nests "*!*" one level per term and cannot parse this
        # chain; verify_sql refuses it as a parse error.
        assert SQLVerifier().verify_sql(query, SCHEMA, "mysql").status is DiagnosticStatus.BLOCKED
        return
    size = sum(1 for _ in parsed.walk())
    tables = declared_schema(SCHEMA, "mysql").by_name

    assert _visits(SQLVerifier()._check_star_sensitive_columns, parsed, tables) < 10 * size


def test_each_node_is_mapped_to_its_nearest_select():
    parsed = sqlglot.parse_one(
        "SELECT (SELECT * FROM u WHERE EXISTS (SELECT 1 FROM t)) FROM t JOIN u ON t.a = u.a "
        "UNION SELECT * FROM (SELECT * FROM t) s"
    )
    enclosing = enclosing_selects(parsed)

    for node in parsed.walk():
        assert enclosing[id(node)] is _old_enclosing_select(node)


# ---------------------------------------------------------------------------
# The table check: a name no CTE has is not looked up
# ---------------------------------------------------------------------------

def _old_table_issues(query, declared, dialect):
    """_table_issues before: every table looked up as a CTE first."""
    issues = []
    family = sql_schema_scope._family(dialect)
    for table in query.find_all(exp.Table):
        if _is_cte_in_scope(table, family):
            continue
        name = sql_schema_scope._parts(table)
        if name in declared.tables:
            continue
        shown = ".".join(name) or table.sql(dialect=dialect)
        same_last = sorted(".".join(d) for d in declared.tables if name and d[-1] == name[-1])
        if same_last:
            description = (
                f"Table '{shown}' is not a declared table: the schema declares "
                f"{', '.join(repr(d) for d in same_last)}, and a table matches only "
                "with the same schema and database prefix."
            )
        else:
            description = f"Table '{shown}' not found in schema."
        issues.append((sql_schema_scope.TABLE_MISSING, description,
                       "Query only the tables in the declared schema, or add the table to it."))
    return issues


def _table_issue_lists(query, dialect="postgres", schema=SCHEMA):
    parsed = sqlglot.parse_one(query, read=dialect)
    declared = declared_schema(schema, dialect)
    return _table_issues(parsed, declared, dialect), _old_table_issues(parsed, declared, dialect)


CTE_QUERIES = [
    "SELECT a FROM t",
    "SELECT a FROM other",
    "WITH other AS (SELECT a FROM t) SELECT a FROM other",
    "WITH c AS (SELECT a FROM t) SELECT a FROM other",
    "WITH c AS (SELECT a FROM c) SELECT a FROM c",
    "WITH RECURSIVE c AS (SELECT a FROM c) SELECT a FROM c",
    "WITH c AS (SELECT a FROM d), d AS (SELECT a FROM t) SELECT a FROM c",
    "WITH d AS (SELECT a FROM t), c AS (SELECT a FROM d) SELECT a FROM c",
    "SELECT a FROM (WITH c AS (SELECT a FROM t) SELECT a FROM c) x JOIN c ON 1 = 1",
    "WITH c AS (SELECT a FROM t) SELECT a FROM db.c",
    "WITH c AS (SELECT a FROM t) SELECT a FROM \"c\"",
    "WITH C AS (SELECT a FROM t) SELECT a FROM c",
    "WITH c AS (SELECT a FROM t) SELECT a FROM c UNION SELECT a FROM other",
    "INSERT INTO t WITH c AS (SELECT a FROM u) SELECT a FROM c",
]


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "sqlite"])
@pytest.mark.parametrize("query", CTE_QUERIES)
def test_the_table_check_finds_what_it_found(query, dialect):
    try:
        new, old = _table_issue_lists(query, dialect)
    except sqlglot.errors.ParseError:
        pytest.skip("not this dialect's syntax")

    assert new == old


_NAMES = st.sampled_from(["t", "u", "c", "d", "other"])


@st.composite
def _cte_query(draw):
    def select():
        return f"SELECT a FROM {draw(_NAMES)}"

    body = " UNION ".join(select() for _ in range(draw(st.integers(1, 3))))
    names = draw(st.lists(_NAMES, max_size=3, unique=True))
    if not names:
        return body
    recursive = "RECURSIVE " if draw(st.booleans()) else ""
    return f"WITH {recursive}" + ", ".join(f"{name} AS ({select()})" for name in names) + f" {body}"


@settings(max_examples=300, deadline=None)
@given(_cte_query(), st.sampled_from(["postgres", "mysql", "sqlite"]))
def test_the_table_check_finds_what_it_found_on_any_query(query, dialect):
    new, old = _table_issue_lists(query, dialect)

    assert new == old


def test_a_table_no_cte_names_is_not_looked_up():
    parsed = sqlglot.parse_one(" UNION ".join(["SELECT a FROM t"] * 2000), read="postgres")
    declared = declared_schema(SCHEMA, "postgres")

    with patch.object(sql_schema_scope, "_is_cte_in_scope", wraps=_is_cte_in_scope) as looked_up:
        assert _table_issues(parsed, declared, "postgres") == []
    assert looked_up.call_count == 0


def test_a_table_a_cte_names_is_still_looked_up():
    parsed = sqlglot.parse_one("WITH t AS (SELECT 1 AS a) SELECT a FROM t UNION SELECT a FROM t", read="postgres")
    declared = declared_schema(SCHEMA, "postgres")

    with patch.object(sql_schema_scope, "_is_cte_in_scope", wraps=_is_cte_in_scope) as looked_up:
        _table_issues(parsed, declared, "postgres")
    assert looked_up.call_count == 2
