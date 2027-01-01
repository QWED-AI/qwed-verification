"""The function catalogue sorts every kind the installed sqlglot parses.

SQLVerifier and SQLGuard admit a function sqlglot parses into a known
expression only when its kind is in ``TYPED_FUNCTIONS``, so a kind a newer
sqlglot adds is refused until someone reads it. sqlglot 30.34.0 parses
FIND_IN_SET, ST_X and ST_Y into their own kinds (``findinset``, ``stx`` and
``sty``); older versions read them as calls by name. sqlglot 30.35.0 does
the same for BigQuery's ST_GEOGPOINT (``stgeogpoint``), which builds a
point from a longitude and a latitude. Each computes only from its
arguments, so each is admitted whichever way sqlglot reads it, and a near
miss of the name is still refused. ST_GEOGPOINT is built in only in
BigQuery; in any other dialect a bare call runs whatever routine the
database holds under that name, so it is refused there.

sqlglot 30.36.0 adds BigQuery's ST_GEOGFROMGEOJSON (``stgeogfromgeojson``),
which builds a geography from GeoJSON text, and CURRENT_PATH
(``currentpath``), the session's SQL path, built in in Databricks and Trino.
Each is admitted only where it is built in. CURRENT_PATH reports on the
session, so it is not a name known to compute from its arguments: an older
sqlglot reads CURRENT_PATH() as a call by name and refuses it everywhere,
and reads a bare CURRENT_PATH as a column name.

sqlglot 30.39.0 adds BigQuery's IEEE_DIVIDE (``ieeedivide``), which divides
its first argument by its second and gives an infinity or NaN where SAFE_DIVIDE
would give NULL. It computes only from its arguments, so it is admitted in
BigQuery whichever way sqlglot reads it, and refused elsewhere.

sqlglot 30.40.0 parses CARDINALITY, the number of elements of an array or
map, into a kind of its own (``cardinality``) in the dialects that had no
reading of it. Before, it was read by name and admitted as a listed name;
it gets that verdict again. sqlglot 30.41.0 adds ARRAY_UNION
(``arrayunion``), MAP_VALUES (``mapvalues``) and ZIP_WITH (``zipwith``,
which joins two arrays element by element through a lambda). Each computes
only from its arguments. ARRAY_UNION and ZIP_WITH are built in in Spark 3,
Databricks, Presto and Trino; MAP_VALUES in Hive, Spark, Databricks, DuckDB,
Presto and Trino. Each is admitted only there, and only with the number of
arguments it takes: sqlglot reads another number as a call by name, which
can be a routine of the same name, so it is refused. An older sqlglot reads
all three by name and refuses them everywhere, as before.
"""

import inspect
import sqlite3
import sys

import pytest
import sqlglot
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlglot import exp, parse_one
from sqlglot.dialects.dialect import Dialect, Dialects

from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.sql_function_catalogue import (
    BUILT_IN_ONLY_IN,
    REACHING_TYPED_FUNCTIONS,
    TYPED_FUNCTIONS,
    built_in_only_elsewhere,
)
from qwed_new.core.sql_verifier import KNOWN_VALUE_FUNCTIONS, SQLVerifier, external_reads
from qwed_new.guards.sql_guard import SQLGuard

DDL = "CREATE TABLE users (id INT, name TEXT, geom TEXT);"

DIALECTS = [
    "mysql", "postgres", "duckdb", "bigquery", "snowflake", "spark", "databricks", "hive", "clickhouse",
    "starrocks", "doris", "singlestore", "trino", "tsql", "oracle", "sqlite", "redshift",
]

# sqlglot 30.36.0 and later parse CURRENT_PATH into a kind of its own.
PARSES_CURRENT_PATH = hasattr(exp, "CurrentPath")
# sqlglot 30.39.0 and later parse IEEE_DIVIDE into a kind of its own.
PARSES_IEEE_DIVIDE = hasattr(exp, "IeeeDivide")
# sqlglot 30.41.0 and later parse ARRAY_UNION, MAP_VALUES and ZIP_WITH into kinds of their own.
PARSES_ARRAY_UNION = hasattr(exp, "ArrayUnion")
_ARRAY_UNION_REASON = "an older sqlglot reads ARRAY_UNION, MAP_VALUES and ZIP_WITH by name, and refuses them"
# Where ARRAY_UNION and ZIP_WITH are built in; MAP_VALUES is built in in these and Hive's kin and DuckDB too.
_SPARK_AND_PRESTO = ("spark", "databricks", "presto", "trino")
_MAP_VALUES_HOMES = _SPARK_AND_PRESTO + ("hive", "spark2", "duckdb")


def _function_kinds():
    """Every ``exp.Func`` kind of the installed sqlglot, with every dialect
    loaded so that a kind a dialect defines is counted too."""
    for dialect in Dialects:
        if dialect.value:
            Dialect.get_or_raise(dialect.value)
    modules = [
        module for name, module in list(sys.modules.items())
        if module is not None and (name == "sqlglot" or name.startswith("sqlglot."))
    ]
    return {
        cls.key for module in modules for _, cls in inspect.getmembers(module, inspect.isclass)
        if issubclass(cls, exp.Func)
    }


def _verdicts(query, dialect):
    with_schema = admission_decision(SQLVerifier().verify_sql(query, DDL, dialect=dialect)).value
    without = admission_decision(SQLVerifier().verify_sql(query, None, dialect=dialect)).value
    guard = SQLGuard().verify_query(query, dialect=dialect)
    return with_schema, without, guard["verified"]


def test_every_function_kind_of_the_installed_sqlglot_is_sorted():
    # An anonymous call is checked by name against KNOWN_VALUE_FUNCTIONS.
    unsorted = sorted(_function_kinds() - TYPED_FUNCTIONS - REACHING_TYPED_FUNCTIONS - {"anonymous"})
    assert not unsorted, (
        f"sqlglot {sqlglot.__version__} parses function kinds the catalogue does not sort: {unsorted}. "
        "Read what each computes and add it to TYPED_FUNCTIONS or REACHING_TYPED_FUNCTIONS in "
        "src/qwed_new/core/sql_function_catalogue.py."
    )


def test_no_kind_is_both_admitted_and_reaching():
    assert not TYPED_FUNCTIONS & REACHING_TYPED_FUNCTIONS


def test_a_kind_built_in_in_one_dialect_is_sorted():
    assert set(BUILT_IN_ONLY_IN) <= TYPED_FUNCTIONS | KNOWN_VALUE_FUNCTIONS


@pytest.mark.parametrize("dialect, elsewhere", [
    ("bigquery", False),
    (" bigquery ", False),
    ("bigquery, normalization_strategy=lowercase", False),
    ("postgres", True),
    ("mysql", True),
    ("", True),
    (None, True),
    # A dialect name sqlglot does not resolve is not BigQuery.
    ("BigQuery", True),
    ("bigqurey", True),
    ("big_query", True),
    ("bigqu" + chr(0x435) + "ry", True),
    ("bigquery" + chr(0x200B), True),
])
def test_the_bigquery_names_are_built_in_only_in_bigquery(dialect, elsewhere):
    for name in ("stgeogpoint", "st_geogpoint", "stgeogfromgeojson", "st_geogfromgeojson", "ieeedivide", "ieee_divide"):
        assert built_in_only_elsewhere(name, dialect) is elsewhere
    # A name not tied to one dialect is built in wherever it is listed.
    assert built_in_only_elsewhere("abs", dialect) is False


@pytest.mark.parametrize("dialect, elsewhere", [
    ("databricks", False),
    ("trino", False),
    ("databricks, normalization_strategy=lowercase", False),
    # Spark is Databricks' base and Presto is Trino's: neither has it.
    ("spark", True),
    ("presto", True),
    ("postgres", True),
    ("bigquery", True),
    ("", True),
    (None, True),
    ("Databricks", True),
    ("trino" + chr(0x200B), True),
    ("tr" + chr(0x456) + "no", True),
])
def test_current_path_is_built_in_only_in_databricks_and_trino(dialect, elsewhere):
    assert built_in_only_elsewhere("currentpath", dialect) is elsewhere


def test_athena_has_current_path_where_sqlglot_builds_athena_on_trino():
    # Athena's engine is Trino's; sqlglot 30 builds its Athena on Trino, 28 does not.
    on_trino = isinstance(Dialect.get_or_raise("athena"), type(Dialect.get_or_raise("trino")))
    assert built_in_only_elsewhere("currentpath", "athena") is not on_trino


@pytest.mark.parametrize("dialect, elsewhere", [
    ("spark", False),
    ("databricks", False),
    ("presto", False),
    ("trino", False),
    ("databricks, normalization_strategy=lowercase", False),
    # Hive has neither, nor Spark before 2.4, which sqlglot's Spark 2 covers.
    ("hive", True),
    ("spark2", True),
    ("duckdb", True),
    ("postgres", True),
    ("clickhouse", True),
    ("", True),
    (None, True),
    ("Spark", True),
    ("spark" + chr(0x200B), True),
    ("tr" + chr(0x456) + "no", True),
])
def test_array_union_and_zip_with_are_built_in_only_in_spark_databricks_presto_and_trino(dialect, elsewhere):
    for name in ("arrayunion", "zipwith"):
        assert built_in_only_elsewhere(name, dialect) is elsewhere


@pytest.mark.parametrize("dialect, elsewhere", [
    ("hive", False),
    ("spark2", False),
    ("spark", False),
    ("databricks", False),
    ("duckdb", False),
    ("presto", False),
    ("trino", False),
    ("postgres", True),
    ("mysql", True),
    ("snowflake", True),
    ("clickhouse", True),
    ("", True),
    (None, True),
    ("Hive", True),
    ("duckdb" + chr(0x200B), True),
    ("h" + chr(0x456) + "ve", True),
])
def test_map_values_is_built_in_only_in_hive_duckdb_presto_and_their_kin(dialect, elsewhere):
    assert built_in_only_elsewhere("mapvalues", dialect) is elsewhere


def test_current_path_is_not_a_name_known_to_compute_from_its_arguments():
    # It reports on the session, as current_setting and version do.
    assert "current_path" not in KNOWN_VALUE_FUNCTIONS
    assert "currentpath" in TYPED_FUNCTIONS


@pytest.mark.parametrize("name", ["find_in_set", "st_x", "st_y", "st_geogpoint", "st_geogfromgeojson", "ieee_divide"])
def test_the_name_is_known_however_sqlglot_reads_it(name):
    # The name is listed whichever sqlglot is installed: the server image
    # pins one that reads these calls by name, while CI takes the newest.
    assert name in KNOWN_VALUE_FUNCTIONS
    call = parse_one(name + "(a, b)").find(exp.Func)
    assert isinstance(call, exp.Anonymous) or call.key in TYPED_FUNCTIONS


@pytest.mark.parametrize("query", [
    "SELECT ST_X(geom), ST_Y(geom) FROM users",
    "SELECT find_in_set('a', name) FROM users",
    "SELECT id FROM users WHERE FIND_IN_SET(name, 'a,b') > 0 ORDER BY st_x(geom)",
])
@pytest.mark.parametrize("dialect", DIALECTS)
def test_the_sorted_calls_are_admitted(dialect, query):
    assert _verdicts(query, dialect) == ("ADMIT", "ADMIT", True)


@pytest.mark.parametrize("query", [
    "SELECT ST_GEOGPOINT(1, 2)",
    "SELECT ST_GEOGPOINT(id, 2.5) FROM users",
    "SELECT ST_X(ST_GEOGPOINT(id, 2.5)), ST_Y(ST_GEOGPOINT(1, id)) FROM users",
])
@pytest.mark.parametrize("dialect", DIALECTS)
def test_st_geogpoint_is_admitted_only_in_bigquery(dialect, query):
    expected = ("ADMIT", "ADMIT", True) if dialect == "bigquery" else ("BLOCKED", "BLOCKED", False)
    assert _verdicts(query, dialect) == expected


@pytest.mark.parametrize("dialect", DIALECTS + [None])
def test_st_geogpoint_read_by_name_gets_the_same_verdict(dialect):
    # Older sqlglot, the server image's pin among them, reads ST_GEOGPOINT
    # as a call by name; build that call whichever sqlglot is installed.
    query = parse_one("SELECT ST_GEOGPOINT(id, 2.5) FROM users", read=dialect)
    query.find(exp.Func).replace(
        exp.Anonymous(this="ST_GEOGPOINT", expressions=[exp.column("id"), exp.Literal.number(2.5)])
    )
    assert isinstance(query.find(exp.Func), exp.Anonymous)
    assert (external_reads(query, dialect) == ([], [])) is (dialect == "bigquery")


@pytest.mark.parametrize("query", [
    "SELECT ST_GEOGFROMGEOJSON(name) FROM users",
    "SELECT ST_GEOGFROMGEOJSON('{\"type\": \"Point\", \"coordinates\": [1, 2]}')",
    "SELECT ST_GEOGFROMGEOJSON(name, make_valid => TRUE) FROM users",
    "SELECT ST_X(ST_GEOGFROMGEOJSON(name)), ST_Y(ST_GEOGFROMGEOJSON(name)) FROM users",
])
@pytest.mark.parametrize("dialect", DIALECTS)
def test_st_geogfromgeojson_is_admitted_only_in_bigquery(dialect, query):
    expected = ("ADMIT", "ADMIT", True) if dialect == "bigquery" else ("BLOCKED", "BLOCKED", False)
    assert _verdicts(query, dialect) == expected


@pytest.mark.parametrize("dialect", DIALECTS + [None])
def test_st_geogfromgeojson_read_by_name_gets_the_same_verdict(dialect):
    query = parse_one("SELECT ST_GEOGFROMGEOJSON(name) FROM users", read=dialect)
    query.find(exp.Func).replace(exp.Anonymous(this="ST_GEOGFROMGEOJSON", expressions=[exp.column("name")]))
    assert isinstance(query.find(exp.Func), exp.Anonymous)
    assert (external_reads(query, dialect) == ([], [])) is (dialect == "bigquery")


@pytest.mark.parametrize("query", [
    "SELECT IEEE_DIVIDE(id, 2) FROM users",
    "SELECT IEEE_DIVIDE(1, 0), IEEE_DIVIDE(-1, 0), IEEE_DIVIDE(0, 0)",
    "SELECT id FROM users WHERE IEEE_DIVIDE(id, 2) > 1 ORDER BY IEEE_DIVIDE(2, id)",
    "SELECT SAFE_DIVIDE(IEEE_DIVIDE(id, 3), 2) FROM users",
])
@pytest.mark.parametrize("dialect", DIALECTS)
def test_ieee_divide_is_admitted_only_in_bigquery(dialect, query):
    expected = ("ADMIT", "ADMIT", True) if dialect == "bigquery" else ("BLOCKED", "BLOCKED", False)
    assert _verdicts(query, dialect) == expected


@pytest.mark.parametrize("dialect", DIALECTS + [None])
def test_ieee_divide_read_by_name_gets_the_same_verdict(dialect):
    # sqlglot before 30.39.0, the server image's pin among them, reads
    # IEEE_DIVIDE as a call by name; build that call whichever is installed.
    query = parse_one("SELECT IEEE_DIVIDE(id, 2) FROM users", read=dialect)
    query.find(exp.Func).replace(exp.Anonymous(this="IEEE_DIVIDE", expressions=[exp.column("id"), exp.Literal.number(2)]))
    assert isinstance(query.find(exp.Func), exp.Anonymous)
    assert (external_reads(query, dialect) == ([], [])) is (dialect == "bigquery")


@pytest.mark.parametrize("query", [
    "SELECT id FROM users WHERE IEEE_DIVIDE(1, 0) > 0",
    "SELECT id FROM users WHERE id = 1 OR IEEE_DIVIDE(1, 1) = 1",
])
def test_ieee_divide_does_not_make_a_filter_that_reads_no_data_admissible(query):
    # A predicate on constants alone is not worked out for it, so it is not admitted.
    assert _verdicts(query, "bigquery")[:2] == ("BLOCKED", "BLOCKED")


@pytest.mark.parametrize("query", [
    "SELECT id FROM users WHERE id = 1 OR 1 ^= 2",
    "SELECT id FROM users WHERE id = 1 OR NOT 1 ^= 1",
    "SELECT id FROM users WHERE 1 ^= 2",
])
def test_exasol_not_equal_does_not_make_a_tautology_admissible(query):
    # sqlglot 30.39.0 reads Exasol's ^= as not-equal; older versions do not
    # parse it. Either way a filter on constants alone is not admitted.
    assert _verdicts(query, "exasol")[:2] == ("BLOCKED", "BLOCKED")


@pytest.mark.skipif(not PARSES_IEEE_DIVIDE, reason="an older sqlglot reads IEEE_DIVIDE by name, whatever its arguments")
@pytest.mark.parametrize("query", ["SELECT IEEE_DIVIDE(id) FROM users", "SELECT IEEE_DIVIDE(id, 2, 3) FROM users"])
def test_ieee_divide_with_other_than_two_arguments_is_refused(query):
    assert _verdicts(query, "bigquery") == ("BLOCKED", "BLOCKED", False)


@pytest.mark.parametrize("dialect", DIALECTS)
def test_cardinality_gets_the_verdict_it_had_when_read_by_name(dialect):
    # sqlglot 30.40.0 gives it a kind of its own, which was refused until sorted.
    assert _verdicts("SELECT CARDINALITY(name) FROM users", dialect) == ("ADMIT", "ADMIT", True)


@pytest.mark.skipif(not PARSES_ARRAY_UNION, reason=_ARRAY_UNION_REASON)
@pytest.mark.parametrize("query", [
    "SELECT ARRAY_UNION(name, geom) FROM users",
    "SELECT ZIP_WITH(name, geom, (x, y) -> x) FROM users",
    "SELECT id FROM users WHERE CARDINALITY(ARRAY_UNION(name, geom)) > 1",
    "SELECT ZIP_WITH(ARRAY_UNION(name, geom), MAP_VALUES(name), (x, y) -> x) FROM users",
])
@pytest.mark.parametrize("dialect", DIALECTS + ["presto", "spark2"])
def test_array_union_and_zip_with_are_admitted_only_where_they_are_built_in(dialect, query):
    admitted = dialect in _SPARK_AND_PRESTO
    assert _verdicts(query, dialect) == (("ADMIT", "ADMIT", True) if admitted else ("BLOCKED", "BLOCKED", False))


@pytest.mark.skipif(not PARSES_ARRAY_UNION, reason=_ARRAY_UNION_REASON)
@pytest.mark.parametrize("query", [
    "SELECT MAP_VALUES(name) FROM users",
    "SELECT id FROM users WHERE MAP_VALUES(name) IS NOT NULL ORDER BY map_values(geom)",
])
@pytest.mark.parametrize("dialect", DIALECTS + ["presto", "spark2"])
def test_map_values_is_admitted_only_where_it_is_built_in(dialect, query):
    admitted = dialect in _MAP_VALUES_HOMES
    assert _verdicts(query, dialect) == (("ADMIT", "ADMIT", True) if admitted else ("BLOCKED", "BLOCKED", False))


@pytest.mark.parametrize("query", [
    "SELECT ARRAY_UNION(name) FROM users",
    "SELECT ARRAY_UNION(name, geom, name) FROM users",
    "SELECT MAP_VALUES() FROM users",
    "SELECT MAP_VALUES(name, geom) FROM users",
    "SELECT ZIP_WITH(name, geom) FROM users",
    "SELECT ZIP_WITH(name, geom, (x, y) -> x, name) FROM users",
])
@pytest.mark.parametrize("dialect", ["spark", "databricks", "trino", "duckdb"])
def test_a_call_with_another_number_of_arguments_is_refused(dialect, query):
    # sqlglot reads it by name, as it reads a routine of that name with another signature.
    assert _verdicts(query, dialect) == ("BLOCKED", "BLOCKED", False)


@pytest.mark.skipif(not PARSES_ARRAY_UNION, reason=_ARRAY_UNION_REASON)
def test_zip_with_s_lambda_is_checked_like_the_rest_of_the_query():
    # Its parameters are not columns; a column the schema does not hold is refused.
    assert _verdicts("SELECT ZIP_WITH(name, geom, (x, y) -> CONCAT(x, y)) FROM users", "spark") == ("ADMIT", "ADMIT", True)
    query = "SELECT ZIP_WITH(name, geom, (x, y) -> password) FROM users"
    assert admission_decision(SQLVerifier().verify_sql(query, DDL, dialect="spark")).value == "BLOCKED"


@pytest.mark.skipif(not PARSES_ARRAY_UNION, reason="an older sqlglot reads these calls by name, and refuses them")
@pytest.mark.parametrize("dialect, query, admitted", [
    # sqlglot 30.41.0 reads Presto's and Trino's AT_TIMEZONE and WITH_TIMEZONE,
    # and Spark's BIGINT(x), as the expressions they are (a cast for BIGINT).
    ("trino", "SELECT AT_TIMEZONE(CAST(name AS TIMESTAMP), 'UTC') FROM users", True),
    ("presto", "SELECT WITH_TIMEZONE(CAST(name AS TIMESTAMP), 'UTC') FROM users", True),
    ("databricks", "SELECT BIGINT(name) FROM users", True),
    ("trino", "SELECT AT_TIMEZONE(CAST(name AS TIMESTAMP), getenv('TZ')) FROM users", False),
    ("spark", "SELECT BIGINT(reflect('java.lang.System', 'getenv', 'HOME'))", False),
])
def test_the_calls_sqlglot_30_41_reads_as_expressions_are_checked_by_what_they_hold(dialect, query, admitted):
    assert _verdicts(query, dialect) == (("ADMIT", "ADMIT", True) if admitted else ("BLOCKED", "BLOCKED", False))


@pytest.mark.parametrize("query", [
    "SELECT CURRENT_PATH()",
    "SELECT id FROM users WHERE name = CURRENT_PATH()",
])
@pytest.mark.parametrize("dialect", DIALECTS)
def test_current_path_is_admitted_only_where_it_is_built_in(dialect, query):
    # Trino writes it without brackets; with them it does not parse there.
    admitted = PARSES_CURRENT_PATH and dialect == "databricks"
    assert _verdicts(query, dialect) == (("ADMIT", "ADMIT", True) if admitted else ("BLOCKED", "BLOCKED", False))


@pytest.mark.skipif(not PARSES_CURRENT_PATH, reason="an older sqlglot reads CURRENT_PATH as a column")
@pytest.mark.parametrize("dialect", ["databricks", "trino"])
def test_current_path_without_brackets_is_admitted_where_it_is_built_in(dialect):
    query = "SELECT id FROM users WHERE name = CURRENT_PATH"
    assert parse_one(query, read=dialect).find(exp.CurrentPath) is not None
    assert _verdicts(query, dialect) == ("ADMIT", "ADMIT", True)


# Written in lower case, so the writer's text is not the input: the guard
# hands back what the writer wrote, in the dialect's own form.
@pytest.mark.parametrize("dialect, query, kept", [
    ("bigquery", "select st_geogfromgeojson(name, make_valid => true) from users", "st_geogfromgeojson(name, make_valid => TRUE)"),
    ("trino", "select id from users where name = current_path", "= current_path"),
    ("databricks", "select current_path()", "SELECT CURRENT_PATH"),
    ("bigquery", "select st_geogpoint(id, 2.5) from users", "st_geogpoint(id, 2.5) FROM users"),
    ("bigquery", "select ieee_divide(id, 2) from users", "ieee_divide(id, 2) FROM users"),
    ("trino", "select array_union(name, geom) from users", "array_union(name, geom) FROM users"),
    ("duckdb", "select map_values(name) from users", "map_values(name) FROM users"),
    ("spark", "select zip_with(name, geom, (x, y) -> x) from users", "zip_with(name, geom, (x, y) -> x)"),
    # The default dialect cannot write FINAL, so the generic writer raised (#556).
    ("clickhouse", "select * from users final", "SELECT * FROM users FINAL"),
])
def test_the_guard_writes_an_admitted_query_back_in_its_dialect(dialect, query, kept):
    if dialect == "databricks" and not PARSES_CURRENT_PATH:
        pytest.skip("an older sqlglot reads CURRENT_PATH() as a call by name, and refuses it")
    if any(name in query for name in ("array_union", "map_values", "zip_with")) and not PARSES_ARRAY_UNION:
        pytest.skip(_ARRAY_UNION_REASON)
    guard = SQLGuard().verify_query(query, dialect=dialect)
    assert guard["verified"] is True, guard
    written = guard["normalized_query"]
    assert written != query, written
    assert written.startswith("SELECT "), written
    assert kept.lower() in written.lower(), written
    assert "current_path()" not in written.lower() or dialect == "databricks", written
    # Read back in the same dialect, it is admitted again.
    assert SQLGuard().verify_query(written, dialect=dialect)["verified"] is True, written


@pytest.mark.parametrize("query", [
    "select cast(name as date) from users",
    "select cast('2020-01-01 16:03:05' as datetime)",
])
def test_a_rewrite_that_reads_back_as_another_query_is_handed_back_as_checked(query):
    # SQLite's writer gives DATE(name) (sqlglot 28.0.0 and later) and
    # DATETIME(...) (30.35.0 and later), another tree, so the guard returns
    # the query as it was checked. A writer that keeps the cast is used.
    writer = parse_one(query, read="sqlite").sql(dialect="sqlite")
    written = SQLGuard().verify_query(query, dialect="sqlite")["normalized_query"]
    if "CAST(" in writer.upper():
        assert written == writer
    else:
        assert written == query, writer


# SQLite's writer turns CAST(x AS DATE) into DATE(x): the cast gives 2020 (a
# number), the function '2020-01-01' (text). The guard hands out a rewritten
# query only when it reads back as the same tree, so what it returns runs as
# the query it checked.
@pytest.mark.parametrize("query", [
    "SELECT CAST('2020-01-01 16:03:05' AS DATE)",
    "SELECT CAST('2020-01-01 16:03:05' AS DATETIME)",
    "SELECT CAST(name AS DATE), CAST(name AS DATETIME) FROM users",
    "SELECT CAST('12abc' AS INTEGER), CAST('1.5' AS REAL), CAST(1 AS TEXT)",
    "SELECT 'a' || 'b', 7 / 2, 7 % 3, LENGTH(name), UPPER(name) FROM users",
    "SELECT id FROM users WHERE name IS NOT NULL ORDER BY id LIMIT 1",
])
def test_the_guard_s_query_returns_what_the_checked_query_returns_in_sqlite(query):
    guard = SQLGuard().verify_query(query, dialect="sqlite")
    assert guard["verified"] is True, guard
    database = sqlite3.connect(":memory:")
    try:
        database.execute("CREATE TABLE users (id INTEGER, name TEXT, geom TEXT)")
        database.execute("INSERT INTO users VALUES (1, '2020-01-01 16:03:05', 'x')")

        def rows(sql):
            return [tuple((type(value).__name__, value) for value in row) for row in database.execute(sql).fetchall()]

        assert rows(guard["normalized_query"]) == rows(query), guard["normalized_query"]
    finally:
        database.close()


def test_a_query_the_writer_cannot_write_is_handed_back_as_checked():
    from qwed_new.guards.sql_guard import _written_back

    class Unwritable:
        def sql(self, **_options):
            raise ValueError("a construct the dialect's writer does not support")

    # As checked, to the last character: MySQL needs the space after a final "-- ".
    assert _written_back(Unwritable(), "  SELECT id FROM users -- \n", "mysql") == "  SELECT id FROM users -- \n"


@pytest.mark.parametrize("query", [
    "SELECT ST_X(geom), ST_Y(geom) FROM users",
    "SELECT find_in_set('a', name) FROM users",
    "SELECT id FROM users WHERE FIND_IN_SET(name, 'a,b') > 0 ORDER BY st_x(geom)",
])
@pytest.mark.parametrize("dialect", DIALECTS)
def test_a_query_the_guard_writes_back_is_admitted_again(dialect, query):
    written = SQLGuard().verify_query(query, dialect=dialect)["normalized_query"]
    assert SQLGuard().verify_query(written, dialect=dialect)["verified"] is True, written


@pytest.mark.parametrize("dialect, query", [
    # MySQL's ST_X(point, new_x) returns the point with X replaced.
    ("mysql", "SELECT ST_X(geom, 1.5) FROM users"),
    ("mysql", "SELECT st_x(geom), St_Y(geom), Find_In_Set('a', name) FROM users"),
    ("mysql", "SELECT ST_X (geom), ST_Y\t(geom), FIND_IN_SET\n('a', name) FROM users"),
    ("mysql", "SELECT ST_X/**/(geom) FROM users"),
    ("mysql", "SELECT find_in_set('a', (SELECT name FROM users)) FROM users"),
    ("bigquery", "SELECT st_geogpoint(id, 1), St_GeogPoint(1, id), ST_GEOGPOINT(-0.1, 51.5) FROM users"),
    ("bigquery", "SELECT ST_GEOGPOINT (id, 1), ST_GEOGPOINT\t(1, id), ST_GEOGPOINT\n(1, 2) FROM users"),
    ("bigquery", "SELECT ST_GEOGPOINT/**/(id, 1) FROM users"),
    ("bigquery", "SELECT ST_GEOGPOINT((SELECT MAX(id) FROM users), 1) FROM users"),
    ("bigquery", "SELECT st_geogfromgeojson(name), St_GeogFromGeoJson(name) FROM users"),
    ("bigquery", "SELECT ST_GEOGFROMGEOJSON (name), ST_GEOGFROMGEOJSON\t(name), ST_GEOGFROMGEOJSON\n(name) FROM users"),
    ("bigquery", "SELECT ST_GEOGFROMGEOJSON((SELECT MAX(name) FROM users)) FROM users"),
    ("bigquery", "SELECT ieee_divide(id, 2), Ieee_Divide(2, id), IEEE_DIVIDE(-0.5, 1e3) FROM users"),
    ("bigquery", "SELECT IEEE_DIVIDE (id, 2), IEEE_DIVIDE\t(id, 2), IEEE_DIVIDE\n(id, 2) FROM users"),
    ("bigquery", "SELECT IEEE_DIVIDE/**/(id, 2) FROM users"),
    ("bigquery", "SELECT IEEE_DIVIDE((SELECT MAX(id) FROM users), 2) FROM users"),
])
def test_other_forms_of_the_same_call_are_admitted(dialect, query):
    assert _verdicts(query, dialect) == ("ADMIT", "ADMIT", True)


@pytest.mark.skipif(not PARSES_ARRAY_UNION, reason=_ARRAY_UNION_REASON)
@pytest.mark.parametrize("dialect, query", [
    ("spark", "SELECT array_union(name, geom), Array_Union(geom, name), ARRAY_UNION(ARRAY(1), ARRAY(2)) FROM users"),
    ("trino", "SELECT ARRAY_UNION (name, geom), ARRAY_UNION\t(name, geom), ARRAY_UNION\n(name, geom) FROM users"),
    ("spark", "SELECT ARRAY_UNION/**/(name, geom) FROM users"),
    ("databricks", "SELECT map_values(name), Map_Values(geom) FROM users"),
    ("duckdb", "SELECT MAP_VALUES((SELECT MAX(name) FROM users))"),
    ("trino", "SELECT zip_with(name, geom, (x, y) -> x || y) FROM users"),
    ("spark", "SELECT ZIP_WITH(name, geom, (x, y) -> ZIP_WITH(x, y, (a, b) -> a)) FROM users"),
])
def test_other_forms_of_the_spark_and_presto_calls_are_admitted(dialect, query):
    assert _verdicts(query, dialect) == ("ADMIT", "ADMIT", True)


@pytest.mark.parametrize("dialect, query", [
    # A name glued, split or inflected is another function.
    ("mysql", "SELECT stx(geom) FROM users"),
    ("mysql", "SELECT findinset('a', name) FROM users"),
    ("mysql", "SELECT st__x(geom) FROM users"),
    ("mysql", "SELECT find_in_sets('a', name) FROM users"),
    ("mysql", "SELECT find_in_setting('a', name) FROM users"),
    ("mysql", "SELECT st-x(geom) FROM users"),
    ("mysql", "SELECT st.x(geom) FROM users"),
    # A quoted name can name another function.
    ("mysql", 'SELECT "ST_X"(geom) FROM users'),
    ("mysql", "SELECT `find_in_set`('a', name) FROM users"),
    # A call through a schema or package can be any function.
    ("mysql", "SELECT db.find_in_set('a', name) FROM users"),
    ("postgres", "SELECT public.st_x(geom) FROM users"),
    ("tsql", "SELECT dbo.find_in_set('a', name) FROM users"),
    ("oracle", "SELECT pkg.st_y(geom) FROM users"),
    # Used as a table, it is not a row generator.
    ("mysql", "SELECT * FROM find_in_set('a', 'b')"),
    ("mysql", "SELECT * FROM users, st_x(geom)"),
    # A call in the arguments that is refused on its own is still refused.
    ("mysql", "SELECT find_in_set('a', load_file('/etc/passwd')) FROM users"),
    ("mysql", "SELECT ST_X(geom) FROM users WHERE find_in_set('a', sleep(5))"),
    ("duckdb", "SELECT find_in_set('a', getenv('HOME'))"),
    ("postgres", "SELECT ST_Y(query_to_xml('SELECT 1', true, true, ''))"),
    # Look-alike letters from other scripts and zero-width characters.
    ("mysql", "SELECT ST_Х(geom) FROM users"),
    ("mysql", "SELECT find_іn_set('a', name) FROM users"),
    ("mysql", "SELECT ST_Χ(geom) FROM users"),
    ("mysql", "SELECT ST​_X(geom) FROM users"),
    ("mysql", "SELECT ＳＴ_X(geom) FROM users"),
    # The same for ST_GEOGPOINT.
    ("bigquery", "SELECT stgeogpoint(1, 2)"),
    ("bigquery", "SELECT st_geog_point(1, 2)"),
    ("bigquery", "SELECT st__geogpoint(1, 2)"),
    ("bigquery", "SELECT st_geogpoints(1, 2)"),
    ("bigquery", "SELECT st_geogpointing(1, 2)"),
    ("bigquery", "SELECT st-geogpoint(1, 2)"),
    ("bigquery", "SELECT `ST_GEOGPOINT`(1, 2)"),
    ("postgres", 'SELECT "st_geogpoint"(1, 2)'),
    ("bigquery", "SELECT ds.ST_GEOGPOINT(1, 2)"),
    ("bigquery", "SELECT `proj.ds.ST_GEOGPOINT`(1, 2)"),
    ("postgres", "SELECT public.st_geogpoint(1, 2)"),
    ("bigquery", "SELECT * FROM ST_GEOGPOINT(1, 2)"),
    ("bigquery", "SELECT * FROM users, ST_GEOGPOINT(1, 2)"),
    # Applied by name in ClickHouse, where it is not built in.
    ("clickhouse", "SELECT * APPLY(st_geogpoint) FROM users"),
    ("clickhouse", "SELECT * APPLY(ST_GEOGPOINT) FROM users"),
    ("mysql", "SELECT ST_GEOGPOINT(sleep(5), 1) FROM users"),
    ("duckdb", "SELECT ST_GEOGPOINT(getenv('HOME'), 1)"),
    ("bigquery", "SELECT ST_GEOGPOINT(AI.GENERATE('x'), 1)"),
    ("bigquery", "SELECT ST_G\u0415OGPOINT(1, 2)"),
    ("bigquery", "SELECT ST_GE\u039fGPOINT(1, 2)"),
    ("bigquery", "SELECT ST_GEOG\u200bPOINT(1, 2)"),
    ("bigquery", "SELECT ST_GEOGPOINT\ufeff(1, 2)"),
    ("bigquery", "SELECT \uff33T_GEOGPOINT(1, 2)"),
    # The same for ST_GEOGFROMGEOJSON.
    ("bigquery", "SELECT stgeogfromgeojson(name) FROM users"),
    ("bigquery", "SELECT st_geog_from_geojson(name) FROM users"),
    ("bigquery", "SELECT st__geogfromgeojson(name) FROM users"),
    ("bigquery", "SELECT st_geogfromgeojsons(name) FROM users"),
    ("bigquery", "SELECT st_geogfromgeojson_(name) FROM users"),
    ("bigquery", "SELECT `ST_GEOGFROMGEOJSON`(name) FROM users"),
    ("bigquery", "SELECT ds.ST_GEOGFROMGEOJSON(name) FROM users"),
    ("postgres", "SELECT public.st_geogfromgeojson(name) FROM users"),
    ("bigquery", "SELECT * FROM ST_GEOGFROMGEOJSON('{}')"),
    ("bigquery", "SELECT ST_GEOGFROMGEOJSON(AI.GENERATE('x'))"),
    ("duckdb", "SELECT ST_GEOGFROMGEOJSON(getenv('HOME'))"),
    ("clickhouse", "SELECT * APPLY(st_geogfromgeojson) FROM users"),
    ("bigquery", "SELECT ST_GEOGFROMGE\u041eJSON(name) FROM users"),
    ("bigquery", "SELECT ST_GEOGFROM\u200bGEOJSON(name) FROM users"),
    ("bigquery", "SELECT \uff33T_GEOGFROMGEOJSON(name) FROM users"),
    # The same for IEEE_DIVIDE.
    ("bigquery", "SELECT ieeedivide(id, 2) FROM users"),
    ("bigquery", "SELECT ieee__divide(id, 2) FROM users"),
    ("bigquery", "SELECT ieee_divides(id, 2) FROM users"),
    ("bigquery", "SELECT ieee_dividing(id, 2) FROM users"),
    ("bigquery", "SELECT ieee-divide(id, 2) FROM users"),
    ("bigquery", "SELECT `IEEE_DIVIDE`(id, 2) FROM users"),
    ("bigquery", "SELECT ds.IEEE_DIVIDE(id, 2) FROM users"),
    ("postgres", "SELECT public.ieee_divide(id, 2) FROM users"),
    ("bigquery", "SELECT * FROM IEEE_DIVIDE(1, 2)"),
    ("bigquery", "SELECT IEEE_DIVIDE(AI.GENERATE('x'), 2)"),
    ("duckdb", "SELECT IEEE_DIVIDE(getenv('HOME'), 2)"),
    ("clickhouse", "SELECT * APPLY(ieee_divide) FROM users"),
    ("bigquery", "SELECT IEEE_D\u0399VIDE(id, 2) FROM users"),
    ("bigquery", "SELECT I\u0415EE_DIVIDE(id, 2) FROM users"),
    ("bigquery", "SELECT IEEE_\u200bDIVIDE(id, 2) FROM users"),
    ("bigquery", "SELECT IEEE_DIVIDE\ufeff(id, 2) FROM users"),
    ("bigquery", "SELECT \uff29EEE_DIVIDE(id, 2) FROM users"),
    # The same for CURRENT_PATH.
    ("databricks", "SELECT currentpath()"),
    ("databricks", "SELECT current__path()"),
    ("databricks", "SELECT current_paths()"),
    ("databricks", "SELECT current_pathing()"),
    ("databricks", "SELECT `current_path`()"),
    ("databricks", "SELECT db.current_path()"),
    ("databricks", "SELECT * FROM current_path()"),
    ("databricks", "SELECT current_path(sleep(5))"),
    ("trino", "SELECT current_path()"),
    ("presto", "SELECT current_path()"),
    ("spark", "SELECT current_path()"),
    ("databricks", "SELECT curr\u0435nt_path()"),
    ("databricks", "SELECT current\u200b_path()"),
    ("databricks", "SELECT \uff43urrent_path()"),
    # The same for ARRAY_UNION, MAP_VALUES and ZIP_WITH.
    ("spark", "SELECT arrayunion(name, geom) FROM users"),
    ("trino", "SELECT array__union(name, geom) FROM users"),
    ("spark", "SELECT array_unions(name, geom) FROM users"),
    ("trino", "SELECT array_unioned(name, geom) FROM users"),
    ("spark", "SELECT array-union(name, geom) FROM users"),
    ("spark", "SELECT `array_union`(name, geom) FROM users"),
    ("trino", 'SELECT "array_union"(name, geom) FROM users'),
    ("spark", "SELECT db.array_union(name, geom) FROM users"),
    ("trino", "SELECT * FROM array_union(1, 2)"),
    ("spark", "SELECT ARRAY_UNION(name, java_method('java.lang.System', 'getenv', 'HOME')) FROM users"),
    ("spark", "SELECT \u0430rray_union(name, geom) FROM users"),
    ("trino", "SELECT arr\u0430y_union(name, geom) FROM users"),
    ("spark", "SELECT array\u200b_union(name, geom) FROM users"),
    ("trino", "SELECT ARRAY_UNION\ufeff(name, geom) FROM users"),
    ("spark", "SELECT \uff41rray_union(name, geom) FROM users"),
    ("hive", "SELECT mapvalues(name) FROM users"),
    ("duckdb", "SELECT map__values(name) FROM users"),
    ("trino", "SELECT map_value(name) FROM users"),
    ("spark", "SELECT map_values_(name) FROM users"),
    ("hive", "SELECT `map_values`(name) FROM users"),
    ("duckdb", 'SELECT "map_values"(name) FROM users'),
    ("duckdb", "SELECT main.map_values(name) FROM users"),
    ("trino", "SELECT MAP_VALUES(catalog.schema.fn(name)) FROM users"),
    ("duckdb", "SELECT MAP_VALUES(getenv('HOME'))"),
    ("hive", "SELECT MAP_VALUES(reflect('java.lang.System', 'getenv', 'HOME')) FROM users"),
    ("clickhouse", "SELECT * APPLY(map_values) FROM users"),
    ("hive", "SELECT m\u0430p_values(name) FROM users"),
    ("duckdb", "SELECT map_\u200bvalues(name) FROM users"),
    ("trino", "SELECT \uff4dap_values(name) FROM users"),
    ("spark", "SELECT zipwith(name, geom, (x, y) -> x) FROM users"),
    ("trino", "SELECT zip__with(name, geom, (x, y) -> x) FROM users"),
    ("spark", "SELECT zip_withs(name, geom, (x, y) -> x) FROM users"),
    ("databricks", "SELECT `zip_with`(name, geom, (x, y) -> x) FROM users"),
    ("spark", "SELECT db.zip_with(name, geom, (x, y) -> x) FROM users"),
    ("databricks", "SELECT ZIP_WITH(name, geom, (x, y) -> secret('scope', 'key')) FROM users"),
    ("spark", "SELECT ZIP_WITH(name, geom, (x, y) -> reflect('java.lang.System', 'getenv', x)) FROM users"),
    ("trino", "SELECT z\u0456p_with(name, geom, (x, y) -> x) FROM users"),
    ("spark", "SELECT zip\u200b_with(name, geom, (x, y) -> x) FROM users"),
    ("trino", "SELECT \uff5aip_with(name, geom, (x, y) -> x) FROM users"),
])
def test_a_near_miss_or_misuse_is_refused(dialect, query):
    with_schema, without, guard = _verdicts(query, dialect)
    assert (with_schema, without, guard) == ("BLOCKED", "BLOCKED", False)


@pytest.mark.parametrize("query", [
    "SELECT ST_GEOGPOINT(TABLE secret_table, 1)",
    "SELECT id FROM users WHERE id = ABS(TABLE secret_table)",
])
def test_a_table_argument_outside_the_schema_is_refused(query):
    # sqlglot 30.35.0 reads BigQuery's TABLE t inside any call's arguments
    # as a table; older versions do not parse it. Either way, a table the
    # schema does not hold is refused.
    verdict = SQLVerifier().verify_sql(query, DDL, dialect="bigquery")
    assert admission_decision(verdict).value == "BLOCKED"


_LOOK_ALIKES = {
    "s": "ѕ", "x": "х", "y": "у", "i": "і", "e": "е", "t": "τ", "o": "о", "p": "р", "d": "ԁ", "v": "ν", "a": "а",
}
# The arguments each name takes; a call with others is refused whatever its name.
_ARGUMENTS = {"array_union": "(geom, name)", "zip_with": "(geom, name, (x, y) -> x)"}


@st.composite
def _near_misses(draw):
    """A name one change away from one the catalogue admits, and the arguments it takes."""
    name = draw(st.sampled_from([
        "st_x", "st_y", "find_in_set", "st_geogpoint", "st_geogfromgeojson", "current_path", "ieee_divide",
        "array_union", "map_values", "zip_with",
    ]))
    arguments = _ARGUMENTS.get(name, "(geom)")
    change = draw(st.sampled_from(
        ["glue", "double", "suffix", "prefix", "look-alike", "zero-width", "fullwidth"]
    ))
    if change == "glue":
        name = name.replace("_", "")
    elif change == "double":
        at = draw(st.sampled_from([i for i, char in enumerate(name) if char == "_"]))
        name = name[:at] + "_" + name[at:]
    elif change == "suffix":
        name += draw(st.sampled_from(["s", "es", "ed", "ing", "_", "2", "x"]))
    elif change == "prefix":
        name = draw(st.sampled_from(["_", "x", "my_"])) + name
    elif change == "look-alike":
        at = draw(st.sampled_from([i for i, char in enumerate(name) if char in _LOOK_ALIKES]))
        name = name[:at] + _LOOK_ALIKES[name[at]] + name[at + 1:]
    elif change == "zero-width":
        at = draw(st.integers(1, len(name) - 1))
        zero_width = draw(st.sampled_from(["​", "‌", "‍", "⁠", "﻿"]))
        name = name[:at] + zero_width + name[at:]
    else:
        at = draw(st.sampled_from([i for i, char in enumerate(name) if char.isalpha()]))
        name = name[:at] + chr(ord(name[at]) - ord("a") + 0xFF41) + name[at + 1:]
    return draw(st.sampled_from([str.lower, str.upper, str.title]))(name), arguments


@settings(max_examples=150, deadline=None)
@given(
    call=_near_misses(),
    dialect=st.sampled_from(
        ["mysql", "postgres", "duckdb", "spark", "clickhouse", "snowflake", "bigquery", "databricks", "trino", "hive"]
    ),
)
def test_a_name_one_change_from_an_admitted_one_is_refused(call, dialect):
    name, arguments = call
    query = "SELECT " + name + arguments + " FROM users"
    _, without, guard = _verdicts(query, dialect)
    assert (without, guard) == ("BLOCKED", False)


@pytest.mark.parametrize("query", [
    "SELECT ST_GEOGPOINT(1, 2)",
    "SELECT ST_GEOGFROMGEOJSON(name) FROM users",
    "SELECT IEEE_DIVIDE(id, 2) FROM users",
])
def test_a_dialect_given_with_settings_is_refused(query):
    # sqlglot reads settings after a dialect's name; a caller's dialect is a
    # name only (#556), so the BigQuery functions are not admitted through it.
    assert _verdicts(query, "bigquery, normalization_strategy=lowercase") == ("BLOCKED", "BLOCKED", False)
