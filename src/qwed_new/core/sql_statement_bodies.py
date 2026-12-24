"""Only queries inside a query (#652).

``SQLVerifier`` and ``SQLGuard`` required the top statement to be a query, and
refused listed statements anywhere below it. A statement of any other type was
not checked there: ``WITH c AS (COMMIT) SELECT 1``, and the same with
``INSTALL httpfs``, ``KILL 1`` or ``REFRESH TABLE users``, was admitted.

What stands where a query belongs must now be one:

- the body of a CTE: a query or VALUES. ClickHouse also gives a name to a
  value (``WITH 1 AS x``). A bare name is no query: sqlglot reads a statement
  it does not know (``WITH c AS (CHECKPOINT)``) as one;
- each side of UNION, INTERSECT and EXCEPT: the same;
- the body of a subquery: a query, VALUES, or the tables of a bracketed join;
- DuckDB also takes PIVOT, SUMMARIZE and DESCRIBE there, which only read;
- in the write mode, a data change (a writable CTE).

sqlglot also reads statements in places that take a value (``ARRAY(COMMIT)``
in BigQuery, ``SELECT (DESCRIBE users)``), so a node that is only ever a
statement is refused at any depth.
"""
from __future__ import annotations

from collections.abc import Iterator

import sqlglot
from sqlglot import exp

from .sql_write_mode import DATA_CHANGE_TYPES, QUERY_TYPES, statement_root


def _types(*names: str) -> tuple[type, ...]:
    """The expression classes of these names that this sqlglot has."""
    return tuple(cls for name in names if isinstance(cls := getattr(exp, name, None), type))


_ROWS = QUERY_TYPES + _types("Values")
# What a FROM lists. External reads through them are refused on their own.
_TABLES = _types("Table", "TableFromRows", "Unnest", "Lateral")
_DUCKDB_READS = _types("Pivot", "Summarize", "Describe")
_VALUES = _types("Condition")
_SET_OPERATIONS = _types("Union", "Intersect", "Except")

# Statements and no part of any query. Those SQLVerifier.ADMIN_COMMANDS and
# DESTRUCTIVE_COMMANDS name are refused at any depth already.
_STATEMENTS = _types(
    "Block", "CaseStatement", "Comment", "Commit", "Declare", "Describe", "Disconnect", "EndStatement",
    "ExecuteImmediate", "ExecuteSql", "ForIn", "Get", "IfBlock", "Install", "Iterate", "Kill", "Leave", "ListStage",
    "LockingStatement", "LoopBlock", "MultitableInserts", "Optimize", "Put", "Refresh", "RepeatBlock", "Return",
    "Rollback", "Semicolon", "Show", "Summarize", "Undrop", "WhileBlock",
)


def _dialect_is(dialect: str, name: str) -> bool:
    """Whether *dialect* is, or extends, the sqlglot dialect *name*."""
    return isinstance(sqlglot.Dialect.get_or_raise(dialect), sqlglot.Dialect.get_or_raise(name).__class__)


def _bodies(node: exp.Expression) -> Iterator[tuple[exp.Expression, bool]]:
    """What stands in *node* where a query belongs, and whether it must be
    rows of its own: the body of a CTE or a side of a UNION, not the tables
    of a bracketed join."""
    if isinstance(node, exp.CTE):
        yield statement_root(node.this), True
    elif isinstance(node, exp.Subquery):
        yield statement_root(node.this), False
    elif isinstance(node, _SET_OPERATIONS):
        yield statement_root(node.this), True
        yield statement_root(node.expression), True


def nested_statements(parsed: exp.Expression, dialect: str, writes: bool = False) -> list[str]:
    """The types found in *parsed*, below its top statement, where a query
    belongs, sorted. *writes*: the write mode, which admits a data change
    in a CTE."""
    duckdb = _DUCKDB_READS if _dialect_is(dialect, "duckdb") else ()
    in_subquery = _ROWS + _TABLES + duckdb + (DATA_CHANGE_TYPES if writes else ())
    in_cte = _ROWS + duckdb + (DATA_CHANGE_TYPES if writes else ())
    if _dialect_is(dialect, "clickhouse"):
        in_cte += _VALUES
    root = statement_root(parsed)
    found = set()
    for node in parsed.walk():
        if node is not root and isinstance(node, _STATEMENTS) and not isinstance(node, duckdb):
            found.add(type(node).__name__)
        for body, rows_only in _bodies(node):
            if not isinstance(body, in_cte if rows_only else in_subquery):
                found.add(type(body).__name__)
    return sorted(found)
