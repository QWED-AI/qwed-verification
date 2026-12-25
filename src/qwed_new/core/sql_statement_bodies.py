"""Only queries inside a query (#652).

``SQLVerifier`` and ``SQLGuard`` required the top statement to be a query, and
refused listed statements anywhere below it. A statement of any other type was
not checked there: ``WITH c AS (COMMIT) SELECT 1``, and the same with
``INSTALL httpfs``, ``KILL 1`` or ``REFRESH TABLE users``, was admitted.

What stands where a query belongs must now be one:

- the body of a CTE: a query or VALUES. A bare name is no query: sqlglot reads
  a statement it does not know (``WITH c AS (CHECKPOINT)``) as one. ClickHouse
  also gives a name to a value, the other way round (``WITH 1 AS x``);
- each side of UNION, INTERSECT and EXCEPT: the same;
- the body of a subquery: a query, VALUES, or the tables of a bracketed join;
- DuckDB also takes PIVOT, SUMMARIZE and DESCRIBE there, which only read;
- in the write mode, a data change as the body of a CTE (a writable CTE).

sqlglot also reads statements in places that take a value (``ARRAY(COMMIT)``
in BigQuery, ``SELECT (DESCRIBE users)``), so a node that is only ever a
statement is refused at any depth.
"""
from __future__ import annotations

from collections.abc import Iterator

import sqlglot
from sqlglot import exp
from sqlglot.dialects.clickhouse import ClickHouse
from sqlglot.dialects.duckdb import DuckDB

from .sql_write_mode import DATA_CHANGE_TYPES, QUERY_TYPES, statement_root

_ROWS = (*QUERY_TYPES, exp.Values)
# What a FROM lists. External reads through them are refused on their own.
_SOURCES = (exp.Table, exp.TableFromRows, exp.Unnest, exp.Lateral)
# A value: sqlglot counts neither a tuple nor an interval as a Condition.
_VALUES = (exp.Condition, exp.Tuple, exp.Interval)
_DUCKDB_READS = (exp.Pivot, exp.Summarize, exp.Describe)

# Statements and no part of any query, by class name: which of them exist
# depends on the sqlglot version. Those SQLVerifier.ADMIN_COMMANDS and
# DESTRUCTIVE_COMMANDS name are refused at any depth already.
_STATEMENTS = frozenset({
    "Block", "CaseStatement", "Comment", "Commit", "Declare", "Describe", "Disconnect", "EndStatement",
    "ExecuteImmediate", "ExecuteSql", "ForIn", "Get", "IfBlock", "Install", "Iterate", "Kill", "Leave", "ListStage",
    "LockingStatement", "LoopBlock", "MultitableInserts", "Optimize", "Put", "Refresh", "RepeatBlock", "Return",
    "Rollback", "Semicolon", "Show", "Summarize", "Undrop", "WhileBlock",
})


def _side(side: exp.Expression) -> exp.Expression:
    """The statement on one side of a set operation. sqlglot 28 reads the FULL
    of BigQuery's "(SELECT 1) FULL UNION ALL BY NAME ..." as an alias of the
    query before it."""
    side = statement_root(side)
    return side.this if isinstance(side, exp.Alias) else side


def _bodies(
    nodes: list[exp.Expression], dialect: str, writes: bool
) -> Iterator[tuple[exp.Expression, tuple[type, ...]]]:
    """Each part of *nodes* where a query belongs, and the types allowed
    there."""
    engine = sqlglot.Dialect.get_or_raise(dialect)
    rows = _ROWS + (_DUCKDB_READS if isinstance(engine, DuckDB) else ())
    in_cte = rows + (DATA_CHANGE_TYPES if writes else ())
    for node in nodes:
        if isinstance(node, exp.CTE):
            # "WITH x AS c" names a value, "WITH c AS (x)" does not. sqlglot
            # reads "WITH c AS (1, 2)" as a value c with columns and no name.
            names_a_value = isinstance(engine, ClickHouse) and node.args.get("scalar") and node.alias
            yield statement_root(node.this), (*in_cte, *_VALUES) if names_a_value else in_cte
        elif isinstance(node, exp.Subquery):
            yield statement_root(node.this), rows + _SOURCES
        elif isinstance(node, (exp.Union, exp.Intersect, exp.Except)):
            yield _side(node.this), rows
            yield _side(node.expression), rows


def nested_statements(parsed: exp.Expression, dialect: str, writes: bool = False) -> list[str]:
    """The types found in *parsed*, below its top statement, where a query
    belongs, sorted. *writes*: the write mode, which admits a data change
    as the body of a CTE."""
    found = set()
    in_place = {id(statement_root(parsed))}
    nodes = list(parsed.walk())  # one walk for both passes
    for body, allowed in _bodies(nodes, dialect, writes):
        if isinstance(body, allowed):
            in_place.add(id(body))
        else:
            found.add(type(body).__name__)
    for node in nodes:
        if type(node).__name__ in _STATEMENTS and id(node) not in in_place:
            found.add(type(node).__name__)
    return sorted(found)
