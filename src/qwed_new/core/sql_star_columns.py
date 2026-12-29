"""The sensitive columns a star reads (GHSA-6cpx-8jrq-r7h3).

The check of named columns never sees a star, so ``SELECT * FROM users`` was
admitted even when the schema declares a sensitive column like ``password``.
Each star is resolved to the tables it covers, and is reported when one of
them has a sensitive column.

``COUNT(*)`` counts rows and reads no column, so its star is not one of them
(#650). Only that form: ``COUNT(users.*)`` and ``COUNT(DISTINCT *)`` read the
row, and so may a star that names columns (``COUNT(* EXCLUDE (id))``).

The alias of a bracketed join stands for every column of each table joined
in it, wherever the first side is a subquery (GHSA-f3fw-p8jx-g9vp).
"""
from __future__ import annotations

from typing import Optional

from sqlglot import exp

from .sql_filter_check import _unparen
from .sql_work_bounds import enclosing_selects


def passed_tables(query: Optional[exp.Expression]) -> set[str]:
    """The tables whose every column the subquery or bracketed join *query*
    gives its alias. A SELECT gives the columns its select list names, so
    none unless it selects a star; a bracketed join gives those of each of
    its sides, the first included (GHSA-f3fw-p8jx-g9vp)."""
    query = _unparen(query)
    if query is None:
        return set()
    if isinstance(query, exp.Subquery):
        passed = passed_tables(query.this)
    elif isinstance(query, exp.Select):
        passed = set()
        if any(
            isinstance(item, exp.Star) or (isinstance(item, exp.Column) and isinstance(item.this, exp.Star))
            for item in query.expressions
        ):
            passed = {tbl.name.lower() for tbl in query.find_all(exp.Table)}
    elif isinstance(query, (exp.Union, exp.Except, exp.Intersect)):
        passed = passed_tables(query.this) | passed_tables(query.expression)
    elif isinstance(query, exp.Table):
        passed = {query.name.lower()}
    else:
        passed = {tbl.name.lower() for tbl in query.find_all(exp.Table)}
    if isinstance(query, (exp.Subquery, exp.Table)):
        for join in query.args.get("joins") or []:
            passed |= passed_tables(join.this)
    return passed


def renamed_tables(parsed: exp.Expression) -> set[str]:
    """The tables whose columns a column list after an alias renames: a
    table's (``users AS u(a, b)``), and a subquery's or bracketed join's
    for the tables it passes every column of (GHSA-f3fw-p8jx-g9vp)."""
    renamed: set[str] = set()
    for node in parsed.find_all(exp.Table, exp.Subquery):
        alias = node.args.get("alias")
        if alias is None or not alias.args.get("columns"):
            continue
        if isinstance(node, exp.Table):
            renamed.add(node.name.lower())
        else:
            renamed |= passed_tables(node.this)
    return renamed


def aliases_to_tables(parsed: exp.Expression) -> dict[str, set[str]]:
    """Each table name and alias in *parsed* with the tables of the database
    it stands for (GHSA-xpfc). An alias used for several tables (one in a
    subquery) stands for each, and the alias of a bracketed join, or of a
    subquery that selects a star, for every table in it."""
    mapping: dict[str, set[str]] = {}
    for tbl in parsed.find_all(exp.Table):
        real = tbl.name.lower()
        mapping.setdefault(real, set()).add(real)
        if tbl.alias:
            mapping.setdefault(tbl.alias.lower(), set()).add(real)
    for subquery in parsed.find_all(exp.Subquery):
        passed = passed_tables(subquery.this) if subquery.alias else set()
        if passed:
            mapping.setdefault(subquery.alias.lower(), set()).update(passed)
    return mapping


def _counts_rows(star: exp.Star) -> bool:
    """Whether *star* is the whole argument of a plain ``COUNT(*)``. One
    called with a schema's name (``x.count(*)``) is not the built-in."""
    count = star.parent
    return (
        type(count) is exp.Count
        and count.this is star
        and not count.expressions
        and not any(star.args.values())
        and not isinstance(count.parent, exp.Dot)
    )


def _tables_and_aliases(tables: list[exp.Table], alias_to_tables: dict[str, set[str]]) -> list[str]:
    """Each of *tables*, and every table its alias or name stands for
    anywhere in the query, sorted."""
    names = {table.name.lower() for table in tables}
    for table in tables:
        names |= alias_to_tables.get((table.alias or table.name).lower(), set())
    return sorted(names)


def star_reads(
    parsed: exp.Expression,
    tables_in_schema: dict[str, set[str]],
    sensitive: set[str],
    alias_to_tables: dict[str, set[str]],
) -> list[tuple[str, str]]:
    """(table, sensitive column) for each star in *parsed* that covers one.

    *alias_to_tables* maps each alias and bare name to the tables it stands
    for anywhere in the query (GHSA-xpfc)."""
    found: list[tuple[str, str]] = []
    enclosing = enclosing_selects(parsed)
    tables = list(parsed.find_all(exp.Table))
    by_select: dict[int, list[exp.Table]] = {}
    for table in tables:
        by_select.setdefault(id(enclosing[id(table)]), []).append(table)
    covered_by: dict[int, list[str]] = {}

    for star in parsed.find_all(exp.Star):
        if _counts_rows(star):
            continue
        parent = star.parent
        if isinstance(parent, exp.Column) and parent.table:
            covered = sorted(alias_to_tables.get(parent.table.lower(), set()))
        else:
            select = enclosing[id(star)]
            if id(select) not in covered_by:
                own = tables if select is None else by_select.get(id(select), [])
                covered_by[id(select)] = _tables_and_aliases(own, alias_to_tables)
            covered = covered_by[id(select)]
        # A table outside the schema is refused by the schema check.
        found.extend(
            (table, column)
            for table in covered
            for column in sorted(tables_in_schema.get(table, set()) & sensitive)
        )
    return found
