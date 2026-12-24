"""The sensitive columns a star reads (GHSA-6cpx-8jrq-r7h3).

The check of named columns never sees a star, so ``SELECT * FROM users`` was
admitted even when the schema declares a sensitive column like ``password``.
Each star is resolved to the tables it covers, and is reported when one of
them has a sensitive column.

``COUNT(*)`` counts rows and reads no column, so its star is not one of them
(#650). Only that form: ``COUNT(users.*)`` and ``COUNT(DISTINCT *)`` read the
row, and so may a star that names columns (``COUNT(* EXCLUDE (id))``).
"""
from __future__ import annotations

from sqlglot import exp

from .sql_work_bounds import enclosing_selects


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
