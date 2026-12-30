"""Protected columns a query reads without a column reference (GHSA-p7q5-qh55-p85x).

The check of named columns looks at ``Column`` nodes. Eight forms read a column
that is not one:

- ``JOIN g USING (password)`` compares the column of both sides, and is kept
  as a list of names on the join;
- ``NATURAL JOIN`` compares every column the two sides share, and names none
  (nor does ClickHouse's ``USING *``);
- ``(u).password`` keeps the name as the second half of a ``Dot``;
- ``password.hash``, where no source of that SELECT is called ``password``,
  reads a field of the column ``password``, kept as the table of a ``Column``;
- ``FROM u.password`` in a subquery, where ``u`` is a source of the query around
  it, reads the elements of an array column (BigQuery, Redshift), and looks
  like a table ``password`` in a schema ``u``; ``FROM password.items`` too;
- ``arr[:password]`` slices an array up to the column's value (PostgreSQL), and
  is kept as a parameter ``:password``;
- ``date_trunc(password, d)`` reads the unit from the column, and SQLGlot keeps
  the name as a unit;
- ``SELECT SQL_CACHE password``: MariaDB reads a keyword and the column, and
  SQLGlot a column ``SQL_CACHE`` with the alias ``password`` (GHSA-f3fw-p8jx-g9vp).

For a NATURAL JOIN the columns of each side are worked out from the declared
schema and from the select lists in the query. A side whose columns cannot be
worked out is unknown, and the join is admitted only when the other side is
known to have no protected column.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Optional

from sqlglot import Dialect, exp
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers

from .sql_schema_scope import _family, _is_cte_in_scope
from .sql_work_bounds import enclosing_selects

# In these a path in FROM that starts with a source or a column is an array.
_ARRAY_PATH_DIALECTS = frozenset({"bigquery", "redshift"})
_DATE_PARTS = frozenset(
    name.lower() for names in Dialect.DATE_PART_MAPPING.items() for name in names
)
# A source nested deeper than this is taken as unknown.
_MAX_DEPTH = 40


def _joined_names(join: exp.Join) -> set[str]:
    """The names in a join's USING. SQLite takes a string there as a name,
    and so does MySQL for one in double quotes."""
    return {
        node.name.lower()
        for item in join.args.get("using") or []
        for node in item.walk()
        if isinstance(node, (exp.Identifier, exp.Literal, exp.Var))
    }


class _Qualifiers:
    """What may stand before a column's name in each SELECT: the name or alias
    of one of its own sources, or the schema or catalog of one. A source of
    another SELECT does not count, not even of an outer one, whose name a
    column of the inner one may hide."""

    def __init__(self, parsed: exp.Expression) -> None:
        self._select = enclosing_selects(parsed)
        self._names: dict[tuple[int, str], set[str]] = {}
        for alias in parsed.find_all(exp.TableAlias):
            if not isinstance(alias.parent, exp.CTE):  # a CTE counts where it is read, as a table
                self._add(alias, "table", alias.name)
        for table in parsed.find_all(exp.Table):
            if not table.alias:
                self._add(table, "table", table.name)
            self._add(table, "db", table.db)
            self._add(table, "catalog", table.catalog)

    def _add(self, node: exp.Expression, place: str, name: str) -> None:
        self._names.setdefault((id(self._select[id(node)]), place), set()).add(name.lower())

    def fields_of(self, column: exp.Column, protected: set[str]) -> set[str]:
        """The protected names before the column's that are no source's, so
        that the column is a field of theirs."""
        select = id(self._select[id(column)])
        return {
            column.text(place).lower()
            for place in ("table", "db", "catalog")
            if column.text(place).lower() in protected - self._names.get((select, place), set())
        }


def _of(nodes: list[exp.Expression], *types: type[exp.Expression]) -> Iterator[Any]:
    """What ``find_all`` of the tree gives, from the *nodes* of one walk."""
    return (node for node in nodes if isinstance(node, types))


def _others(sources: set[int], table: int) -> bool:
    return len(sources) > (table in sources)


def _sources(nodes: list[exp.Expression]) -> dict[str, set[int]]:
    """The tables and subqueries that each name in FROM stands for, by id."""
    sources: dict[str, set[int]] = {}
    for alias in _of(nodes, exp.TableAlias):
        if isinstance(alias.parent, exp.CTE):  # counts where it is read, as a table
            continue
        # BigQuery's alias of an array path is kept as the name of its column.
        for name in (alias.name, *(column.name for column in alias.columns)):
            sources.setdefault(name.lower(), set()).add(id(alias.parent))
    for table in _of(nodes, exp.Table):
        if not table.alias:
            sources.setdefault(table.name.lower(), set()).add(id(table))
    return sources


def _array_paths(nodes: list[exp.Expression], protected: set[str], dialect: str) -> set[str]:
    """The protected names in a table's name that starts with the name of
    another source: ``FROM u.password`` next to or inside ``FROM users u``.
    Where there are array paths, one may start with a column's name too:
    ``FROM password.items`` next to or inside ``FROM users``."""
    sources = _sources(nodes)
    paths = []
    for table in _of(nodes, exp.Table):
        names = [part.name.lower() for part in table.parts]
        if len(names) > 1 and protected.intersection(names):
            paths.append((id(table), names))
    found: set[str] = set()
    every = set().union(*sources.values())
    for table, names in paths:
        if _others(sources.get(names[0], set()), table):
            found |= protected.intersection(names[1:])
        elif names[0] in protected and dialect in _ARRAY_PATH_DIALECTS and _others(every, table):
            found.add(names[0])
    return found


def _in_a_column(dot: exp.Dot) -> bool:
    """Whether the names are a column's, not the schema of a function."""
    node: Optional[exp.Expression] = dot
    while isinstance(node, exp.Dot):
        node = node.parent
    return isinstance(node, exp.Column)


def _misread_names(nodes: list[exp.Expression], protected: set[str]) -> list[tuple[str, str]]:
    """The protected names that SQLGlot keeps as a parameter in an array's
    index, or as the unit of a date function. A bound parameter written
    ``arr[:password]`` or ``arr[$password]`` looks the same as the slice, so it
    is refused too."""
    found = [
        (name.name.lower(), "An array index")
        for bracket in _of(nodes, exp.Bracket)
        for index in bracket.expressions
        for name in index.find_all(exp.Placeholder)
        if isinstance(name.this, str)  # not %(password)s or {password: UInt32}
    ]
    for node in _of(nodes, exp.Var, exp.Literal):
        # The word after INTERVAL '1' is never a column.
        if (node.arg_key == "unit" and not isinstance(node.parent, exp.Interval)) or (
            node.arg_key == "this" and isinstance(node.parent, exp.Extract)
        ):
            name = node.name.lower()
            if name not in _DATE_PARTS:  # a column may be called "year", and so is a unit
                found.append((name, "A date function"))
    return [(name, how) for name, how in found if name in protected]


def _bare_names_aliased(nodes: list[exp.Expression], protected: set[str]) -> list[str]:
    """The protected names given as the alias of a bare name. A keyword the
    database knows and SQLGlot does not looks like a bare name, in any
    dialect, and the tree does not say whether AS was written; so the
    alias is taken as the column, as the database may read it."""
    return sorted({
        alias.alias.lower()
        for alias in _of(nodes, exp.Alias)
        if isinstance(alias.this, exp.Column) and not alias.this.table and alias.alias.lower() in protected
    })


def unnamed_reads(parsed: exp.Expression, protected: set[str], dialect: str) -> list[tuple[str, str]]:
    """(protected column, how it is read) for each one *parsed* names in a
    USING, after a dot, before the field of a column, in an array path,
    in an array's index, as the unit of a date function or as the alias
    of a bare name."""
    nodes = list(parsed.walk())
    found = [
        (name, "A join with USING")
        for join in _of(nodes, exp.Join)
        for name in sorted(_joined_names(join) & protected)
    ]
    found.extend((name, "An array path in FROM") for name in sorted(_array_paths(nodes, protected, dialect)))
    found.extend(_misread_names(nodes, protected))
    found.extend((name, "A name after a bare name") for name in _bare_names_aliased(nodes, protected))
    # A table's own name can have a dot in it (``a.b.c.password``).
    in_table_names = {
        id(dot)
        for table in _of(nodes, exp.Table)
        for part in (table.this, table.args.get("db"), table.args.get("catalog"))
        if isinstance(part, exp.Dot)
        for dot in part.find_all(exp.Dot)
    }
    for dot in _of(nodes, exp.Dot):
        if id(dot) not in in_table_names:
            parts = [dot.expression]
            if isinstance(dot.this, exp.Identifier) and _in_a_column(dot):
                parts.append(dot.this)  # `p.d.t`.password.f is a column "password.f"
            found.extend(
                (part.name.lower(), "A field access") for part in parts
                if isinstance(part, exp.Identifier) and part.name.lower() in protected
            )
    qualified = [
        column for column in _of(nodes, exp.Column)
        if any(part.name.lower() in protected for part in column.parts[:-1])
    ]
    if qualified:
        qualifiers = _Qualifiers(parsed)
        for column in qualified:
            found.extend((name, "A field access") for name in sorted(qualifiers.fields_of(column, protected)))
    return found


@dataclass(frozen=True)
class _Columns:
    """The protected columns of a source: those of a declared table, those
    the query itself names in a select list or an alias, and whether these
    are all it can have."""

    declared: frozenset[str] = frozenset()
    made: frozenset[str] = frozenset()
    known: bool = True

    def __or__(self, other: "_Columns") -> "_Columns":
        return _Columns(self.declared | other.declared, self.made | other.made, self.known and other.known)


_UNKNOWN = _Columns(known=False)


def _is_natural(join: exp.Join) -> bool:
    return str(join.args.get("method") or "").upper() == "NATURAL" or any(
        isinstance(item, exp.Star) for item in join.args.get("using") or []
    )


class _Sources:
    """The protected columns of each source of one query. Each node is worked
    out once, so the work stays linear in the query."""

    def __init__(
        self, parsed: exp.Expression, protected: set[str], tables: dict[str, set[str]], dialect: str
    ) -> None:
        self._protected = protected
        self._tables = tables
        self._family = _family(dialect)
        self._done: dict[int, _Columns] = {}
        self._ctes: dict[str, list[exp.CTE]] = {}
        for cte in parsed.find_all(exp.CTE):
            self._ctes.setdefault(cte.alias.lower(), []).append(cte)

    def _made(self, names: list[str]) -> _Columns:
        return _Columns(made=frozenset(name.lower() for name in names) & self._protected)

    def _renamed(self, node: exp.Expression) -> _Columns:
        """The names a source's alias gives its columns (``AS g(a, b)``). The
        names they replace still count."""
        alias = node.args.get("alias")
        return self._made([column.name for column in alias.columns]) if isinstance(alias, exp.TableAlias) else _Columns()

    def of(self, node: Any, depth: int = 0) -> _Columns:
        """The columns of a source with the joins inside it, or of a query."""
        if not isinstance(node, exp.Expression) or depth > _MAX_DEPTH:
            return _UNKNOWN
        if id(node) not in self._done:
            self._done[id(node)] = _UNKNOWN  # for a CTE that reads itself
            columns = self.alone(node, depth)
            for join in node.args.get("joins") or []:
                if not isinstance(node, exp.Select):
                    columns |= self.of(join.this, depth + 1)
            self._done[id(node)] = columns
        return self._done[id(node)]

    def alone(self, node: exp.Expression, depth: int) -> _Columns:
        """The columns of a source without the joins attached to it."""
        if node.args.get("pivots"):
            return _UNKNOWN
        if isinstance(node, exp.Table):
            return self._table(node, depth) | self._renamed(node)
        if isinstance(node, (exp.Subquery, exp.CTE)):
            return self.of(node.this, depth + 1) | self._renamed(node)
        if isinstance(node, exp.Values):
            return self._renamed(node)  # else column1, column2, ...
        if isinstance(node, exp.SetOperation):
            return self._set_operation(node, depth)
        if isinstance(node, exp.Select):
            return self._select(node, depth)
        return _UNKNOWN | self._renamed(node)

    def _table(self, table: exp.Table, depth: int) -> _Columns:
        if not isinstance(table.this, exp.Identifier):
            return _UNKNOWN
        name = table.name.lower()
        columns = _Columns()
        for cte in self._ctes.get(name, []):
            columns |= self.of(cte, depth + 1)
        if name in self._tables:
            return columns | _Columns(declared=frozenset(self._tables[name] & self._protected))
        if name in self._ctes and _is_cte_in_scope(table, self._family):
            return columns
        return columns | _UNKNOWN

    def _set_operation(self, node: exp.Expression, depth: int) -> _Columns:
        """The columns of every side: a long chain is walked, not recursed."""
        columns = _Columns()
        sides = [node]
        while sides:
            side = sides.pop()
            if isinstance(side, exp.SetOperation):
                sides += [side.this, side.expression]
            else:
                columns |= self.of(side, depth + 1)
        return columns

    def _select(self, select: exp.Select, depth: int) -> _Columns:
        columns = _Columns()
        every: Optional[_Columns] = None
        for item in select.expressions:
            star = item.this if isinstance(item, exp.Column) else item
            if isinstance(star, exp.Star):
                if every is None:  # once, however many stars there are
                    every = self._sources(select, depth)
                    columns |= every
                if any(star.args.values()):  # EXCLUDE, REPLACE, RENAME
                    columns |= _UNKNOWN
            elif isinstance(item, (exp.Alias, exp.Column)):
                columns |= self._made([item.alias_or_name])
            else:
                # The database picks the name: PostgreSQL calls
                # (SELECT 'x' AS password) "password".
                columns |= _UNKNOWN
        return columns

    def _sources(self, select: exp.Select, depth: int) -> _Columns:
        columns = _UNKNOWN if select.args.get("laterals") else _Columns()
        from_ = select.args.get("from_")
        for source in [from_.this if from_ else None, *(join.this for join in select.args.get("joins") or [])]:
            columns |= self.of(source, depth + 1)
        return columns

    def natural_joins(self, parent: Optional[exp.Expression]) -> tuple[set[str], bool]:
        """The protected columns the natural joins attached to *parent*
        compare, and whether one of them may compare others."""
        if isinstance(parent, exp.Select):
            from_ = parent.args.get("from_")
            left = self.of(from_.this if from_ else None)
            if parent.args.get("laterals"):
                left |= _UNKNOWN
        else:
            left = self.alone(parent, 0) if parent is not None else _UNKNOWN
        shared: set[str] = set()
        unclear = False
        for join in (parent.args.get("joins") or []) if parent is not None else []:
            right = self.of(join.this)
            if _is_natural(join):
                shared |= (left.declared & right.declared) | left.made | right.made
                unclear |= not (left.known or right.known)
                unclear |= not right.known and bool(left.declared)
                unclear |= not left.known and bool(right.declared)
            left |= right
        return shared, unclear


def natural_join_reads(
    parsed: exp.Expression, protected: set[str], tables: dict[str, set[str]], dialect: str
) -> tuple[list[str], bool]:
    """The protected columns the NATURAL JOINs in *parsed* compare, and
    whether one of them may compare a protected column that cannot be seen.

    *tables* maps each declared table to its columns, both in lower case."""
    if not any(_is_natural(join) for join in parsed.find_all(exp.Join)):
        return [], False
    # Names as the database compares them, to match a CTE with its uses.
    parsed = normalize_identifiers(parsed.copy(), dialect=dialect)
    sources = _Sources(parsed, protected, tables, dialect)
    shared: set[str] = set()
    unclear = False
    parents = {id(join.parent): join.parent for join in parsed.find_all(exp.Join) if _is_natural(join)}
    for parent in parents.values():
        compared, maybe = sources.natural_joins(parent)
        shared |= compared
        unclear |= maybe
    return sorted(shared), unclear
