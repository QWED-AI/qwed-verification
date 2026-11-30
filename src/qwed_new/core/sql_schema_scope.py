"""The tables and columns a query names, checked against a declared schema.

A declared schema is the set of tables a query may touch, and the columns
each of them has. Three rules follow:

- A table is the declared one only when every part of its name matches: a
  schema or database prefix names another table (``hr.users`` is not a
  declared ``users``), and an unqualified name is not a declared
  ``hr.users``, since the database's search path decides which table that is.
- A name is a CTE only where that CTE is in scope: in the body of the query
  that defines it, and in the CTEs defined after it in the same WITH (or in
  itself, when the WITH is recursive). The same name elsewhere is a table.
- With a schema, every column the query names is a column of a source in
  scope or a name the query defines. Some databases read an unknown name as
  something else: Oracle calls a function of that name with no arguments.

Names are compared as the dialect compares them: unquoted names are folded
to the dialect's case and quoted names are kept as written.
"""
from __future__ import annotations

import inspect
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import sqlglot
from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.errors import OptimizeError
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers
from sqlglot.optimizer.qualify import qualify
from sqlglot.schema import MappingSchema

logger = logging.getLogger(__name__)

# (issue type, description, recommendation)
SchemaIssue = Tuple[str, str, str]

TABLE_MISSING = "schema_table_missing"
COLUMN_MISSING = "schema_column_missing"

# A CTE that names itself is recursive in these dialects without the
# RECURSIVE keyword, so the name inside it is the CTE, not a table.
_IMPLICITLY_RECURSIVE = frozenset({"tsql", "oracle"})

# Built-in values written without brackets, which sqlglot may read as a
# column: they are the database's own, not a name the schema must declare.
# Only unquoted names count (a quoted "user" is a column).
_STANDARD_NILADIC = frozenset({
    "current_user", "session_user", "system_user", "current_role",
    "current_date", "current_time", "current_timestamp", "localtime", "localtimestamp",
})
_NILADIC = {
    "postgres": _STANDARD_NILADIC | {"user", "current_catalog", "current_schema"},
    "oracle": _STANDARD_NILADIC | {
        "user", "uid", "sysdate", "systimestamp", "dbtimezone", "sessiontimezone",
        "rownum", "rowid", "level", "ora_rowscn",
    },
    "tsql": _STANDARD_NILADIC | {"user"},
    "mysql": _STANDARD_NILADIC | {"utc_date", "utc_time", "utc_timestamp"},
}

# Dialects where a source's name used as a column is its whole row
# (row_to_json(u)). The sensitive-column checks judge what such a row
# exposes; here it only counts as a name the query defines.
_WHOLE_ROW_DIALECTS = frozenset({"postgres", "duckdb"})

# Columns are never guessed from the query. sqlglot 30 dropped the option
# and infers only when the schema is empty; before it, it is turned off here.
_QUALIFY_OPTIONS = {"validate_qualify_columns": True, "quote_identifiers": False}
if "infer_schema" in inspect.signature(qualify).parameters:
    _QUALIFY_OPTIONS["infer_schema"] = False


@dataclass
class DeclaredSchema:
    """Tables of the DDL by every part of their names, as the dialect
    compares them, and the same tables by their last name in lower case
    (the view the sensitive-column checks use)."""

    tables: Dict[Tuple[str, ...], Set[str]] = field(default_factory=dict)
    by_name: Dict[str, Set[str]] = field(default_factory=dict)


def _parts(table: exp.Table) -> Tuple[str, ...]:
    return tuple(part.name for part in table.parts)


def declared_schema(schema_ddl: str, dialect: str) -> DeclaredSchema:
    """The tables a DDL declares. Raises when the DDL does not parse."""
    declared = DeclaredSchema()
    for statement in sqlglot.parse(schema_ddl, read=dialect):
        if not (isinstance(statement, exp.Create) and isinstance(statement.this, exp.Schema)):
            continue
        statement = normalize_identifiers(statement.copy(), dialect=dialect)
        columns = {col.this.name for col in statement.this.expressions if isinstance(col, exp.ColumnDef)}
        name = _parts(statement.this.this)
        declared.tables.setdefault(name, set()).update(columns)
        declared.by_name.setdefault(name[-1].lower(), set()).update(c.lower() for c in columns)
    return declared


def _with_of(node: exp.Expression) -> Optional[exp.With]:
    for value in node.args.values():
        if isinstance(value, exp.With):
            return value
    return None


def _is_cte_in_scope(table: exp.Table, family: str) -> bool:
    """Whether an unqualified table name refers to a CTE visible where it is."""
    if table.args.get("db") or table.args.get("catalog") or not isinstance(table.this, exp.Identifier):
        return False
    name = table.name
    child, node = table, table.parent
    while node is not None:
        if isinstance(node, exp.With):
            # Inside a CTE: the ones before it, and itself if recursive.
            ctes = list(node.expressions)
            index = next((i for i, cte in enumerate(ctes) if cte is child), len(ctes))
            recursive = bool(node.args.get("recursive")) or family in _IMPLICITLY_RECURSIVE
            visible = ctes[: index + 1] if recursive else ctes[:index]
            if any(cte.alias_or_name == name for cte in visible):
                return True
        else:
            with_ = _with_of(node)
            if with_ is not None and with_ is not child:
                if any(cte.alias_or_name == name for cte in with_.expressions):
                    return True
        child, node = node, node.parent
    return False


def _table_issues(query: exp.Expression, declared: DeclaredSchema, dialect: str) -> List[SchemaIssue]:
    issues: List[SchemaIssue] = []
    family = _family(dialect)
    for table in query.find_all(exp.Table):
        if _is_cte_in_scope(table, family):
            continue
        name = _parts(table)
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
        issues.append((TABLE_MISSING, description, "Query only the tables in the declared schema, or add the table to it."))
    return issues


def _column_mapping(declared: DeclaredSchema) -> Dict[str, Any]:
    """The declared columns, nested by every part of each table's name when
    all names have the same number of parts. Otherwise by the last name,
    where tables that share one keep only the columns they have in common,
    so a column of one is never taken as a column of the other (the table
    check has already matched each table by its full name)."""
    depths = {len(name) for name in declared.tables}
    if len(depths) == 1:
        nested: Dict[str, Any] = {}
        for name, columns in declared.tables.items():
            level = nested
            for part in name[:-1]:
                level = level.setdefault(part, {})
            level[name[-1]] = {column: "UNKNOWN" for column in sorted(columns)}
        return nested
    flat: Dict[str, Set[str]] = {}
    for name, columns in declared.tables.items():
        last = name[-1]
        flat[last] = flat[last] & columns if last in flat else set(columns)
    return {table: {column: "UNKNOWN" for column in sorted(columns)} for table, columns in flat.items()}


def _defined_names(statement: exp.Expression) -> Set[str]:
    """Names a statement defines that its columns may refer to: select
    aliases, CTE names and the column names of aliased sources."""
    names: Set[str] = set()
    for alias in statement.find_all(exp.Alias):
        names.add(alias.alias)
    for cte in statement.find_all(exp.CTE):
        names.add(cte.alias_or_name)
    for table_alias in statement.find_all(exp.TableAlias):
        names.update(column.name for column in table_alias.columns)
    return names


def _without_known_names(query: exp.Expression, dialect: str, declared: DeclaredSchema) -> exp.Expression:
    """A copy of ``query`` for the column check, in which built-in values
    written as a name and (where the dialect has them) whole-row references
    are NULL, so only the names the schema must declare are left. SQLite
    reads a double-quoted name that is no column as a string, so such a name
    is a value there too."""
    query = query.copy()
    every_column = set().union(*declared.tables.values()) if declared.tables else set()
    niladic = _NILADIC.get(dialect, _STANDARD_NILADIC)
    rows: Set[str] = set()
    if dialect in _WHOLE_ROW_DIALECTS:
        rows = {table.alias_or_name for table in query.find_all(exp.Table)}
        rows |= {sub.alias for sub in query.find_all(exp.Subquery) if sub.alias}
    for column in list(query.find_all(exp.Column)):
        name = column.this
        if column.table or not isinstance(name, exp.Identifier):
            continue
        sqlite_string = dialect == "sqlite" and name.quoted and name.name not in every_column
        if (not name.quoted and name.name.lower() in niladic) or name.name in rows or sqlite_string:
            column.replace(exp.Null())
    return query


def _column_issues(query: exp.Expression, declared: DeclaredSchema, dialect: str, family: str) -> List[SchemaIssue]:
    advice = "Name only columns of the tables in the declared schema."
    query = _without_known_names(query, family, declared)
    if isinstance(query, exp.Query) and query.find(exp.Insert, exp.Update, exp.Delete, exp.Merge) is None:
        schema = MappingSchema(_column_mapping(declared), dialect=dialect, normalize=False)
        try:
            qualify(query, dialect=dialect, schema=schema, **_QUALIFY_OPTIONS)
        except OptimizeError as error:
            return [(COLUMN_MISSING, f"A column of the query is not in the declared schema: {error}", advice)]
        except Exception as error:  # noqa: BLE001 - an unchecked column is not admitted
            logger.warning("SQL column check could not run: %s", type(error).__name__)
            return [(COLUMN_MISSING, "The query's columns could not be checked against the declared schema.", advice)]
        return []
    # INSERT, UPDATE, DELETE, MERGE (also inside a CTE) and the rest: every
    # column name must be a column of a declared table the statement names,
    # or a name it defines.
    allowed = set(_defined_names(query))
    for table in query.find_all(exp.Table):
        allowed |= declared.tables.get(_parts(table), set())
    unknown = sorted({
        column.name
        for column in query.find_all(exp.Column)
        if not isinstance(column.this, exp.Star) and column.name not in allowed
    })
    if unknown:
        return [(COLUMN_MISSING, f"Not a column of a declared table the statement names: {', '.join(unknown)}.", advice)]
    return []


def _family(dialect: str) -> str:
    """The dialect's sqlglot name ("postgresql" is "postgres")."""
    try:
        return type(Dialect.get_or_raise(dialect)).__name__.lower()
    except (ValueError, TypeError):
        return str(dialect).lower()


def schema_scope_issues(parsed_query: exp.Expression, declared: DeclaredSchema, dialect: str) -> List[SchemaIssue]:
    """Tables outside the declared schema, and columns that are not columns
    of a source in scope, for one parsed statement."""
    query = normalize_identifiers(parsed_query.copy(), dialect=dialect)
    family = _family(dialect)
    if family in _IMPLICITLY_RECURSIVE:
        # Mark the WITH as the database reads it, so a CTE's columns are
        # resolved inside its own recursive part too.
        for with_ in query.find_all(exp.With):
            with_.set("recursive", True)
    issues = _table_issues(query, declared, dialect)
    if issues:
        # A table outside the schema has no declared columns to check.
        return issues
    return _column_issues(query, declared, dialect, family)
