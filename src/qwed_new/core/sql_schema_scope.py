"""The tables and columns a query names, checked against a declared schema.

A declared schema is the set of tables a query may touch, and the columns
each of them has. Three rules follow:

- A table is the declared one only when every part of its name matches, in
  its place: a schema or database prefix names another table (``hr.users``
  is not a declared ``users``), an unqualified name is not a declared
  ``hr.users``, since the database's search path decides which table that
  is, and a part left empty is the default one (``db..users`` is not a
  declared ``db.users``).
- A name is a CTE only where that CTE is in scope: in the body of the query
  that defines it, and in the CTEs defined after it in the same WITH (or in
  itself, when the WITH is recursive). The same name elsewhere is a table.
- With a schema, every column the query names, in every clause (HAVING,
  QUALIFY and the rest), is a column of a source in scope, or, in an ORDER
  BY, a name its own select list defines. Some databases read an unknown
  name as something else: Oracle calls a function of that name with no
  arguments. A data change is checked as the query that reads what it reads
  (its values, conditions and RETURNING, from its target and its other
  sources), and the columns it writes must be its target's. A row count
  (FETCH, LIMIT, OFFSET) names no column, and the columns of a PIVOT or
  UNPIVOT cannot be checked, so such a query is not admitted.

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
    """Every part of a table's name in its place. A part left empty between
    two others (``db..users``) is kept as "", since it names the default
    schema, not the part after it."""
    parts: List[str] = []
    for arg in ("catalog", "db", "this"):
        part = table.args.get(arg)
        if isinstance(part, exp.Dot):
            parts.extend(piece.name for piece in part.flatten())
        elif isinstance(part, exp.Expression):
            parts.append(part.name)
        elif parts:
            parts.append("")
    return tuple(parts)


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
    # Only a name some CTE has can name one: the walk up from each table is
    # quadratic in a deep query (GHSA-9973-rqj8-466h).
    cte_names = {cte.alias_or_name for with_ in query.find_all(exp.With) for cte in with_.expressions}
    for table in query.find_all(exp.Table):
        if table.name in cte_names and _is_cte_in_scope(table, family):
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


_ADVICE = "Name only columns of the tables in the declared schema."
_DATA_CHANGES = (exp.Insert, exp.Update, exp.Delete, exp.Merge)


def _not_checked(what: str) -> List[SchemaIssue]:
    return [(COLUMN_MISSING, f"{what} cannot be checked against the declared schema.", _ADVICE)]


def _inside(node: exp.Expression, top: exp.Expression, *kinds: type) -> bool:
    """Whether a node of these kinds lies between ``node`` and ``top``
    (``top`` included), not anywhere above it."""
    current = node
    while current is not top:
        current = current.parent
        if current is None:
            return False
        if isinstance(current, kinds):
            return True
    return False


def _row_count_names(query: exp.Expression) -> List[str]:
    """Names in a FETCH, LIMIT or OFFSET count, at any depth of the query: a
    count is a number or a parameter, so a name there is something else (in
    Oracle, a function). A query inside the count is checked as a query."""
    names = []
    for clause in query.find_all(exp.Fetch, exp.Limit, exp.Offset):
        count = clause.args.get("count") if isinstance(clause, exp.Fetch) else clause.args.get("expression")
        if not isinstance(count, exp.Expression):
            continue
        for node in count.find_all(exp.Column, exp.Identifier, exp.Var):
            if _inside(node, count, exp.Parameter, exp.Placeholder, exp.Subquery):
                continue
            if isinstance(node, exp.Var) and node.name.upper() == "ALL":
                continue
            if isinstance(node, exp.Identifier) and isinstance(node.parent, exp.Column):
                continue  # counted as the column
            names.append(node.name)
    return names


def _is_order_alias(column: exp.Column) -> bool:
    """Whether an unqualified name is, in an ORDER BY, a name its own select
    list defines (``SELECT id AS x ... ORDER BY x``)."""
    order = column.find_ancestor(exp.Order)
    if order is None or not isinstance(order.parent, exp.Query):
        return False
    owner = order.parent
    return column.find_ancestor(exp.Select, exp.SetOperation) is owner and column.name in owner.named_selects


# Dialects where a HAVING or QUALIFY may name a column of its own select
# list. Oracle, Postgres and T-SQL may not: there such a name is a column or
# (in Oracle) a function.
_ALIASES_IN_FILTERS = frozenset({"mysql", "sqlite", "snowflake", "duckdb", "bigquery", "clickhouse"})


def _is_filter_alias(column: exp.Column, family: str) -> bool:
    """Whether an unqualified name is, in a HAVING or QUALIFY of a dialect
    that allows it, a name its own select list defines."""
    if family not in _ALIASES_IN_FILTERS:
        return False
    clause = column.find_ancestor(exp.Having, exp.Qualify)
    if clause is None or not isinstance(clause.parent, exp.Select):
        return False
    owner = clause.parent
    return column.find_ancestor(exp.Select) is owner and column.name in owner.named_selects


def _is_lambda_parameter(column: exp.Column) -> bool:
    lam = column.find_ancestor(exp.Lambda)
    while lam is not None:
        if column.name in {parameter.name for parameter in lam.expressions}:
            return True
        lam = lam.find_ancestor(exp.Lambda)
    return False


def _query_issues(query: exp.Query, declared: DeclaredSchema, dialect: str) -> List[SchemaIssue]:
    """The columns of a query outside the sources in scope. sqlglot's
    qualify resolves every column it can and refuses some it cannot; a
    column it leaves unqualified in a clause it does not resolve (HAVING,
    QUALIFY) is refused here, unless it names a select-list column in an
    ORDER BY or a lambda's parameter."""
    if query.find(exp.Pivot) is not None:
        return _not_checked("The columns of a PIVOT or UNPIVOT")
    for change in list(query.find_all(*_DATA_CHANGES)):
        # A data change in a WITH: checked as itself, then read by the rest
        # of the query as the rows it returns.
        if not isinstance(change.parent, exp.CTE):
            return _not_checked("A data change inside a query")
        issues = _data_change_issues(change, declared, dialect, _preceding_ctes(change.parent))
        if issues:
            return issues
        change.replace(_returned_rows(change))
    for limit in list(query.find_all(exp.Limit)):
        # LIMIT ALL is no limit (older sqlglot reads ALL as a column).
        count = limit.args.get("expression")
        if isinstance(count, (exp.Column, exp.Var)) and count.name.upper() == "ALL" and not (
            isinstance(count.this, exp.Identifier) and count.this.quoted
        ):
            limit.pop()
    names = _row_count_names(query)
    if names:
        return [(COLUMN_MISSING, f"A row count names {', '.join(sorted(set(names)))}, which is no number.", _ADVICE)]
    schema = MappingSchema(_column_mapping(declared), dialect=dialect, normalize=False)
    try:
        query = qualify(query, dialect=dialect, schema=schema, **_QUALIFY_OPTIONS)
    except OptimizeError as error:
        return [(COLUMN_MISSING, f"A column of the query is not in the declared schema: {error}", _ADVICE)]
    except Exception as error:  # noqa: BLE001 - an unchecked column is not admitted
        logger.warning("SQL column check could not run: %s", type(error).__name__)
        return _not_checked("The query's columns")
    family = _family(dialect)
    loose = sorted({
        column.name
        for column in query.find_all(exp.Column)
        if not column.table
        and not isinstance(column.this, exp.Star)
        and not _is_order_alias(column)
        and not _is_filter_alias(column, family)
        and not _is_lambda_parameter(column)
    })
    if loose:
        return [(COLUMN_MISSING, f"Not a column of a source in scope: {', '.join(loose)}.", _ADVICE)]
    return []


def _preceding_ctes(cte: exp.CTE) -> Optional[exp.With]:
    """The CTEs a CTE may read: those before it in its WITH."""
    with_ = cte.parent
    if not isinstance(with_, exp.With):
        return None
    before = []
    for item in with_.expressions:
        if item is cte:
            break
        before.append(item.copy())
    return exp.With(expressions=before) if before else None


def _target(node: Any) -> Optional[exp.Table]:
    if isinstance(node, exp.Schema):
        node = node.this
    return node if isinstance(node, exp.Table) else None


def _returned_rows(change: exp.Expression) -> exp.Select:
    """A query with the rows a data change returns (its RETURNING list)."""
    returning = change.args.get("returning")
    values = [value.copy() for value in returning.expressions] if returning else [exp.Null()]
    target = _target(change.this)
    select = exp.select(*values)
    return select.from_(target.copy()) if target is not None else select


def _tuple_items(node: Any) -> List[exp.Expression]:
    """The items of a column list or a row of values."""
    if isinstance(node, (exp.Schema, exp.Tuple)):
        return list(node.expressions)
    if isinstance(node, exp.Values):
        return [item for row in node.expressions for item in _tuple_items(row)]
    return [node] if isinstance(node, exp.Expression) else []


def _change_parts(change: exp.Expression):
    """(target, other sources, values read, columns written, condition,
    queries) of a data change, or None when its shape is not one checked."""
    target = _target(change.this)
    if target is None or change.args.get("tables"):
        return None
    sources: List[exp.Expression] = []
    values: List[exp.Expression] = []
    written: List[exp.Expression] = []
    queries: List[exp.Query] = []
    where = change.args.get("where")
    condition = where.this if isinstance(where, exp.Where) else None
    if isinstance(change, exp.Delete):
        sources.extend(change.args.get("using") or [])
    elif isinstance(change, exp.Update):
        from_ = change.args.get("from_")
        if from_ is not None:
            sources.append(from_.this)
        for assignment in change.expressions:
            if not isinstance(assignment, exp.EQ):
                return None
            written.append(assignment.this)
            values.append(assignment.expression)
    elif isinstance(change, exp.Insert):
        written.extend(_tuple_items(change.this) if isinstance(change.this, exp.Schema) else [])
        source = change.expression
        if isinstance(source, exp.Query):
            queries.append(source)
        elif source is not None:
            values.extend(_tuple_items(source))
        conflict = change.args.get("conflict")
        if conflict is not None:
            written.extend(conflict.args.get("conflict_keys") or [])
            for assignment in conflict.expressions or []:
                if not isinstance(assignment, exp.EQ):
                    return None
                written.append(assignment.this)
                values.append(assignment.expression)
            conflict_where = conflict.args.get("where")
            if isinstance(conflict_where, exp.Where):
                values.append(conflict_where.this)
            excluded = target.copy()
            excluded.set("alias", exp.TableAlias(this=exp.to_identifier("excluded")))
            sources.append(excluded)
    elif isinstance(change, exp.Merge):
        sources.append(change.args.get("using"))
        values.append(change.args.get("on"))
        whens = change.args.get("whens")
        for when in whens.expressions if whens is not None else []:
            values.append(when.args.get("condition"))
            then = when.args.get("then")
            if isinstance(then, exp.Update):
                for assignment in then.expressions:
                    if not isinstance(assignment, exp.EQ):
                        return None
                    written.append(assignment.this)
                    values.append(assignment.expression)
            elif isinstance(then, exp.Insert):
                written.extend(_tuple_items(then.this))
                values.extend(_tuple_items(then.expression))
            else:
                values.append(then)
    returning = change.args.get("returning")
    if returning is not None:
        values.extend(returning.expressions)
    values = [value for value in values if isinstance(value, exp.Expression)]
    return target, [s for s in sources if isinstance(s, exp.Expression)], values, written, condition, queries


def _data_change_issues(
    change: exp.Expression, declared: DeclaredSchema, dialect: str, outer_with: Optional[exp.With] = None
) -> List[SchemaIssue]:
    """A data change, checked as the query that reads what it reads: its
    values, conditions and RETURNING, from its target and its other sources,
    under its own WITH (or the CTEs before it, for one in a WITH). The
    columns it writes must be its target's."""
    parts = _change_parts(change)
    if parts is None:
        return _not_checked(f"This {type(change).__name__.upper()}")
    target, sources, values, written, condition, queries = parts
    columns = declared.tables.get(_parts(target), set())
    wrong = sorted({column.name for column in written if column.name not in columns})
    if wrong:
        return [(COLUMN_MISSING, f"Not a column of {target.name}: {', '.join(wrong)}.", _ADVICE)]
    with_ = change.args.get("with_") or outer_with
    select = exp.select(*(value.copy() for value in values)) if values else exp.select(exp.Literal.number(1))
    select = select.from_(target.copy())
    for source in sources:
        select = select.join(source.copy())
    if condition is not None:
        select = select.where(condition.copy())
    for query in [select, *(query.copy() for query in queries)]:
        if with_ is not None and query.args.get("with_") is None:
            query.set("with_", with_.copy())
        issues = _query_issues(query, declared, dialect)
        if issues:
            return issues
    return []


def _column_issues(query: exp.Expression, declared: DeclaredSchema, dialect: str, family: str) -> List[SchemaIssue]:
    query = _without_known_names(query, family, declared)
    if isinstance(query, exp.Query):
        return _query_issues(query, declared, dialect)
    if isinstance(query, _DATA_CHANGES):
        return _data_change_issues(query, declared, dialect)
    # CREATE, ALTER and the rest: every column name must be a column of a
    # declared table the statement names, or a name it defines; a query in
    # it (CREATE TABLE ... AS SELECT) is checked as a query.
    for inner in query.find_all(exp.Query):
        if not isinstance(inner.parent, exp.Query):
            issues = _query_issues(inner.copy(), declared, dialect)
            if issues:
                return issues
    advice = _ADVICE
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
