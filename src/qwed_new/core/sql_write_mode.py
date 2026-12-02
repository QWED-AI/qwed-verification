"""The statements a write mode admits (GHSA-4527-8wjv-h94g).

``SQLVerifier(allow_destructive=True)`` and ``SQLGuard(allow_mutation=True)``
are for callers that run data changes. Administrative statements were meant
to stay refused in that mode, but only those on a list were: a statement
sqlglot reads as a type of its own that is not on it (``INSTALL ... FROM``
a URL, ``KILL``), as a bare name (``CHECKPOINT``) or, on newer sqlglot, as
an unmodelled command (``EXEC sp_executesql``) was admitted.

In the mode a statement is now admitted only when it is a query
(``SELECT ... INTO`` included, which creates a table in the database), or
one of the data changes the mode is for, matched with ``isinstance``:
INSERT, UPDATE, DELETE, MERGE, TRUNCATE, and CREATE, DROP or ALTER of a
table, view, index, sequence or schema. CREATE FUNCTION, CREATE EXTENSION,
DROP ROLE and every other statement are refused.

A data change is a change inside the database, so one that writes or reads
outside it is refused too: INSERT OVERWRITE DIRECTORY, and a table created
with a location, as external, with a storage engine that is not one of the
database's own (FEDERATED, ClickHouse's URL, S3 or Distributed), or with a
property naming a location or holding a URL.

Brackets around a whole statement change nothing: ``(CHECKPOINT)`` is read
as what is inside them, in either mode (``statement_root``).
"""
from __future__ import annotations

import re
from typing import Optional, Tuple

from sqlglot import exp


def _present(*classes: object) -> Tuple[type, ...]:
    """The expression classes this sqlglot has, of those given (a class it
    does not have is given as None)."""
    return tuple(cls for cls in classes if isinstance(cls, type))


QUERY_TYPES = _present(
    exp.Select, getattr(exp, "SetOperation", None), exp.Union, exp.Intersect, exp.Except, exp.Subquery, exp.With
)
DATA_CHANGE_TYPES = _present(
    exp.Insert, exp.Update, exp.Delete, exp.Merge, getattr(exp, "Truncate", None), getattr(exp, "TruncateTable", None)
)
OBJECT_TYPES = _present(exp.Create, exp.Drop, getattr(exp, "Alter", None), getattr(exp, "AlterTable", None))
OBJECT_KINDS = frozenset({"TABLE", "VIEW", "INDEX", "SEQUENCE", "SCHEMA"})

# Storage engines that keep the data in the database itself (MySQL and
# MariaDB; ClickHouse's MergeTree and Log families). Any other engine may
# read or write elsewhere.
_LOCAL_ENGINE = re.compile(
    r"(?i)(?:innodb|myisam|memory|heap|aria|archive|csv|blackhole|merge|mrg_myisam|ndb|ndbcluster|rocksdb|tokudb"
    r"|columnstore|sequence|\w*mergetree|tinylog|stripelog|log|null|set|join|buffer)"
)
_ENGINE_NAME = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)")
# Property names that name a place outside the database.
_LOCATION_KEYS = frozenset({
    "location", "external_location", "uris", "uri", "url", "path", "connection", "filename", "file", "directory",
})
# Properties that only describe the object, where a URL is text.
_DESCRIPTIVE_KEYS = frozenset({"description", "comment", "friendly_name", "labels"})
_COMMENT_TYPES = _present(getattr(exp, "SchemaCommentProperty", None))


def statement_root(statement: exp.Expression) -> exp.Expression:
    """The statement inside any brackets around the whole of it."""
    while isinstance(statement, exp.Paren):
        statement = statement.this
    return statement


def _outside(statement: exp.Expression) -> Optional[str]:
    """What in a data change writes or reads outside the database, or None."""
    if isinstance(statement, exp.Insert) and isinstance(statement.this, exp.Directory):
        return "INSERT ... DIRECTORY"
    for prop in statement.find_all(exp.Property):
        if isinstance(prop, exp.LocationProperty):
            return "LOCATION"
        if isinstance(prop, exp.ExternalProperty):
            return "EXTERNAL"
        if isinstance(prop, exp.EngineProperty):
            found = _ENGINE_NAME.match(prop.this.sql() if isinstance(prop.this, exp.Expression) else str(prop.this))
            if not found or not _LOCAL_ENGINE.fullmatch(found.group(1)):
                return f"ENGINE {found.group(1) if found else '?'}"
        elif type(prop) is exp.Property and prop.name.lower() in _LOCATION_KEYS:
            return prop.name.upper()
        descriptive = isinstance(prop, _COMMENT_TYPES) or (
            type(prop) is exp.Property and prop.name.lower() in _DESCRIPTIVE_KEYS
        )
        if not descriptive and any("://" in str(lit.this) for lit in prop.find_all(exp.Literal) if lit.is_string):
            return "a property holding a URL"
    return None


def write_mode_refusal(statement: exp.Expression) -> Optional[str]:
    """What the write mode does not admit about *statement*, or None when it
    is a query or one of the mode's data changes."""
    statement = statement_root(statement)
    if isinstance(statement, QUERY_TYPES):
        return None
    name = type(statement).__name__
    if isinstance(statement, DATA_CHANGE_TYPES):
        return _outside(statement)
    if isinstance(statement, OBJECT_TYPES):
        kind = str(statement.args.get("kind") or ("TABLE" if name == "AlterTable" else "")).upper()
        if kind in OBJECT_KINDS:
            return _outside(statement)
        return f"{name} {kind}".strip()
    return name
