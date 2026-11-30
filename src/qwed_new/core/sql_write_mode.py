"""The statements a write mode admits (GHSA-4527-8wjv-h94g).

``SQLVerifier(allow_destructive=True)`` and ``SQLGuard(allow_mutation=True)``
are for callers that run data changes. Administrative statements were meant
to stay refused in that mode, but only those on a list were: a statement
sqlglot reads as a type of its own that is not on it (``INSTALL ... FROM``
a URL, ``KILL``), as a bare name (``CHECKPOINT``) or, on newer sqlglot, as
an unmodelled command (``EXEC sp_executesql``) was admitted.

In the mode a statement is now admitted only when it is a read-only query,
or one of the data changes the mode is for, matched with ``isinstance``:
INSERT, UPDATE, DELETE, MERGE, TRUNCATE, and CREATE, DROP or ALTER of a
table, view, index, sequence or schema. CREATE FUNCTION, CREATE EXTENSION,
DROP ROLE and every other statement are refused.
"""
from __future__ import annotations

from typing import Optional, Tuple

from sqlglot import exp


def _types(*names: str) -> Tuple[type, ...]:
    """The expression classes this sqlglot has, of those named."""
    return tuple(getattr(exp, name) for name in names if isinstance(getattr(exp, name, None), type))


QUERY_TYPES = _types("Select", "SetOperation", "Union", "Intersect", "Except", "Subquery", "With", "Paren")
DATA_CHANGE_TYPES = _types("Insert", "Update", "Delete", "Merge", "Truncate", "TruncateTable")
OBJECT_TYPES = _types("Create", "Drop", "Alter", "AlterTable")
OBJECT_KINDS = frozenset({"TABLE", "VIEW", "INDEX", "SEQUENCE", "SCHEMA"})


def write_mode_refusal(statement: exp.Expression) -> Optional[str]:
    """What the write mode does not admit about *statement*, or None when it
    is a query or one of the mode's data changes."""
    if isinstance(statement, QUERY_TYPES + DATA_CHANGE_TYPES):
        return None
    name = type(statement).__name__
    if isinstance(statement, OBJECT_TYPES):
        kind = str(statement.args.get("kind") or ("TABLE" if name == "AlterTable" else "")).upper()
        if kind in OBJECT_KINDS:
            return None
        return f"{name} {kind}".strip()
    return name
