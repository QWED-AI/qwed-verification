"""The SQL dialect a query is verified in (#556).

A SQL verdict holds for one dialect: the dialect decides how the text is
split into tokens, what an operator means (``||`` joins text in SQLite and
PostgreSQL, and is OR in MySQL) and which functions exist. So the dialect is
part of what is verified, and it is in the evidence a ``proof_ref`` commits
to. Every entry point reads the caller's dialect through this module:

- A dialect that is not text, is empty, or is not a name sqlglot knows is
  refused. It is never read as some other dialect: sqlglot reads ``""`` and
  ``None`` as its generic dialect, which is no database's.
- A known name is read without regard to ASCII case or surrounding ASCII
  whitespace, and ``postgresql`` is read as ``postgres``. The name that
  enters the evidence is the one form, so two spellings of one dialect give
  one ``proof_ref``.

Which dialect a caller's database really speaks is not checked here, or
anywhere: a verdict is relative to the dialect declared (ADR-001).
"""

from __future__ import annotations

import inspect
import re
from functools import lru_cache, wraps
from typing import Any, Callable

from sqlglot.dialects.dialect import Dialect

from .diagnostics import DiagnosticResult

# The dialect a server route assumes when the caller names none. It is
# SQLite's semantics, not a guess at the caller's database; the routes say so
# in a warning, and a later major release requires the dialect.
DEFAULT_ROUTE_DIALECT = "sqlite"

# Other spellings read as a dialect's name. Only this one: it is what
# PostgreSQL's own tools and many clients call it.
_ALIASES = {"postgresql": "postgres"}

# Characters removed from around a name. ASCII only: a no-break space or a
# zero-width character beside a name is not a way to write it.
_SURROUNDING = " \t\r\n\f\v"

CONSTRAINT_UNSUPPORTED_DIALECT = "sql_verifier.unsupported_dialect"
UNSUPPORTED_DIALECT_MESSAGE = (
    "Unsupported SQL dialect. Give the name of the dialect your database speaks, "
    "such as 'sqlite', 'postgres' or 'mysql'."
)
OMITTED_DIALECT_WARNING = {
    "code": "sql.dialect_omitted",
    "message": (
        "No SQL dialect was given, so the query was verified as SQLite. The verdict holds for "
        "SQLite only. Pass the dialect your database speaks; a later major release requires it."
    ),
}


class UnsupportedDialect(ValueError):
    """The dialect is not text, is empty, or is not one sqlglot knows."""

    def __init__(self) -> None:
        super().__init__(UNSUPPORTED_DIALECT_MESSAGE)


# A dialect's name: lower-case ASCII letters and digits. sqlglot also takes
# settings after a name ("bigquery, normalization_strategy=lowercase");
# those are not a dialect's name and are not accepted from a caller.
_NAME = re.compile(r"[a-z][a-z0-9]{0,31}", re.ASCII)


@lru_cache(maxsize=64)
def _known(name: str) -> bool:
    """Whether the installed sqlglot has a dialect of this name."""
    try:
        Dialect.get_or_raise(name)
    except Exception:  # noqa: BLE001 - whatever sqlglot raises for a name it does not know
        return False
    return True


def resolve_dialect(value: Any) -> str:
    """The one name of the dialect ``value`` names. Raises UnsupportedDialect
    for anything that is not a known dialect's name, a value that is not
    text included."""
    # ASCII before the case is changed: the Kelvin sign lower-cases to "k",
    # and is not a way to write one.
    if not isinstance(value, str) or not value.isascii():
        raise UnsupportedDialect
    name = value.strip(_SURROUNDING).lower()
    name = _ALIASES.get(name, name)
    # fullmatch before the lookup: only a short plain name reaches sqlglot
    # (and the cache), so a long or unusual value costs nothing.
    if _NAME.fullmatch(name) is None or not _known(name):
        raise UnsupportedDialect
    return name


def dialect_or_none(value: Any) -> str | None:
    """``resolve_dialect``, with None in place of the refusal."""
    try:
        return resolve_dialect(value)
    except UnsupportedDialect:
        return None


def unsupported_dialect_result() -> DiagnosticResult:
    """The engine's answer for a dialect that is not a dialect's name."""
    return DiagnosticResult.blocked(
        agent_message="SQL verification could not be completed because the SQL dialect is not supported.",
        developer_fields={
            "constraint_id": CONSTRAINT_UNSUPPORTED_DIALECT,
            "is_valid": False,
            "issues": [{"severity": "CRITICAL", "description": "Unsupported SQL dialect"}],
            "engine": "SQLGlot-AST-Scanner",
        },
    )


def _in_declared_dialect(
    method: Callable[..., DiagnosticResult], refused: Callable[[], DiagnosticResult] | None,
) -> Callable[..., DiagnosticResult]:
    signature = inspect.signature(method)

    @wraps(method)
    def verified(*args: Any, **kwargs: Any) -> DiagnosticResult:
        # Bound as the method itself would bind them, so a dialect given by
        # position, by name or left to the method's default is the one read.
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        name = dialect_or_none(bound.arguments["dialect"])
        if name is None:
            return refused() if refused is not None else method(*args, **kwargs)
        bound.arguments["dialect"] = name
        result = method(*bound.args, **bound.kwargs)
        # The result as it is, verdict, proof and record, with the dialect named.
        return result.with_audit_record(result.raw_llm_output, {**result.developer_fields, "dialect": name})

    return verified


def in_declared_dialect(method: Callable[..., DiagnosticResult]) -> Callable[..., DiagnosticResult]:
    """For SQLVerifier.verify_sql. The method runs with the dialect's one
    name, so that name is what it analyses in and what enters its evidence;
    its answer names the dialect in ``developer_fields.dialect``. A dialect
    that is not a dialect's name is BLOCKED and the method does not run."""
    return _in_declared_dialect(method, unsupported_dialect_result)


def each_in_declared_dialect(method: Callable[..., DiagnosticResult]) -> Callable[..., DiagnosticResult]:
    """For SQLVerifier.verify_batch, the same way. A dialect that is not a
    dialect's name goes to the method as it is: each query is then BLOCKED
    by verify_sql, and the batch's answer keeps its shape (``results``,
    ``summary``) and is BLOCKED with them."""
    return _in_declared_dialect(method, None)
