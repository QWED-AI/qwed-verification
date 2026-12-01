"""Operators an extension defines, read from the query's tokens.

In PostgreSQL and the dialects built on it (Redshift, Materialize,
RisingWave), ``<=>`` is no built-in operator: pgvector defines it (cosine
distance), and any schema may define it to run any function. sqlglot
30.36.0 reads it there as ``exp.Operator``, which ``external_reads``
refuses; older sqlglot reads it as null-safe equality, a comparison it
models, so the tree alone gives a verdict that depends on the version. The
token is ``<=>`` on every version, so this check refuses it whichever
sqlglot is installed. In MySQL, Spark, Hive and ClickHouse ``<=>`` is
null-safe equality, and in DuckDB a built-in cosine distance; neither is
touched here.
"""

from typing import List, Optional

import sqlglot

# Token kinds sqlglot gives "<=>": NULLSAFE_EQ up to 30.35.0, LT_EQ_GT from 30.36.0.
_OPERATOR_TOKENS = frozenset({"NULLSAFE_EQ", "LT_EQ_GT"})
_EXTENSION_OPERATORS = frozenset({"<=>"})


def _postgres_family(dialect: Optional[str]) -> bool:
    from sqlglot.dialects.postgres import Postgres

    try:
        return isinstance(sqlglot.Dialect.get_or_raise(dialect), Postgres)
    except Exception:  # noqa: BLE001
        # A dialect that does not resolve: the query does not parse either, and is refused there.
        return False


def extension_operators(sql: str, dialect: Optional[str]) -> List[str]:
    """The operators in *sql* that no PostgreSQL-family database has built
    in, so whatever function an extension or a schema holds for them runs.
    A string, a quoted name or a comment holding the same characters is not
    an operator."""
    if not _postgres_family(dialect):
        return []
    try:
        tokens = sqlglot.Dialect.get_or_raise(dialect).tokenize(sql)
    except Exception:  # noqa: BLE001
        # A query that does not tokenize: the parse check refuses it.
        return []
    found = {
        token.text for token in tokens
        if token.token_type.name in _OPERATOR_TOKENS and token.text in _EXTENSION_OPERATORS
    }
    return [f"'{text}' (an operator an extension defines)" for text in sorted(found)]
