"""Operators PostgreSQL does not have built in, read as PostgreSQL reads them.

In PostgreSQL and the dialects built on it (Redshift, Materialize,
RisingWave), an operator is a function: ``CREATE OPERATOR`` lets an
extension or any schema define one under a new name, and the query then
runs that function. pgvector defines ``<=>``, ``<#>`` and ``<%>``, for
example. PostgreSQL's lexer reads a run of the characters
``+ - * / < > = ~ ! @ # % ^ & | ` ?`` as one operator name; sqlglot splits
or reads several of these names as something else (``==`` as ``=``,
``<%>`` as ``<`` and ``>``, ``=~`` as ``=`` and ``~``, ``<=>`` as null-safe
equality before 30.36.0), so the tree alone does not show that a defined
operator runs. This check rebuilds each operator name from the query's
tokens as PostgreSQL does and refuses one that is not built in, whichever
sqlglot is installed. Strings, quoted names and comments are not operators.
Other dialects are not touched: in MySQL, Spark, Hive and ClickHouse
``<=>`` is built-in null-safe equality, and in DuckDB a cosine distance.
"""

from typing import Iterator, List, Optional

import sqlglot

# The characters PostgreSQL's lexer reads into one operator name.
_OPERATOR_CHARACTERS = frozenset("+-*/<>=~!@#%^&|`?")
# A name of more than one character cannot end in + or - unless it holds
# one of these; otherwise the lexer reads the sign as the next token.
_KEEPS_A_FINAL_SIGN = frozenset("~!@#%^&|`?")
# PostgreSQL's built-in operator names (pg_operator), with != (read as <>)
# and => (a named argument).
_BUILT_IN = frozenset({
    "!~", "!~*", "!~~", "!~~*", "#", "##", "#-", "#>", "#>>", "%", "&", "&&", "&<", "&<|", "&>",
    "*", "*<", "*<=", "*<>", "*=", "*>", "*>=", "+", "-", "->", "->>", "-|-", "/", "<", "<->",
    "<<", "<<=", "<<|", "<=", "<>", "<@", "<^", "=", ">", ">=", ">>", ">>=", ">^", "?", "?#",
    "?&", "?-", "?-|", "?|", "?||", "@", "@-@", "@>", "@?", "@@", "@@@", "^", "^@", "|", "|&>",
    "|/", "|>>", "||", "||/", "~", "~*", "~<=~", "~<~", "~=", "~>=~", "~>~", "~~", "~~*",
    "!=", "=>",
})


def _postgres_family(dialect: Optional[str]) -> bool:
    from sqlglot.dialects.postgres import Postgres

    try:
        return isinstance(sqlglot.Dialect.get_or_raise(dialect), Postgres)
    except Exception:  # noqa: BLE001
        # A dialect that does not resolve: the query does not parse either, and is refused there.
        return False


def _is_operator_text(token) -> bool:
    name = token.token_type.name
    if name == "IDENTIFIER" or "STRING" in name:
        return False  # a quoted name or a string, whatever it holds
    return bool(token.text) and all(char in _OPERATOR_CHARACTERS for char in token.text)


def _runs(tokens) -> Iterator[str]:
    """Each run of operator characters with nothing between them, as
    PostgreSQL's lexer reads it into one name (sqlglot may split it)."""
    run: List[str] = []
    end = None
    for token in tokens:
        if _is_operator_text(token) and run and token.start == end + 1:
            run.append(token.text)
        else:
            if run:
                yield "".join(run)
            run = [token.text] if _is_operator_text(token) else []
        end = token.end
    if run:
        yield "".join(run)


def _postgres_name(run: str) -> str:
    while len(run) > 1 and run[-1] in "+-" and not _KEEPS_A_FINAL_SIGN & set(run):
        run = run[:-1]  # the sign is a token of its own, a built-in + or -
    return run


def extension_operators(sql: str, dialect: Optional[str]) -> List[str]:
    """The operators in *sql* that a PostgreSQL-family database does not
    have built in, so whatever function an extension or a schema defines
    for them runs."""
    if not _postgres_family(dialect):
        return []
    try:
        tokens = sqlglot.Dialect.get_or_raise(dialect).tokenize(sql)
    except Exception:  # noqa: BLE001
        # A query that does not tokenize: the parse check refuses it.
        return []
    found = {name for name in map(_postgres_name, _runs(tokens)) if name not in _BUILT_IN}
    return [f"'{name[:20]}' (not a built-in operator: an extension or a schema defines it)" for name in sorted(found)]
