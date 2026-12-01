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
sqlglot is installed. Strings, quoted names and comments are not operators,
and a driver's bind marker right after an operator (``id=?``, ``id=%s``)
is a value, as it is elsewhere in the verifier.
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
    "!!", "!~", "!~*", "!~~", "!~~*", "#", "##", "#-", "#>", "#>>", "%", "&", "&&", "&<", "&<|", "&>",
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


def _next_to(tokens, index: int, offset: int, kind: str, text: Optional[str] = None) -> bool:
    """Whether the token *offset* places after *index* follows its
    neighbour with nothing between them, is of *kind* and (if given) reads
    *text*."""
    at = index + offset
    if at >= len(tokens) or tokens[at].start != tokens[at - 1].end + 1:
        return False
    return tokens[at].token_type.name == kind and (text is None or tokens[at].text == text)


def _bind_marker(tokens, index: int) -> bool:
    """A driver's bind marker that sqlglot reads as a value, as the verifier
    does elsewhere: ``?`` (JDBC, ODBC), ``%s`` or ``%(name)s`` (psycopg).
    The driver puts a value there before PostgreSQL reads the query."""
    token = tokens[index]
    if token.token_type.name == "PLACEHOLDER":
        return True
    if token.text != "%":
        return False
    if _next_to(tokens, index, 1, "VAR", "s"):
        return True
    return (
        _next_to(tokens, index, 1, "L_PAREN")
        and _next_to(tokens, index, 3, "R_PAREN")
        and _next_to(tokens, index, 4, "VAR", "s")
    )


def _runs(tokens) -> Iterator[str]:
    """Each run of operator characters with nothing between them, as
    PostgreSQL's lexer reads it into one name (sqlglot may split it). A bind
    marker that ends a run is a value, not part of the name (``id=?``); one
    inside a run is not a bind marker (``<?>``)."""
    run: List[int] = []
    for index, token in enumerate(tokens):
        if _is_operator_text(token) and run and token.start == tokens[run[-1]].end + 1:
            run.append(index)
            continue
        if run:
            yield _name_of(tokens, run)
        run = [index] if _is_operator_text(token) else []
    if run:
        yield _name_of(tokens, run)


def _name_of(tokens, run: List[int]) -> str:
    if _bind_marker(tokens, run[-1]):
        run = run[:-1]
    return "".join(tokens[index].text for index in run)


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
    found = {name for name in map(_postgres_name, _runs(tokens)) if name and name not in _BUILT_IN}
    return [f"'{name[:20]}' (not a built-in operator: an extension or a schema defines it)" for name in sorted(found)]
