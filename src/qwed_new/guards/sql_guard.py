import sqlglot
from sqlglot import exp
from sqlglot.errors import ErrorLevel
from typing import Any, Dict, Optional

from qwed_new.core.sql_verifier import (
    DANGEROUS_SQL_FUNCTIONS,
    MAX_REASONS,
    SQLVerifier,
    expand_executable_comments,
    external_reads,
    has_ambiguous_tokenization,
    quoted_calls,
    sql_function_names,
    substituted_variables,
)
from qwed_new.core.sql_dialects import UNSUPPORTED_DIALECT_MESSAGE, dialect_or_none, resolve_dialect
from qwed_new.core.sql_extension_operators import extension_operators
from qwed_new.core.sql_statement_bodies import nested_statements
from qwed_new.core.sql_work_bounds import MAX_QUERY_CHARS, query_too_long
from qwed_new.core.sql_write_mode import statement_root, write_mode_refusal


def _written_back(parsed: exp.Expression, checked: str, dialect: str) -> str:
    """The checked query written in its own dialect, when that text reads
    back as the same tree; otherwise the text that was checked. A writer may
    change what runs (SQLite writes CAST(x AS DATE) as DATE(x), which
    returns text, not a number), drop a named argument (the generic writer
    and BigQuery's make_valid =>) or fail (the generic writer and
    ClickHouse's FINAL), so a rewritten query is never handed out unchecked."""
    try:
        written = parsed.sql(dialect=dialect, unsupported_level=ErrorLevel.RAISE)
        if sqlglot.parse_one(written, read=dialect) == parsed:
            return written
    except Exception:  # noqa: BLE001
        # A query the writer cannot write, or written so it does not read back.
        return checked
    return checked


class SQLGuard:
    """
    Validates SQL syntax and enforces read-only mutation policies.

    A pre-filter for one statement (GHSA-45jv-2j44-4c2q). It refuses more
    than one statement, a statement that is not a read-only query (unless
    mutations are allowed), any mutation, DDL or administrative statement
    anywhere in the tree (a CTE, a subquery, SELECT INTO), MySQL executable
    comments' contents included, and any function that reaches files, code,
    the OS or another server. Its statement and function lists are the
    server's SQLVerifier's. A query that must be admitted goes through the
    server (``QWEDClient.verify_sql``), which also checks the schema.
    """
    def __init__(self, allow_mutation: bool = False, max_query_chars: int = MAX_QUERY_CHARS):
        self.allow_mutation = allow_mutation
        # A longer query is refused unread (sql_work_bounds).
        self.max_query_chars = max_query_chars

    def _refused_unread(self, sql_query: str, dialect: Any) -> Optional[Dict[str, Any]]:
        """The refusal of a query that is not read at all, or None."""
        if query_too_long(sql_query, self.max_query_chars):
            return {
                "verified": False,
                "risk": "QUERY_TOO_LARGE",
                "message": f"The query has more than {self.max_query_chars:,} characters; it is not read.",
            }
        # The dialect is part of what is checked (#556): one that is not a
        # known dialect's name is refused, never read as another.
        if dialect_or_none(dialect) is None:
            return {"verified": False, "risk": "UNSUPPORTED_DIALECT", "message": UNSUPPORTED_DIALECT_MESSAGE}
        return None

    def _refused_statement(self, parsed: exp.Expression, dialect: str) -> Optional[Dict[str, Any]]:
        """The refusal of a statement, at the top or inside, that is not
        allowed whatever it names, or None."""
        node_types = {type(node[0] if isinstance(node, tuple) else node) for node in parsed.walk()}

        # A subclass of a listed type is that statement too. With mutations
        # allowed, the statement must still be a query or a data change: an
        # unlisted statement (INSTALL, KILL, a bare CHECKPOINT) is refused
        # (GHSA-4527-8wjv-h94g).
        admin = tuple(SQLVerifier.ADMIN_COMMANDS)
        if any(issubclass(node_type, admin) for node_type in node_types) or (
            self.allow_mutation and write_mode_refusal(parsed)
        ):
            return {
                "verified": False,
                "risk": "ADMIN_COMMAND_BLOCKED",
                "message": "Administrative statements (COPY, ATTACH, PRAGMA, GRANT, ...) are not allowed.",
            }

        nested = nested_statements(parsed, dialect, self.allow_mutation)
        if not self.allow_mutation:
            mutation_types = SQLVerifier.DESTRUCTIVE_COMMANDS | {exp.Into}
            # Brackets around the whole change nothing: (CHECKPOINT) is no query.
            if node_types & mutation_types or type(statement_root(parsed)) not in SQLVerifier.READ_ONLY_ROOT_TYPES:
                return {
                    "verified": False,
                    "risk": "DATA_MUTATION_BLOCKED",
                    "message": "Agent attempted to modify data. Only READ operations allowed."
                }

        # After the check above, so a DELETE in a CTE keeps its own reason.
        if nested:
            return {
                "verified": False,
                "risk": "ADMIN_COMMAND_BLOCKED",
                "message": f"Only a query may stand in a CTE or subquery, not: {', '.join(nested)}.",
            }
        return None

    def verify_query(self, sql_query: str, dialect: str = "postgres") -> Dict[str, Any]:
        """
        Validates SQL syntax and ensures it adheres to mutation policies.
        Source: QWED-MCP Tools Reference
        """
        unread = self._refused_unread(sql_query, dialect)
        if unread is not None:
            return unread
        dialect = resolve_dialect(dialect)
        try:
            # A query sqlglot and the database may split into tokens
            # differently is not read at all: MySQL reads "--1" as code, so
            # "--1; DROP TABLE users" is two statements there and one comment
            # to some sqlglot versions (GHSA-xpfc-qm4c-xf6q). Inside the try,
            # so a query that is not text is refused, not raised.
            if has_ambiguous_tokenization(sql_query, dialect):
                return {
                    "verified": False,
                    "risk": "AMBIGUOUS_TOKENS",
                    "message": "The query can be split into tokens in more than one way.",
                }
            expanded = expand_executable_comments(sql_query)
            # Parse every statement: parse_one checked only the first, so
            # "SELECT 1; DROP TABLE users" passed as "SELECT 1".
            statements = [
                statement
                for statement in sqlglot.parse(expanded, read=dialect)
                if statement is not None
            ]
        except Exception as e:
            return {"verified": False, "error": f"Invalid SQL Syntax: {str(e)}"}

        if len(statements) != 1:
            return {
                "verified": False,
                "risk": "MULTIPLE_STATEMENTS",
                "message": "Exactly one SQL statement is allowed.",
            }
        parsed = statements[0]

        refused = self._refused_statement(parsed, dialect)
        if refused is not None:
            return refused

        blocked = sorted(sql_function_names(parsed) & DANGEROUS_SQL_FUNCTIONS)
        if blocked:
            return {
                "verified": False,
                "risk": "DANGEROUS_FUNCTION_BLOCKED",
                "message": f"Function(s) blocked: {', '.join(blocked)}.",
            }

        # Anything read but tables, or a function not known to compute only
        # from its arguments, may reach files, the network or the
        # environment (GHSA-wgcp-398q-m296).
        # The text the tree was parsed from, executable comments expanded, as
        # the verifier reads it.
        reads, unknown = external_reads(parsed, dialect)
        reads = list(dict.fromkeys(reads + substituted_variables(expanded, dialect)))[:MAX_REASONS]
        unknown = list(dict.fromkeys(
            unknown + quoted_calls(expanded, dialect, parsed) + extension_operators(expanded, dialect)
        ))[:MAX_REASONS]
        if reads:
            return {
                "verified": False,
                "risk": "EXTERNAL_READ_BLOCKED",
                "message": f"Blocked: {'; '.join(reads)}.",
            }
        if unknown:
            return {
                "verified": False,
                "risk": "UNKNOWN_FUNCTION_BLOCKED",
                "message": f"Not known to stay inside the database: {'; '.join(unknown)}.",
            }

        # allow_mutation lets a write pass, so say which one it was (#721).
        changes = parsed.find(*SQLVerifier.DESTRUCTIVE_COMMANDS, exp.Into) is not None
        return {
            "verified": True,
            "dialect": dialect,
            "normalized_query": _written_back(parsed, expanded, dialect),
            "message": (
                f"One {'data change' if changes else 'read-only statement'} with no blocked function. "
                "A pre-filter; the server's SQLVerifier decides admission."
            ),
        }
