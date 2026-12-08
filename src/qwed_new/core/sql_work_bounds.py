"""Bounds on the work one SQL check does (GHSA-9973-rqj8-466h).

Reading a query costs time in its length before it is parsed (the token
checks, the executable comments, the parse), and the analysis after it,
sqlglot's column qualification included, costs more than linear time in the
size of the syntax tree: a 1 MB list of values took 47 seconds, and 2,000
UNIONs 24. /verify/sql runs the verifier on the server's event loop, so one
such request stopped every route. A query past either bound is refused,
fail-closed, before that work.

The bounds are not part of a verdict's proof: they decide only whether a
query is read, never what a query that is read is found to be.
"""

from typing import Any

from sqlglot import exp

from .diagnostics import DiagnosticResult

# Characters of the query as sent, checked before anything reads it.
MAX_QUERY_CHARS = 20_000
# Nodes of the parsed statement, checked before the analysis.
MAX_AST_NODES = 5_000

CONSTRAINT_QUERY_TOO_LARGE = "sql_verifier.query_too_large"


def query_too_long(query: Any, limit: int) -> bool:
    """Whether *query* is text longer than *limit* characters. Anything else
    is left to the caller's own refusal of a query that is not text."""
    return isinstance(query, str) and len(query) > limit


def tree_too_large(root: exp.Expression, limit: int) -> bool:
    """Whether *root* has more than *limit* nodes; stops counting past it."""
    for count, _ in enumerate(root.walk(), start=1):
        if count > limit:
            return True
    return False


def too_large(what: str, limit: int) -> DiagnosticResult:
    """SQLVerifier's result for a query refused for its size: BLOCKED, with
    no proof, as for any analysis that was not completed."""
    return DiagnosticResult.blocked(
        agent_message="SQL verification could not be completed because the query is too large.",
        developer_fields={
            "constraint_id": CONSTRAINT_QUERY_TOO_LARGE,
            "is_valid": False,
            "issues": [{
                "severity": "CRITICAL",
                "type": "query_too_large",
                "description": f"The query has more than {limit:,} {what}; it is not read.",
                "recommendation": "Send a smaller query, or split it.",
            }],
            "engine": "SQLGlot-AST-Scanner",
        },
    )


def enclosing_selects(root: exp.Expression) -> dict[int, exp.Expression | None]:
    """id of each node under *root* -> its nearest ancestor Select, or None,
    in one pass: a walk up from each node is quadratic in a deep tree."""
    enclosing: dict[int, exp.Expression | None] = {id(root): None}
    stack = [root]
    while stack:
        node = stack.pop()
        inner = node if isinstance(node, exp.Select) else enclosing[id(node)]
        for child in node.iter_expressions():
            enclosing[id(child)] = inner
            stack.append(child)
    return enclosing
