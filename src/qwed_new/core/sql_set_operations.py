"""One order for the ORDER BY, LIMIT and OFFSET of a UNION (#863).

sqlglot reads what follows the last SELECT of a set operation as that
SELECT's, then moves it to the set operation in a loop over a Python set. The
order of a set of strings differs from one process to the next, and
``Expression.dump`` follows it, so the ``proof_ref`` of
``SELECT 1 UNION SELECT 2 ORDER BY 1 LIMIT 5`` did too: a genuine verdict was
not reproduced after a restart or on another worker.
"""
from __future__ import annotations

from sqlglot import exp

# Every name in the SET_OP_MODIFIERS of a parser of sqlglot. All but the first
# three are moved by sqlglot 30 only: SORT BY, DISTRIBUTE BY and CLUSTER BY
# (Hive, Spark), FOR and OPTION (T-SQL), SETTINGS and FORMAT (ClickHouse).
MODIFIERS = (
    "order", "limit", "offset", "sort", "distribute", "cluster", "for_", "options", "settings", "format",
)


def order_modifiers(parsed: exp.Expression) -> None:
    """Put the modifiers of each set operation in *parsed* in the order of
    MODIFIERS, in the places they have among its other arguments. The query
    they stand for does not change, and no other node is touched."""
    for node in parsed.find_all(exp.SetOperation):
        present = [name for name in MODIFIERS if name in node.args]
        if len(present) > 1:
            in_order = iter(present)
            names = [next(in_order) if name in MODIFIERS else name for name in node.args]
            args = {name: node.args[name] for name in names}
            node.args.clear()
            node.args.update(args)
