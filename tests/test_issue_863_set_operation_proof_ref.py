"""The proof_ref of a UNION with ORDER BY, LIMIT and OFFSET is the same in
every process (#863)."""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations
from pathlib import Path

import pytest
import sqlglot
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlglot import exp, parse_one

from qwed_new.core.reverification import PROOF_ENCODING, _fresh_proof_ref, reverify
from qwed_new.core.sql_set_operations import MODIFIERS, order_modifiers
from qwed_new.core.sql_verifier import SQLVerifier

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "CREATE TABLE t (a INT); CREATE TABLE u (b INT);"

# With two or three modifiers on a set operation, wherever it stands.
UNSTABLE = [
    "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5",
    "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2",
    "SELECT a FROM t UNION ALL SELECT b FROM u LIMIT 5 OFFSET 2",
    "SELECT a FROM t INTERSECT SELECT b FROM u ORDER BY 1 LIMIT 5",
    "SELECT a FROM t EXCEPT SELECT b FROM u ORDER BY 1 LIMIT 5",
    "SELECT a FROM t UNION SELECT b FROM u UNION SELECT 1 ORDER BY 1 LIMIT 5 OFFSET 2",
    "WITH c AS (SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2) SELECT a FROM c",
    "WITH c AS (SELECT 1 AS a) SELECT a FROM c UNION SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2",
    "SELECT a FROM (SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2) AS s",
    "SELECT a FROM t WHERE a IN (SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2)",
    "(SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2) UNION SELECT 3 ORDER BY 1 LIMIT 5 OFFSET 2",
]
# Without that, or with modifiers that follow brackets and are read as written.
STABLE = [
    "SELECT a FROM t UNION SELECT b FROM u",
    "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1",
    "SELECT a FROM t UNION SELECT b FROM u LIMIT 5",
    "SELECT a FROM t ORDER BY a LIMIT 5 OFFSET 2",
    "SELECT a FROM t UNION (SELECT b FROM u) OFFSET 2 LIMIT 5",
    "SELECT a FROM (SELECT a FROM t EXCEPT (SELECT b FROM u) OFFSET 2 LIMIT 5) AS s",
    "(SELECT a FROM t ORDER BY a LIMIT 5 OFFSET 2) UNION (SELECT b FROM u ORDER BY b LIMIT 5 OFFSET 2)",
]

def _answer(queries: list, check: list) -> dict:
    """The proof_ref of each query, and what reverify says of each (query,
    proof_ref) to check. Run in a process of its own, by _child."""
    def ref(query):
        result = SQLVerifier().verify_sql(query, SCHEMA, dialect="postgres")
        return _fresh_proof_ref(result, PROOF_ENCODING)

    inputs = {"schema_ddl": SCHEMA, "dialect": "postgres"}
    return {
        "refs": [ref(query) for query in queries],
        "again": [reverify("sql", query, inputs, proof_ref).outcome for query, proof_ref in check],
    }


def _child(seed: int, queries: list, check: list) -> dict:
    """What _answer gives in a new process with this hash seed: this file, run
    as a script."""
    env = {
        **os.environ, "PYTHONHASHSEED": str(seed), "PYTHONUTF8": "1",
        "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT)]),
    }
    done = subprocess.run(
        [sys.executable, str(Path(__file__).resolve())], input=json.dumps([queries, check]),
        capture_output=True, text=True, encoding="utf-8", timeout=120, env=env, cwd=ROOT, check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.splitlines()[-1])


@pytest.fixture(scope="module")
def first() -> list:
    """The proof_ref of each UNSTABLE query, made in one process."""
    refs = _child(0, UNSTABLE, [])["refs"]
    assert all(str(ref).startswith("sha256:") for ref in refs), refs
    return refs


def test_the_proof_ref_is_the_same_in_every_process(first):
    """Six hash seeds, so that sqlglot's set has more than one order. Before
    the fix, 19.0.0 gave up to six different values and refused its own."""
    pairs = [list(pair) for pair in zip(UNSTABLE, first)]
    with ThreadPoolExecutor(3) as pool:
        others = list(pool.map(lambda seed: _child(seed, UNSTABLE, pairs), range(1, 7)))

    for other in others:
        assert other["refs"] == first
        assert other["again"] == ["reproduced"] * len(UNSTABLE)


def _in_every_order(query: str, dialect: str = "postgres"):
    """*query* as sqlglot may read it in one process or another: a tree for
    each order in which it may take the names from its set."""
    parser = sqlglot.Dialect.get_or_raise(dialect).parser_class
    for order in permutations(MODIFIERS[:3]):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(parser, "SET_OP_MODIFIERS", order)
            yield parse_one(query, read=dialect)


@pytest.mark.parametrize("query", UNSTABLE)
def test_every_order_gives_one_dump_of_the_same_query(query):
    trees = list(_in_every_order(query))
    assert len({json.dumps(tree.dump()) for tree in trees}) > 1  # the control
    text = trees[0].sql("postgres")

    for tree in trees:
        order_modifiers(tree)

    assert len({json.dumps(tree.dump()) for tree in trees}) == 1
    assert {tree.sql("postgres") for tree in trees} == {text}


# A last operand, and whether a proof_ref that was stable may change after it:
# where sqlglot does not say that it read the modifiers as written.
LAST = {
    "SELECT b FROM u": False,
    "(SELECT b FROM u)": False,
    "((SELECT b FROM u))": False,
    "(SELECT b FROM u LIMIT 1)": False,
    "(SELECT b FROM u) UNION ALL SELECT 3": False,
    "SELECT 3 UNION ALL (SELECT b FROM u)": False,
    "(SELECT 3 UNION ALL SELECT 4)": False,
    "WITH c AS (SELECT 1) SELECT * FROM c": False,
    "SELECT 3 INTERSECT DISTINCT SELECT 4": False,
    "(SELECT 3 INTERSECT DISTINCT SELECT 4)": True,
    "SELECT 3 INTERSECT DISTINCT (SELECT 4)": True,
    "VALUES (1)": True,
    "FROM u": True,
}
WRITTEN = [
    " ".join(words) for size in (2, 3) for words in permutations(["ORDER BY 1", "LIMIT 5", "OFFSET 2"], size)
]


@pytest.mark.parametrize("dialect", ["postgres", "bigquery", "duckdb", "spark", "tsql"])
@pytest.mark.parametrize("last", LAST)
def test_one_dump_whatever_the_last_operand_is(last, dialect):
    """However the modifiers are written: one dump, and the one there was if
    there was one."""
    if (last, dialect) == ("VALUES (1)", "bigquery"):
        pytest.skip("BigQuery has no VALUES outside FROM")
    for written in WRITTEN:
        trees = list(_in_every_order(f"SELECT a FROM t UNION ALL {last} {written}", dialect))
        before = {json.dumps(tree.dump()) for tree in trees}

        for tree in trees:
            order_modifiers(tree)
        after = {json.dumps(tree.dump()) for tree in trees}

        assert len(after) == 1, written
        if not LAST[last]:
            assert after <= before, written
            assert len(before) > 1 or after == before, written


@pytest.mark.parametrize("query", STABLE)
def test_no_other_dump_changes(query):
    """Their proof_ref stays as it is in 19.0.0."""
    tree = parse_one(query, read="postgres")
    before = json.dumps(tree.dump())

    order_modifiers(tree)

    assert json.dumps(tree.dump()) == before


@settings(max_examples=60, deadline=None)
@given(st.permutations(MODIFIERS), st.sets(st.sampled_from(MODIFIERS)), st.integers(0, 10))
def test_the_modifiers_keep_their_places_and_values(order, present, position):
    """Whatever sqlglot moved, in whatever order: the other arguments stay
    where they are, and each modifier keeps its value."""
    node = parse_one("SELECT 1 UNION SELECT 2")
    others = list(node.args.items())
    moved = [(name, exp.Literal.string(name)) for name in order if name in present]
    position = min(position, len(others))
    node.args.clear()
    node.args.update([*others[:position], *moved, *others[position:]])
    values = dict(node.args)
    places = [name in MODIFIERS for name in node.args]

    order_modifiers(node)

    assert dict(node.args) == values
    assert [name in MODIFIERS for name in node.args] == places
    assert [name for name in node.args if name in MODIFIERS] == [name for name in MODIFIERS if name in present]
    assert [name for name in node.args if name not in MODIFIERS] == [name for name, _ in others]


def test_every_modifier_sqlglot_moves_is_known():
    """A name sqlglot adds to the set in a later version must be added to
    MODIFIERS, or the proof_ref changes from process to process again."""
    moved = set()
    for dialect in sqlglot.Dialect.classes.values():
        moved |= set(dialect.parser_class.SET_OP_MODIFIERS)

    assert {"order", "limit", "offset"} <= moved <= set(MODIFIERS)


if __name__ == "__main__":
    print(json.dumps(_answer(*json.load(sys.stdin))))
