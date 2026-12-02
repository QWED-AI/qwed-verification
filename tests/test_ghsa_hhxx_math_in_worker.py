"""The maths of /verify/natural_language, agent verification and
/verify/consensus runs in a math worker (GHSA-hhxx-56wq-4j82).

GHSA-qgjc moved /verify/math into worker processes with a time and memory
limit. ControlPlane and ConsensusVerifier still called
VerificationEngine.verify_math in the API process: on the event loop, or on
a consensus engine thread the deadline stops waiting for but cannot stop.
An expression such as 2**((10000*x/x)**9) runs in big-integer arithmetic
that holds the interpreter lock, so every other request waited.

Both now send the expression to the math worker (ENGINE_MATH). A job past
the worker's limit is inconclusive, a full pool blocked, and neither is an
engine error.
"""
import ast
import asyncio
import threading
import time
from decimal import Decimal
from pathlib import Path

import pytest

from qwed_new.core import math_worker as mw
from qwed_new.core.schemas import MathVerificationTask
from qwed_new.core.verifier import VerificationEngine

CANCELLING = "2**((10000*x/x)**9)"
CORE = Path(__file__).resolve().parents[1] / "src" / "qwed_new" / "core"
SYMPY_WORK = ("verify_math", "verify_identity", "verify_derivative", "verify_integral", "verify_limit", "simplify", "sympify")


@pytest.fixture(scope="module")
def small_pool():
    pool = mw.MathWorkerPool(workers=1, max_waiting=2)
    # Warm the worker, so the limits below measure jobs, not SymPy's import.
    assert pool.run(mw.ENGINE_MATH, ("1 + 1", 2), time_limit=120)["is_correct"] is True
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(mw, "_pool", pool)
        patch.setattr(mw, "TIMEOUT_SECONDS", 2.0)
        yield pool
    pool.close()


@pytest.mark.parametrize("module", ["control_plane.py", "consensus_verifier.py"])
def test_the_routes_evaluate_no_maths_in_process(module):
    source = (CORE / module).read_text(encoding="utf-8")
    calls = {
        node.func.attr
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & set(SYMPY_WORK), module
    assert "VerificationEngine" not in source


def test_a_worker_result_that_is_not_the_engines_is_never_correct():
    timed_out = mw.as_engine_result(mw.timeout_result(2.0))
    assert timed_out["is_correct"] is False
    assert timed_out["status"] == "INCONCLUSIVE"
    assert (timed_out["reason"], timed_out["time_limit_seconds"]) == (mw.MATH_TIMEOUT, 2.0)
    full = mw.as_engine_result(mw.capacity_result())
    assert (full["is_correct"], full["status"], full["reason"]) == (False, "BLOCKED", mw.MATH_CAPACITY)
    # Not an engine error: a hostile expression must not open a breaker.
    assert "error" not in timed_out and "error" not in full
    engine = {"is_correct": True, "status": "VERIFIED"}
    assert mw.as_engine_result(engine) is engine


@pytest.mark.parametrize("expression, claimed", [
    ("2 * (5 + 10)", 30),
    ("2 * (5 + 10)", 31),
    ("0.15 * 200", 30.0),
    ("1/3", "0.333333"),
    ("1 + 1.0e-17", 1),
    ("1/0", 1),
])
def test_the_worker_gives_the_engines_own_result(small_pool, expression, claimed):
    in_worker = mw.run_math(mw.ENGINE_MATH, (expression, claimed))
    here = VerificationEngine().verify_math(expression, claimed)
    for key in ("status", "is_correct", "calculated_value", "match"):
        assert in_worker.get(key) == here.get(key), key


@pytest.mark.serial
def test_a_consensus_expression_past_the_limit_leaves_the_interpreter_free(small_pool, monkeypatch):
    from qwed_new.core.consensus_verifier import ConsensusVerifier

    verifier = ConsensusVerifier(enable_circuit_breaker=False)
    monkeypatch.setattr(verifier, "_parse_math_query", lambda *_a, **_k: (CANCELLING, Decimal(1)))
    results = []
    engine = threading.Thread(target=lambda: results.append(verifier._verify_with_math("q")))
    engine.start()
    time.sleep(0.3)
    started = time.monotonic()
    time.sleep(0.2)
    slept = time.monotonic() - started
    engine.join(timeout=60)

    # The engine thread only waits on the worker; it holds no lock.
    assert slept < 2.0
    (result,) = results
    assert (result.status, result.success, result.error) == ("UNVERIFIABLE", False, None)


def test_a_full_math_pool_is_not_an_engine_failure_in_consensus(monkeypatch):
    from qwed_new.core.consensus_verifier import ConsensusVerifier

    verifier = ConsensusVerifier(enable_circuit_breaker=False)
    monkeypatch.setattr(verifier, "_parse_math_query", lambda *_a, **_k: ("2 + 2", Decimal(4)))
    monkeypatch.setattr(mw, "run_math", lambda *_a, **_k: mw.capacity_result())
    result = verifier._verify_with_math("q")
    assert (result.status, result.success, result.error) == ("UNVERIFIABLE", False, None)


def _control_plane(monkeypatch, expression):
    from tests.test_pr5_determinism_alignment import _build_cp

    cp = _build_cp(monkeypatch, claimed_answer=1.0)
    monkeypatch.setattr(
        cp.translator,
        "translate",
        lambda query, provider=None: MathVerificationTask(
            expression=expression, claimed_answer=1.0, reasoning="as asked", confidence=0.99,
        ),
    )
    return cp


@pytest.mark.serial
@pytest.mark.asyncio
async def test_a_natural_language_expression_past_the_limit_leaves_the_event_loop_free(small_pool, monkeypatch):
    cp = _control_plane(monkeypatch, CANCELLING)
    gaps = []

    async def tick():
        last = time.monotonic()
        while True:
            await asyncio.sleep(0.05)
            now = time.monotonic()
            gaps.append(now - last)
            last = now

    ticker = asyncio.create_task(tick())
    result = await asyncio.wait_for(cp.process_natural_language("What is it?", organization_id=None), 60)
    ticker.cancel()

    # The loop kept running while the worker spent its limit.
    assert len(gaps) > 10 and max(gaps) < 1.0
    assert result["status"] == "UNVERIFIABLE"
    assert result["admission"] == "BLOCKED"
    assert result["verification"]["reason"] == mw.MATH_TIMEOUT


@pytest.mark.asyncio
async def test_a_full_math_pool_blocks_the_natural_language_route(monkeypatch):
    cp = _control_plane(monkeypatch, "2 + 2")

    async def full(*_args, **_kwargs):
        return mw.capacity_result()

    monkeypatch.setattr(mw, "run_math_async", full)
    result = await cp.process_natural_language("What is 2 + 2?", organization_id=None)
    assert result["status"] == "BLOCKED"
    assert result["admission"] == "BLOCKED"
    assert result["verification"]["reason"] == mw.MATH_CAPACITY


@pytest.mark.asyncio
async def test_ordinary_natural_language_maths_still_gets_its_verdict(small_pool, monkeypatch):
    cp = _control_plane(monkeypatch, "0.5 + 0.5")
    result = await cp.process_natural_language("What is a half plus a half?", organization_id=None)
    assert result["verification"]["is_correct"] is True
    assert result["verification"]["status"] == "VERIFIED"
