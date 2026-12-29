"""QWEDLocal runs a model's maths and logic under a time limit (#716).

``verify_math`` evaluated the model's SymPy expression in the caller's process
and ``verify_logic`` ran Z3 on its formula, both with no limit, so a costly
expression kept the call running. SymPy now runs in a maths worker, which is
killed at its limit, and Z3 has a timeout. A run that does not finish is
neither consistent nor inconsistent.

The model is stubbed; nothing is sent anywhere.
"""

import faulthandler
import os
import subprocess
import sys
import threading
import time
from itertools import combinations
from pathlib import Path

import pytest

from qwed_new.core import math_worker, model_expression
from qwed_sdk import QWEDLocal

pytest.importorskip("sympy")

COSTLY = {
    "a power whose exponent cancels": "2**((10000*x/x)**9)",
    "a big integer power": "sympy.Integer(10)**(10**9)",
    "an integral": "sympy.integrate(sympy.exp(x**2)*sympy.sin(x**3)*sympy.log(x), x)",
    "an expansion": "sympy.expand((x + sympy.sin(x) + sympy.cos(x) + sympy.exp(x))**300)",
    "a sum": "sympy.summation(sympy.sin(x**2)/x**3, (x, 1, 10**9))",
}


def _local(**kwargs):
    return QWEDLocal(base_url="http://localhost:11434/v1", model="m", cache=False, **kwargs)


def _answer(local, *replies):
    replies = iter(replies)
    local._call_llm = lambda prompt, system=None: next(replies)
    return local


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.setenv("QWED_QUIET", "1")


@pytest.fixture(autouse=True)
def an_end_if_the_limit_does_not_work():
    """End the test process if a check runs on. pytest-timeout cannot: its
    code needs the GIL, which a big integer power holds until it is done."""
    faulthandler.dump_traceback_later(400, exit=True, file=sys.__stderr__)
    yield
    faulthandler.cancel_dump_traceback_later()


@pytest.fixture(scope="module")
def warm():
    """The pool with a worker that has loaded SymPy, so a test times its job."""
    assert _answer(_local(engine_timeout=120), "4", "2 + 2").verify_math("q").value == "4"


def _pigeonholes(holes):
    """Unsatisfiable, and very costly to decide for a SAT solver."""
    def sits(pigeon, hole):
        return f"Bool('p{pigeon}_{hole}')"

    clauses = [f"Or({', '.join(sits(p, h) for h in range(holes))})" for p in range(holes + 1)]
    clauses += [f"Or(Not({sits(a, h)}), Not({sits(b, h)}))"
                for h in range(holes) for a, b in combinations(range(holes + 1), 2)]
    return f"And({', '.join(clauses)})"


@pytest.mark.parametrize("name", COSTLY)
def test_a_costly_expression_ends_at_the_limit(warm, name):
    local = _answer(_local(engine_timeout=2), "1", COSTLY[name])
    start = time.monotonic()
    result = local.verify_math("q")

    assert time.monotonic() - start < 60  # a new worker may have to start first
    assert (result.verified, result.value, result.confidence) == (False, "UNKNOWN", 0.0)
    assert result.evidence["consistent"] is None
    assert result.evidence["reason"] == math_worker.MATH_TIMEOUT
    assert result.evidence["sympy_expr"] == COSTLY[name]
    assert result.error == "Not verified: SymPy did not finish the model's own expression in 2 seconds."


def test_the_next_question_is_answered_after_one_that_ran_out_of_time(warm):
    assert _answer(_local(engine_timeout=1), "1", COSTLY["a big integer power"]).verify_math("q").value == "UNKNOWN"
    result = _answer(_local(engine_timeout=60), "4", "2 + 2").verify_math("q")
    assert (result.value, result.evidence["consistent"]) == ("4", True)


def test_other_threads_run_while_the_expression_does(warm):
    local = _answer(_local(engine_timeout=3), "1", COSTLY["a big integer power"])
    call = threading.Thread(target=local.verify_math, args=("q",))
    call.start()
    longest, last = 0.0, time.monotonic()
    while call.is_alive():
        time.sleep(0.01)
        now = time.monotonic()
        longest, last = max(longest, now - last), now
    assert longest < 2


def test_the_time_limit_covers_the_comparison_with_the_answer(warm):
    # The answer is the model's too, and simplifying the difference can take
    # as long as the expression.
    result = _answer(_local(engine_timeout=2), "(sin(x)+cos(x)+tan(x))**60",
                     "(sympy.sin(x) + sympy.cos(x))**60 + sympy.exp(x)**60").verify_math("q")
    assert (result.value, result.evidence["reason"]) == ("UNKNOWN", math_worker.MATH_TIMEOUT)


def test_a_formula_z3_cannot_decide_in_time_is_unknown():
    local = _answer(_local(engine_timeout=1), "FALSE", _pigeonholes(12))
    start = time.monotonic()
    result = local.verify_logic("q")

    assert time.monotonic() - start < 30
    assert (result.verified, result.value) == (False, "UNKNOWN")
    assert result.evidence["consistent"] is None


def test_a_formula_z3_decides_is_answered_as_before():
    result = _answer(_local(), "TRUE", "And(Bool('p'), Not(Bool('q')))").verify_logic("q")
    assert (result.value, result.evidence["consistent"]) == ("TRUE", True)


def test_a_run_that_did_not_finish_is_not_cached(warm):
    class Cache:
        stored = []

        def get(self, *args):
            return None

        def set(self, *args):
            self.stored.append(args)

    local = _local(engine_timeout=1)
    local._cache, local._cache_context_class = Cache(), dict
    _answer(local, "1", COSTLY["a big integer power"]).verify_math("q")
    assert Cache.stored == []


@pytest.mark.parametrize("reason, words", [
    (math_worker.MATH_CAPACITY, "every maths worker was busy"),
    (math_worker.MATH_OUT_OF_MEMORY, "SymPy ran out of memory"),
    (math_worker.MATH_WORKER_ERROR, "the maths worker process failed"),
])
def test_a_worker_that_gives_no_result_decides_nothing(monkeypatch, reason, words):
    result = {
        math_worker.MATH_CAPACITY: math_worker.capacity_result,
        math_worker.MATH_OUT_OF_MEMORY: math_worker._out_of_memory_result,
        math_worker.MATH_WORKER_ERROR: math_worker._worker_error_result,
    }[reason]()
    monkeypatch.setattr(math_worker, "run_math", lambda *args, **kwargs: result)
    result = _answer(_local(), "4", "2 + 2").verify_math("q")
    assert (result.verified, result.value, result.evidence["consistent"]) == (False, "UNKNOWN", None)
    assert result.evidence["reason"] == reason
    assert words in result.error


def _raised():
    raise MemoryError


def _wrapped():
    raise ValueError("wrapped") from MemoryError()


def _raised_while_handling():
    try:
        _raised()
    except MemoryError:
        raise ValueError("a new error")


def _raised_two_steps_later():
    try:
        _raised_while_handling()
    except ValueError as error:
        raise TypeError("another") from error


def _with_the_context_hidden():
    try:
        _raised()
    except MemoryError:
        raise ValueError("a new error") from None


OUT_OF_MEMORY = [_raised, _wrapped, _raised_while_handling, _raised_two_steps_later, _with_the_context_hidden]


@pytest.mark.parametrize("raise_it", OUT_OF_MEMORY)
def test_out_of_memory_is_not_a_wrong_answer(monkeypatch, raise_it):
    def fail(*args):
        raise_it()

    monkeypatch.setattr(model_expression.sympy, "simplify", fail)
    with pytest.raises(MemoryError):
        model_expression.check_math_expression("5", "2 + 2")


@pytest.mark.parametrize("expression, error", [
    ("y + 1", "Unknown symbol: y"), ("2 +", "invalid syntax"), ("x.__class__", "the expression is not allowed"),
    ("sympy.core", "the expression is not allowed"), ("sympy.Rational('a')", "SymPy raised TypeError"),
])
def test_an_expression_that_fails_says_why_in_our_words(warm, expression, error):
    result = _answer(_local(engine_timeout=60), "4", expression).verify_math("q")
    assert (result.verified, result.value) == (False, None)
    assert result.error == f"SymPy verification failed: {error}"


@pytest.mark.parametrize("expression", ["sympy.core", "sympy.sin.__globals__", "x.args", "sympy.sympify"])
def test_the_evaluator_takes_only_allowed_names_of_sympy(expression):
    # Also when it is given a tree the allow-list did not see first.
    namespace = {"sympy": model_expression.sympy, "x": model_expression.sympy.Symbol("x")}
    tree = model_expression.ast.parse(expression, mode="eval")
    with pytest.raises(model_expression.DisallowedExpressionError):
        model_expression._evaluate_sympy_ast(tree, namespace)
    with pytest.raises(model_expression.DisallowedExpressionError):
        model_expression._evaluate_validated_ast(tree, namespace)


def test_an_error_whose_chain_is_a_circle_is_still_an_error():
    first, second = ValueError("first"), ValueError("second")
    first.__cause__, second.__cause__ = second, first
    assert model_expression.raise_if_out_of_memory(first) is None


@pytest.mark.parametrize("seconds", [0, -1, float("nan"), float("inf"), 3601, None, "5", True, [1]])
def test_a_limit_that_is_no_limit_is_refused(seconds):
    with pytest.raises(ValueError, match="engine_timeout"):
        _local(engine_timeout=seconds)


@pytest.mark.parametrize("seconds", [0.001, 1, 2.5, 3600])
def test_a_limit_within_the_bounds_is_taken(seconds):
    assert _local(engine_timeout=seconds).engine_timeout == seconds


@pytest.mark.parametrize("method, answer, module", [
    (QWEDLocal.verify_math, "4", "qwed_new.core.math_worker"),
    (QWEDLocal.verify_logic, "TRUE", "qwed_new.core.model_expression"),
])
def test_an_evaluator_that_cannot_be_loaded_verifies_nothing(monkeypatch, method, answer, module):
    package, name = module.rsplit(".", 1)
    monkeypatch.setitem(sys.modules, module, None)
    monkeypatch.delattr(sys.modules[package], name)
    result = method(_answer(_local(), answer, "True"), "q")
    assert (result.verified, result.value) == (False, None)
    assert "verification failed" in result.error


# ------------------------------------------ in a program QWED did not write

SCRIPT = """
import os
os.environ["QWED_QUIET"] = "1"
print("the script runs", flush=True)
from qwed_sdk import QWEDLocal
client = QWEDLocal(base_url="http://localhost:11434/v1", model="m", cache=False, engine_timeout=60)
for answer, expression in (("4", "2 + 2"), ("5", "2 + 2")):
    replies = iter([answer, expression])
    client._call_llm = lambda prompt, system=None: next(replies)
    result = client.verify_math("q")
    print(result.value, result.evidence.get("consistent"), result.error, flush=True)
"""
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("command", [["user_script.py"], ["-m", "user_script"]], ids=["file", "module"])
def test_a_script_with_no_main_guard_runs_once(tmp_path, command):
    (tmp_path / "user_script.py").write_text(SCRIPT, encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT), str(ROOT / "src"), str(tmp_path)]))
    run = subprocess.run([sys.executable, *command], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=300)

    lines = run.stdout.splitlines()
    assert lines.count("the script runs") == 1, run.stderr
    assert [line[:7].strip() for line in lines[1:]] == ["4 True", "4 False"], run.stderr
    assert run.returncode == 0


def test_only_the_worker_is_started_without_the_main_script(monkeypatch):
    from multiprocessing import spawn

    main = {"init_main_from_name": "a", "init_main_from_path": "b"}
    original = lambda name: {"name": name, **main}  # noqa: E731
    monkeypatch.setattr(spawn, "get_preparation_data", original)
    seen = {}

    class Process:
        def start(self):
            seen["worker"] = spawn.get_preparation_data("worker")
            other = threading.Thread(target=lambda: seen.update(other=spawn.get_preparation_data("other")))
            other.start()
            other.join()

    math_worker._start_without_main(Process())
    assert seen == {"worker": {"name": "worker"}, "other": {"name": "other", **main}}
    assert spawn.get_preparation_data is original


def test_the_way_processes_start_is_restored_when_one_does_not(monkeypatch):
    from multiprocessing import spawn

    original = spawn.get_preparation_data

    class Process:
        def start(self):
            raise OSError("no more processes")

    process = Process()
    with pytest.raises(OSError):
        math_worker._start_without_main(process)
    assert spawn.get_preparation_data is original


@pytest.mark.parametrize("started", [False, True], ids=["before", "after"])
def test_a_start_that_is_interrupted_leaves_nothing_open(monkeypatch, started):
    pool = math_worker.MathWorkerPool(workers=1, max_waiting=0)
    pipe, start, seen = pool._context.Pipe, math_worker._start_without_main, {}

    def note_pipe():
        seen["ends"] = pipe()
        return seen["ends"]

    def interrupted(process):
        seen["process"] = process
        if started:
            start(process)
        raise KeyboardInterrupt

    monkeypatch.setattr(pool._context, "Pipe", note_pipe)
    monkeypatch.setattr(math_worker, "_start_without_main", interrupted)
    with pytest.raises(KeyboardInterrupt):
        pool.run(math_worker.MODEL_EXPRESSION, ("4", "2 + 2"), time_limit=5)
    assert all(end.closed for end in seen["ends"])
    assert not seen["process"].is_alive()


def test_a_frozen_program_does_not_start_workers_without_end(monkeypatch):
    # What such a program finds in sys.argv when it runs as its own worker.
    monkeypatch.setattr(sys, "argv", ["program.exe", "--multiprocessing-fork", "parent_pid=1", "pipe_handle=2"])
    pool = math_worker.MathWorkerPool(workers=1, max_waiting=0)
    monkeypatch.setattr(pool._context, "Process", lambda *args, **kwargs: pytest.fail("a process was started"))
    result = pool.run(math_worker.MODEL_EXPRESSION, ("4", "2 + 2"), time_limit=5)
    assert result.developer_fields["constraint_id"] == math_worker.MATH_WORKER_ERROR


def test_an_interrupted_job_does_not_run_on():
    pool = math_worker.MathWorkerPool(workers=1, max_waiting=0)
    try:
        assert pool.run(math_worker.MODEL_EXPRESSION, ("4", "2 + 2"), time_limit=60)["consistent"]
        worker = pool._idle[0]
        conn = worker.conn

        class Interrupted:
            send, recv, close = conn.send, conn.recv, conn.close

            def poll(self, seconds):
                raise KeyboardInterrupt

        worker.conn = Interrupted()
        with pytest.raises(KeyboardInterrupt):
            pool.run(math_worker.MODEL_EXPRESSION, ("1", COSTLY["a big integer power"]), time_limit=60)
        assert not worker.process.is_alive()
        assert pool.run(math_worker.MODEL_EXPRESSION, ("4", "2 + 2"), time_limit=60)["consistent"]
    finally:
        pool.close()


def _in_fork(queue):
    values = [_answer(_local(engine_timeout=60), str(n), f"{n} + 0").verify_math("q").value for n in range(20, 40)]
    queue.put((values, [worker.process.pid for worker in math_worker.get_pool()._idle]))


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this platform")
def test_a_forked_process_has_workers_of_its_own(warm):
    from multiprocessing import get_context

    context = get_context("fork")
    queue = context.Queue()
    child = context.Process(target=_in_fork, args=(queue,))
    child.start()
    ours = [_answer(_local(engine_timeout=60), str(n), f"{n} + 0").verify_math("q").value for n in range(20)]
    theirs, their_workers = queue.get(timeout=120)
    child.join(60)

    assert ours == [str(n) for n in range(20)]
    assert theirs == [str(n) for n in range(20, 40)]
    assert not {worker.process.pid for worker in math_worker.get_pool()._idle} & set(their_workers)
