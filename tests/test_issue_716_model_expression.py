"""The evaluator of a model's expression, and what the maths worker does with
it (#716). It moved out of ``qwed_sdk.qwed_local`` and now runs in a worker
process, so these tests call it here."""

import ast
import signal
import threading

import pytest

from qwed_new.core import math_worker, model_expression
from qwed_new.core.model_expression import DisallowedExpressionError, check_math_expression
from qwed_sdk import QWEDLocal, qwed_local

sympy = pytest.importorskip("sympy")
NAMESPACE = {"sympy": sympy, "x": sympy.Symbol("x")}


@pytest.mark.parametrize("expression, value", [
    ("2 + 3 * 4", "14"),
    ("7 - 10", "-3"),
    ("1/10 + 2/10", "3/10"),
    ("2.5 * 2", "5.00000000000000"),
    ("-3", "-3"),
    ("-(x - 1)", "1 - x"),
    ("7 % 4", "3"),
    ("2 ** 100", "1267650600228229401496703205376"),
    ("abs(-3)", "3"),
    ("sympy.pi", "pi"),
    ("sympy.solve(x**2 - 1, x)", "[-1, 1]"),
    ("sympy.solve([x - 2], [x])", "{x: 2}"),
    ("sympy.integrate(x, (x, 0, 1))", "1/2"),
    ("sympy.simplify(expr=x + x)", "2*x"),
])
def test_the_value_of_an_expression(expression, value):
    assert check_math_expression("0", expression) == {"value": value, "consistent": False}


@pytest.mark.parametrize("answer, consistent", [
    ("4", True), ("8/2", True), ("4.0", True), ("5", False), ("", False), ("four", False),
])
def test_whether_an_answer_agrees(answer, consistent):
    assert check_math_expression(answer, "2 + 2") == {"value": "4", "consistent": consistent}


@pytest.mark.parametrize("expression, error", [
    ("2 +", "invalid syntax"),
    ("y + 1", "Unknown symbol: y"),
    ("7 // 2", "the expression is not allowed"),
    ("~1", "the expression is not allowed"),
    ("+x", "the expression is not allowed"),
    ("sympy.limit(sympy.sin(x)/x, x, 0, dir='+')", "the expression is not allowed"),
    ("abs(1)(2)", "the expression is not allowed"),
    ("x if x else 1", "the expression is not allowed"),
    ("lambda: 1", "the expression is not allowed"),
    ("sympy.diff(**x)", "the expression is not allowed"),
    ("sympy.core.sys", "the expression is not allowed"),
    ("open('a')", "the expression is not allowed"),
    ("sympy.sqrt(1, 2, 3)", "SymPy raised TypeError"),
    ("1/0 + int(sympy.zoo)", "SymPy raised TypeError"),
])
def test_an_expression_that_gives_no_value(expression, error):
    assert check_math_expression("1", expression) == {"error": error}


@pytest.mark.parametrize("source, message", [
    ("1 << 2", "Unsupported operator: LShift"),
    ("~1", "Unsupported unary operator: Invert"),
    ("abs(**x)", "Keyword unpacking is not allowed"),
    ("{1: 2}", "Unsupported AST node: Dict"),
    ("y", "Unknown symbol: y"),
])
@pytest.mark.parametrize("evaluate", [model_expression._evaluate_sympy_ast, model_expression._evaluate_validated_ast])
def test_the_evaluators_refuse_what_the_allow_list_should_have(evaluate, source, message):
    tree = ast.parse(source, mode="eval")
    with pytest.raises(DisallowedExpressionError, match=message.replace("(", r"\(")):
        evaluate(tree, {**NAMESPACE, "abs": abs})


def test_the_general_evaluator_computes_with_python_values():
    tree = ast.parse("-pair(first=2 + 3, second=4)", mode="eval")
    assert model_expression._evaluate_validated_ast(tree, {"pair": lambda first, second: first * second}) == -20


def test_a_text_that_is_no_expression_is_not_safe():
    assert model_expression._is_safe_sympy_expr("2 +") is False
    assert model_expression._is_safe_z3_expr("And(") is False


def test_a_formula_that_is_no_expression_says_so(monkeypatch):
    monkeypatch.setenv("QWED_QUIET", "1")
    local = QWEDLocal(base_url="http://localhost:11434/v1", model="m", cache=False)
    replies = iter(["TRUE", "And(Bool('p') Bool('q'))"])
    local._call_llm = lambda prompt, system=None: next(replies)
    result = local.verify_logic("q")
    assert (result.verified, result.value) == (False, None)
    assert result.error.startswith("Z3 verification failed: invalid syntax")


# -------------------------------------------------- the worker and its pool

def test_the_worker_has_the_job():
    job = math_worker._JOBS[math_worker.MODEL_EXPRESSION]
    assert job("4", "2 + 2") == {"value": "4", "consistent": True}


def test_a_worker_leaves_ctrl_c_to_its_caller(monkeypatch):
    calls = []
    monkeypatch.setattr(math_worker.signal, "signal", lambda *args: calls.append(args))
    monkeypatch.setattr(math_worker, "_worker_main", lambda *args: calls.append(args))
    math_worker._worker_process("pipe", 512)
    assert calls == [(signal.SIGINT, signal.SIG_IGN), ("pipe", 512)]


@pytest.mark.parametrize("started", [False, True], ids=["no pool yet", "a pool"])
def test_a_forked_process_starts_with_nothing_of_the_parents(monkeypatch, started):
    pool = math_worker.MathWorkerPool(workers=1, max_waiting=0) if started else None
    held = [threading.Lock() for _ in range(3)]
    for name, lock in zip(("_pool_lock", "_start_lock", "_executor_lock"), held):
        lock.acquire()  # another thread held it when the process forked
        monkeypatch.setattr(math_worker, name, lock)
    monkeypatch.setattr(math_worker, "_pool", pool)
    monkeypatch.setattr(math_worker, "_executor", object())
    unregistered = []
    monkeypatch.setattr(math_worker.atexit, "unregister", unregistered.append)

    math_worker._forget_pool_after_fork()

    assert math_worker._pool is None
    assert math_worker._executor is None
    assert unregistered == ([pool.close] if started else [])
    for lock in (math_worker._pool_lock, math_worker._start_lock, math_worker._executor_lock):
        assert lock.acquire(blocking=False)


def test_the_terminal_says_why_nothing_was_decided(monkeypatch, capsys):
    monkeypatch.setenv("QWED_QUIET", "1")
    local = QWEDLocal(base_url="http://localhost:11434/v1", model="m", cache=False)
    replies = iter(["4", "2 + 2"])
    local._call_llm = lambda prompt, system=None: next(replies)
    monkeypatch.setattr(math_worker, "run_math", lambda *args, **kwargs: math_worker.capacity_result())
    monkeypatch.setattr(qwed_local, "HAS_COLOR", True)
    monkeypatch.setenv("QWED_QUIET", "0")
    local.verify_math("q")
    shown = capsys.readouterr()
    assert "NOT VERIFIED" in shown.out + shown.err
    assert "every maths worker was busy" in shown.out + shown.err
