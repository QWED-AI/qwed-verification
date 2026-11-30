"""A power with a Z3 term has a Real sort, whichever z3-solver is installed.

z3_exact.power works out a power of two numbers itself and leaves a power with
a Z3 term to Z3. z3-solver 5.3 gives ``x ** n`` with Int operands a Real sort;
5.4 gives it an Int sort, with integer exponentiation. With 5.4 and Int x = 2,
``x ** -1 == 0`` was satisfiable, so verify_logic returned VERIFIED with a
model for a false claim, and with x = 3, ``(x ** 2) / 2`` became integer
division, although the full suite passed (#687). power keeps the expression Z3
builds when its sort is Real, and builds an Int-sorted one again over Real
operands, so these tests hold on both versions. 5.4 also gives a value to
powers of zero and of negative bases that have none; the definedness rewrite
(#692) decides no claim on those values. z3-solver stays pinned to one version
so that each update is reviewed on its own (#688).

The tests install z3-solver from pyproject.toml and the server image from
requirements-server.txt, so both must pin the same version.
"""
import re
from pathlib import Path

import pytest
from z3 import (
    ArithRef,
    Context,
    Int,
    IntSort,
    Real,
    RealSort,
    RealVal,
    Solver,
    ToInt,
    ToReal,
    is_arith,
    sat,
    unsat,
)

from qwed_new.core import z3_exact
from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier
from qwed_new.core.logic_verifier import LogicVerifier

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def int_sorted_int_power(monkeypatch):
    """A power of Int operands gets an Int sort, as on z3-solver 5.4, so the
    rebuild over Real operands also runs on the z3-solver this repository
    pins. On 5.4 Z3's own power is used unchanged."""
    z3_pow, z3_rpow = ArithRef.__pow__, ArithRef.__rpow__

    def whole(value):
        return isinstance(value, int) or (is_arith(value) and value.is_int())

    def as_int(result, *operands):
        if result.is_real() and all(whole(operand) for operand in operands):
            return ToInt(result)
        return result

    monkeypatch.setattr(ArithRef, "__pow__", lambda self, other: as_int(z3_pow(self, other), self, other))
    monkeypatch.setattr(ArithRef, "__rpow__", lambda self, other: as_int(z3_rpow(self, other), self, other))


@pytest.mark.parametrize("int_context", [True, False])
def test_an_int_sorted_power_is_built_again_over_real_operands(int_sorted_int_power, int_context):
    x, y = Int("x"), Int("y")
    assert (x ** 2).sort() == IntSort()

    for base, exponent in [(x, 2), (x, -1), (2, x), (x, y)]:
        assert z3_exact.power(base, exponent, int_context).sort() == RealSort(), (base, exponent)

    half = z3_exact.power(x, -1, int_context)
    for claim, verdict in [(half == 0, unsat), (half == RealVal("1/2"), sat)]:
        solver = Solver()
        solver.add(x == 2, claim)
        assert solver.check() == verdict, claim


def test_the_rebuilt_power_stays_in_its_terms_context(int_sorted_int_power):
    ctx = Context()
    x = Int("x", ctx)

    result = z3_exact.power(x, -1, int_context=True)

    assert result.ctx == ctx
    assert result.sort() == RealSort(ctx)
    assert result.eq(ToReal(x) ** RealVal(-1, ctx))


@pytest.mark.parametrize(
    ("premises", "conclusion"),
    [
        (["x == 0"], "x ** -1 == 0"),
        (["x == 0", "y == -1"], "x ** y == 0"),
        (["x == 0", "y == -2"], "x ** y == 0"),
    ],
)
def test_a_rebuilt_power_with_no_value_is_not_proved(int_sorted_int_power, premises, conclusion):
    # #692: zero to a power that is not positive has no value, also once the
    # power is built again over ToReal operands. Z3 alone proves each of
    # these claims (it gives 0 ** -1 the value 0).
    result = LogicVerifier().prove_theorem({"x": "Int", "y": "Int"}, premises, conclusion)

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "counterexample_found"


@pytest.mark.parametrize(
    ("premises", "conclusion"),
    [
        (["x == 2"], "2 * x ** -1 == 1"),
        (["x == 2", "y == 3"], "x ** y == 8"),
        (["x == 0", "y == 2"], "x ** y == 0"),
    ],
)
def test_a_rebuilt_power_with_a_value_is_still_proved(int_sorted_int_power, premises, conclusion):
    # A ToReal(Int) exponent is still a whole exponent, so the power is not
    # refused as a Real exponent that is not a number.
    result = LogicVerifier().prove_theorem({"x": "Int", "y": "Int"}, premises, conclusion)

    assert result.status.value == "VERIFIED", result.developer_fields


@pytest.mark.parametrize("int_context", [True, False])
def test_a_power_of_int_terms_is_a_real_term(int_context):
    x, y = Int("x"), Int("y")

    for base, exponent in [(x, 2), (x, -1), (2, x), (x, y), (x, Real("r"))]:
        assert z3_exact.power(base, exponent, int_context).sort() == RealSort(), (base, exponent)


def test_power_keeps_z3s_own_expression_when_its_sort_is_real():
    x, y = Int("x"), Int("y")

    for base, exponent in [(x, 2), (x, -1), (2, x), (x, y), (Real("r"), 2)]:
        built = base ** exponent
        if built.sort() == RealSort():
            assert z3_exact.power(base, exponent, int_context=True).eq(built), (base, exponent)


def test_a_power_of_two_numbers_is_still_worked_out_exactly():
    assert z3_exact.power(2, 10, int_context=True) == 1024
    assert str(z3_exact.power(2, -1, int_context=False)) == "1/2"
    with pytest.raises(ValueError):
        z3_exact.power(2, -1, int_context=True)


def test_two_to_the_minus_one_is_not_zero():
    result = LogicVerifier().verify_logic({"x": "Int"}, ["x == 2", "x ** -1 == 0"])

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


@pytest.mark.parametrize(
    "constraints",
    [
        # A power is a Real term, so dividing it is real division: 9/2.
        ["x == 3", "(x ** 2) / 2 == 4"],
        ["x == 2", "2 ** x != 4"],
    ],
)
def test_verify_logic_finds_no_model_for_a_false_power(constraints):
    result = LogicVerifier().verify_logic({"x": "Int"}, constraints)

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


def _assert_symbolic_exponent_has_a_model():
    result = LogicVerifier().verify_logic({"x": "Int", "y": "Int"}, ["x > 0", "x ** y != 0"])

    assert result.status.value == "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "SAT"


def test_an_unconstrained_symbolic_exponent_still_has_a_model():
    # The power as the installed z3-solver builds it: Z3's own Real term on
    # 5.3, built again over ToReal operands on 5.4.
    _assert_symbolic_exponent_has_a_model()


def test_a_symbolic_exponent_built_again_over_real_operands_has_a_model(int_sorted_int_power):
    # Int powers sorted as on 5.4, so the power is built again over ToReal
    # operands whichever z3-solver is installed.
    _assert_symbolic_exponent_has_a_model()


@pytest.mark.parametrize(
    ("premises", "conclusion"),
    [
        (["x == 2"], "2 * x ** -1 == 1"),
        (["x == 3"], "2 * ((x ** 2) / 2) == 9"),
        # Multiplication of Int terms stays Int, so this division is integer.
        (["x == 3"], "(x * x) / 2 == 4"),
    ],
)
def test_true_power_theorems_are_proved(premises, conclusion):
    result = LogicVerifier().prove_theorem({"x": "Int"}, premises, conclusion)

    assert result.status.value == "VERIFIED"


@pytest.mark.parametrize("conclusion", ["b ** 2 == 1", "2 ** b == 2"])
def test_a_boolean_has_no_power(conclusion):
    result = LogicVerifier().prove_theorem({"b": "Bool"}, ["b == True"], conclusion)

    assert result.status.value == "BLOCKED"


def test_two_to_the_minus_one_is_not_zero_in_the_dsl():
    result = DSLLogicVerifier().verify_from_dsl(
        "(AND (EQ x 2) (EQ (POW x -1) 0))", [{"name": "x", "type": "Int"}]
    )

    assert result.error is None, result.error
    assert result.status == "UNSAT"


@pytest.mark.parametrize(
    ("dsl", "status"),
    [
        ("(AND (EQ x 2) (EQ (MULT 2 (POW x -1)) 1))", "SAT"),
        ("(AND (EQ x 2) (NEQ (POW 2 x) 4))", "UNSAT"),
    ],
)
def test_the_dsl_power_has_the_same_meaning(dsl, status):
    result = DSLLogicVerifier().verify_from_dsl(dsl, [{"name": "x", "type": "Int"}])

    assert result.error is None, result.error
    assert result.status == status


def test_the_server_image_pins_the_z3_the_tests_run():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    lock = (ROOT / "requirements-server.txt").read_text(encoding="utf-8")
    pinned = re.findall(r'^\s*"z3-solver==([^"]+)",?\s*$', project, re.M)
    locked = re.findall(r"^z3-solver==(\S+)", lock, re.M)

    assert len(pinned) == 1 and len(locked) == 1, (pinned, locked)
    assert locked == pinned
