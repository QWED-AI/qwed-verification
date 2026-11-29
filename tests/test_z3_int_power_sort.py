"""A power with a Z3 term is a Real term, whichever z3-solver is installed.

z3_exact.power works out a power of two numbers itself and used to leave every
power with a Z3 term to Z3. z3-solver 5.3 gives ``x ** n`` with Int operands a
Real sort; 5.4 gives it an Int sort, with integer exponentiation. With 5.4 and
Int x = 2, ``x ** -1 == 0`` was satisfiable, so verify_logic returned VERIFIED
with a model for a false claim, and with x = 3, ``(x ** 2) / 2`` became integer
division, although the full suite passed (#687). power now makes the operands
of such a power Real itself, so these tests hold on both versions.

The tests install z3-solver from pyproject.toml and the server image from
requirements-server.txt, so both must pin the same version.
"""
import re
from pathlib import Path

import pytest
from z3 import Int, Real, RealSort

from qwed_new.core import z3_exact
from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier
from qwed_new.core.logic_verifier import LogicVerifier

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("int_context", [True, False])
def test_a_power_with_an_int_term_is_a_real_term(int_context):
    x, y = Int("x"), Int("y")

    for base, exponent in [(x, 2), (x, -1), (2, x), (x, y), (x, Real("r"))]:
        assert z3_exact.power(base, exponent, int_context).sort() == RealSort(), (base, exponent)


def test_a_power_of_two_numbers_is_still_worked_out_exactly():
    assert z3_exact.power(2, 10, int_context=True) == 1024
    assert str(z3_exact.power(2, -1, int_context=False)) == "1/2"
    with pytest.raises(ValueError):
        z3_exact.power(2, -1, int_context=True)


@pytest.mark.parametrize(
    "constraints",
    [
        ["x == 2", "x ** -1 == 0"],
        # A power is a Real term, so dividing it is real division: 9/2.
        ["x == 3", "(x ** 2) / 2 == 4"],
        ["x == 2", "2 ** x != 4"],
    ],
)
def test_verify_logic_finds_no_model_for_a_false_power(constraints):
    result = LogicVerifier().verify_logic({"x": "Int"}, constraints)

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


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


@pytest.mark.parametrize(
    ("dsl", "status"),
    [
        ("(AND (EQ x 2) (EQ (POW x -1) 0))", "UNSAT"),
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
