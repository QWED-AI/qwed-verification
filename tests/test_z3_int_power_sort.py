"""A power of Int terms stays a Real term: the z3-solver pin depends on it.

z3_exact.power works out a negative power of two numbers itself and leaves
every power with a Z3 term to Z3. z3-solver 5.3 gives ``x ** n`` with Int
operands a Real sort; 5.4 gives it an Int sort. With 5.4 and Int x = 2,
``x ** -1 == 0`` is satisfiable, so verify_logic returned VERIFIED with a
model for a false claim, and with x = 3, ``(x ** 2) / 2`` became integer
division. The full suite passed on 5.4 all the same, so these tests fail on
such an upgrade: z3-solver moves only together with a power that sets its
sort itself.
"""
from z3 import Int, RealSort

from qwed_new.core import z3_exact
from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier
from qwed_new.core.logic_verifier import LogicVerifier


def test_a_power_of_int_terms_is_a_real_term():
    x = Int("x")

    assert z3_exact.power(x, 2, int_context=True).sort() == RealSort()
    assert z3_exact.power(x, -1, int_context=True).sort() == RealSort()
    assert z3_exact.power(2, x, int_context=True).sort() == RealSort()


def test_two_to_the_minus_one_is_not_zero():
    result = LogicVerifier().verify_logic({"x": "Int"}, ["x == 2", "x ** -1 == 0"])

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


def test_two_to_the_minus_one_is_not_zero_in_the_dsl():
    result = DSLLogicVerifier().verify_from_dsl(
        "(AND (EQ x 2) (EQ (POW x -1) 0))", [{"name": "x", "type": "Int"}]
    )

    assert result.error is None, result.error
    assert result.status == "UNSAT"
