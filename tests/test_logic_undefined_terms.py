"""#692: a claim about an undefined term is never satisfied or proved.

Z3 makes every operation total: ``x / 0`` and ``x % 0`` take an unknown value,
and z3-solver 5.3.2 gives ``0 ** -1`` the value 0. So ``verify_logic`` found a
model for ``x == 0`` with ``1 / x == 5``, and ``prove_theorem`` proved
``x ** -1 == 0`` from ``x == 0``. LogicVerifier and the DSL now give every
formula as the condition under which it is true with every term defined
(z3_definedness): a comparison with an undefined term is neither true nor
false, so neither it nor its negation holds, while a guarded term such as
``Implies(x != 0, x * x ** -1 == 1)`` stays defined where its guard holds.
"""
import pytest
from z3 import And, Int

from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier
from qwed_new.core.logic_verifier import LogicVerifier
from qwed_new.core.z3_definedness import definitely_true


@pytest.fixture
def verifier():
    return LogicVerifier()


@pytest.fixture
def dsl():
    return DSLLogicVerifier()


# ---------- LogicVerifier ----------

@pytest.mark.parametrize(
    ("variables", "constraints"),
    [
        ({"x": "Int"}, ["x == 0", "x ** -1 == 0"]),
        ({"x": "Real"}, ["x == 0", "x ** -1 == 5"]),
        ({"x": "Real"}, ["x == 0", "1 / x == 5"]),
        ({"x": "Int", "y": "Int"}, ["y == 0", "x % y == 1"]),
        ({"x": "Real"}, ["x == -4", "x ** 0.5 == 0"]),
        ({"x": "Real"}, ["x == -4", "x ** 0.5 == 2"]),
        ({"x": "Real"}, ["x == 0", "x ** 0 == 1"]),
        ({"x": "Real"}, ["x == 0", "Not(x ** -1 == 0)"]),
        ({"x": "Real"}, ["x == 0", "Not(1 / x == 5)"]),
    ],
)
def test_constraints_with_an_undefined_term_have_no_model(verifier, variables, constraints):
    result = verifier.verify_logic(variables, constraints)

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


@pytest.mark.parametrize(
    ("variables", "premises", "conclusion"),
    [
        ({"x": "Real"}, ["x == 0"], "x ** -1 == 0"),
        ({"x": "Int"}, ["x == 0"], "x ** -1 == 0"),
        ({"x": "Real"}, ["x == 0"], "Not(x ** -1 == 0)"),
        ({"x": "Real"}, ["x == 0"], "Not(1 / x == 5)"),
        ({"x": "Real"}, ["x == -4"], "x ** 0.5 == 0"),
        ({"x": "Real"}, ["x == 0"], "Or(1 / x == 5, 1 / x != 5)"),
        ({"x": "Real"}, ["x == x"], "ForAll([x], x * x ** -1 == 1)"),
    ],
)
def test_a_theorem_about_an_undefined_term_is_not_proved(verifier, variables, premises, conclusion):
    result = verifier.prove_theorem(variables, premises, conclusion)

    assert result.status.value != "VERIFIED"


@pytest.mark.parametrize(
    ("variables", "premises", "conclusion"),
    [
        ({"x": "Real"}, ["x > -10"], "Implies(x != 0, x * x ** -1 == 1)"),
        ({"x": "Real"}, ["x > -10"], "Or(x == 0, x * (1 / x) == 1)"),
        ({"x": "Real"}, ["x >= 0"], "If(x > 0, 1 / x, 0) >= 0"),
        ({"x": "Real"}, ["x == 2"], "2 * x ** -1 == 1"),
        ({"x": "Real"}, ["x == 4"], "x ** 0.5 == 2"),
        ({"x": "Int"}, ["x == 7"], "x / 2 == 3"),
        ({"x": "Real"}, ["x == x"], "ForAll([x], Implies(x != 0, x * x ** -1 == 1))"),
    ],
)
def test_defined_and_guarded_terms_are_still_proved(verifier, variables, premises, conclusion):
    result = verifier.prove_theorem(variables, premises, conclusion)

    assert result.status.value == "VERIFIED"


def test_an_odd_root_of_a_negative_number_is_defined(verifier):
    result = verifier.verify_logic({"x": "Real"}, ["x == -8", "3 * x ** (1/3) == -6"])

    assert result.status.value == "VERIFIED"



@pytest.mark.parametrize(
    ("formula1", "formula2", "equivalent"),
    [
        # Undefined at x = 0 where the other is false: not the same formula.
        ("1 / x > 0", "x > 0", False),
        # Undefined at the same point and equal elsewhere.
        ("Not(1 / x <= 0)", "1 / x > 0", True),
        ("x > 0", "x > 0", True),
    ],
)
def test_equivalent_formulas_have_the_same_value_everywhere(verifier, formula1, formula2, equivalent):
    result = verifier.check_equivalence({"x": "Real"}, formula1, formula2)

    assert (result.status.value == "VERIFIED") is equivalent


def test_an_optimum_is_taken_where_the_objective_has_a_value(verifier):
    result = verifier.verify_optimization({"x": "Int"}, ["x >= 0", "x <= 3"], "6 / x", True)

    assert result.status.value == "VERIFIED"
    assert result.developer_fields["model"]["x"] == "1"
    assert result.developer_fields["objective_value"] == "6"

def test_a_formula_without_undefined_terms_is_unchanged():
    x = Int("x")
    formula = And(x > 1, x / 2 == 3, x % 3 == 1, x ** 2 > 4, x ** 3 != 1)

    assert definitely_true(formula).eq(formula)
    assert definitely_true(x + 1) is not None
    assert definitely_true(True) is True


# ---------- DSL ----------

@pytest.mark.parametrize(
    ("program", "variables"),
    [
        ("(AND (EQ x 0) (EQ (POW x -1) 0))", [{"name": "x", "type": "Int"}]),
        ("(AND (EQ x 0) (EQ (DIV 1 x) 5))", [{"name": "x", "type": "Int"}]),
        ("(AND (EQ x 0) (NOT (EQ (POW x -1) 0)))", [{"name": "x", "type": "Real"}]),
    ],
)
def test_a_dsl_program_with_an_undefined_term_is_unsat(dsl, program, variables):
    result = dsl.verify_from_dsl(program, variables)

    assert result.error is None, result.error
    assert result.status == "UNSAT"


@pytest.mark.parametrize(
    "claim",
    ["(EQ (POW x -1) 0)", "(NOT (EQ (POW x -1) 0))", "(EQ (DIV 1 x) 5)"],
)
def test_a_dsl_claim_about_an_undefined_term_is_not_valid(dsl, claim):
    result = dsl.prove_from_dsl("(EQ x 0)", claim, [{"name": "x", "type": "Int"}])

    assert result.status == "INVALID"


@pytest.mark.parametrize(
    ("premises", "claim"),
    [
        ("(GT x 0)", "(EQ (MULT x (POW x -1)) 1)"),
        ("", "(IMPLIES (NEQ x 0) (EQ (MULT x (POW x -1)) 1))"),
        ("", "(FORALL x (IMPLIES (NEQ x 0) (EQ (MULT x (POW x -1)) 1)))"),
    ],
)
def test_a_guarded_dsl_claim_is_still_valid(dsl, premises, claim):
    result = dsl.prove_from_dsl(premises, claim, [{"name": "x", "type": "Real"}])

    assert result.status == "VALID", result


def test_a_dsl_quantifier_over_an_unguarded_power_is_not_valid(dsl):
    result = dsl.prove_from_dsl("", "(FORALL x (EQ (MULT x (POW x -1)) 1))", [{"name": "x", "type": "Real"}])

    assert result.status == "INVALID"
