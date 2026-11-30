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
from z3 import (
    And,
    BoolSort,
    Distinct,
    Function,
    If,
    Int,
    IntSort,
    Lambda,
    Real,
    Select,
    Solver,
    Xor,
    parse_smt2_string,
    sat,
    unsat,
)

from qwed_new.core import z3_definedness
from qwed_new.core.dsl import compiler as dsl_compiler
from qwed_new.core.dsl.compiler import CompileResult, Z3Compiler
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
    # Refuted with a counterexample, not stopped by a malformed formula.
    assert result.developer_fields.get("deterministic_verdict") == "counterexample_found"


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
    if not equivalent:
        assert result.developer_fields.get("deterministic_verdict") == "not_equivalent"


def test_an_optimum_is_taken_where_the_objective_has_a_value(verifier):
    result = verifier.verify_optimization({"x": "Int"}, ["x >= 0", "x <= 3"], "6 / x", True)

    assert result.status.value == "VERIFIED"
    assert result.developer_fields["model"]["x"] == "1"
    assert result.developer_fields["objective_value"] == "6"

def test_a_formula_without_undefined_terms_is_unchanged():
    x = Int("x")
    formula = And(x > 1, x / 2 == 3, x % 3 == 1, x ** 2 > 4, x ** 3 != 1)

    assert definitely_true(formula).eq(formula)
    assert definitely_true(x + 1).eq(x + 1)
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


# ---------- Zero to the power zero ----------

@pytest.mark.parametrize("claim", ["(EQ (POW 0 0) 1)", "(NOT (EQ (POW 0 0) 7))"])
def test_zero_to_the_power_zero_is_not_folded_to_one_in_the_dsl(dsl, claim):
    # (POW x 0) at x = 0 is undefined, so (POW 0 0) written out is too.
    result = dsl.prove_from_dsl("(EQ x 0)", claim, [{"name": "x", "type": "Int"}])

    assert result.status == "ERROR", result
    assert "zero to a power that is not positive" in result.error


def test_zero_to_the_power_zero_is_not_proved_by_logic_verifier(verifier):
    result = verifier.prove_theorem({"x": "Int"}, ["x == 0"], "0 ** 0 == 1")

    assert result.status.value == "BLOCKED"
    assert result.developer_fields.get("deterministic_verdict") is None


def test_a_number_to_the_power_zero_is_still_one(verifier):
    result = verifier.prove_theorem({"x": "Int"}, ["x == 0"], "5 ** 0 == 1")

    assert result.status.value == "VERIFIED"


# ---------- Exponents written as sums or negations ----------

@pytest.mark.parametrize(
    "constraints",
    [
        # 1/10 + 1/10 is 1/5: an odd root, defined at a negative base.
        ["x == -32", "x ** (0.1 + 0.1) == -2"],
        ["x == -8", "x ** (-(1/3)) == -0.5"],
        ["x == -8", "x ** (1 - 2/3) == -2"],
    ],
)
def test_an_exponent_that_is_a_number_counts_as_that_number(verifier, constraints):
    result = verifier.verify_logic({"x": "Real"}, constraints)

    assert result.status.value == "VERIFIED", result.developer_fields
    assert result.developer_fields.get("deterministic_verdict") == "SAT"


def test_an_even_root_written_as_a_sum_is_still_undefined_at_a_negative_base(verifier):
    result = verifier.verify_logic({"x": "Real"}, ["x == -4", "x ** (0.25 + 0.25) == 2"])

    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


def test_a_folded_exponent_keeps_the_checks_inside_it(verifier):
    # 0 * (1 / y) + 0.5 is 0.5 wherever it has a value, but not at y = 0.
    result = verifier.verify_logic({"x": "Real", "y": "Real"}, ["y == 0", "x == 4", "x ** (0 * (1 / y) + 0.5) == 2"])

    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


def test_a_dsl_exponent_written_as_a_sum_counts_as_that_number(dsl):
    result = dsl.verify_from_dsl(
        "(AND (EQ x -32) (EQ (POW x (PLUS 0.1 0.1)) -2))", [{"name": "x", "type": "Real"}]
    )

    assert result.error is None, result.error
    assert result.status == "SAT"


# ---------- Real exponents that are not numbers ----------

def test_a_real_exponent_that_is_not_a_number_is_refused(verifier):
    # At x = -8 and e = 1/3 the power is -2, but no formula states for which
    # Real e a negative base has a power; a wrong UNSAT came back before.
    result = verifier.verify_logic({"x": "Real", "e": "Real"}, ["e == 1/3", "x == -8", "x ** e == -2"])

    assert result.status.value == "BLOCKED"
    assert result.developer_fields.get("deterministic_verdict") is None


def test_a_dsl_real_exponent_that_is_not_a_number_is_refused(dsl):
    result = dsl.verify_from_dsl(
        "(AND (EQ e 0.5) (EQ (POW x e) 2))", [{"name": "x", "type": "Real"}, {"name": "e", "type": "Real"}]
    )

    assert result.status == "ERROR"
    assert "Real exponent" in result.error


@pytest.mark.parametrize(
    ("variables", "constraints"),
    [
        # A positive base has a power for every Real exponent.
        ({"e": "Real"}, ["e == 1/2", "4 ** e == 2"]),
        # An Int exponent next to a Real base is still whole.
        ({"x": "Real", "n": "Int"}, ["x == -2", "n == 3", "x ** n == -8"]),
    ],
)
def test_powers_with_a_symbolic_exponent_that_are_defined_still_hold(verifier, variables, constraints):
    result = verifier.verify_logic(variables, constraints)

    assert result.status.value == "VERIFIED", result.developer_fields
    assert result.developer_fields.get("deterministic_verdict") == "SAT"


# ---------- Bit-vector division ----------

@pytest.mark.parametrize("claim", ["b % 0 == 3", "b / 0 == -1", "Not(b % 0 == 4)"])
def test_bit_vector_division_by_zero_is_undefined(verifier, claim):
    # SMT-LIB gives b % 0 the value b and b / 0 the value -1 for b >= 0, so
    # each claim held before; the formula means Python's / and %, which have
    # no value there.
    result = verifier.verify_logic({"b": "BitVec[8]"}, ["b == 3", claim])

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


def test_bit_vector_division_by_a_number_is_unchanged(verifier):
    result = verifier.verify_logic({"b": "BitVec[8]"}, ["b == 7", "b % 3 == 1", "b / 2 == 3"])

    assert result.status.value == "VERIFIED"


# ---------- Nested conditional terms ----------

def test_nested_conditional_terms_are_rewritten_in_linear_time(monkeypatch):
    calls = []
    truth_of = z3_definedness._Rewriter._truth_of

    def counted(self, formula):
        calls.append(formula)
        return truth_of(self, formula)

    monkeypatch.setattr(z3_definedness._Rewriter, "_truth_of", counted)
    x = Real("x")
    depth = 60
    term = 1 / x
    for level in range(depth):
        term = If(1 / x > level, term, term + 1)

    definitely_true(term > 0)

    # Each condition is read once, however deep it sits.
    assert len(calls) <= 3 * depth


def test_a_nested_conditional_term_through_logic_verifier(verifier):
    # Each condition holds the term before it. Before the cache, depth 13 took
    # about 11 s here and each level doubled it.
    term = "1 / x"
    for level in range(30):
        term = f"If({term} > {level}, 1, 0)"

    result = verifier.verify_logic({"x": "Real"}, ["x == 0", f"{term} > 0"])

    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


# ---------- Optimisation ----------

def test_an_objective_with_no_value_at_any_feasible_point_says_so(verifier):
    result = verifier.verify_optimization({"x": "Int"}, ["x >= 0", "x <= 0"], "6 / x", True)

    assert result.status.value == "UNVERIFIABLE"
    assert "objective has a value" in result.agent_message


# ---------- DSL proofs ----------

@pytest.mark.parametrize(
    ("premises", "claim"),
    [
        ("(GT x 0)", "(PLUS x 1)"),
        ("(PLUS x 1)", "(GT x 0)"),
        ("", "(PLUS x 1)"),
        ("", "5"),
    ],
)
def test_a_premise_or_claim_that_is_not_a_formula_is_an_error(dsl, premises, claim):
    result = dsl.prove_from_dsl(premises, claim, [{"name": "x", "type": "Int"}])

    assert result.status == "ERROR"
    assert result.error.startswith("Z3 compilation error")


def test_a_proof_reads_its_premises_as_an_entailment(dsl):
    # Where (POW x -1) has no value, at x = 0, the premise asks nothing of the
    # claim. Sent as one IMPLIES with no premises, the same text has no value
    # at x = 0, so it is not proved there.
    premise = "(EQ (POW x -1) 1)"
    variables = [{"name": "x", "type": "Real"}]

    proved = dsl.prove_from_dsl(premise, premise, variables)
    as_one_formula = dsl.prove_from_dsl("", f"(IMPLIES {premise} {premise})", variables)

    assert proved.status == "VALID"
    assert proved.dsl_code == f"(IMPLIES {premise} {premise})"
    assert as_one_formula.status == "INVALID"
    assert as_one_formula.model == {"x": "0"}


# ---------- Review round 3 ----------

def test_a_declaration_inside_an_expression_is_refused(dsl):
    # (VAR x Real) inside NEQ compiled to None, so the NEQ was true and x was
    # Real in the premises while the claim, compiled apart, made it an Int:
    # x = 1/2 is a counterexample, yet the proof came back VALID.
    result = dsl.prove_from_dsl("(AND (NEQ (VAR x Real) 0) (EQ x 0.5))", "(OR (LTE x 0) (GTE x 1))")

    assert result.status == "ERROR"
    assert "declares a variable" in result.error


def test_a_declaration_inside_an_expression_is_refused_by_verify_from_dsl(dsl):
    result = dsl.verify_from_dsl("(AND (NEQ (VAR x Real) 0) (EQ x 0.5))")

    assert result.status == "ERROR"


def test_a_program_that_only_declares_still_states_no_constraint(dsl):
    result = dsl.verify_from_dsl("(VAR x Real)")

    assert result.status == "BLOCKED"
    assert result.constraint_id == "dsl_logic_verifier.no_constraint"


def test_a_variable_with_two_sorts_in_a_proof_is_an_error(dsl, monkeypatch):
    # No input reaches this now that a declaration has no value; it guards
    # the premises and the claim against naming two variables as one.
    compile_checked = DSLLogicVerifier._compile_checked

    def as_real_in_premises(self, text, variables):
        if text == "(GT x 0)":
            variables = [{"name": "x", "type": "Real"}]
        return compile_checked(self, text, variables)

    monkeypatch.setattr(DSLLogicVerifier, "_compile_checked", as_real_in_premises)

    result = dsl.prove_from_dsl("(GT x 0)", "(GT x -1)", [{"name": "x", "type": "Int"}])

    assert result.status == "ERROR"
    assert "one sort in the premises and another in the claim" in result.error


def test_a_bit_vector_objective_with_no_value_is_not_optimised(verifier):
    result = verifier.verify_optimization({"b": "BitVec[8]"}, ["b == 3"], "b % 0", True)

    assert result.status.value == "UNVERIFIABLE"
    assert "objective has a value" in result.agent_message


def test_a_bit_vector_objective_with_a_value_is_still_optimised(verifier):
    result = verifier.verify_optimization({"b": "BitVec[8]"}, ["b == 7"], "b % 2", True)

    assert result.status.value == "VERIFIED"
    assert result.developer_fields["objective_value"] == "1"


def test_a_positive_base_that_is_not_a_rational_number_has_every_real_power(verifier):
    result = verifier.verify_logic({"e": "Real"}, ["e == 2", "(2 ** 0.5) ** e == 2"])

    assert result.status.value == "VERIFIED", result.developer_fields
    assert result.developer_fields.get("deterministic_verdict") == "SAT"


@pytest.mark.parametrize("operator", ["bvsdiv0", "bvudiv0", "bvsrem0", "bvurem0", "bvsmod0"])
def test_z3s_own_division_by_zero_kinds_are_undefined(operator):
    formula = parse_smt2_string(f"(declare-const b (_ BitVec 8)) (assert (= ({operator} b) b))")[0]
    solver = Solver()
    solver.add(definitely_true(formula))

    assert solver.check() == unsat


def test_a_divisor_is_simplified_once_however_deep_it_sits(monkeypatch):
    calls = []
    simplify = z3_definedness.simplify

    def counted(term, *args, **kwargs):
        calls.append(term)
        return simplify(term, *args, **kwargs)

    monkeypatch.setattr(z3_definedness, "simplify", counted)
    x = Real("x")
    term = x
    depth = 100
    for _ in range(depth):
        term = 1 / (term + 1)

    definitely_true(term > 0)

    assert len(calls) <= depth


def test_a_rewrite_that_fails_is_a_compile_error_not_an_exception(monkeypatch):
    def too_deep(formula):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(dsl_compiler, "definitely_true", too_deep)

    result = Z3Compiler().compile(["GT", "x", 0])

    assert isinstance(result, CompileResult)
    assert not result.success
    assert result.error == "Z3 compilation error: the formula could not be rewritten (RecursionError)"


# ---------- Boolean structure ----------

def _check(condition, *facts):
    """Z3's answer for ``condition`` under ``facts``: sat, unsat or unknown.
    The tests compare it with sat or unsat, so unknown fails both."""
    solver = Solver()
    solver.add(*facts, condition)
    return solver.check()


@pytest.mark.parametrize(
    "formula",
    [
        "If(x > 0, 1 / x > 0, 1 / x < 0)",
        "Not(If(x > 0, 1 / x > 0, 1 / x < 0))",
        "(1 / x > 0) == (x > 0)",
        "Not((1 / x > 0) == (x > 0))",
        "(1 / x > 0) != (x < 0)",
        "Not((1 / x > 0) != (x < 0))",
    ],
)
def test_a_boolean_if_or_comparison_with_a_side_that_has_no_value_has_none(verifier, formula):
    # At x = 0 the branch If takes, and one side of each comparison, has no
    # value, so neither the formula nor its Not holds.
    result = verifier.verify_logic({"x": "Real"}, ["x == 0", formula])

    assert result.status.value != "VERIFIED"
    assert result.developer_fields.get("deterministic_verdict") == "UNSAT"


@pytest.mark.parametrize(
    ("premises", "conclusion"),
    [
        # At x = 0 the condition picks the branch that has a value.
        (["x >= 0"], "If(x == 0, True, 1 / x > 0)"),
        (["x != 0"], "(1 / x > 0) == (x > 0)"),
        (["x != 0"], "(1 / x > 0) != (x < 0)"),
    ],
)
def test_a_boolean_if_or_comparison_whose_sides_have_values_is_proved(verifier, premises, conclusion):
    result = verifier.prove_theorem({"x": "Real"}, premises, conclusion)

    assert result.status.value == "VERIFIED", result.developer_fields


@pytest.mark.parametrize("connective", [Xor, Distinct])
def test_xor_and_distinct_have_no_value_where_a_side_has_none(connective):
    x = Real("x")
    true, false = z3_definedness.truth_values(connective(1 / x > 0, x < 0))

    assert _check(true, x == 0) == unsat
    assert _check(false, x == 0) == unsat
    assert _check(true, x == 2) == sat
    assert _check(false, x == 2) == unsat


def test_exists_is_true_where_a_witness_has_a_value(verifier):
    variables = {"x": "Real", "y": "Real"}

    proved = verifier.prove_theorem(variables, ["x == 2"], "Exists([y], 1 / y == x)")
    no_witness = verifier.verify_logic(variables, ["x == 0", "Exists([y], 1 / y == x)"])
    # No y gives 1 / y the value 0, but at y = 0 the body has no value, so
    # Exists is not false there either and its Not is not proved.
    not_proved = verifier.prove_theorem(variables, ["x == 0"], "Not(Exists([y], 1 / y == x))")

    assert proved.status.value == "VERIFIED", proved.developer_fields
    assert no_witness.developer_fields.get("deterministic_verdict") == "UNSAT"
    assert not_proved.status.value != "VERIFIED"
    assert not_proved.developer_fields.get("deterministic_verdict") == "counterexample_found"


def test_a_boolean_argument_of_a_function_must_have_a_value():
    x = Real("x")
    f = Function("f", BoolSort(), IntSort())
    true, false = z3_definedness.truth_values(f(1 / x > 0) == 1)

    assert _check(true, x == 0) == unsat
    assert _check(false, x == 0) == unsat
    assert _check(true, x == 1) == sat


def test_a_division_inside_an_array_lambda_is_refused():
    # A lambda is a quantifier to Z3; read as one it would be an Exists.
    x, y = Real("x"), Real("y")
    reciprocal = Lambda([y], 1 / y)
    formula = Select(reciprocal, x) == 1

    with pytest.raises(ValueError, match="array lambda"):
        definitely_true(formula)
    with pytest.raises(ValueError, match="nested quantifier term"):
        z3_definedness.defined(reciprocal)


def test_a_boolean_objective_is_refused(verifier):
    result = verifier.verify_optimization({"x": "Real"}, ["x >= -1", "x <= 1"], "1 / x > 5", True)

    assert result.status.value == "BLOCKED"
    assert result.developer_fields.get("deterministic_verdict") is None


# ---------- DSL programs and proofs ----------

def test_a_list_of_dsl_statements_is_read_through_the_rewrite():
    program = [["VAR", "x", "Real"], ["EQ", "x", 0], ["EQ", ["DIV", 1, "x"], 5]]

    result = Z3Compiler().compile(program)

    assert result.success, result.error
    assert str(result.variables["x"].sort()) == "Real"
    solver = Solver()
    solver.add(result.compiled)
    assert solver.check() == unsat


def test_a_list_of_dsl_statements_with_one_constraint_or_none():
    one = Z3Compiler().compile([["VAR", "x", "Real"], ["GT", "x", 0]])
    declarations_only = Z3Compiler().compile([["VAR", "x", "Real"], ["VAR", "y", "Int"]])

    assert one.success
    assert str(one.compiled) == "x > 0"
    assert declarations_only.success
    assert declarations_only.compiled is None
    assert set(declarations_only.variables) == {"x", "y"}


@pytest.mark.parametrize(
    ("premises", "claim", "status"),
    [
        # A comparison of two numbers compiles to a Python bool.
        ("(GT x 0)", "(EQ 1 1)", "VALID"),
        ("", "(EQ 1 2)", "INVALID"),
    ],
)
def test_a_claim_about_two_numbers_is_decided(dsl, premises, claim, status):
    result = dsl.prove_from_dsl(premises, claim, [{"name": "x", "type": "Int"}])

    assert result.status == status, result


def test_a_premise_that_only_declares_is_blocked(dsl):
    result = dsl.prove_from_dsl("(VAR y Real)", "(GT x 0)", [{"name": "x", "type": "Int"}])

    assert result.status == "BLOCKED"
    assert result.constraint_id == "dsl_logic_verifier.no_constraint"
    assert result.dsl_code == "(IMPLIES (VAR y Real) (GT x 0))"


def test_a_premise_that_does_not_parse_is_an_error(dsl):
    result = dsl.prove_from_dsl("(EQ x", "(GT x 0)", [{"name": "x", "type": "Int"}])

    assert result.status == "ERROR"
    assert result.error.startswith("Parse error")


def test_a_z3_failure_in_a_refutation_is_logged_and_an_error(caplog):
    # Z3 refuses a timeout of None ("invalid parameter value"): a setting
    # left unset fails the proof with a logged ERROR, never a verdict.
    verifier = DSLLogicVerifier(timeout_ms=None)

    with caplog.at_level("WARNING", logger="qwed_new.core.dsl_logic_verifier"):
        result = verifier.prove_from_dsl("(GT x 0)", "(GT x -1)", [{"name": "x", "type": "Int"}])

    assert result.status == "ERROR"
    assert result.error == "Z3 solver error (Z3Exception)"
    assert result.dsl_code == "(IMPLIES (GT x 0) (GT x -1))"
    assert "Z3 failed on a refutation" in caplog.text


def _cube(name):
    return f"(MULT {name} (MULT {name} {name}))"


def test_an_unknown_refutation_is_unknown_not_valid():
    # x^3 + y^3 = z^3 has no solution in positive integers, which Z3 can
    # neither show nor refute: its search runs until the timeout. With no
    # premises, nothing after the refutation can answer for it.
    claim = (
        f"(OR (LTE x 0) (OR (LTE y 0) (OR (LTE z 0) "
        f"(NEQ (PLUS {_cube('x')} {_cube('y')}) {_cube('z')}))))"
    )
    variables = [{"name": name, "type": "Int"} for name in "xyz"]

    result = DSLLogicVerifier(timeout_ms=50).prove_from_dsl("", claim, variables)

    assert result.status == "UNKNOWN"
    assert result.error == "Solver returned unknown (possibly timeout)"
    assert result.dsl_code == claim
