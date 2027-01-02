"""Regression tests for GHSA-f779-mxc5-p58f: a function passed as a value in
the model's SymPy expression.

The allow-list let a string through as a direct argument of Symbol, symbols,
Rational or Integer, keyword values included, and let an allowed function be
a keyword value. ``sympy.symbols(name, cls=f)`` calls ``f(name)``, so
``sympy.symbols("<code>", cls=sympy.simplify)`` sent the string to
simplify() -> sympify() -> eval(), and the code ran in the maths worker
(the sink of GHSA-xmm6-8r3x-j567 and GHSA-4v5r-g7f4-vvgc).

Now a function may only be called, never passed; a string may only be a
positional argument of those four constructors; and their keyword values
must be True or False.
"""

import pytest
import sympy

from qwed_new.core import model_expression
from qwed_new.core.model_expression import (
    _ALLOWED_SYMPY_FUNCS,
    _SYMPY_CONSTANTS,
    DisallowedExpressionError,
    _is_safe_sympy_expr,
    _safe_eval_sympy_expr,
    check_math_expression,
)

NAMESPACE = {"sympy": sympy, "x": sympy.Symbol("x")}
FUNCTIONS = sorted(_ALLOWED_SYMPY_FUNCS - _SYMPY_CONSTANTS)
# Writes the file "marker" in the working directory when evaluated. symbols()
# splits names on commas and spaces, so the comma is escaped and there are no
# spaces.
PAYLOAD = "open('marker'\\\\,'w').write('MARKER')"


def _refused(expression):
    assert _is_safe_sympy_expr(expression) is False, expression
    with pytest.raises(DisallowedExpressionError):
        _safe_eval_sympy_expr(expression, NAMESPACE)


@pytest.mark.parametrize("expression", [
    f'sympy.symbols("{PAYLOAD}", cls=sympy.simplify)',
    f'sympy.symbols("{PAYLOAD}", cls=sympy.expand)',
    f'sympy.symbols("{PAYLOAD}", cls=sympy.solve)',
    f'sympy.Symbol("{PAYLOAD}", cls=sympy.simplify)',
    f'sympy.symbols( "{PAYLOAD}" ,\tcls = sympy.simplify )',
    f'sympy.symbols(\n"{PAYLOAD}",\ncls=sympy.simplify\n)',
    # Python reads a fullwidth letter in a name as the plain one (NFKC).
    f'sympy.symbols("{PAYLOAD}", cls=sympy.\uff53implify)',
])
def test_the_reported_expression_and_its_variants_run_no_code(expression, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert check_math_expression("4", expression) == {"error": "the expression is not allowed"}
    assert not (tmp_path / "marker").exists()


@pytest.mark.parametrize("function", FUNCTIONS)
def test_no_allowed_function_can_be_given_to_symbols_as_cls(function):
    _refused(f'sympy.symbols("y", cls=sympy.{function})')


@pytest.mark.parametrize("function", FUNCTIONS)
def test_no_allowed_function_can_be_passed_as_an_argument(function):
    _refused(f"sympy.simplify(sympy.{function})")
    _refused(f"sympy.simplify(x, measure=sympy.{function})")
    _refused(f"sympy.integrate(x, (x, 0, sympy.{function}))")
    _refused(f"sympy.simplify([sympy.{function}])")


@pytest.mark.parametrize("expression", [
    # The module and the two builtins are not values either.
    'sympy.symbols("y", cls=sympy)',
    "sympy.simplify(sympy)",
    'sympy.symbols("y", cls=int)',
    'sympy.symbols("y", cls=abs)',
    "sympy.simplify(abs)",
    "int",
    "sympy.simplify",
    "sympy.simplify + 1",
    "-sympy.simplify",
    # A function in a container given by keyword.
    'sympy.symbols("y", cls=(sympy.simplify,))',
    'sympy.symbols("y", cls=[sympy.simplify])',
    # Positionally: symbols takes names only, but it is refused before it runs.
    'sympy.symbols("y", sympy.simplify)',
])
def test_the_module_and_builtins_as_values_are_refused(expression):
    _refused(expression)


@pytest.mark.parametrize("expression", [
    # A keyword value of a safe-string constructor is True or False, no more.
    'sympy.Symbol("y", real="1")',
    'sympy.symbols("y", seq="1")',
    'sympy.Symbol("y", real=1)',
    'sympy.Symbol("y", real=None)',
    'sympy.Symbol("y", real=x)',
    'sympy.Symbol("y", real=sympy.pi)',
    'sympy.Symbol("y", real=(True,))',
    'sympy.Rational(1, 3, gcd=1)',
    'sympy.Integer("5", base=sympy.simplify)',
])
def test_a_safe_string_constructor_takes_only_true_or_false_by_keyword(expression):
    _refused(expression)


@pytest.mark.parametrize("expression, expected", [
    ('sympy.symbols("a b", real=True)', sympy.symbols("a b", real=True)),
    ('sympy.Symbol("k", integer=True, positive=True)', sympy.Symbol("k", integer=True, positive=True)),
    ('sympy.symbols("a,b", seq=False, commutative=True)', sympy.symbols("a,b")),
    ('sympy.Symbol("")', sympy.Symbol("")),
    ('sympy.Rational("1/3")', sympy.Rational(1, 3)),
    ('sympy.Rational("1", "3")', sympy.Rational(1, 3)),
    ('sympy.Integer("5")', sympy.Integer(5)),
    ("sympy.pi * 2", 2 * sympy.pi),
    ("sympy.integrate(sympy.sin(x), (x, 0, sympy.pi))", sympy.Integer(2)),
    ("sympy.limit(1/x, x, sympy.oo)", sympy.Integer(0)),
    ("sympy.exp(1) - sympy.E", sympy.Integer(0)),
    ('sympy.Symbol("y")**2 - sympy.Symbol("y")**2', sympy.Integer(0)),
    ("abs(-3) + int(2.5)", sympy.Integer(5)),
    ("sympy.\uff53implify(2 + 2)", sympy.Integer(4)),
])
def test_expressions_that_call_functions_still_evaluate(expression, expected):
    assert _is_safe_sympy_expr(expression) is True, expression
    assert _safe_eval_sympy_expr(expression, NAMESPACE) == expected


@pytest.mark.parametrize("expression", [
    'sympy.symbols("y", cls=sympy.simplify)',
    "sympy.simplify(x, measure=sympy.simplify)",
    "sympy.integrate(x, (x, 0, sympy.simplify))",
    'sympy.symbols("y", cls=int)',
])
def test_the_evaluator_refuses_a_function_value_in_a_tree_the_allow_list_did_not_see(expression):
    tree = model_expression.ast.parse(expression, mode="eval")
    with pytest.raises(DisallowedExpressionError, match="A function is passed as a value"):
        model_expression._evaluate_sympy_ast(tree, {**NAMESPACE, "int": int})


def test_qwedlocal_verify_math_refuses_the_reported_expression(monkeypatch):
    from qwed_sdk import QWEDLocal

    monkeypatch.setenv("QWED_QUIET", "1")
    local = QWEDLocal(base_url="http://localhost:11434/v1", model="m", cache=False, engine_timeout=60)
    # Harmless text: simplify() evaluates "2+2" where the code would run.
    replies = iter(["4", 'sympy.symbols("2+2", cls=sympy.simplify)'])
    local._call_llm = lambda prompt, system=None: next(replies)
    result = local.verify_math("What is 2 + 2?")
    assert (result.verified, result.value) == (False, None)
    assert result.error == "SymPy verification failed: the expression is not allowed"