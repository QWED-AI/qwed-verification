"""
Undefined terms in logic formulas: a claim about one is never true (#692).

Z3 makes every operation total. ``x / 0`` and ``x % 0`` take some unknown
value, and a power at a point mathematics leaves undefined (a zero base with an
exponent that is not positive, a negative base with an exponent that is not an
integer) takes a value each Z3 version chooses: z3-solver 5.3 gives ``0 ** -1``
the value 0, 5.4 gives ``(-4) ** 0.5`` the value 0. A constraint with such a
term could then be satisfied, and a theorem about it proved, although the term
has no value at all.

``definitely_true`` rewrites a Boolean formula into the condition under which
it is true with every term in it defined. It follows Kleene's three-valued
logic: a comparison with an undefined term is neither true nor false, ``Not``
swaps true and false, ``And`` is false when one side is false, ``Or`` is true
when one side is true, an ``If`` follows the branch its condition picks, and a
quantifier ranges over the values for which its body is true or false. A
guarded term such as ``Implies(x != 0, 1 / x > 0)`` or
``If(x > 0, 1 / x, 0) == 1`` stays defined wherever its guard holds.

Verifiers assert the rewritten formula, so a satisfying model has every term
defined, and a proof refutes "the claim is not definitely true", so a claim
about an undefined term is never proved, written with ``Not`` or without. A
formula with no division, remainder or power that can be undefined is returned
unchanged.
"""
from fractions import Fraction
from typing import Any, Dict, Optional, Tuple

from z3 import (
    And,
    BoolVal,
    Const,
    Exists,
    ForAll,
    If,
    IsInt,
    Not,
    Or,
    Z3_OP_DIV,
    Z3_OP_IDIV,
    Z3_OP_ITE,
    Z3_OP_MOD,
    Z3_OP_POWER,
    Z3_OP_REM,
    Z3_OP_TO_REAL,
    Z3_OP_XOR,
    is_and,
    is_app,
    is_app_of,
    is_bool,
    is_distinct,
    is_eq,
    is_expr,
    is_implies,
    is_int_value,
    is_not,
    is_or,
    is_quantifier,
    is_rational_value,
    is_true,
    substitute_vars,
)

_DIVISIONS = (Z3_OP_DIV, Z3_OP_IDIV, Z3_OP_MOD, Z3_OP_REM)


def _all(conditions: list, ctx: Any) -> Any:
    """And of ``conditions`` without the ones that are plainly true."""
    kept = [c for c in conditions if not is_true(c)]
    if not kept:
        return BoolVal(True, ctx)
    return kept[0] if len(kept) == 1 else And(kept)


def _numeral(term: Any) -> Optional[Fraction]:
    """The exact value of a numeral, also under ToReal, else None."""
    if is_app_of(term, Z3_OP_TO_REAL):
        term = term.arg(0)
    if is_int_value(term):
        return Fraction(term.as_long())
    if is_rational_value(term):
        return Fraction(term.numerator_as_long(), term.denominator_as_long())
    return None


def _power_defined(base: Any, exponent: Any) -> Any:
    """Where ``base ** exponent`` has a real value."""
    power = _numeral(exponent)
    if power is not None:
        whole_or_odd_root = power.denominator % 2 == 1
        if whole_or_odd_root:
            return BoolVal(True, base.ctx) if power > 0 else base != 0
        return base >= 0 if power > 0 else base > 0
    value = _numeral(base)
    if value is not None and value > 0:
        return BoolVal(True, exponent.ctx)
    if exponent.is_int():
        return Or(base != 0, exponent > 0)
    return Or(base > 0, And(base == 0, exponent > 0), And(base < 0, IsInt(exponent)))


def _local_condition(term: Any) -> Optional[Any]:
    """The condition under which this operation itself is defined, or None
    for an operation that is always defined."""
    if any(is_app_of(term, op) for op in _DIVISIONS):
        divisor = term.arg(1)
        value = _numeral(divisor)
        if value is not None and value != 0:
            return None
        return divisor != 0
    if is_app_of(term, Z3_OP_POWER):
        condition = _power_defined(term.arg(0), term.arg(1))
        return None if is_true(condition) else condition
    return None


class _Rewriter:
    def __init__(self) -> None:
        self._partial: Dict[int, bool] = {}
        self._kept: list = []

    def _key(self, expr: Any) -> int:
        self._kept.append(expr)
        return expr.get_id()

    def has_partial(self, expr: Any) -> bool:
        key = self._key(expr)
        if key in self._partial:
            return self._partial[key]
        if is_quantifier(expr):
            found = self.has_partial(expr.body())
        elif is_app(expr):
            found = _local_condition(expr) is not None or any(
                self.has_partial(expr.arg(i)) for i in range(expr.num_args())
            )
        else:
            found = False
        self._partial[key] = found
        return found

    # -- Boolean structure -------------------------------------------------

    def truth(self, formula: Any) -> Tuple[Any, Any]:
        """(definitely true, definitely false) for a Boolean formula."""
        if not self.has_partial(formula):
            return formula, Not(formula)
        if is_quantifier(formula):
            return self._quantifier(formula)
        if is_not(formula):
            true, false = self.truth(formula.arg(0))
            return false, true
        if is_and(formula):
            parts = [self.truth(formula.arg(i)) for i in range(formula.num_args())]
            return And([t for t, _ in parts]), Or([f for _, f in parts])
        if is_or(formula):
            parts = [self.truth(formula.arg(i)) for i in range(formula.num_args())]
            return Or([t for t, _ in parts]), And([f for _, f in parts])
        if is_implies(formula):
            a_true, a_false = self.truth(formula.arg(0))
            b_true, b_false = self.truth(formula.arg(1))
            return Or(a_false, b_true), And(a_true, b_false)
        if is_app_of(formula, Z3_OP_ITE):
            c_true, c_false = self.truth(formula.arg(0))
            a_true, a_false = self.truth(formula.arg(1))
            b_true, b_false = self.truth(formula.arg(2))
            return (
                Or(And(c_true, a_true), And(c_false, b_true)),
                Or(And(c_true, a_false), And(c_false, b_false)),
            )
        if self._boolean_pair(formula) and (is_eq(formula) or is_distinct(formula) or is_app_of(formula, Z3_OP_XOR)):
            a_true, a_false = self.truth(formula.arg(0))
            b_true, b_false = self.truth(formula.arg(1))
            same = Or(And(a_true, b_true), And(a_false, b_false))
            different = Or(And(a_true, b_false), And(a_false, b_true))
            return (same, different) if is_eq(formula) else (different, same)
        return self._atom(formula)

    @staticmethod
    def _boolean_pair(formula: Any) -> bool:
        return formula.num_args() == 2 and is_bool(formula.arg(0)) and is_bool(formula.arg(1))

    def _quantifier(self, formula: Any) -> Tuple[Any, Any]:
        if formula.is_lambda():
            raise ValueError("a division or power inside an array lambda is not supported")
        count = formula.num_vars()
        bound = [Const(formula.var_name(i), formula.var_sort(i)) for i in range(count)]
        body = substitute_vars(formula.body(), *reversed(bound))
        true, false = self.truth(body)
        if formula.is_forall():
            return ForAll(bound, true), Exists(bound, false)
        return Exists(bound, true), ForAll(bound, false)

    def _atom(self, formula: Any) -> Tuple[Any, Any]:
        defined = self.defined(formula)
        value = self.term(formula)
        if is_true(defined):
            return value, Not(value)
        return And(defined, value), And(defined, Not(value))

    # -- Terms ---------------------------------------------------------------

    def defined(self, term: Any) -> Any:
        """Where every operation in ``term`` is defined."""
        if not self.has_partial(term):
            return BoolVal(True, term.ctx)
        if is_quantifier(term):
            raise ValueError("a division or power inside a nested quantifier term is not supported")
        if is_app_of(term, Z3_OP_ITE) and not is_bool(term):
            c_true, c_false = self.truth(term.arg(0))
            return Or(And(c_true, self.defined(term.arg(1))), And(c_false, self.defined(term.arg(2))))
        conditions = []
        for i in range(term.num_args()):
            arg = term.arg(i)
            if is_bool(arg):
                arg_true, arg_false = self.truth(arg)
                conditions.append(Or(arg_true, arg_false))
            else:
                conditions.append(self.defined(arg))
        local = _local_condition(term)
        if local is not None:
            conditions.append(local)
        return _all(conditions, term.ctx)

    def term(self, term: Any) -> Any:
        """``term`` with each Boolean condition inside it read as definitely
        true, which is its value wherever ``defined(term)`` holds."""
        if not self.has_partial(term) or not is_app(term) or term.num_args() == 0:
            return term
        args = []
        for i in range(term.num_args()):
            arg = term.arg(i)
            args.append(self.truth(arg)[0] if is_bool(arg) else self.term(arg))
        if is_app_of(term, Z3_OP_ITE):
            return If(args[0], args[1], args[2])
        return term.decl()(*args)


def truth_values(formula: Any) -> Tuple[Any, Any]:
    """(definitely true, definitely false) for a Z3 Boolean formula; where
    neither holds, a term in it is undefined."""
    return _Rewriter().truth(formula)


def definitely_true(formula: Any) -> Any:
    """The condition under which ``formula`` is true with every term defined;
    ``formula`` itself when nothing in it can be undefined. Anything that is
    not a Z3 Boolean is returned as it is."""
    if not (is_expr(formula) and is_bool(formula)):
        return formula
    rewriter = _Rewriter()
    if not rewriter.has_partial(formula):
        return formula
    return rewriter.truth(formula)[0]


def defined(term: Any) -> Any:
    """Where every operation in the Z3 term ``term`` is defined (True for a
    term with no division, remainder or power that can be undefined)."""
    return _Rewriter().defined(term)
