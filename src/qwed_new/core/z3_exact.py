"""
Exact arithmetic for numbers written in logic constraints (GHSA-w73j).

Python computes an operation whose operands are both plain numbers before Z3
sees it: ``1/3`` becomes the float 0.333..., ``0.1 + 0.2`` becomes
0.30000000000000004 and ``7/2`` becomes 3.5. The same operator on a Z3
variable stays exact (Real) or is integer division (Int), so one formula could
use two arithmetics and prove a false statement. These helpers keep every
number exact and every division under one rule.
"""
from fractions import Fraction
from typing import Any

from z3 import IntVal, RealVal, ToReal, is_arith

from qwed_new.core.decimal_literal import exact_decimal


def _is_number(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sort(value: Any) -> str:
    """"number" for a Python int, "int" or "real" for a Z3 arithmetic term."""
    if _is_number(value):
        return "number"
    if is_arith(value):
        return "int" if value.is_int() else "real"
    return "other"


def _real(value: Fraction) -> Any:
    return RealVal(f"{value.numerator}/{value.denominator}")


def exact_real(text: str) -> Any:
    """The decimal literal ``text`` as written (0.1 is 1/10), as a Z3 Real.
    ``text`` must be the literal's own text: a float's repr is already
    rounded (#636)."""
    return _real(exact_decimal(text))


def literal(value: Any) -> Any:
    """A number written in a formula: an int as it is, a decimal the parser
    read from its text (a Fraction) as that exact value, a float as the
    shortest decimal that reads back as it."""
    if isinstance(value, Fraction):
        return _real(value)
    return exact_real(repr(value)) if isinstance(value, float) else value


def reject_booleans(operator: str, *operands: Any) -> None:
    """A Python bool is an int to Python, so True / 3 was computed as the
    float 0.333... before Z3 saw it. The DSL compiler already refuses
    arithmetic on a Boolean; the evaluator's helpers do the same."""
    if any(isinstance(operand, bool) for operand in operands):
        raise ValueError(f"{operator} applies arithmetic to a Boolean value")


def reject_mixed_sorts(operator: str, left: Any, right: Any) -> None:
    """An Int term combined with a Real one is coerced by Z3 (ToReal), so
    integer and real division can meet in one formula. Refuse it."""
    if {_sort(left), _sort(right)} == {"int", "real"}:
        raise ValueError(f"{operator} mixes an Int term with a Real term; make both the same sort")


def rational(value: Fraction, int_context: bool, operator: str) -> Any:
    """``value`` as an int when whole, else as an exact Z3 Real. Next to Int
    variables an inexact result is refused: whether ``/`` meant integer or
    real division there is not known."""
    if value.denominator == 1:
        return value.numerator
    if int_context:
        raise ValueError(f"{operator} of two numbers is not whole next to Int variables; write the value exactly")
    return RealVal(f"{value.numerator}/{value.denominator}")


def divide(left: Any, right: Any, int_context: bool) -> Any:
    """``left / right`` with numbers divided exactly, not as Python floats."""
    reject_booleans("Division", left, right)
    if _is_number(left) and _is_number(right):
        if right == 0:
            raise ValueError("division by zero")
        return rational(Fraction(left, right), int_context, "Division")
    reject_mixed_sorts("Division", left, right)
    return left / right


def modulo(left: Any, right: Any) -> Any:
    """``left % right`` as Z3 computes it (the remainder is never negative),
    which Python's ``%`` does not for a negative divisor."""
    reject_booleans("Modulo", left, right)
    if _is_number(left) and _is_number(right):
        if right == 0:
            raise ValueError("modulo by zero")
        return left % abs(right)
    reject_mixed_sorts("Modulo", left, right)
    return left % right


def _real_operand(value: Any, ctx: Any) -> Any:
    """``value`` as a Real operand of a power: a whole number as a Real
    constant, an Int term through ToReal."""
    if _is_number(value):
        return RealVal(value, ctx)
    if is_arith(value) and value.is_int():
        return ToReal(value)
    return value


def power(base: Any, exponent: Any, int_context: bool) -> Any:
    """``base ** exponent``; a negative whole power of a number is exact.

    Zero to a power that is not positive has no value (#692), so ``0 ** 0``
    is refused like ``0 ** -1`` rather than folded to 1, as Python would.

    A power with a Z3 term is a Real term, whichever z3-solver is installed.
    Z3 5.3 gives a power of Int operands a Real sort, and that expression is
    kept as Z3 builds it. Z3 5.4 gives it an Int sort with integer
    exponentiation, where 2 ** -1 is 0 and (x ** 2) / 2 is integer division,
    so such a power is built again over Real operands."""
    reject_booleans("Power", base, exponent)
    if _is_number(base) and _is_number(exponent):
        if exponent > 0:
            return base ** exponent
        if base == 0:
            raise ValueError("zero to a power that is not positive has no value")
        return rational(Fraction(base) ** exponent, int_context, "Power")
    result = base ** exponent
    if is_arith(result) and result.is_int():
        result = _real_operand(base, result.ctx) ** _real_operand(exponent, result.ctx)
    return result


def integer_divide(left: Any, right: Any) -> Any:
    """DSL DIV: two integer literals divide as Z3 Ints, as an Int variable
    would, so (DIV 7 2) and (DIV x 2) with x = 7 agree."""
    reject_booleans("DIV", left, right)
    if _is_number(left) and _is_number(right):
        if right == 0:
            raise ValueError("division by zero")
        return IntVal(left) / IntVal(right)
    reject_mixed_sorts("DIV", left, right)
    return left / right
