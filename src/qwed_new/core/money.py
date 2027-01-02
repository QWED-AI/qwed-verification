"""
Financial Precision Module.

This module provides enterprise-grade financial calculations using
Python's Decimal for exact arithmetic (no floating point errors).

QWED uses this for invoice verification where 0.1 + 0.2 MUST equal 0.3.
"""

from decimal import (
    Context,
    Decimal,
    DecimalException,
    DivisionByZero,
    Inexact,
    InvalidOperation,
    Overflow,
    ROUND_HALF_EVEN,
    ROUND_HALF_UP,
    localcontext,
)
from typing import Optional, Union

from qwed_new.core.currency_minor_units import _minor_unit_problem, minor_units

_INVOICE_DECIMAL_PRECISION = 400
_INVOICE_EXPONENT_BOUND = 999999
_ROUND_MAX_PRECISION = _INVOICE_DECIMAL_PRECISION


def _invoice_context() -> Context:
    """Isolated Decimal context with Inexact trapped so sums never round silently."""
    return Context(
        prec=_INVOICE_DECIMAL_PRECISION,
        rounding=ROUND_HALF_EVEN,
        Emin=-_INVOICE_EXPONENT_BOUND,
        Emax=_INVOICE_EXPONENT_BOUND,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow, Inexact],
    )


def _minor_unit_quantum(units: int) -> Decimal:
    """Build 10**-units without depending on the ambient Decimal context."""
    return Decimal((0, (1,), -units))


def _normalize_precision(precision: object) -> Decimal:
    """Validate and convert an explicit rounding precision to a finite Decimal."""
    if isinstance(precision, bool) or not isinstance(precision, (Decimal, int)):
        raise TypeError(
            "Rounding precision must be a Decimal, int, or None, "
            f"got {type(precision).__name__}"
        )
    if isinstance(precision, int):
        precision = Decimal(precision)
    if not precision.is_finite():
        raise ValueError(f"Rounding precision must be finite, got {precision!r}")
    return precision


def _quantize_half_up(amount: Decimal, precision: Decimal) -> Decimal:
    """Quantize a finite Decimal with ROUND_HALF_UP using bounded context range."""
    if not amount.is_finite():
        raise ValueError(f"Money amount must be finite, got {amount!r}")
    if not precision.is_finite():
        raise ValueError(f"Rounding precision must be finite, got {precision!r}")
    _, _, p_exp = precision.as_tuple()
    if amount.is_zero():
        needed_prec = 1
        needed_bound = abs(p_exp) + 2
    else:
        adjusted = amount.adjusted()
        needed_prec = max(1, adjusted - p_exp + 2)
        needed_bound = max(abs(p_exp), abs(adjusted)) + 2
    if needed_prec > _ROUND_MAX_PRECISION:
        raise ValueError(
            f"Cannot round amount: requires more than {_ROUND_MAX_PRECISION} significant digits"
        )
    if needed_bound > _INVOICE_EXPONENT_BOUND:
        raise ValueError(
            f"Cannot round amount: exponent magnitude exceeds {_INVOICE_EXPONENT_BOUND}"
        )
    ctx = Context(
        prec=needed_prec,
        rounding=ROUND_HALF_UP,
        Emin=-_INVOICE_EXPONENT_BOUND,
        Emax=_INVOICE_EXPONENT_BOUND,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )
    with localcontext(ctx):
        return amount.quantize(precision, rounding=ROUND_HALF_UP)


class UnitMismatchError(Exception):
    """
    Raised when attempting to combine amounts with different currencies.
    
    Example:
        >>> Money("100", "USD") + Money("50", "EUR")
        UnitMismatchError: Cannot add USD + EUR without conversion rate
    """
    pass


class Money:
    """
    Enterprise-grade monetary value with currency tracking.
    
    Uses Decimal internally to prevent floating-point precision errors
    that are common in finance (e.g., 0.1 + 0.2 != 0.3 in float).
    
    Attributes:
        amount: The monetary value as Decimal
        currency: ISO 4217 currency code (e.g., "INR", "USD", "EUR")
    
    Example:
        >>> price = Money("100.50", "INR")
        >>> tax = Money("18.09", "INR")
        >>> total = price + tax
        >>> print(total)  # Money(118.59, INR)
    """
    
    # Kept for compatibility; round() uses the currency's minor unit by default.
    DEFAULT_PRECISION = Decimal("0.01")
    
    def __init__(self, amount: Union[str, int, float, Decimal], currency: str = "INR"):
        """
        Initialize a Money object.
        
        Args:
            amount: The monetary value. String recommended for precision.
            currency: ISO 4217 currency code (default: INR)
        
        Raises:
            InvalidOperation: If amount cannot be converted to Decimal
            ValueError: If amount is not finite (NaN or Infinity)
        """
        if isinstance(amount, float):
            # Convert float to string first to avoid precision loss
            amount = str(amount)
        
        self.amount = Decimal(str(amount))
        if not self.amount.is_finite():
            raise ValueError(f"Money amount must be finite, got {amount!r}")
        self.currency = currency.upper()
    
    def __add__(self, other: "Money") -> "Money":
        """Add two Money objects (must have same currency)."""
        self._validate_currency(other)
        return Money(
            str(self.amount + other.amount),
            self.currency
        )
    
    def __sub__(self, other: "Money") -> "Money":
        """Subtract two Money objects (must have same currency)."""
        self._validate_currency(other)
        return Money(
            str(self.amount - other.amount),
            self.currency
        )
    
    def __mul__(self, multiplier: Union[int, float, Decimal]) -> "Money":
        """Multiply Money by a scalar (e.g., quantity)."""
        result = self.amount * Decimal(str(multiplier))
        return Money(str(result), self.currency)
    
    def __truediv__(self, divisor: Union[int, float, Decimal]) -> "Money":
        """Divide Money by a scalar."""
        if divisor == 0:
            raise ZeroDivisionError("Cannot divide money by zero")
        result = self.amount / Decimal(str(divisor))
        return Money(str(result), self.currency)
    
    def __eq__(self, other: "Money") -> bool:
        """Check equality (amount and currency must match)."""
        if not isinstance(other, Money):
            return False
        return self.amount == other.amount and self.currency == other.currency
    
    def __lt__(self, other: "Money") -> bool:
        """Less than comparison."""
        self._validate_currency(other)
        return self.amount < other.amount
    
    def __le__(self, other: "Money") -> bool:
        """Less than or equal comparison."""
        self._validate_currency(other)
        return self.amount <= other.amount
    
    def __gt__(self, other: "Money") -> bool:
        """Greater than comparison."""
        self._validate_currency(other)
        return self.amount > other.amount
    
    def __ge__(self, other: "Money") -> bool:
        """Greater than or equal comparison."""
        self._validate_currency(other)
        return self.amount >= other.amount
    
    def __repr__(self) -> str:
        """String representation."""
        return f"Money({self.amount}, {self.currency})"
    
    def __str__(self) -> str:
        """Human-readable string."""
        currency = self.currency
        units = minor_units(currency)
        if (
            units is None
            or not isinstance(self.amount, Decimal)
            or not self.amount.is_finite()
        ):
            return f"{currency} {self.amount}"
        try:
            rounded = _quantize_half_up(self.amount, _minor_unit_quantum(units))
        except ValueError:
            return f"{currency} {self.amount}"
        return f"{currency} {rounded:.{units}f}"
    
    def _validate_currency(self, other: "Money") -> None:
        """Ensure both Money objects have the same currency."""
        if self.currency != other.currency:
            raise UnitMismatchError(
                f"Cannot combine {self.currency} with {other.currency}. "
                f"Use convert() to change currency first."
            )
    
    def round(self, precision: Optional[Union[Decimal, int]] = None) -> "Money":
        """
        Round the amount to specified precision.

        Args:
            precision: Decimal or non-bool int precision. When omitted (``None``),
                uses the currency's minor unit from
                ``qwed_new.core.currency_minor_units``.

        Returns:
            New Money object with rounded amount

        Raises:
            TypeError: If ``precision`` is not ``None``, ``Decimal``, or a
                non-bool ``int``.
            ValueError: If ``precision`` is ``None`` and the currency has no
                listed minor unit, if the amount or precision is not finite, or
                if rounding exceeds the configured precision or exponent bounds.
        """
        currency = self.currency
        if precision is None:
            units = minor_units(currency)
            if units is None:
                raise ValueError(
                    f"Unknown currency minor unit for {currency!r}: "
                    "pass an explicit precision to round()"
                )
            precision = _minor_unit_quantum(units)
        else:
            precision = _normalize_precision(precision)
        rounded = _quantize_half_up(self.amount, precision)
        return Money(str(rounded), currency)
    
    def to_float(self) -> float:
        """
        Convert to float (LOSSY - use only for display).
        
        Warning: This loses precision. Use only for UI display,
        never for calculations.
        """
        return float(self.amount)
    
    def to_dict(self) -> dict:
        """Serialize to dictionary (for JSON)."""
        return {
            "amount": str(self.amount),
            "currency": self.currency
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "Money":
        """Deserialize from dictionary."""
        return cls(data["amount"], data["currency"])


# Utility function for invoice verification
def verify_invoice_total(
    subtotal: Money,
    tax: Money,
    claimed_total: Money,
    tolerance: Optional[Decimal] = None,
) -> tuple[bool, str]:
    """
    Verify that an invoice total is mathematically correct.

    By default, the comparison is exact (no tolerance) and ``subtotal``,
    ``tax``, and ``claimed_total`` must use a currency with a known minor unit
    and no finer precision than that currency allows.

    Args:
        subtotal: The pre-tax amount
        tax: The tax amount
        claimed_total: The total claimed on the invoice
        tolerance: Optional explicit non-negative Decimal tolerance. When
            omitted (``None``), exact equality is required.

    Returns:
        Tuple of (is_valid, message)

    Example:
        >>> subtotal = Money("1000.00", "INR")
        >>> tax = Money("180.00", "INR")
        >>> total = Money("1180.00", "INR")
        >>> verify_invoice_total(subtotal, tax, total)
        (True, "Invoice total is correct")
    """
    try:
        if tolerance is not None and (
            not isinstance(tolerance, Decimal) or not tolerance.is_finite() or tolerance < 0
        ):
            return False, f"Invalid tolerance: {tolerance!r} must be a finite, non-negative Decimal"
        # Each value is read once, so the value checked is the value compared.
        sub, sub_currency = subtotal.amount, subtotal.currency
        tx, tax_currency = tax.amount, tax.currency
        claimed, currency = claimed_total.amount, claimed_total.currency
        for other in (tax_currency, currency):
            if other != sub_currency:
                raise UnitMismatchError(
                    f"Cannot combine {sub_currency} with {other}. "
                    f"Use convert() to change currency first."
                )

        units = minor_units(currency)
        if units is None:
            return False, (
                f"Unknown currency minor unit for {currency!r}: "
                "cannot verify invoice total"
            )
        for label, amount in (("subtotal", sub), ("tax", tx), ("claimed_total", claimed)):
            problem = _minor_unit_problem(amount, units)
            if problem is not None:
                return False, (
                    f"{label} amount {amount} is finer than the minor unit of "
                    f"{currency} ({problem}; at most {units} decimal places)"
                )

        with localcontext(_invoice_context()):
            calculated = sub + tx
            diff = abs(calculated - claimed)
        if diff == 0:
            return True, "Invoice total is correct"
        if tolerance is not None and diff <= tolerance:
            return True, (
                f"Invoice total is within explicit tolerance {tolerance} "
                f"(difference: {diff})"
            )
        # The amounts as given: Money's str() shows two places, which hides a
        # difference in a currency with three (KWD 108.251).
        return False, (
            f"Math error detected: {currency} {sub} + {currency} {tx} = {currency} {calculated}, "
            f"but invoice claims {currency} {claimed}. Difference: {diff}"
        )
    except UnitMismatchError as e:
        return False, f"Currency mismatch: {str(e)}"
    except Inexact:
        # The bound keeps an amount like 1E+999999 from costing a million digits.
        return False, (
            f"Cannot verify invoice total: the sum needs more than "
            f"{_INVOICE_DECIMAL_PRECISION} significant digits"
        )
    except (DecimalException, ValueError, TypeError, AttributeError) as e:
        return False, f"Invalid invoice input: {str(e)}"
