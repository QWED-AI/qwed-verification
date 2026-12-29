"""Regression tests for exact currency-aware verify_invoice_total (#833)."""

from decimal import Context, Decimal, localcontext

import pytest

from qwed_new.core.money import Money, verify_invoice_total


@pytest.mark.parametrize(
    ("subtotal", "tax", "claimed_total", "currency"),
    [
        ("100.00", "8.25", "108.26", "USD"),
        ("100", "8", "108.01", "JPY"),
        ("10.000", "1.000", "11.009", "KWD"),
        (
            "1000000000000000000000000000.00",
            "0.01",
            "1000000000000000000000000000.00",
            "USD",
        ),
        ("0.001", "0.009", "0.01", "USD"),
        ("100.5", "7.5", "108", "JPY"),
    ],
    ids=[
        "usd-off-by-cent",
        "jpy-sub-unit",
        "kwd-off-by-9-fils",
        "usd-large-sum-not-rounded",
        "usd-sub-unit-inputs",
        "jpy-sub-unit-inputs",
    ],
)
def test_verify_invoice_total_rejects_inexact_or_sub_unit_default(
    subtotal: str, tax: str, claimed_total: str, currency: str
):
    ok, message = verify_invoice_total(
        Money(subtotal, currency),
        Money(tax, currency),
        Money(claimed_total, currency),
    )
    assert ok is False
    assert message


@pytest.mark.parametrize(
    ("subtotal", "tax", "claimed_total", "currency"),
    [
        ("0", "0", "0.00", "JPY"),
        ("0.00", "0.00", "0.0000", "USD"),
    ],
    ids=["jpy-zero-trailing-zeros", "usd-zero-trailing-zeros"],
)
def test_verify_invoice_total_accepts_zero_with_trailing_zeros(
    subtotal: str, tax: str, claimed_total: str, currency: str
):
    ok, message = verify_invoice_total(
        Money(subtotal, currency),
        Money(tax, currency),
        Money(claimed_total, currency),
    )
    assert ok is True
    assert message == "Invoice total is correct"


@pytest.mark.parametrize(
    ("subtotal", "tax", "claimed_total", "currency"),
    [
        ("0", "0", "0.00", "JPY"),
        ("0.00", "0.00", "0.0000", "USD"),
    ],
    ids=["jpy-zero-tolerance", "usd-zero-tolerance"],
)
def test_verify_invoice_total_accepts_zero_with_explicit_tolerance(
    subtotal: str, tax: str, claimed_total: str, currency: str
):
    ok, message = verify_invoice_total(
        Money(subtotal, currency),
        Money(tax, currency),
        Money(claimed_total, currency),
        tolerance=Decimal("0.05"),
    )
    assert ok is True
    assert message == "Invoice total is correct"


def test_verify_invoice_total_ignores_reduced_ambient_precision():
    with localcontext(Context(prec=4)):
        ok, message = verify_invoice_total(
            Money("100.00", "USD"),
            Money("8.21", "USD"),
            Money("108.21", "USD"),
        )
        assert ok is True
        assert message == "Invoice total is correct"

        ok, message = verify_invoice_total(
            Money("100.00", "USD"),
            Money("8.21", "USD"),
            Money("108.20", "USD"),
        )
        assert ok is False
        assert message


def test_verify_invoice_total_accepts_exact_match():
    ok, message = verify_invoice_total(
        Money("100.00", "USD"),
        Money("8.25", "USD"),
        Money("108.25", "USD"),
    )
    assert ok is True
    assert message == "Invoice total is correct"


def test_verify_invoice_total_accepts_exact_match_with_trailing_zeros():
    ok, message = verify_invoice_total(
        Money("100", "JPY"),
        Money("8", "JPY"),
        Money("108.00", "JPY"),
    )
    assert ok is True
    assert message == "Invoice total is correct"


def test_verify_invoice_total_rejects_unknown_currency():
    ok, message = verify_invoice_total(
        Money("100", "XAU"),
        Money("10", "XAU"),
        Money("110", "XAU"),
    )
    assert ok is False
    assert "minor unit" in message.lower()


def test_verify_invoice_total_rejects_currency_mismatch_on_claimed_total():
    ok, message = verify_invoice_total(
        Money("100.00", "USD"),
        Money("8.25", "USD"),
        Money("108.25", "EUR"),
    )
    assert ok is False
    assert "currency mismatch" in message.lower()


def test_verify_invoice_total_names_explicit_tolerance():
    ok, message = verify_invoice_total(
        Money("100.00", "USD"),
        Money("8.25", "USD"),
        Money("108.26", "USD"),
        tolerance=Decimal("0.05"),
    )
    assert ok is True
    assert "0.05" in message
    assert "0.01" in message
    assert message != "Invoice total is correct"


def test_the_math_error_names_the_amounts_as_given():
    ok, message = verify_invoice_total(
        Money("100.000", "KWD"),
        Money("8.250", "KWD"),
        Money("108.251", "KWD"),
    )
    assert ok is False
    assert "= KWD 108.250, but invoice claims KWD 108.251" in message
    assert "Difference: 0.001" in message


@pytest.mark.parametrize(
    ("subtotal", "tax", "claimed_total", "field"),
    [
        ("100.001", "8.25", "108.25", "subtotal"),
        ("100.00", "8.251", "108.25", "tax"),
        ("100.00", "8.25", "108.251", "claimed_total"),
    ],
)
def test_each_amount_is_held_to_the_minor_unit(subtotal, tax, claimed_total, field):
    """Only one amount is finer than a cent, and the difference is within the
    tolerance, so without that amount's check the total would be admitted."""
    ok, message = verify_invoice_total(
        Money(subtotal, "USD"),
        Money(tax, "USD"),
        Money(claimed_total, "USD"),
        tolerance=Decimal("0.01"),
    )
    assert ok is False
    assert message.startswith(f"{field} amount ")
    assert "minor unit of USD" in message


@pytest.mark.parametrize("which", ["subtotal", "tax"])
def test_a_currency_mismatch_on_any_amount_is_refused(which):
    amounts = {"subtotal": Money("100.00", "USD"), "tax": Money("8.25", "USD")}
    amounts[which] = Money(str(amounts[which].amount), "EUR")
    ok, message = verify_invoice_total(amounts["subtotal"], amounts["tax"], Money("108.25", "USD"))
    assert ok is False
    assert message.startswith("Currency mismatch: ")


@pytest.mark.parametrize(
    ("subtotal", "tax", "claimed_total"),
    [
        ("1E+500", "1", "1" + "0" * 499 + "1"),
        ("1E+999999", "1", "1"),
    ],
    ids=["501-digit-sum", "million-digit-sum"],
)
def test_a_sum_too_long_to_compute_exactly_is_refused_and_says_so(subtotal, tax, claimed_total):
    ok, message = verify_invoice_total(
        Money(subtotal, "USD"),
        Money(tax, "USD"),
        Money(claimed_total, "USD"),
    )
    assert ok is False
    assert message == "Cannot verify invoice total: the sum needs more than 400 significant digits"


class _CountedAmount(Money):
    """A claim whose amount counts its reads: one read means the amount
    checked against the minor unit is the amount compared, even if another
    thread changes it in between."""

    reads = 0

    @property
    def amount(self):
        self.reads += 1
        return self._amount

    @amount.setter
    def amount(self, value):
        self._amount = value


def test_the_claim_is_read_once():
    claimed = _CountedAmount("108.25", "USD")
    claimed.reads = 0
    assert verify_invoice_total(Money("100.00", "USD"), Money("8.25", "USD"), claimed) == (
        True, "Invoice total is correct",
    )
    assert claimed.reads == 1


def test_verify_invoice_total_refuses_sub_unit_even_with_tolerance():
    ok, message = verify_invoice_total(
        Money("100", "JPY"),
        Money("8", "JPY"),
        Money("108.01", "JPY"),
        tolerance=Decimal("0.01"),
    )
    assert ok is False
    assert "minor unit" in message.lower()
