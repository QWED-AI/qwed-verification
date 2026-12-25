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


def test_verify_invoice_total_refuses_sub_unit_even_with_tolerance():
    ok, message = verify_invoice_total(
        Money("100", "JPY"),
        Money("8", "JPY"),
        Money("108.01", "JPY"),
        tolerance=Decimal("0.01"),
    )
    assert ok is False
    assert "minor unit" in message.lower()
