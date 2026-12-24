"""Regression tests for exact currency-aware verify_invoice_total (#833)."""

from decimal import Decimal

import pytest

from qwed_new.core.money import Money, verify_invoice_total


@pytest.mark.parametrize(
    ("subtotal", "tax", "claimed_total", "currency"),
    [
        ("100.00", "8.25", "108.26", "USD"),
        ("100", "8", "108.01", "JPY"),
        ("10.000", "1.000", "11.009", "KWD"),
    ],
    ids=["usd-off-by-cent", "jpy-sub-unit", "kwd-off-by-9-fils"],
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
        tolerance=Decimal("0.01"),
    )
    assert ok is True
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
