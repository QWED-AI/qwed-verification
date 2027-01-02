"""Regression tests for currency-aware Money.round() and Money.__str__() (#876)."""

from decimal import Context, Decimal, localcontext

import pytest

from qwed_new.core.money import Money, _invoice_context


def test_round_jpy_uses_zero_minor_units():
    result = Money("100.555", "JPY").round()
    assert result.currency == "JPY"
    assert str(result.amount) == "101"


def test_round_kwd_uses_three_minor_units():
    result = Money("1.2345", "KWD").round()
    assert result.currency == "KWD"
    assert str(result.amount) == "1.235"


def test_round_usd_unchanged():
    result = Money("100.555", "USD").round()
    assert result.currency == "USD"
    assert str(result.amount) == "100.56"


def test_round_unknown_currency_refused_without_precision():
    with pytest.raises(ValueError, match="minor unit"):
        Money("100.555", "XAU").round()


def test_round_unknown_currency_allowed_with_explicit_precision():
    result = Money("100.555", "XAU").round(precision=Decimal("0.01"))
    assert result.currency == "XAU"
    assert str(result.amount) == "100.56"


def test_round_explicit_precision_overrides_currency_minor_unit():
    jpy_old = Money("100.555", "JPY").round(precision=Decimal("0.01"))
    assert jpy_old.currency == "JPY"
    assert str(jpy_old.amount) == "100.56"

    kwd_whole = Money("1.2345", "KWD").round(precision=Decimal("1"))
    assert kwd_whole.currency == "KWD"
    assert str(kwd_whole.amount) == "1"

    usd_zero_prec = Money("1.5", "USD").round(precision=Decimal("0"))
    assert usd_zero_prec.currency == "USD"
    assert str(usd_zero_prec.amount) == "2"


def test_round_mutated_currency_refused_without_precision():
    money = Money("100.555", "USD")
    money.currency = "usd"  # lowercase bypasses strict minor_units lookup
    with pytest.raises(ValueError, match="minor unit"):
        money.round()

    money_none = Money("100.555", "USD")
    money_none.currency = None
    with pytest.raises(ValueError, match="minor unit"):
        money_none.round()


@pytest.mark.parametrize(
    ("amount", "currency", "expected"),
    [
        ("100", "JPY", "JPY 100"),
        ("100.555", "JPY", "JPY 101"),
        ("108.251", "KWD", "KWD 108.251"),
        ("108.25", "KWD", "KWD 108.250"),
        ("100.5", "USD", "USD 100.50"),
        ("108.251", "XAU", "XAU 108.251"),
        ("100.00", "XAU", "XAU 100.00"),
        ("1.5", "BTC", "BTC 1.50000000"),
        ("1.5", "ETH", "ETH 1.500000000000000000"),
        ("-0.00", "USD", "USD -0.00"),
        ("-0", "JPY", "JPY -0"),
    ],
)
def test_str_formats_with_currency_minor_units(amount: str, currency: str, expected: str):
    assert str(Money(amount, currency)) == expected


def test_str_preserves_amount_when_mutated_currency_is_unlisted():
    money = Money("108.251", "USD")
    money.currency = "usd"
    assert str(money) == "usd 108.251"


def test_round_crypto_and_four_decimal_currencies():
    clf = Money("1.23456", "CLF").round()
    assert str(clf.amount) == "1.2346"

    btc = Money("1.123456789", "BTC").round()
    assert str(btc.amount) == "1.12345679"

    eth = Money("1.1234567890123456789", "ETH").round()
    assert str(eth.amount) == "1.123456789012345679"


def test_round_lowercase_currency_normalized_at_init():
    result = Money("100.555", "jpy").round()
    assert result.currency == "JPY"
    assert str(result.amount) == "101"


def test_round_negative_and_negative_zero():
    assert str(Money("-100.555", "JPY").round().amount) == "-101"
    assert str(Money("-0.004", "USD").round().amount) == "-0.00"
    assert str(Money("-0.4", "JPY").round().amount) == "-0"
    assert str(Money("-0.0004", "KWD").round().amount) == "-0.000"


def test_repr_unchanged():
    assert repr(Money("108.251", "KWD")) == "Money(108.251, KWD)"
    assert repr(Money("100.555", "JPY")) == "Money(100.555, JPY)"


def test_round_large_eth_amount_exceeds_default_precision():
    amount = "123456789012345"
    expected = f"{amount}.{'0' * 18}"
    result = Money(amount, "ETH").round()
    assert result.currency == "ETH"
    assert str(result.amount) == expected
    assert str(Money(amount, "ETH")) == f"ETH {expected}"


def test_round_eth_under_low_precision_and_tight_exponent_context():
    expected = f"1.{'0' * 18}"
    with localcontext(Context(prec=16)):
        assert str(Money("1", "ETH").round().amount) == expected
        assert str(Money("1", "ETH")) == f"ETH {expected}"

    with localcontext(Context(prec=16, Emin=-5, Emax=5)):
        assert str(Money("1", "ETH").round().amount) == expected
        assert str(Money("1", "ETH")) == f"ETH {expected}"


def test_round_and_str_under_invoice_context_with_inexact_trap():
    with localcontext(_invoice_context()):
        assert str(Money("100.555", "USD").round().amount) == "100.56"
        assert str(Money("100.555", "USD")) == "USD 100.56"


@pytest.mark.parametrize(
    ("amount", "currency", "expected"),
    [
        ("100.5", "JPY", "JPY 101"),
        ("-100.5", "JPY", "JPY -101"),
        ("100.005", "USD", "USD 100.01"),
        ("100.5", "USD", "USD 100.50"),
    ],
)
def test_str_uses_round_half_up_matching_round(amount: str, currency: str, expected: str):
    money = Money(amount, currency)
    assert str(money) == expected
    assert str(money) == str(money.round())


def test_round_and_str_zero_with_extreme_exponent():
    money = Money("0E-100", "USD")
    assert str(money.round().amount) == "0.00"
    assert str(money) == "USD 0.00"


@pytest.mark.parametrize("bad_value", [Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"), Decimal("-Infinity")])
def test_round_rejects_non_finite_and_str_falls_back(bad_value: Decimal):
    money = Money("1", "USD")
    money.amount = bad_value
    with pytest.raises(ValueError, match="finite"):
        money.round()
    assert str(money) == f"USD {bad_value}"

    with pytest.raises(ValueError, match="finite"):
        Money("1", "USD").round(precision=bad_value)


def test_round_handles_clamp_low_prec_large_eth_and_1e30():
    with localcontext(Context(prec=28, Emax=9, Emin=-9, clamp=1)):
        assert str(Money("1.235", "USD").round().amount) == "1.24"

    large_eth = Money("12345678901.5", "ETH").round()
    assert str(large_eth.amount) == f"12345678901.5{'0' * 17}"

    for prec in (16, 3):
        with localcontext(Context(prec=prec)):
            assert str(Money("1", "ETH").round().amount) == f"1.{'0' * 18}"

    big_usd = Money("1E+30", "USD").round()
    assert str(big_usd.amount) == f"1{'0' * 30}.00"


def test_round_rejects_huge_exponent_and_str_falls_back():
    huge = Money("1E+1000000000", "USD")
    with pytest.raises(ValueError, match="significant digits"):
        huge.round()
    assert str(huge) == "USD 1E+1000000000"

    tiny = Money("1E-1000000000", "USD")
    with pytest.raises(ValueError, match="exponent magnitude"):
        tiny.round()
    assert str(tiny) == "USD 1E-1000000000"

    with pytest.raises(ValueError, match="significant digits"):
        Money("1", "USD").round(precision=Decimal("1E-1000"))


def test_round_int_and_invalid_precision_types():
    assert str(Money("1.235", "USD").round(1).amount) == "1"
    assert str(Money("1.235", "USD").round(0).amount) == "1"

    for bad_precision in ("0.01", 0.01, True, False):
        with pytest.raises(TypeError, match="Decimal, int, or None"):
            Money("1.235", "USD").round(bad_precision)


@pytest.mark.parametrize(
    ("amount", "currency", "expected_amount", "expected_str"),
    [
        ("2.5", "JPY", "3", "JPY 3"),
        ("1.2345", "KWD", "1.235", "KWD 1.235"),
        ("0.125", "USD", "0.13", "USD 0.13"),
    ],
)
def test_str_matches_round_on_half_values(
    amount: str, currency: str, expected_amount: str, expected_str: str
):
    money = Money(amount, currency)
    assert str(money.round().amount) == expected_amount
    assert str(money) == expected_str


@pytest.mark.parametrize(("raw_amount", "expected_str"), [(1.5, "USD 1.5"), (2, "USD 2")])
def test_str_handles_non_decimal_amount_without_raising(
    raw_amount: float | int, expected_str: str
):
    money = Money("1", "USD")
    money.amount = raw_amount
    assert str(money) == expected_str
