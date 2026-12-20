"""#818: SchemaVerifier rounded a claimed tax and total to the currency's
precision before comparing them, and read every currency it did not list at
two decimal places, so wrong amounts were VERIFIED, valid and admitted.

Now a claimed amount is never rounded: one finer than the currency's minor
unit is an ERROR, whatever its JSON type. Only the computed tax (subtotal x
tax_rate) is rounded, once, half even, and the evidence names that. Totals
are added exactly. A currency with no known minor unit is UNVERIFIABLE."""

import decimal
import json
from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.currency_minor_units import (
    ISO_4217_MINOR_UNITS,
    MINOR_UNITS,
    minor_units,
)
from qwed_new.core.diagnostics import AdmissionDecision, DiagnosticStatus, admission_decision
from qwed_new.core.schema_verifier import SchemaVerifier

TOTALS = {
    "type": "object",
    "properties": {
        "subtotal": {"type": "number"},
        "tax": {"type": "number"},
        "tax_amount": {"type": "number"},
        "discount": {"type": "number"},
        "total": {"type": "number"},
    },
}


def _ucp(transaction, **kwargs):
    return SchemaVerifier().verify_ucp_transaction(transaction, **kwargs)


def _admitted(result):
    return admission_decision(result) is AdmissionDecision.ADMIT


def _issue_types(result):
    return {i["type"] for i in result.developer_fields["issues"]}


# ------------------------------------------------- the advisory's reproduction

@pytest.mark.parametrize("transaction", [
    {"subtotal": 10, "tax_rate": 0.1, "tax": 1.004, "total": 11.004, "currency": "KWD"},
    {"subtotal": 10.000, "tax": 0.004, "total": 10.000, "currency": "KWD"},
    {"subtotal": 100, "tax_rate": 0.0825, "tax": 8.254, "total": 108.254},
    {"subtotal": 100, "tax_rate": 0.0825, "tax": 8.25, "total": 108.254},
    {"subtotal": 100, "tax_rate": 0.08, "tax": 8.4, "total": 108.4, "currency": "JPY"},
    {"subtotal": 1000, "tax": 190.4, "total": 1190, "currency": "CLP"},
], ids=["KWD tax 4 fils off", "KWD total 4 fils short", "USD tax below a cent",
        "USD total below a cent", "JPY tax in tenths of a yen", "CLP tax rounded away"])
def test_a_wrong_amount_is_not_valid_and_not_admitted(transaction):
    result = _ucp(transaction)

    assert result.status is DiagnosticStatus.VERIFIED
    assert result.developer_fields["is_valid"] is False
    assert result.constraint_id == "schema_verifier.ucp_violation"
    assert not _admitted(result)


@pytest.mark.parametrize("transaction", [
    {"subtotal": 100, "tax_rate": 0.0825, "tax": 8.25, "total": 108.25},
    {"subtotal": 10, "tax_rate": 0.1, "tax": 1.0, "total": 11.0, "currency": "KWD"},
    {"subtotal": 10.000, "tax": 0.004, "total": 10.004, "currency": "KWD"},
    {"subtotal": 100, "tax_rate": 0.08, "tax": 8, "total": 108, "currency": "JPY"},
    {"subtotal": 1000, "tax": 190, "total": 1190, "currency": "CLP"},
    {"subtotal": 1.5, "tax": 0.0001, "total": 1.5001, "currency": "CLF"},
    {"subtotal": 0.1, "tax": 0.00000001, "total": 0.10000001, "currency": "BTC"},
], ids=["USD control", "KWD", "KWD fils", "JPY", "CLP", "CLF 4 places", "BTC satoshi"])
def test_a_right_amount_is_valid_and_admitted(transaction):
    result = _ucp(transaction)

    assert result.developer_fields["is_valid"] is True, result.developer_fields["issues"]
    assert _admitted(result)


# ------------------------------------------------------ finer than the minor unit

@pytest.mark.parametrize("currency, amount", [
    ("USD", 0.001), ("USD", 1.005), ("JPY", 0.5), ("JPY", 100.1),
    ("KWD", 0.0001), ("CLP", 1.5), ("CLF", 0.00001), ("BTC", 1e-9),
])
@pytest.mark.parametrize("field", ["subtotal", "tax", "discount", "total"])
def test_an_amount_finer_than_the_minor_unit_is_an_error_in_any_field(currency, amount, field):
    # The other amounts are chosen so the sum still holds exactly: only the
    # minor unit is wrong.
    transaction = {"subtotal": 10, "tax": 0, "discount": 0, "total": 10, "currency": currency}
    transaction[field] = amount
    if field in ("subtotal", "tax"):
        transaction["total"] = float(Decimal("10") + Decimal(str(amount))) if field == "tax" else amount
    elif field == "discount":
        transaction["subtotal"] = float(Decimal("10") + Decimal(str(amount)))
    else:
        transaction["subtotal"] = amount
    result = _ucp(transaction)

    assert result.developer_fields["is_valid"] is False
    errors = [i for i in result.developer_fields["issues"] if i["type"] == "currency_precision"]
    assert errors
    assert {i["severity"] for i in errors} == {"ERROR"}
    assert not _admitted(result)


@pytest.mark.parametrize("delegation", [True, False])
def test_the_minor_unit_holds_with_math_delegation_off(delegation):
    # With delegation off the base check reads no amount; the UCP check does.
    transaction = {"subtotal": 100, "tax": 8.254, "total": 108.254}
    result = SchemaVerifier(enable_math_delegation=delegation).verify_ucp_transaction(transaction)

    assert result.developer_fields["is_valid"] is False
    assert "currency_precision" in _issue_types(result)


@pytest.mark.parametrize("currency, amount", [("USD", 100.0), ("JPY", 100.0), ("KWD", 1.10), ("USD", 1e300)])
def test_an_integer_valued_float_or_trailing_zero_is_in_the_minor_unit(currency, amount):
    result = _ucp({"subtotal": amount, "tax": 0, "total": amount, "currency": currency})

    assert result.developer_fields["is_valid"] is True
    assert _admitted(result)


@pytest.mark.parametrize("field", ["subtotal", "tax", "discount", "total"])
def test_a_bool_amount_is_refused(field):
    transaction = {"subtotal": 1, "tax": 0, "discount": 0, "total": 1}
    transaction[field] = True
    result = _ucp(transaction)

    assert result.developer_fields["is_valid"] is False
    assert not _admitted(result)


# ----------------------------------------------- rounding the computed tax once

@pytest.mark.parametrize("currency, subtotal, rate, even, other", [
    # 1.05 x 0.5 = 0.525: half even gives 0.52, half up 0.53.
    ("USD", 1.05, 0.5, 0.52, 0.53),
    # 1.15 x 0.5 = 0.575: half even and half up both give 0.58; half down 0.57.
    ("USD", 1.15, 0.5, 0.58, 0.57),
    # 105 x 0.5 = 52.5 yen: half even gives 52, half up 53.
    ("JPY", 105, 0.5, 52, 53),
    # 1.001 x 0.5 = 0.5005 dinar: half even gives 0.500, half up 0.501.
    ("KWD", 1.001, 0.5, 0.5, 0.501),
])
def test_a_computed_tax_on_a_tie_is_rounded_half_even(currency, subtotal, rate, even, other):
    def transaction(tax):
        total = float(Decimal(str(subtotal)) + Decimal(str(tax)))
        return {"subtotal": subtotal, "tax_rate": rate, "tax": tax, "total": total, "currency": currency}

    assert _ucp(transaction(even)).developer_fields["is_valid"] is True
    refused = _ucp(transaction(other))
    assert refused.developer_fields["is_valid"] is False
    assert "half even" in " ".join(i["message"] for i in refused.developer_fields["issues"])


def test_the_evidence_names_how_the_computed_tax_was_rounded():
    result = _ucp({"subtotal": 1.05, "tax_rate": 0.5, "tax": 0.52, "total": 1.57})

    evidence = json.loads(result.proof_evidence)
    assert evidence["tax_rounding"] == "ROUND_HALF_EVEN"
    assert evidence["currency"] == "USD"


@pytest.mark.parametrize("field", ["tax", "tax_amount"])
def test_verify_with_a_currency_rounds_the_computed_tax_and_not_the_claim(field):
    verifier = SchemaVerifier()
    right = {"subtotal": 100, "tax_rate": 0.0825, field: 8.25, "total": 108.25}
    finer = {"subtotal": 100, "tax_rate": 0.0825, field: 8.254, "total": 108.254}

    assert verifier.verify(right, TOTALS, currency="USD").developer_fields["is_valid"] is True
    refused = verifier.verify(finer, TOTALS, currency="USD")
    assert refused.developer_fields["is_valid"] is False
    assert {"currency_precision", "math_verification_failed"} <= _issue_types(refused)


# ----------------------------------------------------------------- the currency

@pytest.mark.parametrize("currency", [
    "XYZ", "usd", "Usd", "USD ", " USD", "US D", "U_SD", "USD\n", "USD\t", "",
    "U\u0405D",            # Cyrillic DZE looks like S
    "\u0423SD",            # Cyrillic U
    "U\u200bSD",           # zero-width space
    "USD\u200d",           # zero-width joiner
    "\uff35\uff33\uff24",  # fullwidth USD: NFKC would make it USD, the check does not
    "XAU", "XAG", "XDR", "XTS", "XXX", "XBA", "XSU", "XUA",  # ISO with no minor unit
    "USDD", "US",
])
def test_a_currency_with_no_known_minor_unit_is_unverifiable(currency):
    transaction = {"subtotal": 100, "tax": 0, "total": 100}
    as_argument = _ucp(transaction, currency=currency)
    as_declared = _ucp({**transaction, "currency": currency})

    for result in (as_argument, as_declared):
        assert result.status is DiagnosticStatus.UNVERIFIABLE
        assert result.proof_ref is None
        assert result.constraint_id == "schema_verifier.unknown_currency"
        assert result.developer_fields["currency"] == currency
        assert not _admitted(result)
    unverifiable = SchemaVerifier().verify(transaction, TOTALS, currency=currency)
    assert unverifiable.status is DiagnosticStatus.UNVERIFIABLE


@pytest.mark.parametrize("currency", [None, 5, b"USD", ["USD"]])
def test_a_currency_argument_that_is_not_text_is_unverifiable_for_a_transaction(currency):
    # It was read at two decimal places.
    result = _ucp({"subtotal": 100, "tax": 0, "total": 100}, currency=currency)

    assert result.status is DiagnosticStatus.UNVERIFIABLE
    assert not _admitted(result)


@pytest.mark.parametrize("currency", [5, b"USD", ["USD"], True])
def test_a_currency_argument_that_is_not_text_is_unverifiable_for_verify(currency):
    # It was read as no currency, so amounts finer than any listed currency
    # were valid and proved (#818 review).
    data = {"subtotal": 0.005, "tax": 0.005, "total": 0.01}
    result = SchemaVerifier().verify(data, TOTALS, currency=currency)

    assert result.status is DiagnosticStatus.UNVERIFIABLE
    assert result.developer_fields["currency"] == f"<{type(currency).__name__}>"
    assert not _admitted(result)


def test_no_currency_for_verify_is_still_the_exact_comparison():
    result = SchemaVerifier().verify({"subtotal": 0.005, "tax": 0.005, "total": 0.01}, TOTALS)

    assert result.developer_fields["is_valid"] is True


@pytest.mark.parametrize("declared", [None, 5, ["USD"], {"code": "USD"}, True])
def test_a_transaction_declaring_a_currency_that_is_not_text_is_not_valid(declared):
    # The argument's currency is used, and the schema refuses the field.
    result = _ucp({"subtotal": 1, "tax": 0, "total": 1, "currency": declared})

    assert result.status is DiagnosticStatus.VERIFIED
    assert result.developer_fields["is_valid"] is False
    assert result.developer_fields["currency"] == "USD"
    assert not _admitted(result)


def test_a_text_subclass_is_not_matched_as_its_text():
    class Sneaky(str):
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    assert minor_units(Sneaky("XYZ")) is None
    assert _ucp({"subtotal": 1, "tax": 0, "total": 1}, currency=Sneaky("USD")).status is DiagnosticStatus.UNVERIFIABLE


def test_the_table_is_iso_4217_with_btc_and_eth_and_cannot_be_widened():
    assert len(ISO_4217_MINOR_UNITS) == 165
    assert (MINOR_UNITS["KWD"], MINOR_UNITS["BHD"], MINOR_UNITS["CLP"], MINOR_UNITS["CLF"]) == (3, 3, 0, 4)
    assert (MINOR_UNITS["BTC"], MINOR_UNITS["ETH"]) == (8, 18)
    assert not {"XAU", "XTS", "XXX", "XDR"} & set(MINOR_UNITS)
    assert SchemaVerifier.CURRENCY_PRECISION is MINOR_UNITS
    with pytest.raises(TypeError):
        MINOR_UNITS["XYZ"] = 2  # type: ignore[index]


@pytest.mark.parametrize("currency, units", sorted(MINOR_UNITS.items()))
def test_every_listed_currency_admits_its_minor_unit_and_refuses_one_place_finer(currency, units):
    # One minor unit, and a tenth of one, as the int or float a caller
    # sends: 10**-n as a float spells exactly 1e-n, ETH's 18 places included.
    def amount(places):
        return 1 if places == 0 else float(f"1e-{places}")

    for places in (units, units + 1):
        assert Decimal(str(amount(places))) == Decimal(1).scaleb(-places)
    right = {"subtotal": 0, "tax": amount(units), "total": amount(units), "currency": currency}
    finer = {"subtotal": 0, "tax": amount(units + 1), "total": amount(units + 1), "currency": currency}

    assert _ucp(right).developer_fields["is_valid"] is True
    refused = _ucp(finer)
    assert refused.developer_fields["is_valid"] is False
    assert "currency_precision" in _issue_types(refused)


# ----------------------------------------------- exact sums, no 28-digit rounding

@pytest.mark.parametrize("check", ["verify", "ucp"])
def test_a_large_total_one_unit_off_is_refused(check):
    # 10**30 + 1 was 10**30 in the default 28-digit context.
    data = {"subtotal": 10**30, "tax": 1, "total": 10**30}
    if check == "verify":
        result = SchemaVerifier().verify(data, TOTALS)
    else:
        result = _ucp(data)

    assert result.developer_fields["is_valid"] is False
    assert not _admitted(result)


def test_a_large_total_that_adds_up_is_valid():
    result = _ucp({"subtotal": 10**30, "tax": 1, "total": 10**30 + 1})

    assert result.developer_fields["is_valid"] is True


@pytest.mark.parametrize("check", ["verify", "ucp"])
def test_a_sum_too_long_to_add_exactly_fails_closed(check):
    # 10**500 + 1 needs more digits than the money context holds: it is
    # refused, never rounded to 10**500 and admitted.
    data = {"subtotal": 10**500, "tax": 1, "total": 10**500}
    result = SchemaVerifier().verify(data, TOTALS) if check == "verify" else _ucp(data)

    assert result.status is DiagnosticStatus.BLOCKED
    assert result.constraint_id == "schema_verifier.validation_error"
    assert not _admitted(result)


# ----------------------------------------------------------- property: any claim

_SMALL_UNITS = sorted(c for c, u in MINOR_UNITS.items() if u <= 4)


@st.composite
def _priced(draw):
    currency = draw(st.sampled_from(_SMALL_UNITS))
    units = MINOR_UNITS[currency]
    cents = st.integers(min_value=0, max_value=10**10)
    subtotal, tax = draw(cents), draw(cents)
    discount = draw(st.integers(min_value=0, max_value=subtotal))
    return currency, units, subtotal, tax, discount


def _major(minor, units):
    value = Decimal(minor).scaleb(-units)
    return int(value) if units == 0 else float(value)


@settings(max_examples=150, deadline=None)
@given(_priced(), st.sampled_from(["right", "unit off", "finer"]), st.integers(min_value=1, max_value=9))
def test_a_claimed_total_is_admitted_only_when_it_is_the_exact_sum(priced, claim, digit):
    currency, units, subtotal, tax, discount = priced
    total = Decimal(subtotal + tax - discount).scaleb(-units)
    if claim == "unit off":
        total += Decimal(1).scaleb(-units)
    elif claim == "finer":
        total += Decimal(digit).scaleb(-units - 1)
    transaction = {
        "subtotal": _major(subtotal, units), "tax": _major(tax, units),
        "discount": _major(discount, units), "total": float(total), "currency": currency,
    }
    if Decimal(str(transaction["total"])) != total:
        return  # the float does not spell this total; nothing to claim
    result = _ucp(transaction)

    assert result.developer_fields["is_valid"] is (claim == "right"), (transaction, result.developer_fields["issues"])
    assert _admitted(result) is (claim == "right")


# ------------------------------------- amounts and subschema matching (review)

NUMBER = {"type": "number"}
WRONG_TOTAL = {"subtotal": 1, "tax": 1, "total": 5}


@pytest.mark.parametrize("schema", [
    {"not": {"properties": {"total": NUMBER}}},
    {"oneOf": [{"properties": {"total": NUMBER}}, {}]},
    {"anyOf": [{"properties": {"total": NUMBER}}, {}]},
    {"anyOf": [{"properties": {"total": NUMBER}}]},
    {"allOf": [{"properties": {"total": NUMBER}}, {"properties": {"total": NUMBER}}]},
    {"properties": {"inner": {"oneOf": [{"properties": {"total": NUMBER}}, {}]}}},
    {"not": {"not": {"properties": {"total": NUMBER}}}},
    {"oneOf": [{"anyOf": [{"properties": {"total": NUMBER}}, {"type": "string"}]}, {"type": "string"}]},
], ids=["not", "oneOf", "anyOf first", "anyOf only", "allOf", "nested oneOf", "not not", "oneOf of anyOf"])
@pytest.mark.parametrize("data, currency", [
    (WRONG_TOTAL, None),
    ({"total": 0.001}, "USD"),
    ({"subtotal": 1, "tax_rate": 0.0825, "tax": 0.09, "total": 1.09}, "USD"),
], ids=["wrong total", "finer than a cent", "wrong tax"])
def test_an_amount_fact_inside_a_subschema_is_never_discarded(schema, data, currency):
    # A wrong amount made its branch fail: inside not, oneOf or anyOf that
    # made the instance valid and admitted (on main for a wrong total; in
    # this PR's first commit for a precision error).
    if "inner" in str(schema):
        data = {"inner": data}
    if "tax_rate" in str(data):
        # The tax is checked where the schema declares it.
        schema = json.loads(json.dumps(schema).replace('"total"', '"tax"'))
    result = SchemaVerifier().verify(data, schema, currency=currency)

    assert result.developer_fields["is_valid"] is False, result.developer_fields["issues"]
    types = _issue_types(result)
    assert types & {"math_verification_failed", "currency_precision"}
    assert not _admitted(result)


@pytest.mark.parametrize("schema, valid", [
    ({"not": {"properties": {"total": NUMBER}}}, False),
    ({"not": {"properties": {"total": {"type": "string"}}}}, True),
    ({"oneOf": [{"properties": {"total": NUMBER}}, {}]}, False),
    ({"oneOf": [{"properties": {"total": NUMBER}}, {"properties": {"total": {"type": "string"}}}]}, True),
    ({"anyOf": [{"properties": {"total": {"type": "string"}}}, {"properties": {"total": NUMBER}}]}, True),
], ids=["not matches", "not refuses", "oneOf two match", "oneOf one matches", "anyOf second"])
def test_a_right_amount_leaves_subschema_matching_as_it_was(schema, valid):
    result = SchemaVerifier().verify({"subtotal": 1, "tax": 1, "total": 2}, schema, currency="USD")

    assert result.developer_fields["is_valid"] is valid


@pytest.mark.parametrize("data", [
    {"subtotal": 0.005, "tax": 0.005, "total": 0.01},
    {"subtotal": 1, "tax_amount": 0.005, "total": 1.005},
    {"subtotal": 1.005, "discount": 0.005, "total": 1},
    {"subtotal": 100.004, "tax_rate": 0.1, "tax": 10},
], ids=["subtotal and tax", "tax_amount", "discount", "tax's subtotal"])
def test_an_undeclared_amount_that_a_check_reads_is_checked_against_the_minor_unit(data):
    # Only the checked field was declared: the amounts it reads escaped.
    field = "tax" if "tax_rate" in data else "total"
    schema = {"type": "object", "properties": {field: NUMBER}}
    result = SchemaVerifier().verify(data, schema, currency="USD")

    assert result.developer_fields["is_valid"] is False
    assert "currency_precision" in _issue_types(result)


def test_an_amount_checked_twice_is_reported_once():
    result = SchemaVerifier().verify({"subtotal": 0.005, "tax": 0, "total": 0.005}, TOTALS, currency="USD")
    paths = [i["path"] for i in result.developer_fields["issues"] if i["type"] == "currency_precision"]

    assert sorted(paths) == ["$.subtotal", "$.total"]
    assert result.developer_fields["summary"]["total_issues"] == len(result.developer_fields["issues"])


@pytest.mark.parametrize("field", ["subtotal", "tax", "tax_amount", "discount", "total", "Total"])
def test_verify_checks_the_minor_unit_with_math_delegation_off(field):
    schema = {"type": "object", "properties": {field: NUMBER}}
    result = SchemaVerifier(enable_math_delegation=False).verify({field: 0.001}, schema, currency="USD")

    assert result.developer_fields["is_valid"] is False
    assert "currency_precision" in _issue_types(result)


def test_a_wrong_tax_rate_is_refused_with_math_delegation_off():
    transaction = {"subtotal": 100, "tax_rate": 0.1, "tax": 50, "total": 150}
    off = SchemaVerifier(enable_math_delegation=False).verify_ucp_transaction(transaction)

    assert off.developer_fields["is_valid"] is False
    assert any(i["path"] == "$.tax" for i in off.developer_fields["issues"])
    right = SchemaVerifier(enable_math_delegation=False).verify_ucp_transaction(
        {"subtotal": 100, "tax_rate": 0.1, "tax": 10, "total": 110})
    assert right.developer_fields["is_valid"] is True


def test_a_numeric_string_is_not_read_as_an_amount():
    # No check reads a string as an amount, so none is checked against the
    # minor unit; the schema decides whether a string is allowed.
    schema = {"type": "object", "properties": {"total": {"type": "string"}}}
    result = SchemaVerifier().verify({"total": "10.001"}, schema, currency="USD")

    assert "currency_precision" not in _issue_types(result)


@pytest.mark.parametrize("amount, problem", [
    (Decimal("NaN"), "not a finite amount"),
    (Decimal("Infinity"), "not a finite amount"),
    (Decimal("1.100"), None),
    (Decimal("1.1000001"), "7 decimal places"),
    (Decimal("1E+5"), None),
    (Decimal("0.000"), None),
    (Decimal("1" + "0" * 40 + ".001"), "3 decimal places"),
])
def test_the_places_of_an_amount_are_counted_from_its_digits(amount, problem):
    from qwed_new.core.schema_verifier import _minor_unit_problem

    assert _minor_unit_problem(amount, 2) == problem


# ------------------------------------------------ tax_amount in the UCP check

@pytest.mark.parametrize("delegation", [True, False])
@pytest.mark.parametrize("transaction, valid", [
    ({"subtotal": 100, "tax_rate": 0.1, "tax_amount": 10, "total": 110}, True),
    ({"subtotal": 100, "tax_rate": 0.1, "tax_amount": 50, "total": 150}, False),
    ({"subtotal": 100, "tax_amount": 10, "total": 100}, False),
    ({"subtotal": 100, "tax_amount": 10.001, "total": 110.001}, False),
    ({"subtotal": 100, "tax": 10, "tax_amount": 99, "total": 110}, False),
    ({"subtotal": 100, "tax_rate": 0.1, "tax": 10, "tax_amount": 99, "total": 110}, False),
    ({"subtotal": 100, "tax_rate": 0.1, "tax": 10, "tax_amount": 10, "total": 110}, True),
    ({"subtotal": 100, "tax": 10, "tax_amount": 10.0, "total": 110}, True),
    ({"subtotal": 100, "tax_rate": 0.1, "tax": 99, "tax_amount": 10, "total": 199}, False),
], ids=["right", "wrong rate", "left out of the total", "finer", "two taxes disagree",
        "two taxes disagree with a rate", "two taxes agree with a rate", "two taxes agree", "tax wrong, alias right"])
def test_the_ucp_check_reads_tax_amount_as_the_total_check_does(delegation, transaction, valid):
    # tax_amount was read by the generic total check but not by the UCP
    # checks, so the verdict depended on math delegation (#831 review).
    result = SchemaVerifier(enable_math_delegation=delegation).verify_ucp_transaction(transaction)

    assert result.developer_fields["is_valid"] is valid, result.developer_fields["issues"]
    assert _admitted(result) is valid


@pytest.mark.parametrize("delegation", [True, False])
@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
@pytest.mark.parametrize("field", ["subtotal", "tax_rate", "tax", "total"])
def test_a_non_finite_amount_or_rate_is_never_admitted(delegation, bad, field):
    transaction = {"subtotal": 100, "tax_rate": 0.1, "tax": 10, "total": 110, field: bad}
    result = SchemaVerifier(enable_math_delegation=delegation).verify_ucp_transaction(transaction)

    assert not _admitted(result)


# ------------------------------------------------------------ review round 3

@pytest.mark.parametrize("transaction", [
    {"subtotal": 100, "tax_rate": 0.1, "tax_amount": "50", "total": 150},
    {"subtotal": 100, "tax_amount": "10", "total": 110},
    {"subtotal": 100, "tax_amount": -10, "total": 90},
    {"subtotal": 100, "tax_amount": True, "total": 101},
    {"subtotal": 100, "tax_amount": None, "total": 100},
    {"subtotal": 100, "tax_amount": [10], "total": 110},
], ids=["numeric string with rate", "numeric string", "negative", "bool", "null", "list"])
@pytest.mark.parametrize("delegation", [True, False])
def test_tax_amount_is_held_to_the_rules_of_tax(transaction, delegation):
    # Reading tax_amount without declaring it let a string or a negative
    # tax through the total check (#831 review).
    result = SchemaVerifier(enable_math_delegation=delegation).verify_ucp_transaction(transaction)

    assert result.developer_fields["is_valid"] is False
    assert not _admitted(result)


@pytest.mark.parametrize("data, schema", [
    ({"total": 0.001}, {"type": "object"}),
    ({"total": 0.001}, {}),
    ({"a": {"b": [{"discount": 0.001}]}}, {"type": "object"}),
    ([{"tax": 0.001}], {"type": "array"}),
    ({"Subtotal": 0.001}, {"type": "object", "properties": {"x": NUMBER}}),
    ({"total": 0.001}, {"anyOf": [{}, {"properties": {"total": NUMBER}}]}),
    ({"total": 0.001}, {"not": {"type": "string"}}),
], ids=["undeclared", "empty schema", "nested in a list", "top-level list", "other case", "anyOf later", "not"])
@pytest.mark.parametrize("delegation", [True, False])
def test_every_amount_in_the_instance_is_checked_with_a_currency(data, schema, delegation):
    result = SchemaVerifier(enable_math_delegation=delegation).verify(data, schema, currency="USD")

    assert result.developer_fields["is_valid"] is False
    assert "currency_precision" in _issue_types(result)


def test_a_cyclic_instance_still_fails_closed_with_a_currency():
    data = {"total": 1}
    data["self"] = data
    result = SchemaVerifier().verify(data, {"type": "object"}, currency="USD")

    assert result.status is DiagnosticStatus.BLOCKED


def test_a_wrong_total_in_a_later_anyof_branch_is_reported():
    schema = {"anyOf": [{}, {"properties": {"total": NUMBER}}]}
    result = SchemaVerifier().verify(WRONG_TOTAL, schema)

    assert result.developer_fields["is_valid"] is False
    assert "math_verification_failed" in _issue_types(result)


def test_anyof_still_matches_on_its_first_branch():
    schema = {"anyOf": [{"properties": {"x": NUMBER}}, {"properties": {"x": {"type": "string"}}}]}
    result = SchemaVerifier().verify({"x": 1}, schema)

    assert result.developer_fields["is_valid"] is True


def test_a_currency_whose_repr_raises_is_unverifiable():
    class Hostile:
        def __repr__(self):
            raise RuntimeError("no")

    for result in (
        SchemaVerifier().verify({"a": 1}, {"type": "object"}, currency=Hostile()),
        _ucp({"subtotal": 1, "tax": 0, "total": 1}, currency=Hostile()),
    ):
        assert result.status is DiagnosticStatus.UNVERIFIABLE
        assert result.developer_fields["currency"] == "<Hostile>"


def test_a_declared_text_currency_takes_precedence_over_the_argument():
    result = _ucp({"subtotal": 1, "tax": 0, "total": 1, "currency": "USD"}, currency=5)

    assert result.developer_fields["currency"] == "USD"
    assert result.developer_fields["is_valid"] is True


def test_a_currency_whose_type_name_raises_is_still_unverifiable():
    class Hostile(type):
        @property
        def __name__(cls):
            raise RuntimeError("no")

    class Currency(metaclass=Hostile):
        pass

    result = SchemaVerifier().verify({"a": 1}, {"type": "object"}, currency=Currency())

    assert result.status is DiagnosticStatus.UNVERIFIABLE
    assert result.developer_fields["currency"] == "<object>"


# ------------------------------------------------------------ review round 7

def test_a_later_anyof_branch_runs_no_validator_but_the_amount_checks(monkeypatch):
    # After the first match only the total and tax checks run on the later
    # branches: a pattern there would backtrack exponentially (#831 review).
    # Deterministic: the string validator runs once, for the first branch.
    verifier = SchemaVerifier()
    validate_string = verifier._validate_string
    calls = []

    def spy(data, schema, *args, **kwargs):
        calls.append(schema)
        return validate_string(data, schema, *args, **kwargs)

    monkeypatch.setattr(verifier, "_validate_string", spy)
    later = {"type": "string", "pattern": "^(a+)+$"}
    result = verifier.verify("a" * 40 + "!", {"anyOf": [{}, later]})

    assert {} in calls
    assert later not in calls
    assert result.developer_fields["is_valid"] is True


def test_a_later_anyof_branch_that_would_raise_does_not_block_the_match(monkeypatch):
    # Only the later branch declares a type, so only it would call
    # _check_type: after the first match it must not run.
    verifier = SchemaVerifier()

    def boom(*args, **kwargs):
        raise RuntimeError("a validator that should not run")

    monkeypatch.setattr(verifier, "_check_type", boom)
    result = verifier.verify("x", {"anyOf": [{}, {"type": "string"}]})

    assert result.status is DiagnosticStatus.VERIFIED
    assert result.developer_fields["is_valid"] is True


@pytest.mark.parametrize("later", [
    {"properties": {"total": NUMBER}},
    {"properties": {"inner": {"properties": {"total": NUMBER}}}},
    {"additionalProperties": {"properties": {"total": NUMBER}}},
    {"allOf": [{"properties": {"total": NUMBER}}]},
    {"not": {"properties": {"total": NUMBER}}},
    {"items": {"properties": {"total": NUMBER}}},
    {"prefixItems": [{"properties": {"total": NUMBER}}]},
], ids=["properties", "nested", "additionalProperties", "allOf", "not", "items", "prefixItems"])
def test_a_wrong_total_a_later_anyof_branch_declares_is_reported(later):
    data = WRONG_TOTAL
    if "inner" in str(later) or "additionalProperties" in str(later):
        data = {"inner": WRONG_TOTAL}
    if "items" in str(later).lower():
        data = [WRONG_TOTAL]
    result = SchemaVerifier().verify(data, {"anyOf": [{}, later]})

    assert result.developer_fields["is_valid"] is False
    assert "math_verification_failed" in _issue_types(result)


def test_a_later_anyof_branch_runs_no_amount_check_with_math_delegation_off():
    schema = {"anyOf": [{}, {"properties": {"total": NUMBER}}]}
    result = SchemaVerifier(enable_math_delegation=False).verify(WRONG_TOTAL, schema)

    assert result.developer_fields["is_valid"] is True


@pytest.mark.parametrize("delegation", [True, False])
@pytest.mark.parametrize("data, valid", [
    ({"subtotal": 100, "tax": 10, "tax_amount": 5, "total": 110}, False),
    ({"subtotal": 100, "tax": 10, "tax_amount": 10.0, "total": 110}, True),
    ({"items": [{"tax": 1, "tax_amount": 2}]}, False),
    ({"tax": 1, "tax_amount": "2"}, True),
], ids=["disagree", "agree", "nested disagree", "alias not a number"])
def test_verify_with_a_currency_refuses_two_tax_claims_that_differ(delegation, data, valid):
    result = SchemaVerifier(enable_math_delegation=delegation).verify(data, {"type": "object"}, currency="USD")

    assert result.developer_fields["is_valid"] is valid


def test_two_tax_claims_are_not_compared_without_a_currency():
    result = SchemaVerifier().verify({"tax": 1, "tax_amount": 2}, {"type": "object"})

    assert result.developer_fields["is_valid"] is True


class _RaisingClass:
    @property
    def __class__(self):
        raise RuntimeError("no")


def test_a_currency_whose_class_raises_is_unverifiable():
    for result in (
        _ucp({"subtotal": 1, "tax": 0, "total": 1}, currency=_RaisingClass()),
        SchemaVerifier().verify({"a": 1}, {"type": "object"}, currency=_RaisingClass()),
    ):
        assert result.status is DiagnosticStatus.UNVERIFIABLE
        assert result.developer_fields["currency"] == "<_RaisingClass>"


def test_a_declared_currency_whose_class_raises_is_never_admitted():
    result = _ucp({"subtotal": 1, "tax": 0, "total": 1, "currency": _RaisingClass()})

    assert not _admitted(result)


@pytest.mark.parametrize("delegation", [True, False])
@pytest.mark.parametrize("ambient", [
    {"traps": [decimal.Inexact, decimal.Rounded]},
    {"prec": 3},
    {"rounding": decimal.ROUND_UP},
    {"Emax": 10, "Emin": -10},
], ids=["traps Inexact", "precision 3", "rounds up", "small exponents"])
def test_the_callers_decimal_context_never_changes_a_verdict(delegation, ambient):
    right = {"subtotal": 1.05, "tax_rate": 0.5, "tax": 0.52, "total": 1.57}
    wrong = {"subtotal": 1.05, "tax_rate": 0.5, "tax": 0.53, "total": 1.58}
    big = {"subtotal": 10**30, "tax": 1, "total": 10**30}
    verifier = SchemaVerifier(enable_math_delegation=delegation)
    with decimal.localcontext(decimal.Context(**ambient)):
        verdicts = [verifier.verify_ucp_transaction(t) for t in (right, wrong, big)]

    assert [r.developer_fields.get("is_valid") for r in verdicts] == [True, False, False]


def test_a_later_anyof_branch_that_reuses_a_subschema_stays_linear(monkeypatch):
    # A subschema reused at every level has 2**40 routes but one distinct
    # value-and-subschema pair below the fan: the walk checks it once.
    # (Checking such a schema's shape and hashing it as evidence expand it,
    # on main too; that cost is outside this walk.)
    def fanned(levels):
        fan = {"allOf": [{"properties": {"total": NUMBER}}] * 2}
        for _ in range(levels):
            fan = {"allOf": [fan, fan]}
        return fan

    verifier = SchemaVerifier()
    check = verifier._check_math_field
    calls = []

    def spy(*args, **kwargs):
        calls.append(args[0])
        return check(*args, **kwargs)

    monkeypatch.setattr(verifier, "_check_math_field", spy)
    issues = []
    verifier._collect_amount_facts(WRONG_TOTAL, fanned(40), "$", issues, None)

    assert calls == ["total"]
    assert [i.issue_type for i in issues] == ["math_verification_failed"]
    monkeypatch.undo()
    result = SchemaVerifier().verify(WRONG_TOTAL, {"anyOf": [{}, fanned(6)]})
    assert result.developer_fields["is_valid"] is False


@pytest.mark.parametrize("depth", [50, 3000])
def test_a_cyclic_or_deep_instance_in_a_later_anyof_branch_is_never_admitted(depth):
    data = {"subtotal": 1, "tax": 1, "total": 5}
    data["self"] = data
    later = {"properties": {"total": NUMBER}}
    for _ in range(depth):
        later = {"properties": {"self": later, "total": NUMBER}}
    result = SchemaVerifier().verify(data, {"anyOf": [{}, later]})

    assert not _admitted(result)


def test_a_later_anyof_branch_reads_dict_and_list_subclasses():
    from collections import OrderedDict

    class Rows(list):
        pass

    later = {"anyOf": [{}, {"properties": {"total": NUMBER}}]}
    assert SchemaVerifier().verify(OrderedDict(WRONG_TOTAL), later).developer_fields["is_valid"] is False
    rows = {"anyOf": [{}, {"items": {"properties": {"total": NUMBER}}}]}
    assert SchemaVerifier().verify(Rows([WRONG_TOTAL]), rows).developer_fields["is_valid"] is False


@pytest.mark.parametrize("later", [
    {"type": "array", "properties": {"total": NUMBER}},
    {"type": "string", "properties": {"total": NUMBER}},
    {"$ref": "#/defs/x", "properties": {"total": NUMBER}},
], ids=["array type", "string type", "$ref"])
def test_a_later_anyof_branch_is_entered_under_validations_gates(later):
    # Validation enters properties only where the type dispatch is an
    # object, and stops at an unresolved $ref: so does the walk, in either
    # order of the branches.
    for schema in ({"anyOf": [{}, later]}, {"anyOf": [later, {}]}):
        assert SchemaVerifier().verify(WRONG_TOTAL, schema).developer_fields["is_valid"] is True


def test_the_minor_unit_pass_queues_only_containers(monkeypatch):
    from collections import deque

    queued = []

    class Recording(deque):
        def append(self, item):
            queued.append(item)
            super().append(item)

    # The recording queue only watches; the real pass runs, and still finds
    # the one amount finer than a cent behind 1,000 scalars.
    monkeypatch.setattr("qwed_new.core.schema_verifier.deque", Recording)
    data = {"rows": list(range(1000)) + [{"total": 0.001}], "total": 1}
    result = SchemaVerifier().verify(data, {"type": "object"}, currency="USD")

    assert [path for _, path in queued] == ["$.rows", "$.rows[1000]"]
    assert result.developer_fields["is_valid"] is False
    assert [(i["path"], i["type"], i["actual"]) for i in result.developer_fields["issues"]] == [
        ("$.rows[1000].total", "currency_precision", "3 decimal places"),
    ]


@pytest.mark.parametrize("root", [5, 1.001, "x", None, True])
def test_a_scalar_root_with_a_currency_is_validated_as_usual(root):
    result = SchemaVerifier().verify(root, {}, currency="USD")

    assert result.status is DiagnosticStatus.VERIFIED
    assert result.developer_fields["is_valid"] is True


def test_the_money_context_inherits_nothing_from_the_default_context(monkeypatch):
    # A changed decimal.DefaultContext must not reach the money arithmetic.
    from qwed_new.core.schema_verifier import _money_context

    monkeypatch.setattr(decimal.DefaultContext, "Emax", 2)
    monkeypatch.setattr(decimal.DefaultContext, "prec", 3)
    # The patch bites: a context that inherits it cannot add these amounts.
    inheriting = decimal.Context(prec=400, traps=[decimal.Overflow])
    subtotal, tax = Decimal(1000), Decimal("82.5")
    with pytest.raises(decimal.Overflow):
        inheriting.add(subtotal, tax)

    for exact in (True, False):
        context = _money_context(exact)
        assert (context.prec, context.Emax, context.Emin) == (400, 999999, -999999)
        assert bool(context.traps[decimal.Inexact]) is exact  # 1 or True, by Python build
    result = _ucp({"subtotal": 1000, "tax_rate": 0.0825, "tax": 82.5, "total": 1082.5})
    assert result.developer_fields["is_valid"] is True


def test_a_later_anyof_branch_without_items_walks_no_element(monkeypatch):
    verifier = SchemaVerifier()
    collect = verifier._collect_amount_facts
    calls = []

    def spy(data, schema, path, *args, **kwargs):
        calls.append(path)
        return collect(data, schema, path, *args, **kwargs)

    monkeypatch.setattr(verifier, "_collect_amount_facts", spy)
    verifier.verify(list(range(500)), {"anyOf": [{}, {}, {"properties": {}}]})

    assert calls == ["$.anyOf[1]", "$.anyOf[2]"]


def test_a_tax_rate_with_no_tax_claimed_computes_nothing():
    # subtotal x rate needs more digits than the exact context holds, so
    # computing it fails closed: with a tax claimed the transaction is
    # BLOCKED. With no tax claimed it is never computed, so it is verified.
    verifier = SchemaVerifier(enable_math_delegation=False)
    subtotal = int("7" * 395)  # x a 16-digit rate: more than 400 digits
    untaxed = {"subtotal": subtotal, "tax_rate": 0.1234567890123456, "total": subtotal}
    taxed = {**untaxed, "tax": 1, "total": subtotal + 1}

    assert verifier.verify_ucp_transaction(taxed).status is DiagnosticStatus.BLOCKED
    result = verifier.verify_ucp_transaction(untaxed)
    assert result.status is DiagnosticStatus.VERIFIED
    assert result.developer_fields["is_valid"] is True


def test_two_huge_tax_claims_that_differ_are_reported_not_blocked():
    # Their difference (450 digits) needs more than the exact context's
    # 400, so a subtraction there would block; an exact comparison still
    # tells them apart (#831 review).
    tax = int("9" * 450)
    data = {"tax": tax, "tax_amount": 0}
    result = SchemaVerifier().verify(data, {"type": "object"}, currency="USD")

    assert result.status is DiagnosticStatus.VERIFIED
    assert result.developer_fields["is_valid"] is False
    assert [i["path"] for i in result.developer_fields["issues"]] == ["$.tax_amount"]
    same = SchemaVerifier().verify({"tax": tax, "tax_amount": tax}, {"type": "object"}, currency="USD")
    assert same.developer_fields["is_valid"] is True
