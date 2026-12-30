"""The minor unit of each currency, for checking money amounts (#818, #538).

An amount is checked only in a currency whose minor unit is known. A code
not listed here, or one whose ISO 4217 minor unit is "N.A." (gold, silver,
the SDR, the test and no-currency codes), cannot be checked: the verifier
returns UNVERIFIABLE for it, and never assumes two decimal places.

``ISO_4217_MINOR_UNITS`` is ISO 4217 List One, as SIX publishes it
(https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml),
published 2026-09-17: every code with a numeric minor unit, funds codes
included. ``OTHER_MINOR_UNITS`` holds the two codes the verifier read before
this table and that are not ISO 4217: BTC (8, the satoshi) and ETH (18, the
wei), each the smallest unit its own protocol defines.
"""

from decimal import Decimal
from types import MappingProxyType
from typing import Mapping, Optional

ISO_4217_PUBLISHED = "2026-09-17"

ISO_4217_MINOR_UNITS: Mapping[str, int] = MappingProxyType({
    "AED": 2, "AFN": 2, "ALL": 2, "AMD": 2, "AOA": 2, "ARS": 2, "AUD": 2, "AWG": 2,
    "AZN": 2, "BAM": 2, "BBD": 2, "BDT": 2, "BHD": 3, "BIF": 0, "BMD": 2, "BND": 2,
    "BOB": 2, "BOV": 2, "BRL": 2, "BSD": 2, "BTN": 2, "BWP": 2, "BYN": 2, "BZD": 2,
    "CAD": 2, "CDF": 2, "CHE": 2, "CHF": 2, "CHW": 2, "CLF": 4, "CLP": 0, "CNY": 2,
    "COP": 2, "COU": 2, "CRC": 2, "CUP": 2, "CVE": 2, "CZK": 2, "DJF": 0, "DKK": 2,
    "DOP": 2, "DZD": 2, "EGP": 2, "ERN": 2, "ETB": 2, "EUR": 2, "FJD": 2, "FKP": 2,
    "GBP": 2, "GEL": 2, "GHS": 2, "GIP": 2, "GMD": 2, "GNF": 0, "GTQ": 2, "GYD": 2,
    "HKD": 2, "HNL": 2, "HTG": 2, "HUF": 2, "IDR": 2, "ILS": 2, "INR": 2, "IQD": 3,
    "IRR": 2, "ISK": 0, "JMD": 2, "JOD": 3, "JPY": 0, "KES": 2, "KGS": 2, "KHR": 2,
    "KMF": 0, "KPW": 2, "KRW": 0, "KWD": 3, "KYD": 2, "KZT": 2, "LAK": 2, "LBP": 2,
    "LKR": 2, "LRD": 2, "LSL": 2, "LYD": 3, "MAD": 2, "MDL": 2, "MGA": 2, "MKD": 2,
    "MMK": 2, "MNT": 2, "MOP": 2, "MRU": 2, "MUR": 2, "MVR": 2, "MWK": 2, "MXN": 2,
    "MXV": 2, "MYR": 2, "MZN": 2, "NAD": 2, "NGN": 2, "NIO": 2, "NOK": 2, "NPR": 2,
    "NZD": 2, "OMR": 3, "PAB": 2, "PEN": 2, "PGK": 2, "PHP": 2, "PKR": 2, "PLN": 2,
    "PYG": 0, "QAR": 2, "RON": 2, "RSD": 2, "RUB": 2, "RWF": 0, "SAR": 2, "SBD": 2,
    "SCR": 2, "SDG": 2, "SEK": 2, "SGD": 2, "SHP": 2, "SLE": 2, "SOS": 2, "SRD": 2,
    "SSP": 2, "STN": 2, "SVC": 2, "SYP": 2, "SZL": 2, "THB": 2, "TJS": 2, "TMT": 2,
    "TND": 3, "TOP": 2, "TRY": 2, "TTD": 2, "TWD": 2, "TZS": 2, "UAH": 2, "UGX": 0,
    "USD": 2, "USN": 2, "UYI": 0, "UYU": 2, "UYW": 4, "UZS": 2, "VED": 2, "VES": 2,
    "VND": 0, "VUV": 0, "WST": 2, "XAD": 2, "XAF": 0, "XCD": 2, "XCG": 2, "XOF": 0,
    "XPF": 0, "YER": 2, "ZAR": 2, "ZMW": 2, "ZWG": 2,
})

OTHER_MINOR_UNITS: Mapping[str, int] = MappingProxyType({"BTC": 8, "ETH": 18})

MINOR_UNITS: Mapping[str, int] = MappingProxyType({**ISO_4217_MINOR_UNITS, **OTHER_MINOR_UNITS})


def minor_units(currency: object) -> Optional[int]:
    """The number of decimal places an amount in ``currency`` may have, or
    None when the code is not text or not listed. The code is matched as
    written: ``"usd"`` and ``"USD "`` are not ``"USD"``."""
    if type(currency) is not str:
        return None
    return MINOR_UNITS.get(currency)


def _minor_unit_problem(amount: Decimal, units: int) -> Optional[str]:
    """Why ``amount`` cannot be paid in a currency with ``units`` decimal
    places, or None when it can. Trailing zeros do not count (100.10 is
    100.1)."""
    if not amount.is_finite():
        return "not a finite amount"
    if amount.is_zero():
        return None
    # Count the places from the digits, not with normalize(), which rounds
    # to the context's precision and would hide a long amount's last places.
    _, digits, exponent = amount.as_tuple()
    places = -exponent if exponent < 0 else 0
    end = len(digits)
    while places > 0 and end > 0 and digits[end - 1] == 0:
        end -= 1
        places -= 1
    if places > units:
        return f"{places} decimal places"
    return None
