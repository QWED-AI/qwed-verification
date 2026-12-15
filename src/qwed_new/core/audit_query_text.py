"""What an audit row's stored ``query`` may have been before it was stored
(GHSA-j4mp-cg2p-3fpf).

An entry's hash covers its ``query`` as the value the logger was given. The
column is text. Until this fix a route could hand the logger a number, a
boolean or a list from a request body; the hash was taken over that value,
and the database stored its text. Read back, such a row does not give its
hash, and an organisation whose newest row is one of these could append
nothing more.

New rows cannot be like that: the logger refuses a ``query`` that is not
text, and checks each row as stored before it commits it. For the rows that
already exist, ``stored_query_readings`` gives the values a stored text can
have come from, so that such a row verifies again as what it is: the row
that was written. The same was done for timestamps written before they
carried a time zone (#380).

This admits no forgery. A reading is tried only against the hash the row
already holds, and that hash is under the HMAC: nobody without the key can
make a row whose hash matches any reading. Each reading is also strict:
only a text a database writes for a value is read back as that value
(``7`` is the number 7; ``07`` and ``7.00`` are not). What it cannot tell
apart is two databases' texts for the one value that was hashed: such a row
verifies with either.

What each database writes was read from SQLite 3.45 and from PostgreSQL 17
with both drivers. They differ: 1e15 is ``1.0e+15``, ``1000000000000000.0``
and ``1e+15``.
"""

import math
import re
import sys
from contextlib import closing
from typing import Any, Callable, List, Optional

# One value: an integer and a finite decimal, with no sign but "-" and no
# leading zero. ASCII digits only: without the flag \d is also a digit of any
# other script, which no database writes.
_INTEGER = re.compile(r"-?(?:0|[1-9]\d*)", re.ASCII)
_DECIMAL = re.compile(r"-?(?:0|[1-9]\d*)\.(?:\d*[1-9]|0)", re.ASCII)
# A float that needs an exponent: SQLite writes 1.0e+15, PostgreSQL 1e+15.
_EXPONENT = re.compile(r"-?[1-9](?:\.(?:\d{0,15}[1-9]|0))?e([+-]\d{2,3})", re.ASCII)
# SQLite writes a float rounded to this many digits, PostgreSQL with at most
# this many.
_SQLITE_DIGITS = 15
_FLOAT_DIGITS = 17
# The largest floats, rounded by SQLite to a text past the last one.
_SQLITE_LARGEST = f"{sys.float_info.max:.{_SQLITE_DIGITS}g}"
# How many floats past a rounding tie are put to SQLite itself: it was seen
# to round up to two the other way, over a million floats.
_PAST_A_TIE = 4
# Longer text is not a number anyone sent: Python's own conversion, which
# read the request, refuses an integer of more than 4300 digits. One more
# character is for the sign.
_MAX_NUMBER_CHARS = 4301
# PostgreSQL arrays have at most six dimensions.
_MAX_ARRAY_DEPTH = 6
_MAX_ARRAY_CHARS = 1_000_000

# PostgreSQL's names, and SQLite's two.
_NOT_FINITE = {
    "NaN": float("nan"), "Infinity": float("inf"), "-Infinity": float("-inf"),
    "Inf": float("inf"), "-Inf": float("-inf"),
}


def stored_query_readings(stored: Any) -> List[Any]:
    """The values, other than the text itself, that a database stores as
    the text ``stored``. Empty for text that is only ever text."""
    if not isinstance(stored, str):
        return []
    readings: List[Any] = []
    number = _integer(stored)
    if number is not None:
        readings.append(number)
        # A whole float is written without its fraction by PostgreSQL's
        # numeric type when it was sent with an exponent.
        whole = _whole_float(number)
        if whole is not None:
            readings.append(whole)
    fraction = _decimal(stored)
    if fraction is not None:
        readings.append(fraction)
    readings.extend(_rounded_away(stored))
    if stored in ("0", "1"):  # SQLite's booleans
        readings.append(stored == "1")
    if stored in ("true", "false"):  # PostgreSQL's
        readings.append(stored == "true")
    if stored in _NOT_FINITE:  # json.loads reads NaN, Infinity and 1e999
        readings.append(_NOT_FINITE[stored])
    readings.extend(_array_readings(stored))
    return readings


def _integer(text: str) -> Optional[int]:
    if len(text) > _MAX_NUMBER_CHARS or not _INTEGER.fullmatch(text) or text == "-0":
        return None
    try:
        return int(text)
    except ValueError:  # over the digit limit this process runs with
        return None


def _whole_float(number: int) -> Optional[float]:
    """``number`` as a float, or None when it is larger than any float: such
    a text can only have been the integer."""
    try:
        return float(number)
    except OverflowError:
        return None


def _decimal(text: str) -> Optional[float]:
    if len(text) > _MAX_NUMBER_CHARS:
        return None
    if text in ("0.0", "-0.0", "-0"):  # "-0" is PostgreSQL's float8 of -0.0
        return float(text)
    if _digits(text) > _FLOAT_DIGITS:
        return None
    value = float(text)
    # Text past either end of the floats (1e+309, 1e-400) is no float's.
    return value if math.isfinite(value) and value != 0 else None


def _digits(text: str) -> float:
    """How many significant digits a float's text has, as a database writes
    one; infinite for any other text."""
    if not _DECIMAL.fullmatch(text) and not _has_exponent(text):
        return math.inf
    digits = text.lstrip("-").split("e")[0].replace(".", "").lstrip("0")
    return len(digits.removesuffix("0"))


def _has_exponent(text: str) -> bool:
    """A float as a database writes it with an exponent, which both do only
    for one below 1e-4 or from 1e15 up."""
    match = _EXPONENT.fullmatch(text)
    return match is not None and not -4 <= int(match.group(1)) < 15


def _rounded_away(text: str) -> List[float]:
    """The other floats SQLite stores as ``text``: it rounds a float to 15
    digits, so 1/3 is stored as 0.333333333333333, which is another float.
    There are at most about a hundred. And -0.0, which is stored as 0.0."""
    if text == "0.0":
        return [-0.0]
    if len(text) > _MAX_NUMBER_CHARS or _digits(text) > _SQLITE_DIGITS:
        return []
    rounded = float(text)
    # No float is rounded to zero, and only the largest past the last one.
    if rounded == 0 or (math.isinf(rounded) and text.lstrip("-") != _SQLITE_LARGEST):
        return []
    return _rounded_from(text, rounded, -math.inf) + _rounded_from(text, rounded, math.inf)


def _rounded_from(text: str, rounded: float, direction: float) -> List[float]:
    """The floats on one side of ``rounded`` that SQLite stores as ``text``:
    those that round to it, and past the tie those SQLite says it does."""
    found: List[float] = []
    value = math.nextafter(rounded, direction)
    while math.isfinite(value) and float(f"{value:.{_SQLITE_DIGITS}g}") == rounded:
        found.append(value)
        value = math.nextafter(value, direction)
    # Near a tie SQLite does not always round correctly. Being near is no
    # evidence of that, so each of the next few is admitted only if SQLite
    # writes exactly this text for it.
    past: List[float] = []
    while len(past) < _PAST_A_TIE and math.isfinite(value):
        past.append(value)
        value = math.nextafter(value, direction)
    return found + [each for each, written in zip(past, _written_by_sqlite(past)) if written == text]


def _written_by_sqlite(values: List[float]) -> List[Optional[str]]:
    """The text the SQLite of this process stores for each float; None for
    each when Python was built without it."""
    try:
        import sqlite3
    except ImportError:
        return [None] * len(values)
    with closing(sqlite3.connect(":memory:")) as database:
        return [database.execute("SELECT CAST(? AS TEXT)", (value,)).fetchone()[0] for value in values]


# --------------------------------------------------------------------------
# PostgreSQL array text, which is what a list sent as a query was stored as
# --------------------------------------------------------------------------

class _NotAnArray(Exception):
    pass


def _array_readings(stored: str) -> List[Any]:
    if not (stored.startswith("{") and stored.endswith("}")) or len(stored) > _MAX_ARRAY_CHARS:
        return []
    try:
        parsed, end = _parse_array(stored, 0, 1)
    except _NotAnArray:
        return []
    if end != len(stored):
        return []
    readings = []
    # An array holds one type. Which one cannot be read from the text
    # ("{1}" is the list [1] and the list ["1"]), so each is a reading:
    # numbers as they are written (1 an integer, 2.5 a float, as in a list
    # that held both), numbers all as floats, booleans, and text.
    for convert in (_as_number, _as_decimal, _as_boolean, _as_text):
        try:
            reading = _convert(parsed, convert)
        except _NotAnArray:
            continue
        if not any(_same(reading, known) for known in readings):
            readings.append(reading)
    return readings


def _same(left: Any, right: Any) -> bool:
    """Equal, with the same types throughout: [1] is not [1.0] or [True]."""
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(_same(a, b) for a, b in zip(left, right))
    return left == right


def _parse_array(text: str, at: int, depth: int):
    """The array that starts at ``text[at]``: nested lists of (token,
    quoted) pairs, and the index after its closing brace."""
    if depth > _MAX_ARRAY_DEPTH:
        raise _NotAnArray
    items: List[Any] = []
    at += 1
    if at < len(text) and text[at] == "}":
        return items, at + 1
    while True:
        if at >= len(text):
            raise _NotAnArray
        if text[at] == "{":
            item, at = _parse_array(text, at, depth + 1)
        elif text[at] == '"':
            item, at = _parse_quoted(text, at)
        else:
            item, at = _parse_bare(text, at)
        items.append(item)
        if at >= len(text):
            raise _NotAnArray
        if text[at] == ",":
            at += 1
            continue
        if text[at] == "}":
            return items, at + 1
        raise _NotAnArray


def _parse_quoted(text: str, at: int):
    out = []
    at += 1
    while at < len(text):
        char = text[at]
        if char == "\\":
            if at + 1 >= len(text):
                raise _NotAnArray
            out.append(text[at + 1])
            at += 2
        elif char == '"':
            return ("".join(out), True), at + 1
        else:
            out.append(char)
            at += 1
    raise _NotAnArray


def _parse_bare(text: str, at: int):
    start = at
    while at < len(text) and text[at] not in ',{}"\\':
        at += 1
    token = text[start:at]
    # PostgreSQL quotes an element that is empty, has a space, or reads as NULL.
    if not token or token != token.strip():
        raise _NotAnArray
    return (token, False), at


def _convert(parsed: Any, convert: Callable[[str, bool], Any]) -> Any:
    if isinstance(parsed, list):
        return [_convert(item, convert) for item in parsed]
    token, quoted = parsed
    if not quoted and token == "NULL":
        return None
    return convert(token, quoted)


def _as_number(token: str, quoted: bool) -> Any:
    if quoted:
        raise _NotAnArray
    value = _integer(token)
    if value is None:
        value = _decimal(token)
    if value is None:
        value = _NOT_FINITE.get(token)
    if value is None:
        raise _NotAnArray
    return value


def _as_decimal(token: str, quoted: bool) -> float:
    if quoted:
        raise _NotAnArray
    if token in _NOT_FINITE:
        return _NOT_FINITE[token]
    value = _decimal(token)
    if value is None:
        whole = _integer(token)
        value = None if whole is None else _whole_float(whole)
    if value is None:
        raise _NotAnArray
    return value


def _as_boolean(token: str, quoted: bool) -> bool:
    if quoted or token not in ("t", "f"):
        raise _NotAnArray
    return token == "t"


def _as_text(token: str, _quoted: bool) -> str:
    return token
