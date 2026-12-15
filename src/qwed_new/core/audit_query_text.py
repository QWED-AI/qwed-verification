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
make a row whose hash matches any reading. Each reading is also strict. The
text is turned into a value, and the value is a reading only if the stored
text is, character for character, what one of the databases writes for it
(``7`` is the number 7; ``07`` and ``7.00`` are not). What it cannot tell
apart is two databases' texts for the one value that was hashed: such a row
verifies with either.

What each database writes was read from SQLite 3.45 and 3.46 and from
PostgreSQL 17 with both drivers. They differ: 1e15 is ``1.0e+15``,
``1000000000000000.0`` (psycopg2, a numeric) and ``1e+15`` (psycopg 3, a
float8).
"""

import math
import re
from contextlib import closing
from decimal import Decimal
from fractions import Fraction
from typing import Any, Callable, List, Optional

# ASCII digits only: without the flag \d is also a digit of any other script,
# which no database writes.
_INTEGER = re.compile(r"-?(?:0|[1-9]\d*)", re.ASCII)
# What may be a float's text. Whether it is one is decided by writing the
# float again, not by this.
_FLOAT = re.compile(r"-?\d+(?:\.\d+)?(?:e[+-]\d{2,3})?", re.ASCII)
# The longest is that of a negative float just above zero, as a numeric.
_MAX_FLOAT_CHARS = 400
# SQLite writes a float rounded to this many digits.
_SQLITE_DIGITS = 15
# How many floats past a rounding tie are also put to SQLite: it was seen to
# round up to two the other way, over a million floats.
_PAST_A_TIE = 4
# Longer text is not an integer anyone sent: Python's own conversion, which
# read the request, refuses one of more than 4300 digits. One more character
# is for the sign.
_MAX_INTEGER_CHARS = 4301
# PostgreSQL arrays have at most six dimensions.
_MAX_ARRAY_DEPTH = 6
_MAX_ARRAY_CHARS = 1_000_000

# json.loads reads NaN, Infinity and 1e999.
_POSTGRESQL_NOT_FINITE = {"NaN": float("nan"), "Infinity": float("inf"), "-Infinity": float("-inf")}
_SQLITE_NOT_FINITE = {"Inf": float("inf"), "-Inf": float("-inf")}


def stored_query_readings(stored: Any) -> List[Any]:
    """The values, other than the text itself, that a database stores as
    the text ``stored``. Empty for text that is only ever text."""
    if not isinstance(stored, str):
        return []
    readings: List[Any] = []
    number = _integer(stored)
    if number is not None:
        readings.append(number)
    real = _numeric(stored)
    if real is None:
        real = _float8(stored)
    if real is not None:
        readings.append(real)
    readings.extend(value for value in _sqlite_floats(stored) if repr(value) != repr(real))
    if stored == "0.0":  # psycopg2 sends -0.0 as a numeric, which has no -0
        readings.append(-0.0)
    if stored in ("0", "1"):  # SQLite's booleans
        readings.append(stored == "1")
    if stored in ("true", "false"):  # PostgreSQL's
        readings.append(stored == "true")
    for names in (_POSTGRESQL_NOT_FINITE, _SQLITE_NOT_FINITE):
        if stored in names:
            readings.append(names[stored])
    readings.extend(_array_readings(stored))
    return readings


def _integer(text: str) -> Optional[int]:
    if len(text) > _MAX_INTEGER_CHARS or not _INTEGER.fullmatch(text) or text == "-0":
        return None
    try:
        return int(text)
    except ValueError:  # over a lower limit set by PYTHONINTMAXSTRDIGITS
        return None


def _float(text: str) -> Optional[float]:
    """The float nearest to a text that may be one's; infinite for a text
    past the largest."""
    if len(text) > _MAX_FLOAT_CHARS or not _FLOAT.fullmatch(text):
        return None
    return float(text)


def _finite(text: str) -> Optional[float]:
    value = _float(text)
    return value if value is not None and math.isfinite(value) else None


def _numeric(text: str) -> Optional[float]:
    """The finite float PostgreSQL stores as exactly ``text`` when it is sent
    as a numeric, or None."""
    value = _finite(text)
    return value if value is not None and text == _numeric_text(value) else None


def _float8(text: str) -> Optional[float]:
    """The finite float PostgreSQL stores as exactly ``text`` when it is sent
    as a float8, or None."""
    value = _finite(text)
    if value is None or text == _float8_text(Decimal(repr(value))):
        return value
    # The digits PostgreSQL writes are not always repr's. Looked at last, as
    # it is the slowest and almost never needed.
    return value if text == _float8_text(_float8_digits(value)) else None


def _numeric_text(value: float) -> str:
    """What PostgreSQL writes for a float sent as a numeric, as psycopg2 does:
    the digits of its repr, never with an exponent."""
    return "0.0" if value == 0 else format(Decimal(repr(value)), "f")


def _float8_text(digits: Decimal) -> str:
    """What PostgreSQL writes for a float8 of these digits."""
    sign, figures, _ = digits.as_tuple()
    if not digits:
        return "-0" if sign else "0"
    exponent = digits.adjusted()
    if -4 <= exponent < 15:
        plain = format(digits, "f")
        return plain.rstrip("0").rstrip(".") if "." in plain else plain
    written = "".join(map(str, figures)).rstrip("0")
    fraction = f".{written[1:]}" if len(written) > 1 else ""
    return f"{'-' if sign else ''}{written[0]}{fraction}e{exponent:+03d}"


def _float8_digits(value: float) -> Decimal:
    """The fewest digits that are nearer to ``value`` than to any other float.
    ``repr`` also takes digits half way to the next float; PostgreSQL does
    not, so it never writes fewer digits than ``repr``, and at most 17."""
    shortest = Decimal(repr(value))
    if value == 0:
        return shortest
    exact = Fraction(value)
    gaps = [abs(Fraction(near) - exact) for near in (math.nextafter(value, -math.inf), math.nextafter(value, math.inf))
            if math.isfinite(near)]
    count = len(shortest.normalize().as_tuple().digits) - 1
    digits = Decimal(f"{value:.{count}e}")
    while count < 16 and abs(Fraction(digits) - exact) >= min(gaps) / 2:
        count += 1
        digits = Decimal(f"{value:.{count}e}")
    return digits


def _sqlite_floats(text: str) -> List[float]:
    """Every float SQLite stores as exactly ``text``. It rounds a float to 15
    digits, so 1/3 is stored as 0.333333333333333, which is another float:
    up to about ninety share a text."""
    nearest = _float(text)
    if nearest is None:
        return []
    candidates = [nearest] if math.isfinite(nearest) else []
    for direction in (-math.inf, math.inf):
        candidates += _floats_rounded_to(nearest, direction)
    # How a float is rounded near a tie is SQLite's own, so it is asked.
    return [value for value, written in zip(candidates, _written_by_sqlite(candidates)) if written == text]


def _floats_rounded_to(nearest: float, direction: float) -> List[float]:
    """The floats on one side of ``nearest`` that round to it, and the next few."""
    found: List[float] = []
    past = 0
    value = math.nextafter(nearest, direction)
    while math.isfinite(value) and past < _PAST_A_TIE:
        found.append(value)
        if float(f"{value:.{_SQLITE_DIGITS}g}") != nearest:
            past += 1
        value = math.nextafter(value, direction)
    return found


def _written_by_sqlite(values: List[float]) -> List[Optional[str]]:
    """The text the SQLite of this process stores for each float; None for
    each when Python was built without it, and so cannot use one."""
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
    # An array holds one type, so all of it is read as one: numerics, float8,
    # booleans or text. Which one cannot be told from the text ("{1}" is the
    # list [1] and the list ["1"]), so each that fits is a reading, and of
    # numbers also the list that held integers beside floats.
    converters = [_as_number, _as_numeric, _as_float8, _as_boolean, _as_text]
    if "NaN" in stored or "Infinity" in stored:
        converters.insert(2, _as_number_beside_not_finite)
    for convert in converters:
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
    start = at
    out = []
    at += 1
    while at < len(text) and text[at] != '"':
        if text[at] == "\\":
            at += 1
        out.append(text[at:at + 1])
        at += 1
    value = "".join(out)
    if text[start:at + 1] != _array_element(value):
        raise _NotAnArray
    return (value, True), at + 1


def _parse_bare(text: str, at: int):
    start = at
    while at < len(text) and text[at] not in ',{}"\\':
        at += 1
    token = text[start:at]
    if token != "NULL" and token != _array_element(token):
        raise _NotAnArray
    return (token, False), at


def _array_element(value: str) -> str:
    """What PostgreSQL writes for a text in an array: quoted only where it is
    empty, reads as NULL, or has a space or a character arrays use."""
    if value and value.upper() != "NULL" and not any(char in '{},"\\ \t\n\r\v\f' for char in value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _convert(parsed: Any, convert: Callable[[str, bool], Any]) -> Any:
    if isinstance(parsed, list):
        return [_convert(item, convert) for item in parsed]
    token, quoted = parsed
    if not quoted and token == "NULL":
        return None
    return convert(token, quoted)


def _as_number(token: str, quoted: bool) -> Any:
    """In an array of numerics, with each integer an integer."""
    value = None if quoted else _integer(token)
    return _as_numeric(token, quoted) if value is None else value


def _as_numeric(token: str, quoted: bool) -> float:
    """In an array of numerics, with each element a float."""
    return _element(None if quoted else _numeric(token))


def _as_float8(token: str, quoted: bool) -> float:
    """In an array of float8, with each element a float."""
    if not quoted and token in _POSTGRESQL_NOT_FINITE:
        return _POSTGRESQL_NOT_FINITE[token]
    return _element(None if quoted else _float8(token))


def _as_number_beside_not_finite(token: str, quoted: bool) -> Any:
    """In an array of float8, with each integer an integer: psycopg2 sends
    such a list as float8 when it holds a NaN or an infinity."""
    value = _as_float8(token, quoted)
    number = _integer(token)
    return value if number is None else number


def _element(value: Optional[float]) -> float:
    if value is None:
        raise _NotAnArray
    return value


def _as_boolean(token: str, quoted: bool) -> bool:
    if quoted or token not in ("t", "f"):
        raise _NotAnArray
    return token == "t"


def _as_text(token: str, _quoted: bool) -> str:
    return token
