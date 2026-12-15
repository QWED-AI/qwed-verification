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
only the one text a database writes for a value is read back as that value
(``7`` is the number 7; ``07`` and ``7.00`` are not).
"""

import math
import re
from typing import Any, Callable, List, Optional

# One value: SQLite and PostgreSQL write an integer and a finite decimal
# this way, with no sign but "-", no leading zero and no exponent.
_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)")
_DECIMAL = re.compile(r"-?(?:0|[1-9][0-9]*)\.(?:[0-9]*[1-9]|0)")
# Longer text is not a number anyone sent: an integer literal over this
# many digits is refused by Python's own conversion.
_MAX_NUMBER_CHARS = 400
# PostgreSQL arrays have at most six dimensions.
_MAX_ARRAY_DEPTH = 6
_MAX_ARRAY_CHARS = 1_000_000

_NOT_FINITE = {"NaN": float("nan"), "Infinity": float("inf"), "-Infinity": float("-inf")}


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
        readings.append(float(number))
    fraction = _decimal(stored)
    if fraction is not None:
        readings.append(fraction)
    if stored in ("0", "1"):  # SQLite's booleans
        readings.append(stored == "1")
    if stored in ("true", "false"):  # PostgreSQL's
        readings.append(stored == "true")
    if stored in _NOT_FINITE:  # PostgreSQL's; json.loads reads these names
        readings.append(_NOT_FINITE[stored])
    readings.extend(_array_readings(stored))
    return readings


def _integer(text: str) -> Optional[int]:
    if len(text) > _MAX_NUMBER_CHARS or not _INTEGER.fullmatch(text) or text == "-0":
        return None
    return int(text)


def _decimal(text: str) -> Optional[float]:
    if len(text) > _MAX_NUMBER_CHARS:
        return None
    if _DECIMAL.fullmatch(text):
        value = float(text)
    else:
        # The form Python and SQLite give a float that needs an exponent.
        try:
            value = float(text)
        except ValueError:
            return None
        if repr(value) != text:
            return None
    return value if math.isfinite(value) else None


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
        raise _NotAnArray
    return value


def _as_decimal(token: str, quoted: bool) -> float:
    if quoted:
        raise _NotAnArray
    value = _decimal(token)
    if value is None:
        whole = _integer(token)
        if whole is None:
            raise _NotAnArray
        value = float(whole)
    return value


def _as_boolean(token: str, quoted: bool) -> bool:
    if quoted or token not in ("t", "f"):
        raise _NotAnArray
    return token == "t"


def _as_text(token: str, _quoted: bool) -> str:
    return token
