"""Numbers, equality and string formats as JSON Schema 2020-12 reads them.

Python reads them differently (#538): ``0.3 % 0.1`` is not 0, an int is
rounded to a float before ``%``, ``True == 1``, and in a regex ``$`` matches
before a last newline and ``\\d`` matches digits of other scripts. A schema
check that uses Python's own rules refuses valid data and accepts data that is
not valid, so ``SchemaVerifier`` asks here.

A float is read as the decimal its JSON text spells, which is also how the
evidence writes it: 0.3 is three tenths, and 1e23 is 10**23.
"""

import re
from calendar import monthrange
from decimal import Decimal
from fractions import Fraction
from math import isfinite
from typing import Any, Callable, Dict, Hashable, List, Mapping, Optional, Tuple, Union

# From here up a float's JSON text and its binary value can be different whole
# numbers (1e23 is 99999999999999991611392 in binary).
_FLOAT_SPELLS_ITSELF_BELOW = 2 ** 53


def is_number(value: Any) -> bool:
    """A JSON number: an int or a float, and not a bool."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_integer(value: Any) -> bool:
    """A JSON Schema integer: a number with no fractional part, so 1.0 is
    one. A bool is not a number."""
    if isinstance(value, float):
        return value.is_integer()
    return isinstance(value, int) and not isinstance(value, bool)


def comparable(number: Union[int, float]) -> Union[int, float]:
    """*number* in a form that Python compares and hashes by the value its
    JSON text spells, also with a number of the other type."""
    if isinstance(number, float) and abs(number) >= _FLOAT_SPELLS_ITSELF_BELOW and isfinite(number):
        return int(Decimal(float.__repr__(number)))
    return number


def is_multiple(value: Union[int, float], of: Union[int, float]) -> bool:
    """Whether *value* is a whole number of times *of*, exactly."""
    return _fraction(value) % _fraction(of) == 0


def _fraction(number: Union[int, float]) -> Union[int, Fraction]:
    return Fraction(float.__repr__(number)) if isinstance(number, float) else number


# ------------------------------------------------------------------- equality


_KINDS: Mapping[type, str] = {
    bool: "boolean", int: "number", float: "number", str: "string", list: "array", tuple: "array", dict: "object",
}


def _kind(value: Any) -> Any:
    """The JSON type of *value*, with one kind for all numbers; for a value
    that has none, its Python type. A tuple is written as an array."""
    kind = _KINDS.get(type(value))
    if kind is not None:
        return kind
    # A subclass; bool, which is an int, has none.
    return next((name for base, name in _KINDS.items() if isinstance(value, base)), type(value))


def json_equal(left: Any, right: Any) -> bool:
    """Whether two JSON values are equal: 1 and 1.0 are, 1 and true are not,
    at any depth. Each pair of containers is compared once, so values that
    share parts, or hold themselves, end."""
    pending: List[Tuple[Any, Any]] = [(left, right)]
    compared = set()
    while pending:
        a, b = pending.pop()
        kind = _kind(a)
        if kind != _kind(b):
            return False
        if kind == "number":
            if comparable(a) != comparable(b):
                return False
        elif kind in ("array", "object"):
            pair = (id(a), id(b))
            if pair in compared:
                continue
            compared.add(pair)
            if len(a) != len(b):
                return False
            if kind == "array":
                pending.extend(zip(a, b))
            elif a.keys() != b.keys():
                return False
            else:
                pending.extend((a[key], b[key]) for key in a)
        elif a != b:
            return False
    return True


def is_one_of(value: Any, allowed: List[Any]) -> bool:
    """Whether *value* is equal to one of the *allowed* JSON values."""
    if isinstance(value, str):  # equal to no value of another type
        return value in allowed
    return any(json_equal(value, other) for other in allowed)


def all_different(items: List[Any]) -> bool:
    """Whether no two of *items* are equal as JSON values. Raises TypeError
    for a value that cannot be told apart from others (one that is no JSON
    value and has no hash)."""
    keys: Dict[Hashable, int] = {}
    containers: Dict[int, int] = {}
    seen = set()
    for item in items:
        key = _key(item, keys, containers)
        if key in seen:
            return False
        seen.add(key)
    return True


def _key(value: Any, keys: Dict[Hashable, int], containers: Dict[int, int]) -> int:
    """A number that equal JSON values share and different ones do not.
    *keys* numbers what was seen so far, *containers* remembers the number of
    each list and dict, so a part that is used many times is read once."""
    kind = _kind(value)
    if kind in ("array", "object"):
        known = containers.get(id(value))
        if known is not None:
            return known
        if kind == "array":
            content: Hashable = tuple(_key(item, keys, containers) for item in value)
        else:
            content = frozenset((name, _key(item, keys, containers)) for name, item in value.items())
        number = containers[id(value)] = keys.setdefault((kind, content), len(keys))
        return number
    if kind == "number":
        value = comparable(value)
    return keys.setdefault((kind, value), len(keys))


# -------------------------------------------------------------------- formats

_FULL_DATE = r"([0-9]{4})-([0-9]{2})-([0-9]{2})"
_FULL_TIME = r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))"
_IPV4_PART = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"

_DATE = re.compile(_FULL_DATE)
_DATE_TIME = re.compile(f"{_FULL_DATE}[Tt]{_FULL_TIME}")


def _is_day(year: str, month: str, day: str) -> bool:
    """Whether the calendar has the day. RFC 3339 has a year 0000, which the
    calendar module lacks: a leap year, as 2000 is."""
    if not 1 <= int(month) <= 12:
        return False
    return 1 <= int(day) <= monthrange(int(year) or 2000, int(month))[1]


def _is_date(text: str) -> bool:
    match = _DATE.fullmatch(text)
    return match is not None and _is_day(*match.groups())


def _is_date_time(text: str) -> bool:
    """An RFC 3339 date-time. A second 60 is taken only where a leap second
    can be, at 23:59 UTC; whether that day had one is not checked."""
    match = _DATE_TIME.fullmatch(text)
    if match is None or not _is_day(*match.group(1, 2, 3)):
        return False
    hour, minute, second = (int(part) for part in match.group(4, 5, 6))
    sign, zone_hour, zone_minute = match.group(7), int(match.group(8) or 0), int(match.group(9) or 0)
    if hour > 23 or minute > 59 or second > 60 or zone_hour > 23 or zone_minute > 59:
        return False
    if second < 60:
        return True
    offset = (zone_hour * 60 + zone_minute) * (-1 if sign == "-" else 1)
    return (hour * 60 + minute - offset) % (24 * 60) == 23 * 60 + 59


def _whole(pattern: str) -> Callable[[str], bool]:
    """A check that the whole text, a last newline too, is *pattern*."""
    compiled = re.compile(pattern)
    return lambda text: compiled.fullmatch(text) is not None


# The formats that are checked. Of ``uri`` only http and https are known.
_FORMATS: Mapping[str, Callable[[str], bool]] = {
    "email": _whole(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "uri": _whole(r"[Hh][Tt][Tt][Pp][Ss]?://[^\x00-\x20\x7f-\U0010ffff\"<>\\^`{|}/?#][^\x00-\x20\x7f-\U0010ffff\"<>\\^`{|}]*"),
    "date": _is_date,
    "date-time": _is_date_time,
    "uuid": _whole(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"),
    "ipv4": _whole(rf"{_IPV4_PART}(?:\.{_IPV4_PART}){{3}}"),
}


def has_format(text: str, name: str) -> Optional[bool]:
    """Whether *text* has the format *name*, or None for a format that is not
    checked."""
    check = _FORMATS.get(name)
    return None if check is None else check(text)
