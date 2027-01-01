"""Numbers, equality and string formats as JSON Schema 2020-12 reads them.

Python reads them differently (#538): ``0.3 % 0.1`` is not 0, an int is
rounded to a float before ``%``, ``True == 1``, and in a regex ``$`` matches
before a last newline and ``\\d`` matches digits of other scripts. A schema
check that uses Python's own rules refuses valid data and accepts data that is
not valid, so ``SchemaVerifier`` asks here.

A float is read as the decimal that Python writes for it, in JSON and in the
evidence: 0.3 is three tenths, and 1e23 is 10**23. The text it was parsed from
is not known here, so 0.30000000000000001, which is the same float, is 0.3.

``as_json`` turns Python data into what the evidence will hold of it, so that
the check and the evidence read the same thing. The other functions take what
it returns.
"""

import re
from calendar import monthrange
from decimal import Decimal
from fractions import Fraction
from ipaddress import IPv6Address
from math import isfinite
from typing import Any, Callable, Dict, Hashable, Iterable, List, Mapping, Optional, Set, Tuple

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


def comparable(number: int | float) -> int | float:
    """*number* in a form that Python compares and hashes by the value it is
    written with, also with a number of the other type."""
    if isinstance(number, float) and abs(number) >= _FLOAT_SPELLS_ITSELF_BELOW and isfinite(number):
        return int(Decimal(repr(number)))
    return number


def is_multiple(value: int | float, of: int | float) -> bool:
    """Whether *value* is a whole number of times *of*, exactly."""
    return _fraction(value) % _fraction(of) == 0


def _fraction(number: int | float) -> int | Fraction:
    return Fraction(repr(number)) if isinstance(number, float) else number


# ------------------------------------------------------------------- equality


_KINDS: Mapping[type, str] = {
    bool: "boolean", int: "number", float: "number", str: "string", list: "array", tuple: "array", dict: "object",
    type(None): "null", set: "array", frozenset: "array",
}
_SETS = (set, frozenset)
_PLAIN_SCALARS = frozenset({str, int, float, bool, type(None)})
# How to list the parts of each, and the type of their places.
_PLAIN_CONTAINERS: Mapping[type, Tuple[Callable[[Any], Any], type]] = {dict: (dict.items, str), list: (enumerate, int)}
_CONTAINERS = frozenset({"array", "object"})


def _kind(value: Any) -> str:
    """The JSON type of *value*, with one kind for all numbers. A tuple
    and a set are written as an array."""
    kind = _KINDS.get(type(value))
    if kind is not None:
        return kind
    for base, name in _KINDS.items():  # a subclass; bool, which is an int, has none
        if isinstance(value, base):
            return name
    raise TypeError(f"not a JSON value: {type(value).__name__}")


def _copy_if_plain(value: Any) -> Optional[Tuple[Any, bool]]:
    """Return ``(copy, reused)`` if *value* is made of plain dicts with string
    names, lists, strings, numbers, booleans and None, as parsed JSON is.
    ``reused`` is True when any container was reached more than once (a DAG or
    a cycle). None if there is anything else in it, also a subclass of those."""
    if type(value) in _PLAIN_SCALARS:
        return value, False
    if type(value) not in _PLAIN_CONTAINERS:
        return None
    root_copy = value.copy()
    copies: Dict[int, Any] = {id(value): root_copy}
    originals = [value]  # so that no id is used again
    pending: List[Any] = [root_copy]
    reused = False
    for node in pending:  # which grows as containers are found
        if type(node) is dict:
            for place, part in node.items():
                if type(place) is not str:
                    return None
                if type(part) in _PLAIN_SCALARS:
                    continue
                if type(part) not in _PLAIN_CONTAINERS:
                    return None
                pid = id(part)
                copied = copies.get(pid)
                if copied is None:
                    copied = part.copy()
                    copies[pid] = copied
                    originals.append(part)
                    pending.append(copied)
                else:
                    reused = True
                node[place] = copied
        else:
            for place, part in enumerate(node):
                if type(part) in _PLAIN_SCALARS:
                    continue
                if type(part) not in _PLAIN_CONTAINERS:
                    return None
                pid = id(part)
                copied = copies.get(pid)
                if copied is None:
                    copied = part.copy()
                    copies[pid] = copied
                    originals.append(part)
                    pending.append(copied)
                else:
                    reused = True
                node[place] = copied
    return root_copy, reused


def as_json_with_reuse(
    value: Any,
    *,
    check_reused: Optional[Callable[[Any], None]] = None,
) -> Tuple[Any, bool]:
    """Like ``as_json``, returning ``(copy, reused)`` where ``reused`` is True
    when any container in *value* was reached more than once (a DAG or a
    cycle).

    When *check_reused* is provided and a set/frozenset is converted after
    reuse has been observed, *check_reused* is called on the converted member
    list before ``repr`` sorting so nested shared frozensets cannot expand
    exponentially during sorting.
    """
    plain = _copy_if_plain(value)
    if plain is not None:
        return plain
    copies: Dict[int, Tuple[Any, Any]] = {}
    filled: Set[int] = set()
    reused = False

    def copy(part: Any, pending: List[Tuple[Any, Any]]) -> Any:
        nonlocal reused
        if type(part) in _PLAIN_SCALARS:
            return part
        kind = _kind(part)
        if kind not in _CONTAINERS:
            return _plain_scalar(kind, part)
        pid = id(part)
        entry = copies.get(pid)
        if entry is None:
            entry = (part, [] if kind == "array" else {})
            copies[pid] = entry
            pending.append(entry)
        else:
            reused = True
            if pid not in filled:
                pending.append(entry)
        return entry[1]

    def drain(pending: List[Tuple[Any, Any]]) -> None:
        while pending:
            source, target = pending.pop()
            sid = id(source)
            if sid in filled:
                continue
            filled.add(sid)
            if isinstance(source, dict):
                _copy_object(source, target, lambda part: copy(part, pending))
            else:
                target.extend(_array_parts(source, pending))

    def _array_parts(source: Any, pending: List[Tuple[Any, Any]]) -> List[Any]:
        base = next(base for base in (list, tuple, set, frozenset) if isinstance(source, base))
        if base not in _SETS:
            return [copy(part, pending) for part in base.__iter__(source)]
        # Sorted by the plain members: the repr of a frozenset is in the order of
        # this process. Share `copies`/`reused` across members and with the outer
        # walk so reused tuples/frozensets are detected and not re-expanded.
        converted = []
        for part in base.__iter__(source):
            local_pending: List[Tuple[Any, Any]] = []
            part_copy = copy(part, local_pending)
            drain(local_pending)
            converted.append(part_copy)
        if reused and check_reused is not None:
            check_reused(converted)
        return sorted(converted, key=repr)

    top_pending: List[Tuple[Any, Any]] = []
    result = copy(value, top_pending)
    drain(top_pending)
    return result, reused


def as_json(value: Any) -> Any:
    """A copy of *value* in plain dicts, lists, strings and numbers, which no
    one else can change between a check and the evidence. A tuple becomes a
    list and a set a sorted list, as the evidence writes them, and a subclass
    loses the methods it brought: it may compare, count or list its items in
    its own way.

    Raises TypeError for what JSON does not have, wherever it is: a Decimal, a
    date, a name that is no string. A part that is used many times is copied
    once, and one that holds itself gives a copy that does; in a set, that or
    too many sets in each other raises RecursionError."""
    copy, _ = as_json_with_reuse(value)
    return copy


def _plain_scalar(kind: str, value: Any) -> Any:
    """What a subclass of str, int or float holds, without its methods."""
    if kind == "string":
        return str.__str__(value)
    return float.__float__(value) if isinstance(value, float) else int.__index__(value)


def _copy_object(source: Any, target: Dict[str, Any], copy: Callable[[Any], Any]) -> None:
    for name, part in dict.items(source):
        target[str.__str__(name)] = copy(part)  # TypeError for no string
    if len(target) != dict.__len__(source):
        raise TypeError("two names in an object are the same text")


def json_equal(left: Any, right: Any) -> bool:
    """Whether two JSON values are equal: 1 and 1.0 are, 1 and true are not,
    at any depth. Each pair of containers is compared once, so values that
    share parts, or hold themselves, end. Raises TypeError for a value JSON
    does not have."""
    pending: List[Tuple[Any, Any]] = [(left, right)]
    compared = set()
    while pending:
        a, b = pending.pop()
        kind = _kind(a)
        if kind != _kind(b):
            return False
        if kind not in _CONTAINERS:
            if _scalar(kind, a) != _scalar(kind, b):
                return False
            continue
        if (id(a), id(b)) in compared:
            continue
        compared.add((id(a), id(b)))
        parts = _parts(kind, a, b)
        if parts is None:
            return False
        pending.extend(parts)
    return True


def _scalar(kind: str, value: Any) -> Any:
    """*value* in a form that Python compares and hashes as JSON does."""
    return comparable(value) if kind == "number" else value


def _parts(kind: str, a: Any, b: Any) -> Optional[Iterable[Tuple[Any, Any]]]:
    """The pairs that must be equal for two arrays or two objects to be, or
    None if they do not have the same length or the same names."""
    if len(a) != len(b):
        return None
    if kind == "array":
        return zip(a, b)
    return [(a[name], b[name]) for name in a] if a.keys() == b.keys() else None


def is_one_of(value: Any, allowed: List[Any]) -> bool:
    """Whether *value* is equal to one of the *allowed* JSON values."""
    return any(json_equal(value, other) for other in allowed)


def all_different(items: List[Any]) -> bool:
    """Whether no two of *items* are equal as JSON values. Raises TypeError
    for a value JSON does not have, ValueError for one that holds itself."""
    numbers: Dict[int, str] = {}
    contents: Dict[Hashable, str] = {}
    seen = set()
    for item in items:
        if _kind(item) in _CONTAINERS:
            _number_containers(item, numbers, contents)
        key = _key(item, numbers)
        if key in seen:
            return False
        seen.add(key)
    return True


def _key(value: Any, numbers: Dict[int, str]) -> Hashable:
    """What equal values share and different ones do not. *numbers* holds the
    number of each array and object, by its id.

    A number is written as text: Python gives many numbers one hash (0, and
    each multiple of 2**61 - 1), and a set of those is slow. The hash of a text
    is not known outside the process."""
    kind = _kind(value)
    if kind in _CONTAINERS:
        return numbers[id(value)]
    if kind != "number":
        return kind, value
    value = comparable(value)
    if isinstance(value, float):
        if not value.is_integer():
            return kind, repr(value)
        value = int(value)
    return kind, hex(value)  # str(value) has a limit of 4,300 digits


def _number_containers(root: Any, numbers: Dict[int, str], contents: Dict[Hashable, str]) -> None:
    """Give *root* and each array and object in it a number, the same one for
    the same content, the inner ones first. No recursion, so depth is not
    limited, and a part that is used many times is read once."""
    pending, opened = [root], set()
    while pending:
        value = pending[-1]
        if id(value) in numbers:
            pending.pop()
            continue
        is_array = _kind(value) == "array"
        parts = value if is_array else value.values()
        inner = [part for part in parts if _kind(part) in _CONTAINERS and id(part) not in numbers]
        if inner:
            if id(value) in opened:
                raise ValueError("a value that holds itself")
            opened.add(id(value))
            pending.extend(inner)
            continue
        keys = [_key(part, numbers) for part in parts]
        content: Hashable = tuple(keys) if is_array else frozenset(zip(value, keys))
        numbers[id(value)] = contents.setdefault(content, f"#{len(contents)}")


# -------------------------------------------------------------------- formats

# Compiled with re.ASCII: without it \d takes digits of other scripts.
_FULL_DATE = r"(\d{4})-(\d{2})-(\d{2})"
_FULL_TIME = r"(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))"
_IPV4_PART = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
# RFC 3986: [user@]host[:port], then a path, ?query and #fragment. The host is
# a name, or in brackets an IPv6 address (read by ipaddress) or an address of a
# later version. A % is only the start of %20 and the like.
_PLAIN = r"a-zA-Z0-9._~!$&'()*+,;=\-"
_ENCODED = r"%[0-9a-fA-F]{2}"
_HOST = rf"(?:\[(?:[vV][0-9a-fA-F]+\.[{_PLAIN}:]+|(?P<ipv6>[0-9a-fA-F:.]+))\]|(?:[{_PLAIN}]|{_ENCODED})+)"
_AUTHORITY = rf"(?:(?:[{_PLAIN}:]|{_ENCODED})*@)?{_HOST}(?::[0-9]*)?"
_REST = rf"(?:[{_PLAIN}:@/?]|{_ENCODED})*"

_DATE = re.compile(_FULL_DATE, re.ASCII)
_HTTP_URI = re.compile(rf"[Hh][Tt][Tt][Pp][Ss]?://{_AUTHORITY}(?:[/?]{_REST})?(?:#{_REST})?")
_DATE_TIME = re.compile(f"{_FULL_DATE}[Tt]{_FULL_TIME}", re.ASCII)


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


def _is_http_uri(text: str) -> bool:
    match = _HTTP_URI.fullmatch(text)
    if match is None or match["ipv6"] is None:
        return match is not None
    try:
        IPv6Address(match["ipv6"])
    except ValueError:
        return False
    return True


def _whole(pattern: str) -> Callable[[str], bool]:
    """A check that the whole text, a last newline too, is *pattern*."""
    compiled = re.compile(pattern)
    return lambda text: compiled.fullmatch(text) is not None


# The formats that are checked. Of ``uri`` only http and https are known.
_FORMATS: Mapping[str, Callable[[str], bool]] = {
    "email": _whole(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "uri": _is_http_uri,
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
