"""How the guards read a value that is not a string (#664).

A guard that answers ``verified`` for a value has to have read it. These
functions give the text of a value, and what a container holds. What they
cannot read, the guard reports as not read. The values are the caller's
objects, whose own methods may fail: that is not read either.
"""
from __future__ import annotations

import codecs
from array import array
from collections import UserString
from collections.abc import Callable, Mapping, Sequence, ValuesView
from collections.abc import Set as AbstractSet
from datetime import date, time, timedelta
from itertools import islice
from numbers import Number
from pathlib import PurePath
from typing import Any, NamedTuple
from uuid import UUID

# In place of a key: the item of a sequence, which has a position, and the
# item of a set, which has none (its order differs from process to process).
ITEM = object()
MEMBER = object()
_IN_SET = "[*]"

# Values with no text of their own (bool is a Number, datetime a date).
_NO_TEXT = (type(None), Number, date, time, timedelta, UUID)
_BYTES = (bytes, bytearray, memoryview, array)
_BOMS = (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_WIDE = ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")


class Texts(NamedTuple):
    """The readings of one value, and whether they are all it can say."""

    readings: tuple[str, ...]
    whole: bool = True


def is_a(value: Any, types: Any) -> bool:
    """``isinstance`` by the type *value* really has, not by the one its
    ``__class__`` names: an object that says it is a number is not read. False
    for a type that fails when it is asked."""
    try:
        return issubclass(type(value), types)
    except Exception:  # noqa: BLE001
        return False


def type_name(value: Any) -> str:
    """The name of the type of *value*, whatever its metaclass answers."""
    return str.__str__(type.__dict__["__name__"].__get__(type(value)))


def texts(value: Any) -> Texts | None:
    """The text of *value*: no reading for a number, a date or None, several
    for bytes. None when it is not a value with a text."""
    if is_a(value, str):
        return Texts((str.__str__(value),))  # not a subclass's own __str__
    if is_a(value, _NO_TEXT):
        return Texts(())
    held: tuple[str, ...] = ()
    try:
        if is_a(value, UserString):
            # A subclass can show another text than the one it holds.
            data = value.data
            if is_a(data, str):
                held = (str.__str__(data),)
            return Texts(tuple(dict.fromkeys((*held, str.__str__(str(value))))))
        if is_a(value, PurePath):
            return Texts((str(value),))
        if is_a(value, _BYTES):
            return _bytes_texts(memoryview(value).tobytes())
    except Exception:  # noqa: BLE001
        # It fails when it is read: what it holds is still searched.
        return Texts(held, whole=False)
    return None


def _bytes_texts(data: bytes) -> Texts:
    """Bytes in each Unicode encoding, and as UTF-8 without the bytes that are
    not text and without zero bytes. They are read in whole if they are UTF-8,
    or UTF-16 or UTF-32 that says so: other bytes may hold a text in another
    encoding, which none of the readings shows."""
    readings = [
        data.decode("utf-8", "replace"),
        data.replace(b"\0", b"").decode("utf-8", "ignore"),
        *(data.decode(encoding, "ignore") for encoding in _WIDE),
    ]
    whole = _decodes(data, "utf-8") or any(
        data.startswith(bom) and _decodes(data, "utf-32" if len(bom) == 4 else "utf-16") for bom in _BOMS
    )
    return Texts(tuple(dict.fromkeys(readings)), whole)


def _decodes(data: bytes, encoding: str) -> bool:
    try:
        data.decode(encoding)
    except UnicodeDecodeError:
        return False
    return True


def key_label(key: Any, index: int) -> str:
    """How a report names a mapping's *key*: as written if it is a string or a
    short number, else by its place. ``str`` of another key may be long, hold
    a secret or fail."""
    if is_a(key, str):
        return str.__str__(key)
    return str(key) if _is_short(key) else f"<key {index}>"


def _is_short(value: Any) -> bool:
    return value is None or type(value) in (bool, float) or (type(value) is int and value.bit_length() <= 64)


def name_label(name: Any) -> Any:
    """How a report names a thing whose *name* may be any value: the name if
    it is a string or a short number. ``str`` of another value may fail or not
    end."""
    plain = _plain_key(name)
    return plain if is_a(plain, str) or _is_short(plain) else "<name is not a string>"


def _plain_key(key: Any) -> Any:
    """A key that is a string as a plain string, a ``UserString`` with one
    text too, so a guard knows the field by its name. Any other key is read as
    a value."""
    if is_a(key, str):
        return str.__str__(key)
    read = texts(key) if is_a(key, UserString) else None
    return read.readings[0] if read is not None and read.whole and len(read.readings) == 1 else key


def entries(value: Any, limit: int) -> list[tuple[Any, Any]] | None:
    """What a mapping, a sequence or a set holds, as (key, item), with string
    keys as plain strings. None when it is something else, holds more than
    *limit* items or fails when it is read. An iterator is not read: that
    would take its items from the caller."""
    try:
        if is_a(value, Mapping):
            found = [(_plain_key(key), item) for key, item in islice(value.items(), limit + 1)]
        elif is_a(value, AbstractSet):
            found = [(MEMBER, item) for item in islice(value, limit + 1)]
        elif is_a(value, (Sequence, ValuesView)):
            found = [(ITEM, item) for item in islice(value, limit + 1)]
        else:
            return None
    except Exception:  # noqa: BLE001
        # It fails when it is read.
        return None
    return found if len(found) <= limit else None


def item_label(key: Any, index: int) -> str | None:
    """How a report names an item with no key, or None if *key* is a key."""
    if key is ITEM:
        return f"[{index}]"
    return _IN_SET if key is MEMBER else None


def in_report_order(found: list[Any], where: Callable[[Any], str], text: Callable[[Any], Any]) -> list[Any]:
    """What was *found*, by place and text if a part of it is in a set, whose
    own order differs from process to process; else as it was read."""
    if any(_IN_SET in where(one) for one in found):
        return sorted(found, key=lambda one: (where(one), text(one)))
    return found
