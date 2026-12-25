"""How the guards read a value that is not a string (#664).

A guard that answers ``verified`` for a value has to have read it. These
functions give the text of a value, and what a container holds. For anything
else they give None, and the guard answers that it was not read.
"""
from __future__ import annotations

from array import array
from collections import UserString
from collections.abc import Mapping, Sequence, Set, ValuesView
from datetime import date, time, timedelta
from itertools import islice
from numbers import Number
from pathlib import PurePath
from typing import Any
from uuid import UUID

# The key of an item that has none: of a list, a tuple or a set.
NO_KEY = object()

# Values with no text of their own (bool is a Number, datetime a date).
_NO_TEXT = (type(None), Number, date, time, timedelta, UUID)


def texts(value: Any) -> tuple[str, ...] | None:
    """The text of *value*, one entry for each way to read it: none for a
    number, a date or None. None when it is not a value with a text."""
    if isinstance(value, str):
        return (value,)
    if isinstance(value, _NO_TEXT):
        return ()
    if isinstance(value, (UserString, PurePath)):
        return (str(value),)
    if isinstance(value, (bytes, bytearray, memoryview, array)):
        try:
            data = value.tobytes() if isinstance(value, (memoryview, array)) else bytes(value)
        except ValueError:  # a released memoryview
            return None
        # As UTF-8, and with the bytes that are not text left out: the zero
        # bytes of UTF-16 and UTF-32, and bytes UTF-8 does not know.
        readings = (data.decode("utf-8", "replace"), data.replace(b"\0", b"").decode("utf-8", "ignore"))
        return tuple(dict.fromkeys(readings))
    return None


def key_label(key: Any, index: int) -> str:
    """How a report names a mapping's *key*: as written if it is a string or a
    short number, else by its place. ``str`` of another key may be long, hold
    a secret or fail."""
    if isinstance(key, str):
        return str(key)
    if key is None or isinstance(key, float) or (isinstance(key, int) and key.bit_length() <= 64):
        return str(key)
    return f"<key {index}>"


def entries(value: Any, limit: int) -> list[tuple[Any, Any]] | None:
    """What a mapping, a sequence or a set holds, as (key, item). None when it
    is something else, holds more than *limit* items or fails when it is read.
    An iterator is not read: that would take its items from the caller."""
    try:
        if isinstance(value, Mapping):
            found = [(key, item) for key, item in islice(value.items(), limit + 1)]
        elif isinstance(value, (Sequence, Set, ValuesView)):
            found = [(NO_KEY, item) for item in islice(value, limit + 1)]
        else:
            return None
    except Exception:  # noqa: BLE001 - the caller's own container: not read, so not passed
        return None
    return found if len(found) <= limit else None
