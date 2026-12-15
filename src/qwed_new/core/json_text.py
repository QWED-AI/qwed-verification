"""Reading JSON text that says one thing (GHSA-w56v-wqrj-8rxc).

JSON lets an object name a key twice, and says nothing of what that means.
Python's ``json`` keeps the last value; other readers keep the first. Text
with such an object therefore says one thing to QWED and another to whoever
reads it next: a signed Verification Context document with a second
``object`` written in front of the genuine one was read here as the genuine
document, and confirmed, while a first-wins reader saw the other statement.

Text that names a key twice in one object is refused, as the canonical
encoding already refuses it (#773). Nothing is ever read from it.
"""

import json
from typing import Any, List, Optional, Tuple

DUPLICATE_KEY = "The JSON text names a key twice in one object."
NESTED_TOO_DEEPLY = "The JSON text is nested too deeply to read."

# The most arrays and objects one inside another that text may hold. A bound
# of its own, not the interpreter's: how deep ``json`` reads before it raises
# RecursionError differs between Python versions (3.11 stops below a
# thousand; 3.15, the server image's, reads a hundred thousand), and a check
# that holds on one of them only is not a check. No request QWED reads is
# nested anywhere near this.
MAX_JSON_DEPTH = 256


class DuplicateKeyError(ValueError):
    """JSON text names a key twice in one object."""


def unique_keys(pairs: List[Tuple[str, Any]]) -> dict:
    """An ``object_pairs_hook`` for ``json.load`` and ``json.loads``: the
    object as a dict, or DuplicateKeyError if it names a key twice.

    Keys are compared as ``json`` compares them when it builds a dict, after
    escapes are read: a key and the same key written with an escape are one
    key, and keys that differ in case or in Unicode normalization are two.
    """
    value = dict(pairs)
    if len(value) != len(pairs):
        raise DuplicateKeyError(DUPLICATE_KEY)
    return value


class _TooDeep(Exception):
    """The text holds more than MAX_JSON_DEPTH containers one inside another."""


def _array_depth(array: list) -> int:
    """How many arrays and objects ``array`` holds one inside another,
    itself included, as the check read it: an object in it is the 1-tuple
    ``_only_check_keys`` left in its place. Walked level by level, not by
    recursion, so the answer does not depend on the stack."""
    deepest = 0
    depth = 0
    level = [array]
    while level:
        depth += 1
        if depth > deepest:
            deepest = depth
        inside = [child for node in level for child in node if type(child) is list or type(child) is tuple]
        objects = [child[0] for child in inside if type(child) is tuple]
        if objects and depth + max(objects) > deepest:
            deepest = depth + max(objects)
        if deepest > MAX_JSON_DEPTH:
            raise _TooDeep
        level = [child for child in inside if type(child) is list]
    return deepest


def _only_check_keys(pairs: List[Tuple[str, Any]]) -> Tuple[int]:
    """The ``object_pairs_hook`` of the check. The text is being checked,
    not read, so nothing of the object is kept but its depth, as a 1-tuple:
    ``json`` itself never makes a tuple, so one cannot be mistaken for a
    value of the text."""
    if len({key for key, _ in pairs}) != len(pairs):
        raise DuplicateKeyError(DUPLICATE_KEY)
    deepest = 0
    for _, value in pairs:
        kind = type(value)
        if kind is tuple:
            depth = value[0]
        elif kind is list:
            depth = _array_depth(value)
        else:
            continue
        if depth > deepest:
            deepest = depth
    if deepest >= MAX_JSON_DEPTH:
        raise _TooDeep
    return (deepest + 1,)


def json_text_refusal(text: Any) -> Optional[str]:
    """Why ``text`` (str or bytes, as ``json.loads`` takes it) must not be
    read as JSON, or None.

    Refused: text in which any object names a key twice, and text that
    holds more than MAX_JSON_DEPTH arrays and objects one inside another
    (or so many that this interpreter cannot read it at all). Text that is
    not JSON is not refused here: it says nothing, and whoever parses it
    next answers for that.

    Text with both faults is refused; which of the two is named is the one
    met first as the text is read, and reading stops there. An object is
    checked where it closes, for its keys and for its depth; arrays are
    counted where the object that holds them closes, or at the end of the
    text; and an interpreter that cannot read so deep stops where the
    nesting begins. Do not rely on which is named.
    """
    if not text:
        return None
    try:
        value = json.loads(text, object_pairs_hook=_only_check_keys)
        if type(value) is list:
            _array_depth(value)
    except DuplicateKeyError:
        return DUPLICATE_KEY
    except (_TooDeep, RecursionError):
        return NESTED_TOO_DEEPLY
    except ValueError:
        return None
    return None
