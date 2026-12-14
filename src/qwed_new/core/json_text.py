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


class _Object(tuple):
    """What the check keeps of an object: the arrays and objects in it."""


def _only_check_keys(pairs: List[Tuple[str, Any]]) -> _Object:
    # The text is being checked, not read: no key and no scalar is kept,
    # only what can nest further.
    if len({key for key, _ in pairs}) != len(pairs):
        raise DuplicateKeyError(DUPLICATE_KEY)
    return _Object(value for _, value in pairs if isinstance(value, (list, _Object)))


def _nested_deeper_than(value: Any, limit: int) -> bool:
    """Whether ``value``, as the check read it, holds more than ``limit``
    arrays and objects one inside another. Walked with a list of its own,
    not by recursion, so the answer does not depend on the stack."""
    pending = [(value, 1)]
    while pending:
        node, depth = pending.pop()
        if not isinstance(node, (list, _Object)):
            continue
        if depth > limit:
            return True
        pending.extend((child, depth + 1) for child in node if isinstance(child, (list, _Object)))
    return False


def json_text_refusal(text: Any) -> Optional[str]:
    """Why ``text`` (str or bytes, as ``json.loads`` takes it) must not be
    read as JSON, or None.

    Refused: text in which any object names a key twice, and text that
    holds more than MAX_JSON_DEPTH arrays and objects one inside another
    (or so many that this interpreter cannot read it at all). Text that is
    not JSON is not refused here: it says nothing, and whoever parses it
    next answers for that.
    """
    if not text:
        return None
    try:
        value = json.loads(text, object_pairs_hook=_only_check_keys)
    except DuplicateKeyError:
        return DUPLICATE_KEY
    except RecursionError:
        return NESTED_TOO_DEEPLY
    except ValueError:
        return None
    if _nested_deeper_than(value, MAX_JSON_DEPTH):
        return NESTED_TOO_DEEPLY
    return None
