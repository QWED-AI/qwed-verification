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


class DuplicateKeyError(ValueError):
    """JSON text names a key twice in one object."""


def unique_keys(pairs: List[Tuple[str, Any]]) -> dict:
    """An ``object_pairs_hook`` for ``json.load`` and ``json.loads``: the
    object as a dict, or DuplicateKeyError if it names a key twice.

    Keys are compared as ``json`` compares them when it builds a dict, after
    escapes are read: ``"a"`` and ``"\u0061"`` are one key, and keys that
    differ in case or in Unicode normalization are two.
    """
    value = dict(pairs)
    if len(value) != len(pairs):
        raise DuplicateKeyError(DUPLICATE_KEY)
    return value


def _only_check_keys(pairs: List[Tuple[str, Any]]) -> None:
    # Nothing is kept: the text is being checked, not read.
    if len({key for key, _ in pairs}) != len(pairs):
        raise DuplicateKeyError(DUPLICATE_KEY)


def json_text_refusal(text: Any) -> Optional[str]:
    """Why ``text`` (str or bytes, as ``json.loads`` takes it) must not be
    read as JSON, or None.

    Refused: text in which any object names a key twice, and text nested
    too deeply to check. Text that is not JSON at all is not refused here:
    it says nothing, and whoever parses it next answers for that.
    """
    if not text:
        return None
    try:
        json.loads(text, object_pairs_hook=_only_check_keys)
    except DuplicateKeyError:
        return DUPLICATE_KEY
    except RecursionError:
        return NESTED_TOO_DEEPLY
    except ValueError:
        return None
    return None
