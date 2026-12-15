"""The statement a route is asked to verify must be text (GHSA-j4mp-cg2p-3fpf).

Several routes read their body as a plain object, so nothing checked the
type of what they took from it. A number, a boolean or a list sent as the
statement reached the engine, which failed on it, and the audit row, whose
hash then covered a value the database stores differently.
"""

from typing import Any, List, Mapping, Optional

from fastapi import HTTPException

from qwed_new.core.batch import VerificationType


def required_text(request: Mapping[str, Any], name: str, missing: Optional[str] = None) -> str:
    """``request[name]``, a non-empty string, or a 400: ``missing`` (by
    default "Missing '<name>'") when it is absent, null or empty, as the
    routes have always answered, and "'<name>' must be text" otherwise."""
    value = request.get(name)
    if value is None or value == "" or value is False or (type(value) in (int, float) and value == 0):
        # What "not value" refused before, with the same answer. An empty
        # list or object is not among them: it is not text, and says so.
        raise HTTPException(status_code=400, detail=missing or f"Missing '{name}'")
    if not isinstance(value, str):
        raise HTTPException(status_code=400, detail=f"'{name}' must be text")
    return value


def batch_items_refusal(items: List[Any]) -> Optional[str]:
    """Why a batch cannot be taken, or None: an item's ``query`` that is
    not text, or a ``type`` that is not one of the item types."""
    types = {member.value for member in VerificationType}
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            return f"Item {index} must be an object"
        if not isinstance(item.get("query", ""), str):
            return f"Item {index}: 'query' must be text"
        kind = item.get("type", "natural_language")
        if not isinstance(kind, str) or kind not in types:
            return f"Item {index}: unknown 'type'"
    return None
