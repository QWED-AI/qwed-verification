"""Shared heuristic for detecting math expressions in SDK integrations."""

import re

_DATE_PATTERN = re.compile(
    r"\b(?:\d{4}([-/.])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])"
    r"|(?:0?[1-9]|1[0-2])([-/.])(?:0?[1-9]|[12]\d|3[01])\2\d{4}"
    r"|(?:0?[1-9]|[12]\d|3[01])([-/.])(?:0?[1-9]|1[0-2])\3\d{4})(?!\d)"
)
_MATH_PATTERNS = (
    re.compile(r"\d[\s)]*[+\-*/][\s(]*(?:[-+][\s(]*)?\d"),
    re.compile(r"=[\s(]*(?:[-+][\s(]*)?\d"),
    re.compile(r"\d%"),
    re.compile(r"\b(?:sqrt|sin|cos|tan)\s*\(", re.IGNORECASE),
    re.compile(r"\bresult is [-+]?\d", re.IGNORECASE),
    re.compile(r"\bequals? [-+]?\d", re.IGNORECASE),
)


def contains_math(text: str) -> bool:
    """Return True when *text* appears to contain a mathematical expression."""
    cleaned = _DATE_PATTERN.sub(" ", text)
    return any(pattern.search(cleaned) for pattern in _MATH_PATTERNS)
