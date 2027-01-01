"""Shared heuristic for detecting math expressions in SDK integrations."""

import re

_DATE_PATTERN = re.compile(r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b")
_MATH_PATTERNS = (
    re.compile(r"\d+\s*[+\-*/]\s*\d+"),
    re.compile(r"=\s*\d+"),
    re.compile(r"\d+%"),
    re.compile(r"\b(?:sqrt|sin|cos|tan)\s*\(", re.IGNORECASE),
    re.compile(r"\bresult is \d+", re.IGNORECASE),
    re.compile(r"\bequals? \d+", re.IGNORECASE),
)


def contains_math(text: str) -> bool:
    """Return True when *text* appears to contain a mathematical expression."""
    cleaned = _DATE_PATTERN.sub(" ", text)
    return any(pattern.search(cleaned) for pattern in _MATH_PATTERNS)
