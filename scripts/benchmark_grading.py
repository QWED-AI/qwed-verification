"""Grade a model's written answer against a reference answer (issue #539).

Used by benchmark_finance.py, benchmark_hard.py and rescore_benchmarks.py.
"""

import re
from typing import Optional

_NUMBER = r"(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?"
# A minus sign counts only when no digit, letter or bracket comes before it,
# so that the last number of "10-3" is 3 and not -3.
_FINAL_NUMBER = re.compile(
    rf"(?P<sign>(?<![\w)])-\s*)?\$?(?P<value>{_NUMBER})"
    rf"(?:\s*/\s*(?P<divisor>{_NUMBER}))?\s*(?P<percent>%)?",
    re.IGNORECASE,
)


def final_number(answer: str) -> Optional[float]:
    """The last number in an answer, or None when there is none.

    A model may show its working first ("$1500, then $11500"), so the last number
    is its answer. "8/3" is read as a fraction and "5%" as 0.05.
    """
    without_separators = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", answer)
    matches = list(_FINAL_NUMBER.finditer(without_separators))
    if not matches:
        return None
    last = matches[-1]
    value = float(last["value"])
    if last["divisor"]:
        divisor = float(last["divisor"])
        if divisor == 0:
            return None
        value /= divisor
    if last["percent"]:
        value /= 100
    return -value if last["sign"] else value


def number_matches(answer: str, expected: float, tolerance: float) -> bool:
    """Whether the final number of an answer is within tolerance of the reference."""
    value = final_number(answer)
    return value is not None and abs(value - expected) <= tolerance


def keyword_matches(answer: str, expected: str) -> bool:
    """Whether an answer contains the expected keyword as a whole word.

    "invalid" is not "valid", and "incorrect" is not "correct".
    """
    pattern = rf"(?<!\w){re.escape(expected.lower())}(?!\w)"
    return re.search(pattern, answer.lower()) is not None
