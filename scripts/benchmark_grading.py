"""Grade a model's written answer against a reference answer (issue #539).

Used by benchmark_finance.py, benchmark_hard.py and rescore_benchmarks.py.
"""

import re
from decimal import ROUND_HALF_UP, Decimal

from sympy import N, sympify

_NUMBER = r"(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?"
# A minus sign counts only when it is not a subtraction, so that the last
# number of "10-3" and of "10 - 3" is 3 and not -3.
_FINAL_NUMBER = re.compile(
    rf"(?P<sign>(?<![\w)])(?<![\d)%] )-\s*)?\$?(?P<value>{_NUMBER})"
    rf"(?:\s*/\s*(?P<divisor>{_NUMBER}))?\s*(?P<percent>%|per\s?cent\b)?",
    re.IGNORECASE,
)
_NEGATED = re.compile(r"(?:\b(?:not|never|cannot)|n['’]t)(?:\s+(?:a|an|the|be))*\s+$")


def add_references(dataset: list) -> None:
    """Calculate the reference of every numeric question from its expression.

    Only a keyword, such as "unsat", is written in the dataset itself.
    """
    for item in dataset:
        if "expected" not in item:
            # Exact fractions, so that 2.675 is rounded to 2.68 and not to 2.67
            exact = N(sympify(item["expression"], rational=True), 50)
            value = Decimal(str(exact)).quantize(Decimal("0.01"), ROUND_HALF_UP)
            item["expected"] = int(value) if value == int(value) else float(value)


def final_number(answer: str) -> Decimal | None:
    """The last number in an answer, or None when there is none.

    A model may show its working first ("$1500, then $11500"), so the last number
    is its answer. "8/3" is read as a fraction, and "5%" and "5 percent"
    as 0.05.
    """
    text = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", answer)
    # "10  - 3" is a subtraction too; "-3" on a line of its own is not.
    text = re.sub(r"\s+(?=-\s)|[^\S\n]+", " ", text)
    matches = list(_FINAL_NUMBER.finditer(text))
    if not matches:
        return None
    last = matches[-1]
    value = Decimal(last["value"])
    if last["divisor"]:
        divisor = Decimal(last["divisor"])
        if divisor == 0:
            return None
        value /= divisor
    if last["percent"]:
        value /= 100
    return -value if last["sign"] else value


def number_matches(answer: str, expected: float, tolerance: float) -> bool:
    """Whether the final number of an answer is within tolerance of the reference."""
    value = final_number(answer)
    return value is not None and is_close(value, expected, tolerance)


def is_close(value: Decimal, expected: float, tolerance: float) -> bool:
    """Compare in decimal, so that an answer exactly one cent off is one cent off."""
    return abs(value - Decimal(str(expected))) <= Decimal(str(tolerance))


def keyword_matches(answer: str, expected: str) -> bool:
    """Whether an answer contains the expected keyword as a whole word.

    "invalid" and "not valid" are not "valid". "March 1st" is "march 1", and
    "unsatisfiable" is "unsat".
    """
    ending = ""
    if expected[-1:].isdigit():
        ending = "(?:st|nd|rd|th)?"
    elif expected.lower() in ("sat", "unsat"):
        ending = "(?:isfiable)?"
    pattern = rf"(?<!\w){re.escape(expected.lower())}{ending}(?!\w)"
    text = answer.lower()
    return any(
        not _NEGATED.search(text[: match.start()])
        for match in re.finditer(pattern, text)
    )
