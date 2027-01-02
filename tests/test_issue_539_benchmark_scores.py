"""The published benchmark scores use right references and right grading (#539).

Five finance references and one hard reference were wrong, and the hard
grader read the first number of an answer. Two wrong answers were published
as correct, and five correct ones as wrong.
"""

import copy
import json
import re
import sys
from datetime import date
from decimal import ROUND_HALF_UP, Decimal, localcontext
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import benchmark_finance
    import benchmark_grading
    import benchmark_hard
    import rescore_benchmarks
finally:
    sys.path.remove(str(ROOT / "scripts"))

FINANCE = {item["id"]: item for item in benchmark_finance.FINANCE_DATASET}
HARD = {item["id"]: item for item in benchmark_hard.HARD_DATASET}


def _payment(principal: str, yearly_rate: str, months: int) -> Decimal:
    rate = Decimal(yearly_rate) / 12
    growth = (1 + rate) ** months
    return Decimal(principal) * rate * growth / (growth - 1)


def _finance_answers() -> dict:
    """Every finance answer, worked out from the question and not the script."""
    d = Decimal
    monthly = _payment("50000", "0.06", 120)
    balance = d(50000)
    for _ in range(24):
        balance = balance * (1 + d("0.005")) - monthly
    return {
        1: d(10000) * (1 + d("0.05") / 12) ** 36,
        2: d(5000) * (1 + d("0.0365") / 365) ** 365,
        3: d(1000) * (d("0.08") * 5).exp(),
        4: d(72) / 6,
        5: _payment("200000", "0.06", 360),
        6: _payment("25000", "0.045", 60),
        7: _payment("100000", "0.05", 180) * 180 - 100000,
        8: balance,
        9: d(10000) * d("0.10") + d(30000) * d("0.12") + d(35000) * d("0.22"),
        10: d("299.99") * d("1.0825"),
        11: d("86.50") * d("0.18"),
        12: sum(d(3000) / d("1.1") ** year for year in range(1, 6)) - 10000,
        13: d(50000) / d("1.07") ** 10,
        14: d(1000) * d("0.92") * d("1.09"),
        15: d(500000) / 750000,
    }


@pytest.mark.parametrize("item_id", sorted(FINANCE))
def test_finance_reference_is_the_answer_to_its_question(item_id):
    with localcontext() as context:
        context.prec = 50
        exact = _finance_answers()[item_id]
        answer = exact.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    assert Decimal(str(FINANCE[item_id]["expected"])) == answer


# The answer to every numeric hard question, worked out by hand.
HARD_ANSWERS = {
    1: 1, 2: 100, 3: 2.67, 4: 100, 5: 210, 7: 0.3, 8: 11500, 9: 4, 10: 16,
    26: 10, 27: 6, 30: 1, 35: 1, 37: 1000, 38: 1, 39: 98, 40: 0.05,
}


def test_hard_reference_is_the_answer_to_its_question():
    numeric = {i: q["expected"] for i, q in HARD.items() if not isinstance(q["expected"], str)}
    assert numeric == HARD_ANSWERS


def test_references_are_calculated_from_the_expression():
    dataset = [
        {"expression": "3 * 4"},
        {"expression": "10 / 3"},
        {"expression": "2.675"},
        {"expression": "-2.675"},
        {"expression": "False", "expected": "unsat"},
    ]
    benchmark_grading.add_references(dataset)
    assert [str(item["expected"]) for item in dataset] == ["12", "3.33", "2.68", "-2.68", "unsat"]


def test_a_defect_89_days_into_a_90_day_warranty_is_covered():
    days = (date(2027, 2, 28) - date(2026, 12, 1)).days
    assert days == 89
    assert HARD[29]["expected"] == "covered"


@pytest.mark.parametrize(
    "answer, value",
    [
        ("11500", 11500),
        ("$1500, then $11500", 11500),
        ("$1,500, then $11,500.50.", 11500.5),
        ("1,234,567", 1234567),
        ("f=212\nc=100", 100),
        ("variance = 8/3\n\n8/3", 8 / 3),
        ("5%", 0.05),
        ("-2.5", -2.5),
        ("npv is -$100", -100),
        ("10-3", 3),
        ("10 - 3", 3),
        ("10  - 3", 3),
        ("10\n- 3", 3),
        ("The change from 10:\n-3", -3),
        ("10\n-3", -3),
        ("(10 + 2) - 3", 3),
        ("the result is -3", -3),
        ("x = - 3", -3),
        ("5 percent", 0.05),
        ("5 per cent", 0.05),
        (".5", 0.5),
        ("1.5e3", 1500),
        ("1/0", None),
        ("undefined", None),
        ("", None),
    ],
)
def test_final_number(answer, value):
    number = benchmark_grading.final_number(answer)
    assert number == (None if value is None else pytest.approx(Decimal(str(value))))


@pytest.mark.parametrize(
    "answer, matches",
    [("11614.73", True), ("11614.71", True), ("11614.731", False), ("11614.70", False)],
)
def test_an_answer_exactly_one_cent_off_is_within_one_cent(answer, matches):
    assert benchmark_grading.number_matches(answer, 11614.72, 0.01) is matches


@pytest.mark.parametrize(
    "answer, expected, matches",
    [
        ("valid", "valid", True),
        ("Valid.", "valid", True),
        ("invalid", "valid", False),
        ("incorrect", "correct", False),
        ("disagree", "agree", False),
        ("unsat", "sat", False),
        ("Unsatisfiable.", "unsat", True),
        ("satisfiable", "sat", True),
        ("unsatisfiable", "sat", False),
        ("not satisfiable", "sat", False),
        ("satisfied", "sat", False),
        ("sometimes false", "sometimes false", True),
        ("on_time", "on_time", True),
        ("not valid", "valid", False),
        ("the argument isn't a valid one", "valid", False),
        ("this cannot be correct", "correct", False),
        ("not invalid but valid", "valid", True),
        ("march 1st", "march 1", True),
        ("march 15", "march 1", False),
    ],
)
def test_keyword_is_matched_as_a_whole_word(answer, expected, matches):
    assert benchmark_grading.keyword_matches(answer, expected) is matches


def _stored(suite: str) -> dict:
    path = ROOT / "benchmarks" / f"{suite}_benchmark_results.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "suite, rescore, wrong_ids",
    [
        ("finance", rescore_benchmarks.rescore_finance, [2, 6, 8, 9, 13, 14]),
        ("hard", rescore_benchmarks.rescore_hard, [11, 16, 34]),
    ],
)
def test_published_score_is_what_the_stored_answers_get(suite, rescore, wrong_ids):
    stored = _stored(suite)
    details = stored["results"]["details"]
    stale = copy.deepcopy(stored)
    for group in ("by_category", "by_domain"):
        for counts in stale["results"].get(group, {}).values():
            counts.update(dict.fromkeys(counts.keys() - {"total"}, -1))
    assert rescore(stale) == stored, "run scripts/rescore_benchmarks.py"
    assert [d["id"] for d in details if not d["correct"]] == wrong_ids

    readme = (ROOT / "benchmarks" / "README.md").read_text(encoding="utf-8")
    score = f"{len(details) - len(wrong_ids)}/{len(details)}"
    assert re.search(rf"^\| {suite} \| {score} \|$", readme, re.MULTILINE)


@pytest.mark.parametrize(
    "suite, rescore",
    [
        ("finance", rescore_benchmarks.rescore_finance),
        ("hard", rescore_benchmarks.rescore_hard),
    ],
)
@pytest.mark.parametrize("change", ["missing", "twice"])
def test_a_run_without_every_answer_is_not_rescored(suite, rescore, change):
    stored = _stored(suite)
    details = stored["results"]["details"]
    failed = details.pop()
    if change == "twice":
        details.append(copy.deepcopy(details[0]))
    before = copy.deepcopy(stored)
    with pytest.raises(ValueError, match="cover every question"):
        rescore(stored)
    assert stored == before, failed["id"]
