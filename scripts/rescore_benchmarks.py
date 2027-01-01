"""Grade the stored finance and hard answers again, without calling a model.

Run this after a reference answer or the grading changes:

    python scripts/rescore_benchmarks.py
"""

import json
from collections import Counter
from pathlib import Path

from benchmark_finance import FINANCE_DATASET, FINANCE_TOLERANCE, verify_with_qwed
from benchmark_grading import number_matches
from benchmark_hard import HARD_DATASET, verify_answer

BENCHMARKS = Path(__file__).resolve().parent.parent / "benchmarks"


def _check_complete(stored: dict, dataset: list) -> None:
    """Refuse a run with a missing answer.

    The suites count a failed model call as wrong but store no answer for it, so
    a recount of the stored answers would drop it and raise the score.
    """
    ids = sorted(detail["id"] for detail in stored["results"]["details"])
    if ids != sorted(item["id"] for item in dataset):
        raise ValueError("The stored answers do not cover every question once; run the suite again.")


def _summarise(stored: dict, group: str) -> None:
    """Recount the totals in place from the graded answers."""
    details = stored["results"]["details"]
    correct = Counter(d[group] for d in details if d["correct"])
    wrong = Counter(d[group] for d in details if not d["correct"])
    for name, counts in stored["results"][f"by_{group}"].items():
        counts["correct"] = correct[name]
        counts["wrong"] = wrong[name]
        if "qwed_caught" in counts:
            counts["qwed_caught"] = wrong[name]
    accuracy = 100 * sum(correct.values()) / len(details)
    stored["claude_accuracy"] = f"{accuracy:.1f}%"


def rescore_finance(stored: dict) -> dict:
    """Grade the stored finance answers against the current references."""
    _check_complete(stored, FINANCE_DATASET)
    items = {item["id"]: item for item in FINANCE_DATASET}
    for detail in stored["results"]["details"]:
        item = items[detail["id"]]
        detail["expected"] = str(item["expected"])
        calculated, _ = verify_with_qwed(item["expression"], item["expected"])
        detail["qwed_answer"] = str(calculated)
        detail["correct"] = number_matches(
            detail["claude_answer"], item["expected"], FINANCE_TOLERANCE
        )
    _summarise(stored, "category")
    return stored


def rescore_hard(stored: dict) -> dict:
    """Grade the stored hard answers against the current references."""
    _check_complete(stored, HARD_DATASET)
    items = {item["id"]: item for item in HARD_DATASET}
    for detail in stored["results"]["details"]:
        item = items[detail["id"]]
        detail["trap"] = item["trap"]
        detail["expected"] = str(item["expected"])
        _, detail["correct"] = verify_answer(
            detail["claude"], item["expected"], item["expression"]
        )
    _summarise(stored, "domain")
    return stored


if __name__ == "__main__":
    for suite, rescore in (("finance", rescore_finance), ("hard", rescore_hard)):
        path = BENCHMARKS / f"{suite}_benchmark_results.json"
        result = rescore(json.loads(path.read_text(encoding="utf-8")))
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"{suite}: {result['claude_accuracy']} ({path.name})")
