"""Checks for a release's soundness eval report (#705).

The release workflows run two commands:

    python -m evals.release_check draft --tag vX.Y.Z --releases releases.json

        Finds the draft release with that tag in the list of releases from
        the GitHub API (``gh api --paginate --slurp``), and prints the commit
        it targets. eval.yml runs the eval on that commit and attaches the
        report to the draft.

    python -m evals.release_check report --report eval-results.json --commit SHA

        Checks a release's report: it is for the release's own commit, it
        ran at least one case, every case has an id and one of the runner's
        outcomes, the totals agree with the cases, and there are no false
        accepts and no engine errors. eval.yml runs it before it attests the
        report, and eval-gate.yml after ``gh attestation verify`` has checked
        that eval.yml on main made the file. Both run the copy on main.

Each command exits 0 when the check passes, and 1 with the reasons when it
does not. It reads only the file it is given; it starts no process and makes
no request.
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPORT_ASSET = "eval-results.json"

# The tags the release workflows accept: vX.Y.Z with an optional pre-release
# part, as publish-sdks.yml checks before it tags the Go SDK. ASCII digits
# only: \d also matches the digits of other scripts.
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
# A full commit id as the GitHub API and GITHUB_SHA give it.
COMMIT = re.compile(r"[0-9a-f]{40}")

# eval.yml writes a report of about 100 KB, and the list of releases is a few
# MB; a file far larger than that is neither.
MAX_REPORT_BYTES = 10_000_000
MAX_RELEASES_BYTES = 50_000_000

# The outcomes evals/run.py gives a case, and those a release report must not
# hold. A case with any other outcome, or none, has not been shown to pass.
OUTCOMES = ("proved", "not_proved", "caught", "false_accept", "error")
FAILING_OUTCOMES = ("false_accept", "error")


class CheckError(Exception):
    """A check that cannot pass; ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # json.loads keeps the last of two equal keys; a report that says a field
    # twice is refused instead of read one way.
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise CheckError(f"the JSON names {key!r} twice in one object")
        seen.add(key)
    return dict(pairs)


def _refuse_constant(name: str) -> Any:
    # json.loads accepts NaN and Infinity, which are not JSON.
    raise CheckError(f"the JSON holds {name}, which is not a JSON number")


def load_json(path: Path, limit: int) -> Any:
    """The JSON in ``path``, refused if it is over ``limit`` bytes or not strict JSON."""
    try:
        size = path.stat().st_size
        if size > limit:
            raise CheckError(f"{path.name} is {size:,} bytes, over the {limit:,} a valid file can be")
        data = path.read_bytes()
    except OSError as exc:
        raise CheckError(f"cannot read {path}: {exc.strerror}") from exc
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckError(f"{path.name} is not UTF-8 text") from exc
    try:
        return json.loads(text, object_pairs_hook=_object_without_duplicate_keys, parse_constant=_refuse_constant)
    except json.JSONDecodeError as exc:
        raise CheckError(f"{path.name} is not JSON (line {exc.lineno}, column {exc.colno}: {exc.msg})") from exc


def _releases(pages: Any) -> list[dict[str, Any]]:
    """The releases in ``gh api --paginate --slurp`` output: a list of pages, each a list of releases."""
    if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
        raise CheckError("the releases file is not a list of pages of releases")
    releases = [release for page in pages for release in page]
    if not all(isinstance(release, dict) for release in releases):
        raise CheckError("the releases file holds an entry that is not a release")
    return releases


def find_draft(pages: Any, tag: str) -> str:
    """The commit the draft release ``tag`` targets, if a report can be added to it."""
    if not TAG.fullmatch(tag):
        raise CheckError(f"{tag!r} is not a release tag (vX.Y.Z)")
    matches = [release for release in _releases(pages) if release.get("tag_name") == tag]
    if not matches:
        raise CheckError(f"no release has the tag {tag}; create the release as a draft first")
    if len(matches) > 1:
        raise CheckError(f"{len(matches)} releases have the tag {tag}; keep one")
    release = matches[0]
    if release.get("draft") is not True:
        raise CheckError(f"the release {tag} is not a draft; its report must be attached before it is published")
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise CheckError(f"the release {tag} has no list of assets")
    if any(isinstance(asset, dict) and asset.get("name") == REPORT_ASSET for asset in assets):
        raise CheckError(
            f"the draft {tag} already has {REPORT_ASSET}; a report is never replaced, "
            "so delete it from the draft to run the eval again"
        )
    target = release.get("target_commitish")
    if not isinstance(target, str) or not COMMIT.fullmatch(target):
        raise CheckError(
            f"the draft {tag} targets {target!r}; choose a commit as its target, "
            "since a branch can move before the release is published"
        )
    return target


def _is_count(value: Any) -> bool:
    # bool is a subclass of int in Python, and False == 0: a count must be an int itself.
    return type(value) is int and value >= 0


def _ids(cases: list[dict[str, Any]]) -> str:
    # Enough ids to find the cases; a report can hold hundreds.
    ids = [str(case.get("id")) for case in cases]
    return ", ".join(ids[:20]) + (f" and {len(ids) - 20} more" if len(ids) > 20 else "")


def _case_problems(cases: Any, totals: dict[str, Any]) -> list[str]:
    """What is wrong with the report's list of cases, checked against its totals."""
    if not isinstance(cases, list) or not all(isinstance(case, dict) for case in cases):
        return ["the report has no list of cases"]
    problems = []
    if len(cases) != totals.get("cases"):
        problems.append(f"the report lists {len(cases)} cases but its totals say {totals.get('cases')!r}")
    unknown = [case for case in cases if not isinstance(case.get("id"), str) or case.get("outcome") not in OUTCOMES]
    if unknown:
        problems.append(f"cases with no id, or an outcome the runner does not give: {_ids(unknown)}")
    for outcome in OUTCOMES:
        listed = sum(case.get("outcome") == outcome for case in cases)
        counted = totals.get(outcome)
        if not _is_count(counted) or counted != listed:
            problems.append(f"the totals count {counted!r} for {outcome}, but {listed} cases have that outcome")
    for outcome in FAILING_OUTCOMES:
        failing = [case for case in cases if case.get("outcome") == outcome]
        if failing:
            problems.append(f"cases with the outcome {outcome}: {_ids(failing)}")
    return problems


def check_report(report: Any, commit: str) -> list[str]:
    """What stops ``report`` from passing for a release of ``commit``; empty when it passes."""
    if not COMMIT.fullmatch(commit):
        raise CheckError(f"{commit!r} is not a full commit id")
    if not isinstance(report, dict):
        return ["the report is not a JSON object"]
    problems = []
    if report.get("commit") != commit:
        problems.append(f"the report is for commit {report.get('commit')!r}, not the release's commit {commit}")
    totals = report.get("totals")
    if not isinstance(totals, dict):
        return [*problems, "the report has no totals"]
    total = totals.get("cases")
    if not _is_count(total) or total < 1:
        problems.append(f"the report ran {total!r} cases; it must run at least one")
    for outcome in FAILING_OUTCOMES:
        value = totals.get(outcome)
        if not _is_count(value) or value != 0:
            problems.append(f"the report counts {value!r} for {outcome}; it must be 0")
    problems.extend(_case_problems(report.get("cases"), totals))
    return problems


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Checks for a release's soundness eval report.")
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("draft", help="print the commit a draft release targets")
    draft.add_argument("--tag", required=True, help="the draft release's tag (vX.Y.Z)")
    draft.add_argument("--releases", required=True, type=Path, help="gh api --paginate --slurp output for /releases")
    report = commands.add_parser("report", help="check a release's eval report")
    report.add_argument("--report", required=True, type=Path, help=f"the release's {REPORT_ASSET}")
    report.add_argument("--commit", required=True, help="the release's commit (GITHUB_SHA)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "draft":
            print(find_draft(load_json(args.releases, MAX_RELEASES_BYTES), args.tag))
            return 0
        report = load_json(args.report, MAX_REPORT_BYTES)
        problems = check_report(report, args.commit)
    except CheckError as exc:
        print(f"error: {exc.reason}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1
    totals = report["totals"]
    print(f"The eval report passes: commit {args.commit}, {totals['cases']} cases, 0 false accepts, 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
