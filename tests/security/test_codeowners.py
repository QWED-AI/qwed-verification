"""#703: the files that decide how QWED is checked and released have an owner.

GitHub reads .github/CODEOWNERS. These tests keep the file to a simple form
(root-anchored paths, one owner) and check it against the repository: every
line names a path that exists, and the paths #703 lists stay covered, so a
rename or a typo cannot leave one of them without an owner unnoticed.
"""
import re
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
OWNER = "@rahuldass19"

# One sample file under each path #703 names.
COVERED = [
    ".github/CODEOWNERS",
    ".github/workflows/ci.yml",
    ".github/dependabot.yml",
    "evals/run.py",
    "evals/cases/sql.json",
    "scripts/check_boundary.py",
    ".qwed.yml",
    "tests/security/test_codeowners.py",
    "pyproject.toml",
    "requirements.txt",
    "requirements-server.txt",
    "sdk-ts/package-lock.json",
]

NOT_COVERED = [
    "src/qwed_new/core/batch.py",
    "tests/test_evals.py",
    "docs/README.md",
    "evals.md",  # not the evals/ directory
    "sdk-ts/evals/cases/sql.json",  # an evals/ that is not at the root
    "docs/.github/CODEOWNERS",
    "Evals/cases/sql.json",  # paths are case-sensitive
]


def _patterns():
    lines = CODEOWNERS.read_text(encoding="utf-8").splitlines()
    return [line.split() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def _owned(path, pattern):
    """GitHub's matching, for the root-anchored forms this file uses."""
    rule = pattern[1:]
    if rule.endswith("/"):
        return path.startswith(rule)
    if "*" in rule:
        return fnmatchcase(path, rule) and "/" not in path
    return path == rule or path.startswith(rule + "/")


def _owner_of(path):
    owners = [entry[1:] for entry in _patterns() if _owned(path, entry[0])]
    return owners[-1] if owners else None  # the last matching line wins


def test_the_only_codeowners_file_is_in_dot_github():
    # GitHub uses the first of .github/, the root and docs/ that has one.
    assert CODEOWNERS.is_file()
    assert not (ROOT / "CODEOWNERS").exists()
    assert not (ROOT / "docs" / "CODEOWNERS").exists()


def test_every_line_is_a_root_path_with_the_maintainer_as_owner():
    entries = _patterns()
    assert entries
    for entry in entries:
        assert len(entry) == 2, entry
        pattern, owner = entry
        assert owner == OWNER, entry
        # Root-anchored, and none of the forms whose meaning is easy to misread.
        assert re.fullmatch(r"/[A-Za-z0-9._/*-]+", pattern), entry
        assert "**" not in pattern and "//" not in pattern, entry


def test_every_line_names_a_path_that_exists():
    for pattern, _owner in _patterns():
        rule = pattern[1:]
        if "*" in rule:
            assert any(ROOT.glob(rule)), pattern
        elif rule.endswith("/"):
            assert (ROOT / rule).is_dir(), pattern
        else:
            assert (ROOT / rule).is_file(), pattern


def test_the_paths_in_703_stay_covered():
    for path in COVERED:
        assert _owner_of(path) == [OWNER], path


def test_other_paths_are_not_covered():
    # Keeps the matcher above honest: it does not own everything.
    for path in NOT_COVERED:
        assert _owner_of(path) is None, path
