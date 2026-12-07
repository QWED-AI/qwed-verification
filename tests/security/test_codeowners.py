"""#703: the files that decide how QWED is checked and released have an owner.

GitHub reads .github/CODEOWNERS. These tests keep the file to a simple form
(root-anchored paths, one owner), hold the reviewed list of its paths, and
check it against the repository: every path exists, and the paths #703 lists
stay covered, so a rule cannot be dropped, narrowed or left owning nothing
unnoticed.
"""
import re
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
OWNER = "@rahuldass19"

# Every rule in .github/CODEOWNERS, in order. Both files are owned, so a
# change to one shows up in review together with the other.
RULES = [
    "/.github/",
    "/.circleci/",
    "/.buildkite/",
    "/evals/",
    "/scripts/",
    "/.qwed.*",
    "/tests/security/",
    "/conftest.py",
    "/tests/conftest.py",
    "/pytest.ini",
    "/sonar-project.properties",
    "/.gitattributes",
    "/.coderabbit.yaml",
    "/QWED_RULES.md",
    "/pyproject.toml",
    "/requirements.in",
    "/requirements.txt",
    "/requirements-server.txt",
    "/requirements-image-tools.in",
    "/requirements-image-tools.txt",
    "/requirements-release-tools.in",
    "/requirements-release-tools.txt",
    "/sdk-ts/package.json",
    "/sdk-ts/package-lock.json",
    "/sdk-go/go.mod",
    "/sdk-rust/Cargo.toml",
    "/Dockerfile",
    "/.dockerignore",
    "/docker/",
    "/deploy/",
    "/action.yml",
    "/action_entrypoint.py",
]

# One file under each path #703 names, and a few of the others.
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
    "requirements-image-tools.txt",
    "requirements-release-tools.txt",
    "docker/crosshair-sandbox/requirements.txt",
    "sdk-ts/package-lock.json",
    "docker/crosshair-sandbox/Dockerfile",
    "deploy/kubernetes/deployment.yaml",
]

NOT_COVERED = [
    "src/qwed_new/core/batch.py",
    "tests/test_evals.py",
    "docs/README.md",
    "GOVERNANCE.md",  # documents, but does not decide, how changes are made
    "evals.md",  # not the evals/ folder
    "sdk-ts/evals/cases/sql.json",  # an evals/ folder that is not at the root
    "sub/.qwed.yml",  # the wildcard is root-anchored too
    "docs/.github/CODEOWNERS",
    "Evals/cases/sql.json",  # paths are case-sensitive
    # Not installed by CI, Dependabot or a release.
    "tests/advanced_audit/requirements.txt",
]


def _patterns():
    lines = CODEOWNERS.read_text(encoding="utf-8").splitlines()
    return [line.split() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def _owned(path, pattern):
    """GitHub's matching for a root-anchored rule: a wildcard stays within one
    folder name, and a rule that matches a folder owns everything in it."""
    rule = pattern[1:]
    folder_only = rule.endswith("/")
    rule_parts = rule.rstrip("/").split("/")
    parts = path.split("/")
    if len(parts) < len(rule_parts) + folder_only:
        return False
    return all(fnmatchcase(part, want) for part, want in zip(parts, rule_parts))


def _owners_of(path):
    """The owners on the last line that matches (GitHub's rule), or None."""
    matches = [entry[1:] for entry in _patterns() if _owned(path, entry[0])]
    return matches[-1] if matches else None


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
        assert "**" not in pattern, entry
        assert "//" not in pattern, entry


def test_the_rules_are_the_reviewed_list():
    assert [entry[0] for entry in _patterns()] == RULES


def test_every_line_names_a_path_that_exists():
    for pattern in RULES:
        rule = pattern[1:]
        if "*" in rule:
            assert any(ROOT.glob(rule)), pattern
        elif rule.endswith("/"):
            assert (ROOT / rule).is_dir(), pattern
        else:
            assert (ROOT / rule).is_file(), pattern


def test_the_paths_in_703_stay_covered():
    for path in COVERED:
        assert _owners_of(path) == [OWNER], path


def test_other_paths_are_not_covered():
    # Keeps the matcher honest: it does not own everything.
    for path in NOT_COVERED:
        assert _owners_of(path) is None, path


def test_the_matcher_follows_githubs_rules_for_these_forms():
    cases = [
        ("/a/", "a/b.yml", True),
        ("/a/", "a/b/c.yml", True),
        ("/a/", "a", False),  # a file named a is not the folder a/
        ("/a", "a", True),
        ("/a", "a/b.yml", True),  # a rule that names a folder owns its files
        ("/a", "ab", False),
        ("/a/*.yml", "a/b.yml", True),
        ("/a/*.yml", "a/b/c.yml", False),  # a wildcard does not cross a folder
        ("/a/*.yml", "b/a/c.yml", False),
        ("/.qwed.*", ".qwed.yaml", True),
        ("/.qwed.*", ".qwed", False),
    ]
    for pattern, path, expected in cases:
        assert _owned(path, pattern) is expected, (pattern, path)
