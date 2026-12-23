"""#842: the README's "Action or QWED Security?" table, held to the code.

Only the Action's column can be checked here: the other one is taken from the
QWED Security Marketplace listing.
"""

import pytest

import action_entrypoint as entry
from tests.test_issue_841_scan_verdict import (  # noqa: F401
    CLEAN,
    FOUND,
    ROOT,
    _document,
    modes,
    scan,
)

README = (ROOT / "README.md").read_text(encoding="utf-8")


def _rows():
    """The table: row name -> (the Action's cell, QWED Security's cell)."""
    section = README[README.index("### Action or QWED Security?"):]
    section = section[:section.index("\n## ")]
    cells = [[cell.strip() for cell in line.strip("|").split("|")]
             for line in section.splitlines() if line.startswith("| ")]
    return {name: (action, app) for name, action, app in cells}


def test_the_table_has_a_row_for_each_question():
    assert list(_rows()) == [
        "", "Where it runs", "What it reads", "What it refuses", "Languages",
        "Repository policy", "Signed result", "Cost and account",
    ]


def test_the_languages_are_the_patterns_the_scans_use():
    action, _ = _rows()["Languages"]
    assert (entry.CODE_PATTERNS, entry.SHELL_PATTERNS) == ("**/*.py", "**/*.sh")
    assert "`scan-code`: Python (`.py`)" in action
    assert "`verify-shell`: shell scripts (`.sh`)" in action
    kinds = {pattern.rsplit(".", 1)[1] for pattern in entry.CONFIG_FILE_PATTERNS.split(",")}
    assert kinds == {"env", "json", "yaml", "yml", "toml", "ini"}
    assert "by default `.env`, JSON, YAML, TOML and INI" in action


@pytest.mark.parametrize("mode, other", [("scan-code", "bad.js"), ("verify-shell", "bad.bash")])
def test_a_scan_reads_only_its_own_language(scan, mode, other):  # noqa: F811
    assert "of a kind the mode scans" in _rows()["What it reads"][0]
    _, content, _ = FOUND[mode]
    _, out = scan(mode, {other: content})
    assert (str(out["files_scanned"]), out["admission"]) == ("0", "DENY")


def test_scan_secrets_reads_any_file_that_is_named(scan):  # noqa: F811
    _, content, _ = FOUND["scan-secrets"]
    _, out = scan("scan-secrets", {"notes.md": content})
    assert (str(out["findings_count"]), out["admission"]) == ("1", "DENY")


@modes
def test_a_policy_file_changes_nothing(scan, mode):  # noqa: F811
    """No repository policy: a suppression file does not admit a finding. The
    workspace is not a git repository either, so no diff is needed."""
    name, content, _ = FOUND[mode]
    code, plain = scan(mode, {name: content})
    policy = f"suppressions:\n  - pattern=* reason=reviewed path=**\n  - path={name}\n"
    code_with, with_policy = scan(mode, {name: content, ".qwed.yml": policy})
    assert code == code_with == 1
    assert with_policy["findings_count"] == plain["findings_count"]
    assert with_policy["admission"] == plain["admission"] == "DENY"


@modes
def test_a_scan_needs_no_key_and_signs_nothing(scan, monkeypatch, mode):  # noqa: F811
    for name in ("INPUT_API_KEY", "QWED_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    name, content = CLEAN[mode]
    code, out = scan(mode, {name: content})
    assert (code, out["admission"]) == (0, "ADMIT")
    document = _document(out)
    assert document["spec_version"] == "1.0"
    assert "attestation" not in document
