"""The file .qwed.yml suppresses three secret rules for is pinned (#580).

QWED Security suppresses config-db-creds, hardcoded-secret-dict and
url-embedded-credential for evals/cases/fake_credentials.json alone: three
guard cases with made-up credentials, which the guards must refuse. A
suppression names a rule and a path, not a value, so these tests pin both
ends: the three rules are suppressed for that one path only, and the file is
absent or exactly the three cases approved with the suppressions. A change
to it, a real credential included, fails here until the suppressions are
reviewed again and the digest below is updated. This file, .qwed.yml and
evals/ are owned in .github/CODEOWNERS.

The bytes are hashed, not the parsed JSON: json keeps only the last of two
equal keys, so a second key could hide a value from a digest of the parse.
"""
import hashlib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PINNED = "evals/cases/fake_credentials.json"
RULES = {"config-db-creds", "hardcoded-secret-dict", "url-embedded-credential"}
# exfil-002, config-002 and config-103, as the #580 pull request adds them.
SHA256 = "efc3fc2b30b3bf125343921451bc22e435d3ea311674cc7ce5660fefef3044ec"


def _suppressions():
    policy = yaml.safe_load((ROOT / ".qwed.yml").read_text(encoding="utf-8"))
    for entry in policy["suppressions"]:
        yield dict(token.split("=", 1) for token in entry.split())


def test_the_three_secret_rules_are_suppressed_for_the_pinned_file_only():
    paths = {(entry["pattern"], entry.get("path")) for entry in _suppressions() if entry["pattern"] in RULES}
    assert paths == {(rule, PINNED) for rule in RULES}


def test_the_pinned_file_is_absent_or_the_approved_one():
    path = ROOT / PINNED
    if not path.exists():
        # Nothing for the suppressions to cover until the file is added.
        return
    # The bytes as committed: a Windows checkout may turn LF into CRLF, and
    # nothing else is undone.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(data).hexdigest() == SHA256, (
        f"{PINNED} changed: .qwed.yml suppresses secret rules for it, so a change needs those "
        "suppressions reviewed again and a new digest here"
    )
