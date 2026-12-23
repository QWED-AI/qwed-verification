"""The Action declares the outputs it writes, says its Verification Context
document is unsigned, and names the release as its verifier version (#838).

``action.yml`` declared none of ``verdict``, ``admission``, ``proof_ref`` and
``verification_context``, nor the ``verify-process`` outputs, and its
``output_format`` input did not list ``verification-context``. The document is
v1.0 with no attestation, which a consumer following the QWED Security
integration contract treats as ``DENY``, and nothing said so. Its
``verifier_version``, which ``proof_ref`` commits to, was a fixed "3.1.0", and
the SARIF tool version a fixed "3.0.0", whatever the release.
"""

import ast
import json
import re
from pathlib import Path

import pytest
import yaml

import action_entrypoint as entry
import qwed_new
from qwed_sdk.attestation import document_attestation
from tests.test_action_github_output import _parse_github_output, _read, output_file  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
SOURCE = (ROOT / "action_entrypoint.py").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
# By regex: tomllib is not in Python 3.10, on which CircleCI runs the tests.
RELEASE = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)


def _written_outputs():
    """The name of every output the entrypoint writes. A name that is not a
    string literal cannot be checked against action.yml, so it fails."""
    names = set()
    for node in ast.walk(ast.parse(SOURCE)):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "set_output":
            first = node.args[0]
            literal = f"set_output at line {node.lineno} takes a name that is not a literal"
            assert isinstance(first, ast.Constant), literal
            assert isinstance(first.value, str), literal
            names.add(first.value)
    return names


def test_every_output_the_action_writes_is_declared():
    declared = set(ACTION["outputs"])
    written = _written_outputs()
    assert written - declared == set()
    assert declared - written == set()


@pytest.mark.parametrize("name", ["verdict", "admission", "proof_ref", "verification_context", "irac_score", "process_rate", "findings"])
def test_each_output_the_issue_names_has_a_description(name):
    assert ACTION["outputs"][name]["description"].strip()


def test_output_format_lists_every_format():
    description = ACTION["inputs"]["output_format"]["description"]
    for name in ("text", "json", "sarif", "verification-context"):
        assert re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", description), name


@pytest.fixture
def clean_scan(output_file, monkeypatch, capsys):  # noqa: F811  (the imported fixture)
    def run(output_format):
        (Path.cwd() / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        monkeypatch.setenv("INPUT_ACTION", "scan-code")
        monkeypatch.setenv("INPUT_PATHS", "clean.py")
        monkeypatch.setenv("INPUT_OUTPUT_FORMAT", output_format)
        output_file.write_text("", encoding="utf-8")
        entry.main()
        return _parse_github_output(_read(output_file)), capsys.readouterr().out
    return run


@pytest.mark.parametrize("output_format", ["verification-context", "json"])
def test_the_document_is_unsigned_v1_0(clean_scan, output_format):
    outputs, _ = clean_scan(output_format)
    document = json.loads(outputs["verification_context"])
    assert outputs["admission"] == "ADMIT"
    assert document["spec_version"] == "1.0"
    assert "attestation" not in document
    # What `qwed context resolve` refuses with attestation_required.
    assert document_attestation(document) is None


@pytest.mark.parametrize("output_format", ["text", "sarif"])
def test_no_document_without_asking_for_one(clean_scan, output_format):
    outputs, _ = clean_scan(output_format)
    assert "verification_context" not in outputs
    assert outputs["verdict"] == "VERIFIED"


def test_the_descriptions_and_the_readme_say_a_consumer_denies_it():
    description = ACTION["outputs"]["verification_context"]["description"]
    assert "unsigned v1.0" in description
    assert "DENY" in description
    assert "docs/integration/qwed-security.md" in description
    admission = ACTION["outputs"]["admission"]["description"]
    # fail_on_findings decides the exit status; verify-process is the exception.
    assert "fail_on_findings decides" in admission
    assert "verify-process always reports DENY" in admission
    section = README[README.index("## GitHub Action"):]
    section = section[:section.index("\n## ", 1)]
    assert "`verification_context`" in section
    assert "unsigned v1.0" in section
    assert "`DENY`" in section
    assert "reaches a result" in section
    assert "reaches a result" in ACTION["outputs"]["verdict"]["description"]


VERDICT_OUTPUTS = {"verdict", "admission", "proof_ref"}


@pytest.mark.parametrize("inputs", [
    {"ACTION": "verify", "ENGINE": "math"},             # no query
    {"ACTION": "verify", "ENGINE": "code"},             # no llm_output
    {"ACTION": "verify-process"},                       # no llm_output
    {"ACTION": "no-such-action"},
])
def test_an_action_that_stops_early_sets_no_verdict(output_file, monkeypatch, inputs):  # noqa: F811
    for name in ("QUERY", "LLM_OUTPUT", "PATHS"):
        monkeypatch.delenv(f"INPUT_{name}", raising=False)
    for name, value in inputs.items():
        monkeypatch.setenv(f"INPUT_{name}", value)
    with pytest.raises(SystemExit) as stopped:
        entry.main()
    assert stopped.value.code == 1
    assert VERDICT_OUTPUTS & set(_parse_github_output(_read(output_file))) == set()


def test_a_result_that_fails_the_step_still_sets_the_verdict(output_file, monkeypatch):  # noqa: F811
    (Path.cwd() / "unsafe.py").write_text("import os\nos.system('id')\n", encoding="utf-8")
    monkeypatch.setenv("INPUT_ACTION", "scan-code")
    monkeypatch.setenv("INPUT_PATHS", "unsafe.py")
    monkeypatch.setenv("INPUT_OUTPUT_FORMAT", "text")
    monkeypatch.delenv("INPUT_FAIL_ON_FINDINGS", raising=False)
    with pytest.raises(SystemExit) as stopped:
        entry.main()
    assert stopped.value.code == 1
    outputs = _parse_github_output(_read(output_file))
    assert VERDICT_OUTPUTS <= set(outputs)
    assert outputs["admission"] == "DENY"


def test_the_verifier_version_is_the_release(clean_scan):
    assert qwed_new.__version__ == RELEASE
    outputs, _ = clean_scan("verification-context")
    document = json.loads(outputs["verification_context"])
    assert document["context"]["proof"]["verifier_version"] == RELEASE


def test_the_sarif_tool_version_is_the_release():
    sarif = entry.generate_sarif([], "code")
    assert sarif["runs"][0]["tool"]["driver"]["version"] == RELEASE


def test_proof_ref_commits_to_the_verifier_version(clean_scan, monkeypatch):
    first, _ = clean_scan("text")
    monkeypatch.setattr(entry, "QWED_VERSION", "0.0.0-other")
    second, _ = clean_scan("text")
    assert first["proof_ref"].startswith("sha256:")
    assert second["proof_ref"].startswith("sha256:")
    assert first["proof_ref"] != second["proof_ref"]


def test_no_fixed_version_is_left_and_the_banner_names_the_release(clean_scan):
    for fixed in ("v3.0", "3.1.0", "3.0.0"):
        assert fixed not in SOURCE
    _, printed = clean_scan("text")
    assert f"QWED Protocol {RELEASE} - GitHub Action" in printed
