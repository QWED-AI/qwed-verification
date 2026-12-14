"""#794: the fail_on_findings input must fail closed.

Only an explicit `false` turns the gate off. Every other value, including an
empty one, keeps it on, so a typo or a habit from another tool cannot open it.
"""

import pytest

import action_entrypoint as entry

SEVERITY_SOURCE = 'import os\nos.system("id")\n'
OFF = ("false", "False", "FALSE", " false\n")


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.chdir(root)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    for name in ("PATHS", "OUTPUT_FORMAT", "FAIL_ON_FINDINGS"):
        monkeypatch.delenv(f"INPUT_{name}", raising=False)
    return root


def _scan(monkeypatch, workspace, value):
    (workspace / "app.py").write_text(SEVERITY_SOURCE)
    outputs = {}
    monkeypatch.setattr(entry, "set_output", outputs.__setitem__)
    monkeypatch.setenv("INPUT_ACTION", "scan-code")
    if value is not None:
        monkeypatch.setenv("INPUT_FAIL_ON_FINDINGS", value)
    exit_code = 0
    try:
        entry.main()
    except SystemExit as exc:
        exit_code = exc.code
    return exit_code, outputs


@pytest.mark.parametrize("value", ["true", "True", "TRUE", " true\n", "yes", "1", ""])
def test_every_value_but_false_fails_the_step(monkeypatch, workspace, value):
    exit_code, out = _scan(monkeypatch, workspace, value)

    assert out["verified"] == "false"
    assert exit_code == 1


def test_an_unset_value_fails_the_step(monkeypatch, workspace):
    exit_code, out = _scan(monkeypatch, workspace, None)

    assert out["verified"] == "false"
    assert exit_code == 1


@pytest.mark.parametrize("value", OFF)
def test_an_explicit_false_passes_the_step(monkeypatch, workspace, value):
    exit_code, out = _scan(monkeypatch, workspace, value)

    assert out["verified"] == "false"
    assert exit_code == 0
