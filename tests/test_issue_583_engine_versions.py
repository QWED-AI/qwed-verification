"""SymPy and SQLGlot decide verdicts, so their versions are bounded (#583).

``pyproject.toml`` let a library install take any release from a floor
upward, and CI installed from it, so it tested whatever was newest: sqlglot
30.39.0 broke every pull request the day it came out (#761), and two installs
of the same QWED version could decide the same query differently.

- Each is capped below its next major in ``pyproject.toml``.
- CI (the test jobs, CircleCI and the benchmarks) installs the release that
  ``requirements-server.txt``, the server image's lock, pins, so CI and the
  image run the same parsers. A new release reaches both through its own
  Dependabot pull request.
- The engine-floors job installs the floors and runs the evals and the
  suite. SymPy's floor is 1.13: 1.12 read a claimed 0.0 as the integer 0, so
  a matrix claim was decided otherwise.
"""

import importlib.util
import re
from importlib.metadata import version as installed_version
from pathlib import Path

import pytest
import yaml
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("engine_versions", ROOT / "scripts" / "engine_versions.py")
engine_versions = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(engine_versions)

RANGES = engine_versions.ranges(root=ROOT)
PINS = engine_versions.pins(root=ROOT)


def _read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def _workflow(path):
    return yaml.safe_load(_read(path))


def _run_text(job):
    return "\n".join(step.get("run", "") for step in job["steps"])


# ---------------------------------------------------------------------------
# The range
# ---------------------------------------------------------------------------

def test_each_engine_is_capped_below_its_next_major():
    assert RANGES == {"sympy": ("1.13", "2"), "sqlglot": ("28.0.0", "31")}
    for name, (floor, cap) in RANGES.items():
        # No higher than the next major after the release CI tests.
        assert Version(cap) == Version(str(Version(PINS[name]).major + 1)), name
        assert Version(floor) < Version(cap), name


def test_the_sqlglot_floor_is_the_oldest_release_the_catalogue_sorts():
    catalogue = _read("src/qwed_new/core/sql_function_catalogue.py")
    oldest = re.search(r"as of sqlglot ([0-9.]+)", catalogue).group(1)
    assert RANGES["sqlglot"][0] == oldest


@pytest.mark.parametrize("lock", ["requirements-server.txt", "requirements.txt"])
def test_the_locks_pin_a_release_inside_the_range(lock):
    pinned = engine_versions.pins(_read(lock))
    assert pinned == PINS, "the two locks pin the same parsers"
    for name, (floor, cap) in RANGES.items():
        assert Version(floor) <= Version(pinned[name]) < Version(cap), name


def test_the_installed_engines_are_inside_the_range():
    for name, (floor, cap) in RANGES.items():
        assert Version(floor) <= Version(installed_version(name)) < Version(cap), name


@pytest.mark.parametrize("text", [
    '    "sympy>=1.13",\n    "sqlglot>=28.0.0,<31",\n',
    '    "sympy>=1.13,<2",\n    "sqlglot>=28.0.0",\n',
    '    "sympy==1.14.0",\n    "sqlglot>=28.0.0,<31",\n',
    '    "sympy>=1.13, <2",\n    "sqlglot>=28.0.0,<31",\n',
    '    "sympy-extra>=1.13,<2",\n    "sqlglot>=28.0.0,<31",\n',
    '    "sqlglot>=28.0.0,<31",\n',
    "",
], ids=["no sympy cap", "no sqlglot cap", "pinned", "a space", "another package", "no sympy", "empty"])
def test_a_range_not_written_floor_and_cap_is_refused(text):
    with pytest.raises(ValueError):
        engine_versions.ranges(text)


@pytest.mark.parametrize("lock", [
    "sympy==1.14.0 \\\n",
    "sqlglot==30.35.0 \\\n",
    "sympy>=1.14.0 \\\nsqlglot==30.35.0 \\\n",
    "",
], ids=["no sqlglot", "no sympy", "a range, not a pin", "empty"])
def test_a_lock_without_both_pins_is_refused(lock):
    with pytest.raises(ValueError):
        engine_versions.pins(lock)


@pytest.mark.parametrize("mode, expected", [
    ("pins", [f"sympy=={PINS['sympy']}", f"sqlglot=={PINS['sqlglot']}"]),
    ("floors", [f"sympy=={RANGES['sympy'][0]}", f"sqlglot=={RANGES['sqlglot'][0]}"]),
])
def test_the_script_prints_constraints(mode, expected, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    assert engine_versions.main([mode]) == 0
    assert capsys.readouterr().out.split() == expected


def test_the_script_reads_the_checkout_it_runs_in(tmp_path, capsys, monkeypatch):
    (tmp_path / "requirements-server.txt").write_text("sqlglot==29.1.0 \\\nsympy==1.13.3 \\\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('    "sympy>=1.13,<2",\n    "sqlglot>=29.0.0,<31",\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert engine_versions.main(["pins"]) == 0
    assert capsys.readouterr().out.split() == ["sympy==1.13.3", "sqlglot==29.1.0"]
    assert engine_versions.main(["floors"]) == 0
    assert capsys.readouterr().out.split() == ["sympy==1.13", "sqlglot==29.0.0"]


def test_a_checkout_without_the_pins_is_refused(tmp_path, monkeypatch):
    (tmp_path / "requirements-server.txt").write_text("sympy==1.14.0 \\\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        engine_versions.main(["pins"])


@pytest.mark.parametrize("argv", [[], ["pin"], ["PINS"], ["pins", "floors"], ["pins", "--root", "."], ["--root", ".", "pins"]])
def test_the_script_refuses_anything_else(argv, capsys):
    assert engine_versions.main(argv) == 2
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# CI installs the pins, and one job the floors
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("job", ["test", "test-image-python"])
def test_the_ci_test_jobs_install_the_pinned_engines(job):
    run = _run_text(_workflow(".github/workflows/ci.yml")["jobs"][job])
    assert "python scripts/engine_versions.py pins >" in run
    for line in run.splitlines():
        if line.strip().startswith("pip install"):
            assert '-c "${RUNNER_TEMP}/engines.txt"' in line, line


def test_a_job_runs_the_evals_and_the_suite_on_the_floors():
    job = _workflow(".github/workflows/ci.yml")["jobs"]["engine-floors"]
    run = _run_text(job)
    assert "python scripts/engine_versions.py floors >" in run
    for line in run.splitlines():
        if line.strip().startswith("pip install"):
            assert '-c "${RUNNER_TEMP}/engines.txt"' in line, line
    assert "python -m evals.run" in run
    assert 'pytest tests/ -q -n logical -m "not serial"' in run
    assert "pytest tests/ -q -m serial" in run


def test_circleci_installs_the_pinned_engines_and_keys_its_cache_on_the_lock():
    config = _read(".circleci/config.yml")
    assert "python scripts/engine_versions.py pins > /tmp/engines.txt" in config
    assert "pip install .[dev,server,symbolic] -c /tmp/engines.txt" in config
    keys = re.findall(r"pip-v\d+-[^\n]*", config)
    assert keys
    for key in keys:
        assert 'checksum "requirements-server.txt"' in key, key


def test_the_benchmarks_install_the_pinned_engines():
    run = _run_text(_workflow(".github/workflows/codspeed.yml")["jobs"]["benchmarks"])
    assert "python scripts/engine_versions.py pins >" in run
    assert 'pip install -e ".[dev]" -c "${RUNNER_TEMP}/engines.txt"' in run


def test_the_release_eval_runs_on_the_commit_s_pinned_engines():
    run = _run_text(_workflow(".github/workflows/eval.yml")["jobs"]["eval"])
    assert '(cd release && python ../evaluator/scripts/engine_versions.py pins) > "${RUNNER_TEMP}/engines.txt"' in run
    assert 'pip install -e ./release -c "${RUNNER_TEMP}/engines.txt"' in run


def test_the_eval_report_names_the_engines_that_decided_it():
    from evals.run import report

    engines = report({"totals": {}, "cases": []})["engines"]
    assert engines == {name: installed_version(name) for name in ("sympy", "sqlglot", "z3-solver")}


def test_dependabot_offers_each_engine_alone():
    pip = next(u for u in _workflow(".github/dependabot.yml")["updates"] if u["package-ecosystem"] == "pip")
    groups = pip["groups"]
    for name in ("sympy", "sqlglot"):
        assert groups[name]["patterns"] == [name]
        assert name in groups["pip-deps"]["exclude-patterns"]
