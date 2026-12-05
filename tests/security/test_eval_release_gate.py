"""A release is published only after its soundness eval report passes (#705).

evals/release_check.py finds the draft release a report is made for, and
checks the report of a published release. These tests check what it refuses,
near misses of a valid tag, commit and count included, and that the
workflows use it: the eval runs before the release is published, the report
is attested and never replaced, and every job that publishes a release waits
for the gate.
"""

import json
import re
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from evals import release_check, run
from evals.release_check import CheckError, check_report, find_draft, load_json

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "fedcba9876543210fedcba9876543210fedcba98"
GATE = "./.github/workflows/eval-gate.yml"


def _release(tag="v14.0.0", *, draft=True, target=SHA, assets=()):
    return {"tag_name": tag, "draft": draft, "target_commitish": target, "assets": [{"name": a} for a in assets]}


TOTALS = {"cases": 2, "proved": 1, "not_proved": 0, "caught": 1, "false_accept": 0, "error": 0}


def _report(**changes):
    report = {
        "commit": SHA,
        "totals": dict(TOTALS),
        "cases": [{"id": "sql-001", "outcome": "caught"}, {"id": "math-001", "outcome": "proved"}],
    }
    report.update(changes)
    return report


def _totals(**changes):
    return _report(totals={**TOTALS, **changes})


# --- the draft a report is made for -----------------------------------------


def test_find_draft_gives_the_commit_the_draft_targets():
    published = _release("v13.0.0", draft=False, target=OTHER_SHA)
    assert find_draft([[published, _release()]], "v14.0.0") == SHA
    # gh api --paginate --slurp gives one list per page.
    assert find_draft([[published], [_release()]], "v14.0.0") == SHA


@pytest.mark.parametrize("tag", ["v14.0.0", "v14.0.0-rc.1", "v0.0.1-test"])
def test_find_draft_accepts_release_tags(tag):
    assert find_draft([[_release(tag)]], tag) == SHA


@pytest.mark.parametrize(
    "tag",
    [
        "",
        "14.0.0",
        "V14.0.0",
        "v14.0",
        "v14.0.0.1",
        "v14_0_0",
        "v14-0-0",
        "v14.0.0 ",
        " v14.0.0",
        "v14.0.0\n",
        "v14.0.0\t",
        "v14.0.0+build",
        "v14.0.0-",
        "v\uff114.0.0",  # fullwidth digit one
        "v14.0.\u0660",  # Arabic-Indic digit zero
        "\u047514.0.0",  # Cyrillic izhitsa, which looks like v
        "\u03bd14.0.0",  # Greek nu
        "v14.0\u200b.0",  # zero-width space
        "v14.0.0$(id)",
        "v14.0.0;id",
    ],
)
def test_find_draft_refuses_anything_but_a_release_tag(tag):
    # The draft exists with exactly this tag, so only the tag check can refuse.
    pages = [[_release(tag)]]
    with pytest.raises(CheckError, match="is not a release tag"):
        find_draft(pages, tag)


def test_a_lookalike_tag_does_not_name_the_release():
    pages = [[_release("\u047514.0.0")]]
    with pytest.raises(CheckError, match="no release has the tag"):
        find_draft(pages, "v14.0.0")


@pytest.mark.parametrize(
    ("pages", "reason"),
    [
        ([[_release("v13.0.0", draft=False)]], "no release has the tag v14.0.0"),
        ([[]], "no release has the tag v14.0.0"),
        ([[_release(draft=False)]], "is not a draft"),
        ([[_release(draft="true")]], "is not a draft"),
        ([[_release(draft=None)]], "is not a draft"),
        ([[_release(), _release(target=OTHER_SHA)]], "2 releases have the tag"),
        ([[_release()], [_release(draft=False)]], "2 releases have the tag"),
        ([[_release(assets=["eval-results.json"])]], "already has eval-results.json"),
        ([[_release(assets=["notes.txt", "eval-results.json"])]], "already has eval-results.json"),
        ([[{**_release(), "assets": None}]], "has no list of assets"),
        ([[_release(target="main")]], "choose a commit as its target"),
        ([[_release(target=SHA.upper())]], "choose a commit as its target"),
        ([[_release(target=SHA[:12])]], "choose a commit as its target"),
        ([[_release(target=SHA + "0")]], "choose a commit as its target"),
        ([[_release(target=SHA + "\n")]], "choose a commit as its target"),
        ([[_release(target=None)]], "choose a commit as its target"),
        ([_release()], "not a list of pages"),
        ({"releases": [_release()]}, "not a list of pages"),
        ([["v14.0.0"]], "not a release"),
    ],
)
def test_find_draft_refuses_a_draft_it_cannot_add_a_report_to(pages, reason):
    with pytest.raises(CheckError, match=re.escape(reason)):
        find_draft(pages, "v14.0.0")


def test_a_report_with_another_name_does_not_block_the_draft():
    assert find_draft([[_release(assets=["Eval-Results.json", "eval-results.json.bak"])]], "v14.0.0") == SHA


# --- the report of a published release --------------------------------------


def test_a_report_for_the_release_commit_with_no_failures_passes():
    assert check_report(_report(), SHA) == []


@pytest.mark.parametrize(
    ("report", "reason"),
    [
        (_report(commit=OTHER_SHA), "not the release's commit"),
        (_report(commit=SHA.upper()), "not the release's commit"),
        (_report(commit=SHA[:12]), "not the release's commit"),
        (_report(commit=None), "not the release's commit"),
        ({k: v for k, v in _report().items() if k != "commit"}, "not the release's commit"),
        (_report(totals=None), "the report has no totals"),
        (_report(totals=[0, 0]), "the report has no totals"),
        (_totals(cases=0), "must run at least one"),
        (_totals(cases=True), "must run at least one"),
        (_totals(cases="2"), "must run at least one"),
        (_totals(false_accept=1), "for false_accept; it must be 0"),
        (_totals(error=1), "for error; it must be 0"),
        (_totals(false_accept=None), "for false_accept; it must be 0"),
        (_totals(cases=3), "lists 2 cases but its totals say 3"),
        (_report(cases=None), "no list of cases"),
        (_report(cases=["sql-001"]), "no list of cases"),
        (
            _report(cases=[{"id": "sql-001", "outcome": "false_accept"}, {"id": "m", "outcome": "proved"}]),
            "cases with the outcome false_accept: sql-001",
        ),
        (
            _report(cases=[{"id": "logic-007", "outcome": "error"}, {"id": "m", "outcome": "proved"}]),
            "cases with the outcome error: logic-007",
        ),
        ([], "the report is not a JSON object"),
        ("passed", "the report is not a JSON object"),
    ],
)
def test_check_report_names_what_stops_a_report(report, reason):
    problems = check_report(report, SHA)
    assert any(reason in problem for problem in problems), problems


def test_check_report_lists_every_problem():
    problems = check_report(_report(commit=OTHER_SHA, totals={**TOTALS, "false_accept": 1, "error": 2}), SHA)
    for reason in ("not the release's commit", "1 for false_accept; it must be 0", "2 for error; it must be 0"):
        assert any(reason in problem for problem in problems), (reason, problems)


@pytest.mark.parametrize(
    ("cases", "reason"),
    [
        ([{"id": "sql-001"}, {"id": "math-001", "outcome": "proved"}], "an outcome the runner does not give: sql-001"),
        ([{"id": "sql-001", "outcome": "passed"}, {"id": "m", "outcome": "proved"}], "does not give: sql-001"),
        ([{"id": "sql-001", "outcome": "CAUGHT"}, {"id": "m", "outcome": "proved"}], "does not give: sql-001"),
        ([{"id": "sql-001", "outcome": None}, {"id": "m", "outcome": "proved"}], "does not give: sql-001"),
        ([{"outcome": "caught"}, {"id": "m", "outcome": "proved"}], "cases with no id"),
        ([{"id": 7, "outcome": "caught"}, {"id": "m", "outcome": "proved"}], "cases with no id"),
        ([{"id": "a", "outcome": "proved"}, {"id": "b", "outcome": "proved"}], "count 1 for proved, but 2 cases"),
    ],
)
def test_every_case_needs_an_id_and_an_outcome_the_totals_count(cases, reason):
    # A case with no outcome, or one the runner never gives, has not been
    # shown to pass, even when the totals say no false accepts and no errors.
    problems = check_report(_report(cases=cases), SHA)
    assert any(reason in problem for problem in problems), problems


def test_a_long_list_of_failing_cases_is_cut_short():
    cases = [{"id": f"sql-{i:03}", "outcome": "false_accept"} for i in range(25)]
    totals = {**TOTALS, "cases": 25, "proved": 0, "caught": 0, "false_accept": 25}
    problems = check_report(_report(cases=cases, totals=totals), SHA)
    assert any(problem.endswith("sql-019 and 5 more") for problem in problems), problems


def test_the_outcomes_are_those_the_runner_gives():
    assert set(release_check.OUTCOMES) == set(run.OUTCOMES.values()) | {"error"}


@pytest.mark.parametrize("commit", ["", SHA.upper(), SHA[:39], SHA + "0", f"{SHA}\n"])
def test_check_report_needs_the_full_commit_of_the_release(commit):
    report = _report(commit=commit)
    with pytest.raises(CheckError, match="is not a full commit id"):
        check_report(report, commit)


@pytest.mark.parametrize("outcome", ["false_accept", "error"])
@given(
    value=st.one_of(
        st.integers(),
        st.floats(allow_nan=True, allow_infinity=True),
        st.booleans(),
        st.text(max_size=5),
        st.none(),
        st.lists(st.integers(), max_size=2),
    )
)
def test_a_failure_count_passes_only_as_the_integer_zero(outcome, value):
    # True == 1 and False == 0 in Python, and 0.0 == 0: only the int 0 passes.
    passes = type(value) is int and value == 0
    assert (check_report(_totals(**{outcome: value}), SHA) == []) is passes


# --- reading the files -------------------------------------------------------


def _write(tmp_path, data: bytes) -> Path:
    path = tmp_path / "file.json"
    path.write_bytes(data)
    return path


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b'{"commit": "a", "commit": "b"}', "names 'commit' twice"),
        (b'{"totals": {"error": 0, "error": 1}}', "names 'error' twice"),
        (b'{"totals": {"error": NaN}}', "NaN, which is not a JSON number"),
        (b'{"totals": {"error": -Infinity}}', "-Infinity, which is not a JSON number"),
        (b'{"commit": ', "is not JSON"),
        (b"\xff\xfe{}", "is not UTF-8 text"),
    ],
)
def test_load_json_refuses_what_is_not_strict_json(tmp_path, data, reason):
    path = _write(tmp_path, data)
    with pytest.raises(CheckError, match=re.escape(reason)):
        load_json(path, 1_000)


def test_load_json_refuses_a_file_over_its_limit(tmp_path):
    data = json.dumps(_report()).encode()
    assert load_json(_write(tmp_path, data), len(data)) == _report()
    path = _write(tmp_path, data)
    with pytest.raises(CheckError, match="over the"):
        load_json(path, len(data) - 1)


def test_load_json_says_when_the_file_is_missing(tmp_path):
    with pytest.raises(CheckError, match="cannot read"):
        load_json(tmp_path / "missing.json", 1_000)


# --- the commands the workflows run ------------------------------------------


def test_the_draft_command_prints_only_the_commit(tmp_path, capsys):
    releases = _write(tmp_path, json.dumps([[_release()]]).encode())
    assert release_check.main(["draft", "--tag", "v14.0.0", "--releases", str(releases)]) == 0
    assert capsys.readouterr().out == SHA + "\n"


def test_the_draft_command_fails_with_the_reason(tmp_path, capsys):
    releases = _write(tmp_path, json.dumps([[_release(draft=False)]]).encode())
    assert release_check.main(["draft", "--tag", "v14.0.0", "--releases", str(releases)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "is not a draft" in captured.err


def test_the_report_command_passes_a_good_report(tmp_path, capsys):
    report = _write(tmp_path, json.dumps(_report()).encode())
    assert release_check.main(["report", "--report", str(report), "--commit", SHA]) == 0
    assert "2 cases, 0 false accepts, 0 errors" in capsys.readouterr().out


def test_the_report_command_fails_with_every_reason(tmp_path, capsys):
    report = _write(tmp_path, json.dumps(_totals(false_accept=1, error=1)).encode())
    assert release_check.main(["report", "--report", str(report), "--commit", SHA]) == 1
    err = capsys.readouterr().err
    assert "for false_accept" in err
    assert "for error" in err


def test_the_report_command_fails_without_a_report(tmp_path, capsys):
    assert release_check.main(["report", "--report", str(tmp_path / "none.json"), "--commit", SHA]) == 1
    assert "cannot read" in capsys.readouterr().err


# --- the commit a report names -----------------------------------------------


def _checkout(tmp_path, monkeypatch, files):
    for name, text in files.items():
        path = tmp_path / ".git" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(run, "_engines_checkout", lambda: tmp_path)


@pytest.mark.parametrize(
    "files",
    [
        {"HEAD": SHA + "\n"},
        {"HEAD": "ref: refs/heads/main\n", "refs/heads/main": SHA + "\n"},
        {"HEAD": "ref: refs/heads/main\n", "packed-refs": f"# pack-refs\n{OTHER_SHA} refs/heads/other\n{SHA} refs/heads/main\n"},
    ],
)
def test_the_report_names_the_engines_commit_before_github_sha(tmp_path, monkeypatch, files):
    # eval.yml runs main's evaluator on a release commit's engines, while
    # GITHUB_SHA names main's commit.
    _checkout(tmp_path, monkeypatch, files)
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    assert run._commit() == SHA


def test_the_engines_checkout_is_where_qwed_new_is_imported_from():
    # Here the tests import qwed_new from this checkout's src/.
    assert run._engines_checkout() == ROOT


@pytest.mark.parametrize("checkout", ["no git directory", None])
def test_the_report_falls_back_to_github_sha_without_a_checkout(tmp_path, monkeypatch, checkout):
    # A wheel has no checkout; GITHUB_SHA, if set, names the commit.
    monkeypatch.setattr(run, "_engines_checkout", lambda: tmp_path if checkout else None)
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    assert run._commit() == OTHER_SHA
    monkeypatch.delenv("GITHUB_SHA")
    assert run._commit() is None


# --- the workflows -----------------------------------------------------------


def _workflow(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _triggers(spec):
    # PyYAML reads the key `on` as True (YAML 1.1).
    on = spec.get("on", spec.get(True))
    if isinstance(on, str):
        return {on}
    return set(on)


def _needs(job):
    needs = job.get("needs", [])
    return {needs} if isinstance(needs, str) else set(needs)


def _steps(spec, job):
    return spec["jobs"][job]["steps"]


def _step(spec, job, name):
    (step,) = [s for s in _steps(spec, job) if s.get("name") == name]
    return step


def _checkouts(spec, job):
    return [s for s in _steps(spec, job) if s.get("uses", "").startswith("actions/checkout@")]


def test_only_the_publishing_workflows_run_on_a_release():
    on_release = {p.name for p in WORKFLOWS.glob("*.yml") if "release" in _triggers(_workflow(p.name))}
    assert on_release == {"publish.yml", "publish-sdks.yml", "docker-publish.yml"}


def test_the_eval_runs_only_when_started_by_hand_with_an_optional_tag():
    spec = _workflow("eval.yml")
    assert _triggers(spec) == {"workflow_dispatch"}
    tag = spec[True]["workflow_dispatch"]["inputs"]["tag"]
    assert tag["type"] == "string"
    assert tag["required"] is False


def test_each_eval_job_has_only_the_permissions_it_needs():
    spec = _workflow("eval.yml")
    assert spec["permissions"] == {"contents": "read"}
    jobs = spec["jobs"]
    assert set(jobs) == {"draft", "eval", "attest"}
    assert jobs["draft"]["permissions"] == {"contents": "write"}
    assert jobs["eval"]["permissions"] == {"contents": "read"}
    assert jobs["attest"]["permissions"] == {"contents": "write", "id-token": "write", "attestations": "write"}
    # GitHub-hosted: the gate refuses a report attested on a self-hosted runner.
    assert {job["runs-on"] for job in jobs.values()} == {"ubuntu-latest"}


@pytest.mark.parametrize("job", ["draft", "attest"])
def test_the_jobs_that_can_write_or_sign_run_none_of_the_release_code(job):
    # They check out only the commit the run started on (main, for a
    # release), install nothing and run no eval.
    spec = _workflow("eval.yml")
    for checkout in _checkouts(spec, job):
        assert "ref" not in checkout["with"]
        assert "path" not in checkout["with"]
    for step in _steps(spec, job):
        run_text = step.get("run", "")
        assert "pip install" not in run_text, step.get("name")
        assert "evals.run" not in run_text, step.get("name")


def test_the_draft_job_checks_main_and_the_commit():
    spec = _workflow("eval.yml")
    assert spec["jobs"]["draft"]["if"] == "inputs.tag != ''"
    run_text = _step(spec, "draft", "Find the draft and its commit")["run"]
    assert '"$GITHUB_REF" != "refs/heads/main"' in run_text
    assert 'python3 -m evals.release_check draft --tag "$TAG"' in run_text
    assert 'git merge-base --is-ancestor "$sha" HEAD' in run_text
    assert 'git cat-file -e "$sha:.github/workflows/eval-gate.yml"' in run_text


def test_the_eval_job_runs_main_s_evaluator_on_the_release_engines():
    spec = _workflow("eval.yml")
    job = spec["jobs"]["eval"]
    assert job["needs"] == "draft"
    assert job["if"] == (
        "${{ !cancelled() && (needs.draft.result == 'success' || "
        "(inputs.tag == '' && needs.draft.result == 'skipped')) }}"
    )
    evaluator, release = _checkouts(spec, "eval")
    assert evaluator["with"] == {"persist-credentials": False, "path": "evaluator"}
    assert release["with"] == {
        "persist-credentials": False,
        "ref": "${{ needs.draft.outputs.sha || github.sha }}",
        "path": "release",
    }
    assert "pip install -e ./release" in _step(spec, "eval", "Install the commit to evaluate")["run"]
    run_text = _step(spec, "eval", "Run the eval")["run"]
    assert 'cp -R evaluator/evals "$RUNNER_TEMP/run/evals"' in run_text
    assert run_text.index('cd "$RUNNER_TEMP/run"') < run_text.index("python -m evals.run --json")


def test_only_a_report_that_passes_is_attested_and_attached():
    spec = _workflow("eval.yml")
    job = spec["jobs"]["attest"]
    assert _needs(job) == {"draft", "eval"}
    # No status function: the job runs only if both jobs it needs passed.
    assert job["if"] == "inputs.tag != ''"
    names = [s.get("name") for s in job["steps"]]
    assert names.index("Check the report") < names.index("Attest the report") < names.index(
        "Attach the report to the draft release"
    )
    check = _step(spec, "attest", "Check the report")
    assert check["env"] == {"SHA": "${{ needs.draft.outputs.sha }}"}
    assert 'python3 -m evals.release_check report --report "$RUNNER_TEMP/eval/eval-results.json" --commit "$SHA"' in check["run"]


def test_the_report_is_attested_by_a_pinned_action():
    step = _step(_workflow("eval.yml"), "attest", "Attest the report")
    action, ref = step["uses"].split("@")
    assert action == "actions/attest-build-provenance"
    assert re.fullmatch(r"[0-9a-f]{40}", ref)
    assert step["with"] == {"subject-path": "${{ runner.temp }}/eval/eval-results.json"}


def test_a_report_is_never_replaced():
    spec = _workflow("eval.yml")
    assert not [s for job in spec["jobs"] for s in _steps(spec, job) if "clobber" in s.get("run", "")]
    step = _step(spec, "attest", "Attach the report to the draft release")
    assert step["run"] == 'gh release upload "$TAG" "$RUNNER_TEMP/eval/eval-results.json" --repo "$GITHUB_REPOSITORY"'


@pytest.mark.parametrize("name", ["eval.yml", "eval-gate.yml"])
def test_inputs_reach_the_scripts_only_as_data(name):
    # A template expression in `run` is pasted into the script before the
    # shell reads it; the tag, the commit and the ref go through env instead.
    spec = _workflow(name)
    for job in spec["jobs"]:
        for step in _steps(spec, job):
            assert "${{" not in step.get("run", ""), step.get("name")


@pytest.mark.parametrize(("name", "job"), [("eval.yml", "draft"), ("eval.yml", "attest"), ("eval-gate.yml", "eval-report")])
def test_a_failing_check_stops_the_job(name, job):
    # `|| true`, `set +e` or continue-on-error would let a refused draft, a
    # report that does not pass or an attestation that does not verify through.
    spec = _workflow(name)
    assert "continue-on-error" not in spec["jobs"][job], job
    for step in _steps(spec, job):
        assert "continue-on-error" not in step, step.get("name")
        run_text = step.get("run", "")
        assert "||" not in run_text, step.get("name")
        assert "set +e" not in run_text, step.get("name")


def test_the_gate_checks_the_attestation_and_then_the_report_with_main_s_checker():
    spec = _workflow("eval-gate.yml")
    assert _triggers(spec) == {"workflow_call"}
    job = spec["jobs"]["eval-report"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job["permissions"] == {"contents": "read", "attestations": "read"}
    # The checker comes from main, not from the release under check.
    (checkout,) = _checkouts(spec, "eval-report")
    assert checkout["with"] == {"persist-credentials": False, "ref": "main"}
    names = [s.get("name") for s in job["steps"]]
    assert names.index("Download the report") < names.index("Check that eval.yml on main made it") < names.index("Check the report")
    assert "--pattern eval-results.json" in _step(spec, "eval-report", "Download the report")["run"]
    verify = _step(spec, "eval-report", "Check that eval.yml on main made it")["run"]
    assert '--cert-identity "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/eval.yml@refs/heads/main"' in verify
    assert "--source-ref refs/heads/main" in verify
    assert "--deny-self-hosted-runners" in verify
    check = _step(spec, "eval-report", "Check the report")["run"]
    assert "evals.release_check report" in check
    assert '--commit "$GITHUB_SHA"' in check


PUBLISHING = {
    "publish.yml": {"publish-pypi"},
    "publish-sdks.yml": {"publish-typescript", "publish-rust", "tag-go"},
    "docker-publish.yml": {"build-and-push"},
}
# The protected environments a release publishes through.
RELEASE_ENVIRONMENTS = {"pypi", "npm", "crates", "dockerhub"}
# Status functions that let a job run after a job it needs has failed.
OVERRIDES = ("always()", "cancelled()", "failure()")


@pytest.mark.parametrize("name", sorted(PUBLISHING))
def test_every_job_that_publishes_a_release_waits_for_the_gate(name):
    spec = _workflow(name)
    gate = spec["jobs"]["eval-gate"]
    assert gate["uses"] == GATE
    assert gate["if"] == "github.event_name == 'release'"
    assert gate["permissions"] == {"contents": "read", "attestations": "read"}
    publishing = {
        job_name
        for job_name, job in spec["jobs"].items()
        if job.get("environment") in RELEASE_ENVIRONMENTS or (job.get("permissions") or {}).get("contents") == "write"
    }
    # The test would pass with no publishing jobs at all, so name them.
    assert publishing == PUBLISHING[name]
    for job_name in publishing:
        job = spec["jobs"][job_name]
        assert "eval-gate" in _needs(job), job_name
        # always() and the like run a job after the gate has failed, unless
        # the condition asks for the gate's success itself.
        condition = str(job.get("if", ""))
        if any(function in condition for function in OVERRIDES):
            assert "needs.eval-gate.result == 'success'" in condition, job_name


def test_the_docker_image_of_a_release_needs_the_gate_to_pass():
    job = _workflow("docker-publish.yml")["jobs"]["build-and-push"]
    # A push to main skips the gate and still builds; a release needs it to pass.
    assert job["if"] == (
        "${{ !cancelled() && (needs.eval-gate.result == 'success' || "
        "(needs.eval-gate.result == 'skipped' && github.event_name != 'release')) }}"
    )
