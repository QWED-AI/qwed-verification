"""The PR-Agent workflow: who can start it, and with what.

Each run holds the gateway token and a token that can write to pull requests,
so its condition is a guard. It is evaluated here, not only read.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github/workflows/pr-agent.yml"
TEXT = WORKFLOW.read_text(encoding="utf-8")
SPEC = yaml.safe_load(TEXT)
JOB = SPEC["jobs"]["review"]
CHECK, REVIEW = JOB["steps"]
REPO = "QWED-AI/qwed-verification"


def _text(value):
    return "" if value is None else str(value).lower()


class _Condition:
    """The part of GitHub's expression syntax the job's `if` uses: a missing
    name is null, and text compares without case. Anything else fails."""

    def __init__(self, text, context):
        self.tokens = re.findall(r"'[^']*'|&&|\|\||==|[\w.]+|\S", text)
        self.context = context

    def take(self, *expected):
        token = self.tokens.pop(0)
        assert not expected or token in expected, f"{token!r} is not read by this test"
        return token

    def next_is(self, token):
        return bool(self.tokens) and self.tokens[0] == token

    def any_of(self):
        value = self.all_of()
        while self.next_is("||"):
            self.take()
            value = self.all_of() or value
        return value

    def all_of(self):
        value = self.term()
        while self.next_is("&&"):
            self.take()
            value = self.term() and value
        return value

    def term(self):
        if self.next_is("("):
            self.take()
            value = self.any_of()
            self.take(")")
            return value
        if self.next_is("startsWith"):
            self.take()
            self.take("(")
            text = self.operand()
            self.take(",")
            prefix = self.operand()
            self.take(")")
            return _text(text).startswith(_text(prefix))
        value = self.operand()
        if self.next_is("=="):
            self.take()
            return _text(value) == _text(self.operand())
        return bool(value)

    def operand(self):
        token = self.take()
        if token.startswith("'"):
            return token[1:-1]
        assert token.startswith("github."), f"{token!r} is not read by this test"
        value = {"github": self.context}
        for name in token.split("."):
            value = value.get(name) if isinstance(value, dict) else None
        return value


def _allowed(event_name, event, repository=REPO):
    condition = _Condition(JOB["if"], {"event_name": event_name, "event": event, "repository": repository})
    value = condition.any_of()
    assert condition.tokens == []
    return value


def _pull_request(head=REPO, sender="User"):
    return {"sender": {"type": sender}, "pull_request": {"head": {"repo": {"full_name": head}}}}


def _comment(body="/review", association="MEMBER", sender="User", on_pull_request=True):
    issue = {"pull_request": {"url": "x"}} if on_pull_request else {}
    return {"sender": {"type": sender}, "issue": issue,
            "comment": {"body": body, "author_association": association}}


def test_it_runs_for_a_branch_of_this_repository_and_a_members_command():
    assert _allowed("pull_request", _pull_request())
    for body in ("/review", "/review -i", "/ask why is this safe?", "/REVIEW", "/Ask why?"):
        assert _allowed("issue_comment", _comment(body))
    assert _allowed("issue_comment", _comment(association="OWNER"))


@pytest.mark.parametrize("event", [
    _pull_request(head="someone/qwed-verification"),
    _pull_request(head="QWED-AI/qwed-verification-x"),
    _pull_request(head="QWED-AI/qwed\u200b-verification"),
    _pull_request(head="QWED-\u0410I/qwed-verification"),  # Cyrillic A
    _pull_request(head=None),  # the fork was deleted
    _pull_request(sender="Bot"),
    _pull_request(sender="Organization"),
    _pull_request(sender=None),
    {},
])
def test_a_fork_or_a_bot_does_not_start_it(event):
    assert not _allowed("pull_request", event)


@pytest.mark.parametrize("association", [
    "NONE", "CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "MANNEQUIN",
    "COLLABORATOR", "MEMBERS", "NON-MEMBER", " MEMBER", "ME\u200bMBER", "", None,
])
def test_no_one_outside_the_organisation_can_spend_the_credits(association):
    assert not _allowed("issue_comment", _comment(association=association))


@pytest.mark.parametrize("body", [
    "/describe", "/improve", "/config", "/help", "/ask", "/asks x", "review", "", None,
    "/reviewer", "/reviews", "/reviewed", "/reviewing", "/review-now", "/review_now", "/review\u200b", "/review\u00a0x",
    " /review", "\n/review", "\u200b/review", "\uff0freview", "please /review", "> /review",
])
def test_only_the_two_commands_start_it(body):
    assert not _allowed("issue_comment", _comment(body))


def test_a_bots_command_an_issue_and_another_repository_do_not_start_it():
    assert not _allowed("issue_comment", _comment(sender="Bot"))
    assert not _allowed("issue_comment", _comment(on_pull_request=False))
    # In a copy of this repository, a pull request between its own branches.
    copy = "someone/qwed-verification"
    assert not _allowed("pull_request", _pull_request(head=copy), repository=copy)
    assert not _allowed("issue_comment", _comment(), repository=copy)
    for name in ("pull_request_target", "workflow_dispatch", "push"):
        assert not _allowed(name, {**_comment(), **_pull_request()})


def test_what_it_holds_is_what_it_needs():
    triggers = SPEC[True]  # YAML reads the key `on` as true
    assert triggers == {
        "pull_request": {"types": ["opened", "reopened", "ready_for_review", "synchronize"]},
        "issue_comment": {"types": ["created"]},  # an edited comment starts nothing
    }
    assert SPEC["permissions"] == {"contents": "read", "pull-requests": "write"}
    assert "permissions" not in JOB
    assert re.fullmatch(r"docker://pragent/pr-agent@sha256:[0-9a-f]{64}", REVIEW["uses"])
    assert "uses" not in CHECK  # so no checkout of a pull request's code
    assert "${{" not in CHECK["run"]  # nothing from the event reaches the shell


def test_every_model_gets_its_turn_before_the_job_ends():
    env = REVIEW["env"]
    models = 1 + len(json.loads(env["CONFIG__FALLBACK_MODELS"]))
    assert env["CONFIG__RETRY_SAME_MODEL_ON_TIMEOUT"] == "false"
    assert env["CONFIG__NUM_RETRIES"] == "0"
    tries = 2  # PR-Agent's own limit when an answer cannot be read
    assert models * tries * int(env["CONFIG__AI_TIMEOUT"]) < JOB["timeout-minutes"] * 60


def test_every_model_is_told_how_long_to_think_and_answer():
    env = REVIEW["env"]
    models = [env["CONFIG__MODEL"], *json.loads(env["CONFIG__FALLBACK_MODELS"])]
    assert json.loads(env["CONFIG__ADDITIONAL_REASONING_EFFORT_MODELS"]) == models
    assert env["CONFIG__REASONING_EFFORT"] == "low"  # "medium" means the most to GLM 5.4
    assert 32_000 <= int(env["CONFIG__MAX_OUTPUT_TOKENS"]) <= 262_144  # GLM 5.4's limit


def test_it_reviews_and_changes_nothing_else():
    env = REVIEW["env"]
    assert env["GITHUB_ACTION_CONFIG__AUTO_REVIEW"] == "true"
    assert env["GITHUB_ACTION_CONFIG__AUTO_DESCRIBE"] == "false"
    assert env["GITHUB_ACTION_CONFIG__AUTO_IMPROVE"] == "false"
    assert env["CONFIG__ENABLE_AUTO_APPROVAL"] == "false"
    assert int(env["CONFIG__CUSTOM_MODEL_MAX_TOKENS"]) < 200_000


@pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="runs the step's bash script")
@pytest.mark.parametrize("url, base", [
    ("https://gw.example.test", "https://gw.example.test/v1"),
    ("https://gw.example.test/", "https://gw.example.test/v1"),
    ("https://gw.example.test/v1", "https://gw.example.test/v1"),
    (" https://gw.example.test/v1/\n", "https://gw.example.test/v1"),
    ("", None),
    ("http://gw.example.test", None),
    ("HTTPS://gw.example.test", None),
    ("https://", None),
    ("https://.", None),
    ("https://gw", None),
    ("https://gw..example.test", None),
    ("https://-.test", None),
    ("https://-gw.example.test", None),
    ("https://gw-.example.test", None),
    ("https://gw.example.-test", None),
    ("https://gw.example.test-", None),
    ("https://gw.example.test.", None),
    ("https://gw.example.test/other", None),
    ("https://user@gw.example.test", None),
    ("https://gw.example.test?x=1", None),
    ("https://gw.example.test;id", None),
    ("https://gw.example.test foo", None),
    ("https://gw.example .test", None),
    ("https://gw.example.test\t/v1", None),
    (" \n\t ", None),
    ("https://gw.ex\u0430mple.test", None),  # Cyrillic a
    ("https://gw.example.test\nOPENAI__KEY=x", None),
])
def test_the_gateway_address_is_https_and_a_host(tmp_path, url, base):
    out = tmp_path / "github_env"
    env = {"PATH": os.environ["PATH"], "LC_ALL": CHECK["env"]["LC_ALL"], "BASE_URL": url, "TOKEN": "t", "GITHUB_ENV": str(out)}
    done = subprocess.run(["bash", "-e", "-c", CHECK["run"]], env=env, capture_output=True, text=True, check=False)
    assert (done.returncode == 0) is (base is not None)
    assert (out.read_text() if out.exists() else None) == (f"GATEWAY_API_BASE={base}\n" if base else None)

    if base:
        env["TOKEN"] = ""
        done = subprocess.run(["bash", "-e", "-c", CHECK["run"]], env=env, capture_output=True, check=False)
        assert done.returncode == 1
