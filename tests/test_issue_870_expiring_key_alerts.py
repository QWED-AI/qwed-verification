"""The alert for expiring API keys names every key, and an alert that did not
arrive does not count as sent (issue #870).

check_expiring_keys sent an alert for each key, all with one title, and the
throttle dropped all but the first of an organisation. A failed delivery was
recorded as sent, and its log line held the webhook's URL.
"""
import logging
import smtplib
from datetime import datetime, timedelta, timezone

import pytest
import requests
from sqlmodel import Session, SQLModel, StaticPool, create_engine, select

from qwed_new.auth.security import generate_api_key, mask_api_key
from qwed_new.core import alerting, key_rotation
from qwed_new.core.alerting import AlertManager
from qwed_new.core.key_rotation import MAX_KEYS_IN_ALERT, KeyManager
from qwed_new.core.models import ApiKey, Organization

HOOK_PATH = "/hook/of/the/test"
WEBHOOK = "https://slack.example" + HOOK_PATH


class _Slack:
    """Stands in for requests.post. *answers* are a status or an exception, one
    for each call; the last one repeats."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.posts = []

    def __call__(self, url, json, **_):
        self.posts.append(json)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        response = requests.Response()
        response.status_code, response.url, response.reason = answer, url, "reason"
        return response

    def messages(self):
        return [post["blocks"][2]["text"]["text"] for post in self.posts]


@pytest.fixture
def slack(monkeypatch):
    def install(*answers):
        fake = _Slack(*answers)
        monkeypatch.setattr(alerting.requests, "post", fake)
        return fake
    return install


@pytest.fixture
def manager(monkeypatch):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", WEBHOOK)
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    return AlertManager()


@pytest.fixture
def database(monkeypatch, manager):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    SQLModel.metadata.create_all(engine, tables=[Organization.__table__, ApiKey.__table__])
    monkeypatch.setattr(key_rotation, "engine", engine)
    monkeypatch.setattr(key_rotation, "alert_manager", manager)
    return engine


def _add(engine, name, organization_id=1, days=3.0, **fields):
    expires_at = None if days is None else datetime.now(timezone.utc) + timedelta(days=days)
    with Session(engine) as session:
        session.add(ApiKey(key_hash=name, key_preview=f"preview-{name}.", organization_id=organization_id,
                           expires_at=expires_at, **fields))
        session.commit()


def test_all_expiring_keys_of_an_organisation_are_in_one_alert(database, slack):
    fake = slack(200)
    _add(database, "late", days=6)
    _add(database, "soon", days=1)
    _add(database, "middle", days=3)
    KeyManager().check_expiring_keys()
    (message,) = fake.messages()
    assert message.index("preview-soon.") < message.index("preview-middle.") < message.index("preview-late.")


def test_each_organisation_gets_its_own_keys_only(database, slack):
    fake = slack(200)
    _add(database, "a1", organization_id=1, days=1)
    _add(database, "b1", organization_id=2, days=2)
    _add(database, "a2", organization_id=1, days=3)
    KeyManager().check_expiring_keys()
    first, second = fake.messages()
    assert "preview-a1." in first and "preview-a2." in first
    assert "preview-b1." not in first
    assert "preview-b1." in second and "preview-a" not in second
    organisations = [post["blocks"][1]["fields"][1]["text"] for post in fake.posts]
    assert organisations == ["*Org ID:*\n1", "*Org ID:*\n2"]


def test_a_key_that_is_not_about_to_expire_is_not_named(database, slack):
    fake = slack(200)
    _add(database, "due")
    _add(database, "expired", days=-1)
    _add(database, "later", days=8)
    _add(database, "never", days=None)
    _add(database, "inactive", is_active=False)
    KeyManager().check_expiring_keys()
    (message,) = fake.messages()
    assert message.count("preview-") == 1 and "preview-due." in message


def test_no_expiring_key_sends_nothing(database, slack):
    fake = slack(200)
    _add(database, "later", days=8)
    KeyManager().check_expiring_keys()
    assert fake.posts == []


def test_the_message_says_when_in_utc(database, slack):
    fake = slack(200)
    _add(database, "due", days=2)
    with Session(database) as session:
        expires_at = session.exec(select(ApiKey)).one().expires_at
    KeyManager().check_expiring_keys()
    assert f"(id 1) expires on {expires_at:%Y-%m-%d %H:%M} UTC" in fake.messages()[0]


def test_a_time_in_another_zone_is_written_in_utc():
    zone = timezone(timedelta(hours=5, minutes=30))
    key = ApiKey(id=7, key_hash="h", key_preview="p", organization_id=1,
                 expires_at=datetime(2026, 1, 2, 3, 0, tzinfo=zone))
    assert key_rotation._expiry_message([key]) == "API Key p (id 7) expires on 2026-01-01 21:30 UTC"


@pytest.mark.parametrize("extra", [0, 1, 40])
def test_a_long_list_is_cut_to_what_slack_takes(database, slack, extra):
    fake = slack(200)
    for number in range(MAX_KEYS_IN_ALERT + extra):
        _add(database, f"{number:03d}", days=1 + number / 1000)
    KeyManager().check_expiring_keys()
    (message,) = fake.messages()
    assert message.count("preview-") == MAX_KEYS_IN_ALERT
    assert (f"and {extra} more" in message) == (extra > 0)
    assert f"expiring_keys: {MAX_KEYS_IN_ALERT + extra}" in fake.posts[0]["blocks"][3]["text"]["text"]


def test_the_longest_message_is_within_slacks_limit():
    preview = mask_api_key(generate_api_key()[0])
    keys = [ApiKey(id=2**63 - 1, key_hash="h", key_preview=preview, organization_id=1,
                   expires_at=datetime(2026, 1, 1, tzinfo=timezone.utc)) for _ in range(10_000)]
    assert len(key_rotation._expiry_message(keys)) < 2_900


@pytest.mark.parametrize("answer", [200, 503])
def test_the_keys_are_marked_whether_or_not_the_alert_arrived(database, slack, answer):
    slack(answer)
    _add(database, "one")
    _add(database, "two")
    KeyManager().check_expiring_keys()
    with Session(database) as session:
        assert [key.rotation_required for key in session.exec(select(ApiKey))] == [True, True]


def test_a_second_check_sends_what_is_new_or_did_not_arrive(database, slack):
    fake = slack(503, 200)
    _add(database, "one")
    check = KeyManager().check_expiring_keys
    check()
    check()  # The first alert did not arrive.
    assert len(fake.posts) == 2
    check()  # The second one did.
    assert len(fake.posts) == 2
    _add(database, "two")
    check()
    assert "preview-two." in fake.messages()[2]


def _send(manager, severity="medium", message="m", title="t", organization_id=1):
    return manager.send_alert(title, message, severity=severity, organization_id=organization_id)


@pytest.mark.parametrize("severity", ["medium", "high", "critical"])
def test_the_same_alert_is_sent_once(manager, slack, severity):
    fake = slack(200)
    assert _send(manager, severity) is True
    assert _send(manager, severity) is False
    assert len(fake.posts) == 1


def test_the_same_alert_is_sent_again_after_the_throttle_time(manager, slack):
    fake = slack(200)
    _send(manager)
    (key, sent), = manager.recent_alerts.items()
    manager.recent_alerts[key] = [sent[0] - timedelta(minutes=manager.throttle_minutes, seconds=1)]
    assert _send(manager) is True
    assert len(fake.posts) == 2


@pytest.mark.parametrize("other", [
    {"message": "another"}, {"title": "another"}, {"organization_id": 2}, {"severity": "high"},
])
def test_an_alert_that_differs_is_not_a_repeat(manager, slack, other):
    fake = slack(200)
    _send(manager)
    assert _send(manager, **other) is True
    assert len(fake.posts) == 2


FAILURES = [
    400, 404, 500, 503, 302, 307,
    requests.exceptions.ConnectionError(f"Max retries exceeded with url: {HOOK_PATH}"),
    requests.exceptions.Timeout(f"{WEBHOOK} timed out"),
    ValueError(WEBHOOK),
]


@pytest.mark.parametrize("failure", FAILURES, ids=str)
def test_an_alert_that_failed_does_not_count_as_sent(manager, slack, caplog, failure):
    caplog.set_level(logging.DEBUG)
    fake = slack(failure, 200)
    assert _send(manager) is False
    assert "Alert not delivered by any channel" in caplog.text
    assert "Alert sent" not in caplog.text
    assert not manager.recent_alerts
    assert _send(manager) is True
    assert len(fake.posts) == 2


@pytest.mark.parametrize("failure", FAILURES, ids=str)
def test_the_log_does_not_hold_the_webhooks_address(manager, slack, caplog, failure):
    caplog.set_level(logging.DEBUG)
    slack(failure)
    _send(manager)
    assert "Failed to send Slack alert" in caplog.text
    assert HOOK_PATH not in caplog.text
    if isinstance(failure, int):
        assert f"status {failure}" in caplog.text


@pytest.mark.parametrize("severity", ["low", "medium", "high", "critical", "unknown"])
def test_without_a_channel_nothing_is_logged_as_sent(manager, caplog, severity):
    caplog.set_level(logging.DEBUG)
    manager.slack_webhook_url = None
    assert _send(manager, severity) is False
    assert "Alert sent" not in caplog.text
    assert "Alert not delivered by any channel" in caplog.text


@pytest.mark.parametrize("severity, slack_answer, mail_works, sent", [
    ("high", 200, False, True),
    ("high", 503, True, True),
    ("critical", 503, True, True),
    ("high", 503, False, False),
    ("medium", 503, True, False),  # Medium alerts go to Slack only.
    ("low", 200, True, False),
])
def test_one_channel_is_enough(manager, slack, monkeypatch, severity, slack_answer, mail_works, sent):
    mails = []

    class _Mail:
        def __init__(self, *_, **__):
            if not mail_works:
                raise OSError("mail server down")

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def starttls(self):
            """Nothing to do without a connection."""

        def login(self, *_):
            """Nothing to do without a connection."""

        def send_message(self, mail):
            mails.append(mail)

    monkeypatch.setattr(smtplib, "SMTP", _Mail)
    manager.smtp_user = manager.smtp_password = "for-the-test"
    fake = slack(slack_answer)
    assert _send(manager, severity) is sent
    assert len(fake.posts) == (severity != "low")
    assert len(mails) == (severity in ("high", "critical") and mail_works)
