"""A security alert is mailed only to the address the operator set.

ALERT_EMAIL_TO had a default, the address of QWED's maintainer. A server with
SMTP set and without that variable sent its high and critical alerts there.
"""
import logging
import smtplib
from uuid import uuid4

import pytest

from qwed_new.core.alerting import AlertManager


@pytest.fixture
def servers(monkeypatch):
    """The mail servers that were connected to, each a list of the recipients
    it was given."""
    connections = []

    class _Server(smtplib.SMTP):
        """The real send_message, which reads the recipients from the mail."""

        def __init__(self, *_, **__):
            self.recipients = []
            connections.append(self.recipients)

        def __exit__(self, *_):
            return False

        def starttls(self):
            """Nothing to do without a connection."""

        def login(self, *_):
            """Nothing to do without a connection."""

        def ehlo_or_helo_if_needed(self):
            """Nothing to do without a connection."""

        def sendmail(self, from_addr, to_addrs, *_):
            self.recipients.extend(to_addrs)
            return {}

    monkeypatch.setattr(smtplib, "SMTP", _Server)
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    for name in ("SMTP_USER", "SMTP_PASSWORD"):
        monkeypatch.setenv(name, uuid4().hex)
    return connections


def _manager(monkeypatch, recipient):
    if recipient is None:
        monkeypatch.delenv("ALERT_EMAIL_TO", raising=False)
    else:
        monkeypatch.setenv("ALERT_EMAIL_TO", recipient)
    return AlertManager()


@pytest.mark.parametrize("severity", ["high", "critical"])
@pytest.mark.parametrize("recipient", [None, "", " ", "\t\r\n", "\u00a0"], ids=repr)
def test_without_a_recipient_no_mail_server_is_contacted(servers, monkeypatch, caplog, recipient, severity):
    caplog.set_level(logging.DEBUG)
    manager = _manager(monkeypatch, recipient)
    assert manager.send_alert("t", "m", severity=severity) is False
    assert servers == []
    assert "Email alert not sent, not configured: ALERT_EMAIL_TO\n" in caplog.text
    assert "Alert sent" not in caplog.text
    assert not manager.recent_alerts


@pytest.mark.parametrize("severity", ["high", "critical"])
@pytest.mark.parametrize("recipient, expected", [
    ("operator@example.test", ["operator@example.test"]),
    (" operator@example.test\n", ["operator@example.test"]),
    ("a@example.test, b@example.test", ["a@example.test", "b@example.test"]),
    ("Security Team <team@example.test>", ["team@example.test"]),
    ("root", ["root"]),
])
def test_the_mail_goes_to_the_recipient_that_is_set(servers, monkeypatch, recipient, expected, severity):
    assert _manager(monkeypatch, recipient).send_alert("t", "m", severity=severity) is True
    assert servers == [expected]


@pytest.mark.parametrize("missing", [["SMTP_USER"], ["SMTP_PASSWORD"], ["SMTP_USER", "SMTP_PASSWORD"]], ids="+".join)
@pytest.mark.parametrize("recipient, named", [
    ("operator@example.test", "SMTP credentials"),
    (None, "SMTP credentials, ALERT_EMAIL_TO"),
])
def test_the_log_names_all_that_is_missing(servers, monkeypatch, caplog, missing, recipient, named):
    for name in missing:
        monkeypatch.delenv(name)
    assert _manager(monkeypatch, recipient).send_alert("t", "m", severity="high") is False
    assert servers == []
    assert f"Email alert not sent, not configured: {named}\n" in caplog.text


def test_the_mail_to_a_keys_owner_needs_no_alert_recipient(servers, monkeypatch):
    _manager(monkeypatch, None).send_owner_email("owner@example.test", "s", "b")
    assert servers == [["owner@example.test"]]
