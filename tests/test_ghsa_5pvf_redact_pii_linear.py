"""redact_pii reads a long text in linear time (GHSA-5pvf-gp6r-x9px).

Its e-mail pattern had no anchor on the left, so on a long run of letters,
digits or dots with no ``@`` the regex engine began a match at every
character and read to the end of the run each time: time quadratic in the
run. ``/verification-context/from-diagnostic`` passes the caller's query to
it, so one request with a long query held a server thread for minutes.

The guards' e-mail patterns had the same fault and were fixed with
``RunSearch`` (GHSA-v3m4); this function was not. It now uses the same
search, and redacts exactly what it redacted before.
"""

import re
import time
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.security import (
    PII_PATTERNS,
    EnhancedSecurityGateway,
    SecurityGateway,
    redact_pii,
)

# Long enough that the quadratic search took several seconds, short enough
# that a linear one takes a few milliseconds on a slow machine.
LONG = 60_000
BOUND_SECONDS = 2.0
NL, TAB, NBSP, ZWSP = chr(10), chr(9), chr(0xA0), chr(0x200B)
E_ACUTE, CYRILLIC_A, FULLWIDTH_A = chr(0xE9), chr(0x430), chr(0xFF41)


def _old_redact_pii(text):
    """What redact_pii did before: ``re.sub`` with each pattern as written."""
    redacted = text
    for name, pattern in PII_PATTERNS.items():
        redacted = re.sub(pattern, f"[{name}_REDACTED]", redacted)
    return redacted


def _seconds(function, *args):
    start = time.perf_counter()
    function(*args)
    return time.perf_counter() - start


# ---------------------------------------------------------------------------
# Long inputs: each took time quadratic in its length
# ---------------------------------------------------------------------------

LONG_TEXTS = {
    "letters": "x" * LONG,
    "upper-case letters": "X" * LONG,
    "digits": "1" * LONG,
    "dots": "." * LONG,
    "letters and dots": "a." * (LONG // 2),
    "each other local-part character": "_%+-" * (LONG // 4),
    "a run that ends in @": "x" * LONG + "@",
    "a run, @, and a run with no dot": "x" * (LONG // 2) + "@" + "y" * (LONG // 2),
    "a run, @, and dots": "x" * (LONG // 2) + "@" + "." * (LONG // 2),
    "a run, @, and one-letter labels": "x" * (LONG // 2) + "@" + "a." * (LONG // 4),
    "a run, @, a run and a digit ending": "x" * (LONG // 2) + "@" + "y" * (LONG // 2) + ".1",
    "only @": "@" * LONG,
    "x@ repeated": "x@" * (LONG // 2),
    "runs with a space between": ("x" * 99 + " ") * (LONG // 100),
    "runs with a newline between": ("x" * 99 + NL) * (LONG // 100),
    "runs with a zero-width space between": ("x" * 99 + ZWSP) * (LONG // 100),
    "a run after an address": "a@b.co " + "x" * LONG,
    "a run before an address": "x" * LONG + " a@b.co",
    "a run glued to an address": "x" * LONG + "@b.co",
    "addresses end to end": "a@b.co" * (LONG // 6),
    "phone-like digits and dashes": "123-456-789-" * (LONG // 12),
    "IP-like digits and dots": "1.2.3." * (LONG // 6),
    "letters that are not ASCII": E_ACUTE * LONG,
    "fullwidth letters": FULLWIDTH_A * LONG,
}


@pytest.mark.parametrize("text", LONG_TEXTS.values(), ids=LONG_TEXTS.keys())
def test_a_long_text_is_read_in_time(text):
    assert _seconds(redact_pii, text) < BOUND_SECONDS


def test_ten_times_the_text_takes_about_ten_times_as_long_not_a_hundred():
    """Linear, with room for noise: the quadratic search took a hundred times."""
    short, long = "x" * 40_000, "x" * 400_000
    redact_pii(short)  # warm up

    assert _seconds(redact_pii, long) < max(40 * _seconds(redact_pii, short), 1.0)


@pytest.mark.parametrize("text", LONG_TEXTS.values(), ids=LONG_TEXTS.keys())
def test_a_long_text_is_redacted_as_before(text):
    """Checked on a piece short enough for the old search."""
    piece = text[:2_000] + text[-2_000:]

    assert redact_pii(piece) == _old_redact_pii(piece)


def test_an_address_at_the_end_of_a_long_run_is_still_redacted():
    text = "x" * LONG + "@example.com and " + "y" * LONG

    assert redact_pii(text) == "[EMAIL_REDACTED] and " + "y" * LONG


@pytest.mark.parametrize("gateway", [SecurityGateway, EnhancedSecurityGateway], ids=["basic", "enhanced"])
def test_the_gateways_redact_through_the_same_function(gateway):
    text = "x" * LONG + " a@b.co"

    assert _seconds(gateway().redact_pii, text) < BOUND_SECONDS
    assert gateway().redact_pii("mail a@b.co now") == "mail [EMAIL_REDACTED] now"


# ---------------------------------------------------------------------------
# What is redacted has not changed
# ---------------------------------------------------------------------------

REDACTED = {
    "a plain address": ("write to alice@example.com today", "write to [EMAIL_REDACTED] today"),
    "upper case": ("ALICE@EXAMPLE.COM", "[EMAIL_REDACTED]"),
    "a tag and dots": ("a.b+tag@mail.example.co.uk", "[EMAIL_REDACTED]"),
    "each local-part character": ("a_b%c+d-e.f@x.io", "[EMAIL_REDACTED]"),
    "after a colon": ("mailto:alice@example.com", "mailto:[EMAIL_REDACTED]"),
    "in brackets": ("<alice@example.com>", "<[EMAIL_REDACTED]>"),
    "two, with a comma": ("a@b.co,c@d.org", "[EMAIL_REDACTED],[EMAIL_REDACTED]"),
    "two, with a newline": ("a@b.co" + NL + "c@d.org", "[EMAIL_REDACTED]" + NL + "[EMAIL_REDACTED]"),
    # The second starts with the dot the first one's domain gave back.
    "two, end to end": ("a@b.co.x@y.zz", "[EMAIL_REDACTED][EMAIL_REDACTED]"),
    "a second @ after the first address": ("a@b.co@c.de", "[EMAIL_REDACTED]@c.de"),
    "a local part that starts with a dot": (".a@b.co", "[EMAIL_REDACTED]"),
    "a domain with a hyphen": ("a@my-host.example", "[EMAIL_REDACTED]"),
    "after text that is not ASCII": (E_ACUTE + "a@b.co", E_ACUTE + "[EMAIL_REDACTED]"),
    "a phone number": ("call 555-123-4567", "call [PHONE_REDACTED]"),
    "a social security number": ("ssn 123-45-6789", "ssn [SSN_REDACTED]"),
    "an IP address": ("from 10.0.0.1", "from [IP_REDACTED]"),
    "an address and a phone number": ("a@b.co 555.123.4567", "[EMAIL_REDACTED] [PHONE_REDACTED]"),
}

NOT_REDACTED = {
    "no @": "alice.example.com",
    "no local part": "@example.com",
    "no domain": "alice@",
    "no dot in the domain": "alice@localhost",
    "a one-letter ending": "alice@example.c",
    "a digit ending": "alice@example.123",
    "a space before the @": "alice @example.com",
    "a space after the @": "alice@ example.com",
    "a zero-width space before the @": "alice" + ZWSP + "@example.com",
    "U+00A0 after the @": "alice@" + NBSP + "example.com",
    "a look-alike letter for the whole local part": CYRILLIC_A + "@example.com",
    "a fullwidth @": "alice" + chr(0xFF20) + "example.com",
    "empty": "",
    "only spaces": "   ",
}


@pytest.mark.parametrize("text, expected", REDACTED.values(), ids=REDACTED.keys())
def test_what_was_redacted_is_redacted(text, expected):
    assert redact_pii(text) == expected
    assert _old_redact_pii(text) == expected, "and it is what the old search gave"


@pytest.mark.parametrize("text", NOT_REDACTED.values(), ids=NOT_REDACTED.keys())
def test_what_was_left_alone_is_left_alone(text):
    assert redact_pii(text) == text
    assert _old_redact_pii(text) == text, "and the old search left it too"


@pytest.mark.parametrize("value", [None, 7, 1.5, b"a@b.co", ["a@b.co"], {"a": "a@b.co"}], ids=repr)
def test_a_value_that_is_not_text_is_given_back_as_text(value):
    assert redact_pii(value) == str(value)


def test_the_patterns_are_the_ones_published():
    """Callers read PII_PATTERNS; the fix changes how the first is searched, not what it is."""
    assert set(PII_PATTERNS) == {"EMAIL", "PHONE", "SSN", "IP"}
    assert PII_PATTERNS["EMAIL"] == r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
    assert SecurityGateway().pii_patterns is PII_PATTERNS


# ---------------------------------------------------------------------------
# Property: the same output as the old search, on every text
# ---------------------------------------------------------------------------

_PIECES = st.sampled_from([
    "a", "B", "z9", "1", "23", ".", "..", "-", "_", "%", "+", "@", "@@", " ", NL, TAB, NBSP, ZWSP, ",", ":", "<", ">",
    "a@b.co", "x@y.zz", ".co", ".c", ".123", "co", "example", "555-123-4567", "123-45-6789", "10.0.0.1",
    E_ACUTE, CYRILLIC_A, FULLWIDTH_A, chr(0xFF20),
])
_TEXTS = st.one_of(
    st.lists(_PIECES, max_size=14).map("".join),
    st.text(alphabet="ab1.@-_%+ " + NL, max_size=40),
    st.text(max_size=30),
)


@settings(max_examples=1500, deadline=None)
@given(text=_TEXTS)
def test_property_the_output_is_what_the_old_search_gave(text):
    assert redact_pii(text) == _old_redact_pii(text)


@settings(max_examples=300, deadline=None)
@given(text=_TEXTS, run=st.sampled_from(["x", "1", ".", "a.", "-", "x@", "@"]), times=st.integers(0, 300))
def test_property_a_run_before_or_after_a_text_changes_nothing_else(text, run, times):
    padded = run * times + " " + text + " " + run * times

    assert redact_pii(padded) == _old_redact_pii(padded)


# ---------------------------------------------------------------------------
# Through the route that passes the caller's query to it
# ---------------------------------------------------------------------------

def test_from_diagnostic_writes_its_audit_row_for_a_long_query_in_time():
    from qwed_new.api import verification_context_routes as routes
    from qwed_new.core.tenant_context import TenantContext

    tenant = TenantContext(organization_id=1, organization_name="Org", tier="free", api_key="k")
    payload = routes.DiagnosticVerificationContextRequest(
        query="x" * LONG, verifier="v", diagnostic={"status": "UNVERIFIABLE", "agent_message": "m"},
    )
    audit = MagicMock()

    with patch.object(routes, "get_audit_logger", return_value=audit):
        taken = _seconds(routes.create_verification_context_from_diagnostic, payload, tenant, MagicMock())

    assert taken < BOUND_SECONDS
    assert audit.log_verification.call_args.kwargs["query"] == "x" * LONG


# ---------------------------------------------------------------------------
# PII_PATTERNS is public: a pattern a deployment changed or added still works
# ---------------------------------------------------------------------------

OWN_PATTERNS = {
    # Starts at a character an address's local part cannot have: a search
    # that only began at local-part characters would never try it.
    "an address in angle brackets": (r"<[^>]+@[^>]+>", "from <alice@example.com> today", "from [EMAIL_REDACTED] today"),
    "an address written out": (r"\w+ at \w+ dot \w+", "alice at example dot com", "[EMAIL_REDACTED]"),
    "an address with a display name": (r'"[^"]*" <\S+@\S+>', 'to "A B" <a@b.co> now', "to [EMAIL_REDACTED] now"),
    "the published pattern in upper case only": (r"[A-Z]+@[A-Z]+\.[A-Z]{2,}", "x ALICE@EXAMPLE.COM", "x [EMAIL_REDACTED]"),
    "a pattern anchored at a space": (r" \S+@\S+", "to a@b.co", "to[EMAIL_REDACTED]"),
}


@pytest.mark.parametrize("pattern, text, expected", OWN_PATTERNS.values(), ids=OWN_PATTERNS.keys())
def test_an_email_pattern_a_deployment_set_is_searched_as_before(monkeypatch, pattern, text, expected):
    monkeypatch.setitem(PII_PATTERNS, "EMAIL", pattern)

    assert redact_pii(text) == expected
    assert _old_redact_pii(text) == expected


ADDED_PATTERNS = {
    "a card number": (r"\b\d{4} \d{4} \d{4} \d{4}\b", "card 1234 5678 9012 3456", "card [CARD_REDACTED]"),
    "a pattern that can match nothing": (r"x*", "ab", "[CARD_REDACTED]a[CARD_REDACTED]b[CARD_REDACTED]"),
    "a pattern with a group": (r"(id)-(\d+)", "id-42 and id-7", "[CARD_REDACTED] and [CARD_REDACTED]"),
}


@pytest.mark.parametrize("pattern, text, expected", ADDED_PATTERNS.values(), ids=ADDED_PATTERNS.keys())
def test_a_pattern_a_deployment_added_is_searched_as_before(monkeypatch, pattern, text, expected):
    monkeypatch.setitem(PII_PATTERNS, "CARD", pattern)

    assert redact_pii(text) == expected
    assert _old_redact_pii(text) == expected


def test_the_published_pattern_under_another_name_is_linear_too(monkeypatch):
    monkeypatch.setitem(PII_PATTERNS, "WORK_EMAIL", PII_PATTERNS["EMAIL"])
    monkeypatch.delitem(PII_PATTERNS, "EMAIL")

    assert _seconds(redact_pii, "x" * LONG) < BOUND_SECONDS
    assert redact_pii("to a@b.co") == "to [WORK_EMAIL_REDACTED]"


@settings(max_examples=300, deadline=None)
@given(text=_TEXTS, pattern=st.sampled_from([r"<[^>]+@[^>]+>", r"\S+@\S+", r"[a-z]+@", r"@[a-z.]+", r"\w+ at \w+"]))
def test_property_any_email_pattern_gives_what_re_sub_gives(text, pattern):
    with patch.dict(PII_PATTERNS, {"EMAIL": pattern}):
        assert redact_pii(text) == _old_redact_pii(text)
