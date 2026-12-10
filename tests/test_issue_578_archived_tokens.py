"""#578: a token kept with a record can be checked after it has expired.

Attestations live for 24 hours by default and 30 days at most, and every
check refused an expired one, so a token stored with an audit row stopped
verifying long before the row was read, even with the key that signed it.

Now the server, the four SDKs and the CLI take a time to check a token at
(``at``): a time not after now, at which the token must have been issued
(``iat``), valid (``nbf``, where it has one) and not yet expired (``exp``).
An auditor checks a stored token at its row's time, which the audit chain
covers. Everything else (the signature, the key, the issuer, the format and
what the token binds) is checked as without it.
"""

import time
from datetime import datetime, timedelta, timezone
from fractions import Fraction

import jwt
import pytest
from click.testing import CliRunner

from qwed_new.core.attestation import AttestationService
from qwed_new.core.attestation import VerificationResult as ServerResult
from qwed_sdk import AttestationError, verify_attestation
from qwed_sdk.attestation import archive_time, check_times_at
from qwed_sdk.cli import _parse_at
from tests.test_issue_319_sdk_attestation import _pem
from tests.test_issue_319_vc_routes_cli import QUERY as CONTEXT_QUERY, api, fresh_service  # noqa: F401

PROOF = "sha256:" + "e" * 64
QUERY = "2+2=4"
DAY = 86_400
ISSUED = int(time.time()) - 3 * DAY  # three days ago: long expired
LIFETIME = DAY


@pytest.fixture
def server():
    service = AttestationService(key_continuity_policy="configured", private_key_pem=_pem(), validity_seconds=LIFETIME)
    jwks = {"keys": [{**k, "alg": "ES256", "use": "sig"} for k in service.get_issuer_info()["public_keys"]]}
    return service, jwks


def _token(service, issued_at=ISSUED):
    result = ServerResult(status="VERIFIED", verified=True, engine="math")
    return service.create_attestation(result, QUERY, proof_hash=PROOF, issued_at=issued_at, store=False).jwt_token


def _verify(token, jwks, **options):
    return verify_attestation(token, jwks, proof_ref=PROOF, query=QUERY, **options)


# ---------------------------------------------------------------- the SDK

def test_an_expired_token_is_refused_now_and_verifies_at_its_records_time(server):
    service, jwks = server
    token = _token(service)

    with pytest.raises(AttestationError, match="expired"):
        _verify(token, jwks)
    claims = _verify(token, jwks, at=ISSUED + 60)

    assert claims["qwed"]["proof_hash"] == PROOF


@pytest.mark.parametrize("at, verifies", [
    (ISSUED - 1, False),            # before it was issued
    (ISSUED, True),                 # the moment it was issued
    (ISSUED + LIFETIME - 1, True),  # its last second
    (ISSUED + LIFETIME, False),     # the moment it expired
    (ISSUED + 2 * LIFETIME, False),
], ids=["before iat", "at iat", "last second", "at exp", "after exp"])
def test_the_bounds_are_iat_and_exp(server, at, verifies):
    service, jwks = server
    token = _token(service)

    if verifies:
        _verify(token, jwks, at=at)
    else:
        with pytest.raises(AttestationError, match="that time"):
            _verify(token, jwks, at=at)


def test_leeway_widens_both_bounds(server):
    service, jwks = server
    token = _token(service)

    _verify(token, jwks, at=ISSUED - 5, leeway=5)
    _verify(token, jwks, at=ISSUED + LIFETIME + 4, leeway=5)
    with pytest.raises(AttestationError):
        _verify(token, jwks, at=ISSUED - 6, leeway=5)


def test_a_time_in_the_future_is_refused(server):
    service, jwks = server
    token = _token(service, issued_at=int(time.time()))

    with pytest.raises(AttestationError, match="in the future"):
        _verify(token, jwks, at=int(time.time()) + 3600)


@pytest.mark.parametrize("at", [
    datetime.fromtimestamp(ISSUED + 60, tz=timezone.utc),
    datetime.fromtimestamp(ISSUED + 60, tz=timezone(timedelta(hours=5, minutes=30))),
    float(ISSUED + 60.9),
], ids=["utc datetime", "offset datetime", "float seconds"])
def test_a_time_can_be_seconds_or_an_aware_datetime(server, at):
    service, jwks = server

    _verify(_token(service), jwks, at=at)


@pytest.mark.parametrize("at", [
    datetime.fromtimestamp(ISSUED + 60), True, float("nan"), float("inf"), str(ISSUED + 60), [ISSUED],
], ids=["naive datetime", "a bool", "nan", "inf", "a string", "a list"])
def test_anything_else_is_refused(server, at):
    service, jwks = server
    token = _token(service)

    with pytest.raises(AttestationError, match="time to verify at"):
        _verify(token, jwks, at=at)


def test_everything_else_is_still_checked(server):
    service, jwks = server
    token = _token(service)
    other = AttestationService(key_continuity_policy="configured", private_key_pem=_pem(), validity_seconds=LIFETIME)

    with pytest.raises(AttestationError, match="another answer"):
        verify_attestation(token, jwks, proof_ref="sha256:" + "f" * 64, at=ISSUED + 60)
    with pytest.raises(AttestationError, match="another statement"):
        verify_attestation(token, jwks, proof_ref=PROOF, query="2+2=5", at=ISSUED + 60)
    others = _token(other)
    with pytest.raises(AttestationError):
        _verify(others, jwks, at=ISSUED + 60)
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(AttestationError):
        _verify(tampered, jwks, at=ISSUED + 60)


def test_a_not_before_is_checked_at_that_time():
    claims = {"iat": ISSUED, "nbf": ISSUED + 100, "exp": ISSUED + LIFETIME}

    with pytest.raises(AttestationError, match="not yet valid at that time"):
        check_times_at(claims, ISSUED + 50, 0)
    check_times_at(claims, ISSUED + 100, 0)


@pytest.mark.parametrize("claims", [
    {"iat": "1", "exp": ISSUED + LIFETIME}, {"iat": ISSUED, "exp": None}, {"iat": True, "exp": ISSUED + LIFETIME},
    {"iat": ISSUED, "exp": ISSUED + LIFETIME, "nbf": "x"},
], ids=["iat a string", "exp null", "iat a bool", "nbf a string"])
def test_claims_that_are_not_times_are_refused(claims):
    with pytest.raises(AttestationError):
        check_times_at(claims, ISSUED + 60, 0)


def test_the_time_keeps_its_precision():
    # CodeRabbit: flooring it let T+0.9 pass for a now of T+0.1.
    assert archive_time(ISSUED + 0.99) == ISSUED + 0.99
    assert archive_time(datetime.fromtimestamp(ISSUED + 0.5, tz=timezone.utc)) == ISSUED + 0.5


def test_a_fraction_of_a_second_in_the_future_is_refused():
    claims = {"iat": ISSUED, "exp": ISSUED + LIFETIME}

    with pytest.raises(AttestationError, match="in the future"):
        check_times_at(claims, ISSUED + 100.9, 0, now=ISSUED + 100.1)
    check_times_at(claims, ISSUED + 100.1, 0, now=ISSUED + 100.1)


def test_a_fraction_past_the_widened_expiry_is_refused():
    claims = {"iat": ISSUED, "exp": ISSUED + 100}

    check_times_at(claims, ISSUED + 101.4, 1.5, now=ISSUED + 1000)
    with pytest.raises(AttestationError, match="had expired at that time"):
        check_times_at(claims, ISSUED + 101.9, 1.5, now=ISSUED + 1000)


@pytest.mark.parametrize("leeway", [float("nan"), float("inf"), -1, "5", True],
                         ids=["nan", "inf", "negative", "a string", "a bool"])
def test_a_leeway_that_is_not_a_finite_number_of_seconds_is_refused(server, leeway):
    service, jwks = server
    token = _token(service)

    with pytest.raises(AttestationError, match="leeway"):
        _verify(token, jwks, at=ISSUED + 60, leeway=leeway)


# ---------------------------------------------------------------- the server

def test_the_server_checks_a_token_at_a_time_too(server):
    service, _ = server
    token = _token(service)

    assert service.verify_attestation(token)[0] is False
    assert service.verify_attestation(token, at=ISSUED + 60)[0] is True


@pytest.mark.parametrize("at", [
    ISSUED - 1, ISSUED + LIFETIME, int(time.time()) + 3600, True, float("nan"), "1", None,
], ids=["before iat", "at exp", "future", "a bool", "nan", "a string", "none is now"])
def test_the_server_refuses_other_times(server, at):
    service, _ = server
    token = _token(service)

    assert service.verify_attestation(token, at=at)[0] is False


# ---------------------------------------------------------------- the CLI

@pytest.mark.parametrize("value, seconds", [
    (str(ISSUED), ISSUED),
    (datetime.fromtimestamp(ISSUED, tz=timezone.utc).isoformat(), ISSUED),
    (datetime.fromtimestamp(ISSUED, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), ISSUED),
    (datetime.fromtimestamp(ISSUED, tz=timezone(timedelta(hours=5, minutes=30))).isoformat(), ISSUED),
    (f"{ISSUED}.5", ISSUED + 0.5),
    (None, None),
], ids=["seconds", "iso offset", "iso z", "iso +05:30", "fractional seconds", "not given"])
def test_the_cli_reads_seconds_or_an_iso_time_with_its_offset(value, seconds):
    assert _parse_at(None, None, value) == seconds


@pytest.mark.parametrize("value", [
    datetime.fromtimestamp(ISSUED).isoformat(), "yesterday", "-5", "\uff11\uff12\uff13", "", "9" * 5000,
    "1.", ".5", "1e9", "1_000", "2023-11-14T22:13:20.000000001Z", "2023-11-14T22:13:20,1234567+00:00",
    "1699999999.9999999999",
], ids=["naive iso", "words", "negative", "fullwidth digits", "empty", "5000 digits",
        "a trailing point", "a leading point", "an exponent", "an underscore", "iso nanoseconds",
        "iso comma, seven digits", "ten decimals"])
def test_the_cli_refuses_anything_else(value):
    import click

    with pytest.raises(click.BadParameter):
        _parse_at(None, None, value)


def test_the_cli_takes_at_on_validate_and_resolve():
    from qwed_sdk.cli import cli

    runner = CliRunner()
    for command in ("validate", "resolve"):
        result = runner.invoke(cli, ["context", command, "--help"])
        assert "--at" in result.output, command


def test_a_check_at_a_time_returns_the_tokens_own_claims(server):
    service, jwks = server
    token = _token(service)

    claims = _verify(token, jwks, at=ISSUED + 60)

    key = service._ensure_key_pair().public_key_pem
    assert claims == jwt.decode(token, key, algorithms=["ES256"], options={"verify_exp": False})


@pytest.mark.parametrize("at", [10**400, -(10**400)], ids=["a huge int", "a huge negative int"])
def test_an_int_too_large_for_a_float_is_refused_not_raised(server, at):
    service, jwks = server
    token = _token(service)

    with pytest.raises(AttestationError):
        _verify(token, jwks, at=at)
    assert service.verify_attestation(token, at=at)[0] is False


@pytest.mark.parametrize("at", [10**400, -(10**400)], ids=["huge", "huge negative"])
def test_an_int_too_large_for_a_float_is_refused_with_a_fractional_leeway(server, at):
    # CodeAnt: at + 0.5 raised OverflowError for an int no float holds. It
    # is now compared exactly: the future, or before the token was issued.
    service, jwks = server
    token = _token(service)

    with pytest.raises(AttestationError):
        _verify(token, jwks, at=at, leeway=0.5)


def test_a_written_fraction_is_kept_exactly():
    # CodeRabbit: as a float, 1699999999.999999999 became 1700000000.0, so a
    # token expiring at 1700000000 was refused at a time before its expiry.
    from qwed_sdk.attestation import parse_time

    at = parse_time("1699999999.999999999")
    claims = {"iat": 1_699_999_000, "exp": 1_700_000_000}

    check_times_at(claims, at, 0, now=1_800_000_000)
    with pytest.raises(AttestationError, match="had expired at that time"):
        check_times_at(claims, parse_time("1700000000"), 0, now=1_800_000_000)


@pytest.mark.parametrize("leeway", [10**400, 10**309], ids=["10**400", "just past the largest float"])
def test_a_leeway_no_float_holds_is_refused_not_raised(server, leeway):
    # Gitar and CodeRabbit: it raised OverflowError when added to a float.
    service, jwks = server
    token = _token(service)

    for at in (None, ISSUED + 60, ISSUED + 0.5):
        with pytest.raises(AttestationError, match="leeway"):
            _verify(token, jwks, at=at, leeway=leeway)


def test_the_leeway_does_not_let_the_time_be_later_than_now(server):
    service, jwks = server
    token = _token(service, issued_at=int(time.time()))

    with pytest.raises(AttestationError, match="in the future"):
        _verify(token, jwks, at=int(time.time()) + 30, leeway=60)


# ---------------------------------------------------------------- documents over HTTP (CodeAnt)

def _old_document(api):  # noqa: F811
    """A document the server signed three days ago: its attestation has expired."""
    import types
    from unittest.mock import patch

    from qwed_new.core import attestation as attestation_module

    clock = types.SimpleNamespace(time=lambda: float(ISSUED))
    with patch.object(attestation_module, "time", clock):
        return api.post("/verification-context/from-diagnostic", json={
            "query": CONTEXT_QUERY, "verifier": "TestVerifier",
            "diagnostic": {"status": "UNVERIFIABLE", "agent_message": "m"},
        }).json()


def test_the_server_checks_an_old_document_at_its_records_time(api):  # noqa: F811
    document = _old_document(api)

    for route, ok in (("/verification-context/validate", {"valid": True}), ("/verification-context/resolve", None)):
        now = api.post(route, json={"document": document}).json()
        then = api.post(route, json={"document": document, "at": ISSUED + 60}).json()
        assert now["error"] == "attestation_invalid", route
        assert "error" not in then, route
        if ok is not None:
            assert then == ok


@pytest.mark.parametrize("at", [True, "1700000000", [ISSUED], {"t": ISSUED}], ids=["a bool", "a string", "a list", "a dict"])
def test_the_server_takes_only_a_number(api, at):  # noqa: F811
    document = _old_document(api)

    assert api.post("/verification-context/validate", json={"document": document, "at": at}).status_code == 422


@pytest.mark.parametrize("at", [ISSUED - 1, ISSUED + LIFETIME, int(time.time()) + 3600],
                         ids=["before iat", "at exp", "in the future"])
def test_the_server_refuses_a_document_at_another_time(api, at):  # noqa: F811
    document = _old_document(api)

    answer = api.post("/verification-context/validate", json={"document": document, "at": at}).json()

    assert answer == {"valid": False, "error": "attestation_invalid"}


def test_an_iso_time_to_the_microsecond_is_exact():
    from qwed_sdk.attestation import parse_time

    assert parse_time("2023-11-14T22:13:20.123456Z") == Fraction(1_700_000_000_123_456, 1_000_000)


def test_the_client_checks_the_time_it_sends():
    # CodeRabbit: a time checked exactly, then rounded for the request, could
    # pass locally and fail on the server. Both now use the sent value.
    from qwed_sdk.client import _document_request, _sent_seconds

    at = Fraction(1_699_999_999_999_999_999, 1_000_000_000)
    sent = _sent_seconds(at)

    assert sent == 1_700_000_000.0
    assert _document_request({"a": 1}, True, at)["at"] == sent
    with pytest.raises(AttestationError, match="had expired at that time"):
        check_times_at({"iat": 1_699_999_000, "exp": 1_700_000_000}, sent, 0, now=1_800_000_000)


def test_the_client_sends_the_time_as_seconds():
    from qwed_sdk.client import _document_request

    moment = datetime.fromtimestamp(ISSUED, tz=timezone.utc) + timedelta(microseconds=500_000)

    assert _document_request({"a": 1}, True, moment) == {"document": {"a": 1}, "require_attestation": True, "at": ISSUED + 0.5}
    assert _document_request({"a": 1}, False, None) == {"document": {"a": 1}, "require_attestation": False}
    # Not sent where no attestation is checked: the server reads it only then.
    assert _document_request({"a": 1}, False, moment) == {"document": {"a": 1}, "require_attestation": False}
    assert _document_request({"a": 1}, False, 10**400) == {"document": {"a": 1}, "require_attestation": False}
    for at in ("yesterday", 10**400, -(10**400)):
        with pytest.raises(AttestationError):
            _document_request({"a": 1}, True, at)
