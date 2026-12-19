"""A verdict's token says which QWED version decided it, and which
deployment issued it (#734).

A token said "a QWED server reached this verdict". It did not say which
version of QWED, so a token issued before a verifier fix was as good as one
issued after it until it expired; and every deployment named the same
issuer, so two of them differed by key alone.

- A verdict's token is now format 1.1: it signs ``qwed.verifier_version``.
  A 1.1 token without a well-formed version is refused. 1.0 tokens, which
  sign none, are still accepted until they expire.
- The SDK takes ``min_verifier_version`` and refuses a token decided by an
  older version, or one that signs no version.
- The issuer is a setting, ``QWED_ISSUER_DID``.
"""

import time
from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

import qwed_new
from qwed_new.api import main as api_main
from qwed_new.core import attestation
from qwed_new.core.attestation import (
    DEFAULT_ISSUER_DID,
    ISSUER_DID_ENV,
    AttestationConfigError,
    configured_issuer_did,
    create_verification_attestation,
    get_attestation_service,
)
from qwed_new.core.attestation_formats import TOKEN_TYPE, verifier_version_of
from qwed_new.core.tenant_context import TenantContext
from qwed_sdk import attestation as sdk
from qwed_sdk.attestation import (
    AttestationError,
    check_verifier_version,
    verify_attestation,
)

NL, TAB, NBSP, ZWSP = chr(10), chr(9), chr(0xA0), chr(0x200B)
PROOF = "sha256:" + "a" * 64
QUERY = "2 + 2 = 4"
TENANT = TenantContext(organization_id=1, organization_name="Org", tier="free", api_key="k")


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV, ISSUER_DID_ENV):
        monkeypatch.delenv(name, raising=False)
    return get_attestation_service()


def _session():
    return MagicMock()


def _token():
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query=QUERY, proof_hash=PROOF,
    )
    assert issued.is_issued, issued.error
    return issued.token


def _jwks(service):
    return {"keys": [{**key, "alg": "ES256", "use": "sig"} for key in service.get_issuer_info()["public_keys"]]}


def _claims(service, token):
    is_valid, claims, error = service.verify_attestation(token)
    assert is_valid, error
    return claims


def _resigned(service, token, **qwed):
    """The claims of a token the service issued, with ``qwed`` fields set or
    (``...``) removed, signed again with the service's own key: what the
    holder of the key could make."""
    claims = _claims(service, token)
    changed = {name: value for name, value in {**claims["qwed"], **qwed}.items() if value is not ...}
    pair = service._ensure_key_pair()
    return jwt.encode(
        {**claims, "qwed": changed}, pair.private_key_pem, algorithm="ES256",
        headers={"typ": TOKEN_TYPE, "kid": pair.key_id},
    )


# ---------------------------------------------------------------------------
# What a version is
# ---------------------------------------------------------------------------

VERSIONS = {
    "0.0.0": (0, 0, 0), "14.0.0": (14, 0, 0), "14.0.10": (14, 0, 10), "1.22.333": (1, 22, 333),
    "999999.999999.999999": (999999, 999999, 999999),
}

NOT_VERSIONS = {
    "two parts": "14.0",
    "one part": "14",
    "four parts": "14.0.0.0",
    "a v": "v14.0.0",
    "a V": "V14.0.0",
    "a trailing space": "14.0.0 ",
    "a leading space": " 14.0.0",
    "a trailing newline": "14.0.0" + NL,
    "a tab inside": "14." + TAB + "0.0",
    "U+00A0 inside": "14.0" + NBSP + ".0",
    "a zero-width space": "14.0.0" + ZWSP,
    "a release candidate": "14.0.0rc1",
    "a pre-release": "14.0.0-rc.1",
    "build metadata": "14.0.0+build",
    "a dev release": "14.0.0.dev1",
    "a leading zero": "014.0.0",
    "a zero more in the middle": "14.00.0",
    "a sign": "+14.0.0",
    "a negative part": "14.0.-1",
    "an exponent": "1e1.0.0",
    "a hex part": "0x0e.0.0",
    "an underscore in a number": "1_4.0.0",
    "commas": "14,0,0",
    "an empty part": "14..0",
    "a trailing dot": "14.0.0.",
    "a part of seven digits": "1000000.0.0",
    "fullwidth digits": chr(0xFF11) + chr(0xFF14) + ".0.0",
    "Arabic-Indic digits": chr(0x661) + chr(0x664) + ".0.0",
    "a fullwidth dot": "14" + chr(0xFF0E) + "0.0",
    "empty": "",
    "a number": 14.0,
    "a whole number": 14,
    "a tuple": (14, 0, 0),
    "a list": ["14.0.0"],
    "bytes": b"14.0.0",
    "true": True,
    "nothing": None,
}


@pytest.mark.parametrize("text, parts", VERSIONS.items())
def test_a_version_is_three_numbers(text, parts):
    assert verifier_version_of(text) == parts
    assert sdk._version_parts(text) == parts


@pytest.mark.parametrize("value", NOT_VERSIONS.values(), ids=NOT_VERSIONS.keys())
def test_anything_else_is_no_version(value):
    assert verifier_version_of(value) is None
    assert sdk._version_parts(value) is None


def test_this_releases_version_is_one_the_server_can_sign():
    assert verifier_version_of(qwed_new.__version__) is not None


_PARTS = st.one_of(st.integers(0, 999999).map(str), st.sampled_from(["", "01", "1e1", "-1", "+1", " 1", "1 ", "1000000"]))
_VERSION_TEXT = st.one_of(
    st.lists(_PARTS, min_size=1, max_size=5).map(".".join),
    st.tuples(st.lists(_PARTS, min_size=3, max_size=3).map(".".join), st.sampled_from(["", " ", NL, ZWSP, "rc1", "-rc1", "+b", "."]))
    .map("".join),
    st.text(alphabet="0123456789.v-+ " + chr(0xFF11) + chr(0x661), max_size=12),
    st.text(max_size=10),
)


@settings(max_examples=600, deadline=None)
@given(text=_VERSION_TEXT)
def test_property_a_version_is_read_only_in_its_one_written_form(text):
    parts = verifier_version_of(text)

    assert sdk._version_parts(text) == parts, "the SDK reads a version as the server does"
    if parts is not None:
        assert text == ".".join(str(part) for part in parts)
        assert all(0 <= part <= 999999 for part in parts)


# ---------------------------------------------------------------------------
# The token signs the version
# ---------------------------------------------------------------------------

def test_a_verdicts_token_signs_the_version_that_decided_it(service):
    token = _token()
    claims = _claims(service, token)

    assert claims["qwed"]["version"] == "1.1"
    assert claims["qwed"]["verifier_version"] == qwed_new.__version__
    assert sdk.verifier_version(verify_attestation(token, _jwks(service), proof_ref=PROOF)) == verifier_version_of(
        qwed_new.__version__,
    )


def test_a_live_answers_token_signs_the_servers_version(isolated_audit_chain, service):
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: TENANT
    api_main.app.dependency_overrides[api_main.get_session] = _session
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            response = TestClient(api_main.app).post("/verify/math", json={"expression": "2+2=4"})
            assert response.status_code == 200, response.text
            answer = response.json()
    finally:
        api_main.app.dependency_overrides.clear()

    claims = verify_attestation(
        answer["attestation"], _jwks(service), proof_ref=answer["proof_ref"], min_verifier_version=qwed_new.__version__,
    )
    assert claims["qwed"]["verifier_version"] == qwed_new.__version__


@pytest.mark.parametrize("value", [..., *NOT_VERSIONS.values()], ids=["removed", *NOT_VERSIONS.keys()])
def test_a_1_1_token_without_a_well_formed_version_is_refused_though_its_signature_is_good(service, value):
    token = _token()
    forged = _resigned(service, token, verifier_version=value if not isinstance(value, (bytes, tuple)) else str(value))
    jwks = _jwks(service)

    assert service.verify_attestation(_resigned(service, token))[0] is True, "the control: the same claims, signed again"
    assert service.verify_attestation(forged)[0] is False
    with pytest.raises(AttestationError, match="does not say which QWED version"):
        verify_attestation(forged, jwks, proof_ref=PROOF)


def test_the_service_does_not_sign_a_version_it_cannot_write(service):
    for unwritable in ("14.0.0rc1", "", None, "14.0"):
        service.verifier_version = unwritable
        issued = create_verification_attestation(
            status="VERIFIED", verified=True, engine="math", query=QUERY, proof_hash=PROOF,
        )
        assert (issued.is_issued, issued.error_code) == (False, "SIGNING_FAILURE"), unwritable
    now = int(time.time())
    payload = {"iss": service.issuer_did, "sub": "s", "iat": now, "exp": now + 60, "jti": "j", "qwed": {"version": "1.1"}}
    with pytest.raises(ValueError, match="no verifier version"):
        service._sign(payload, TOKEN_TYPE)


def test_a_result_whose_token_cannot_be_signed_is_blocked(service):
    from qwed_new.core.diagnostics import admission_decision
    from qwed_new.core.math_worker import verify_math_request
    from qwed_new.core.trust import attest_and_enforce

    verdict = verify_math_request("2 + 2 = 4", {})
    signed = attest_and_enforce(verdict, engine="math", query="2 + 2 = 4", admission=admission_decision)
    assert signed.status.value == "VERIFIED"

    service.verifier_version = "14.0.0-dev"
    blocked = attest_and_enforce(verdict, engine="math", query="2 + 2 = 4", admission=admission_decision)

    assert blocked.status.value == "BLOCKED"
    assert blocked.developer_fields["constraint_id"] == "api.attestation.signing_error"


# ---------------------------------------------------------------------------
# A 1.0 token, from a server before this change
# ---------------------------------------------------------------------------

def _v1_0_token(service):
    return _resigned(service, _token(), version="1.0", verifier_version=...)


def test_a_1_0_token_is_still_accepted_and_signs_no_version(service):
    token = _v1_0_token(service)

    assert service.verify_attestation(token)[0] is True
    claims = verify_attestation(token, _jwks(service), proof_ref=PROOF)
    assert sdk.verifier_version(claims) is None


def test_a_1_0_token_is_refused_where_a_minimum_is_asked(service):
    token, jwks = _v1_0_token(service), _jwks(service)

    with pytest.raises(AttestationError, match="does not say which QWED version"):
        verify_attestation(token, jwks, proof_ref=PROOF, min_verifier_version="0.0.0")


# ---------------------------------------------------------------------------
# The minimum
# ---------------------------------------------------------------------------

def _claims_of_version(version):
    return {"qwed": {"verifier_version": version}}


MINIMUMS = [
    # (signed, minimum, accepted)
    ("14.0.0", "14.0.0", True),
    ("14.0.1", "14.0.0", True),
    ("14.1.0", "14.0.9", True),
    ("15.0.0", "14.9.9", True),
    ("14.0.10", "14.0.9", True),     # numbers, not text: "10" sorts before "9"
    ("14.0.9", "14.0.10", False),
    ("9.0.0", "14.0.0", False),      # and "9" sorts after "14"
    ("14.0.0", "9.0.0", True),
    ("13.9.9", "14.0.0", False),
    ("14.0.0", "14.0.1", False),
    ("14.0.0", "14.1.0", False),
    ("0.0.0", "0.0.0", True),
    ("0.0.0", "0.0.1", False),
]


@pytest.mark.parametrize("signed, minimum, accepted", MINIMUMS)
def test_a_token_is_accepted_from_the_minimum_up(signed, minimum, accepted):
    claims = _claims_of_version(signed)

    if accepted:
        check_verifier_version(claims, minimum)
    else:
        with pytest.raises(AttestationError, match="below the minimum"):
            check_verifier_version(claims, minimum)


@pytest.mark.parametrize(
    "minimum", [value for value in NOT_VERSIONS.values() if value is not None],
    ids=[name for name, value in NOT_VERSIONS.items() if value is not None],
)
def test_a_minimum_that_is_not_a_version_refuses_every_token(minimum):
    claims = _claims_of_version("999999.0.0")

    with pytest.raises(AttestationError, match="not of the form X.Y.Z"):
        check_verifier_version(claims, minimum)


NO_VERSION_CLAIMS = [{}, {"qwed": None}, {"qwed": "14.0.0"}, {"qwed": {}}, {"qwed": {"verifier_version": 14}}]


@pytest.mark.parametrize("claims", NO_VERSION_CLAIMS, ids=repr)
def test_claims_that_sign_no_version_are_below_every_minimum(claims):
    with pytest.raises(AttestationError, match="does not say which QWED version"):
        check_verifier_version(claims, "0.0.0")


def _as_text(parts):
    return ".".join(str(part) for part in parts)


@settings(max_examples=300, deadline=None)
@given(signed=st.tuples(*[st.integers(0, 999999)] * 3), minimum=st.tuples(*[st.integers(0, 999999)] * 3))
def test_property_the_minimum_compares_numbers(signed, minimum):
    claims = _claims_of_version(_as_text(signed))

    try:
        check_verifier_version(claims, _as_text(minimum))
        accepted = True
    except AttestationError:
        accepted = False

    assert accepted == (signed >= minimum)


def test_the_minimum_through_verify_attestation_and_the_clients(service, monkeypatch):
    import asyncio

    from qwed_sdk import QWEDAsyncClient, QWEDClient

    token, jwks = _token(), _jwks(service)
    answer = {"attestation": token, "proof_ref": PROOF}
    later = "999999.0.0"

    assert verify_attestation(token, jwks, proof_ref=PROOF, min_verifier_version=qwed_new.__version__)
    with pytest.raises(AttestationError, match="below the minimum"):
        verify_attestation(token, jwks, proof_ref=PROOF, min_verifier_version=later)

    client = QWEDClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)
    monkeypatch.setattr(client, "get_jwks", lambda: jwks)
    assert client.verify_attestation(answer, min_verifier_version="0.0.1")
    with pytest.raises(AttestationError, match="below the minimum"):
        client.verify_attestation(answer, min_verifier_version=later)

    async def run():
        async_client = QWEDAsyncClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)

        async def keys():
            return jwks

        monkeypatch.setattr(async_client, "get_jwks", keys)
        assert await async_client.verify_attestation(answer, min_verifier_version="0.0.1")
        with pytest.raises(AttestationError, match="below the minimum"):
            await async_client.verify_attestation(answer, min_verifier_version=later)

    asyncio.run(run())


# ---------------------------------------------------------------------------
# The issuer is a setting
# ---------------------------------------------------------------------------

ISSUERS = [
    "did:qwed:node:local", "did:qwed:node:eu-1", "did:web:qwed.example.com", "did:web:example.com%3A8443",
    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "did:x:" + "a" * 194,
    "did:web:example.com%3a8443:path", "did:qwed::node",  # a lower-case escape; an empty part that is not the last
]

NOT_ISSUERS = {
    "no method": "qwed",
    "did alone": "did:",
    "no identifier": "did:qwed",
    "an empty identifier": "did:qwed:",
    "DID in upper case": "DID:qwed:node",
    "the method in upper case": "did:QWED:node",
    "a fragment": "did:qwed:node#key-1",
    "a query": "did:qwed:node?service=x",
    "a path": "did:qwed:node/path",
    "a space inside": "did:qwed:node local",
    "a leading space": " did:qwed:node",
    "a trailing space": "did:qwed:node ",
    "a trailing newline": "did:qwed:node" + NL,
    "a tab": "did:qwed:" + TAB + "node",
    "U+00A0": "did:qwed:node" + NBSP,
    "a zero-width space": "did:qwed:node" + ZWSP + "local",
    "a Cyrillic look-alike": "did:qw" + chr(0x435) + "d:node:local",
    "a Cyrillic look-alike in the identifier": "did:qwed:n" + chr(0x43E) + "de:local",
    "a fullwidth colon": "did" + chr(0xFF1A) + "qwed:node",
    "an underscore in the method": "did:qw_ed:node",
    "a URL": "https://qwed.example.com",
    "one character over the bound": "did:x:" + "a" * 195,
    "a quote": 'did:qwed:node"',
    "a percent sign with no escape": "did:web:example.com%",
    "an escape of one digit": "did:web:example.com%3",
    "an escape that is not hex": "did:web:example.com%zz",
    "an escape cut by a colon": "did:web:example.com%3:A",
    "a trailing colon": "did:qwed:node:",
    "only colons": "did:qwed:::",
}


@pytest.mark.parametrize("value", ["", "   ", TAB], ids=repr)
def test_an_unset_or_blank_issuer_is_the_default(monkeypatch, value):
    monkeypatch.setenv(ISSUER_DID_ENV, value)
    assert configured_issuer_did() == DEFAULT_ISSUER_DID
    monkeypatch.delenv(ISSUER_DID_ENV)
    assert configured_issuer_did() == DEFAULT_ISSUER_DID == sdk.DEFAULT_ISSUER


@pytest.mark.parametrize("value", ISSUERS)
def test_a_did_is_taken_as_the_issuer(monkeypatch, value):
    monkeypatch.setenv(ISSUER_DID_ENV, value)
    assert len(value) <= 200
    assert configured_issuer_did() == value


@pytest.mark.parametrize("value", NOT_ISSUERS.values(), ids=NOT_ISSUERS.keys())
def test_anything_else_stops_the_service_and_is_not_replaced_by_the_default(monkeypatch, value):
    monkeypatch.setattr(attestation, "_default_service", None)
    monkeypatch.setenv(ISSUER_DID_ENV, value)

    with pytest.raises(AttestationConfigError, match=ISSUER_DID_ENV):
        configured_issuer_did()
    with pytest.raises(AttestationConfigError):
        get_attestation_service()
    assert attestation._default_service is None, "no service is kept, so every call fails the same way"


def test_a_deployments_tokens_name_its_issuer_and_no_other_deployment_accepts_them(monkeypatch):
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(attestation, "_default_service", None)
    monkeypatch.setenv(ISSUER_DID_ENV, "did:qwed:node:eu-1")
    eu = get_attestation_service()
    token = _token()
    claims = _claims(eu, token)
    jwks = _jwks(eu)

    assert claims["iss"] == "did:qwed:node:eu-1"
    assert jwt.get_unverified_header(token)["kid"].startswith("did:qwed:node:eu-1#")
    assert verify_attestation(token, jwks, proof_ref=PROOF, issuer="did:qwed:node:eu-1")

    # Another deployment with the same key (a shared signing key, say) and
    # another name: it does not take the first one's token for its own.
    us = attestation.AttestationService(
        issuer_did="did:qwed:node:us-1", key_continuity_policy="configured",
        private_key_pem=eu._ensure_key_pair().private_key_pem,
    )
    assert us.verify_attestation(token)[0] is False
    assert eu.verify_attestation(token)[0] is True


@pytest.mark.parametrize(
    "other",
    ["did:qwed:node:local", "did:qwed:node:eu-2", "did:qwed:node:eu-1 ", "did:qwed:node:EU-1", "did:qwed:node:eu", ""],
)
def test_the_sdk_refuses_a_token_of_another_issuer_than_the_one_asked(monkeypatch, other):
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(attestation, "_default_service", None)
    monkeypatch.setenv(ISSUER_DID_ENV, "did:qwed:node:eu-1")
    token, jwks = _token(), _jwks(get_attestation_service())

    with pytest.raises(AttestationError):
        verify_attestation(token, jwks, proof_ref=PROOF, issuer=other)


# ---------------------------------------------------------------------------
# A client of a deployment that names itself checks documents too
# ---------------------------------------------------------------------------

EU = "did:qwed:node:eu-1"


@pytest.fixture
def eu(monkeypatch):
    """A deployment whose issuer is set, a token and a signed document of it."""
    from qwed_new.api.verification_context_routes import (
        DiagnosticVerificationContextRequest,
        create_verification_context_from_diagnostic,
    )

    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(attestation, "_default_service", None)
    monkeypatch.setenv(ISSUER_DID_ENV, EU)
    service = get_attestation_service()
    payload = DiagnosticVerificationContextRequest(
        query=QUERY, verifier="v", diagnostic={"status": "UNVERIFIABLE", "agent_message": "m"},
    )
    document = create_verification_context_from_diagnostic(payload, tenant=TENANT, session=None)
    return {"jwks": _jwks(service), "answer": {"attestation": _token(), "proof_ref": PROOF}, "document": document}


def test_a_client_told_the_deployments_issuer_checks_its_tokens_and_documents(eu, monkeypatch):
    from qwed_sdk import QWEDClient

    named = QWEDClient(api_key="k", base_url="http://qwed.test", issuer=EU, allow_insecure_http=True)
    default = QWEDClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)
    for client in (named, default):
        monkeypatch.setattr(client, "get_jwks", lambda: eu["jwks"])

    assert named.verify_attestation(eu["answer"])["iss"] == EU
    assert named.verify_document_attestation(eu["document"])["iss"] == EU
    assert named._document_refusal(eu["document"]) is None

    # A client that expects the default issuer refuses both, as before.
    with pytest.raises(AttestationError):
        default.verify_attestation(eu["answer"])
    assert default._document_refusal(eu["document"]) == "attestation_invalid"
    # An issuer given to one call is the one expected for that call.
    assert default.verify_attestation(eu["answer"], issuer=EU)
    assert default.verify_document_attestation(eu["document"], issuer=EU)
    with pytest.raises(AttestationError):
        named.verify_attestation(eu["answer"], issuer="")


def test_the_async_client_takes_the_issuer_too(eu, monkeypatch):
    import asyncio

    from qwed_sdk import QWEDAsyncClient

    async def keys():
        return eu["jwks"]

    async def run():
        named = QWEDAsyncClient(api_key="k", base_url="http://qwed.test", issuer=EU, allow_insecure_http=True)
        default = QWEDAsyncClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)
        for client in (named, default):
            monkeypatch.setattr(client, "get_jwks", keys)
        assert (await named.verify_attestation(eu["answer"]))["iss"] == EU
        assert await named._document_refusal(eu["document"]) is None
        assert await default._document_refusal(eu["document"]) == "attestation_invalid"

    asyncio.run(run())


@pytest.mark.parametrize("command", ["validate", "resolve"])
def test_the_cli_checks_a_document_of_a_deployment_that_names_itself(eu, tmp_path, command):
    import json

    from click.testing import CliRunner

    from qwed_sdk.cli import cli

    document, keys = tmp_path / "document.json", tmp_path / "jwks.json"
    document.write_text(json.dumps(eu["document"]), encoding="utf-8")
    keys.write_text(json.dumps(eu["jwks"]), encoding="utf-8")
    base = ["context", command, str(document), "--jwks-file", str(keys)]

    named = CliRunner().invoke(cli, [*base, "--issuer", EU])
    default = CliRunner().invoke(cli, base)
    another = CliRunner().invoke(cli, [*base, "--issuer", "did:qwed:node:eu-2"])

    assert named.exit_code == 0, named.output
    # The attestation is accepted. (This document is UNVERIFIABLE, with no
    # proof_ref to resolve, so resolve answers false for that, with no error.)
    assert json.loads(named.output) == ({"valid": True} if command == "validate" else {"resolved": False})
    for refused in (default, another):
        assert refused.exit_code == 1
        assert json.loads(refused.output)["error"] == "attestation_invalid"
