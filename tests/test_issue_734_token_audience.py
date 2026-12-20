"""A verdict's token names the organisation it was issued for (#734).

A token issued to one organisation verified for any consumer that trusted
the same key: nothing in it said who it was for. A verdict's token now
names its audience, ``qwed.audience``: "org:" and the number of the
organisation whose request the server answered.

- Every route signs it. An organisation that cannot be named gets no token,
  and so a BLOCKED result, never a token for nobody in particular.
- The SDKs take ``audience`` and refuse a token issued for another, or one
  that names none.
- ``/verification-context/from-diagnostic`` refuses to restate a token that
  names another organisation than the caller's, before any engine runs.

The claim is under ``qwed`` and not the registered ``aud``: PyJWT refuses a
token with an ``aud`` it was not asked to check, so every released Python
SDK, and the server's own check, would refuse the new tokens.
"""

from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from qwed_new.api import main as api_main
from qwed_new.api.verification_context_routes import (
    ATTESTED_FOR_ANOTHER_AUDIENCE,
    DiagnosticVerificationContextRequest,
    create_verification_context_from_diagnostic,
)
from qwed_new.core import attestation
from qwed_new.core.attestation import (
    ISSUER_DID_ENV,
    create_verification_attestation,
    get_attestation_service,
)
from qwed_new.core.attestation_formats import (
    TOKEN_TYPE,
    audience_of_organization,
    is_audience,
)
from qwed_new.core.code_verifier import CodeVerifier
from qwed_new.core.diagnostics import admission_decision
from qwed_new.core.tenant_context import TenantContext
from qwed_new.core.trust import attest_and_enforce
from qwed_sdk.attestation import AttestationError, check_audience, verify_attestation

NL, TAB, NBSP, ZWSP = chr(10), chr(9), chr(0xA0), chr(0x200B)
PROOF = "sha256:" + "a" * 64
QUERY = "2 + 2 = 4"
SAFE_CODE = "x = 1" + NL


def _tenant(organization_id):
    return TenantContext(organization_id=organization_id, organization_name="Org", tier="free", api_key="k")


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV, ISSUER_DID_ENV):
        monkeypatch.delenv(name, raising=False)
    return get_attestation_service()


def _jwks(service):
    return {"keys": [{**key, "alg": "ES256", "use": "sig"} for key in service.get_issuer_info()["public_keys"]]}


def _token(audience=None, query=QUERY, proof=PROOF, engine="math", admission=None, proof_encoding=None):
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine=engine, query=query, proof_hash=proof, audience=audience,
        admission=admission, proof_encoding=proof_encoding,
    )
    assert issued.is_issued, issued.error
    return issued.token


def _claims(service, token):
    is_valid, claims, error = service.verify_attestation(token)
    assert is_valid, error
    return claims


def _resigned(service, token, **qwed):
    """A token's claims with ``qwed`` fields set or (``...``) removed, signed
    again with the service's own key: what the holder of the key could make."""
    claims = _claims(service, token)
    changed = {name: value for name, value in {**claims["qwed"], **qwed}.items() if value is not ...}
    pair = service._ensure_key_pair()
    return jwt.encode(
        {**claims, "qwed": changed}, pair.private_key_pem, algorithm="ES256",
        headers={"typ": TOKEN_TYPE, "kid": pair.key_id},
    )


# ---------------------------------------------------------------------------
# What an audience is
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("organization_id, audience", [(1, "org:1"), (7, "org:7"), (10, "org:10"), (10**17, "org:" + "1" + "0" * 17)])
def test_an_organisation_is_named_by_its_number(organization_id, audience):
    assert audience_of_organization(organization_id) == audience
    assert is_audience(audience)


@pytest.mark.parametrize("organization_id", [0, -1, 10**18, True, False, "1", 1.0, None, [1], b"1"], ids=repr)
def test_what_is_not_an_organisations_number_names_no_audience(organization_id):
    with pytest.raises(ValueError, match="organisation number"):
        audience_of_organization(organization_id)


NOT_AUDIENCES = {
    "the number alone": "7",
    "no number": "org:",
    "zero": "org:0",
    "a leading zero": "org:07",
    "a negative number": "org:-7",
    "a sign": "org:+7",
    "upper case": "ORG:7",
    "a capital": "Org:7",
    "another word": "organization:7",
    "an underscore for the colon": "org_7",
    "a hyphen for the colon": "org-7",
    "two colons": "org::7",
    "a space after the colon": "org: 7",
    "a leading space": " org:7",
    "a trailing space": "org:7 ",
    "a trailing newline": "org:7" + NL,
    "a tab": "org:" + TAB + "7",
    "U+00A0": "org:7" + NBSP,
    "a zero-width space": "org:7" + ZWSP,
    "a fullwidth digit": "org:" + chr(0xFF17),
    "an Arabic-Indic digit": "org:" + chr(0x667),
    "a fullwidth colon": "org" + chr(0xFF1A) + "7",
    "a Cyrillic look-alike": chr(0x43E) + "rg:7",
    "a decimal": "org:7.0",
    "an exponent": "org:1e3",
    "nineteen digits": "org:" + "1" * 19,
    "two organisations": "org:7,org:8",
    "empty": "",
    "a number": 7,
    "a list": ["org:7"],
    "bytes": b"org:7",
    "true": True,
    "nothing": None,
}


@pytest.mark.parametrize("value", NOT_AUDIENCES.values(), ids=NOT_AUDIENCES.keys())
def test_anything_else_is_no_audience(value):
    assert is_audience(value) is False


# ---------------------------------------------------------------------------
# The token names it
# ---------------------------------------------------------------------------

def test_a_token_names_the_organisation_it_is_issued_for(service):
    token = _token("org:7")

    assert _claims(service, token)["qwed"]["audience"] == "org:7"
    assert verify_attestation(token, _jwks(service), proof_ref=PROOF, audience="org:7")["qwed"]["audience"] == "org:7"


def test_a_token_issued_for_nobody_names_no_audience(service):
    assert "audience" not in _claims(service, _token())["qwed"]


@pytest.mark.parametrize(
    "value", [value for value in NOT_AUDIENCES.values() if isinstance(value, str)],
    ids=[name for name, value in NOT_AUDIENCES.items() if isinstance(value, str)],
)
def test_the_service_does_not_sign_an_audience_that_is_not_one(service, value):
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query=QUERY, proof_hash=PROOF, audience=value,
    )

    assert (issued.is_issued, issued.error_code) == (False, "SIGNING_FAILURE")


@pytest.mark.parametrize(
    "value", [value for value in NOT_AUDIENCES.values() if not isinstance(value, bytes)],
    ids=[name for name, value in NOT_AUDIENCES.items() if not isinstance(value, bytes)],
)
def test_a_1_1_token_with_an_audience_that_is_not_one_is_refused_though_its_signature_is_good(service, value):
    token = _token("org:7")
    forged = _resigned(service, token, audience=value)

    assert service.verify_attestation(_resigned(service, token))[0] is True, "the control: the same claims, signed again"
    assert service.verify_attestation(forged)[0] is False


@pytest.mark.parametrize("organization_id", [0, -5, True, "7", 7.0, 10**18], ids=repr)
def test_a_result_for_an_organisation_that_cannot_be_named_is_blocked_not_signed_for_nobody(service, organization_id):
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")
    named = attest_and_enforce(verdict, engine="code", query=SAFE_CODE, admission=admission_decision, organization_id=7)
    assert named.status.value == "VERIFIED"

    blocked = attest_and_enforce(
        verdict, engine="code", query=SAFE_CODE, admission=admission_decision, organization_id=organization_id,
    )

    assert blocked.status.value == "BLOCKED"
    assert blocked.developer_fields["constraint_id"] == "api.attestation.audience_unnameable"
    # The verdict that was not admitted is kept beside the block, whole.
    assert blocked.developer_fields["verdict_status"] == "VERIFIED"
    assert blocked.developer_fields["verdict_proof_ref"] == verdict.proof_ref
    assert blocked.developer_fields["verdict_agent_message"] == verdict.agent_message
    assert blocked.developer_fields["verdict_developer_fields"] == verdict.developer_fields
    assert blocked.proof_ref is None


# ---------------------------------------------------------------------------
# Through the routes
# ---------------------------------------------------------------------------

def _session():
    return MagicMock()


@pytest.fixture
def client_of(isolated_audit_chain, service):
    """A client of the API as an organisation."""
    def as_organisation(organization_id):
        api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: _tenant(organization_id)
        api_main.app.dependency_overrides[api_main.get_session] = _session
        return TestClient(api_main.app)

    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield as_organisation
    finally:
        api_main.app.dependency_overrides.clear()


ROUTES = {
    "/verify/math": {"expression": "2+2=4"},
    "/verify/code": {"code": SAFE_CODE},
    "/verify/sql": {"query": "SELECT id FROM users", "schema_ddl": "CREATE TABLE users (id INT, name TEXT);"},
}


@pytest.mark.parametrize("route, body", ROUTES.items())
@pytest.mark.parametrize("organization_id", [1, 12])
def test_a_live_answers_token_names_the_callers_organisation(client_of, service, route, body, organization_id):
    response = client_of(organization_id).post(route, json=body)
    assert response.status_code == 200, response.text
    answer = response.json()
    mine = f"org:{organization_id}"

    jwks = _jwks(service)
    claims = verify_attestation(answer["attestation"], jwks, proof_ref=answer["proof_ref"], audience=mine)
    assert claims["qwed"]["audience"] == mine
    with pytest.raises(AttestationError, match="another audience"):
        verify_attestation(answer["attestation"], jwks, proof_ref=answer["proof_ref"], audience="org:2")


def test_a_live_batch_items_token_names_the_callers_organisation(client_of, service):
    client = client_of(12)
    body = client.post("/verify/batch", json={"items": [
        {"type": "math", "query": "2+2=4"}, {"type": "code", "query": SAFE_CODE},
    ]}).json()
    job = client.get("/verify/batch/" + body["job_id"]).json() if "items" not in body else body

    for item in job["items"]:
        answer = item["result"]
        claims = verify_attestation(answer["attestation"], _jwks(service), proof_ref=answer["proof_ref"], audience="org:12")
        assert claims["qwed"]["audience"] == "org:12"


# ---------------------------------------------------------------------------
# The SDK checks the audience asked
# ---------------------------------------------------------------------------

def _claims_naming(audience):
    return {"qwed": {"audience": audience}} if audience is not ... else {"qwed": {}}


ANOTHER = [
    # (signed, asked)
    ("org:8", "org:7"), ("org:70", "org:7"), ("org:7", "org:70"), ("org:07", "org:7"), ("ORG:7", "org:7"),
    ("org:7 ", "org:7"), (" org:7", "org:7"), ("org:7" + NL, "org:7"), ("org:7" + ZWSP, "org:7"),
    ("org:" + chr(0xFF17), "org:7"), ("7", "org:7"), (7, "org:7"), (["org:7"], "org:7"), (None, "org:7"),
    (..., "org:7"), ("org:7", ""), ("", ""), (None, None), ("org:7", None), ("org:7", 7), ("org:7", ["org:7"]),
    ("org:7", "org:7 "), ("org:7", "ORG:7"),
]


@pytest.mark.parametrize("signed, asked", ANOTHER, ids=repr)
def test_a_token_for_another_audience_than_the_one_asked_is_refused(signed, asked):
    claims = _claims_naming(signed)

    with pytest.raises(AttestationError, match="another audience"):
        check_audience(claims, asked)


@pytest.mark.parametrize("claims", [{}, {"qwed": None}, {"qwed": "org:7"}, {"qwed": ["org:7"]}], ids=repr)
def test_claims_with_no_qwed_object_name_no_audience(claims):
    with pytest.raises(AttestationError, match="another audience"):
        check_audience(claims, "org:7")


def test_the_audience_asked_is_accepted():
    check_audience(_claims_naming("org:7"), "org:7")


_AUDIENCE_TEXT = st.one_of(
    st.integers(0, 120).map(lambda number: f"org:{number}"),
    st.sampled_from(["org:7", "org:07", "ORG:7", "org:7 ", " org:7", "org:7" + ZWSP, "7", "", "org:"]),
    st.text(alphabet="org:0127 " + chr(0xFF17), max_size=8),
)


@settings(max_examples=500, deadline=None)
@given(signed=st.one_of(_AUDIENCE_TEXT, st.none(), st.integers(0, 9)), asked=_AUDIENCE_TEXT)
def test_property_a_token_is_accepted_only_for_the_audience_written_the_same(signed, asked):
    try:
        check_audience(_claims_naming(signed), asked)
        accepted = True
    except AttestationError:
        accepted = False

    assert accepted == (isinstance(signed, str) and signed == asked and asked != "")


@pytest.mark.parametrize("audience", [7, ["org:7"], {"org": 7}, True], ids=repr)
def test_the_sdk_refuses_a_token_whose_audience_is_not_text_asked_for_or_not(service, audience):
    """As the Go and Rust SDKs do, which cannot read any other kind. A 1.0
    token, which the server accepts whatever it carries there."""
    old = _resigned(service, _token("org:7"), version="1.0", verifier_version=..., audience=audience)
    jwks = _jwks(service)
    assert service.verify_attestation(old)[0] is True

    with pytest.raises(AttestationError, match="audience that is not text"):
        verify_attestation(old, jwks, proof_ref=PROOF)


def test_the_audience_through_verify_attestation_and_the_clients(service, monkeypatch):
    import asyncio

    from qwed_sdk import QWEDAsyncClient, QWEDClient

    jwks = _jwks(service)
    mine, anyones = _token("org:7"), _token()
    answer = {"attestation": mine, "proof_ref": PROOF}

    # Asked or not, a token for the audience is accepted; one that names
    # none is accepted only where none is asked.
    assert verify_attestation(mine, jwks, proof_ref=PROOF)
    assert verify_attestation(anyones, jwks, proof_ref=PROOF)
    with pytest.raises(AttestationError, match="another audience"):
        verify_attestation(anyones, jwks, proof_ref=PROOF, audience="org:7")

    client = QWEDClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)
    monkeypatch.setattr(client, "get_jwks", lambda: jwks)
    assert client.verify_attestation(answer, audience="org:7")
    with pytest.raises(AttestationError, match="another audience"):
        client.verify_attestation(answer, audience="org:8")

    async def run():
        async_client = QWEDAsyncClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)

        async def keys():
            return jwks

        monkeypatch.setattr(async_client, "get_jwks", keys)
        assert await async_client.verify_attestation(answer, audience="org:7")
        with pytest.raises(AttestationError, match="another audience"):
            await async_client.verify_attestation(answer, audience="org:8")

    asyncio.run(run())


# ---------------------------------------------------------------------------
# from-diagnostic does not restate another organisation's token
# ---------------------------------------------------------------------------

def _code_verdict(audience, admission="ADMIT"):
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")
    return verdict.proof_ref, _token(
        audience, query=SAFE_CODE, proof=verdict.proof_ref, engine="code", admission=admission,
        proof_encoding=verdict.proof_encoding,
    )


def _document(token, proof_ref, organization_id):
    payload = DiagnosticVerificationContextRequest(
        query=SAFE_CODE, verifier="v", attestation_token=token,
        diagnostic={"status": "VERIFIED", "agent_message": "m", "proof_ref": proof_ref},
    )
    return create_verification_context_from_diagnostic(payload, tenant=_tenant(organization_id), session=None)


def _outcome(document):
    fields = document["context"]["evidence"]["evidence"]["developer_fields"]
    return document["verdict"], document["context"]["decision"]["admission"], fields["constraint_id"]


def test_the_organisation_a_token_was_issued_for_can_restate_it(service):
    proof_ref, token = _code_verdict("org:7")

    assert _outcome(_document(token, proof_ref, 7))[:2] == ("VERIFIED", "ADMIT")


@pytest.mark.parametrize("caller", [1, 8, 70, 77, 6])
def test_another_organisation_cannot_and_no_engine_is_run_for_it(service, caller):
    proof_ref, token = _code_verdict("org:7")

    with patch("qwed_new.api.verification_context_routes.reverify", side_effect=AssertionError("an engine was asked")):
        document = _document(token, proof_ref, caller)

    assert _outcome(document) == ("BLOCKED", "DENY", ATTESTED_FOR_ANOTHER_AUDIENCE)
    fields = document["context"]["evidence"]["evidence"]["developer_fields"]
    assert fields["attested_proof_ref"] == proof_ref
    assert "org:7" not in str(document), "the other organisation is not named to the caller"


@pytest.mark.parametrize("caller", [1, 7, 12])
def test_a_token_that_names_no_audience_is_restated_as_before(service, caller):
    """A token from before this change, or one issued for no organisation."""
    proof_ref, token = _code_verdict(None)

    assert _outcome(_document(token, proof_ref, caller))[:2] == ("VERIFIED", "ADMIT")


OLD_FORMAT_AUDIENCES = ["org:8", "org:7 ", "ORG:7", "org:07", "7", 7, ["org:7"], {"org": 7}, "", True]


@pytest.mark.parametrize("audience", OLD_FORMAT_AUDIENCES, ids=repr)
def test_a_1_0_token_that_carries_an_audience_is_held_to_it_as_written(service, audience):
    """Format 1.0 does not define the claim, so the service accepts a 1.0
    token whatever it holds there. The route still compares it exactly."""
    proof_ref, token = _code_verdict("org:7")
    old = _resigned(service, token, version="1.0", verifier_version=..., audience=audience)
    assert service.verify_attestation(old)[0] is True

    with patch("qwed_new.api.verification_context_routes.reverify", side_effect=AssertionError("an engine was asked")):
        document = _document(old, proof_ref, 7)

    assert _outcome(document) == ("BLOCKED", "DENY", ATTESTED_FOR_ANOTHER_AUDIENCE)


@pytest.mark.parametrize("caller", [0, -1, True, "7"], ids=repr)
def test_a_caller_whose_organisation_cannot_be_named_restates_no_tokens_issued_for_one(service, caller):
    proof_ref, token = _code_verdict("org:7")

    assert _outcome(_document(token, proof_ref, caller)) == ("BLOCKED", "DENY", ATTESTED_FOR_ANOTHER_AUDIENCE)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(issued_for=st.integers(1, 30), caller=st.integers(1, 30))
def test_property_only_the_organisation_named_restates_a_token(service, issued_for, caller):
    proof_ref, token = _code_verdict(f"org:{issued_for}")

    verdict, admission, constraint = _outcome(_document(token, proof_ref, caller))

    if issued_for == caller:
        assert (verdict, admission) == ("VERIFIED", "ADMIT")
    else:
        assert (verdict, admission, constraint) == ("BLOCKED", "DENY", ATTESTED_FOR_ANOTHER_AUDIENCE)
