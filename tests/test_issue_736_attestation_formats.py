"""A token's format names its one algorithm (#736).

The attestation format had one signature algorithm and one hash, written as
literals wherever a token is made or checked, and no planned way to add a
second. Now a format is named by a token's ``typ`` and ``qwed.version``, each
format names exactly one algorithm, and the server reads the algorithm from
the format: it signs with it, refuses a token of a format it does not know,
and holds a token to its format's algorithm. A new algorithm is a new format
version beside the old one, never a negotiation.

Every format is ES256. Since #734 a verdict's token is issued as 1.1, which
also signs the QWED version that decided the result; 1.0 is still accepted
(tests/test_issue_734_signed_verifier_version.py).
"""

import time
from unittest.mock import patch

import jwt
import pytest
from fastapi import HTTPException
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.api import attestation_routes
from qwed_new.core import attestation, attestation_formats
from qwed_new.core.attestation import (
    create_verification_attestation,
    get_attestation_service,
)
from qwed_new.core.attestation_formats import (
    CHECKPOINT_TOKEN_TYPE,
    CHECKPOINT_V1_0,
    CONTEXT_TOKEN_TYPE,
    CONTEXT_V1_1,
    FORMATS,
    TOKEN_TYPE,
    VERDICT_V1_0,
    VERDICT_V1_1,
    AttestationFormat,
    UnknownAttestationFormat,
    algorithms_of,
    format_of,
    key_algorithm,
)

NL, ZWSP = chr(10), chr(0x200B)
PROOF = "sha256:" + "a" * 64
DOCUMENT_HASH = "sha256:" + "b" * 64


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    return get_attestation_service()


def _verdict_token():
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query="2 + 2 = 4", proof_hash=PROOF,
    )
    assert issued.is_issued, issued.error
    return issued.token


def _context_token(service):
    return service.create_context_attestation(
        document_hash=DOCUMENT_HASH, verdict="VERIFIED", admission="ADMIT", proof_ref=PROOF,
    )


def _signed_by_the_service(service, claims, token_type, algorithm="ES256"):
    """Claims signed with the service's own key: what the service itself, or
    whoever holds its key, could make."""
    pair = service._ensure_key_pair()
    return jwt.encode(claims, pair.private_key_pem, algorithm=algorithm, headers={"typ": token_type, "kid": pair.key_id})


def _claims(service, token, token_type=TOKEN_TYPE):
    is_valid, claims, error = service.verify_attestation(token, token_type=token_type)
    assert is_valid, error
    return claims


# ---------------------------------------------------------------------------
# The formats
# ---------------------------------------------------------------------------

def test_the_formats_accepted_today():
    assert FORMATS == {
        (TOKEN_TYPE, "1.0"): VERDICT_V1_0,
        (TOKEN_TYPE, "1.1"): VERDICT_V1_1,
        (CONTEXT_TOKEN_TYPE, "1.1"): CONTEXT_V1_1,
        (CHECKPOINT_TOKEN_TYPE, "1.0"): CHECKPOINT_V1_0,  # #578
    }
    for known in FORMATS.values():
        assert (known.algorithm, known.key_type, known.curve, known.hash_tag) == ("ES256", "EC", "P-256", "sha256")


def test_a_format_names_exactly_one_algorithm_and_cannot_be_changed():
    assert format_of(TOKEN_TYPE, "1.0") is VERDICT_V1_0
    assert format_of(CONTEXT_TOKEN_TYPE, "1.1") is CONTEXT_V1_1
    assert AttestationFormat.__dataclass_params__.frozen, "a format's fields cannot be assigned"


UNKNOWN_FORMATS = {
    "a verdict's typ with a version after its last": (TOKEN_TYPE, "1.2"),
    "a document's typ with a verdict's version": (CONTEXT_TOKEN_TYPE, "1.0"),
    "a later version": (TOKEN_TYPE, "2.0"),
    "an earlier version": (TOKEN_TYPE, "0.9"),
    "the version without its minor part": (TOKEN_TYPE, "1"),
    "the version with a zero more": (TOKEN_TYPE, "1.00"),
    "the version with a v": (TOKEN_TYPE, "v1.0"),
    "the version with a trailing space": (TOKEN_TYPE, "1.0 "),
    "the version with a newline": (TOKEN_TYPE, "1.0" + NL),
    "the version with a zero-width space": (TOKEN_TYPE, "1.0" + ZWSP),
    "the version in fullwidth digits": (TOKEN_TYPE, chr(0xFF11) + "." + chr(0xFF10)),
    "the version as a number": (TOKEN_TYPE, 1.0),
    "the version as a whole number": (TOKEN_TYPE, 1),
    "the version as a list": (TOKEN_TYPE, ["1.0"]),
    "no version": (TOKEN_TYPE, None),
    "an empty version": (TOKEN_TYPE, ""),
    "the typ in upper case": (TOKEN_TYPE.upper(), "1.0"),
    "the typ with a trailing space": (TOKEN_TYPE + " ", "1.0"),
    "the typ without its suffix": ("qwed-attestation", "1.0"),
    "the typ with an underscore": ("qwed_attestation+jwt", "1.0"),
    "the typ with a Cyrillic look-alike": ("qw" + chr(0x435) + "d-attestation+jwt", "1.0"),
    "plain JWT": ("JWT", "1.0"),
    "no typ": (None, "1.0"),
    "an empty typ": ("", "1.0"),
    "the pair the other way round": ("1.0", TOKEN_TYPE),
}


@pytest.mark.parametrize("token_type, version", UNKNOWN_FORMATS.values(), ids=UNKNOWN_FORMATS.keys())
def test_any_other_typ_and_version_is_no_format(token_type, version):
    with pytest.raises(UnknownAttestationFormat):
        format_of(token_type, version)


def test_the_algorithms_a_signature_check_may_accept_are_the_formats_own():
    assert algorithms_of(TOKEN_TYPE) == ["ES256"]
    assert algorithms_of(CONTEXT_TOKEN_TYPE) == ["ES256"]
    for unknown in ("JWT", "", None, TOKEN_TYPE.upper(), 7):
        assert algorithms_of(unknown) == []


@settings(max_examples=300, deadline=None)
@given(
    token_type=st.one_of(st.sampled_from([TOKEN_TYPE, CONTEXT_TOKEN_TYPE, "JWT", ""]), st.text(max_size=12), st.none()),
    version=st.one_of(st.sampled_from(["1.0", "1.1", "1", "2.0", ""]), st.text(max_size=6), st.none(), st.floats(allow_nan=False)),
)
def test_property_only_the_listed_pairs_are_formats(token_type, version):
    pairs = {(TOKEN_TYPE, "1.0"), (TOKEN_TYPE, "1.1"), (CONTEXT_TOKEN_TYPE, "1.1")}
    listed = (token_type, version) in pairs and isinstance(version, str)

    try:
        found = format_of(token_type, version)
    except UnknownAttestationFormat:
        found = None

    assert (found is not None) == listed


# ---------------------------------------------------------------------------
# The server signs with, and holds a token to, its format's algorithm
# ---------------------------------------------------------------------------

def test_the_tokens_issued_today(service):
    verdict, context = _verdict_token(), _context_token(service)

    assert jwt.get_unverified_header(verdict)["alg"] == "ES256"
    assert jwt.get_unverified_header(context)["alg"] == "ES256"
    assert _claims(service, verdict)["qwed"]["version"] == "1.1"
    assert _claims(service, context, CONTEXT_TOKEN_TYPE)["qwed"]["version"] == "1.1"


def _with_version(service, token, token_type, **qwed):
    """The claims of a token the service issued, with ``qwed`` fields changed
    or (None) removed, signed again with the service's own key."""
    claims = _claims(service, token, token_type)
    changed = {**claims["qwed"], **qwed}
    claims = {**claims, "qwed": {name: value for name, value in changed.items() if value is not None}}
    return _signed_by_the_service(service, claims, token_type)


OTHER_VERSIONS = ["1.2", "2.0", "1", "1.00", "v1.0", "1.0 ", "", 1.0, 1, ["1.0"], {"v": "1.0"}, None]


@pytest.mark.parametrize("version", OTHER_VERSIONS, ids=repr)
def test_a_verdicts_token_of_another_version_is_refused_though_its_signature_is_good(service, version):
    token = _verdict_token()
    control = _with_version(service, token, TOKEN_TYPE)
    assert service.verify_attestation(control)[0] is True, "the control: the same claims, signed the same way"

    if version is None:
        forged = _with_version(service, token, TOKEN_TYPE, version=None)
    else:
        claims = _claims(service, token)
        forged = _signed_by_the_service(service, {**claims, "qwed": {**claims["qwed"], "version": version}}, TOKEN_TYPE)

    assert service.verify_attestation(forged) == (False, None, service.verify_attestation("x")[2])


@pytest.mark.parametrize("version", ["1.0", "2.0", "", None, 1.1], ids=repr)
def test_a_documents_token_of_another_version_is_refused(service, version):
    token = _context_token(service)
    claims = _claims(service, token, CONTEXT_TOKEN_TYPE)
    qwed = {name: value for name, value in {**claims["qwed"], "version": version}.items() if value is not None}
    forged = _signed_by_the_service(service, {**claims, "qwed": qwed}, CONTEXT_TOKEN_TYPE)

    assert service.verify_attestation(forged, token_type=CONTEXT_TOKEN_TYPE)[0] is False
    assert service.verify_attestation(token, token_type=CONTEXT_TOKEN_TYPE)[0] is True


@pytest.mark.parametrize("qwed", [None, "1.0", ["1.0"], 7], ids=repr)
def test_a_token_whose_qwed_claim_is_not_an_object_is_refused(service, qwed):
    claims = {name: value for name, value in {**_claims(service, _verdict_token()), "qwed": qwed}.items() if value is not None}

    assert service.verify_attestation(_signed_by_the_service(service, claims, TOKEN_TYPE))[0] is False


def test_a_token_is_held_to_the_algorithm_its_format_names(service):
    """Were a format to name another algorithm, a token of that format signed
    with ES256 would be refused: the format decides, not the token."""
    token = _verdict_token()
    stricter = AttestationFormat(TOKEN_TYPE, "1.0", "ES512", "EC", "P-521", "sha512")
    assert service.verify_attestation(token)[0] is True

    with patch.object(attestation, "format_of", return_value=stricter):
        assert service.verify_attestation(token)[0] is False


def test_a_type_with_no_known_format_accepts_no_algorithm(service):
    token = _verdict_token()

    for token_type in ("JWT", "qwed-attestation", "", TOKEN_TYPE.upper()):
        assert service.verify_attestation(token, token_type=token_type)[0] is False


def test_the_service_does_not_sign_a_payload_of_no_known_format(service):
    now = int(time.time())
    base = {"iss": service.issuer_did, "sub": "s", "iat": now, "exp": now + 60, "jti": "j"}

    for qwed in ({"version": "2.0"}, {"version": "1.2"}, {}, None, "1.0"):
        with pytest.raises(ValueError, match="no known format"):
            service._sign({**base, "qwed": qwed}, TOKEN_TYPE)
    with pytest.raises(ValueError, match="no known format"):
        service._sign({**base, "qwed": {"version": "1.0"}}, "JWT")
    token, header = service._sign({**base, "qwed": {"version": "1.0"}}, TOKEN_TYPE)
    assert (header["alg"], jwt.get_unverified_header(token)["alg"]) == ("ES256", "ES256")


# ---------------------------------------------------------------------------
# The published keys say which algorithm each verifies
# ---------------------------------------------------------------------------

def test_a_published_key_names_the_algorithm_of_its_kind(service):
    from fastapi import Response

    keys = attestation_routes.attestation_jwks(Response())["keys"]

    assert keys
    assert {(key["kty"], key["crv"], key["alg"], key["use"]) for key in keys} == {("EC", "P-256", "ES256", "sig")}
    assert key_algorithm(service.get_issuer_info()["public_keys"][0]) == "ES256"


OTHER_KEYS = {
    "another curve": {"kty": "EC", "crv": "P-384"},
    "the curve in lower case": {"kty": "EC", "crv": "p-256"},
    "an RSA key": {"kty": "RSA", "n": "x", "e": "AQAB"},
    "an octet key": {"kty": "oct", "k": "x"},
    "an Edwards key": {"kty": "OKP", "crv": "Ed25519"},
    "no kind": {"crv": "P-256"},
    "no curve": {"kty": "EC"},
    "not an object": "EC P-256",
    "nothing": None,
}


@pytest.mark.parametrize("jwk", OTHER_KEYS.values(), ids=OTHER_KEYS.keys())
def test_a_key_no_format_uses_names_no_algorithm(jwk):
    with pytest.raises(UnknownAttestationFormat):
        key_algorithm(jwk)


def test_the_key_route_fails_closed_for_a_key_no_format_uses(service):
    from fastapi import Response

    rsa_key = {"public_keys": [{"kty": "RSA", "n": "x", "e": "AQAB"}]}
    with patch.object(type(service), "get_issuer_info", return_value=rsa_key), pytest.raises(HTTPException) as failed:
        attestation_routes.attestation_jwks(Response())

    assert failed.value.status_code == 503


def test_a_second_format_of_a_type_is_listed_beside_the_first():
    """The list only: a second version of a type has its own algorithm and
    kind of key, and leaves the first untouched. Issuing it needs a key of
    that kind, which the service does not have yet (#736)."""
    second = AttestationFormat(TOKEN_TYPE, "2.0", "ES384", "EC", "P-384", "sha384")

    with patch.dict(attestation_formats.FORMATS, {(TOKEN_TYPE, "2.0"): second}):
        assert format_of(TOKEN_TYPE, "1.0") is VERDICT_V1_0
        assert format_of(TOKEN_TYPE, "2.0") is second
        assert algorithms_of(TOKEN_TYPE) == ["ES256", "ES384"]
        assert algorithms_of(CONTEXT_TOKEN_TYPE) == ["ES256"]
        assert key_algorithm({"kty": "EC", "crv": "P-384"}) == "ES384"
        assert key_algorithm({"kty": "EC", "crv": "P-256"}) == "ES256"
    assert algorithms_of(TOKEN_TYPE) == ["ES256"]


# ---------------------------------------------------------------------------
# The Python SDK reads the format too (spec v1.1 section 7)
# ---------------------------------------------------------------------------

def _jwks(service):
    return {"keys": [{**key, "alg": "ES256", "use": "sig"} for key in service.get_issuer_info()["public_keys"]]}


def test_the_sdk_lists_the_servers_formats():
    from qwed_sdk import attestation as sdk

    assert sdk._FORMAT_ALGORITHMS == {name: known.algorithm for name, known in FORMATS.items()}


@pytest.mark.parametrize("version", OTHER_VERSIONS, ids=repr)
def test_the_sdk_refuses_a_verdicts_token_of_another_format(service, version):
    from qwed_sdk.attestation import AttestationError, verify_attestation

    token = _verdict_token()
    claims = _claims(service, token)
    qwed = {name: value for name, value in {**claims["qwed"], "version": version}.items() if value is not None}
    forged = _signed_by_the_service(service, {**claims, "qwed": qwed}, TOKEN_TYPE)

    jwks = _jwks(service)
    assert verify_attestation(token, jwks, proof_ref=PROOF)["qwed"]["version"] == "1.1"
    with pytest.raises(AttestationError, match="format this client does not know"):
        verify_attestation(forged, jwks, proof_ref=PROOF)


def test_the_sdk_holds_a_token_to_its_formats_algorithm(service):
    from qwed_sdk import attestation as sdk

    token = _verdict_token()
    jwks = _jwks(service)
    other = patch.dict(sdk._FORMAT_ALGORITHMS, {(TOKEN_TYPE, "1.1"): "ES512"})
    with other, pytest.raises(sdk.AttestationError, match="format's algorithm"):
        sdk.verify_attestation(token, jwks, proof_ref=PROOF)


# ---------------------------------------------------------------------------
# Hash references: only the tags a format lists
# ---------------------------------------------------------------------------

HEX = "a" * 64
NOT_A_REFERENCE = {
    "the tag in upper case": "SHA256:" + HEX,
    "the tag with a hyphen": "sha-256:" + HEX,
    "another hash's tag": "sha512:" + "a" * 128,
    "another hash's tag with 64 digits": "sha512:" + HEX,
    "no tag": HEX,
    "no colon": "sha256" + HEX,
    "two colons": "sha256::" + HEX,
    "a space after the colon": "sha256: " + HEX,
    "one digit short": "sha256:" + HEX[:-1],
    "one digit more": "sha256:" + HEX + "a",
    "upper-case digits": "sha256:" + HEX.upper(),
    "a digit that is not hex": "sha256:" + HEX[:-1] + "g",
    "fullwidth digits": "sha256:" + chr(0xFF11) * 64,
    "a trailing newline": "sha256:" + HEX + NL,
    "a leading space": " sha256:" + HEX,
    "a zero-width space": "sha256:" + HEX[:-1] + ZWSP,
    "empty": "",
}


@pytest.mark.parametrize("value", NOT_A_REFERENCE.values(), ids=NOT_A_REFERENCE.keys())
def test_what_is_not_a_listed_tag_and_its_digits_is_no_hash_reference(value):
    from qwed_new.core.attestation_formats import hash_reference_pattern

    pattern = hash_reference_pattern(VERDICT_V1_0, CONTEXT_V1_1)

    assert pattern.fullmatch("sha256:" + HEX)
    assert pattern.fullmatch(value) is None
    assert attestation._is_proof_hash(value) is False


@pytest.mark.parametrize("value", [None, 7, b"sha256:" + b"a" * 64, ["sha256:" + HEX]], ids=repr)
def test_a_hash_reference_that_is_not_text_is_refused(value):
    assert attestation._is_proof_hash(value) is False


def test_the_server_and_the_document_take_the_tag_from_the_format():
    from qwed_new.core import verification_context
    from qwed_new.core.attestation_formats import hash_reference_pattern

    assert attestation._PROOF_HASH.pattern == "sha256:[0-9a-f]{64}"
    assert verification_context._PROOF_REF_PATTERN.pattern == hash_reference_pattern(CONTEXT_V1_1).pattern


def test_another_hash_is_another_tag_for_the_format_that_lists_it():
    from qwed_new.core.attestation_formats import hash_reference_pattern

    longer = AttestationFormat(TOKEN_TYPE, "2.0", "ES384", "EC", "P-384", "sha384")
    with pytest.raises(UnknownAttestationFormat):
        hash_reference_pattern(longer)

    with patch.dict(attestation_formats.HASH_HEX_DIGITS, {"sha384": 96}):
        pattern = hash_reference_pattern(longer)
        both = hash_reference_pattern(VERDICT_V1_0, longer)
    assert pattern.fullmatch("sha384:" + "b" * 96)
    assert pattern.fullmatch("sha256:" + HEX) is None, "the new format does not take the old tag"
    assert pattern.fullmatch("sha384:" + "b" * 64) is None
    assert both.fullmatch("sha256:" + HEX)
    assert both.fullmatch("sha384:" + "b" * 96)
    with pytest.raises(UnknownAttestationFormat):
        hash_reference_pattern()
