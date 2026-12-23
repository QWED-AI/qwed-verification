"""#840: a Verification Context document from an issuer that is not a QWED server.

sdk-fixtures/documents/signed-by-another-issuer.json holds documents another
issuer signed, the keys and the issuer a consumer pins, and for each document
whether its attestation verifies, and if not, why not. The Python SDK and
``qwed context`` read them here; the TypeScript, Go and Rust SDKs are to read
the same file when they check a document's attestation.

The signatures are also checked here with ``cryptography`` alone, so that a
document refused for its issuer, say, is known to be refused for nothing else.
"""

import hashlib
import hmac
import importlib.util
import json
import re
from pathlib import Path

import jsonschema
import jwt
import pytest
from click.testing import CliRunner
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from jwt.utils import base64url_decode, base64url_encode

from qwed_new.api.verification_context_routes import (
    VerificationContextDocumentRequest,
    resolve_verification_context,
    validate_verification_context,
)
from qwed_new.core import attestation as server_attestation
from qwed_new.core.attestation import SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV
from qwed_new.core.json_text import unique_keys
from qwed_new.core.tenant_context import TenantContext
from qwed_new.core.verification_context import (
    VerificationContextValidationError,
    compute_document_hash,
    compute_document_proof_ref,
    is_valid_document,
    resolve_document_proof_ref,
    validate_document,
)
from qwed_new.core.verification_context_attestation import (
    ATTESTATION_INVALID,
    document_attestation_refusal,
)
from qwed_sdk import QWEDClient
from qwed_sdk.attestation import (
    DEFAULT_ISSUER,
    AttestationError,
    KeyMismatchError,
    verify_attestation,
    verify_checkpoint,
    verify_document_attestation,
)
from qwed_sdk.cli import cli

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PATH = ROOT / "sdk-fixtures" / "documents" / "signed-by-another-issuer.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ISSUER, JWKS, NOT_PINNED = FIXTURE["issuer"], FIXTURE["jwks"], FIXTURE["not_pinned"]
VECTORS = FIXTURE["documents"]
BY_NAME = {vector["name"]: vector for vector in VECTORS}
KEYS = {key["kid"]: key for key in JWKS["keys"] + NOT_PINNED["keys"]}
SIGNED = [vector for vector in VECTORS if vector["attestation"]]
FIRST = "the issuer's document"

# How the SDK says each reason: part of its message, or of the PyJWT error
# behind it. PyJWT refuses crit itself from 2.12, and a missing claim.
REASONS = {
    "no_attestation": "no attestation",
    "algorithm": "not signed with es256",
    "signature": "does not verify with any jwks key",
    "kid": "kid",
    "type": "not a qwed attestation of type",
    "critical_extension": "critical",
    "issuer": "iss",
    "expired": "has expired",
    "not_yet_valid": "not yet valid",
    "format": "format this client does not know",
    "document": "for another document",
}


def _ids(vectors):
    return [vector["name"] for vector in vectors]


def _b64url(data: bytes) -> str:
    return base64url_encode(data).decode("ascii")


def _signing_input(vector) -> str:
    parts = vector["attestation"]
    return f"{_b64url(parts['header'].encode())}.{_b64url(parts['claims'].encode())}"


def _document(vector):
    """The document as a consumer receives it: its text, read strictly, with
    the token its parts make."""
    document = json.loads(vector["json"], object_pairs_hook=unique_keys)
    if vector["attestation"]:
        document["attestation"] = f"{_signing_input(vector)}.{''.join(vector['attestation']['signature'])}"
    return document


def _verify(vector, **options):
    return verify_document_attestation(_document(vector), JWKS, **{"issuer": ISSUER, **options})


# ---------------------------------------------------------------------------
# The file itself
# ---------------------------------------------------------------------------

def test_the_vectors_are_whole():
    assert len(BY_NAME) == len(VECTORS) >= 40, "each vector has its own name"
    assert set(REASONS) == set(FIXTURE["refusals"])
    assert {vector["refused"] for vector in VECTORS if not vector["verifies"]} == set(REASONS)
    assert not any("refused" in vector for vector in VECTORS if vector["verifies"])
    assert ISSUER != DEFAULT_ISSUER
    assert not {key["kid"] for key in NOT_PINNED["keys"]} & {key["kid"] for key in JWKS["keys"]}


def test_the_file_holds_no_private_key_and_no_whole_token():
    for key in KEYS.values():
        assert not {"d", "p", "q", "dp", "dq", "qi", "oth", "k"} & set(key)
    # A whole JWT reads as a leaked secret to secret scanners.
    assert re.search(r"eyJ[A-Za-z0-9_-]{8,}", FIXTURE_PATH.read_text(encoding="utf-8")) is None


def _public_key(jwk):
    if jwk["kty"] == "RSA":
        return rsa.RSAPublicNumbers(
            int.from_bytes(base64url_decode(jwk["e"]), "big"), int.from_bytes(base64url_decode(jwk["n"]), "big"),
        ).public_key()
    x, y = (int.from_bytes(base64url_decode(jwk[name]), "big") for name in ("x", "y"))
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def _signed_by(vector, jwk) -> bool:
    data, signature = _signing_input(vector).encode(), base64url_decode("".join(vector["attestation"]["signature"]))
    key = _public_key(jwk)
    try:
        if jwk["kty"] == "RSA":
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            if len(signature) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            key.verify(der, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


@pytest.mark.parametrize("vector", SIGNED, ids=_ids(SIGNED))
def test_each_signature_is_the_one_the_vector_names(vector):
    signature = "".join(vector["attestation"]["signature"])
    if vector["signed_with"] == "HMAC":
        pem = _public_key(KEYS["issuer-key-1"]).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        assert base64url_decode(signature) == hmac.new(pem, _signing_input(vector).encode(), hashlib.sha256).digest()
    elif vector["signed_with"] == "nothing":
        assert signature == ""
    else:
        assert [kid for kid, key in KEYS.items() if _signed_by(vector, key)] == [vector["signed_with"]]


def test_only_the_signature_vectors_are_signed_by_a_key_not_pinned():
    # So each other refusal is for its own reason, under a pinned key.
    strangers = {key["kid"] for key in NOT_PINNED["keys"]}
    for vector in SIGNED:
        assert (vector["signed_with"] in strangers) is (vector.get("refused") == "signature"), vector["name"]


def test_the_file_is_the_one_the_script_writes(monkeypatch):
    # Everything but the keys and the signatures, which are new on each run.
    spec = importlib.util.spec_from_file_location(
        "make_signed_document_vectors", ROOT / "scripts" / "make_signed_document_vectors.py",
    )
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    monkeypatch.setattr(script, "LONG_RUN", re.compile(r"(?!)"))  # any key will do here

    def told(vector):
        kept = json.loads(json.dumps(vector))
        if kept["attestation"]:
            header = json.loads(kept["attestation"]["header"])
            header.pop("jwk", None)
            kept["attestation"] = [header, kept["attestation"]["claims"]]
        return kept

    assert [told(vector) for vector in VECTORS] == [told(vector) for vector in script.vectors().entries]
    assert (FIXTURE["description"], FIXTURE["refusals"], ISSUER) == (
        script.DESCRIPTION, script.REFUSALS, script.ISSUER,
    )


# ---------------------------------------------------------------------------
# The Python SDK
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vector", VECTORS, ids=_ids(VECTORS))
def test_the_sdk_verifies_what_the_pinned_issuer_signed_and_nothing_else(vector):
    if vector["verifies"]:
        claims = _verify(vector)
        assert claims["iss"] == ISSUER
        assert claims == json.loads(vector["attestation"]["claims"])
        return

    with pytest.raises(AttestationError) as refusal:
        _verify(vector)
    assert REASONS[vector["refused"]] in f"{refusal.value} {refusal.value.__cause__}".lower()


@pytest.mark.parametrize("vector", VECTORS, ids=_ids(VECTORS))
def test_a_document_is_acted_on_only_after_every_check(vector):
    # The order of docs/integration/qwed-security.md.
    document = _document(vector)
    try:
        _verify(vector)
        verified = True
    except AttestationError:
        verified = False
    admitted = (
        verified and is_valid_document(document) and resolve_document_proof_ref(document)
        and document["verdict"] == "VERIFIED" and document["context"]["decision"]["admission"] == "ADMIT"
    )

    assert admitted is vector["admitted"]


def test_an_attestation_alone_admits_nothing():
    not_admitted = [vector["name"] for vector in VECTORS if vector["verifies"] and not vector["admitted"]]

    assert not_admitted == ["a signed DENY", "a signed document whose proof_ref does not resolve"]


def test_by_default_only_a_qwed_servers_issuer_is_accepted():
    accepted = []
    for vector in VECTORS:
        try:
            verify_document_attestation(_document(vector), JWKS)
        except AttestationError:
            continue
        accepted.append(vector["name"])

    assert accepted == ["the issuer is a QWED server's"]


def test_an_expired_document_verifies_at_a_time_it_was_valid():
    vector = BY_NAME["a token that has expired"]
    claims = json.loads(vector["attestation"]["claims"])

    assert _verify(vector, at=claims["iat"] + 60)["jti"] == claims["jti"]
    with pytest.raises(AttestationError, match="expired at that time"):
        _verify(vector, at=claims["exp"])


def test_two_issuers_keys_in_one_jwks_let_either_sign_as_the_other():
    # Why the contract says to hold each issuer's keys apart: this document
    # names the pinned issuer and is signed by somebody else.
    forged = _document(BY_NAME["a key not in the JWKS"])
    merged = {"keys": JWKS["keys"] + NOT_PINNED["keys"]}

    assert verify_document_attestation(forged, merged, issuer=ISSUER)["iss"] == ISSUER
    with pytest.raises(KeyMismatchError):
        verify_document_attestation(forged, JWKS, issuer=ISSUER)


# ---------------------------------------------------------------------------
# One issuer is always expected
# ---------------------------------------------------------------------------

NOT_ONE_ISSUER = ["", [], [ISSUER], (ISSUER,), {ISSUER}, {ISSUER: 1}, ISSUER.encode(), 0, 1, True, False]
CHECKS = {
    "document": lambda issuer: verify_document_attestation(_document(BY_NAME[FIRST]), JWKS, issuer=issuer),
    "verdict": lambda issuer: verify_attestation(
        _document(BY_NAME["a verdict's token in place of a document's"])["attestation"], JWKS,
        proof_ref="sha256:" + "0" * 64, issuer=issuer,
    ),
    "checkpoint": lambda issuer: verify_checkpoint(_document(BY_NAME[FIRST])["attestation"], JWKS, issuer=issuer),
}


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("issuer", NOT_ONE_ISSUER, ids=repr)
def test_an_expected_issuer_that_is_not_one_issuer_is_refused(check, issuer):
    # PyJWT takes a token of any issuer in a collection.
    with pytest.raises(AttestationError, match="must be one issuer"):
        CHECKS[check](issuer)


@pytest.mark.parametrize("check", CHECKS)
def test_no_expected_issuer_is_the_default_one_not_any(check):
    # PyJWT checks no issuer for None, so a token of any issuer passed.
    with pytest.raises(AttestationError, match="issuer differs"):
        CHECKS[check](None)

    qwed_servers = _document(BY_NAME["the issuer is a QWED server's"])
    assert verify_document_attestation(qwed_servers, JWKS, issuer=None)["iss"] == DEFAULT_ISSUER


@pytest.fixture(scope="module")
def signer():
    """Sign with a key made for this run: its JWKS, and a function that puts
    an attestation on a document."""
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    jwk = {
        "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "k",
        "x": _b64url(numbers.x.to_bytes(32, "big")), "y": _b64url(numbers.y.to_bytes(32, "big")),
    }

    def sign(document, iss=ISSUER):
        digest = compute_document_hash(document)
        claims = {
            "iss": iss, "sub": digest, "iat": 1796083200, "exp": 4102444800, "jti": "j",
            "qwed": {
                "version": "1.1", "document_hash": digest, "verdict": document["verdict"],
                "admission": document["context"]["decision"]["admission"],
                "proof_ref": document["context"]["evidence"]["proof_ref"],
            },
        }
        header = {"kid": "k", "typ": "qwed-context+jwt"}
        return {**document, "attestation": jwt.encode(claims, key, algorithm="ES256", headers=header)}

    return {"keys": [jwk]}, sign


def test_no_part_of_the_expected_issuer_is_taken_for_it(signer):
    # PyJWT 2.10.0 looks for iss in the expected text (CVE-2024-53861).
    jwks, sign = signer
    document = json.loads(BY_NAME[FIRST]["json"])
    parts = {ISSUER[i:j] for i in range(len(ISSUER)) for j in range(i, len(ISSUER) + 1)} - {ISSUER}
    assert len(parts) > 200

    assert verify_document_attestation(sign(document), jwks, issuer=ISSUER)["iss"] == ISSUER
    for part in parts:
        signed = sign(document, iss=part)
        with pytest.raises(AttestationError, match="issuer differs"):
            verify_document_attestation(signed, jwks, issuer=ISSUER)


# ---------------------------------------------------------------------------
# A document nested too deeply
# ---------------------------------------------------------------------------

def test_a_signed_document_of_any_depth_is_admitted_or_refused_never_an_error(signer, contract_example):
    # The schema check runs out of stack before the encoding does, so there
    # are depths that can be signed and not checked. Which ones they are
    # depends on the Python version, so every tenth is tried.
    jwks, sign = signer
    outcomes = []
    for depth in range(10, 1000, 10):
        document = json.loads(BY_NAME[FIRST]["json"])
        nested = 1
        for _ in range(depth):
            nested = [nested]
        document["context"]["evidence"]["evidence"]["nested"] = nested
        try:
            document["context"]["evidence"]["proof_ref"] = compute_document_proof_ref(document)
            signed = sign(document)
        except (RecursionError, VerificationContextValidationError):
            break  # too deep to sign
        valid = is_valid_document(signed)
        admitted = contract_example.admitted(json.dumps(signed), jwks, ISSUER)
        assert isinstance(valid, bool)
        assert isinstance(admitted, bool)
        assert isinstance(resolve_document_proof_ref(signed), bool)
        assert valid or not admitted, f"not valid and admitted at depth {depth}"
        outcomes.append(admitted)

    assert outcomes, "a document nested 10 deep can be signed"
    assert outcomes[0] is True, "one nested a little is an ordinary document"


def test_a_document_too_deep_for_the_schema_is_not_valid(monkeypatch):
    # The same on every Python version: the schema check runs out of stack.
    document = _document(BY_NAME[FIRST])
    assert is_valid_document(document) is True
    assert resolve_document_proof_ref(document) is True

    def too_deep(*_args, **_kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(jsonschema.Draft202012Validator, "iter_errors", too_deep)
    with pytest.raises(VerificationContextValidationError, match="nested too deeply"):
        validate_document(document)
    assert is_valid_document(document) is False
    assert resolve_document_proof_ref(document) is False
    tenant = TenantContext(organization_id=1, organization_name="Org", tier="free", api_key="k")
    payload = VerificationContextDocumentRequest(document=document, require_attestation=False)
    assert validate_verification_context(payload, tenant=tenant, session=None) == {
        "valid": False, "error": "validation_failed",
    }
    assert resolve_verification_context(payload, tenant=tenant, session=None) == {"resolved": False}


def test_a_clients_issuer_argument_does_not_change_its_keys():
    # The contract says so: a client holds one set of keys.
    document = _document(BY_NAME[FIRST])
    own = QWEDClient(api_key="k", base_url="https://qwed.test", jwks=NOT_PINNED)
    pinned = QWEDClient(api_key="k", base_url="https://qwed.test", jwks=JWKS, issuer=ISSUER)

    with pytest.raises(KeyMismatchError):
        own.verify_document_attestation(document, issuer=ISSUER)
    assert pinned.verify_document_attestation(document)["iss"] == ISSUER


def test_a_client_made_with_no_issuer_expects_the_default_one():
    client = QWEDClient(api_key="k", base_url="https://qwed.test", jwks=JWKS, issuer=None)
    document = _document(BY_NAME[FIRST])

    with pytest.raises(AttestationError, match="issuer differs"):
        client.verify_document_attestation(document)


# ---------------------------------------------------------------------------
# What the contract says of each surface
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def jwks_file(tmp_path_factory):
    path = tmp_path_factory.mktemp("keys") / "issuer.jwks.json"
    path.write_text(json.dumps(JWKS), encoding="utf-8")
    return str(path)


def _context(tmp_path, vector, command, *options):
    path = tmp_path / "document.json"
    path.write_text(json.dumps(_document(vector)), encoding="utf-8")
    result = CliRunner().invoke(cli, ["context", command, *options, str(path)])
    return result.exit_code, json.loads(result.output)


@pytest.mark.parametrize("vector", VECTORS, ids=_ids(VECTORS))
def test_the_cli_verifies_another_issuers_document_with_its_keys_and_issuer(tmp_path, jwks_file, vector):
    options = ("--jwks-file", jwks_file, "--issuer", ISSUER)
    validated = _context(tmp_path, vector, "validate", *options)
    resolved = _context(tmp_path, vector, "resolve", *options)

    if vector["verifies"]:
        # The attestation is not the whole check: validate reads the schema
        # and the proof_ref too.
        whole = is_valid_document(_document(vector))
        assert validated == ((0, {"valid": True}) if whole else (1, {"valid": False, "error": "validation_failed"}))
        assert resolved == (0, {"resolved": resolve_document_proof_ref(_document(vector))})
    else:
        error = "attestation_required" if vector["refused"] == "no_attestation" else "attestation_invalid"
        assert validated == (1, {"valid": False, "error": error})
        assert resolved == (1, {"resolved": False, "error": error})


@pytest.mark.parametrize("command", ["validate", "resolve"])
def test_the_cli_without_the_issuer_refuses_another_issuers_document(tmp_path, jwks_file, command):
    exit_code, output = _context(tmp_path, BY_NAME[FIRST], command, "--jwks-file", jwks_file)

    assert (exit_code, output["error"]) == (1, "attestation_invalid")


@pytest.fixture(scope="module")
def contract_example(tmp_path_factory):
    """The Python of the contract's section on another issuer, as a module."""
    text = (ROOT / "docs" / "integration" / "qwed-security.md").read_text(encoding="utf-8")
    [code] = re.findall(r"```python\n(.*?)```", text, re.DOTALL)
    path = tmp_path_factory.mktemp("contract") / "contract_example.py"
    path.write_text(code, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("contract_example", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("vector", VECTORS, ids=_ids(VECTORS))
def test_the_contracts_example_admits_what_the_vectors_admit(contract_example, vector):
    assert contract_example.admitted(json.dumps(_document(vector)), JWKS, ISSUER) is vector["admitted"]


def test_the_contracts_example_refuses_text_that_is_not_one_document(contract_example):
    text = json.dumps(_document(BY_NAME[FIRST]))
    assert contract_example.admitted(text, JWKS, ISSUER) is True

    twice = text[:-1] + ', "verdict": "VERIFIED"}'
    for refused in ("", "[]", "null", "7", "{}", "[" * 200_000, text + text, twice):
        assert contract_example.admitted(refused, JWKS, ISSUER) is False
    for keys in ({}, {"keys": []}, NOT_PINNED):
        assert contract_example.admitted(text, keys, ISSUER) is False


def test_the_contract_admits_a_signed_v1_1_document_only():
    # #839: it was titled v1.0, and its envelope took a v1.0 document on a
    # par with a signed one.
    contract = (ROOT / "docs" / "integration" / "qwed-security.md").read_text(encoding="utf-8")
    title, envelope = contract.splitlines()[0], contract.split("## Fail-closed rules")[0]

    assert "v1.1" in title
    assert "v1.0" not in title
    assert "never admitted" in " ".join(envelope.split())
    assert "always `DENY`" in " ".join(envelope.split())
    assert "--issuer" in contract
    assert "SHOULD" in contract


def test_a_server_verifies_only_its_own_documents(monkeypatch):
    monkeypatch.setattr(server_attestation, "_default_service", None)
    for name in (SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV):
        monkeypatch.delenv(name, raising=False)

    for vector in SIGNED:
        assert document_attestation_refusal(_document(vector)) == ATTESTATION_INVALID, vector["name"]


def test_a_client_given_the_issuers_keys_still_asks_its_server_to_validate():
    # The keys and the issuer pinned on a client decide what it checks
    # itself; validate and resolve then ask the server, which knows its own
    # key only. The contract names verify_document_attestation for this.
    client = QWEDClient(api_key="k", base_url="https://qwed.test", jwks=JWKS, issuer=ISSUER)
    asked = []
    client._request = lambda method, endpoint, **kwargs: asked.append((endpoint, kwargs["json"])) or {"valid": False}

    assert client.verify_document_attestation(_document(BY_NAME[FIRST]))["iss"] == ISSUER
    assert asked == []
    assert client.validate_verification_context(_document(BY_NAME[FIRST])) == {"valid": False}
    assert [(endpoint, body.get("require_attestation", True)) for endpoint, body in asked] == [
        ("/verification-context/validate", True),
    ]
