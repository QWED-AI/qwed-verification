"""The unused HS256 ``AttestationGuard`` is gone (#740).

``qwed/guards/attestation_guard.py`` signed "attestations" with HS256 and a
shared secret, with no expiry, ``proof_ref`` or admission. Nothing used it,
and it was never in a package, but by its name it could be taken for QWED's
attestation. QWED attests with ES256 only (``qwed_new.core.attestation``).
"""

import base64
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path

import jwt
import pytest

REPO = Path(__file__).resolve().parent.parent
SOURCES = [REPO / "src" / "qwed_new", REPO / "qwed_sdk"]


def _source_files():
    return [path for root in SOURCES for path in root.rglob("*.py")]


def test_there_is_no_source_left_in_the_unpackaged_qwed_directory():
    assert sorted((REPO / "qwed").rglob("*.py")) == []


@pytest.mark.parametrize(
    "module",
    ["qwed.guards.attestation_guard", "qwed.guards.disclaimer_guard", "qwed.retrieval.sac_chunker"],
)
def test_the_removed_modules_are_not_found(module):
    try:
        found = importlib.util.find_spec(module)
    except ModuleNotFoundError:  # no "qwed" package at all
        found = None

    assert found is None


@pytest.mark.parametrize("name", ["AttestationGuard", "QWED_ATTESTATION_SECRET", "qwed-attestation-service"])
def test_nothing_in_the_packages_names_the_removed_guard(name):
    found = [str(path.relative_to(REPO)) for path in _source_files() if name in path.read_text(encoding="utf-8")]

    assert found == []


@pytest.fixture
def issued(monkeypatch):
    """A token the service issued, its claims as the service verifies them,
    and the service."""
    from qwed_new.core import attestation

    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    service = attestation.get_attestation_service()
    made = attestation.create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query="2 + 2 = 4", proof_hash="sha256:" + "a" * 64,
    )
    assert made.is_issued, made.error
    is_valid, claims, error = service.verify_attestation(made.token)
    assert is_valid, error
    return made.token, claims, service


def _segment(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _signed_with_a_secret(token, claims, secret, algorithm, digest):
    """The same claims and header as ``token``, signed with a shared secret:
    only the algorithm and the key differ from a token the service accepts."""
    header = {**jwt.get_unverified_header(token), "alg": algorithm}
    signing_input = _segment(json.dumps(header).encode()) + b"." + _segment(json.dumps(claims).encode())
    signature = hmac.new(secret, signing_input, digest).digest() if digest else b""
    return (signing_input + b"." + _segment(signature)).decode()


def test_the_service_signs_with_es256(issued):
    token, _claims, service = issued

    assert jwt.get_unverified_header(token)["alg"] == "ES256"
    keys = service.get_issuer_info()["public_keys"]
    assert keys, "the service publishes its key"
    assert {(key["kty"], key["crv"]) for key in keys} == {("EC", "P-256")}, "an ES256 key, and no other kind"


SECRETS = {
    # The classic confusion: the public key, which anyone has, as the secret.
    "HS256 with the service's public key": ("HS256", hashlib.sha256, "public key"),
    "HS256 with a secret": ("HS256", hashlib.sha256, b"x" * 32),
    "HS384 with a secret": ("HS384", hashlib.sha384, b"x" * 48),
    "HS512 with a secret": ("HS512", hashlib.sha512, b"x" * 64),
    "no signature": ("none", None, b""),
}


@pytest.mark.parametrize("algorithm, digest, secret", SECRETS.values(), ids=SECRETS.keys())
def test_the_same_claims_signed_with_a_shared_secret_are_refused(issued, algorithm, digest, secret):
    """What the removed guard made was an HS256 token. Here the claims are
    ones the service accepts, so the algorithm is what it refuses."""
    token, claims, service = issued
    if secret == "public key":
        secret = service._ensure_key_pair().public_key_pem

    forged = _signed_with_a_secret(token, claims, secret, algorithm, digest)
    is_valid, forged_claims, error = service.verify_attestation(forged)

    assert service.verify_attestation(token)[0] is True, "the control: the service's own token"
    assert (is_valid, forged_claims) == (False, None)
    assert error
