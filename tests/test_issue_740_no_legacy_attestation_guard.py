"""The unused HS256 ``AttestationGuard`` is gone (#740).

``qwed/guards/attestation_guard.py`` signed "attestations" with HS256 and a
shared secret, with no expiry, ``proof_ref`` or admission. Nothing used it,
and it was never in a package, but by its name it could be taken for QWED's
attestation. QWED attests with ES256 only (``qwed_new.core.attestation``).
"""

import importlib.util
import re
from pathlib import Path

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


def test_the_attestation_service_signs_with_es256_only():
    from qwed_new.core import attestation

    source = Path(attestation.__file__).read_text(encoding="utf-8")
    signed_with = set(re.findall(r'algorithm\s*=\s*"([A-Za-z0-9]+)"', source))
    accepted = set(re.findall(r'algorithms\s*=\s*\[([^\]]*)\]', source))

    assert signed_with <= {"ES256"}, signed_with
    assert all("HS" not in listed and "none" not in listed.lower() for listed in accepted), accepted


def test_a_token_signed_with_a_shared_secret_is_refused(monkeypatch):
    """What the removed guard made: an HS256 token. The service refuses it."""
    import jwt

    from qwed_new.core import attestation
    from qwed_new.core.attestation import get_attestation_service

    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    token = jwt.encode(
        {"iss": "qwed-attestation-service", "verification_result": True, "engine": "QWED-Deterministic-v1"},
        "x" * 32, algorithm="HS256",
    )

    is_valid, claims, error = get_attestation_service().verify_attestation(token)

    assert is_valid is False
    assert claims is None
    assert error
