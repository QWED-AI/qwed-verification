"""The formats of QWED's attestation tokens (#736).

A token's format is named by two things it carries: its header ``typ`` and
its ``qwed.version`` claim. Each format names exactly one signature
algorithm, one kind of key and one hash. Nothing is negotiated: a verifier
reads the format from the token it has verified and holds the token to that
format's algorithm, and a token of a format it does not know is refused.

So a new algorithm is a new format version, added here beside the old one,
and no token can be talked down to a weaker algorithm than its format names.
The plan is that both are then issued and checked for as long as a migration
takes, each with its own key in the JWKS.

ES256 with a P-256 key and SHA-256 is the only algorithm set today, and the
service has one signing key: a format with another kind of key cannot be
issued until the service keeps a key for each format (#736).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


class UnknownAttestationFormat(ValueError):
    """No format has this ``typ`` and ``qwed.version``."""


@dataclass(frozen=True)
class AttestationFormat:
    """One format of token: what names it, and the one algorithm set it uses."""

    token_type: str   # the JWS header "typ"
    version: str      # the "qwed.version" claim
    algorithm: str    # the JWS "alg": the only one a token of this format may have
    key_type: str     # the JWK "kty" of a key that signs it
    curve: str        # the JWK "crv" of that key
    hash_tag: str     # the tag of every hash reference it carries ("sha256:...")


# The header typ of a verdict's token, and of a token that signs a
# Verification Context document (#319).
TOKEN_TYPE = "qwed-attestation+jwt"
CONTEXT_TOKEN_TYPE = "qwed-context+jwt"
# A signed checkpoint of an organisation's audit chain head (#578): what an
# auditor keeps outside the database, so that removing the newest entries is
# detected.
CHECKPOINT_TOKEN_TYPE = "qwed-checkpoint+jwt"

VERDICT_V1_0 = AttestationFormat(TOKEN_TYPE, "1.0", "ES256", "EC", "P-256", "sha256")
# A verdict's token that also signs the QWED version that decided the result,
# as qwed.verifier_version (#734). The one this release issues; 1.0 is still
# accepted, for the tokens issued before, until they expire.
VERDICT_V1_1 = AttestationFormat(TOKEN_TYPE, "1.1", "ES256", "EC", "P-256", "sha256")
CONTEXT_V1_1 = AttestationFormat(CONTEXT_TOKEN_TYPE, "1.1", "ES256", "EC", "P-256", "sha256")
CHECKPOINT_V1_0 = AttestationFormat(CHECKPOINT_TOKEN_TYPE, "1.0", "ES256", "EC", "P-256", "sha256")

# How a verdict token's qwed.proof_hash was computed (#578), signed as
# qwed.proof_encoding: SHA-256 of the evidence in the canonical encoding of
# spec v1.0 section 3.3. A token without the claim (any token issued before
# #578, and one whose evidence that encoding cannot hold) has a proof_hash
# in the earlier, Python-specific encoding. The claim changes no algorithm,
# so it is part of format 1.1, not a new format; a verifier that does not
# know it ignores it.
PROOF_ENCODING = "canonical-json-1"

# Every format this release accepts, by (typ, qwed.version).
FORMATS = {
    (known.token_type, known.version): known
    for known in (VERDICT_V1_0, VERDICT_V1_1, CONTEXT_V1_1, CHECKPOINT_V1_0)
}

# A QWED version as a token signs it: X.Y.Z in ASCII digits, no part with a
# leading zero or more than six digits, and nothing before, between or after.
# re.ASCII: without it "\d" also matches the digits of other scripts.
_VERIFIER_VERSION = re.compile(r"(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})", re.ASCII)


# Who a verdict's token was issued for (qwed.audience, #734): the
# organisation whose request the server answered, written "org:" and its
# number with no leading zero. ASCII only, and nothing before or after.
_AUDIENCE = re.compile(r"org:[1-9]\d{0,17}", re.ASCII)


def audience_of_organization(organization_id: object) -> str:
    """The audience of a token issued to this organisation. Raises
    ValueError for anything but a whole number from 1: an organisation that
    cannot be named is given no token, never one for some other name."""
    if type(organization_id) is not int or organization_id < 1:
        raise ValueError("an audience needs an organisation number from 1")
    audience = f"org:{organization_id}"
    if _AUDIENCE.fullmatch(audience) is None:
        raise ValueError("an audience needs an organisation number of at most 18 digits")
    return audience


def is_audience(value: object) -> bool:
    """Whether ``value`` is an audience as a token signs one."""
    return isinstance(value, str) and _AUDIENCE.fullmatch(value) is not None


def verifier_version_of(value: object) -> tuple[int, int, int] | None:
    """``value`` as a QWED version, (major, minor, patch), or None if it is
    not one written exactly as X.Y.Z. A version that cannot be read is no
    version: it is never compared as if it were some other one."""
    if not isinstance(value, str):
        return None
    found = _VERIFIER_VERSION.fullmatch(value)
    if found is None:
        return None
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


# Each hash tag, and the number of hex digits of its digest. A hash
# reference is "<tag>:<hex>", in lower case: the tag says which hash it is,
# so another hash is another tag here, not another field in a token.
HASH_HEX_DIGITS = {"sha256": 64}


def hash_reference_pattern(*formats: AttestationFormat) -> "re.Pattern[str]":
    """The pattern of a hash reference these formats accept: one of their
    tags, a colon, and that tag's number of lower-case hex digits. Match it
    with ``fullmatch``. Raises UnknownAttestationFormat for a format whose
    tag is not listed."""
    tags = sorted({known.hash_tag for known in formats})
    if not tags or any(tag not in HASH_HEX_DIGITS for tag in tags):
        raise UnknownAttestationFormat("a format names a hash tag that is not listed")
    return re.compile("|".join(f"{re.escape(tag)}:[0-9a-f]{{{HASH_HEX_DIGITS[tag]}}}" for tag in tags))


def format_of(token_type: object, version: object) -> AttestationFormat:
    """The format with this ``typ`` and ``qwed.version``.

    Raises UnknownAttestationFormat for any other pair, values that are not
    text included: an unknown format is refused, never read as a known one.
    """
    if isinstance(token_type, str) and isinstance(version, str):
        known = FORMATS.get((token_type, version))
        if known is not None:
            return known
    raise UnknownAttestationFormat("unknown attestation format")


def algorithms_of(token_type: object) -> list[str]:
    """The algorithms of the known formats with this ``typ``, in a fixed
    order: what a signature check for a token of that type may accept
    before the token's claims, and so its version, can be read."""
    return sorted({known.algorithm for known in FORMATS.values() if known.token_type == token_type})


def key_algorithm(jwk: object) -> str:
    """The one algorithm a published key verifies, by its kind: the JWK
    ``alg`` of a key in the JWKS. Raises UnknownAttestationFormat for a key
    no format uses."""
    if isinstance(jwk, dict):
        found = {
            known.algorithm for known in FORMATS.values()
            if (known.key_type, known.curve) == (jwk.get("kty"), jwk.get("crv"))
        }
        if len(found) == 1:
            return found.pop()
    raise UnknownAttestationFormat("no attestation format uses this key")
