"""Verify a QWED attestation (#319).

A VERIFIED answer from a QWED server carries ``attestation``: an ES256 JWT
the server signed after checking the verdict. Verifying it shows that server
issued a VERIFIED verdict for this answer's ``proof_ref`` (and, when you pass
it, for this statement). It covers only what the token signs: the status,
``proof_ref``, statement hash and, on a route that decides one, the
admission; not other fields of the response such as ``agent_message``. What
is checked:

- the signature, with an ES256 key in the server's JWKS
  (``GET /.well-known/jwks.json``), and that the verified header's ``kid``
  names that key;
- the issuer, and that the token has not expired (nor is used before any
  ``nbf`` it carries);
- that it attests a VERIFIED result;
- that its ``proof_hash`` is the answer's ``proof_ref``, so it is this
  answer's token;
- optionally, that its ``query_hash`` is the SHA-256 of the statement the
  verdict covers: the query you sent (for natural language, the translated
  expression the server reports);
- on a route that decides an admission, the token signs it too
  (``qwed.admission``, #321): the client checks it is the answer's
  ``admission``, so the server's ADMIT or BLOCKED is verified as well.

A token says the server reached the verdict and, where it signs one, the
admission; act on the admission. Fetching the JWKS from the server you asked
trusts that server's TLS; to verify offline or against a pinned key, pass
the JWKS you hold.

A Verification Context document the server issued (spec v1.1) carries its
own ``attestation``, a token of type ``qwed-context+jwt`` that signs every
other field of the document; ``verify_document_attestation`` checks it
(#319).
"""

import copy
import hashlib
import ipaddress
import math
import re
import sys
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from fractions import Fraction
from typing import Any

import httpx
import jwt

# The issuer a QWED server signs as.
DEFAULT_ISSUER = "did:qwed:node:local"
TOKEN_TYPE = "qwed-attestation+jwt"
CONTEXT_TOKEN_TYPE = "qwed-context+jwt"
CHECKPOINT_TOKEN_TYPE = "qwed-checkpoint+jwt"
JWKS_PATH = "/.well-known/jwks.json"
# A token's format is named by its typ and its qwed.version, and names the
# one algorithm a token of that format may have (spec v1.1 section 7, #736).
# The same list as the server's qwed_new.core.attestation_formats.
# A verdict's 1.1 token also signs the QWED version that decided the result
# (qwed.verifier_version, #734); servers before that issue 1.0.
_FORMAT_ALGORITHMS = {
    (TOKEN_TYPE, "1.0"): "ES256",
    (TOKEN_TYPE, "1.1"): "ES256",
    (CONTEXT_TOKEN_TYPE, "1.1"): "ES256",
    (CHECKPOINT_TOKEN_TYPE, "1.0"): "ES256",
}
_SIGNS_VERIFIER_VERSION = (TOKEN_TYPE, "1.1")
# A QWED version as a token signs it: X.Y.Z in ASCII digits, no part with a
# leading zero or more than six digits, and nothing else. re.ASCII: without
# it "\d" also matches the digits of other scripts.
_VERIFIER_VERSION = re.compile(r"(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})", re.ASCII)
_NOT_A_JWT = "attestation is not a JWT"


class AttestationError(Exception):
    """The attestation does not verify, or does not attest this answer."""


class KeyMismatchError(AttestationError):
    """No key in the JWKS held verifies the token's signature, so fetching
    the JWKS again may help: the key may have rotated, or the server
    restarted with a new ephemeral key under the same kid."""


class KeysUnavailableError(AttestationError):
    """The server's keys could not be fetched, so nothing can be verified;
    the clients ask again at most once every 30 seconds."""


class InsecureKeyFetchError(KeysUnavailableError):
    """The keys would be fetched over plain http from another machine, where
    whoever controls the connection can serve their own (#735). Nothing is
    requested. Pin the keys, or use https."""


_INSECURE_KEY_FETCH = (
    "attestation keys are not fetched over plain http from a host that is not this machine: "
    "whoever controls the connection could serve their own. Pin the keys (jwks=...), or use https"
)


def key_fetch_refusal(base_url: Any) -> str | None:
    """Why keys are not fetched from ``base_url``, or None if they may be.

    Keys fetched from a server are as good as the connection to it. Over
    https that is the server's certificate. Over plain http it is nothing,
    unless the server is this machine: "localhost", or a loopback address.
    The URL is read by httpx, which makes the request, so the host checked
    is the host asked. A URL that cannot be read, or of any other scheme,
    is refused.
    """
    return None if transport_is_protected(base_url) else _INSECURE_KEY_FETCH


def transport_is_protected(base_url: Any, allow_plain_http: bool = False) -> bool:
    """Whether what is sent to ``base_url`` cannot be read or changed on the
    way: https to a host, or plain http to this machine ("localhost", or a
    loopback address). The URL is read by httpx, which makes the request,
    so the host checked is the host asked, whatever userinfo or case the
    URL has. A URL that cannot be read, or of any other scheme, is not.
    ``allow_plain_http`` also takes plain http to any host: the caller
    says the network between is trusted."""
    try:
        url = httpx.URL(base_url)
    except (httpx.InvalidURL, TypeError, ValueError):
        return False
    if not url.host:
        return False
    if url.scheme == "https":
        return True
    # The literal True only: a truthy "false" allows nothing.
    return url.scheme == "http" and (allow_plain_http is True or _is_this_machine(url.host))


def direct_if_local(url: Any) -> dict[str, Any]:
    """The httpx options a request to ``url`` needs so that plain http to
    this machine stays on it (#852). httpx would hand it to the proxy that
    HTTP_PROXY, ALL_PROXY or the system settings name, where it is read and
    may be answered. Every other URL gets no option, so https still goes
    through a proxy, which sees only the tunnel. What else ``trust_env``
    turns off (SSL_CERT_FILE) is of no use to plain http."""
    if transport_is_protected(url) and httpx.URL(url).scheme == "http":
        return {"trust_env": False}
    return {}


def _is_this_machine(host: str) -> bool:
    """Whether ``host``, as httpx read it from a URL, is "localhost" or a
    loopback address written out in full. A name that only resolves to one,
    and an address in a short or numeric form, is not taken for it."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def pinned_keys(jwks: Any) -> dict[str, Any]:
    """A copy of ``jwks`` to verify with in place of fetched keys (#735).
    Raises ValueError unless it holds at least one usable ES256 key that
    has a ``kid``, which a token must name: a client pinned to no such key
    would refuse every token, which is better said when it is made."""
    try:
        usable = isinstance(jwks, Mapping) and any(
            isinstance(kid, str) and kid for kid, _key in _es256_keys(jwks)
        )
    except AttestationError:
        usable = False
    if not usable:
        raise ValueError("the pinned jwks holds no usable ES256 P-256 key")
    return copy.deepcopy(dict(jwks))


def require_answer(token: Any, proof_ref: Any) -> None:
    """Raise AttestationError unless there is a token and a proof_ref to
    bind it to; checked before any key is fetched."""
    if not isinstance(token, str) or not token:
        raise AttestationError("no attestation")
    if not isinstance(proof_ref, str) or not proof_ref:
        raise AttestationError("no proof_ref to bind the attestation to")


def _es256_keys(jwks: Mapping[str, Any]) -> list[tuple[Any, Any]]:
    """The usable ES256 P-256 keys in ``jwks``, each with its kid. Keys of
    any other type, and broken ones, are skipped. A JWKS with no ES256 key
    may be out of date; one whose only ES256 keys are broken is refused."""
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise AttestationError("JWKS has no keys")
    found, unusable = [], False
    for jwk in keys:
        if not isinstance(jwk, Mapping) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" \
                or jwk.get("alg", "ES256") != "ES256":
            continue
        try:
            found.append((jwk.get("kid"), jwt.PyJWK(dict(jwk), algorithm="ES256").key))
        # PyJWT before 2.15 raises TypeError or AttributeError, not a
        # PyJWTError, for a coordinate that is not a string (#523 review).
        except (jwt.PyJWTError, TypeError, AttributeError, ValueError):
            unusable = True
    if not found and unusable:
        raise AttestationError("JWKS key is unusable")
    if not found:
        raise KeyMismatchError("JWKS has no ES256 P-256 key")
    return found


_TIME_SECONDS = re.compile(r"\d{1,15}(?:\.\d{1,9})?", re.ASCII)
TIME_FORMAT_HELP = "give Unix seconds, or an ISO 8601 time with its offset (e.g. 2026-12-10T08:00:00Z)"
_FINER_THAN_MICROSECONDS = re.compile(r"[.,]\d{7,}")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_NOT_A_TIME = "the time to verify at must be Unix seconds or an aware datetime"

# Times to verify at are compared exactly (#578): a Fraction of seconds, so
# that no rounding moves a time across a token's bound, and no number too
# large for a float raises OverflowError instead of a refusal.


def parse_time(text: str) -> Fraction:
    """A time to verify at, as written (``qwed context ... --at``): Unix
    seconds (up to 15 digits, a fraction of up to nine allowed), or an ISO
    8601 time with its offset, exactly. Raise ValueError for anything else."""
    text = text.strip()
    if _TIME_SECONDS.fullmatch(text):
        return Fraction(text)
    # datetime holds microseconds and drops further digits: a finer fraction
    # is refused, not moved (CodeRabbit).
    if _FINER_THAN_MICROSECONDS.search(text):
        raise ValueError(TIME_FORMAT_HELP)
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(TIME_FORMAT_HELP)
    return _seconds_of(parsed)


def _seconds_of(moment: datetime) -> Fraction:
    """An aware ``moment`` as exact Unix seconds."""
    since = moment - _EPOCH
    return Fraction(since.days * 86_400 + since.seconds) + Fraction(since.microseconds, 1_000_000)


def archive_time(at: Any) -> Fraction:
    """``at`` as exact Unix seconds: an int, a finite float, a Fraction, or
    a timezone-aware datetime. Raise AttestationError for anything else (a
    naive datetime, a bool, a number that is not finite)."""
    if isinstance(at, datetime):
        if at.tzinfo is None or at.utcoffset() is None:
            raise AttestationError("the time to verify at must be timezone-aware")
        return _seconds_of(at)
    exact = _exact_seconds(at)
    if exact is None:
        raise AttestationError(_NOT_A_TIME)
    return exact


def check_times_at(claims: Mapping[str, Any], at: Any, leeway: Any, now: Any = None) -> None:
    """Raise AttestationError unless the verified ``claims`` were valid at
    ``at`` (Unix seconds), a time not after now (#578): issued by then
    (``iat``), valid by then (``nbf``, where the token has one), and not yet
    expired then (``exp``). ``leeway`` widens each of these, as it does for
    the current time; it does not let ``at`` be later than now. Compared
    exactly.

    For a token kept with a record, checked at the record's time after it
    has expired; the key that signed it must still be in the JWKS given.
    """
    check_leeway(leeway)
    at, slack = archive_time(at), Fraction(leeway)
    current = _exact_seconds(time.time() if now is None else now)
    if current is None or at > current:
        raise AttestationError("the time to verify at is in the future")
    issued, expires = _exact_seconds(claims.get("iat")), _exact_seconds(claims.get("exp"))
    not_before = claims.get("nbf")
    starts = None if not_before is None else _exact_seconds(not_before)
    if issued is None or expires is None or (not_before is not None and starts is None):
        raise AttestationError("attestation signature or claims do not verify")
    if issued > at + slack:
        raise AttestationError("attestation was issued after that time")
    if starts is not None and starts > at + slack:
        raise AttestationError("attestation was not yet valid at that time (nbf)")
    if at >= expires + slack:
        raise AttestationError("attestation had expired at that time")


def check_leeway(leeway: Any) -> None:
    """Raise AttestationError unless ``leeway`` is seconds a float can hold,
    finite and not negative: a NaN one made every time check pass, and PyJWT
    adds it to the current time as a float."""
    seconds = _exact_seconds(leeway)
    if seconds is None or seconds < 0 or abs(seconds) > _LARGEST_FLOAT:
        raise AttestationError("leeway must be a finite number of seconds, not negative")


_LARGEST_FLOAT = Fraction(sys.float_info.max)


def _exact_seconds(value: Any) -> Fraction | None:
    """``value`` as exact seconds: an int, a finite float or a Fraction; None
    for anything else, a bool included."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, Fraction)):
        return Fraction(value)
    if isinstance(value, float) and math.isfinite(value):
        return Fraction(value)
    return None


def _decode(
    token: str, key: Any, *, issuer: str, leeway: float, at: Fraction | None = None,
) -> dict[str, Any] | None:
    """The verified header and claims, or None if ``key`` did not sign the
    token. Every other failure raises AttestationError. With ``at``, expiry
    and nbf are checked at that time by the caller, not at the current one."""
    times = {} if at is None else {"verify_exp": False, "verify_nbf": False}
    try:
        # The issuer is compared here, not by PyJWT: 2.10.0, which the floor
        # allows, takes any part of the expected text for it (#847 review).
        # algorithms=["ES256"] refuses a token naming any other algorithm,
        # "none" or an HMAC one keyed with the public key included, before
        # the key is used. iat is required but not compared with the clock:
        # expiry is what bounds a token, and a client whose clock is behind
        # the server's would otherwise refuse a token just issued.
        # jwt.decode_complete is exported only from PyJWT 2.10; the PyJWT
        # class has it from 2.0, and the floor is 2.8 (#517 review).
        decoded = jwt.PyJWT().decode_complete(
            token,
            key,
            algorithms=["ES256"],
            leeway=leeway,
            options={
                "require": ["iss", "sub", "iat", "exp", "jti"], "verify_iat": False, "verify_iss": False, **times,
            },
        )
    except jwt.InvalidSignatureError:
        return None
    except jwt.ExpiredSignatureError as exc:
        raise AttestationError("attestation has expired") from exc
    except jwt.ImmatureSignatureError as exc:
        raise AttestationError("attestation is not yet valid (nbf)") from exc
    except jwt.InvalidAlgorithmError as exc:
        raise AttestationError("attestation is not signed with ES256") from exc
    except jwt.DecodeError as exc:
        raise AttestationError(_NOT_A_JWT) from exc
    except jwt.PyJWTError as exc:
        raise AttestationError("attestation signature or claims do not verify") from exc
    except RecursionError as exc:
        # A header or payload nested too deeply for the JSON parser.
        raise AttestationError(_NOT_A_JWT) from exc
    if decoded["payload"]["iss"] != issuer:
        raise AttestationError("attestation claims do not verify (issuer differs)")
    return decoded


def check_admission(claims: Mapping[str, Any], admission: str | None) -> None:
    """Raise AttestationError unless the verified ``claims`` sign
    ``admission``: the answer's ``admission`` (#321), or None for an answer
    that carries none, whose token must then sign none."""
    qwed = claims.get("qwed")
    signed = qwed.get("admission") if isinstance(qwed, Mapping) else None
    if signed != admission:
        raise AttestationError("attestation is for another admission (admission differs)")


# verify_attestation's ``admission`` when the caller gives none: not checked.
# None is a value, the admission of an answer that carries none (#514 review).
_UNCHECKED: Any = object()


def _expected_issuer(issuer: Any) -> str:
    """The one issuer a token must name: ``issuer``, or DEFAULT_ISSUER for
    None, as in the other SDKs (#840). None used to check no issuer at all,
    and a list took a token of any issuer in it; neither is one issuer
    pinned, so anything else that is not text is refused."""
    if issuer is None:
        return DEFAULT_ISSUER
    if not isinstance(issuer, str) or not issuer:
        raise AttestationError("the issuer to expect must be one issuer, as text")
    return issuer


def _verified_claims(
    token: str, jwks: Mapping[str, Any], *, issuer: str | None, leeway: int, token_type: str, at: Any = None,
) -> dict[str, Any]:
    """The claims of ``token``, verified with a key in ``jwks`` and of type
    ``token_type``, valid now or, given ``at``, at that time; raise
    AttestationError otherwise."""
    issuer = _expected_issuer(issuer)
    check_leeway(leeway)
    at_seconds = None if at is None else archive_time(at)
    # A compact JWT is base64url, so ASCII. PyJWT encodes the token as UTF-8
    # first, and an unpaired surrogate raised UnicodeEncodeError, not an
    # AttestationError (#523 review).
    if not token.isascii():
        raise AttestationError(_NOT_A_JWT)
    # Nothing from the token is read before its signature verifies: each
    # ES256 key the JWKS holds (one, or two during a rotation) is tried, and
    # the verified header must then name the key that verified it.
    for kid, key in _es256_keys(jwks):
        decoded = _decode(token, key, issuer=issuer, leeway=leeway, at=at_seconds)
        if decoded is not None:
            break
    else:
        raise KeyMismatchError("attestation signature does not verify with any JWKS key")

    # From here on the header and claims are verified.
    header = decoded["header"]
    if not isinstance(header.get("kid"), str) or not header["kid"]:
        raise AttestationError("token header names no key (kid)")
    if header["kid"] != kid:
        raise AttestationError("token header's kid does not name the key that signed it")
    if header.get("typ") != token_type:
        raise AttestationError(f"token is not a QWED attestation of type {token_type}")
    # A QWED server names no critical extension; one it does not understand
    # must not be ignored (RFC 7515 section 4.1.11). PyJWT before 2.12 does
    # not refuse them itself, and the floor is 2.8 (#517 review).
    if "crit" in header:
        raise AttestationError("token names a critical header extension this client does not support")
    _require_known_format(header, decoded["payload"], token_type)
    if at_seconds is not None:
        check_times_at(decoded["payload"], at_seconds, leeway)
    return decoded["payload"]


def _require_known_format(header: Mapping[str, Any], claims: Mapping[str, Any], token_type: str) -> None:
    """Raise AttestationError unless the verified typ and ``qwed.version``
    name a format this client knows, the token has that format's one
    algorithm (nothing is negotiated, #736), and a format that signs the
    verifier's version has one (#734)."""
    qwed = claims.get("qwed")
    version = qwed.get("version") if isinstance(qwed, Mapping) else None
    algorithm = _FORMAT_ALGORITHMS.get((token_type, version)) if isinstance(version, str) else None
    if algorithm is None:
        raise AttestationError("attestation is of a format this client does not know")
    if header.get("alg") != algorithm:
        raise AttestationError("attestation is not signed with its format's algorithm")
    if (token_type, version) == _SIGNS_VERIFIER_VERSION and verifier_version(claims) is None:
        raise AttestationError("attestation does not say which QWED version decided it")
    # An audience is text (#734). The Go and Rust SDKs cannot read any other
    # kind, and no server issues one: refused here too, asked for or not.
    if qwed.get("audience") is not None and not isinstance(qwed["audience"], str):
        raise AttestationError("attestation names an audience that is not text")


def _version_parts(value: Any) -> tuple[int, int, int] | None:
    """``value`` as (major, minor, patch), or None if it is not a version
    written exactly as X.Y.Z."""
    found = _VERIFIER_VERSION.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return None
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


def verifier_version(claims: Mapping[str, Any]) -> tuple[int, int, int] | None:
    """The QWED version that decided the result, as verified ``claims`` sign
    it (``qwed.verifier_version``, #734): (major, minor, patch), or None for
    a token that signs none, as those of servers of 14.0.0 and earlier do."""
    qwed = claims.get("qwed")
    return _version_parts(qwed.get("verifier_version")) if isinstance(qwed, Mapping) else None


def check_audience(claims: Mapping[str, Any], audience: str) -> None:
    """Raise AttestationError unless the verified ``claims`` name
    ``audience`` as who the token was issued for (``qwed.audience``, #734):
    "org:" and the organisation's number, as the server writes it.

    The two are compared as written. A token that names no audience is
    refused: it does not show that it was issued for this one.
    """
    qwed = claims.get("qwed")
    signed = qwed.get("audience") if isinstance(qwed, Mapping) else None
    if not isinstance(audience, str) or not audience or not isinstance(signed, str) or signed != audience:
        raise AttestationError("attestation was issued for another audience (audience differs)")


def check_verifier_version(claims: Mapping[str, Any], minimum: str) -> None:
    """Raise AttestationError unless the verified ``claims`` sign a QWED
    version of at least ``minimum`` ("X.Y.Z").

    A token that signs no version is refused: it does not show that the
    version that decided it is new enough. So is a ``minimum`` that is not a
    version, so that a mistyped one refuses every token and admits none.
    """
    least = _version_parts(minimum)
    if least is None:
        raise AttestationError("the minimum verifier version is not of the form X.Y.Z")
    signed = verifier_version(claims)
    if signed is None:
        raise AttestationError("attestation does not say which QWED version decided it")
    if signed < least:
        raise AttestationError("attestation was decided by a QWED version below the minimum")


def statement_hash(statement: str) -> str:
    """The ``query_hash`` a token carries for ``statement``."""
    return "sha256:" + hashlib.sha256(statement.encode()).hexdigest()


def verify_attestation(
    token: str,
    jwks: Mapping[str, Any],
    *,
    proof_ref: str,
    query: str | None = None,
    issuer: str | None = DEFAULT_ISSUER,
    leeway: int = 0,
    admission: str | None = _UNCHECKED,
    min_verifier_version: str | None = None,
    audience: str | None = None,
    at: Any = None,
) -> dict[str, Any]:
    """Verify ``token`` as the attestation of the answer whose ``proof_ref``
    is given, and return its claims; raise AttestationError otherwise.

    ``at``, when given (Unix seconds, or a timezone-aware datetime, not
    after now), checks the token as it stood then instead of now: issued by
    then and not yet expired then (#578). Use it for a token kept with a
    record, at the record's time, once the token has expired; see
    ``check_times_at``. Everything else is checked as without it.

    ``min_verifier_version``, when given ("X.Y.Z"), is the oldest QWED
    version whose verdict is accepted: the token must sign that version or a
    later one (#734). Use it to stop accepting tokens issued before a fix.
    ``audience``, when given ("org:" and the organisation's number), is who
    the token must have been issued for; see ``check_audience``.

    ``query``, when given, must be the statement the verdict covers.
    ``leeway`` is the clock skew allowed on expiry, in seconds.
    ``admission``, when given, must be the admission the token signs (the
    answer's ``admission``, #321): ``None`` too, for an answer that carries
    none, whose token must then sign none. See ``check_admission``.
    """
    require_answer(token, proof_ref)
    claims = _verified_claims(token, jwks, issuer=issuer, leeway=leeway, token_type=TOKEN_TYPE, at=at)
    qwed = claims.get("qwed")
    result = qwed.get("result") if isinstance(qwed, Mapping) else None
    if not isinstance(result, Mapping) or result.get("status") != "VERIFIED":
        raise AttestationError("attestation does not attest a VERIFIED result")
    if qwed.get("proof_hash") != proof_ref:
        raise AttestationError("attestation is for another answer (proof_ref differs)")
    if query is not None and qwed.get("query_hash") != statement_hash(query):
        raise AttestationError("attestation is for another statement (query differs)")
    if admission is not _UNCHECKED:
        check_admission(claims, admission)
    if min_verifier_version is not None:
        check_verifier_version(claims, min_verifier_version)
    if audience is not None:
        check_audience(claims, audience)
    return claims


def document_attestation(document: Any) -> str | None:
    """The ``attestation`` a Verification Context document carries, or None
    if it carries none (a v1.0 document, or not a document)."""
    token = document.get("attestation") if isinstance(document, Mapping) else None
    return token if isinstance(token, str) and token else None


def verify_document_attestation(
    document: Mapping[str, Any],
    jwks: Mapping[str, Any],
    *,
    issuer: str | None = DEFAULT_ISSUER,
    leeway: int = 0,
    at: Any = None,
) -> dict[str, Any]:
    """Verify the ``attestation`` of a Verification Context ``document``
    (spec v1.1) and return its claims; raise AttestationError otherwise
    (#319). ``at`` is as for ``verify_attestation``.

    The token must verify with a key in ``jwks``, be a document's
    (``qwed-context+jwt``, ``qwed.version`` "1.1"), and sign this document:
    the hash of all of it but the token (as ``sub`` and
    ``qwed.document_hash``), and its verdict, admission and ``proof_ref``. It shows
    the server issued this document unchanged; it adds nothing to the
    verdict or the admission, and does not check the schema or that
    ``proof_ref`` resolves (the server's validate and resolve, and the
    ``qwed context`` commands, do).

    For a document another issuer signed, give that issuer's own ``jwks``
    and its ``issuer``, both obtained from it beforehand and never read from
    the document (#840). ``jwks`` must hold one issuer's keys only: with two
    issuers' keys in it, either could sign in the other's name.
    """
    # Imported here: qwed_new is the same distribution, but loading it is
    # needed only for a document.
    from qwed_new.core.verification_context import document_attestation_mismatch

    token = document_attestation(document)
    if token is None:
        raise AttestationError("no attestation")
    claims = _verified_claims(token, jwks, issuer=issuer, leeway=leeway, token_type=CONTEXT_TOKEN_TYPE, at=at)
    mismatch = document_attestation_mismatch(document, claims)
    if mismatch is not None:
        raise AttestationError(mismatch)
    return claims


# ---------------------------------------------------------------------------
# Audit chain checkpoints (#578)
# ---------------------------------------------------------------------------

# Why a checkpoint does not hold: the same names as the server's
# (qwed_new.core.audit_checkpoint).
HEAD_MISSING = "checkpoint_head_missing_or_changed"
ENTRIES_CHANGED = "checkpoint_entries_changed"
# Offline only: the same entry twice in the export, with another hash or
# status, so it cannot say which the trail holds.
EXPORT_INCONSISTENT = "checkpoint_export_inconsistent"
_ENTRY_HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)


def verify_checkpoint(
    token: str,
    jwks: Mapping[str, Any],
    *,
    issuer: str | None = DEFAULT_ISSUER,
    leeway: float = 0,
    at: Any = None,
    audience: str | None = None,
) -> dict[str, Any]:
    """Verify a checkpoint of an audit chain head (``GET /audit/checkpoint``,
    #578) and return its claims; raise AttestationError otherwise.

    The token must verify with a key in ``jwks`` and be a checkpoint
    (``qwed-checkpoint+jwt``, ``qwed.version`` "1.0") naming an
    organisation, a head entry (its id and hash) and a count of entries.
    Give ``at`` (its ``issued_at``) to check a kept one once it has expired;
    ``audience`` ("org:" and a number) to require that organisation's.
    """
    claims = _verified_claims(token, jwks, issuer=issuer, leeway=leeway, token_type=CHECKPOINT_TOKEN_TYPE, at=at)
    qwed = claims.get("qwed")
    head = qwed.get("head") if isinstance(qwed, Mapping) else None
    if (
        not isinstance(head, Mapping)
        or type(head.get("id")) is not int or head["id"] < 1
        or not isinstance(head.get("entry_hash"), str) or _ENTRY_HASH.fullmatch(head["entry_hash"]) is None
        or type(qwed.get("entries")) is not int or qwed["entries"] < 1
        or not isinstance(qwed.get("audience"), str)
    ):
        raise AttestationError("checkpoint does not name a head entry, a count and an organisation")
    if audience is not None:
        check_audience(claims, audience)
    return claims


def checkpoint_holds(claims: Mapping[str, Any], rows: Any) -> str | None:
    """None if an export of the trail still holds a verified checkpoint;
    otherwise why not (HEAD_MISSING, ENTRIES_CHANGED or EXPORT_INCONSISTENT).

    ``rows`` are the rows of ``GET /audit/export`` (or
    ``/admin/compliance/export/csv``), as ``csv.DictReader`` reads them: the
    head entry must be there with the same ``Entry Hash``, and there must be
    exactly the checkpoint's number of ``Chained`` rows up to its id. The
    export must cover every row up to the head: one export holds at most
    1,000 rows (see its ``X-Export-Truncated`` header), so join periods for a
    longer trail, or ask the server (``POST /audit/checkpoint/check``).

    Each entry counts once, so joined periods may repeat a boundary row; a
    repeated row cannot stand in for a missing one. The same entry with
    another hash or status is EXPORT_INCONSISTENT.
    """
    head = claims["qwed"]["head"]
    head_id, head_hash, entries = head["id"], head["entry_hash"], claims["qwed"]["entries"]
    seen: dict[int, tuple[Any, Any]] = {}
    for row in rows:
        row_id = _row_id(row)
        if row_id is None or row_id > head_id:
            continue
        entry = (row.get("Entry Hash"), row.get("Chain Status"))
        if seen.setdefault(row_id, entry) != entry:
            return EXPORT_INCONSISTENT
    if seen.get(head_id, (None,))[0] != head_hash:
        return HEAD_MISSING
    if sum(1 for _hash, status in seen.values() if status == "Chained") != entries:
        return ENTRIES_CHANGED
    return None


def _row_id(row: Any) -> int | None:
    value = row.get("ID") if isinstance(row, Mapping) else None
    # An id is at most a BIGINT, 19 digits: a longer one is not an entry's,
    # and int() refuses some lengths with ValueError.
    if not isinstance(value, str) or not value.isascii() or not value.isdigit() or len(value) > 19:
        return None
    return int(value)
