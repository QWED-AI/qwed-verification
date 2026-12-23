"""
QWED SDK Client.

Provides synchronous and asynchronous clients for the QWED API.
"""

import asyncio
import copy
import functools
import os
import threading
import time
from typing import Any, Dict, List, Optional

import httpx

from qwed_sdk.attestation import (
    DEFAULT_ISSUER,
    JWKS_PATH,
    AttestationError,
    InsecureKeyFetchError,
    KeyMismatchError,
    KeysUnavailableError,
    archive_time,
    check_admission,
    direct_if_local,
    document_attestation,
    key_fetch_refusal,
    pinned_keys,
    require_answer,
    transport_is_protected,
    verify_attestation,
    verify_document_attestation,
)
from qwed_sdk.models import BatchResult, VerificationResult, advisory_result

# How long a fetched JWKS is reused, as the server's Cache-Control says.
_JWKS_MAX_AGE_SECONDS = 300.0
# The least time since the last fetch ended before another: after a token
# none of the cached keys verifies (a key rotation or a restart with a new
# ephemeral key is picked up within this, but a stream of forged tokens
# cannot turn each one into a request), and after a failed fetch, whose
# failure every caller gets meanwhile instead of a request each (#512). It
# counts from the end, so a fetch that is slow to fail is still shared for
# all of it (#513).
_JWKS_MIN_REFRESH_SECONDS = 30.0


# The error validate and resolve report, when they require a Verification
# Context document's attestation (#319), for a document with none and for
# one whose attestation does not verify or is not this document's.
ATTESTATION_REQUIRED = "attestation_required"
ATTESTATION_INVALID = "attestation_invalid"


def _document_request(document: Dict[str, Any], require_attestation: bool, at: Any) -> Dict[str, Any]:
    """The body of /verification-context/validate and /resolve; ``at`` as
    Unix seconds, where given and an attestation is checked (#578): the
    server reads it only then."""
    body: Dict[str, Any] = {"document": document, "require_attestation": require_attestation}
    if at is not None and require_attestation:
        body["at"] = _sent_seconds(at)
    return body


def _sent_seconds(at: Any) -> float:
    """``at`` as the JSON number the server receives. The document is checked
    locally at this same value, so the client and the server judge one time,
    not one each side of a rounding (CodeRabbit). A time no float holds is
    refused, not raised as OverflowError (Gitar)."""
    try:
        return float(archive_time(at))
    except OverflowError:
        raise AttestationError("the time to verify at must be Unix seconds or an aware datetime") from None


def _require_document_attestation(document: Any) -> None:
    """Raise AttestationError for a document with no attestation, before
    any key is fetched."""
    if document_attestation(document) is None:
        raise AttestationError("no attestation")


def _unreachable_code_result(start: float) -> VerificationResult:
    """The result of a code check the server could not be reached for:
    UNVERIFIABLE and not admitted (GHSA-4rj3-8wqj-cqwc), as for verify_fact
    (#326)."""
    return VerificationResult(
        status="UNVERIFIABLE",
        is_verified=False,
        result={"message": "The QWED server could not be reached, so the code was not verified."},
        error="server unreachable",
        latency_ms=(time.time() - start) * 1000,
    )


def _attestation_of(
    result: VerificationResult | dict[str, Any],
) -> tuple[str | None, str | None, str | None]:
    """The token, proof_ref and admission of an answer, typed or as the
    response dict. The token and proof_ref are checked before any key is
    fetched, so a missing one is an AttestationError, not a network error."""
    if isinstance(result, VerificationResult):
        token, proof_ref, admission = result.attestation, result.proof_ref, result.admission
    elif isinstance(result, dict):
        token, proof_ref, admission = result.get("attestation"), result.get("proof_ref"), result.get("admission")
    else:
        raise TypeError("expected a VerificationResult or a response dict")
    require_answer(token, proof_ref)
    return token, proof_ref, admission


class InsecureTransportError(ValueError):
    """``base_url`` would carry the API key, and every query, in clear text
    to another machine: plain http to a host that is not this one (#816).
    Raised when the client is made, before any request. Use https, or pass
    ``allow_insecure_http=True`` where the network between is trusted."""


def _require_protected_transport(base_url: str, allow_insecure_http: bool) -> None:
    if not isinstance(allow_insecure_http, bool):
        raise TypeError(f"allow_insecure_http must be True or False, not {type(allow_insecure_http).__name__}")
    if transport_is_protected(base_url, allow_plain_http=allow_insecure_http):
        return
    if not transport_is_protected(base_url, allow_plain_http=True):
        # Not plain http either: the opt-in would not help, so it is not named.
        raise InsecureTransportError(
            "base_url must be an https:// URL, or http:// to this machine, with a host; got one that is not"
        )
    raise InsecureTransportError(
        f"base_url {_origin(base_url)!r} would send the API key and every query in clear text: "
        "plain http is used only to this machine (localhost, a loopback address). Use https, or "
        "pass allow_insecure_http=True if the network to the server is trusted"
    )


def _origin(base_url: Any) -> str:
    # Only the scheme, host and port: userinfo, a path or a query may carry
    # a credential, and the error is likely to be logged.
    url = httpx.URL(base_url)
    port = f":{url.port}" if url.port is not None else ""
    host = f"[{url.host}]" if ":" in url.host else url.host
    return f"{url.scheme}://{host}{port}"


def _require_safe_key_fetch(base_url: str) -> None:
    """Raise InsecureKeyFetchError, before any request, unless keys may be
    fetched from ``base_url`` (see ``key_fetch_refusal``). There is no
    option that turns this off: a client that cannot fetch keys safely is
    given them (``jwks=``)."""
    refusal = key_fetch_refusal(base_url)
    if refusal is not None:
        raise InsecureKeyFetchError(refusal)


class QWEDClient:
    """
    Synchronous QWED API client.
    
    Example:
        client = QWEDClient(api_key="qwed_...")
        result = client.verify("What is 2+2?")
        print(result.status)  # "VERIFIED"
    """
    
    DEFAULT_TIMEOUT = 60.0
    
    def __init__(
        self,
        api_key: str,
        base_url: str = "http://localhost:8000",
        timeout: float = DEFAULT_TIMEOUT,
        issuer: str = DEFAULT_ISSUER,
        jwks: Optional[Dict[str, Any]] = None,
        allow_insecure_http: bool = False,
    ):
        """
        Initialize the QWED client.
        
        Args:
            api_key: Your QWED API key (starts with qwed_)
            base_url: QWED API base URL
            timeout: Request timeout in seconds
            issuer: The issuer the server's attestations name: its
                QWED_ISSUER_DID where it sets one (#734). Every check of a
                token or a signed document expects it.
            jwks: The server's attestation keys, pinned (#735): a JWKS you
                got out of band, such as the one saved when the server was
                deployed. The client then verifies with these and never
                fetches keys, so an attestation is checked against keys the
                connection cannot replace. Without it the keys come from
                ``base_url``, and are as good as that connection: they are
                fetched over https, or from this machine, and never over
                plain http from another (InsecureKeyFetchError). A client of
                a server reached over plain http pins its keys.
            allow_insecure_http: Send the API key and every query over
                plain http to a host that is not this machine (#816). Off,
                such a ``base_url`` raises InsecureTransportError when the
                client is made, since anyone on the path could read the
                key. Turn it on only where the network to the server is
                trusted; https, and http to localhost, need it not.
        """
        _require_protected_transport(base_url, allow_insecure_http)
        self.api_key = api_key
        self.issuer = issuer
        self._pinned_jwks = None if jwks is None else pinned_keys(jwks)
        self._base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout, **direct_if_local(self.base_url))
        self._jwks: Optional[Dict[str, Any]] = None
        self._jwks_fetched_at = 0.0
        self._jwks_attempted_at = 0.0
        self._jwks_error: Exception | None = None
        # One fetch at a time: callers that wait reuse what it fetched.
        self._jwks_lock = threading.Lock()

    @property
    def base_url(self) -> str:
        """The server's URL. It cannot be changed: the check that it does
        not send the API key in clear text (#816), the choice to use no
        proxy for this machine (#852) and the server's attestation keys all
        belong to it. Make another client for another server."""
        return self._base_url

    def _jwks_fresh(self) -> bool:
        return self._jwks is not None and time.monotonic() - self._jwks_fetched_at <= _JWKS_MAX_AGE_SECONDS

    def _raise_recent_failure(self) -> None:
        """Within _JWKS_MIN_REFRESH_SECONDS of a failed fetch, its failure
        again, without a request. Keys past their age are not used instead:
        a key the server has since withdrawn would still verify."""
        if self._jwks_error is not None and \
                time.monotonic() - self._jwks_attempted_at < _JWKS_MIN_REFRESH_SECONDS:
            raise KeysUnavailableError("attestation keys unavailable; the last fetch failed") \
                from self._jwks_error

    def _fetch_jwks(self) -> dict[str, Any]:
        _require_safe_key_fetch(self.base_url)
        try:
            response = self._client.get(f"{self.base_url}{JWKS_PATH}")
            response.raise_for_status()
            jwks = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self._jwks_error, self._jwks_attempted_at = exc, time.monotonic()
            raise KeysUnavailableError("attestation keys unavailable") from exc
        self._jwks, self._jwks_error = jwks, None
        self._jwks_fetched_at = self._jwks_attempted_at = time.monotonic()
        return jwks

    def get_jwks(self, refresh: bool = False) -> Dict[str, Any]:
        """The keys attestations are verified with: the pinned ones where
        the client was given any (never fetched, ``refresh`` or not), else
        the server's (GET /.well-known/jwks.json, no API key), reused for
        five minutes as the server's Cache-Control says. Raises
        KeysUnavailableError if they cannot be fetched, and for
        _JWKS_MIN_REFRESH_SECONDS after, unless ``refresh``;
        InsecureKeyFetchError, with no request made, if they would come over
        plain http from another machine."""
        if self._pinned_jwks is not None:
            # A copy: what the caller does with it does not change the pins.
            return copy.deepcopy(self._pinned_jwks)
        if not refresh and self._jwks_fresh():
            return self._jwks
        with self._jwks_lock:
            # Callers that waited get what the fetch before them got.
            if not refresh:
                if self._jwks_fresh():
                    return self._jwks
                self._raise_recent_failure()
            return self._fetch_jwks()

    def _jwks_after_mismatch(self, used: dict[str, Any]) -> dict[str, Any] | None:
        """Keys to try once more after none in ``used`` verified a token:
        those another caller fetched meanwhile, else a fresh fetch if the
        last one ended at least _JWKS_MIN_REFRESH_SECONDS ago. Within that,
        the last fetch's failure if it failed (not a missing key, #513), else
        None. With pinned keys there are no others: None."""
        if self._pinned_jwks is not None:
            return None
        with self._jwks_lock:
            if self._jwks is not None and self._jwks is not used:
                return self._jwks
            if time.monotonic() - self._jwks_attempted_at < _JWKS_MIN_REFRESH_SECONDS:
                self._raise_recent_failure()
                return None
            return self._fetch_jwks()

    def verify_attestation(
        self,
        result: VerificationResult | dict[str, Any],
        query: Optional[str] = None,
        *,
        issuer: Optional[str] = None,
        leeway: int = 0,
        min_verifier_version: Optional[str] = None,
        audience: Optional[str] = None,
        at: Any = None,
    ) -> Dict[str, Any]:
        """Verify an answer's attestation against this server's keys and
        return its claims; raise qwed_sdk.attestation.AttestationError if it
        does not verify or is not this answer's (#319): its proof_ref, and
        the admission it carries, which the token must sign (none if it
        carries none, #321).

        ``query``, when given, must be the statement the verdict covers.
        ``issuer``, when given, is expected in place of the client's.
        ``min_verifier_version``, when given ("X.Y.Z"), refuses a token
        decided by an older QWED version, or one that signs no version
        (#734). ``audience``, when given ("org:" and your organisation's
        number), refuses a token issued for another organisation, or one
        that names none. ``at``, when given, checks the token as it stood
        at that time, not now (#578): see
        qwed_sdk.attestation.verify_attestation. To verify against keys you
        pinned, use qwed_sdk.attestation.verify_attestation with your JWKS.
        """
        token, proof_ref, admission = _attestation_of(result)
        verify = functools.partial(
            verify_attestation, token, proof_ref=proof_ref, query=query, leeway=leeway,
            issuer=self.issuer if issuer is None else issuer,
            min_verifier_version=min_verifier_version, audience=audience, at=at,
        )
        jwks = self.get_jwks()
        try:
            claims = verify(jwks)
        except KeyMismatchError:
            # The key may have rotated, or the server restarted with a new
            # key under the same kid, since the JWKS was cached: try the
            # keys once more (see _jwks_after_mismatch).
            newer = self._jwks_after_mismatch(jwks)
            if newer is None:
                raise
            claims = verify(newer)
        # The token signs the server's admission where the route decides one
        # (#321): the answer's admission must be that one.
        check_admission(claims, admission)
        return claims

    def _headers(self) -> Dict[str, str]:
        return {
            "X-API-Key": self.api_key,
            "Content-Type": "application/json"
        }
    
    def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs
    ) -> Dict[str, Any]:
        """Make an HTTP request to the API."""
        url = f"{self.base_url}{endpoint}"
        response = self._client.request(
            method,
            url,
            headers=self._headers(),
            **kwargs
        )
        response.raise_for_status()
        return response.json()
    
    def health(self) -> Dict[str, Any]:
        """Check API health status."""
        return self._request("GET", "/health")

    def create_verification_context_from_diagnostic(
        self,
        diagnostic: Dict[str, Any],
        query: str,
        verifier: str,
        verifier_version: Optional[str] = None,
        attestation_token: Optional[str] = None,
        engine_inputs: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Create a schema-valid Verification Context from a DiagnosticResult.

        The server records the diagnostic without vouching for it: the
        message and developer fields are kept under
        ``developer_fields.caller_supplied`` and decide nothing.

        A VERIFIED diagnostic needs ``attestation_token``, and the server
        then runs the engine that signed it again on ``query`` (#733). If
        the engine reproduces the verdict, the document is VERIFIED, and
        ADMIT if the token also signs ADMIT (#321) and the fresh result is
        admitted. If it does not, or cannot be run again, the document is
        BLOCKED. Maths, code and SQL can be run again; an answer of any
        other kind (natural language, an agent's) cannot.

        ``engine_inputs`` are what the engine had besides the statement, as
        its ``/verify`` route takes them: ``{"schema_ddl": ..., "dialect":
        ...}`` for SQL (the schema is required), ``{"language": ...}`` for
        code, ``{"context": ...}`` for maths. Inputs with which the engine
        does not reproduce the answer's verdict and ``proof_ref`` give
        BLOCKED.

        The document returned is spec v1.1, signed by the server: its
        ``attestation`` is what validate_verification_context and
        resolve_verification_context require by default (#319).
        """
        return self._request(
            "POST",
            "/verification-context/from-diagnostic",
            json={
                "diagnostic": diagnostic,
                "query": query,
                "verifier": verifier,
                "verifier_version": verifier_version,
                "attestation_token": attestation_token,
                # Left out when not given, so the request is one an earlier
                # server accepts.
                **({} if engine_inputs is None else {"engine_inputs": engine_inputs}),
            },
        )

    def verify_document_attestation(
        self,
        document: Dict[str, Any],
        *,
        issuer: Optional[str] = None,
        leeway: int = 0,
        at: Any = None,
    ) -> Dict[str, Any]:
        """Verify a Verification Context document's ``attestation`` against
        this server's keys and return its claims; raise
        qwed_sdk.attestation.AttestationError if it has none, or it does not
        verify or is not this document's (#319). To verify against keys you
        pinned, use qwed_sdk.attestation.verify_document_attestation.
        """
        _require_document_attestation(document)
        verify = functools.partial(
            verify_document_attestation, document, leeway=leeway, issuer=self.issuer if issuer is None else issuer,
            at=at,
        )
        jwks = self.get_jwks()
        try:
            return verify(jwks)
        except KeyMismatchError:
            # As in verify_attestation: the keys may have changed since.
            newer = self._jwks_after_mismatch(jwks)
            if newer is None:
                raise
            return verify(newer)

    def _document_refusal(self, document: Dict[str, Any], at: Any = None) -> Optional[str]:
        """The error to report for a document whose attestation is required,
        or None if it verifies. Keys that cannot be fetched decide nothing,
        so KeysUnavailableError is raised, not reported as invalid."""
        if document_attestation(document) is None:
            return ATTESTATION_REQUIRED
        try:
            self.verify_document_attestation(document, at=None if at is None else _sent_seconds(at))
        except KeysUnavailableError:
            raise
        except AttestationError:
            return ATTESTATION_INVALID
        return None

    def validate_verification_context(
        self, document: Dict[str, Any], require_attestation: bool = True, at: Any = None,
    ) -> Dict[str, Any]:
        """Validate a Verification Context document against its schema.

        By default the document must be one this server issued (#319): its
        ``attestation`` is verified here, against the server's keys, first.
        A document with none is ``{"valid": False, "error":
        "attestation_required"}``; one whose attestation does not verify or
        is not this document's, ``"attestation_invalid"``. Pass
        ``require_attestation=False`` to validate the schema alone, as for a
        v1.0 document built locally. ``at``, when given, checks the
        attestation at that time instead of now, here and on the server
        (#578): see qwed_sdk.attestation.verify_document_attestation.
        """
        if require_attestation and (refusal := self._document_refusal(document, at)) is not None:
            return {"valid": False, "error": refusal}
        return self._request(
            "POST",
            "/verification-context/validate",
            json=_document_request(document, require_attestation, at),
        )

    def resolve_verification_context(
        self, document: Dict[str, Any], require_attestation: bool = True, at: Any = None,
    ) -> Dict[str, Any]:
        """Resolve the proof_ref commitment for a Verification Context document.

        By default the document's ``attestation`` is required and verified
        first, as for validate_verification_context: a failure is
        ``{"resolved": False, "error": ...}``. A ``proof_ref`` alone is a
        commitment anyone can compute; the attestation shows this server
        issued the document. Pass ``require_attestation=False`` to resolve
        the commitment alone.
        """
        if require_attestation and (refusal := self._document_refusal(document, at)) is not None:
            return {"resolved": False, "error": refusal}
        return self._request(
            "POST",
            "/verification-context/resolve",
            json=_document_request(document, require_attestation, at),
        )

    def verify(
        self,
        query: str,
        provider: Optional[str] = None
    ) -> VerificationResult:
        """
        Verify a natural language math query.
        
        Args:
            query: The query to verify (e.g., "What is 2+2?")
            provider: Optional LLM provider preference
            
        Returns:
            VerificationResult with status and details
        """
        start = time.time()
        data = self._request(
            "POST",
            "/verify/natural_language",
            json={"query": query, "provider": provider}
        )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    def verify_logic(self, query: str) -> VerificationResult:
        """Verify a logic puzzle."""
        start = time.time()
        data = self._request(
            "POST",
            "/verify/logic",
            json={"query": query}
        )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    def verify_math(self, expression: str) -> VerificationResult:
        """Verify a mathematical expression."""
        start = time.time()
        data = self._request(
            "POST",
            "/verify/math",
            json={"expression": expression}
        )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    def verify_code(
        self,
        code: str,
        language: str = "python"
    ) -> VerificationResult:
        """Verify code for security vulnerabilities with the server's CodeVerifier.

        The server decides: its admission is the result's ``is_verified``. A
        local blocklist is not a verification, so none is used in its place
        (GHSA-4rj3-8wqj-cqwc); a server that cannot be reached is
        UNVERIFIABLE, never VERIFIED.
        """
        start = time.time()
        try:
            data = self._request(
                "POST",
                "/verify/code",
                json={"code": code, "language": language}
            )
        except (httpx.ConnectError, httpx.TimeoutException):
            return _unreachable_code_result(start)
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    def verify_fact(
        self,
        claim: str,
        context: str
    ) -> VerificationResult:
        """Verify a factual claim against context."""
        start = time.time()
        
        # Try local PII scanning first (Privacy Safety - Mode B)
        try:
            from qwed_new.guards.pii_guard import PIIGuard
            guard = PIIGuard()
            # Treat the 'claim' (response) as the content to scan for leaks
            pii_result = guard.scan(claim)
            
            if not pii_result["verified"]:
                # PII Detected locally - Return immediately
                return VerificationResult(
                    status="UNVERIFIED",
                    is_verified=False,
                    result=pii_result,
                    latency_ms=(time.time() - start) * 1000
                )
        except ImportError:
            pass # Fallback to remote if local guard missing

        try:
            # Remote verification (if no local PII or Guard missing)
            data = self._request(
                "POST",
                "/verify/fact",
                json={"claim": claim, "context": context}
            )
            data["latency_ms"] = (time.time() - start) * 1000
            return VerificationResult.from_dict(data)
        except (httpx.ConnectError, httpx.TimeoutException):
            # The local PII check passed (or didn't run), but the verification
            # service could not be reached or did not respond in time, so the
            # deterministic fact check never completed. Absence of verification
            # must never read as success (#326): QWED fails closed, so this is
            # UNVERIFIABLE, not VERIFIED. The local PII scan covers one guard,
            # not the fact verification.
            return VerificationResult(
                status="UNVERIFIABLE",
                is_verified=False,
                result={"message": "Remote verification unavailable; the local PII check is not a fact check. Result is UNVERIFIABLE."},
                latency_ms=(time.time() - start) * 1000
            )
    
    def verify_sql(
        self,
        query: str,
        schema_ddl: str = "",
        dialect: str = "sqlite"
    ) -> VerificationResult:
        """Verify an SQL query against the schema with the server's SQLVerifier.

        The server decides: its admission is the result's ``is_verified``. The
        local SQLGuard is a pre-filter, not a verification, so it is not used
        in the server's place (GHSA-45jv-2j44-4c2q); a server that cannot be
        reached is UNVERIFIABLE, never VERIFIED.

        The verdict holds for ``dialect`` only (#556). The default is SQLite
        semantics; pass the dialect your database speaks.
        """
        start = time.time()
        try:
            data = self._request(
                "POST",
                "/verify/sql",
                json={"query": query, "schema_ddl": schema_ddl, "dialect": dialect}
            )
        except (httpx.ConnectError, httpx.TimeoutException):
            return VerificationResult(
                status="UNVERIFIABLE",
                is_verified=False,
                result={"message": "The QWED server could not be reached, so the query was not verified."},
                error="server unreachable",
                latency_ms=(time.time() - start) * 1000,
            )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)

    def verify_stats(
        self,
        query: str,
        file_path: str
    ) -> VerificationResult:
        """
        Verify statistical claims about uploaded data.

        Args:
            query: The question or claim to verify
            file_path: Path to the CSV file
        """
        start = time.time()
        url = f"{self.base_url}/verify/stats"

        with open(file_path, "rb") as f:
            files = {"file": (os.path.basename(file_path), f)}
            # Do not use _request here because it sets Content-Type to JSON
            response = self._client.post(
                url,
                headers={"X-API-Key": self.api_key},
                data={"query": query},
                files=files
            )
            response.raise_for_status()
            data = response.json()

        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)

    def verify_consensus(
        self,
        query: str,
        mode: str = "single",
        min_confidence: float = 0.95
    ) -> VerificationResult:
        """
        Run multi-engine consensus on a query: advisory only (#633).

        The engines decide a model's translations of the query, so the
        result is never verified, whatever the server answers: the status
        is UNVERIFIABLE or BLOCKED, ``is_verified`` is False, and it has no
        attestation, proof_ref or admission; nor has the response copy in
        ``result`` (see ``qwed_sdk.models.advisory_result``). Read it as a
        signal for review.

        Args:
            query: The query to check
            mode: How many engines run ("single", "high", "maximum")
            min_confidence: Minimum confidence threshold (0.0 to 1.0)
        """
        start_ns = time.monotonic_ns()
        data = self._request(
            "POST",
            "/verify/consensus",
            json={
                "query": query,
                "verification_mode": mode,
                "min_confidence": min_confidence
            }
        )
        data["latency_ms"] = (time.monotonic_ns() - start_ns) / 1_000_000
        # Advisory whatever the server answers (#633): not its status,
        # meets_requirement or attestation.
        return advisory_result(data, data["latency_ms"])

    def verify_image(
        self,
        image_path: str,
        claim: str
    ) -> VerificationResult:
        """
        Verify a claim against an image.
        
        Args:
            image_path: Path to the image file
            claim: The claim to verify (e.g., "The image is 800x600 pixels")
            
        Returns:
            VerificationResult with verdict and confidence
        """
        start = time.time()
        
        with open(image_path, "rb") as f:
            files = {"image": (image_path, f, "application/octet-stream")}
            data = {"claim": claim}
            
            url = f"{self.base_url}/verify/image"
            response = self._client.post(
                url,
                headers={"X-API-Key": self.api_key},
                files=files,
                data=data
            )
            response.raise_for_status()
            result = response.json()
        
        result["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(result)
    
    def verify_batch(
        self,
        items: List[Dict[str, Any]]
    ) -> BatchResult:
        """
        Submit a batch of verification requests.
        
        Args:
            items: List of verification items, each with:
                   - query: str
                   - type: str (optional, default: "natural_language")
                   - params: dict (optional)
                   
        Returns:
            BatchResult with all item results
        """
        data = self._request(
            "POST",
            "/verify/batch",
            json={"items": items}
        )
        return BatchResult.from_dict(data)
    
    def get_batch_status(self, job_id: str) -> BatchResult:
        """Get status of a batch job."""
        data = self._request("GET", f"/verify/batch/{job_id}")
        return BatchResult.from_dict(data)
    
    def close(self):
        """Close the HTTP client."""
        self._client.close()
    
    def __enter__(self):
        return self
    
    def __exit__(self, *args):
        self.close()


class QWEDAsyncClient:
    """
    Asynchronous QWED API client.
    
    Example:
        async with QWEDAsyncClient(api_key="qwed_...") as client:
            result = await client.verify("What is 2+2?")
            print(result.status)
    """
    
    DEFAULT_TIMEOUT = 60.0
    
    def __init__(
        self,
        api_key: str,
        base_url: str = "http://localhost:8000",
        timeout: float = DEFAULT_TIMEOUT,
        issuer: str = DEFAULT_ISSUER,
        jwks: Optional[Dict[str, Any]] = None,
        allow_insecure_http: bool = False,
    ):
        # Plain http only to this machine, unless allowed (#816); see QWEDClient.
        _require_protected_transport(base_url, allow_insecure_http)
        self.api_key = api_key
        # The issuer the server's attestations name; see QWEDClient.
        self.issuer = issuer
        # Pinned keys (#735); see QWEDClient.
        self._pinned_jwks = None if jwks is None else pinned_keys(jwks)
        self._base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._client: Optional[httpx.AsyncClient] = None
        self._jwks: Optional[Dict[str, Any]] = None
        self._jwks_fetched_at = 0.0
        self._jwks_attempted_at = 0.0
        self._jwks_error: Exception | None = None
        # One fetch at a time: callers that wait reuse what it fetched.
        self._jwks_lock = asyncio.Lock()

    @property
    def base_url(self) -> str:
        """The server's URL, which cannot be changed; see QWEDClient.base_url."""
        return self._base_url

    def _jwks_fresh(self) -> bool:
        return self._jwks is not None and time.monotonic() - self._jwks_fetched_at <= _JWKS_MAX_AGE_SECONDS

    def _raise_recent_failure(self) -> None:
        """Within _JWKS_MIN_REFRESH_SECONDS of a failed fetch, its failure
        again, without a request. Keys past their age are not used instead:
        a key the server has since withdrawn would still verify."""
        if self._jwks_error is not None and \
                time.monotonic() - self._jwks_attempted_at < _JWKS_MIN_REFRESH_SECONDS:
            raise KeysUnavailableError("attestation keys unavailable; the last fetch failed") \
                from self._jwks_error

    async def _fetch_jwks(self) -> dict[str, Any]:
        _require_safe_key_fetch(self.base_url)
        if not self._client:
            raise RuntimeError("Client not initialized. Use 'async with' context.")
        # Recorded when the fetch ends; a cancelled task records nothing.
        try:
            response = await self._client.get(f"{self.base_url}{JWKS_PATH}")
            response.raise_for_status()
            jwks = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self._jwks_error, self._jwks_attempted_at = exc, time.monotonic()
            raise KeysUnavailableError("attestation keys unavailable") from exc
        self._jwks, self._jwks_error = jwks, None
        self._jwks_fetched_at = self._jwks_attempted_at = time.monotonic()
        return jwks

    async def get_jwks(self, refresh: bool = False) -> Dict[str, Any]:
        """The server's attestation keys; see QWEDClient.get_jwks."""
        if self._pinned_jwks is not None:
            # A copy: what the caller does with it does not change the pins.
            return copy.deepcopy(self._pinned_jwks)
        if not refresh and self._jwks_fresh():
            return self._jwks
        async with self._jwks_lock:
            if not refresh:
                if self._jwks_fresh():
                    return self._jwks
                self._raise_recent_failure()
            return await self._fetch_jwks()

    async def _jwks_after_mismatch(self, used: dict[str, Any]) -> dict[str, Any] | None:
        """See QWEDClient._jwks_after_mismatch."""
        if self._pinned_jwks is not None:
            return None
        async with self._jwks_lock:
            if self._jwks is not None and self._jwks is not used:
                return self._jwks
            if time.monotonic() - self._jwks_attempted_at < _JWKS_MIN_REFRESH_SECONDS:
                self._raise_recent_failure()
                return None
            return await self._fetch_jwks()

    async def verify_attestation(
        self,
        result: VerificationResult | dict[str, Any],
        query: Optional[str] = None,
        *,
        issuer: Optional[str] = None,
        leeway: int = 0,
        min_verifier_version: Optional[str] = None,
        audience: Optional[str] = None,
        at: Any = None,
    ) -> Dict[str, Any]:
        """Verify an answer's attestation; see QWEDClient.verify_attestation."""
        token, proof_ref, admission = _attestation_of(result)
        verify = functools.partial(
            verify_attestation, token, proof_ref=proof_ref, query=query, leeway=leeway,
            issuer=self.issuer if issuer is None else issuer,
            min_verifier_version=min_verifier_version, audience=audience, at=at,
        )
        jwks = await self.get_jwks()
        try:
            claims = verify(jwks)
        except KeyMismatchError:
            newer = await self._jwks_after_mismatch(jwks)
            if newer is None:
                raise
            claims = verify(newer)
        check_admission(claims, admission)
        return claims

    async def __aenter__(self):
        self._client = httpx.AsyncClient(timeout=self.timeout, **direct_if_local(self.base_url))
        return self
    
    async def __aexit__(self, *args):
        if self._client:
            await self._client.aclose()
    
    def _headers(self) -> Dict[str, str]:
        return {
            "X-API-Key": self.api_key,
            "Content-Type": "application/json"
        }
    
    async def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs
    ) -> Dict[str, Any]:
        if not self._client:
            raise RuntimeError("Client not initialized. Use 'async with' context.")
        
        url = f"{self.base_url}{endpoint}"
        response = await self._client.request(
            method,
            url,
            headers=self._headers(),
            **kwargs
        )
        response.raise_for_status()
        return response.json()
    
    async def health(self) -> Dict[str, Any]:
        """Check API health status."""
        return await self._request("GET", "/health")

    async def create_verification_context_from_diagnostic(
        self,
        diagnostic: Dict[str, Any],
        query: str,
        verifier: str,
        verifier_version: Optional[str] = None,
        attestation_token: Optional[str] = None,
        engine_inputs: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Create a schema-valid Verification Context from a DiagnosticResult.

        The server records the diagnostic without vouching for it: the
        message and developer fields are kept under
        ``developer_fields.caller_supplied`` and decide nothing.

        A VERIFIED diagnostic needs ``attestation_token``, and the server
        then runs the engine that signed it again on ``query`` (#733). If
        the engine reproduces the verdict, the document is VERIFIED, and
        ADMIT if the token also signs ADMIT (#321) and the fresh result is
        admitted. If it does not, or cannot be run again, the document is
        BLOCKED. Maths, code and SQL can be run again; an answer of any
        other kind (natural language, an agent's) cannot.

        ``engine_inputs`` are what the engine had besides the statement, as
        its ``/verify`` route takes them: ``{"schema_ddl": ..., "dialect":
        ...}`` for SQL (the schema is required), ``{"language": ...}`` for
        code, ``{"context": ...}`` for maths. Inputs with which the engine
        does not reproduce the answer's verdict and ``proof_ref`` give
        BLOCKED.

        The document returned is spec v1.1, signed by the server: its
        ``attestation`` is what validate_verification_context and
        resolve_verification_context require by default (#319).
        """
        return await self._request(
            "POST",
            "/verification-context/from-diagnostic",
            json={
                "diagnostic": diagnostic,
                "query": query,
                "verifier": verifier,
                "verifier_version": verifier_version,
                "attestation_token": attestation_token,
                # Left out when not given, so the request is one an earlier
                # server accepts.
                **({} if engine_inputs is None else {"engine_inputs": engine_inputs}),
            },
        )

    async def verify_document_attestation(
        self,
        document: Dict[str, Any],
        *,
        issuer: Optional[str] = None,
        leeway: int = 0,
        at: Any = None,
    ) -> Dict[str, Any]:
        """Verify a Verification Context document's attestation; see
        QWEDClient.verify_document_attestation."""
        _require_document_attestation(document)
        verify = functools.partial(
            verify_document_attestation, document, leeway=leeway, issuer=self.issuer if issuer is None else issuer,
            at=at,
        )
        jwks = await self.get_jwks()
        try:
            return verify(jwks)
        except KeyMismatchError:
            newer = await self._jwks_after_mismatch(jwks)
            if newer is None:
                raise
            return verify(newer)

    async def _document_refusal(self, document: Dict[str, Any], at: Any = None) -> Optional[str]:
        """See QWEDClient._document_refusal."""
        if document_attestation(document) is None:
            return ATTESTATION_REQUIRED
        try:
            await self.verify_document_attestation(document, at=None if at is None else _sent_seconds(at))
        except KeysUnavailableError:
            raise
        except AttestationError:
            return ATTESTATION_INVALID
        return None

    async def validate_verification_context(
        self, document: Dict[str, Any], require_attestation: bool = True, at: Any = None,
    ) -> Dict[str, Any]:
        """Validate a Verification Context document; see
        QWEDClient.validate_verification_context."""
        if require_attestation and (refusal := await self._document_refusal(document, at)) is not None:
            return {"valid": False, "error": refusal}
        return await self._request(
            "POST",
            "/verification-context/validate",
            json=_document_request(document, require_attestation, at),
        )

    async def resolve_verification_context(
        self, document: Dict[str, Any], require_attestation: bool = True, at: Any = None,
    ) -> Dict[str, Any]:
        """Resolve a Verification Context document's proof_ref; see
        QWEDClient.resolve_verification_context."""
        if require_attestation and (refusal := await self._document_refusal(document, at)) is not None:
            return {"resolved": False, "error": refusal}
        return await self._request(
            "POST",
            "/verification-context/resolve",
            json=_document_request(document, require_attestation, at),
        )

    async def verify(
        self,
        query: str,
        provider: Optional[str] = None
    ) -> VerificationResult:
        """Verify a natural language math query."""
        start = time.time()
        data = await self._request(
            "POST",
            "/verify/natural_language",
            json={"query": query, "provider": provider}
        )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    async def verify_logic(self, query: str) -> VerificationResult:
        """Verify a logic puzzle."""
        start = time.time()
        data = await self._request(
            "POST",
            "/verify/logic",
            json={"query": query}
        )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    async def verify_math(self, expression: str) -> VerificationResult:
        """Verify a mathematical expression."""
        start = time.time()
        data = await self._request(
            "POST",
            "/verify/math",
            json={"expression": expression}
        )
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    async def verify_code(
        self,
        code: str,
        language: str = "python"
    ) -> VerificationResult:
        """Verify code with the server's CodeVerifier; see QWEDClient.verify_code."""
        start = time.time()
        try:
            data = await self._request(
                "POST",
                "/verify/code",
                json={"code": code, "language": language}
            )
        except (httpx.ConnectError, httpx.TimeoutException):
            return _unreachable_code_result(start)
        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)
    
    async def verify_stats(
        self,
        query: str,
        file_path: str
    ) -> VerificationResult:
        """Verify statistical claims about uploaded data."""
        if not self._client:
            raise RuntimeError("Client not initialized. Use 'async with' context.")

        start = time.time()
        url = f"{self.base_url}/verify/stats"

        # Async file upload logic
        with open(file_path, "rb") as f:
            files = {"file": (os.path.basename(file_path), f)}
            response = await self._client.post(
                url,
                headers={"X-API-Key": self.api_key},
                data={"query": query},
                files=files
            )
            response.raise_for_status()
            data = response.json()

        data["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(data)

    async def verify_consensus(
        self,
        query: str,
        mode: str = "single",
        min_confidence: float = 0.95
    ) -> VerificationResult:
        """Run multi-engine consensus on a query: advisory only (#633), so
        the result is never verified, whatever the server answers. See
        ``QWEDClient.verify_consensus``."""
        start_ns = time.monotonic_ns()
        data = await self._request(
            "POST",
            "/verify/consensus",
            json={
                "query": query,
                "verification_mode": mode,
                "min_confidence": min_confidence
            }
        )

        # Advisory whatever the server answers (#633): not its status,
        # meets_requirement or attestation.
        return advisory_result(data, data.get("latency_ms", 0.0) or (time.monotonic_ns() - start_ns) / 1_000_000)

    async def verify_image(
        self,
        image_path: str,
        claim: str
    ) -> VerificationResult:
        """
        Verify a claim against an image.
        
        Args:
            image_path: Path to the image file
            claim: The claim to verify
        """
        if not self._client:
            raise RuntimeError("Client not initialized. Use 'async with' context.")
        
        start = time.time()
        
        with open(image_path, "rb") as f:
            files = {"image": (image_path, f, "application/octet-stream")}
            data = {"claim": claim}
            
            url = f"{self.base_url}/verify/image"
            response = await self._client.post(
                url,
                headers={"X-API-Key": self.api_key},
                files=files,
                data=data
            )
            response.raise_for_status()
            result = response.json()
        
        result["latency_ms"] = (time.time() - start) * 1000
        return VerificationResult.from_dict(result)
    
    async def verify_batch(
        self,
        items: List[Dict[str, Any]]
    ) -> BatchResult:
        """Submit a batch of verification requests."""
        data = await self._request(
            "POST",
            "/verify/batch",
            json={"items": items}
        )
        return BatchResult.from_dict(data)
    
    async def get_batch_status(self, job_id: str) -> BatchResult:
        """Get status of a batch job."""
        data = await self._request("GET", f"/verify/batch/{job_id}")
        return BatchResult.from_dict(data)
