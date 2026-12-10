import json
from dataclasses import replace
from typing import Any, Dict, Optional, Union

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, StrictFloat, StrictInt
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session

from qwed_new.core.attestation import get_attestation_service
from qwed_new.core.attestation_formats import audience_of_organization
from qwed_new.core.audit_logger import SecurityError, get_audit_logger
from qwed_new.core.database import get_session
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticResult,
    DiagnosticStatus,
    enforce_trust_decision,
)
from qwed_new.core.rate_limiter import check_rate_limit
from qwed_new.core.reverification import UNNAMED_ENCODING, reverify
from qwed_new.core.security import redact_pii
from qwed_new.core.tenant_context import TenantContext, get_current_tenant
from qwed_new.core.verification_context import (
    VerificationContextValidationError,
    resolve_document_proof_ref,
    validate_document,
)
from qwed_new.core.verification_context_attestation import (
    attest_document,
    document_attestation_refusal,
)
from qwed_new.core.verification_context_bridge import (
    verification_context_from_diagnostic_result,
)


def _enforce_tenant_access(
    tenant: TenantContext = Depends(get_current_tenant),
) -> TenantContext:
    check_rate_limit(tenant.api_key)
    return tenant


router = APIRouter(
    prefix="/verification-context",
    tags=["VerificationContext"],
    dependencies=[Depends(_enforce_tenant_access)],
)


class DiagnosticVerificationContextRequest(BaseModel):
    query: str = Field(min_length=1)
    verifier: str = Field(min_length=1)
    diagnostic: Dict[str, Any]
    verifier_version: Optional[str] = None
    attestation_token: Optional[str] = None
    # The inputs the engine had besides the statement, as its /verify route
    # takes them: ``context`` for maths, ``language`` for code, ``schema_ddl``
    # and ``dialect`` for SQL. Used only to run the engine again (#733).
    engine_inputs: Optional[Dict[str, Any]] = None


class VerificationContextDocumentRequest(BaseModel):
    """``require_attestation``: the document must carry an attestation this
    server's key verifies and that signs it (spec v1.1, #319). Pass false
    to check the schema or ``proof_ref`` alone, as for a v1.0 document.
    ``at``: Unix seconds, not after now, to check the attestation at that
    time instead of now, for a document kept with a record (#578)."""

    document: Dict[str, Any]
    require_attestation: bool = True
    at: Optional[Union[StrictInt, StrictFloat]] = None


def _malformed_diagnostic_result() -> DiagnosticResult:
    return DiagnosticResult.blocked(
        agent_message="Diagnostic result is malformed",
        developer_fields={
            "constraint_id": "verification_context.malformed_diagnostic",
        },
    )


CALLER_SUPPLIED_DIAGNOSTIC = "verification_context.caller_supplied_diagnostic"
_CALLER_SUPPLIED_MESSAGE = (
    "Built from a diagnostic the caller supplied; QWED did not produce its "
    "message or fields"
)


def _diagnostic_result_from_payload(diagnostic: Any) -> DiagnosticResult:
    """The diagnostic the document is built from (#321).

    The caller wrote every field of ``diagnostic``. Only the status and
    ``proof_ref`` are kept as the result's own, because only they are checked:
    a VERIFIED result needs an attestation that binds them and the query.
    The caller's message and developer fields are recorded as given, under
    ``caller_supplied``, and decide nothing; in particular there is no
    ``is_valid``. A VERIFIED status stands only if the engine, run again,
    reproduces it, and the admission is DENY unless the attestation also
    signs ADMIT and the fresh result is admitted (see ``_reverified`` and
    ``core.reverification``).
    """
    if not isinstance(diagnostic, dict):
        return _malformed_diagnostic_result()
    developer_fields = diagnostic.get("developer_fields", {})
    if not isinstance(developer_fields, dict):
        return _malformed_diagnostic_result()
    try:
        supplied = DiagnosticResult.from_dict(diagnostic)
        return DiagnosticResult(
            status=supplied.status,
            agent_message=_CALLER_SUPPLIED_MESSAGE,
            developer_fields={
                "constraint_id": CALLER_SUPPLIED_DIAGNOSTIC,
                "caller_supplied": {
                    "agent_message": supplied.agent_message,
                    "developer_fields": supplied.developer_fields,
                },
            },
            proof_ref=supplied.proof_ref,
        )
    except (ValueError, TypeError, AttributeError):
        return _malformed_diagnostic_result()


# The engine, run again here, reproduced the attested verdict, its token
# signs ADMIT, and the fresh result is admitted: the document is admitted.
REVERIFIED_ADMIT = "verification_context.reverified_admit"
# The engine reproduced the attested verdict, and it is not admitted: a
# claim proved false, unsafe code, or a token that signs no ADMIT.
REVERIFIED = "verification_context.reverified"
# The engine was not run again or did not reproduce the verdict: the
# document is BLOCKED, and records what the token attests (#733).
ATTESTED_NOT_REVERIFIED = "verification_context.attested_not_reverified"
_NOT_REVERIFIED_MESSAGE = (
    "The attested verdict was not reproduced: the engine was not run again "
    "on this statement, or reached another result"
)
_ATTESTATION_VERIFICATION_FAILED = "attestation verification failed"
# The token names another organisation as its audience (#734): the document
# is BLOCKED, and no engine is run for it.
ATTESTED_FOR_ANOTHER_AUDIENCE = "verification_context.attested_for_another_audience"
_ANOTHER_AUDIENCE_MESSAGE = "The attestation was issued for another audience than this caller"


def _signed_verdict(token: str | None) -> tuple[str | None, str | None, Any, Any]:
    """The engine that signed this verdict (``qwed.result.engine``), the
    admission it signed for it (``qwed.admission``, #321): "ADMIT",
    "BLOCKED", or None where the token signs none; the audience the token
    names (``qwed.audience``, #734), None where it names none; and how its
    ``proof_hash`` was computed (``qwed.proof_encoding``, #578), or
    UNNAMED_ENCODING where it names none.

    Read only after ``enforce_trust_decision`` has checked the token against
    the result's status and ``proof_ref`` and the query, so both are the
    server's record of this verdict, not the caller's. A failure to read
    them again, an error or a token that no longer verifies (expired or
    revoked since), is an enforcement failure: it fails loudly, with a 500,
    not quietly as DENY (QWED_RULES.md section 6).
    """
    if not token:
        return None, None, None, UNNAMED_ENCODING
    try:
        is_valid, claims, _error = get_attestation_service().verify_attestation(token)
    # Any failure here is reported as a 500, not suppressed.
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=_ATTESTATION_VERIFICATION_FAILED) from None
    if not is_valid or not isinstance(claims, dict):
        raise HTTPException(status_code=500, detail=_ATTESTATION_VERIFICATION_FAILED)
    qwed = claims.get("qwed")
    if not isinstance(qwed, dict):
        return None, None, None, UNNAMED_ENCODING
    signed_result = qwed.get("result")
    engine = signed_result.get("engine") if isinstance(signed_result, dict) else None
    engine = engine if isinstance(engine, str) and engine else None
    admission = qwed.get("admission")
    signed = admission if admission in {decision.value for decision in AdmissionDecision} else None
    return engine, signed, qwed.get("audience"), qwed.get("proof_encoding", UNNAMED_ENCODING)


def _is_for_this_caller(audience: Any, tenant: TenantContext) -> bool:
    """Whether a token that names ``audience`` was issued for ``tenant``'s
    organisation. A token that names none (None) is anyone's, as every token
    was before #734. Anything else must be this organisation's audience,
    exactly: an audience that cannot be read is another one."""
    if audience is None:
        return True
    try:
        return audience == audience_of_organization(tenant.organization_id)
    except ValueError:
        return False


def _reverified(
    result: DiagnosticResult, payload: "DiagnosticVerificationContextRequest", tenant: TenantContext,
) -> tuple[DiagnosticResult, str, Optional[str]]:
    """A VERIFIED diagnostic whose token checked out, decided again (#733):
    the result the document is built from, and its verifier and version.

    The token is the record of a decision, not the check. The engine it
    names is run again on the statement:

    - It reproduces the verdict (VERIFIED, the same ``proof_ref``): the
      document is VERIFIED and names the engine as its verifier, not one the
      caller chose. It is admitted if the token signs ADMIT and the
      admission rule admits the fresh result.
    - It does not, or cannot be run again: the document is BLOCKED. QWED
      emits VERIFIED only for a ``proof_ref`` bound to the evidence that
      produced the verdict, and here nothing produced it.

    A token that names another organisation as its audience is not this
    caller's to restate (#734): the document is BLOCKED before any engine
    runs.
    """
    engine, signed_admission, audience, proof_encoding = _signed_verdict(payload.attestation_token)
    caller_supplied = result.developer_fields["caller_supplied"]
    if not _is_for_this_caller(audience, tenant):
        blocked = DiagnosticResult.blocked(
            agent_message=_ANOTHER_AUDIENCE_MESSAGE,
            developer_fields={
                "constraint_id": ATTESTED_FOR_ANOTHER_AUDIENCE,
                "attested_proof_ref": result.proof_ref,
                "caller_supplied": caller_supplied,
            },
        )
        return blocked, payload.verifier, payload.verifier_version
    signs_admit = signed_admission == AdmissionDecision.ADMIT.value
    reverification = reverify(engine, payload.query, payload.engine_inputs, result.proof_ref, proof_encoding)
    recorded: Dict[str, Any] = {"reverification": reverification.to_dict()}
    if signed_admission is not None:
        # As signed: a signed BLOCKED is not the same as no signed admission.
        recorded["attested_admission"] = signed_admission
    if not reverification.reproduced:
        blocked = DiagnosticResult.blocked(
            agent_message=_NOT_REVERIFIED_MESSAGE,
            developer_fields={
                "constraint_id": ATTESTED_NOT_REVERIFIED,
                **recorded,
                "attested_proof_ref": result.proof_ref,
                "caller_supplied": caller_supplied,
            },
        )
        return blocked, payload.verifier, payload.verifier_version
    admitted = signs_admit and reverification.admitted
    fields = {
        **result.developer_fields,
        "constraint_id": REVERIFIED_ADMIT if admitted else REVERIFIED,
        **recorded,
        "caller_supplied": {
            **caller_supplied,
            "verifier": payload.verifier,
            "verifier_version": payload.verifier_version,
        },
    }
    if admitted:
        fields["is_valid"] = True
    return replace(result, developer_fields=fields), reverification.engine, None


def _safe_commit_context_log(
    session: Optional[Session],
    tenant: TenantContext,
    query: str,
    result: Dict[str, Any],
    is_verified: bool,
    admission: Optional[str] = None,
) -> None:
    """``admission`` is the decision the route returned, or None when it
    decides none (#307): from-diagnostic decides "ADMIT" or "DENY", in the
    Verification Context spec's terms; validate and resolve decide none.

    ``result`` is stored as returned, as the /verify routes store theirs.
    From from-diagnostic it is the signed document, and a redacted copy
    would no longer match its attestation (#532). Only ``query`` is
    redacted."""
    if session is None:
        return
    # Appended to the organisation's signed audit chain (core.audit_logger),
    # not through the request session. Any failure, including an unset
    # QWED_AUDIT_SECRET_KEY, fails closed with a 500.
    try:
        get_audit_logger().log_verification(
            organization_id=tenant.organization_id,
            user_id=getattr(tenant, "user_id", None),
            query=redact_pii(query),
            result=json.dumps(result),
            is_verified=is_verified,
            domain="VERIFICATION_CONTEXT",
            admission=admission,
        )
    except (TypeError, ValueError, SQLAlchemyError, SecurityError):
        raise HTTPException(
            status_code=500,
            detail="audit persistence failed",
        ) from None


@router.post(
    "/from-diagnostic",
    responses={
        422: {"description": "Verification Context rejected"},
        500: {"description": "Audit persistence, or attestation verification or signing, failed"},
    },
)
def create_verification_context_from_diagnostic(
    payload: DiagnosticVerificationContextRequest,
    tenant: TenantContext = Depends(_enforce_tenant_access),
    session: Optional[Session] = Depends(get_session),
) -> Dict[str, Any]:
    """Build a Verification Context document from a caller-supplied diagnostic.

    The document records the diagnostic; it does not vouch for it. Its
    verdict is the diagnostic's status, which for VERIFIED must be backed by
    an attestation token binding the status, ``proof_ref`` and ``query``
    (BLOCKED otherwise). The caller's message and developer fields are kept
    under ``developer_fields.caller_supplied``, a blocked one's included, and
    decide nothing: nothing the caller wrote is taken as a server verdict
    (#321).

    A VERIFIED status that the token backs is then decided again (#733):
    the engine that signed it is run here on ``query`` with
    ``engine_inputs``. The token records the decision; it does not take the
    place of the check, so a signature alone, however it was obtained,
    vouches for nothing.

    - The engine reproduces the verdict (VERIFIED, the same ``proof_ref``):
      the document is VERIFIED and names the engine, and this server's
      version, as its verifier; the caller's ``verifier`` and
      ``verifier_version`` are kept under ``caller_supplied``. Its admission
      is ADMIT if the token also signs ADMIT (``qwed.admission``) and the
      admission rule admits the fresh result, and DENY otherwise.
    - It does not, or cannot be run again: the document is BLOCKED, and
      records what the token attests (``attested_proof_ref``,
      ``attested_admission``) and what came of the run (``reverification``).

    Maths, code and SQL can be run again; a verdict of any other engine (one
    reached through a model's translation, say) cannot.

    Every document returned is v1.1, signed by this server (#319): its
    ``attestation`` authenticates every other field as this server's, so
    a consumer can tell it from one built elsewhere with a ``proof_ref``
    that resolves. A failure to sign is a 500, not an unsigned document.
    """
    result = _diagnostic_result_from_payload(payload.diagnostic)
    verifier, verifier_version = payload.verifier, payload.verifier_version
    if result.status is DiagnosticStatus.VERIFIED:
        # The bridge enforces this too, but its BLOCKED replacement carries
        # the gate's fields only. Enforce here first so a blocked diagnostic
        # keeps the caller's record beside the reason it was blocked.
        enforced = enforce_trust_decision(
            result,
            attestation_token=payload.attestation_token,
            require_attestation=True,
            query=payload.query,
        )
        if enforced.status is not DiagnosticStatus.VERIFIED:
            result = replace(
                enforced,
                developer_fields={
                    **enforced.developer_fields,
                    "caller_supplied": result.developer_fields["caller_supplied"],
                },
            )
        else:
            result, verifier, verifier_version = _reverified(result, payload, tenant)
    try:
        document = verification_context_from_diagnostic_result(
            result,
            formal_statement=payload.query,
            verifier=verifier,
            verifier_version=verifier_version,
            attestation_token=payload.attestation_token,
        )
        document.validate()
        unsigned = document.to_dict()
    except VerificationContextValidationError:
        raise HTTPException(
            status_code=422,
            detail="verification context rejected",
        ) from None
    try:
        document_dict = attest_document(unsigned)
    except VerificationContextValidationError:
        # The schema takes what the canonical encoding refuses (a lone
        # surrogate in a string), and a document that is not VERIFIED is
        # first encoded here, to be signed. The caller's document is what
        # is wrong, as for a VERIFIED one (#517 review).
        raise HTTPException(
            status_code=422,
            detail="verification context rejected",
        ) from None
    except (RuntimeError, ValueError):
        # The document was valid, so a failure here is the server's own:
        # its key or settings (AttestationConfigError is a RuntimeError).
        raise HTTPException(status_code=500, detail="attestation signing failed") from None
    _safe_commit_context_log(
        session,
        tenant,
        payload.query,
        document_dict,
        document_dict["verdict"] == "VERIFIED"
        and document_dict["context"]["decision"]["admission"] == "ADMIT",
        admission=document_dict["context"]["decision"]["admission"],
    )
    return document_dict


def _attestation_refusal(payload: VerificationContextDocumentRequest) -> Optional[str]:
    """Why the document's attestation is refused, or None if it verifies or
    is not required (#319). A failure to check it, such as a signing key
    that cannot be loaded, is a 500, not a refusal or a pass."""
    if not payload.require_attestation:
        return None
    try:
        return document_attestation_refusal(payload.document, at=payload.at)
    except (RuntimeError, ValueError):
        raise HTTPException(status_code=500, detail=_ATTESTATION_VERIFICATION_FAILED) from None


@router.post(
    "/validate",
    responses={500: {"description": "Audit persistence or attestation verification failed"}},
)
def validate_verification_context(
    payload: VerificationContextDocumentRequest,
    tenant: TenantContext = Depends(_enforce_tenant_access),
    session: Optional[Session] = Depends(get_session),
) -> Dict[str, Any]:
    """Validate a document against its version's schema; by default, check
    its attestation first (see VerificationContextDocumentRequest)."""
    if (refusal := _attestation_refusal(payload)) is not None:
        response = {"valid": False, "error": refusal}
    else:
        try:
            validate_document(payload.document)
            response = {"valid": True}
        except VerificationContextValidationError:
            response = {"valid": False, "error": "validation_failed"}
    _safe_commit_context_log(
        session,
        tenant,
        "verification-context:validate",
        response,
        False,
    )
    return response


@router.post(
    "/resolve",
    responses={500: {"description": "Audit persistence or attestation verification failed"}},
)
def resolve_verification_context(
    payload: VerificationContextDocumentRequest,
    tenant: TenantContext = Depends(_enforce_tenant_access),
    session: Optional[Session] = Depends(get_session),
) -> Dict[str, Any]:
    """Resolve a document's ``proof_ref``; by default, check its attestation
    first. A ``proof_ref`` is a commitment anyone can compute; the
    attestation is what shows this server issued the document."""
    if (refusal := _attestation_refusal(payload)) is not None:
        response = {"resolved": False, "error": refusal}
    else:
        response = {"resolved": resolve_document_proof_ref(payload.document)}
    _safe_commit_context_log(
        session,
        tenant,
        "verification-context:resolve",
        response,
        False,
    )
    return response
