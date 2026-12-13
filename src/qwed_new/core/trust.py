"""Mandatory attestation for VERIFIED results (#320).

A VERIFIED result is a protocol guarantee (QWED_RULES.md section 14): a
consumer applying the admission rule admits it. The control plane's maths path
signs every VERIFIED result and enforces the attestation as mandatory; the
other verify routes used an advisory wrapper, so a VERIFIED result left the
server with no attestation ever issued or checked.

``attest_and_enforce`` gives every route the control plane's treatment: sign
the VERIFIED result, then enforce the attestation as mandatory. A result
that is not VERIFIED (UNVERIFIABLE or BLOCKED) is already fail closed and
passes through unchanged. If signing fails, the result is BLOCKED.

A VERIFIED result that passes carries its token (``attestation``), so the
response delivers it and a consumer can check it against the server's JWKS
(#319). On a route that decides an admission, the token signs that decision
too (``qwed.admission``, #321), so a consumer can check the server's ADMIT or
BLOCKED as well as its verdict.
"""

import logging
import math
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from qwed_new.core.attestation import AttestationStatus, create_verification_attestation
from qwed_new.core.attestation_formats import audience_of_organization
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticResult,
    DiagnosticStatus,
    claim_verified,
    enforce_trust_decision,
)

# How a route decides its admission from the verdict: admission_decision, or
# natural_language_admission for a verdict reached through a translation.
AdmissionRule = Callable[[DiagnosticResult], AdmissionDecision]

# Engines whose verdict is reached on a model's translation of the question.
# Nothing checks that the translation means what was asked, so a verdict from
# one of them that does not say so is read as unchecked (#630).
_TRANSLATION_ENGINES = frozenset({"natural_language", "logic", "consensus"})

logger = logging.getLogger(__name__)


def _attested_statement(dr: DiagnosticResult, query: str) -> str:
    """What the verdict is about, for the attestation's query binding.

    A natural-language or logic verdict covers the expression or constraints
    the LLM translated the question into, not the question (the control plane
    and ``logic_diagnostic`` mark it with ``verification_scope``), so its
    attestation binds that translation, as the control plane's own attestation
    does. Any other verdict binds the query.

    The translation is bound as the engine was given it (#784):
    ``evaluated_statement`` where the result names one. Its
    ``translated_expression`` field is what a response shows, which the
    control plane makes safe to display, and is read only for a result that
    names no evaluated statement (one built without the control plane).
    """
    fields = dr.developer_fields
    if fields.get("verification_scope") != "translated_expression_only":
        return query
    for statement in (dr.evaluated_statement, fields.get("translated_expression")):
        if isinstance(statement, str) and statement:
            return statement
    return query


def _confidence(dr: DiagnosticResult) -> float:
    """The engine's own confidence where it reports one in [0, 1] (consensus
    does), otherwise 1.0, as for a deterministic proof."""
    value = dr.developer_fields.get("confidence")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0.0 <= value <= 1.0:
        return float(value)
    return 1.0


def _blocked_unsigned(
    dr: DiagnosticResult, *, engine: str, message: str, constraint_id: str, **reason: Any,
) -> DiagnosticResult:
    """The block for a VERIFIED result that gets no token. Enforcement
    blocks it; what the engine concluded is kept beside the block, whole,
    so the audit row records the verdict that was not admitted and the
    reason it was not, separately."""
    return DiagnosticResult.blocked(
        message,
        developer_fields={
            "constraint_id": constraint_id,
            **reason,
            "engine": engine,
            "verdict_status": dr.status.value,
            "verdict_proof_ref": dr.proof_ref,
            "verdict_agent_message": dr.agent_message,
            "verdict_developer_fields": dr.developer_fields,
        },
    )


def attest_and_enforce(
    dr: DiagnosticResult,
    *,
    engine: str,
    query: str,
    admission: AdmissionRule | None = None,
    organization_id: int | None = None,
) -> DiagnosticResult:
    """Sign a VERIFIED result and enforce its attestation as mandatory.

    ``organization_id`` is the organisation whose request this answers: the
    token names it as its audience (``qwed.audience``, #734). An ID that
    cannot be named gives no token, and so a BLOCKED result
    (``api.attestation.audience_unnameable``) that keeps the verdict.

    The attestation binds the result's status and ``proof_ref`` and what the
    verdict is about (``qwed.query_hash``, see ``_attested_statement``);
    ``enforce_trust_decision`` then checks the token's signature and that its
    claims match, and blocks the result otherwise. ``engine`` names the engine
    that produced the verdict, recorded in the token.

    ``admission`` is the rule the route decides its admission with. When
    given, the token also signs ``admission(dr)`` (``qwed.admission``,
    #321): the route returns the same rule applied to the returned result,
    which is ``dr`` itself whenever a token is attached, so the two agree.

    A VERIFIED result from a translation engine that does not record
    ``query_semantics_verified`` gets it as false before anything reads it,
    so a route that forgets its scope is neither verified nor admitted (#630).
    """
    statement = _attested_statement(dr, query)
    if dr.status is not DiagnosticStatus.VERIFIED:
        return enforce_trust_decision(dr, require_attestation=True, query=statement)

    if engine in _TRANSLATION_ENGINES and "query_semantics_verified" not in dr.developer_fields:
        dr = replace(dr, developer_fields={**dr.developer_fields, "query_semantics_verified": False})

    decision = admission(dr).value if admission is not None else None

    # Who the token is for (#734). An organisation that cannot be named gets
    # no token: the result is blocked, never signed for nobody in particular.
    try:
        audience = None if organization_id is None else audience_of_organization(organization_id)
    except ValueError:
        logger.warning("trust_boundary.audience_unnameable engine=%s", engine)
        return _blocked_unsigned(
            dr,
            engine=engine,
            message="Attestation unavailable — the caller's organisation cannot be named as its audience",
            constraint_id="api.attestation.audience_unnameable",
        )

    attestation = create_verification_attestation(
        status=dr.status.value,
        # The "verified" claim is claim_verified (#577): is_valid must be
        # true. Code proven unsafe is VERIFIED but not valid, a result with
        # no is_valid says nothing about its claim, and a natural-language
        # verdict proves the model's translation, not the question.
        verified=claim_verified(dr),
        engine=engine,
        query=statement,
        confidence=_confidence(dr),
        # The proof_ref is already the hash of the evidence: bind it as is,
        # with how it was computed (#578).
        proof_hash=dr.proof_ref,
        proof_encoding=dr.proof_encoding,
        admission=decision,
        audience=audience,
    )
    if attestation.status is not AttestationStatus.ISSUED:
        logger.warning(
            "trust_boundary.attestation_failed engine=%s status=%s",
            engine,
            attestation.status.value,
        )
        # Fail closed, but keep what the engine concluded beside the block,
        # as enforce_trust_decision does for a missing token, so the audit
        # row records the verdict that was not admitted.
        return _blocked_unsigned(
            dr,
            engine=engine,
            message="Attestation unavailable — cannot sign VERIFIED result",
            constraint_id="api.attestation.signing_error",
            attestation_error=attestation.error_code,
        )
    enforced = enforce_trust_decision(
        dr,
        require_attestation=True,
        attestation_token=attestation.token,
        query=statement,
        admission=decision,
    )
    if enforced.status is not DiagnosticStatus.VERIFIED:
        return enforced
    # Delivered with the result, so a consumer can check the verdict against
    # the server's JWKS (#319). Only a token that has just passed the checks
    # above is attached.
    return enforced.with_attestation(attestation.token)
