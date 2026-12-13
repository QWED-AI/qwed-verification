"""The DiagnosticResult a route builds from control-plane output (#494).

``/verify/logic`` and ``/verify/natural_language`` turn the control plane's
dict into a ``DiagnosticResult`` before they respond and log. ``/verify/batch``
used to return that dict as it was, so the same query got a different result
shape, and sometimes a different verdict, in a batch. Both now call these
helpers, so a batch item gets what its route returns.

Trust enforcement and admission stay with the caller, which applies them the
same way in both places.

``/verify/rag`` and ``/verify/process`` build theirs with ``guard_diagnostic``.
"""

import hashlib
from typing import Any

from qwed_new.core.attestation_formats import PROOF_ENCODING
from qwed_new.core.diagnostics import (
    EVALUATED_KEY,
    PROOF_ENCODING_KEY,
    PROOF_EVIDENCE_KEY,
    AdvisoryCheck,
    DiagnosticResult,
)
from qwed_new.core.failure_cause import CAUSES, diagnostic_for
from qwed_new.core.translation_record import RAW_LLM_OUTPUT_KEY

_PROVENANCE_KEYS = ("provider_used", "translation_model")


def raw_llm_output_of(result: Any) -> Any:
    """The audit record a control-plane result carries (#578), or None."""
    raw = result.get(RAW_LLM_OUTPUT_KEY) if isinstance(result, dict) else None
    return raw if isinstance(raw, str) else None


def guard_diagnostic(result: dict, *, route: str, passed: str, failed: str) -> DiagnosticResult:
    """The verdict of a route whose guard checks only what the request says (#320).

    ``/verify/rag`` compares the document labels on the chunks with a target
    label and a threshold, all sent in the same request, and the server holds
    no documents. ``/verify/process`` looks for keywords in the trace, and in
    milestones mode the request names the keywords too. Neither can establish
    that the retrieval or the reasoning is right, so the verdict is always
    UNVERIFIABLE, and the guard's own result is advisory only: it sits in
    ``advisory_checks``, so its ``verified`` key never reaches the response's
    top level. ``passed`` and ``failed`` are the messages for the guard's two
    outcomes.
    """
    guard_passed = result.get("verified") is True
    check = AdvisoryCheck(
        name=f"{route}_guard",
        constraint_id=f"api.{route}.guard",
        details=dict(result),
    )
    return DiagnosticResult.unverifiable(
        passed if guard_passed else failed,
        developer_fields={
            "constraint_id": f"api.{route}.{'advisory_only' if guard_passed else 'guard_failed'}",
            "advisory_checks": [check],
        },
    )


def _logic_scope(result: dict) -> dict:
    """What a logic verdict covers (#320).

    An LLM writes the constraints from the question, and the engine decides
    only those constraints: nothing checks that they mean what was asked. So
    the query semantics are never verified here, whatever the input says, and
    where the constraints are known the verdict names them as its scope, as
    the natural-language maths verdict does. The route admits the verdict
    through ``natural_language_admission``, which reads this.
    """
    scope: dict = {"query_semantics_verified": False}
    dsl_code = result.get("dsl_code")
    if isinstance(dsl_code, str) and dsl_code:
        scope.update({
            "query_interpretation_source": "llm_translation",
            "verification_scope": "translated_expression_only",
            "translated_expression": _typed_statement(dsl_code, result.get("declarations")),
        })
    return scope


def _typed_statement(dsl_code: str, declarations: Any) -> str:
    """The statement Z3 decided: the DSL, after a ``(VAR name Sort)`` for
    each declared variable.

    The DSL alone does not fix the sorts (an undeclared name is an Int):
    ``(AND (GT x 0) (LT x 1))`` is satisfiable for a Real ``x`` and not for
    an Int one, so a statement without the declarations would name a
    different claim from the one decided.
    """
    if not isinstance(declarations, dict):
        return dsl_code
    parts = [
        f"(VAR {name} {sort})"
        for name, sort in sorted(declarations.items())
        if isinstance(name, str) and isinstance(sort, str)
    ]
    return " ".join([*parts, dsl_code])


def _logic_evidence(result: dict) -> dict:
    evidence = {"model": str(result.get("model")), "dsl_code": result.get("dsl_code", "")}
    if isinstance(result.get("declarations"), dict) and result["declarations"]:
        evidence["declarations"] = result["declarations"]
    return evidence


def _logic_evaluated(result: dict) -> dict:
    """What the verifier decided and answered (#784): the control plane's
    own record of it where the result carries one, else the result's fields
    (a result that did not come through the sanitiser).

    The evidence and the signed statement are built from this, so neither
    depends on what making the response safe to display did to its text."""
    evaluated = result.get(EVALUATED_KEY)
    return evaluated if isinstance(evaluated, dict) else result


def _logic_statement(evaluated: dict) -> Any:
    """The statement Z3 decided, or None when no DSL is known."""
    dsl_code = evaluated.get("dsl_code")
    if not (isinstance(dsl_code, str) and dsl_code):
        return None
    return _typed_statement(dsl_code, evaluated.get("declarations"))


def logic_diagnostic(result: dict) -> DiagnosticResult:
    """``/verify/logic``'s mapping (#631). A claim is decided for every value
    of the variables:

    - VALID (the claim follows from the constraints) is VERIFIED. It carries
      no ``is_valid``: it proves the model's translation, not the question,
      as the natural-language maths verdict does (#630).
    - INVALID is proven false, with the counterexample as evidence.
    - VACUOUS (constraints that cannot hold together), SAT (constraints with
      no claim: one satisfying assignment proves nothing) and UNSAT are
      UNVERIFIABLE.
    - A request stopped for a named cause (#519: no provider, a failed
      translation, a refusal, a policy block) has that cause's verdict.
    - Anything else (an error) is BLOCKED.

    The verdict covers the translated constraints only (see ``_logic_scope``).
    The model's translation goes on the result for the audit row only, never
    into its fields (#578).
    """
    fields = {key: value for key, value in result.items() if key not in (RAW_LLM_OUTPUT_KEY, EVALUATED_KEY)}
    evaluated = _logic_evaluated(result)
    return (
        _logic_verdict(fields, evaluated)
        .with_audit_record(raw_llm_output_of(result))
        .with_evaluated_statement(_logic_statement(evaluated))
    )


def _logic_verdict(result: dict, evaluated: dict) -> DiagnosticResult:
    """``logic_diagnostic``'s verdict, for a result without the audit record.
    ``result`` is what the response shows; the evidence is ``evaluated``'s."""
    fields = {**result, **_logic_scope(result)}
    status = result.get("status", "ERROR")
    cause = result.get("constraint_id")
    if status in ("ERROR", "BLOCKED") and cause in CAUSES:
        # Stopped before the solver for a named cause (#519): no provider or
        # a failed translation is UNVERIFIABLE, a refusal or a policy block
        # BLOCKED, as on every route.
        return diagnostic_for(cause, result.get("error"), developer_fields=fields)
    if status == "VALID":
        return DiagnosticResult.verified(
            "The claim follows from the logic constraints",
            developer_fields=fields,
            evidence=_logic_evidence(evaluated),
        )
    if status == "INVALID":
        return DiagnosticResult.disproven(
            "The claim does not follow from the logic constraints: the model is a counterexample",
            developer_fields=fields,
            evidence=_logic_evidence(evaluated),
        )
    if status == "VACUOUS":
        return DiagnosticResult.unverifiable(
            "The logic constraints contradict each other, so the claim follows only vacuously",
            developer_fields=fields,
        )
    if status == "SAT":
        return DiagnosticResult.unverifiable(
            "Logic constraints are satisfiable, but no claim was proven",
            developer_fields={**fields, "constraint_id": "logic.satisfiable_not_proven"},
        )
    if status == "UNSAT":
        return DiagnosticResult.unverifiable(
            "Logic constraints are unsatisfiable",
            developer_fields=fields,
        )
    return DiagnosticResult.blocked(
        result.get("error", "Logic verification failed"),
        developer_fields=fields,
    )


def natural_language_diagnostic(result: Any) -> DiagnosticResult:
    """The verdict for a control-plane result.

    The control plane attaches the DiagnosticResult it enforced (signed and
    attested for decided verdicts, #437), and the one for a request it stopped
    (a refusal, a policy block, no provider, a failed translation: #519), so
    it is used as produced. Results without one (non-math queries) fall back
    to the fail-closed legacy mapping, which can never yield VERIFIED. A
    non-math result was still decided by a translation, so it names the
    provider and model, as a decided one does (#585). The model's translation
    goes on the result for the audit row only (#578).
    """
    dr = _natural_language_verdict(result)
    fields = dr.developer_fields
    if isinstance(result, dict) and "diagnostic" not in result:
        fields = {**fields, **{key: result[key] for key in _PROVENANCE_KEYS if key in result}}
    # The expression the engine was given (#784); the diagnostic's own copy
    # went through the sanitiser.
    evaluated = result.get(EVALUATED_KEY) if isinstance(result, dict) else None
    return dr.with_audit_record(raw_llm_output_of(result), developer_fields=fields).with_evaluated_statement(
        evaluated if isinstance(evaluated, str) and evaluated else None
    )


def _with_proof_encoding(dr: DiagnosticResult, result: dict) -> DiagnosticResult:
    """``dr`` with how the control plane computed its proof_ref (#578):
    ``from_dict`` reads neither, so the token signed for it would name no
    encoding and its audit row would store no evidence.

    Only on a result with a proof_ref. The encoding only if it is the one
    QWED writes; the evidence only if its SHA-256 is the proof_ref."""
    if dr.proof_ref is None:
        return dr
    encoding = PROOF_ENCODING if result.get(PROOF_ENCODING_KEY) == PROOF_ENCODING else None
    evidence = result.get(PROOF_EVIDENCE_KEY)
    if not (isinstance(evidence, str) and _hashes_to(evidence, dr.proof_ref)):
        evidence = None
    if encoding is None and evidence is None:
        return dr
    return dr.with_proof_origin(encoding, dr.legacy_source, evidence)


def _hashes_to(text: str, proof_ref: str) -> bool:
    try:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return False
    return proof_ref == f"sha256:{digest}"


def _natural_language_verdict(result: Any) -> DiagnosticResult:
    """``natural_language_diagnostic``'s verdict, before provenance."""
    if isinstance(result, dict) and "diagnostic" in result:
        try:
            dr = DiagnosticResult.from_dict(result["diagnostic"])
        except (TypeError, ValueError, KeyError, AttributeError):
            return DiagnosticResult.blocked(
                "Verification blocked — control plane returned a malformed diagnostic",
                {"constraint_id": "api.natural_language.malformed_diagnostic"},
            )
        return _with_proof_encoding(dr, result)
    verification_result = result.get("verification", {}) if isinstance(result, dict) else {}
    try:
        return DiagnosticResult.from_legacy_dict(verification_result, engine="math")
    except ValueError:
        return DiagnosticResult.unverifiable(
            "Verification result unavailable — legacy engine did not retain proof artifacts",
            {"constraint_id": "api.natural_language.legacy_conversion_failed", "legacy_status": verification_result.get("status")},
        )
