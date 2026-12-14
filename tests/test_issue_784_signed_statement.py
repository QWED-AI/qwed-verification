"""#784: a verdict token signs the statement its engine evaluated.

``qwed.query_hash`` is the SHA-256 of what the verdict is about. Two paths
could sign other text:

- The control plane makes a response safe to display (it strips markup and
  HTML-escapes every string), and the natural-language and logic routes
  built the signed statement, and logic its evidence, from that copy. No
  signed token was found with a changed statement: the maths engine and the
  maths whitelist both refuse an expression the sanitiser would change, and
  the logic DSL refuses symbolic operators. But the property rested on those
  refusals. The statement and the evidence now come from what the engine was
  given, whatever the sanitiser does to the response.
- A batch maths item was evaluated without the whitespace around it and
  signed with it.

The tests of the first path put text the sanitiser changes through a
verified verdict by standing in for the engine, since the real one refuses it.
"""

import hashlib
import html
import json
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from qwed_new.api import main as api_main
from qwed_new.core import math_worker
from qwed_new.core.attestation import get_attestation_service
from qwed_new.core.control_plane import natural_language_admission
from qwed_new.core.diagnostics import EVALUATED_KEY, DiagnosticResult
from qwed_new.core.models import VerificationLog
from qwed_new.core.route_diagnostics import logic_diagnostic, natural_language_diagnostic
from qwed_new.core.schemas import MathVerificationTask
from qwed_new.core.tenant_context import TenantContext
from qwed_new.core.trust import _attested_statement, attest_and_enforce

ORG_ID = 1


def _sha256(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _query_hash(token):
    is_valid, claims, error = get_attestation_service().verify_attestation(token)
    assert is_valid, error
    return claims["qwed"]["query_hash"]


def _rows(engine):
    with Session(engine) as session:
        return session.exec(select(VerificationLog).order_by(VerificationLog.id)).all()


@pytest.fixture
def client(isolated_audit_chain):
    tenant = TenantContext(organization_id=ORG_ID, organization_name="Org", tier="free", api_key="k")

    def _mock_session():
        return MagicMock()

    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: tenant
    api_main.app.dependency_overrides[api_main.get_session] = _mock_session
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Natural-language maths
# ---------------------------------------------------------------------------

# Translations the sanitiser changes: each of & < > " ' is escaped, and
# markup it knows is removed.
CHANGED_BY_THE_SANITISER = [
    "7 & 3",
    "1 < 2",
    "3 > 2",
    'len("ab")',
    "len('ab')",
    "3 > 2 & 1 < 2",
    "(3 > 2) & ('a' < \"b\")",
    "2 + 2 &amp; 1",
    "2 + javascript:2",
    "2 + <iframe src=x>2",
    "<script>x</script>2 + 2",
    "2 + onclick=2",
]
UNCHANGED_BY_THE_SANITISER = ["0.15 * 200", "2**3", "2  +  2", "2 +\t2", "sqrt(16) - 4", "\u03c0 - \u03c0"]


def _translating_to(monkeypatch, expression):
    """Both control planes translate every question to ``expression``, and
    the maths engine answers that it holds. The sanitiser is the real one,
    but for the maths whitelist, which refuses these characters."""

    async def holds(engine, args, **kwargs):
        assert args[0] == expression, "the engine is given the translation as it is"
        return {
            "status": "VERIFIED", "is_correct": True, "calculated_value": 1.0, "claimed_value": 1.0,
            "diff": 0.0, "precision_mode": "exact",
        }

    monkeypatch.setattr(math_worker, "run_math_async", holds)
    for plane in (api_main.control_plane, api_main.batch_service.control_plane):
        monkeypatch.setattr(plane.security_gateway, "detect_advanced_injection", lambda _query: (True, ""))
        monkeypatch.setattr(plane.policy, "check_policy", lambda _query, organization_id=None: (True, ""))
        monkeypatch.setattr(plane.router, "route", lambda _query, preferred_provider=None: "openai_compat")
        monkeypatch.setattr(plane.output_sanitizer, "_sanitize_math_expression", lambda text: text)
        monkeypatch.setattr(
            plane.translator, "translate",
            lambda query, provider=None: MathVerificationTask(
                expression=expression, claimed_answer=1.0, reasoning="as asked", confidence=0.99,
            ),
        )


def _natural_language(client, how):
    if how == "route":
        response = client.post("/verify/natural_language", json={"query": "Is it so?"})
        assert response.status_code == 200, response.text
        return response.json()
    response = client.post("/verify/batch", json={"items": [{"query": "Is it so?", "type": "natural_language"}]})
    assert response.status_code == 200, response.text
    (item,) = response.json()["items"]
    assert item["status"] == "completed", item
    return item["result"]


@pytest.mark.parametrize("how", ["route", "batch"])
@pytest.mark.parametrize("expression", CHANGED_BY_THE_SANITISER + UNCHANGED_BY_THE_SANITISER)
def test_a_translated_verdict_signs_the_expression_the_engine_was_given(
    client, isolated_audit_chain, monkeypatch, how, expression,
):
    _translating_to(monkeypatch, expression)

    answer = _natural_language(client, how)

    assert answer["status"] == "VERIFIED"
    assert answer["admission"] == "BLOCKED", "a translation is never admitted for the question"
    assert _query_hash(answer["attestation"]) == _sha256(expression)
    # The evidence the proof_ref commits to, as the audit row stores it,
    # holds the same text.
    (row,) = _rows(isolated_audit_chain)
    assert json.loads(row.proof_evidence)["expression"] == expression
    assert _sha256(row.proof_evidence) == answer["proof_ref"]


@pytest.mark.parametrize("expression", CHANGED_BY_THE_SANITISER)
def test_what_the_response_shows_is_still_made_safe(client, monkeypatch, expression):
    _translating_to(monkeypatch, expression)

    answer = _natural_language(client, "route")

    shown = answer["developer_fields"]["translated_expression"]
    assert shown != expression
    assert not any(character in shown for character in "<>\"'")
    assert expression not in json.dumps(answer)
    assert _query_hash(answer["attestation"]) != _sha256(shown), "the token is not about the display copy"


@pytest.mark.parametrize("expression", ["3 > 2", "7 & 3", 'len("ab")'])
def test_the_evaluated_text_is_in_no_response(client, monkeypatch, expression):
    _translating_to(monkeypatch, expression)

    for how in ("route", "batch"):
        answer = _natural_language(client, how)
        assert EVALUATED_KEY not in answer
        assert EVALUATED_KEY not in answer["developer_fields"]
        assert "evaluated_statement" not in json.dumps(answer)


def test_the_real_engine_and_whitelist_still_refuse_what_the_sanitiser_changes(client, monkeypatch):
    # Nothing here stands in for the engine or the whitelist: the paths that
    # kept a changed statement from being signed are as they were.
    for plane in (api_main.control_plane,):
        monkeypatch.setattr(plane.security_gateway, "detect_advanced_injection", lambda _query: (True, ""))
        monkeypatch.setattr(plane.policy, "check_policy", lambda _query, organization_id=None: (True, ""))
        monkeypatch.setattr(plane.router, "route", lambda _query, preferred_provider=None: "openai_compat")
    for expression in ("3 > 2", "7 & 3", "len('ab')", "2 + javascript:2"):
        monkeypatch.setattr(
            api_main.control_plane.translator, "translate",
            lambda query, provider=None, expression=expression: MathVerificationTask(
                expression=expression, claimed_answer=1.0, reasoning="as asked", confidence=0.99,
            ),
        )
        answer = _natural_language(client, "route")
        assert answer["status"] == "BLOCKED"
        assert "attestation" not in answer


# ---------------------------------------------------------------------------
# The statement a result is signed for
# ---------------------------------------------------------------------------

def _translated(shown, evaluated=None, scope="translated_expression_only"):
    result = DiagnosticResult.verified(
        "holds",
        developer_fields={"verification_scope": scope, "translated_expression": shown, "query_semantics_verified": False},
        evidence={"expression": evaluated if isinstance(evaluated, str) and evaluated else shown},
    )
    return result.with_evaluated_statement(evaluated)


def test_the_evaluated_statement_is_signed_before_the_one_shown():
    assert _attested_statement(_translated("3 &gt; 2", "3 > 2"), "the question") == "3 > 2"


@pytest.mark.parametrize("evaluated", [None, "", 7, ["3 > 2"], {"dsl_code": "x"}, b"3 > 2"])
def test_a_result_that_names_no_evaluated_statement_signs_the_one_it_shows(evaluated):
    assert _attested_statement(_translated("0.15 * 200", evaluated), "the question") == "0.15 * 200"


@pytest.mark.parametrize("scope", [None, "", "query", "TRANSLATED_EXPRESSION_ONLY", "translated_expression_only "])
def test_a_verdict_that_is_not_about_a_translation_signs_the_query(scope):
    assert _attested_statement(_translated("3 &gt; 2", "3 > 2", scope=scope), "the question") == "the question"


def test_the_evaluated_statement_is_kept_through_every_copy_and_is_in_no_dict():
    result = _translated("3 &gt; 2", "3 > 2")
    copies = [
        result.with_audit_record("{}"),
        result.with_proof_origin(result.proof_encoding, result.legacy_source),
        attest_and_enforce(result, engine="natural_language", query="q", organization_id=ORG_ID,
                           admission=natural_language_admission),
    ]
    assert [copy.evaluated_statement for copy in copies] == ["3 > 2"] * 3
    assert "3 > 2" not in json.dumps(copies[2].to_dict())
    assert "evaluated_statement" not in copies[2].to_dict()
    assert "3 > 2" not in repr(copies[2])


@pytest.mark.parametrize("evaluated", [None, 7, ["x"], {"dsl_code": "(GT x 1)"}, ""])
def test_a_control_plane_result_with_no_usable_expression_names_none(evaluated):
    shown = _translated("0.15 * 200").to_dict()
    result = natural_language_diagnostic({"diagnostic": shown, EVALUATED_KEY: evaluated})
    assert result.evaluated_statement is None
    assert _attested_statement(result, "the question") == "0.15 * 200"


# ---------------------------------------------------------------------------
# Logic
# ---------------------------------------------------------------------------

def _logic_result(shown_dsl, evaluated_dsl, status="VALID", model=None, declarations=None):
    """A control-plane logic result whose response copy differs from what
    Z3 decided, as it would if the sanitiser changed it."""
    result = {"status": status, "model": model, "dsl_code": shown_dsl, "error": None, "provider_used": "mock"}
    if declarations:
        result["declarations"] = declarations
    if evaluated_dsl is not None:
        result[EVALUATED_KEY] = {"dsl_code": evaluated_dsl, "model": model, "declarations": declarations}
    return result


@pytest.mark.parametrize("status", ["VALID", "INVALID"])
def test_logic_evidence_and_statement_are_the_verifiers_not_the_response_copy(status):
    evaluated = '(IMPLIES (> x 3) (EQ name "a<b"))'
    shown = html.escape(evaluated)
    model = {"x": "4"} if status == "INVALID" else None

    result = logic_diagnostic(_logic_result(shown, evaluated, status, model, {"x": "Int"}))

    statement = f"(VAR x Int) {evaluated}"
    assert json.loads(result.proof_evidence) == {
        "declarations": {"x": "Int"}, "dsl_code": evaluated, "model": str(model),
    }
    assert result.evaluated_statement == statement
    assert result.developer_fields["translated_expression"] == f"(VAR x Int) {shown}"
    assert result.developer_fields["dsl_code"] == shown
    assert EVALUATED_KEY not in result.developer_fields

    signed = attest_and_enforce(result, engine="logic", query="q", organization_id=ORG_ID,
                                admission=natural_language_admission)
    assert _query_hash(signed.attestation) == _sha256(statement)


def test_a_logic_result_without_the_verifiers_record_is_read_as_before():
    dsl = "(IMPLIES (GT x 3) (GT x 2))"
    result = logic_diagnostic(_logic_result(dsl, None, declarations={"x": "Int"}))

    assert json.loads(result.proof_evidence) == {"declarations": {"x": "Int"}, "dsl_code": dsl, "model": "None"}
    assert result.evaluated_statement == f"(VAR x Int) {dsl}"


@pytest.mark.parametrize("evaluated", [None, "text", 7, ["x"]])
def test_a_record_that_is_not_an_object_is_not_read(evaluated):
    dsl = "(IMPLIES (GT x 3) (GT x 2))"
    result = logic_diagnostic({**_logic_result(dsl, None), EVALUATED_KEY: evaluated})

    assert json.loads(result.proof_evidence)["dsl_code"] == dsl
    assert EVALUATED_KEY not in result.developer_fields


LOGIC_CASES = [
    # (DSL, variables, claim, verdict's is_valid)
    ("(GT x 3)", None, "(GT x 2)", None),
    ("(GT x 3)", None, "(GT x 5)", False),
    ("(GT x 3)", [{"name": "x", "type": "Real"}], "(GT x 3.5)", False),
    ("(AND (GT x 0) (LT x 10))", [{"name": "x", "type": "Int"}], "(GT x 5)", False),
]


def _logic_translating_to(dsl, variables, claim):
    translated = (dsl, variables, "mock", None, claim, None, None)
    return (
        patch.object(api_main.control_plane.logic_verifier, "translate_to_dsl", return_value=translated),
        patch.object(api_main.batch_service.control_plane.logic_verifier, "translate_to_dsl", return_value=translated),
    )


@pytest.mark.parametrize("dsl, variables, claim, is_valid", LOGIC_CASES)
def test_a_real_logic_verdict_signs_the_statement_in_its_evidence(
    client, isolated_audit_chain, dsl, variables, claim, is_valid,
):
    route_patch, batch_patch = _logic_translating_to(dsl, variables, claim)
    with route_patch, batch_patch:
        route = client.post("/verify/logic", json={"query": "q"}).json()
        batch = client.post("/verify/batch", json={"items": [{"query": "q", "type": "logic"}]}).json()["items"][0]["result"]

    rows = _rows(isolated_audit_chain)
    assert len(rows) == 2
    for answer, row in zip((route, batch), rows):
        assert answer["status"] == "VERIFIED"
        assert answer["developer_fields"].get("is_valid") is is_valid
        evidence = json.loads(row.proof_evidence)
        declared = " ".join(f"(VAR {name} {sort})" for name, sort in sorted(evidence["declarations"].items()))
        statement = f"{declared} {evidence['dsl_code']}"
        assert _query_hash(answer["attestation"]) == _sha256(statement)
        # Nothing here is changed by the sanitiser, so what is shown is the same.
        assert answer["developer_fields"]["translated_expression"] == statement
    # The same question gets one proof_ref on the route and in a batch.
    assert route["proof_ref"] == batch["proof_ref"]


# ---------------------------------------------------------------------------
# Batch maths
# ---------------------------------------------------------------------------

IDENTITY = "2 + 2 = 4"
AROUND = [
    ("", ""), (" ", ""), ("", " "), ("  ", "  "), ("\t", "\n"), ("\r\n", "\r\n"), ("\u00a0", ""), ("", "\u2003"),
    ("\x0b\x0c", ""), ("\u3000", "\u3000"),
]


def _batch_math(client, query):
    response = client.post("/verify/batch", json={"items": [{"query": query, "type": "math"}]})
    assert response.status_code == 200, response.text
    (item,) = response.json()["items"]
    assert item["status"] == "completed", item
    return item["result"]


@pytest.mark.parametrize("before, after", AROUND)
def test_a_batch_maths_item_signs_the_text_it_evaluates(client, before, after):
    direct = client.post("/verify/math", json={"expression": IDENTITY}).json()

    item = _batch_math(client, before + IDENTITY + after)

    assert (item["status"], item["admission"]) == ("VERIFIED", "ADMIT")
    assert _query_hash(item["attestation"]) == _sha256(IDENTITY)
    assert item["developer_fields"]["query"] == IDENTITY
    # The verdict /verify/math gives the same text, and the same commitment.
    assert item["proof_ref"] == direct["proof_ref"]
    assert _query_hash(direct["attestation"]) == _sha256(IDENTITY)


@pytest.mark.parametrize("inside", ["2 +  2 = 4", "2 +\t2 = 4", "2+2=4"])
def test_only_the_whitespace_around_a_batch_item_is_dropped(client, inside):
    item = _batch_math(client, f"  {inside}  ")

    assert item["status"] == "VERIFIED"
    assert _query_hash(item["attestation"]) == _sha256(inside)
    assert item["developer_fields"]["query"] == inside


def test_a_zero_width_space_is_not_whitespace_around_a_batch_item(client):
    # str.strip() leaves it, so the engine is given it, and refuses it.
    item = _batch_math(client, f" {IDENTITY}\u200b ")

    assert item["status"] == "BLOCKED"
    assert item["developer_fields"]["query"] == f"{IDENTITY}\u200b"
    assert "attestation" not in item


def test_the_direct_route_signs_the_expression_as_it_was_given(client):
    # /verify/math gives the engine the expression as it is, so that is the
    # statement, whitespace included.
    given = "  2 + 2 = 4 "
    direct = client.post("/verify/math", json={"expression": given}).json()

    assert direct["status"] == "VERIFIED"
    assert _query_hash(direct["attestation"]) == _sha256(given)


def test_a_false_batch_identity_is_signed_for_the_text_evaluated_too(client):
    item = _batch_math(client, "  2 + 2 = 5\n")

    assert (item["status"], item["admission"]) == ("VERIFIED", "BLOCKED")
    assert _query_hash(item["attestation"]) == _sha256("2 + 2 = 5")


def _restated(client, query, answer):
    response = client.post("/verification-context/from-diagnostic", json={
        "query": query,
        "verifier": "QWED",
        "diagnostic": {"status": answer["status"], "agent_message": "m", "proof_ref": answer["proof_ref"]},
        "attestation_token": answer["attestation"],
    })
    assert response.status_code == 200, response.text
    document = response.json()
    return document["verdict"], document["context"]["decision"]["admission"]


def test_a_batch_maths_token_is_restated_for_the_text_it_signs(client):
    written = "  2 + 2 = 4\n"
    item = _batch_math(client, written)

    # The statement is in the item's answer, for the caller to restate.
    assert item["developer_fields"]["query"] == IDENTITY
    assert _restated(client, IDENTITY, item) == ("VERIFIED", "ADMIT")
    assert _restated(client, written, item) == ("BLOCKED", "DENY")
