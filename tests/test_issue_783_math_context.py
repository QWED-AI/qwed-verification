"""#783: a maths context is applied or refused, never ignored.

``/verify/math`` read one key of ``context`` on one path and dropped every
other without a word. ``sqrt(x**2) = x`` with ``{"assume": "x > 0"}`` came
back disproven, with the same proof_ref as without it: true for
unrestricted ``x``, and not the problem the caller asked.

No context is applied to an identity, so any key there is refused. An
expression without ``=`` applies ``{"domain": "real"}`` and nothing else.
The route answers 400, a batch item fails, from-diagnostic does not run the
engine, and the engine called directly answers BLOCKED.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings, strategies as st

from qwed_new.api import main as api_main
from qwed_new.core import math_worker
from qwed_new.core.math_context import (
    CONSTRAINT_UNSUPPORTED_CONTEXT,
    UnsupportedMathContext,
    applied_math_context,
    math_context_refusal,
)
from qwed_new.core.reverification import INPUTS_INVALID, REPRODUCED, reverify
from qwed_new.core.tenant_context import TenantContext

IDENTITY = "sqrt(x**2) = x"
TRUE_IDENTITY = "x**2 - 1 = (x - 1)*(x + 1)"
NOT_REAL = "sqrt(-1)"
REAL = "sqrt(4)"
CYRILLIC_O = "\u043e"

# A context no path applies: (name, context).
NEVER_APPLIED = {
    "an assumption": {"assume": "x > 0"},
    "assumptions": {"assumptions": ["x > 0"]},
    "a tolerance": {"tolerance": 0.5},
    "a variable's domain": {"x": "positive"},
    "variables": {"variables": {"x": 2}},
    "the complex domain": {"domain": "complex"},
    "the domain in another case": {"domain": "Real"},
    "the domain in upper case": {"domain": "REAL"},
    "the domain with a space after": {"domain": "real "},
    "the domain with a space before": {"domain": " real"},
    "the domain with a no-break space": {"domain": "real\u00a0"},
    "the domain with a zero-width space": {"domain": "re\u200bal"},
    "the domain in fullwidth": {"domain": "\uff52\uff45\uff41\uff4c"},
    "the domain as its plural": {"domain": "reals"},
    "the domain as a symbol": {"domain": "R"},
    "the domain as a list": {"domain": ["real"]},
    "the domain as an object": {"domain": {"name": "real"}},
    "the domain as true": {"domain": True},
    "the domain as a number": {"domain": 1},
    "the domain as null": {"domain": None},
    "the domain as nothing": {"domain": ""},
    "the key in another case": {"Domain": "real"},
    "the key in upper case": {"DOMAIN": "real"},
    "the key with a space after": {"domain ": "real"},
    "the key with a space before": {" domain": "real"},
    "the key with a Cyrillic o": {"d" + CYRILLIC_O + "main": "real"},
    "the key as its plural": {"domains": "real"},
    "the key with a hyphen": {"do-main": "real"},
    "an empty key": {"": "real"},
    "the domain and an assumption": {"domain": "real", "assume": "x > 0"},
    "the domain and a tolerance": {"domain": "real", "tolerance": 0.5},
    "a key of markup": {"<script>alert(1)</script>": 1},
    "a very long key": {"k" * 5000: 1},
}
# A context that is not an object at all.
NOT_AN_OBJECT = {
    "a list": [],
    "a list of pairs": [["domain", "real"]],
    "text": "domain=real",
    "empty text": "",
    "a number": 0,
    "true": True,
    "false": False,
}
NEVER = [pytest.param(context, id=name) for name, context in NEVER_APPLIED.items()]
NOT_OBJECTS = [pytest.param(context, id=name) for name, context in NOT_AN_OBJECT.items()]
NO_CONTEXT = [pytest.param(None, id="null"), pytest.param({}, id="an empty object")]


# ---------------------------------------------------------------------------
# The contract
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("expression", [IDENTITY, TRUE_IDENTITY, NOT_REAL, REAL])
@pytest.mark.parametrize("context", NO_CONTEXT)
def test_no_context_is_none_on_every_path(expression, context):
    assert applied_math_context(expression, context) == {}
    assert math_context_refusal(expression, context) is None


@pytest.mark.parametrize("expression", [NOT_REAL, REAL, "x + x", "1/0"])
def test_an_expression_without_a_claim_applies_the_real_domain(expression):
    assert applied_math_context(expression, {"domain": "real"}) == {"domain": "real"}


@pytest.mark.parametrize("expression", [IDENTITY, TRUE_IDENTITY, "2 + 2 = 4", "2 + 2 = 5", "x == x", "="])
def test_an_identity_applies_no_context_not_even_the_real_domain(expression):
    message = math_context_refusal(expression, {"domain": "real"})
    assert message is not None
    assert "context key 'domain'" in message
    assert "identity" in message


@pytest.mark.parametrize("expression", [IDENTITY, NOT_REAL])
@pytest.mark.parametrize("context", NEVER + NOT_OBJECTS)
def test_what_no_path_applies_is_refused_on_both(expression, context):
    with pytest.raises(UnsupportedMathContext):
        applied_math_context(expression, context)


@pytest.mark.parametrize("key, named", [
    ("assume", "context key 'assume'"),
    ("tolerance", "context key 'tolerance'"),
    ("_x1", "context key '_x1'"),
    ("k" * 32, "context key '" + "k" * 32 + "'"),
    # Not a short plain name: not repeated back.
    ("k" * 33, "a context key that is not a plain name"),
    ("<script>", "a context key that is not a plain name"),
    ("a b", "a context key that is not a plain name"),
    ("a'b", "a context key that is not a plain name"),
    ("", "a context key that is not a plain name"),
    ("d" + CYRILLIC_O + "main", "a context key that is not a plain name"),
    ("1x", "a context key that is not a plain name"),
    # Letters and digits of other scripts are not plain (the pattern is ASCII).
    ("k\u00e9y", "a context key that is not a plain name"),
    ("key\u0661", "a context key that is not a plain name"),
    ("\uff4b\uff45\uff59", "a context key that is not a plain name"),
    ("key\n", "a context key that is not a plain name"),
])
def test_the_refusal_names_a_plain_key_and_repeats_no_other(key, named):
    message = math_context_refusal(IDENTITY, {key: 1})
    assert message.startswith(f"Unsupported {named}:")
    if not named.startswith("context key"):
        assert key == "" or key not in message


def test_a_refused_value_is_never_repeated():
    for expression in (IDENTITY, NOT_REAL):
        message = math_context_refusal(expression, {"domain": "<img src=x onerror=alert(1)>"})
        assert "img" not in message
        assert "onerror" not in message


def test_the_same_context_gets_the_same_refusal_whatever_its_order():
    first = math_context_refusal(NOT_REAL, {"zeta": 1, "alpha": 2, "domain": "real"})
    second = math_context_refusal(NOT_REAL, {"domain": "real", "alpha": 2, "zeta": 1})
    assert first == second
    assert "'alpha'" in first


@settings(max_examples=300, deadline=None)
@given(
    expression=st.sampled_from([IDENTITY, TRUE_IDENTITY, NOT_REAL, REAL, "x + x"]),
    context=st.one_of(
        st.none(),
        st.dictionaries(
            st.one_of(st.sampled_from(["domain", "Domain", "assume", "tolerance", "domain "]), st.text(max_size=6)),
            st.one_of(st.sampled_from(["real", "Real", "complex", "real "]), st.none(), st.booleans(), st.integers(),
                      st.text(max_size=6), st.lists(st.text(max_size=3), max_size=2)),
            max_size=3,
        ),
        st.lists(st.text(max_size=3), max_size=2), st.text(max_size=5), st.integers(), st.booleans(),
    ),
)
def test_property_only_nothing_or_the_real_domain_without_a_claim_is_applied(expression, context):
    try:
        applied = applied_math_context(expression, context)
    except UnsupportedMathContext:
        return
    if applied:
        assert "=" not in expression
        assert applied == {"domain": "real"}
        assert type(context) is dict
    else:
        assert context is None or context == {}
        assert context is None or type(context) is dict


# ---------------------------------------------------------------------------
# The engine, called directly
# ---------------------------------------------------------------------------

def _blocked_for_the_context(result):
    return (result.status.value, result.proof_ref, result.developer_fields["constraint_id"]) == (
        "BLOCKED", None, CONSTRAINT_UNSUPPORTED_CONTEXT,
    )


@pytest.mark.parametrize("job", [math_worker.verify_math_request, math_worker.verify_batch_math], ids=["request", "batch"])
@pytest.mark.parametrize("context", NEVER + NOT_OBJECTS)
def test_the_engine_blocks_a_context_it_would_not_apply(job, context):
    assert _blocked_for_the_context(job(IDENTITY, context))
    assert _blocked_for_the_context(job(NOT_REAL, context))


@pytest.mark.parametrize("job", [math_worker.verify_math_request, math_worker.verify_batch_math], ids=["request", "batch"])
def test_the_engine_does_not_disprove_an_identity_under_an_assumption_it_ignores(job):
    without = job(IDENTITY, {})
    assert (without.status.value, without.developer_fields["is_valid"]) == ("VERIFIED", False), "disproven as asked"

    for context in ({"assume": "x > 0"}, {"domain": "real"}):
        assert _blocked_for_the_context(job(IDENTITY, context))


@pytest.mark.parametrize("job", [math_worker.verify_math_request, math_worker.verify_batch_math], ids=["request", "batch"])
@pytest.mark.parametrize("context", NO_CONTEXT)
def test_the_engine_answers_as_before_without_a_context(job, context):
    proven = job(TRUE_IDENTITY, context)
    assert (proven.status.value, proven.developer_fields["is_valid"]) == ("VERIFIED", True)
    assert proven.proof_ref == job(TRUE_IDENTITY, {}).proof_ref
    assert "context_applied" not in proven.developer_fields
    assert "context_applied" not in job(NOT_REAL, context).developer_fields


@pytest.mark.parametrize("job", [math_worker.verify_math_request, math_worker.verify_batch_math], ids=["request", "batch"])
def test_the_real_domain_is_applied_and_the_answer_says_so(job):
    outside = job(NOT_REAL, {"domain": "real"})
    assert (outside.status.value, outside.developer_fields["error"]) == ("BLOCKED", "domain error")
    assert outside.developer_fields["context_applied"] == {"domain": "real"}

    inside = job(REAL, {"domain": "real"})
    assert (inside.status.value, inside.developer_fields["constraint_id"]) == ("UNVERIFIABLE", "math.no_claim")
    assert inside.developer_fields["context_applied"] == {"domain": "real"}

    # Without it the same expression is not blocked: the context decided.
    assert job(NOT_REAL, {}).status.value == "UNVERIFIABLE"


def test_a_batch_item_now_applies_the_domain_it_ignored():
    # Batch passed {} to the engine whatever the item said.
    assert math_worker.verify_batch_math(NOT_REAL, {"domain": "real"}).status.value == "BLOCKED"
    assert math_worker.verify_batch_math(NOT_REAL).status.value == "UNVERIFIABLE"


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------

@pytest.fixture
def client(isolated_audit_chain):
    tenant = TenantContext(organization_id=1, organization_name="Org", tier="free", api_key="k")

    def _mock_session():
        return MagicMock()

    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: tenant
    api_main.app.dependency_overrides[api_main.get_session] = _mock_session
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


def _json(params):
    """The cases JSON can carry (a 5,000-character key is left to the unit tests)."""
    return [p for p in params if p.id != "a very long key"]


@pytest.mark.parametrize("expression", [IDENTITY, NOT_REAL])
@pytest.mark.parametrize("context", _json(NEVER) + NOT_OBJECTS)
def test_the_route_answers_400_for_a_context_it_would_not_apply(client, expression, context):
    response = client.post("/verify/math", json={"expression": expression, "context": context})

    assert response.status_code == 400
    assert response.json() == {"detail": math_context_refusal(expression, context)}
    assert response.json()["detail"].startswith("Unsupported ")


def test_the_route_refuses_the_assumption_it_once_ignored(client):
    without = client.post("/verify/math", json={"expression": IDENTITY}).json()
    assert (without["status"], without["admission"], without["developer_fields"]["is_valid"]) == (
        "VERIFIED", "BLOCKED", False,
    )

    response = client.post("/verify/math", json={"expression": IDENTITY, "context": {"assume": "x > 0"}})
    assert response.status_code == 400
    assert "context key 'assume'" in response.json()["detail"]
    assert without["proof_ref"] not in response.text


def test_the_route_runs_no_engine_and_keeps_no_record_of_a_refused_context(client):
    async def not_called(*args, **kwargs):
        raise AssertionError("the engine was run")

    with patch.object(api_main, "run_math_async", not_called), patch.object(api_main, "_safe_commit_log") as record:
        response = client.post("/verify/math", json={"expression": IDENTITY, "context": {"tolerance": 0.5}})

    assert response.status_code == 400
    record.assert_not_called()


def test_the_route_does_not_repeat_markup_it_refuses(client):
    response = client.post(
        "/verify/math", json={"expression": IDENTITY, "context": {"<script>alert(1)</script>": "<b>x</b>"}},
    )
    assert response.status_code == 400
    assert "script" not in response.text
    assert "<b>" not in response.text


@pytest.mark.parametrize("body", [
    {"expression": TRUE_IDENTITY},
    {"expression": TRUE_IDENTITY, "context": None},
    {"expression": TRUE_IDENTITY, "context": {}},
])
def test_the_route_answers_as_before_without_a_context(client, body):
    answer = client.post("/verify/math", json=body).json()
    plain = client.post("/verify/math", json={"expression": TRUE_IDENTITY}).json()

    assert (answer["status"], answer["admission"]) == ("VERIFIED", "ADMIT")
    assert answer["proof_ref"] == plain["proof_ref"]


def test_the_route_applies_the_real_domain_and_says_so(client):
    outside = client.post("/verify/math", json={"expression": NOT_REAL, "context": {"domain": "real"}}).json()
    assert (outside["status"], outside["admission"]) == ("BLOCKED", "BLOCKED")
    assert outside["developer_fields"]["context_applied"] == {"domain": "real"}

    inside = client.post("/verify/math", json={"expression": REAL, "context": {"domain": "real"}}).json()
    assert inside["status"] == "UNVERIFIABLE"
    assert inside["developer_fields"]["context_applied"] == {"domain": "real"}


@pytest.mark.parametrize("expression", [7, ["x = x"], {"x": 1}, True])
def test_an_expression_that_is_not_text_with_a_context_is_not_an_error_of_the_server(client, expression):
    response = client.post("/verify/math", json={"expression": expression, "context": {"assume": "x > 0"}})
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Batch items
# ---------------------------------------------------------------------------

def _batch(client, query, params=None):
    item = {"query": query, "type": "math"}
    if params is not None:
        item["params"] = params
    response = client.post("/verify/batch", json={"items": [item]})
    assert response.status_code == 200, response.text
    return response.json()["items"][0]


@pytest.mark.parametrize("query", [IDENTITY, NOT_REAL])
@pytest.mark.parametrize("context", _json(NEVER) + NOT_OBJECTS)
def test_a_batch_item_fails_for_a_context_it_would_not_apply(client, query, context):
    item = _batch(client, query, {"context": context})

    assert (item["status"], item["result"]) == ("failed", None)
    assert item["error"] == math_context_refusal(query, context)


NO_PARAMS = object()


@pytest.mark.parametrize("params", [NO_PARAMS, None, {}, {"context": None}, {"context": {}}, {"other": 1}],
                         ids=["no params", "null params", "empty params", "null context", "empty context", "another key"])
def test_a_batch_item_answers_as_before_without_a_context(client, params):
    body = {"query": TRUE_IDENTITY, "type": "math"}
    if params is not NO_PARAMS:
        body["params"] = params
    item = client.post("/verify/batch", json={"items": [body]}).json()["items"][0]
    route = client.post("/verify/math", json={"expression": TRUE_IDENTITY}).json()

    assert item["status"] == "completed"
    assert (item["result"]["status"], item["result"]["admission"]) == ("VERIFIED", "ADMIT")
    assert item["result"]["proof_ref"] == route["proof_ref"]


def test_a_batch_item_applies_the_real_domain_as_the_route_does(client):
    item = _batch(client, NOT_REAL, {"context": {"domain": "real"}})
    route = client.post("/verify/math", json={"expression": NOT_REAL, "context": {"domain": "real"}}).json()

    assert item["status"] == "completed"
    assert item["result"]["status"] == route["status"] == "BLOCKED"
    assert item["result"]["developer_fields"]["context_applied"] == {"domain": "real"}

    # Whitespace around the item is dropped before the context is read (#784).
    padded = _batch(client, f"  {IDENTITY}  ", {"context": {"domain": "real"}})
    assert (padded["status"], padded["result"]) == ("failed", None)


def test_one_refused_item_does_not_fail_the_others(client):
    response = client.post("/verify/batch", json={"items": [
        {"query": TRUE_IDENTITY, "type": "math"},
        {"query": IDENTITY, "type": "math", "params": {"context": {"assume": "x > 0"}}},
        {"query": "2 + 2 = 4", "type": "math"},
    ]})
    statuses = [item["status"] for item in response.json()["items"]]
    assert statuses == ["completed", "failed", "completed"]


# ---------------------------------------------------------------------------
# Running the engine again (from-diagnostic)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("context", NEVER + NOT_OBJECTS)
def test_running_again_refuses_a_context_the_engine_would_not_apply(context):
    attested = math_worker.verify_math_request(TRUE_IDENTITY, {}).proof_ref
    with patch("qwed_new.core.math_worker.run_math", side_effect=AssertionError("the engine was run")):
        outcome = reverify("math", TRUE_IDENTITY, {"context": context}, attested)

    assert (outcome.outcome, outcome.reproduced) == (INPUTS_INVALID, False)


@pytest.mark.parametrize("inputs", [None, {}, {"context": {}}, {"context": None}])
def test_running_again_reproduces_without_a_context(inputs):
    attested = math_worker.verify_math_request(TRUE_IDENTITY, {}).proof_ref
    assert reverify("math", TRUE_IDENTITY, inputs, attested).outcome == REPRODUCED


def test_a_verdict_is_not_restated_under_an_assumption_it_was_not_reached_under(client):
    answer = client.post("/verify/math", json={"expression": TRUE_IDENTITY}).json()

    def restated(engine_inputs):
        body = {
            "query": TRUE_IDENTITY, "verifier": "QWED", "attestation_token": answer["attestation"],
            "diagnostic": {"status": answer["status"], "agent_message": "m", "proof_ref": answer["proof_ref"]},
        }
        if engine_inputs is not None:
            body["engine_inputs"] = engine_inputs
        document = client.post("/verification-context/from-diagnostic", json=body).json()
        return document["verdict"], document["context"]["decision"]["admission"]

    assert restated(None) == ("VERIFIED", "ADMIT")
    assert restated({"context": {}}) == ("VERIFIED", "ADMIT")
    assert restated({"context": None}) == ("VERIFIED", "ADMIT")
    assert restated({"context": {"assume": "x > 0"}}) == ("BLOCKED", "DENY")
    assert restated({"context": {"domain": "real"}}) == ("BLOCKED", "DENY")
    assert restated({"context": {"tolerance": 0.5}}) == ("BLOCKED", "DENY")


def test_the_refusals_are_plain_text():
    for context in list(NEVER_APPLIED.values()) + list(NOT_AN_OBJECT.values()):
        for expression in (IDENTITY, NOT_REAL):
            message = math_context_refusal(expression, context)
            assert message == json.loads(json.dumps(message))
            assert len(message) < 200
            assert "<" not in message


@pytest.mark.parametrize("inputs", [
    {"context": None, "variables": {"x": 2}}, {"context": None, "language": "python"}, {"Context": None},
])
def test_a_null_context_does_not_let_another_input_through(inputs):
    attested = math_worker.verify_math_request(TRUE_IDENTITY, {}).proof_ref
    assert reverify("math", TRUE_IDENTITY, inputs, attested).outcome == INPUTS_INVALID


def test_only_maths_reads_a_null_input_as_absent():
    from qwed_new.core.code_verifier import CodeVerifier

    attested = CodeVerifier().verify_code("x = 1 + 1").proof_ref
    assert reverify("code", "x = 1 + 1", {"language": None}, attested).outcome == INPUTS_INVALID


@pytest.mark.parametrize("params", [
    [], [{"context": {"domain": "real"}}], "context", "", 0, 7, True, False,
], ids=["an empty list", "a list holding a context", "text", "empty text", "zero", "a number", "true", "false"])
@pytest.mark.parametrize("query", [NOT_REAL, TRUE_IDENTITY])
def test_a_batch_maths_item_whose_params_are_not_an_object_fails(client, query, params):
    item = _batch(client, query, params)

    assert (item["status"], item["result"]) == ("failed", None)
    assert item["error"] == "Unsupported 'params': it must be an object."
