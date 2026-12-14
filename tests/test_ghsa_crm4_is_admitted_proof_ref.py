"""GHSA-crm4-94g6-xcxx: the Python SDK admits nothing without a proof_ref.

``qwed_sdk.models.is_admitted`` decides ``VerificationResult.is_verified``
for every response the SDK builds. For a response with no ``admission`` it
admitted a ``VERIFIED`` status with ``is_valid`` true, and did not ask for
a ``proof_ref``; for one with ``admission: "ADMIT"`` it asked for nothing
else. The server's rule admits only an authoritative result, one with a
``proof_ref``, and the TypeScript, Go and Rust SDKs require ``VERIFIED``,
``ADMIT`` and a ``proof_ref`` together.

A genuine server sends a ``proof_ref`` with every ``VERIFIED`` result, so
this mattered for a response that was not one as sent: altered or forged on
its way, or from another kind of server.
"""

import json
import struct
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings, strategies as st

from qwed_new.core.diagnostics import DiagnosticResult, admission_decision
from qwed_sdk.models import VerificationResult, is_admitted

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "sdk-fixtures" / "admission" / "is-admitted.json").read_text(encoding="utf-8")
)["responses"]
REF = "sha256:" + "ab" * 32


def test_the_advisorys_response_is_not_admitted():
    response = {"status": "VERIFIED", "is_valid": True}  # no admission, no proof_ref

    assert is_admitted(response) is False
    assert VerificationResult.from_dict(response).is_verified is False


@pytest.mark.parametrize("vector", VECTORS, ids=[vector["name"] for vector in VECTORS])
def test_the_shared_vectors(vector):
    assert is_admitted(vector["response"]) is vector["admitted"]
    assert VerificationResult.from_dict(vector["response"]).is_verified is vector["admitted"]


def test_the_vectors_are_whole():
    assert len(VECTORS) >= 30
    assert sum(vector["admitted"] for vector in VECTORS) >= 3
    assert len({vector["name"] for vector in VECTORS}) == len(VECTORS)


NO_ADMISSION = {"status": "VERIFIED", "is_valid": True, "proof_ref": REF}


def test_a_route_that_decides_no_admission_is_admitted_by_the_servers_rule_with_a_proof_ref():
    # /verify/image, for one: VERIFIED with a proof_ref and no admission.
    assert is_admitted(NO_ADMISSION) is True
    assert VerificationResult.from_dict(NO_ADMISSION).is_verified is True


@pytest.mark.parametrize("proof_ref", [None, "", 7, 0, True, False, [REF], {"value": REF}, (REF,), b"sha256:ab", 1.5])
@pytest.mark.parametrize("admission", ["<none>", "ADMIT"])
def test_a_proof_ref_that_is_not_text_admits_nothing(admission, proof_ref):
    response = {**NO_ADMISSION, "proof_ref": proof_ref}
    if admission != "<none>":
        response["admission"] = admission

    assert is_admitted(response) is False
    assert VerificationResult.from_dict(response).is_verified is False


@pytest.mark.parametrize("status", [
    "BLOCKED", "UNVERIFIABLE", "verified", "Verified", "VERIFIED ", " VERIFIED", "VERIFIED\n", "VERIFIED\u200b",
    "\u0412ERIFIED", "\uff36ERIFIED", "", None, True, 1, ["VERIFIED"], {"value": "VERIFIED"},
])
@pytest.mark.parametrize("admission", ["<none>", "ADMIT"])
def test_only_the_exact_status_verified_is_admitted(admission, status):
    response = {**NO_ADMISSION, "status": status}
    if admission != "<none>":
        response["admission"] = admission

    assert is_admitted(response) is False


@pytest.mark.parametrize("admission", [
    "BLOCKED", "DENY", "admit", "Admit", "ADMIT ", " ADMIT", "ADMIT\n", "ADMIT\u200b", "\u0410DMIT", "", True, 1, 0, False,
    ["ADMIT"], {"value": "ADMIT"}, ("ADMIT",),
])
def test_an_admission_that_is_present_and_not_exactly_admit_is_not_admitted(admission):
    # Also when the server's rule alone would admit: a present admission decides.
    assert is_admitted({**NO_ADMISSION, "admission": admission}) is False


@pytest.mark.parametrize("response", [None, [], "VERIFIED", 7, True, [NO_ADMISSION], (("status", "VERIFIED"),)])
def test_something_that_is_not_a_response_is_not_admitted(response):
    assert is_admitted(response) is False


def test_the_rule_is_the_servers_for_every_kind_of_result():
    # What the server decides, and what the SDK reads from the body the
    # server would send for it.
    results = [
        DiagnosticResult.verified("true", {"is_valid": True}, evidence={"a": 1}),
        DiagnosticResult.verified("false", {"is_valid": False}, evidence={"a": 1}),
        DiagnosticResult.blocked("blocked", {"constraint_id": "c", "is_valid": True}),
        DiagnosticResult.unverifiable("unknown", {"constraint_id": "c", "is_valid": True}),
        DiagnosticResult.verified("translated", {"is_valid": True, "query_semantics_verified": False}, evidence={"a": 1}),
    ]
    for result in results:
        decided = admission_decision(result).value == "ADMIT"
        body = {**result.developer_fields, **result.to_dict()}
        # With the admission the route returns, and by the rule alone.
        assert is_admitted({**body, "admission": admission_decision(result).value}) is decided, result.agent_message
        assert is_admitted(body) is decided, result.agent_message
        if result.status.value == "VERIFIED":
            assert body["proof_ref"], "a genuine VERIFIED answer carries one"


def test_a_genuine_answer_is_read_as_before():
    fixtures = Path(__file__).resolve().parents[1] / "sdk-fixtures"
    expected = {
        "math_verified.json": True, "math_false.json": False, "math_ambiguous.json": False, "code_safe.json": True,
        "code_unsafe.json": False, "sql.json": True, "natural_language.json": False, "logic.json": False,
        "fact.json": False,
    }
    for name, admitted in expected.items():
        body = json.loads((fixtures / name).read_text(encoding="utf-8"))
        assert is_admitted(body) is admitted, name
        assert (body.get("admission") == "ADMIT") is admitted, name


_VALUES = st.one_of(
    st.none(), st.booleans(), st.integers(-2, 2), st.text(max_size=3), st.lists(st.text(max_size=2), max_size=2),
    st.sampled_from(["VERIFIED", "ADMIT", "BLOCKED", "UNVERIFIABLE", REF, "translated_expression_only", "verified", ""]),
)
_RESPONSES = st.dictionaries(
    st.sampled_from([
        "status", "admission", "proof_ref", "is_valid", "is_verified", "query_semantics_verified", "verification_scope",
        "attestation",
    ]),
    _VALUES, max_size=8,
)


@settings(max_examples=2000, deadline=None)
@given(response=_RESPONSES)
def test_property_nothing_is_admitted_without_verified_and_a_proof_ref(response):
    if is_admitted(response):
        assert response.get("status") == "VERIFIED"
        assert isinstance(response.get("proof_ref"), str)
        assert response["proof_ref"]
        assert response.get("admission") in (None, "ADMIT")
        if response.get("admission") is None:
            assert response.get("is_valid") is True
    assert VerificationResult.from_dict(response).is_verified is is_admitted(response)


@settings(max_examples=500, deadline=None)
@given(response=_RESPONSES)
def test_property_taking_the_proof_ref_away_never_admits(response):
    without = {key: value for key, value in response.items() if key != "proof_ref"}

    assert is_admitted(without) is False


# ---------------------------------------------------------------------------
# A genuine server's answers are read as they were
# ---------------------------------------------------------------------------

def _rule_before_the_fix(data):
    """is_admitted as 16.0.0 had it, to compare with."""
    admission = data.get("admission")
    if admission is not None:
        return admission == "ADMIT"
    return (
        data.get("status") == "VERIFIED"
        and data.get("is_valid") is True
        and data.get(
            "query_semantics_verified", data.get("verification_scope") != "translated_expression_only"
        ) is True
    )


def _png(width, height):
    """A valid PNG of one colour, built here: no image library is needed."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    rows = (bytes([0]) + bytes(3 * width)) * height
    signature = bytes([0x89]) + b"PNG" + bytes([13, 10, 26, 10])
    return signature + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


@pytest.fixture()
def server(isolated_audit_chain):
    import qwed_new.api.main as api_main

    tenant = MagicMock(organization_id=123, api_key=MagicMock(name="k"), user_id=456)
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: tenant
    api_main.app.dependency_overrides[api_main.get_session] = lambda: MagicMock()
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


def test_the_servers_own_answers_are_read_as_before_the_fix(server):
    image = {"image": ("i.png", _png(8, 6), "image/png")}
    answers = {
        "a true identity": server.post("/verify/math", json={"expression": "2 + 2 = 4"}),
        "a false identity": server.post("/verify/math", json={"expression": "2 + 2 = 5"}),
        "safe code": server.post("/verify/code", json={"code": "x = 1 + 1", "language": "python"}),
        "sql": server.post("/verify/sql", json={
            "query": "SELECT id FROM users", "schema_ddl": "CREATE TABLE users (id INT)", "dialect": "sqlite",
        }),
        "a fact": server.post("/verify/fact", json={"claim": "a", "context": "a"}),
        # A route that decides no admission, and can answer VERIFIED.
        "an image, true": server.post("/verify/image", data={"claim": "The image is 8x6 pixels"}, files=image),
        "an image, false": server.post("/verify/image", data={"claim": "The image is 9x9 pixels"}, files=image),
    }
    read = {}
    for name, answer in answers.items():
        body = answer.json()
        assert is_admitted(body) is _rule_before_the_fix(body), name
        if body.get("status") == "VERIFIED":
            assert isinstance(body.get("proof_ref"), str) and body["proof_ref"], name
        read[name] = is_admitted(body)

    assert read == {
        "a true identity": True, "a false identity": False, "safe code": True, "sql": True, "a fact": False,
        "an image, true": True, "an image, false": False,
    }
    # The image route decided no admission; it was admitted by the rule.
    assert "admission" not in answers["an image, true"].json() or answers["an image, true"].json()["admission"] is None

