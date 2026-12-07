"""from-diagnostic admits only what the engine reproduces (#733).

``/verification-context/from-diagnostic`` admitted a document on the
attestation alone: a token that verified and signed ADMIT was enough, and the
engine was not asked. So whoever could make such a token (a stolen signing
key, a forged signature) could turn any statement into a server-signed
VERIFIED / ADMIT document. The attestation records a decision; it does not
take the place of the check.

Now the engine the token names is run again on the statement, and the
document is admitted only if it reproduces the result: VERIFIED, admitted,
with the ``proof_ref`` the token binds. Maths, code and SQL can be run again.
A verdict of any other engine is recorded with the admission its token signs,
and stays DENY.

The stand-in for "an attacker who can sign" is the service's own signer,
asked to sign a claim no engine verified. No algorithm is attacked.
"""

from unittest.mock import MagicMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from qwed_new.api import main as api_main
from qwed_new.api.verification_context_routes import (
    ATTESTED_NOT_REVERIFIED,
    REVERIFIED_ADMIT,
    DiagnosticVerificationContextRequest,
    create_verification_context_from_diagnostic,
)
from qwed_new.core import attestation, reverification
from qwed_new.core.attestation import (
    SIGNING_KEY_ENV,
    SIGNING_KEY_FILE_ENV,
    TTL_ENV,
    create_verification_attestation,
)
from qwed_new.core.code_verifier import CodeVerifier
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticResult,
    admission_decision,
)
from qwed_new.core.math_worker import capacity_result, verify_math_request
from qwed_new.core.reverification import (
    ENGINE_FAILED,
    ENGINE_NOT_RERUNNABLE,
    INPUTS_INVALID,
    NOT_REPRODUCED,
    REPRODUCED,
    RERUNNABLE_ENGINES,
    reverify,
)
from qwed_new.core.sql_verifier import SQLVerifier
from qwed_new.core.tenant_context import TenantContext

TENANT = TenantContext(organization_id=1, organization_name="Org", tier="free", api_key="k")
NL = chr(10)
FAKE_PROOF = "sha256:" + "0" * 64

SAFE_CODE = "x = 1" + NL
UNSAFE_CODE = "import os" + NL + "os.system('ls')" + NL
DDL = "CREATE TABLE users (id INT, name TEXT);"
SQL = "SELECT id FROM users"


@pytest.fixture
def fresh_service(monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.fixture
def client(isolated_audit_chain, fresh_service):
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: TENANT
    api_main.app.dependency_overrides[api_main.get_session] = lambda: MagicMock()
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


def _sign(engine, query, proof_ref, admission="ADMIT"):
    """A token from the service's own signer: what a holder of the key can make."""
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine=engine, query=query, proof_hash=proof_ref, admission=admission,
    )
    assert issued.is_issued, issued.error
    return issued.token


def _document(query, proof_ref, token, engine_inputs=None):
    payload = DiagnosticVerificationContextRequest(
        query=query,
        verifier="TestVerifier",
        diagnostic={"status": "VERIFIED", "agent_message": "m", "developer_fields": {"is_valid": True}, "proof_ref": proof_ref},
        attestation_token=token,
        engine_inputs=engine_inputs,
    )
    return create_verification_context_from_diagnostic(payload, tenant=TENANT, session=None)


def _decision(document):
    fields = document["context"]["evidence"]["evidence"]["developer_fields"]
    return document["verdict"], document["context"]["decision"]["admission"], fields.get("reverification", {}).get("outcome")


def _fields(document):
    return document["context"]["evidence"]["evidence"]["developer_fields"]


# What each engine verified, as (engine, statement, inputs, its real verdict).
def _math(expression="2 + 2 = 4", context=None):
    return "math", expression, ({} if context is None else {"context": context}), verify_math_request(expression, context or {})


def _code(code=SAFE_CODE, language=None):
    inputs = {} if language is None else {"language": language}
    return "code", code, inputs, CodeVerifier().verify_code(code, language=language or "python")


def _sql(query=SQL, schema_ddl=DDL, dialect=None):
    inputs = {"schema_ddl": schema_ddl, **({} if dialect is None else {"dialect": dialect})}
    return "sql", query, inputs, SQLVerifier().verify_sql(query, schema_ddl, dialect=dialect or "sqlite")


VERDICTS = {
    "maths": _math,
    "maths with a context": lambda: _math("2 + 2 = 4", {"domain": "real"}),
    "maths with symbols": lambda: _math("(x + 1)**2 = x**2 + 2*x + 1"),
    "code": _code,
    "code with its language": lambda: _code(language="python"),
    # The engine reads the language without regard to case, so this is the
    # same run and the same proof_ref: a reproduction, not a way round.
    "code with its language in upper case": lambda: ("code", SAFE_CODE, {"language": "PYTHON"}, _code()[3]),
    "SQL": _sql,
    "SQL with its dialect": lambda: _sql(dialect="postgres"),
}


# ---------------------------------------------------------------------------
# The issue: a signature alone admits nothing
# ---------------------------------------------------------------------------

def test_a_signed_admit_for_a_claim_the_engine_proves_false_is_not_admitted(fresh_service):
    """The reproduction in #733: "2 + 2 = 5", a made-up proof_ref, a valid
    signature over ADMIT. It was VERIFIED / ADMIT, naming the math engine."""
    claim = "2 + 2 = 5"
    real = verify_math_request(claim, {})
    assert (real.status.value, real.developer_fields["is_valid"], admission_decision(real).value) == ("VERIFIED", False, "BLOCKED")

    document = _document(claim, FAKE_PROOF, _sign("math", claim, FAKE_PROOF))

    assert _decision(document) == ("VERIFIED", "DENY", NOT_REPRODUCED)
    assert _fields(document)["constraint_id"] == ATTESTED_NOT_REVERIFIED
    assert _fields(document)["attested_admission"] == "ADMIT"
    assert "is_valid" not in _fields(document)
    assert document["context"]["proof"]["verifier"] == "TestVerifier", "it names no engine as its verifier"


def test_a_signed_admit_with_the_false_claims_own_proof_ref_is_not_admitted(fresh_service):
    """The signer knows the proof_ref the engine gives the false claim, and
    signs ADMIT over that: the proof_ref matches, the admission does not."""
    claim = "2 + 2 = 5"
    real = verify_math_request(claim, {})

    document = _document(claim, real.proof_ref, _sign("math", claim, real.proof_ref))

    assert _decision(document) == ("VERIFIED", "DENY", NOT_REPRODUCED)


@pytest.mark.parametrize(
    "engine, query, inputs",
    [
        ("code", UNSAFE_CODE, {}),
        ("code", "eval(input())" + NL, {}),
        ("sql", "DROP TABLE users", {"schema_ddl": DDL}),
        ("sql", "SELECT id FROM secrets", {"schema_ddl": DDL}),
        ("sql", SQL + "; DROP TABLE users", {"schema_ddl": DDL}),
        ("math", "1 = 2", {}),
        ("math", "x = x + 1", {}),
    ],
    ids=["unsafe code", "eval", "DROP", "a table not in the schema", "two statements", "1 = 2", "x = x + 1"],
)
def test_a_signed_admit_for_a_statement_the_engine_does_not_admit_is_denied(fresh_service, engine, query, inputs):
    document = _document(query, FAKE_PROOF, _sign(engine, query, FAKE_PROOF), inputs)

    assert document["context"]["decision"]["admission"] == "DENY"
    assert _decision(document)[2] in (NOT_REPRODUCED, ENGINE_FAILED)


def _reencoded(token, key, algorithm):
    """The same claims under another key or algorithm."""
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    headers = {name: value for name, value in header.items() if name not in ("alg", "typ")}
    return jwt.encode(claims, key, algorithm=algorithm, headers=headers)


def test_the_issues_controls_are_still_blocked(fresh_service):
    """A token that does not verify never reaches the engine: BLOCKED."""
    engine, query, inputs, verdict = _math()
    good = _sign(engine, query, verdict.proof_ref)
    other_key = ec.generate_private_key(ec.SECP256R1())
    controls = {
        "no token": None,
        "another P-256 key": _reencoded(good, other_key, "ES256"),
        "HS256": _reencoded(good, "secret-secret-secret-secret-secret", "HS256"),
        "alg none": _reencoded(good, None, "none"),
        "the signature cut": good.rsplit(".", 1)[0] + ".",
    }

    with patch.object(reverification, "_ENGINES", {}) as engines:
        for name, token in controls.items():
            document = _document(query, verdict.proof_ref, token, inputs)
            assert (document["verdict"], document["context"]["decision"]["admission"]) == ("BLOCKED", "DENY"), name
            assert "reverification" not in _fields(document), name
        assert engines == {}


# ---------------------------------------------------------------------------
# A real verdict is still admitted, by the engine
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("make", VERDICTS.values(), ids=VERDICTS.keys())
def test_a_verdict_the_engine_reproduces_is_admitted(fresh_service, make):
    engine, query, inputs, verdict = make()
    assert admission_decision(verdict) is AdmissionDecision.ADMIT

    document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref), inputs)

    assert _decision(document) == ("VERIFIED", "ADMIT", REPRODUCED)
    assert _fields(document)["constraint_id"] == REVERIFIED_ADMIT
    assert _fields(document)["is_valid"] is True
    assert _fields(document)["reverification"] == {"engine": engine, "outcome": REPRODUCED}
    assert document["context"]["proof"]["verifier"] == engine


def test_the_engine_is_run_once_and_only_for_a_token_that_signs_admit(fresh_service):
    engine, query, inputs, verdict = _code()
    calls = []

    def counted(statement, given):
        calls.append((statement, dict(given)))
        return CodeVerifier().verify_code(statement, language="python")

    with patch.dict(reverification._ENGINES, {"code": (counted, reverification._ENGINES["code"][1])}):
        for admission in ("BLOCKED", None):
            document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref, admission), inputs)
            assert document["context"]["decision"]["admission"] == "DENY"
            assert "reverification" not in _fields(document)
        assert calls == []

        _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref), inputs)
        assert calls == [(query, {})]


# ---------------------------------------------------------------------------
# The inputs: the wrong ones, missing ones and unknown ones admit nothing
# ---------------------------------------------------------------------------

def _wrong_inputs():
    code = _code()
    sql = _sql()
    postgres = _sql(dialect="postgres")
    # The context plays no part in an identity's verdict (only in the value
    # of an expression with no "=", which is never VERIFIED), so there is no
    # wrong context to try: only one of the wrong form.
    math = _math()
    return {
        "SQL with no inputs": (sql, None, INPUTS_INVALID),
        "SQL with no schema": (sql, {"dialect": "sqlite"}, INPUTS_INVALID),
        "SQL with an empty schema": (sql, {"schema_ddl": ""}, INPUTS_INVALID),
        "SQL with a schema that is not text": (sql, {"schema_ddl": ["CREATE TABLE users (id INT)"]}, INPUTS_INVALID),
        "SQL with another schema": (sql, {"schema_ddl": "CREATE TABLE users (id INT);"}, NOT_REPRODUCED),
        "SQL with the schema in lower case": (sql, {"schema_ddl": DDL.lower()}, NOT_REPRODUCED),
        "SQL with another dialect": (sql, {"schema_ddl": DDL, "dialect": "postgres"}, NOT_REPRODUCED),
        "SQL verified as postgres, run with the default": (postgres, {"schema_ddl": DDL}, NOT_REPRODUCED),
        "SQL with an empty dialect": (sql, {"schema_ddl": DDL, "dialect": ""}, INPUTS_INVALID),
        "SQL with a dialect that is not text": (sql, {"schema_ddl": DDL, "dialect": 7}, INPUTS_INVALID),
        "SQL with code's input": (sql, {"schema_ddl": DDL, "language": "python"}, INPUTS_INVALID),
        "code as another language": (code, {"language": "javascript"}, NOT_REPRODUCED),
        "code with a language that is not text": (code, {"language": None}, INPUTS_INVALID),
        "code with an unknown input": (code, {"lang": "python"}, INPUTS_INVALID),
        "code with a key that differs in case": (code, {"Language": "python"}, INPUTS_INVALID),
        "code with a key with a trailing space": (code, {"language ": "python"}, INPUTS_INVALID),
        "code with SQL's input": (code, {"schema_ddl": DDL}, INPUTS_INVALID),
        "maths with a context that is not an object": (math, {"context": [["x", 2]]}, INPUTS_INVALID),
        "maths with an unknown input": (math, {"context": {}, "variables": {"x": 2}}, INPUTS_INVALID),
        "maths with code's input": (math, {"language": "python"}, INPUTS_INVALID),
    }


WRONG_INPUT_NAMES = [
    "SQL with no inputs", "SQL with no schema", "SQL with an empty schema", "SQL with a schema that is not text",
    "SQL with another schema", "SQL with the schema in lower case", "SQL with another dialect",
    "SQL verified as postgres, run with the default", "SQL with an empty dialect", "SQL with a dialect that is not text",
    "SQL with code's input", "code as another language",
    "code with a language that is not text", "code with an unknown input", "code with a key that differs in case",
    "code with a key with a trailing space", "code with SQL's input",
    "maths with a context that is not an object", "maths with an unknown input", "maths with code's input",
]


@pytest.mark.parametrize("name", WRONG_INPUT_NAMES)
def test_inputs_other_than_the_attested_runs_admit_nothing(fresh_service, name):
    (engine, query, _inputs, verdict), inputs, outcome = _wrong_inputs()[name]

    document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref), inputs)

    assert _decision(document) == ("VERIFIED", "DENY", outcome)


def test_the_names_of_the_wrong_inputs_are_all_tested():
    assert sorted(WRONG_INPUT_NAMES) == sorted(_wrong_inputs())


@pytest.mark.parametrize("inputs", ["language=python", ["language"], 7, True], ids=repr)
def test_inputs_that_are_not_an_object_are_refused_by_the_request(inputs):
    with pytest.raises(ValidationError):
        DiagnosticVerificationContextRequest(query="q", verifier="v", diagnostic={}, engine_inputs=inputs)


# ---------------------------------------------------------------------------
# The statement: the token binds it, so another one never reaches the engine
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "change",
    [
        lambda q: q + " ", lambda q: " " + q, lambda q: q.upper(), lambda q: q.replace(" ", "  "),
        lambda q: q.replace(" ", chr(9)), lambda q: q.replace(" ", NL), lambda q: q.replace(" ", chr(0xA0)),
        lambda q: q + chr(0x200B), lambda q: q.replace("e", chr(0x435)), lambda q: q + ";", lambda q: q[:-1],
    ],
    ids=[
        "trailing space", "leading space", "upper case", "two spaces", "tab", "newline", "U+00A0",
        "zero-width space", "Cyrillic look-alike", "a semicolon more", "one character short",
    ],
)
def test_a_statement_that_differs_from_the_signed_one_is_blocked(fresh_service, change):
    engine, query, inputs, verdict = _sql()
    token = _sign(engine, query, verdict.proof_ref)
    changed = change(query)
    assert changed != query

    document = _document(changed, verdict.proof_ref, token, inputs)

    assert (document["verdict"], document["context"]["decision"]["admission"]) == ("BLOCKED", "DENY")


# ---------------------------------------------------------------------------
# Engines that cannot be run again: recorded, not admitted
# ---------------------------------------------------------------------------

NOT_RERUNNABLE = [
    "natural_language", "logic", "stats", "fact", "image", "rag", "process", "consensus", "agent", "TestEngine",
    # Names that only look like an engine that can be run again.
    "Math", "MATH", "math ", " math", "math" + NL, "ma th", "math_", "maths", "sql;", "SQL", "Code",
    "m" + chr(0x430) + "th",       # Cyrillic a
    "c" + chr(0x43E) + "de",       # Cyrillic o
    "math" + chr(0x200B),          # zero-width space
    chr(0xFF4D) + "ath",           # fullwidth m (NFKC gives "math")
]


@pytest.mark.parametrize("engine", NOT_RERUNNABLE, ids=repr)
def test_a_verdict_of_an_engine_that_cannot_run_again_is_recorded_and_denied(fresh_service, engine):
    document = _document("2 + 2 = 4", FAKE_PROOF, _sign(engine, "2 + 2 = 4", FAKE_PROOF), {})

    assert _decision(document) == ("VERIFIED", "DENY", ENGINE_NOT_RERUNNABLE)
    assert _fields(document)["attested_admission"] == "ADMIT"
    assert _fields(document)["reverification"]["engine"] == engine
    assert document["context"]["proof"]["verifier"] == "TestVerifier"


@pytest.mark.parametrize("engine", [None, 7, ["math"], {"math": 1}, b"math", ""], ids=repr)
def test_an_engine_name_that_is_not_text_runs_nothing(engine):
    assert reverify(engine, "2 + 2 = 4", {}, FAKE_PROOF).outcome == ENGINE_NOT_RERUNNABLE


def test_only_maths_code_and_sql_can_be_run_again():
    assert RERUNNABLE_ENGINES == {"math", "code", "sql"}


# ---------------------------------------------------------------------------
# State: an engine that fails, is busy or answers something else denies
# ---------------------------------------------------------------------------

def _with_engine(run):
    return patch.dict(reverification._ENGINES, {"code": (run, reverification._ENGINES["code"][1])})


def _raises(statement, given):
    raise RuntimeError("engine down")


ENGINE_ANSWERS = {
    "it raises": (_raises, ENGINE_FAILED),
    "it times out": (lambda statement, given: (_ for _ in ()).throw(TimeoutError()), ENGINE_FAILED),
    "it is at capacity": (lambda statement, given: capacity_result(), NOT_REPRODUCED),
    "it answers None": (lambda statement, given: None, NOT_REPRODUCED),
    "it answers a dict that says VERIFIED": (
        lambda statement, given: {"status": "VERIFIED", "proof_ref": FAKE_PROOF, "developer_fields": {"is_valid": True}},
        NOT_REPRODUCED,
    ),
    "it answers BLOCKED": (lambda statement, given: DiagnosticResult.blocked("no", {"constraint_id": "t"}), NOT_REPRODUCED),
    "it answers UNVERIFIABLE": (
        lambda statement, given: DiagnosticResult.unverifiable("no", {"constraint_id": "t"}), NOT_REPRODUCED,
    ),
}


@pytest.mark.parametrize("run, outcome", ENGINE_ANSWERS.values(), ids=ENGINE_ANSWERS.keys())
def test_an_engine_that_does_not_reproduce_the_result_denies(fresh_service, run, outcome):
    engine, query, inputs, verdict = _code()
    token = _sign(engine, query, verdict.proof_ref)

    with _with_engine(run):
        document = _document(query, verdict.proof_ref, token, inputs)

    assert _decision(document) == ("VERIFIED", "DENY", outcome)


def test_a_fresh_result_must_be_verified_admitted_and_have_the_attested_proof_ref():
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")
    unsafe = CodeVerifier().verify_code(UNSAFE_CODE, language="python")

    assert reverification._reproduces(verdict, verdict.proof_ref)
    assert not reverification._reproduces(verdict, FAKE_PROOF)
    assert not reverification._reproduces(verdict, verdict.proof_ref.upper())
    assert not reverification._reproduces(verdict, verdict.proof_ref + " ")
    assert not reverification._reproduces(verdict, None)
    assert not reverification._reproduces(verdict, "")
    assert not reverification._reproduces(unsafe, unsafe.proof_ref), "VERIFIED as unsafe is not admitted"
    assert not reverification._reproduces(DiagnosticResult.blocked("no", {"constraint_id": "t"}), None)


def test_code_that_does_not_finish_in_time_denies(fresh_service, monkeypatch):
    import threading

    # The real engine's verdict, and a token for it: with time, it is admitted.
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")
    token = _sign("code", SAFE_CODE, verdict.proof_ref)
    assert _decision(_document(SAFE_CODE, verdict.proof_ref, token))[1] == "ADMIT"
    release = threading.Event()

    class Slow(CodeVerifier):
        """The real engine, held until the test lets it go."""

        def verify_code(self, code, language="python"):
            release.wait(5)
            return super().verify_code(code, language=language)

    monkeypatch.setattr(reverification, "CODE_VERIFY_TIMEOUT_SECONDS", 0.05)
    try:
        with patch("qwed_new.core.code_verifier.CodeVerifier", Slow):
            document = _document(SAFE_CODE, verdict.proof_ref, token)
    finally:
        release.set()

    assert _decision(document) == ("VERIFIED", "DENY", ENGINE_FAILED)


# ---------------------------------------------------------------------------
# Through the routes
# ---------------------------------------------------------------------------

def _from_diagnostic(client, query, answer, engine_inputs=None):
    body = {
        "query": query,
        "verifier": "QWED",
        "diagnostic": {"status": answer["status"], "agent_message": "m", "proof_ref": answer["proof_ref"]},
        "attestation_token": answer["attestation"],
    }
    if engine_inputs is not None:
        body["engine_inputs"] = engine_inputs
    response = client.post("/verification-context/from-diagnostic", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def test_live_answers_are_admitted_with_their_inputs_and_denied_without(client):
    math = client.post("/verify/math", json={"expression": "2+2=4"}).json()
    code = client.post("/verify/code", json={"code": SAFE_CODE}).json()
    sql = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL}).json()
    postgres = client.post("/verify/sql", json={"query": SQL, "schema_ddl": DDL, "dialect": "postgres"}).json()
    for answer in (math, code, sql, postgres):
        assert (answer["status"], answer["admission"]) == ("VERIFIED", "ADMIT")

    assert _decision(_from_diagnostic(client, "2+2=4", math)) == ("VERIFIED", "ADMIT", REPRODUCED)
    assert _decision(_from_diagnostic(client, SAFE_CODE, code)) == ("VERIFIED", "ADMIT", REPRODUCED)
    assert _decision(_from_diagnostic(client, SQL, sql, {"schema_ddl": DDL})) == ("VERIFIED", "ADMIT", REPRODUCED)
    assert _decision(_from_diagnostic(client, SQL, postgres, {"schema_ddl": DDL, "dialect": "postgres"})) == (
        "VERIFIED", "ADMIT", REPRODUCED,
    )

    assert _decision(_from_diagnostic(client, SQL, sql)) == ("VERIFIED", "DENY", INPUTS_INVALID)
    assert _decision(_from_diagnostic(client, SQL, postgres, {"schema_ddl": DDL})) == ("VERIFIED", "DENY", NOT_REPRODUCED)
    assert _decision(_from_diagnostic(client, SAFE_CODE, code, {"language": "javascript"})) == (
        "VERIFIED", "DENY", NOT_REPRODUCED,
    )


def test_a_live_answer_that_is_not_admitted_stays_denied_and_runs_nothing(client):
    false = client.post("/verify/math", json={"expression": "2+2=5"}).json()
    unsafe = client.post("/verify/code", json={"code": UNSAFE_CODE}).json()

    for query, answer in (("2+2=5", false), (UNSAFE_CODE, unsafe)):
        assert (answer["status"], answer["admission"]) == ("VERIFIED", "BLOCKED")
        document = _from_diagnostic(client, query, answer)
        assert (document["verdict"], document["context"]["decision"]["admission"]) == ("VERIFIED", "DENY")
        assert "reverification" not in _fields(document)


def test_the_signed_document_carries_the_decision_the_engine_reached(client):
    code = client.post("/verify/code", json={"code": SAFE_CODE}).json()
    admitted = _from_diagnostic(client, SAFE_CODE, code)
    denied = _from_diagnostic(client, SAFE_CODE, code, {"language": "javascript"})

    for document, admission in ((admitted, "ADMIT"), (denied, "DENY")):
        claims = jwt.decode(document["attestation"], options={"verify_signature": False})["qwed"]
        assert claims["admission"] == admission
        assert client.post("/verification-context/validate", json={"document": document}).json() == {"valid": True}


def test_the_route_has_the_body_cap_of_the_routes_that_run_the_engines(client):
    body = {"query": "x" * 1_100_000, "verifier": "v", "diagnostic": {"status": "UNVERIFIABLE", "agent_message": "m"}}

    assert client.post("/verification-context/from-diagnostic", json=body).status_code == 413
    assert api_main._BODY_LIMITS["/verification-context/from-diagnostic"] == api_main._BODY_LIMITS["/verify/code"]


# ---------------------------------------------------------------------------
# Property: admitted only if the engine, asked directly, admits that result
# ---------------------------------------------------------------------------

_SCHEMAS = st.sampled_from([DDL, DDL.lower(), "CREATE TABLE users (id INT);", "CREATE TABLE t (id INT);", "", " "])
_DIALECTS = st.sampled_from(["sqlite", "postgres", "mysql", "SQLITE", "sqlite ", "", "nosuch"])
_INPUTS = st.dictionaries(
    st.sampled_from(["schema_ddl", "dialect", "language", "context", "Schema_ddl", "schema_ddl "]),
    st.one_of(_SCHEMAS, _DIALECTS, st.none(), st.integers(0, 1), st.just({})),
    max_size=3,
)
_STATEMENTS = st.sampled_from([SQL, "SELECT name FROM users", "SELECT id FROM secrets", "DROP TABLE users", SQL + ";"])


def _direct(query, inputs):
    """What the SQL engine says when asked directly, or None if it cannot be asked."""
    schema, dialect = inputs.get("schema_ddl"), inputs.get("dialect", "sqlite")
    if set(inputs) - {"schema_ddl", "dialect"} or not isinstance(schema, str) or not schema:
        return None
    if not isinstance(dialect, str) or not dialect:
        return None
    try:
        return SQLVerifier().verify_sql(query, schema, dialect=dialect)
    except Exception:  # noqa: BLE001 - an engine that raises admits nothing
        return None


@settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(query=_STATEMENTS, inputs=_INPUTS)
def test_property_a_document_is_admitted_only_if_the_engine_admits_that_result(fresh_service, query, inputs):
    attested = SQLVerifier().verify_sql(SQL, DDL, dialect="sqlite").proof_ref
    token = _sign("sql", query, attested)

    document = _document(query, attested, token, inputs)
    direct = _direct(query, inputs)
    engine_admits = (
        direct is not None
        and direct.status.value == "VERIFIED"
        and direct.proof_ref == attested
        and admission_decision(direct) is AdmissionDecision.ADMIT
    )

    assert (document["context"]["decision"]["admission"] == "ADMIT") == engine_admits
    assert document["verdict"] == "VERIFIED"


# ---------------------------------------------------------------------------
# The SDK sends the inputs
# ---------------------------------------------------------------------------

def test_the_clients_send_engine_inputs_only_when_given(monkeypatch):
    import asyncio

    from qwed_sdk import QWEDAsyncClient, QWEDClient

    sent = []
    sync = QWEDClient(api_key="k", base_url="http://qwed.test")
    monkeypatch.setattr(sync, "_request", lambda method, endpoint, **kwargs: sent.append(kwargs["json"]) or {})
    sync.create_verification_context_from_diagnostic({"status": "VERIFIED"}, query=SQL, verifier="sql")
    sync.create_verification_context_from_diagnostic(
        {"status": "VERIFIED"}, query=SQL, verifier="sql", engine_inputs={"schema_ddl": DDL},
    )

    async def record(method, endpoint, **kwargs):
        sent.append(kwargs["json"])
        return {}

    async def run():
        client = QWEDAsyncClient(api_key="k", base_url="http://qwed.test")
        monkeypatch.setattr(client, "_request", record)
        await client.create_verification_context_from_diagnostic({"status": "VERIFIED"}, query=SQL, verifier="sql")
        await client.create_verification_context_from_diagnostic(
            {"status": "VERIFIED"}, query=SQL, verifier="sql", engine_inputs={"schema_ddl": DDL, "dialect": "sqlite"},
        )

    asyncio.run(run())

    assert ["engine_inputs" in body for body in sent] == [False, True, False, True]
    assert sent[1]["engine_inputs"] == {"schema_ddl": DDL}
    assert sent[3]["engine_inputs"] == {"schema_ddl": DDL, "dialect": "sqlite"}


@pytest.mark.parametrize("inputs", [["language"], "language=python", 7, ("language", "python")], ids=repr)
def test_reverify_itself_refuses_inputs_that_are_not_an_object(inputs):
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")

    assert reverify("code", SAFE_CODE, inputs, verdict.proof_ref).outcome == INPUTS_INVALID


@pytest.mark.parametrize("query", [None, 7, b"x = 1", ["x = 1"]], ids=repr)
def test_reverify_itself_refuses_a_statement_that_is_not_text(query):
    assert reverify("code", query, {}, FAKE_PROOF).outcome == INPUTS_INVALID
