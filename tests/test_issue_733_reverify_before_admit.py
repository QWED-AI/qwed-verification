"""from-diagnostic restates only what the engine reproduces (#733).

``/verification-context/from-diagnostic`` took a verdict on the attestation
alone: a token that verified was enough for VERIFIED, one that also signed
ADMIT was enough for ADMIT, and the engine was not asked. So whoever could
make such a token (a stolen signing key, a forged signature) could turn any
statement into a server-signed VERIFIED / ADMIT document. The attestation
records a decision; it does not take the place of the check.

Now the engine the token names is run again on the statement:

- it reproduces the verdict (VERIFIED, the ``proof_ref`` the token binds):
  the document is VERIFIED, and ADMIT if the token signs ADMIT and the
  admission rule admits the fresh result;
- it does not, or cannot be run again: the document is BLOCKED.

Maths, code and SQL can be run again.

The stand-in for "an attacker who can sign" is the service's own signer,
asked to sign a claim no engine verified. No algorithm is attacked.
"""

import dataclasses
import threading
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
    REVERIFIED,
    REVERIFIED_ADMIT,
    DiagnosticVerificationContextRequest,
    create_verification_context_from_diagnostic,
)
from qwed_new.core import attestation, reverification
from qwed_new.core.attestation import (
    CONTEXT_TOKEN_TYPE,
    SIGNING_KEY_ENV,
    SIGNING_KEY_FILE_ENV,
    TTL_ENV,
    create_verification_attestation,
    get_attestation_service,
)
from qwed_new.core.attestation_formats import PROOF_ENCODING
from qwed_new.core.code_verifier import CodeVerifier
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticResult,
    admission_decision,
)
from qwed_new.core.math_worker import capacity_result, verify_math_request
from qwed_new.core.reverification import (
    ENGINE_BUSY,
    ENGINE_FAILED,
    ENGINE_NOT_RERUNNABLE,
    INPUTS_INVALID,
    MAX_ENGINE_REQUEST_CHARS,
    NOT_REPRODUCED,
    REPRODUCED,
    RERUNNABLE_ENGINES,
    SLOTS_PER_ENGINE,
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


def _mock_session():
    return MagicMock()


@pytest.fixture
def client(isolated_audit_chain, fresh_service):
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: TENANT
    api_main.app.dependency_overrides[api_main.get_session] = _mock_session
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


def _sign(engine, query, proof_ref, admission="ADMIT", proof_encoding=PROOF_ENCODING):
    """A token from the service's own signer: what a holder of the key can make.
    It names the proof_ref's encoding as tokens since #578 do."""
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine=engine, query=query, proof_hash=proof_ref, admission=admission,
        proof_encoding=proof_encoding,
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


def _fields(document):
    return document["context"]["evidence"]["evidence"]["developer_fields"]


def _decision(document):
    """(verdict, admission, what came of running the engine again)."""
    outcome = _fields(document).get("reverification", {}).get("outcome")
    return document["verdict"], document["context"]["decision"]["admission"], outcome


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
    # No context and an empty one are the same: none (#783).
    "maths with an empty context": lambda: ("math", "2 + 2 = 4", {"context": {}}, _math()[3]),
    "maths with symbols": lambda: _math("(x + 1)**2 = x**2 + 2*x + 1"),
    "code": _code,
    "code with its language": lambda: _code(language="python"),
    # The engine reads the language without regard to case, so this is the
    # same run and the same proof_ref: a reproduction, not a way round.
    "code with its language in upper case": lambda: ("code", SAFE_CODE, {"language": "PYTHON"}, _code()[3]),
    "SQL": _sql,
    "SQL with its dialect": lambda: _sql(dialect="postgres"),
}

# Verdicts that are VERIFIED and not admitted: the engine proved the claim
# false, or the code unsafe.
NOT_ADMITTED = {
    "a false identity": lambda: _math("2 + 2 = 5"),
    "unsafe code": lambda: _code(UNSAFE_CODE),
}


# ---------------------------------------------------------------------------
# The issue: a signature alone vouches for nothing
# ---------------------------------------------------------------------------

def test_a_signed_admit_for_a_claim_the_engine_proves_false_is_blocked(fresh_service):
    """The reproduction in #733: "2 + 2 = 5", a made-up proof_ref, a valid
    signature over ADMIT. It was VERIFIED / ADMIT, naming the math engine."""
    claim = "2 + 2 = 5"
    real = verify_math_request(claim, {})
    assert (real.status.value, real.developer_fields["is_valid"], admission_decision(real).value) == ("VERIFIED", False, "BLOCKED")

    document = _document(claim, FAKE_PROOF, _sign("math", claim, FAKE_PROOF))
    fields = _fields(document)

    assert _decision(document) == ("BLOCKED", "DENY", NOT_REPRODUCED)
    assert fields["constraint_id"] == ATTESTED_NOT_REVERIFIED
    assert fields["attested_admission"] == "ADMIT"
    assert fields["attested_proof_ref"] == FAKE_PROOF
    assert "is_valid" not in fields
    assert document["context"]["proof"]["verifier"] == "TestVerifier", "it names no engine as its verifier"


def test_a_signed_admit_with_the_false_claims_own_proof_ref_is_verified_and_denied(fresh_service):
    """The signer knows the proof_ref the engine gives the false claim, and
    signs ADMIT over that. The engine reproduces the verdict, which is that
    the claim is false: VERIFIED, and not admitted, whatever the token says."""
    claim = "2 + 2 = 5"
    real = verify_math_request(claim, {})

    document = _document(claim, real.proof_ref, _sign("math", claim, real.proof_ref))
    fields = _fields(document)

    assert _decision(document) == ("VERIFIED", "DENY", REPRODUCED)
    assert fields["constraint_id"] == REVERIFIED
    assert fields["attested_admission"] == "ADMIT"
    assert "is_valid" not in fields
    assert document["context"]["proof"]["verifier"] == "math"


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
def test_a_signed_admit_for_a_statement_the_engine_does_not_admit_is_blocked(fresh_service, engine, query, inputs):
    document = _document(query, FAKE_PROOF, _sign(engine, query, FAKE_PROOF), inputs)

    assert _decision(document) == ("BLOCKED", "DENY", NOT_REPRODUCED)


def _reencoded(token, key, algorithm):
    """The claims of a token this server issued, under another key or algorithm."""
    is_valid, claims, error = get_attestation_service().verify_attestation(token)
    assert is_valid, error
    header = jwt.get_unverified_header(token)
    headers = {name: value for name, value in header.items() if name not in ("alg", "typ")}
    return jwt.encode(claims, key, algorithm=algorithm, headers=headers)


def test_the_issues_controls_are_still_blocked_before_any_engine_runs(fresh_service):
    """A token that does not verify never reaches the engine."""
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

    with patch("qwed_new.api.verification_context_routes.reverify", side_effect=AssertionError("an engine was asked")):
        for name, token in controls.items():
            document = _document(query, verdict.proof_ref, token, inputs)
            assert (document["verdict"], document["context"]["decision"]["admission"]) == ("BLOCKED", "DENY"), name
            assert "reverification" not in _fields(document), name


# ---------------------------------------------------------------------------
# A real verdict stands, and is admitted, by the engine
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("make", VERDICTS.values(), ids=VERDICTS.keys())
def test_a_verdict_the_engine_reproduces_and_admits_is_admitted(fresh_service, make):
    engine, query, inputs, verdict = make()
    assert admission_decision(verdict) is AdmissionDecision.ADMIT

    document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref), inputs)
    fields = _fields(document)

    assert _decision(document) == ("VERIFIED", "ADMIT", REPRODUCED)
    assert fields["constraint_id"] == REVERIFIED_ADMIT
    assert fields["is_valid"] is True
    assert fields["reverification"] == {"engine": engine, "outcome": REPRODUCED, "engine_admission": "ADMIT"}
    assert document["context"]["proof"]["verifier"] == engine


@pytest.mark.parametrize("make", NOT_ADMITTED.values(), ids=NOT_ADMITTED.keys())
@pytest.mark.parametrize("signed", ["BLOCKED", None, "ADMIT"], ids=["signs BLOCKED", "signs none", "signs ADMIT"])
def test_a_verdict_the_engine_reproduces_and_does_not_admit_is_verified_and_denied(fresh_service, make, signed):
    engine, query, inputs, verdict = make()
    assert (verdict.status.value, admission_decision(verdict).value) == ("VERIFIED", "BLOCKED")

    document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref, signed), inputs)
    fields = _fields(document)

    assert _decision(document) == ("VERIFIED", "DENY", REPRODUCED)
    assert fields["constraint_id"] == REVERIFIED
    assert "is_valid" not in fields
    assert fields.get("attested_admission") == signed, "recorded as signed, or not at all"
    assert fields["reverification"]["engine_admission"] == "BLOCKED"
    assert document["context"]["proof"]["verifier"] == engine


@pytest.mark.parametrize("signed", ["BLOCKED", None], ids=["signs BLOCKED", "signs none"])
def test_the_engines_admission_without_the_tokens_is_not_enough(fresh_service, signed):
    """Both are needed: the record of the decision, and the check."""
    engine, query, inputs, verdict = _code()
    assert admission_decision(verdict) is AdmissionDecision.ADMIT

    document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref, signed), inputs)

    assert _decision(document) == ("VERIFIED", "DENY", REPRODUCED)
    assert _fields(document)["constraint_id"] == REVERIFIED
    assert "is_valid" not in _fields(document)
    # What the engine's fresh result came to is kept, apart from the
    # document's own admission.
    assert _fields(document)["reverification"]["engine_admission"] == "ADMIT"


def _with_engine(name, run):
    """``run(statement, inputs)`` in place of the engine ``name``."""
    engine = dataclasses.replace(reverification._ENGINES[name], run=reverification._run_inline(run))
    return patch.dict(reverification._ENGINES, {name: engine})


def test_the_engine_is_run_once_for_each_verified_document(fresh_service):
    engine, query, inputs, verdict = _code()
    calls = []

    def counted(statement, given):
        calls.append((statement, dict(given)))
        return CodeVerifier().verify_code(statement, language="python")

    with _with_engine("code", counted):
        for admission in ("ADMIT", "BLOCKED", None):
            _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref, admission), inputs)

    assert calls == [(query, {})] * 3


def test_a_diagnostic_that_is_not_verified_runs_no_engine(fresh_service):
    token = _sign("code", SAFE_CODE, FAKE_PROOF)

    with patch("qwed_new.api.verification_context_routes.reverify", side_effect=AssertionError("an engine was asked")):
        for status in ("UNVERIFIABLE", "BLOCKED"):
            payload = DiagnosticVerificationContextRequest(
                query=SAFE_CODE, verifier="v", diagnostic={"status": status, "agent_message": "m"}, attestation_token=token,
            )
            document = create_verification_context_from_diagnostic(payload, tenant=TENANT, session=None)
            assert (document["verdict"], document["context"]["decision"]["admission"]) == (status, "DENY")


# ---------------------------------------------------------------------------
# The inputs: the wrong ones, missing ones and unknown ones reproduce nothing
# ---------------------------------------------------------------------------

def _wrong_inputs():
    code = _code()
    sql = _sql()
    postgres = _sql(dialect="postgres")
    # No context is applied to an identity (only to an expression with no
    # "=", which is never VERIFIED), so one that holds anything is refused
    # (#783), as is one of the wrong form.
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
        "maths with a context it does not apply": (math, {"context": {"domain": "real"}}, INPUTS_INVALID),
        "maths with an assumption": (math, {"context": {"assume": "x > 0"}}, INPUTS_INVALID),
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
    "maths with a context it does not apply", "maths with an assumption",
]


@pytest.mark.parametrize("name", WRONG_INPUT_NAMES)
def test_inputs_other_than_the_attested_runs_are_blocked(fresh_service, name):
    (engine, query, _inputs, verdict), inputs, outcome = _wrong_inputs()[name]

    document = _document(query, verdict.proof_ref, _sign(engine, query, verdict.proof_ref), inputs)

    assert _decision(document) == ("BLOCKED", "DENY", outcome)


def test_the_names_of_the_wrong_inputs_are_all_tested():
    assert sorted(WRONG_INPUT_NAMES) == sorted(_wrong_inputs())


@pytest.mark.parametrize("inputs", ["language=python", ["language"], 7, True], ids=repr)
def test_inputs_that_are_not_an_object_are_refused_by_the_request(inputs):
    with pytest.raises(ValidationError):
        DiagnosticVerificationContextRequest(query="q", verifier="v", diagnostic={}, engine_inputs=inputs)


@pytest.mark.parametrize("inputs", [["language"], "language=python", 7, ("language", "python")], ids=repr)
def test_reverify_itself_refuses_inputs_that_are_not_an_object(inputs):
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")

    assert reverify("code", SAFE_CODE, inputs, verdict.proof_ref).outcome == INPUTS_INVALID


@pytest.mark.parametrize("query", [None, 7, b"x = 1", ["x = 1"]], ids=repr)
def test_reverify_itself_refuses_a_statement_that_is_not_text(query):
    assert reverify("code", query, {}, FAKE_PROOF).outcome == INPUTS_INVALID


def test_a_statement_and_inputs_larger_than_a_verify_route_takes_are_refused_unrun():
    schema = "x" * MAX_ENGINE_REQUEST_CHARS
    ran = []

    with _with_engine("sql", lambda statement, given: ran.append(statement)):
        too_large = reverify("sql", SQL, {"schema_ddl": schema}, FAKE_PROOF)
        long_statement = reverify("sql", "x" * (MAX_ENGINE_REQUEST_CHARS + 1), {"schema_ddl": DDL}, FAKE_PROOF)
        within = reverify("sql", SQL, {"schema_ddl": "x" * 1000}, FAKE_PROOF)

    assert (too_large.outcome, long_statement.outcome) == (INPUTS_INVALID, INPUTS_INVALID)
    assert within.outcome == NOT_REPRODUCED
    assert ran == [SQL], "only the one within the bound reached the engine"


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

    with patch("qwed_new.api.verification_context_routes.reverify", side_effect=AssertionError("an engine was asked")):
        document = _document(changed, verdict.proof_ref, token, inputs)

    assert (document["verdict"], document["context"]["decision"]["admission"]) == ("BLOCKED", "DENY")


# ---------------------------------------------------------------------------
# Engines that cannot be run again: recorded, and blocked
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
def test_a_verdict_of_an_engine_that_cannot_run_again_is_recorded_and_blocked(fresh_service, engine):
    document = _document("2 + 2 = 4", FAKE_PROOF, _sign(engine, "2 + 2 = 4", FAKE_PROOF), {})
    fields = _fields(document)

    assert _decision(document) == ("BLOCKED", "DENY", ENGINE_NOT_RERUNNABLE)
    assert fields["constraint_id"] == ATTESTED_NOT_REVERIFIED
    assert fields["attested_admission"] == "ADMIT"
    assert fields["attested_proof_ref"] == FAKE_PROOF
    assert fields["reverification"] == {"engine": engine, "outcome": ENGINE_NOT_RERUNNABLE}
    assert fields["caller_supplied"]["developer_fields"] == {"is_valid": True}, "the caller's record is kept"
    assert document["context"]["proof"]["verifier"] == "TestVerifier"


@pytest.mark.parametrize("engine", [None, 7, ["math"], {"math": 1}, b"math", ""], ids=repr)
def test_an_engine_name_that_is_not_text_runs_nothing(engine):
    assert reverify(engine, "2 + 2 = 4", {}, FAKE_PROOF).outcome == ENGINE_NOT_RERUNNABLE


@pytest.mark.parametrize("signed", ["ADMIT", "BLOCKED", None], ids=["signs ADMIT", "signs BLOCKED", "signs none"])
def test_a_blocked_document_records_the_admission_as_the_token_signs_it(fresh_service, signed):
    """A signed BLOCKED (a natural-language answer whose translation was not
    verified, say) is not the same as a token that signs no admission."""
    token = _sign("natural_language", "the moon is cheese", FAKE_PROOF, signed)

    document = _document("the moon is cheese", FAKE_PROOF, token)

    assert _decision(document) == ("BLOCKED", "DENY", ENGINE_NOT_RERUNNABLE)
    assert _fields(document).get("attested_admission") == signed
    assert ("attested_admission" in _fields(document)) == (signed is not None)


def test_only_maths_code_and_sql_can_be_run_again():
    assert RERUNNABLE_ENGINES == {"math", "code", "sql"}


# ---------------------------------------------------------------------------
# State: an engine that fails, is busy or answers something else blocks
# ---------------------------------------------------------------------------

def _free_slots(slots):
    """How many slots are free now. Every slot it takes to count, it gives back."""
    taken = [slots.acquire(blocking=False) for _ in range(SLOTS_PER_ENGINE)]
    for _ in range(taken.count(True)):
        slots.release()
    return taken.count(True)


def _slots_come_free(slots, tries=100):
    """Whether every slot is free, waiting a little for a run that is ending."""
    for _ in range(tries):
        if _free_slots(slots) == SLOTS_PER_ENGINE:
            return True
        threading.Event().wait(0.05)
    return False


def _raises(statement, given):
    raise RuntimeError("engine down")


def _times_out(statement, given):
    raise TimeoutError


ENGINE_ANSWERS = {
    "it raises": (_raises, ENGINE_FAILED),
    "it times out": (_times_out, ENGINE_FAILED),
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
def test_an_engine_that_does_not_reproduce_the_result_blocks(fresh_service, run, outcome):
    engine, query, inputs, verdict = _code()
    token = _sign(engine, query, verdict.proof_ref)

    with _with_engine("code", run):
        document = _document(query, verdict.proof_ref, token, inputs)

    assert _decision(document) == ("BLOCKED", "DENY", outcome)


def test_a_fresh_result_reproduces_only_as_verified_with_the_attested_proof_ref():
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")
    unsafe = CodeVerifier().verify_code(UNSAFE_CODE, language="python")

    assert reverification._reproduces(verdict, verdict.proof_ref)
    assert reverification._reproduces(unsafe, unsafe.proof_ref), "VERIFIED as unsafe is a verdict the engine reproduces"
    assert not reverification._reproduces(verdict, FAKE_PROOF)
    assert not reverification._reproduces(verdict, unsafe.proof_ref)
    assert not reverification._reproduces(verdict, verdict.proof_ref.upper())
    assert not reverification._reproduces(verdict, verdict.proof_ref + " ")
    assert not reverification._reproduces(verdict, None)
    assert not reverification._reproduces(verdict, "")
    assert not reverification._reproduces(DiagnosticResult.blocked("no", {"constraint_id": "t"}), None)


def test_reproduced_and_admitted_are_two_things():
    safe = CodeVerifier().verify_code(SAFE_CODE, language="python")
    unsafe = CodeVerifier().verify_code(UNSAFE_CODE, language="python")

    reproduced_safe = reverify("code", SAFE_CODE, {}, safe.proof_ref)
    reproduced_unsafe = reverify("code", UNSAFE_CODE, {}, unsafe.proof_ref)
    another = reverify("code", UNSAFE_CODE, {}, safe.proof_ref)

    assert (reproduced_safe.outcome, reproduced_safe.admitted) == (REPRODUCED, True)
    assert (reproduced_unsafe.outcome, reproduced_unsafe.admitted) == (REPRODUCED, False)
    assert (another.outcome, another.admitted) == (NOT_REPRODUCED, False)


def test_code_that_does_not_finish_in_time_blocks_and_keeps_its_slot_until_it_ends(fresh_service, monkeypatch):
    # The real engine's verdict, and a token for it: with time, it is admitted.
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")
    token = _sign("code", SAFE_CODE, verdict.proof_ref)
    assert _decision(_document(SAFE_CODE, verdict.proof_ref, token))[1] == "ADMIT"
    real, release, ended = reverification._verify_code, threading.Event(), threading.Event()

    def held(statement, language):
        """The real engine, held until the test lets it go."""
        try:
            release.wait(10)
            return real(statement, language)
        finally:
            ended.set()

    monkeypatch.setattr(reverification, "_verify_code", held)
    monkeypatch.setattr(reverification, "CODE_VERIFY_TIMEOUT_SECONDS", 0.05)
    slots = reverification._ENGINES["code"].slots
    try:
        document = _document(SAFE_CODE, verdict.proof_ref, token)
        assert _decision(document) == ("BLOCKED", "DENY", ENGINE_FAILED)
        # The run is still going, so its slot is still taken.
        assert _free_slots(slots) == SLOTS_PER_ENGINE - 1
    finally:
        release.set()
    assert ended.wait(10)

    # Once it has ended, every slot is free again.
    monkeypatch.setattr(reverification, "_verify_code", real)
    monkeypatch.setattr(reverification, "CODE_VERIFY_TIMEOUT_SECONDS", 10.0)
    assert _slots_come_free(slots)
    assert _decision(_document(SAFE_CODE, verdict.proof_ref, token)) == ("VERIFIED", "ADMIT", REPRODUCED)


@pytest.mark.parametrize("make", [_math, _code, _sql], ids=["maths", "code", "SQL"])
def test_an_engine_with_every_slot_taken_refuses_at_once(fresh_service, make):
    engine, query, inputs, verdict = make()
    token = _sign(engine, query, verdict.proof_ref)
    slots = reverification._ENGINES[engine].slots
    ran = []

    for _ in range(SLOTS_PER_ENGINE):
        assert slots.acquire(blocking=False)
    try:
        with _with_engine(engine, lambda statement, given: ran.append(statement)):
            busy = reverify(engine, query, inputs, verdict.proof_ref)
        document = _document(query, verdict.proof_ref, token, inputs)
    finally:
        for _ in range(SLOTS_PER_ENGINE):
            slots.release()

    assert busy.outcome == ENGINE_BUSY
    assert ran == [], "nothing was queued or run"
    assert _decision(document) == ("BLOCKED", "DENY", ENGINE_BUSY)


@pytest.mark.parametrize("make", [_math, _code, _sql], ids=["maths", "code", "SQL"])
def test_a_run_gives_its_slot_back(fresh_service, make):
    engine, query, inputs, verdict = make()

    for _ in range(SLOTS_PER_ENGINE + 2):
        assert reverify(engine, query, inputs, verdict.proof_ref).outcome == REPRODUCED
    with _with_engine(engine, _raises):
        for _ in range(SLOTS_PER_ENGINE + 2):
            assert reverify(engine, query, inputs, verdict.proof_ref).outcome == ENGINE_FAILED

    # A code run frees its slot on its own thread, just after it answers.
    assert _slots_come_free(reverification._ENGINES[engine].slots)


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


def test_live_answers_are_admitted_with_their_inputs_and_blocked_without(client):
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

    assert _decision(_from_diagnostic(client, SQL, sql)) == ("BLOCKED", "DENY", INPUTS_INVALID)
    assert _decision(_from_diagnostic(client, SQL, postgres, {"schema_ddl": DDL})) == ("BLOCKED", "DENY", NOT_REPRODUCED)
    assert _decision(_from_diagnostic(client, SAFE_CODE, code, {"language": "javascript"})) == (
        "BLOCKED", "DENY", NOT_REPRODUCED,
    )


def test_a_live_answer_that_is_not_admitted_is_verified_and_denied(client):
    false = client.post("/verify/math", json={"expression": "2+2=5"}).json()
    unsafe = client.post("/verify/code", json={"code": UNSAFE_CODE}).json()

    for query, answer, engine in (("2+2=5", false, "math"), (UNSAFE_CODE, unsafe, "code")):
        assert (answer["status"], answer["admission"]) == ("VERIFIED", "BLOCKED")
        document = _from_diagnostic(client, query, answer)
        assert _decision(document) == ("VERIFIED", "DENY", REPRODUCED)
        assert _fields(document)["constraint_id"] == REVERIFIED
        assert document["context"]["proof"]["verifier"] == engine


def test_a_live_batch_items_answer_is_admitted(client):
    body = client.post("/verify/batch", json={"items": [{"type": "math", "query": "2+2=4"}]}).json()
    job = client.get("/verify/batch/" + body["job_id"]).json() if "items" not in body else body
    [item] = job["items"]
    answer = item["result"]
    assert (answer["status"], answer["admission"]) == ("VERIFIED", "ADMIT")

    assert _decision(_from_diagnostic(client, "2+2=4", answer)) == ("VERIFIED", "ADMIT", REPRODUCED)


def _document_claims(document):
    """The claims of a document's own attestation, checked against this server's key."""
    is_valid, claims, error = get_attestation_service().verify_attestation(
        document["attestation"], token_type=CONTEXT_TOKEN_TYPE,
    )
    assert is_valid, error
    return claims["qwed"]


def test_the_signed_document_carries_the_decision_the_engine_reached(client):
    code = client.post("/verify/code", json={"code": SAFE_CODE}).json()
    admitted = _from_diagnostic(client, SAFE_CODE, code)
    blocked = _from_diagnostic(client, SAFE_CODE, code, {"language": "javascript"})

    for document, verdict, admission in ((admitted, "VERIFIED", "ADMIT"), (blocked, "BLOCKED", "DENY")):
        claims = _document_claims(document)
        assert (claims["verdict"], claims["admission"]) == (verdict, admission)
        assert client.post("/verification-context/validate", json={"document": document}).json() == {"valid": True}


def test_the_routes_body_is_capped_with_room_for_the_diagnostic_and_its_token(client):
    cap = api_main._BODY_LIMITS["/verification-context/from-diagnostic"]
    verify_cap = api_main._BODY_LIMITS["/verify/sql"]
    over = {"query": "x" * (cap + 1), "verifier": "v", "diagnostic": {"status": "UNVERIFIABLE", "agent_message": "m"}}

    assert verify_cap < cap <= verify_cap + 65_536
    assert MAX_ENGINE_REQUEST_CHARS == verify_cap
    assert client.post("/verification-context/from-diagnostic", json=over).status_code == 413


# ---------------------------------------------------------------------------
# Property: VERIFIED and ADMIT only as the engine, asked directly, says
# ---------------------------------------------------------------------------

_SCHEMAS = st.sampled_from([DDL, DDL.lower(), "CREATE TABLE users (id INT);", "CREATE TABLE t (id INT);", "", " "])
_DIALECTS = st.sampled_from([
    "sqlite", "postgres", "mysql", "SQLITE", "sqlite ", "", "nosuch",
    # #556: spellings of a name, and what only looks like one.
    " SQLite\n", "postgresql", "PostgreSQL", "pg", "sqlite\u00a0", "\u0455qlite", "sql\u200bite", "duc\u212adb",
    "sqlite, normalization_strategy=lowercase",
])
_INPUTS = st.dictionaries(
    st.sampled_from(["schema_ddl", "dialect", "language", "context", "Schema_ddl", "schema_ddl "]),
    st.one_of(_SCHEMAS, _DIALECTS, st.none(), st.integers(0, 1), st.just({})),
    max_size=3,
)
_STATEMENTS = st.sampled_from([SQL, "SELECT name FROM users", "SELECT id FROM secrets", "DROP TABLE users", SQL + ";"])
_SIGNED = st.sampled_from(["ADMIT", "BLOCKED", None])


def _direct(query, inputs):
    """What the SQL engine says when asked directly, or None if it cannot be asked."""
    schema, dialect = inputs.get("schema_ddl"), inputs.get("dialect", "sqlite")
    if set(inputs) - {"schema_ddl", "dialect"} or not isinstance(schema, str) or not schema:
        return None
    if not isinstance(dialect, str) or not dialect:
        return None
    try:
        return SQLVerifier().verify_sql(query, schema, dialect=dialect)
    except Exception:  # noqa: BLE001 - an engine that raises reproduces nothing
        return None


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(query=_STATEMENTS, inputs=_INPUTS, signed=_SIGNED)
def test_property_a_document_is_verified_and_admitted_only_as_the_engine_says(fresh_service, query, inputs, signed):
    attested = SQLVerifier().verify_sql(SQL, DDL, dialect="sqlite").proof_ref
    token = _sign("sql", query, attested, signed)

    document = _document(query, attested, token, inputs)
    direct = _direct(query, inputs)
    reproduces = direct is not None and direct.status.value == "VERIFIED" and direct.proof_ref == attested
    admits = reproduces and signed == "ADMIT" and admission_decision(direct) is AdmissionDecision.ADMIT

    assert document["verdict"] == ("VERIFIED" if reproduces else "BLOCKED")
    assert document["context"]["decision"]["admission"] == ("ADMIT" if admits else "DENY")


# ---------------------------------------------------------------------------
# The SDK sends the inputs
# ---------------------------------------------------------------------------

def test_the_clients_send_engine_inputs_only_when_given(monkeypatch):
    import asyncio

    from qwed_sdk import QWEDAsyncClient, QWEDClient

    sent = []
    sync = QWEDClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)
    monkeypatch.setattr(sync, "_request", lambda method, endpoint, **kwargs: sent.append(kwargs["json"]) or {})
    sync.create_verification_context_from_diagnostic({"status": "VERIFIED"}, query=SQL, verifier="sql")
    sync.create_verification_context_from_diagnostic(
        {"status": "VERIFIED"}, query=SQL, verifier="sql", engine_inputs={"schema_ddl": DDL},
    )

    async def record(method, endpoint, **kwargs):
        sent.append(kwargs["json"])
        return {}

    async def run():
        client = QWEDAsyncClient(api_key="k", base_url="http://qwed.test", allow_insecure_http=True)
        monkeypatch.setattr(client, "_request", record)
        await client.create_verification_context_from_diagnostic({"status": "VERIFIED"}, query=SQL, verifier="sql")
        await client.create_verification_context_from_diagnostic(
            {"status": "VERIFIED"}, query=SQL, verifier="sql", engine_inputs={"schema_ddl": DDL, "dialect": "sqlite"},
        )

    asyncio.run(run())

    assert ["engine_inputs" in body for body in sent] == [False, True, False, True]
    assert sent[1]["engine_inputs"] == {"schema_ddl": DDL}
    assert sent[3]["engine_inputs"] == {"schema_ddl": DDL, "dialect": "sqlite"}


# ---------------------------------------------------------------------------
# Failures on the way to the engine still free its slot
# ---------------------------------------------------------------------------

def test_a_code_run_that_cannot_be_started_fails_and_frees_its_slot(monkeypatch):
    verdict = CodeVerifier().verify_code(SAFE_CODE, language="python")

    class NoThreads:
        def submit(self, *args, **kwargs):
            raise RuntimeError("cannot start a thread")

    monkeypatch.setattr(reverification, "_code_threads", NoThreads)
    for _ in range(SLOTS_PER_ENGINE + 2):
        assert reverify("code", SAFE_CODE, {}, verdict.proof_ref).outcome == ENGINE_FAILED
    monkeypatch.undo()

    assert reverify("code", SAFE_CODE, {}, verdict.proof_ref).outcome == REPRODUCED


def test_inputs_json_cannot_write_are_refused_unrun():
    ran = []

    with _with_engine("math", lambda statement, given: ran.append(statement)):
        outcome = reverify("math", "2 + 2 = 4", {"context": {"x": {1, 2}}}, FAKE_PROOF).outcome

    assert outcome == INPUTS_INVALID
    assert ran == []


def test_the_size_bound_counts_characters_not_their_json_escapes():
    """A schema of non-ASCII characters within the bound is run; escaped,
    each character would count as six and it would be refused."""
    schema = chr(0xE9) * (MAX_ENGINE_REQUEST_CHARS // 2)
    ran = []

    with _with_engine("sql", lambda statement, given: ran.append(len(given["schema_ddl"]))):
        outcome = reverify("sql", SQL, {"schema_ddl": schema}, FAKE_PROOF).outcome

    assert outcome == NOT_REPRODUCED
    assert ran == [len(schema)]


# ---------------------------------------------------------------------------
# The math worker's own refusals are recorded as what they were
# ---------------------------------------------------------------------------

def _pool_answers():
    from qwed_new.core import math_worker

    return {
        "at capacity": (math_worker.capacity_result, ENGINE_BUSY),
        "timed out": (lambda: math_worker.timeout_result(1.0), ENGINE_FAILED),
        "worker error": (math_worker._worker_error_result, ENGINE_FAILED),
        "out of memory": (math_worker._out_of_memory_result, ENGINE_FAILED),
    }


@pytest.mark.parametrize("name", ["at capacity", "timed out", "worker error", "out of memory"])
def test_a_math_job_the_pool_could_not_run_is_busy_or_failed_not_another_verdict(fresh_service, name):
    answer, outcome = _pool_answers()[name]
    engine, query, inputs, verdict = _math()
    token = _sign(engine, query, verdict.proof_ref)

    with patch("qwed_new.core.math_worker.run_math", return_value=answer()):
        document = _document(query, verdict.proof_ref, token, inputs)

    assert _decision(document) == ("BLOCKED", "DENY", outcome)
    assert _slots_come_free(reverification._ENGINES["math"].slots)


# ---------------------------------------------------------------------------
# The token says how its proof_ref was computed (#578)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("make", VERDICTS.values(), ids=VERDICTS.keys())
def test_a_token_from_before_578_is_checked_against_the_earlier_proof_ref(fresh_service, make):
    # Signed as releases before #578 signed it: the earlier proof_ref, and
    # no qwed.proof_encoding. The engine now computes another proof_ref,
    # but still the earlier one beside it, and that is compared.
    engine, query, inputs, verdict = make()
    assert verdict.legacy_proof_ref != verdict.proof_ref

    token = _sign(engine, query, verdict.legacy_proof_ref, proof_encoding=None)
    document = _document(query, verdict.legacy_proof_ref, token, inputs)

    assert _decision(document) == ("VERIFIED", "ADMIT", REPRODUCED)


@pytest.mark.parametrize("make", VERDICTS.values(), ids=VERDICTS.keys())
def test_the_encodings_cannot_be_mixed(fresh_service, make):
    engine, query, inputs, verdict = make()
    mixed = {
        "the new proof_ref, no encoding named": _sign(engine, query, verdict.proof_ref, proof_encoding=None),
        "the earlier proof_ref, the encoding named": _sign(engine, query, verdict.legacy_proof_ref),
    }
    refs = {
        "the new proof_ref, no encoding named": verdict.proof_ref,
        "the earlier proof_ref, the encoding named": verdict.legacy_proof_ref,
    }

    for name, token in mixed.items():
        document = _document(query, refs[name], token, inputs)
        assert _decision(document)[0] == "BLOCKED", name


@pytest.mark.parametrize("claim", [
    None, "", "Canonical-json-1", "canonical-json-1 ", "canonical_json_1", "canonical-json-2",
    "\u0441anonical-json-1", "canonical-json-1\u200b", 1, ["canonical-json-1"],
], ids=["null", "empty", "capital", "trailing space", "underscores", "another version", "cyrillic c",
        "zero-width", "a number", "a list"])
def test_a_token_that_names_another_encoding_reproduces_nothing(claim):
    verdict = CodeVerifier().verify_code(SAFE_CODE, "python")
    assert verdict.status.value == "VERIFIED"

    assert not reverification._reproduces(verdict, verdict.proof_ref, claim)
    assert not reverification._reproduces(verdict, verdict.legacy_proof_ref, claim)
    # The two the token can say:
    assert reverification._reproduces(verdict, verdict.proof_ref, PROOF_ENCODING)
    assert reverification._reproduces(verdict, verdict.legacy_proof_ref, reverification.UNNAMED_ENCODING)
