"""#578, gap 4: a row stores what its proof_ref is the hash of.

A row stored the result (developer fields and ``proof_ref``) but not the
evidence the ``proof_ref`` is the SHA-256 of, so the ``proof_ref`` could not
be rebuilt from the row; every string in the result was cut to 1,000
characters; and ``/verify/code`` stored the first 200 characters of the code
as the row's query.

Now:

- every VERIFIED result carries its pre-image (``proof_evidence``), and the
  row stores it up to 64,000 characters, with its length either way
  (``proof_evidence_chars``), both covered by the entry hash;
- ``/verify/code`` stores the whole code, as every other route stores its
  statement;
- strings in the result are kept whole while the row fits, and cut only when
  it does not.
"""

import hashlib
import json

import pytest
from sqlalchemy import inspect, text, update
from sqlmodel import Session, create_engine, select

from qwed_new.api.main import _MAX_LOG_RESULT_CHARS, _cap_log_result
from qwed_new.core import audit_logger as audit_module
from qwed_new.core.audit_logger import MAX_STORED_PROOF_EVIDENCE_CHARS
from qwed_new.core.diagnostics import PROOF_ENCODING_KEY, PROOF_EVIDENCE_KEY, DiagnosticResult
from qwed_new.core.models import VerificationLog
from qwed_new.core.route_diagnostics import natural_language_diagnostic
from qwed_new.core.schema_migrations import add_missing_columns
from tests.test_issue_320_logic_route_admission import client  # noqa: F401  (fixture)
from tests.test_issue_578_raw_translation import model  # noqa: F401  (fixture)

ORG_ID = 1


def _sha(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _rows(engine):
    with Session(engine) as session:
        return session.exec(select(VerificationLog).order_by(VerificationLog.id)).all()


def _set(engine, row_id, **fields):
    with engine.begin() as connection:
        connection.execute(update(VerificationLog).where(VerificationLog.id == row_id).values(**fields))


def _trail_valid():
    return audit_module.get_audit_logger().verify_audit_trail(ORG_ID)["valid"]


def _stored_proof_ref(row):
    return json.loads(row.result)["proof_ref"]


def _rebuilds(row):
    """The row's proof_ref, rebuilt from the row alone."""
    assert row.proof_evidence_chars == len(row.proof_evidence)
    assert _sha(row.proof_evidence) == _stored_proof_ref(row)


# ---------------------------------------------------------------- results carry it

def test_a_verified_result_carries_what_its_proof_ref_hashes():
    result = DiagnosticResult.verified("ok", {}, {"b": 1.0, "a": "\u00e9"})

    assert result.proof_evidence == '{"a":"\u00e9","b":1}'
    assert _sha(result.proof_evidence) == result.proof_ref
    assert "proof_evidence" not in result.to_dict()


@pytest.mark.parametrize("evidence", [{"x": float("inf")}, {"x": 2**63 - 1}], ids=["inf", "large int"])
def test_evidence_in_the_earlier_encoding_carries_that_text(evidence):
    result = DiagnosticResult.verified("ok", {}, evidence)

    assert result.proof_evidence == json.dumps(evidence, sort_keys=True)
    assert _sha(result.proof_evidence) == result.proof_ref


def test_a_result_without_a_proof_ref_carries_none():
    assert DiagnosticResult.blocked("no", {"constraint_id": "t"}).proof_evidence is None


# ---------------------------------------------------------------- routes store it

@pytest.mark.parametrize("path, body", [
    ("/verify/math", {"expression": "2 + 2 = 4"}),
    ("/verify/math", {"expression": "2 + 2 = 5"}),
    ("/verify/code", {"code": "x = 1 + 1", "language": "python"}),
    ("/verify/sql", {"query": "SELECT id FROM users", "schema_ddl": "CREATE TABLE users (id INT)"}),
], ids=["math", "math proven false", "code", "sql"])
def test_a_route_row_rebuilds_its_proof_ref(client, isolated_audit_chain, path, body):  # noqa: F811
    answer = client.post(path, json=body).json()

    (row,) = _rows(isolated_audit_chain)
    assert answer["status"] == "VERIFIED"
    _rebuilds(row)
    assert _stored_proof_ref(row) == answer["proof_ref"]
    assert _trail_valid()


def test_the_natural_language_row_rebuilds_its_proof_ref(client, isolated_audit_chain, model):  # noqa: F811
    answer = client.post("/verify/natural_language", json={"query": "What is 15% of 200?"}).json()

    (row,) = _rows(isolated_audit_chain)
    assert answer["status"] == "VERIFIED"
    _rebuilds(row)


def test_batch_rows_rebuild_their_proof_refs(client, isolated_audit_chain):  # noqa: F811
    client.post("/verify/batch", json={"items": [
        {"query": "2 + 2 = 4", "type": "math"},
        {"query": "x = 1", "type": "code"},
    ]})

    rows = _rows(isolated_audit_chain)
    assert len(rows) == 2
    for row in rows:
        stored = json.loads(row.result)["details"]["result"]
        assert row.proof_evidence_chars == len(row.proof_evidence)
        assert _sha(row.proof_evidence) == stored["proof_ref"]


def test_a_blocked_row_stores_no_evidence(client, isolated_audit_chain):  # noqa: F811
    client.post("/verify/math", json={"expression": "1/2(3+1)"})

    (row,) = _rows(isolated_audit_chain)
    assert (row.proof_evidence, row.proof_evidence_chars) == (None, None)


def test_the_code_row_stores_the_whole_code(client, isolated_audit_chain):  # noqa: F811
    code = "\n".join(f"value_{i} = {i}" for i in range(60))
    assert len(code) > 200

    client.post("/verify/code", json={"code": code, "language": "python"})

    (row,) = _rows(isolated_audit_chain)
    assert row.query == code
    assert code in json.loads(row.proof_evidence)["code"]


# ---------------------------------------------------------------- the bound

@pytest.mark.parametrize("chars, stored", [
    (0, True), (MAX_STORED_PROOF_EVIDENCE_CHARS - 1, True), (MAX_STORED_PROOF_EVIDENCE_CHARS, True),
    (MAX_STORED_PROOF_EVIDENCE_CHARS + 1, False), (MAX_STORED_PROOF_EVIDENCE_CHARS * 20, False),
], ids=["empty", "just under", "at", "just over", "far over"])
def test_evidence_is_stored_up_to_the_bound_and_its_length_always(isolated_audit_chain, chars, stored):
    evidence = "e" * chars
    audit_module.get_audit_logger().log_verification(
        ORG_ID, None, "q", {"status": "VERIFIED"}, True, "MATH", proof_evidence=evidence,
    )

    (row,) = _rows(isolated_audit_chain)
    assert row.proof_evidence == (evidence if stored else None)
    assert row.proof_evidence_chars == chars
    assert _trail_valid()


def test_the_bound_counts_characters_not_bytes(isolated_audit_chain):
    evidence = "\U0001f600" * MAX_STORED_PROOF_EVIDENCE_CHARS  # four bytes each
    audit_module.get_audit_logger().log_verification(
        ORG_ID, None, "q", {"status": "VERIFIED"}, True, "MATH", proof_evidence=evidence,
    )

    (row,) = _rows(isolated_audit_chain)
    assert row.proof_evidence == evidence


def test_evidence_that_is_not_text_is_refused(isolated_audit_chain):
    logger = audit_module.get_audit_logger()
    result = {"status": "VERIFIED"}
    with pytest.raises(audit_module.SecurityError):
        logger.log_verification(ORG_ID, None, "q", result, True, "MATH", proof_evidence={"a": 1})


# ---------------------------------------------------------------- the hash covers it

def _with_evidence(isolated_audit_chain, evidence='{"a":1}'):
    audit_module.get_audit_logger().log_verification(
        ORG_ID, None, "q", {"status": "VERIFIED", "proof_ref": _sha(evidence)}, True, "MATH",
        proof_evidence=evidence,
    )
    (row,) = _rows(isolated_audit_chain)
    return row


@pytest.mark.parametrize("fields", [
    {"proof_evidence": '{"a":2}'},
    {"proof_evidence": '{"a": 1}'},
    {"proof_evidence": '{"a":1}\n'},
    {"proof_evidence": '{"\u0430":1}'},
    {"proof_evidence": '{"a":1}\u200b'},
    {"proof_evidence": None},
    {"proof_evidence": ""},
    {"proof_evidence_chars": 8},
    {"proof_evidence_chars": None},
    {"proof_evidence": None, "proof_evidence_chars": None},
], ids=["another value", "spacing", "trailing newline", "cyrillic a", "zero-width space", "cleared", "empty",
        "another length", "length cleared", "both cleared"])
def test_any_change_to_the_stored_evidence_breaks_the_chain(isolated_audit_chain, fields):
    row = _with_evidence(isolated_audit_chain)

    _set(isolated_audit_chain, row.id, **fields)
    assert not _trail_valid()

    _set(isolated_audit_chain, row.id, proof_evidence='{"a":1}', proof_evidence_chars=7)
    assert _trail_valid()


def test_a_row_hashed_before_the_evidence_was_stored_still_verifies(isolated_audit_chain):
    logger = audit_module.get_audit_logger()
    logger.log_verification(ORG_ID, None, "q", {"status": "VERIFIED"}, True, "MATH")
    (row,) = _rows(isolated_audit_chain)
    old_hash = logger._compute_hash(logger._reconstruct_pre_evidence_log_data(row))
    _set(isolated_audit_chain, row.id, entry_hash=old_hash, hmac_signature=logger._compute_hmac(old_hash))

    assert _trail_valid()

    # Giving such a row evidence later is caught: no older shape covers it.
    _set(isolated_audit_chain, row.id, proof_evidence='{"a":1}', proof_evidence_chars=7)
    assert not _trail_valid()
    _set(isolated_audit_chain, row.id, proof_evidence=None, proof_evidence_chars=7)
    assert not _trail_valid()


# ---------------------------------------------------------------- from the control plane

def _control_plane_result(evidence, proof_ref):
    diagnostic = {"status": "VERIFIED", "agent_message": "m", "developer_fields": {}, "proof_ref": proof_ref}
    return {"diagnostic": diagnostic, PROOF_ENCODING_KEY: None, PROOF_EVIDENCE_KEY: evidence}


@pytest.mark.parametrize("evidence", [
    '{"a":2}', '{"a": 1}', '{"a":1} ', "", None, 1, {"a": 1}, "lone \ud800",
], ids=["another value", "spacing", "trailing space", "empty", "none", "a number", "a dict", "lone surrogate"])
def test_evidence_that_does_not_hash_to_the_proof_ref_is_not_carried(evidence):
    assert natural_language_diagnostic(_control_plane_result(evidence, _sha('{"a":1}'))).proof_evidence is None
    assert natural_language_diagnostic(_control_plane_result('{"a":1}', _sha('{"a":1}'))).proof_evidence == '{"a":1}'


# ---------------------------------------------------------------- strings in the result

def test_a_long_string_is_kept_whole_while_the_row_fits():
    result = {"status": "VERIFIED", "dsl": "x" * 5_000}

    assert json.loads(_cap_log_result(result)) == result


def test_a_row_that_does_not_fit_keeps_its_structure_with_strings_cut():
    result = {"status": "VERIFIED", "proof_ref": _sha("x"), "blob": "A" * (_MAX_LOG_RESULT_CHARS + 1000)}

    stored = json.loads(_cap_log_result(result))
    assert (stored["status"], stored["proof_ref"]) == ("VERIFIED", _sha("x"))
    assert stored["blob"].endswith("...[truncated]")


# ---------------------------------------------------------------- an existing database

def test_the_migration_adds_both_columns_null_on_existing_rows(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE verificationlog (id INTEGER PRIMARY KEY, organization_id INTEGER)"))
        connection.execute(text("INSERT INTO verificationlog (id, organization_id) VALUES (1, 1)"))

    added = add_missing_columns(engine)

    assert {"verificationlog.proof_evidence", "verificationlog.proof_evidence_chars"} <= set(added)
    assert {"proof_evidence", "proof_evidence_chars"} <= {c["name"] for c in inspect(engine).get_columns("verificationlog")}
    with engine.connect() as connection:
        nulls = connection.execute(text(
            "SELECT proof_evidence IS NULL AND proof_evidence_chars IS NULL FROM verificationlog WHERE id = 1"
        )).scalar()
    assert nulls == 1
