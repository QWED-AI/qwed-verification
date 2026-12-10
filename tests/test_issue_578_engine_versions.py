"""#578, gap 2: each audit row records the engine releases its server had installed.

A row carried ``verifier_version`` (QWED's own, #484) and nothing about the
SymPy, SQLGlot or z3-solver release, so a verdict could not be re-checked
against the engines that made it: within the ranges ``pyproject.toml`` allows
(#583), one QWED version can run different releases.

Now the audit logger stores ``engine_versions``, the Python, SymPy, SQLGlot
and z3-solver releases of the process, as canonical JSON text, and the entry
hash covers that text. Rows written before this change have null and still
verify. ``/audit/logs``, the log detail and the CSV exports return the
stored text.
"""

import csv
import hashlib
import io
import json
import platform
from importlib import metadata
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session, SQLModel, create_engine, select

from qwed_new.api import main as api_main
from qwed_new.auth.security import create_access_token
from qwed_new.core import audit_logger as audit_module
from qwed_new.core import engine_versions as engine_module
from qwed_new.core import schema_migrations
from qwed_new.core.models import Organization, User, VerificationLog
from qwed_new.core.schema_migrations import add_missing_columns
from qwed_new.core.tenant_context import TenantContext

ORG_ID = 1
NAMES = ("python", "sqlglot", "sympy", "z3-solver")


@pytest.fixture
def client(isolated_audit_chain):
    SQLModel.metadata.create_all(isolated_audit_chain)
    with Session(isolated_audit_chain) as session:
        session.add(Organization(id=ORG_ID, name="acme", display_name="Acme"))
        session.add(User(id=1, email="owner@acme.example.com", password_hash="x", organization_id=ORG_ID, role="owner"))
        session.commit()
    tenant = TenantContext(organization_id=ORG_ID, organization_name="Acme", tier="free", api_key="k")

    def session_for_request():
        with Session(isolated_audit_chain) as session:
            yield session

    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: tenant
    api_main.app.dependency_overrides[api_main.get_session] = session_for_request
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


def _rows(engine):
    with Session(engine) as session:
        return session.exec(select(VerificationLog).order_by(VerificationLog.id)).all()


def _owner():
    return {"Authorization": f"Bearer {create_access_token({'sub': '1'})}"}


def _set(engine, row_id, **fields):
    # A plain SQL UPDATE, as tampering would be.
    with engine.begin() as connection:
        connection.execute(update(VerificationLog).where(VerificationLog.id == row_id).values(**fields))


def _trail_valid(org_id=ORG_ID):
    return audit_module.get_audit_logger().verify_audit_trail(org_id)["valid"]


def _append(query="q"):
    audit_module.get_audit_logger().log_verification(ORG_ID, None, query, {"status": "VERIFIED"}, True, "MATH")


# ---------------------------------------------------------------- what is stored

def test_a_route_stores_the_installed_releases(client, isolated_audit_chain):
    assert client.post("/verify/math", json={"expression": "2+2=4"}).status_code == 200

    (row,) = _rows(isolated_audit_chain)
    stored = json.loads(row.engine_versions)
    assert tuple(stored) == NAMES
    assert stored["python"] == platform.python_version()
    for name in ("sympy", "sqlglot", "z3-solver"):
        assert stored[name] == metadata.version(name)
    assert _trail_valid()


def test_the_stored_text_is_canonical_json(isolated_audit_chain):
    _append()
    (row,) = _rows(isolated_audit_chain)

    assert row.engine_versions == json.dumps(json.loads(row.engine_versions), sort_keys=True, separators=(",", ":"))


def test_a_row_written_outside_a_request_names_them_too(isolated_audit_chain):
    # Unlike latency, the releases do not depend on a request.
    _append()
    (row,) = _rows(isolated_audit_chain)

    assert row.engine_versions == engine_module.engine_versions()


def test_an_engine_that_is_not_installed_is_null():
    real = metadata.version

    def without_sqlglot(name):
        if name == "sqlglot":
            raise metadata.PackageNotFoundError(name)
        return real(name)

    engine_module.engine_versions.cache_clear()
    try:
        with patch.object(engine_module.metadata, "version", without_sqlglot):
            stored = json.loads(engine_module.engine_versions())
    finally:
        engine_module.engine_versions.cache_clear()

    assert stored["sqlglot"] is None
    assert stored["sympy"] == real("sympy")


def test_they_are_not_read_from_the_stored_result(isolated_audit_chain):
    # The result is the verifier's; a key of that name in it changes nothing.
    audit_module.get_audit_logger().log_verification(
        ORG_ID, None, "q", {"status": "VERIFIED", "engine_versions": {"sympy": "0.0.1"}}, True, "MATH",
    )
    (row,) = _rows(isolated_audit_chain)

    assert json.loads(row.engine_versions)["sympy"] == metadata.version("sympy")


# ---------------------------------------------------------------- the hash covers it

def _edits(stored: str) -> dict[str, str | None]:
    versions = json.loads(stored)
    sympy = versions["sympy"]
    return {
        "another release": stored.replace(f'"sympy":"{sympy}"', '"sympy":"0.0.1"'),
        "cleared": None,
        "empty": "",
        "an engine dropped": json.dumps({k: v for k, v in versions.items() if k != "sqlglot"},
                                        sort_keys=True, separators=(",", ":")),
        "same values, spaced": json.dumps(versions, sort_keys=True),
        "same values, reordered": json.dumps(dict(reversed(list(versions.items()))), separators=(",", ":")),
        "upper-case name": stored.replace('"sympy"', '"SYMPY"'),
        "Cyrillic look-alike in a name": stored.replace('"sympy"', '"s\u0443mpy"'),
        "zero-width space in a release": stored.replace(f'"{sympy}"', f'"{sympy}\u200b"'),
        "trailing newline": stored + "\n",
    }


@pytest.mark.parametrize("edit", list(_edits('{"python":"3.12.1","sqlglot":"1","sympy":"1.14.0","z3-solver":"4"}')))
def test_any_edit_of_the_stored_text_breaks_the_chain(isolated_audit_chain, edit):
    _append()
    (row,) = _rows(isolated_audit_chain)
    stored = row.engine_versions

    _set(isolated_audit_chain, row.id, engine_versions=_edits(stored)[edit])
    assert not _trail_valid()

    _set(isolated_audit_chain, row.id, engine_versions=stored)
    assert _trail_valid()


def test_a_row_hashed_before_they_were_covered_still_verifies(isolated_audit_chain):
    # Rewrite a row's hash as a release before #578 wrote it: no
    # engine_versions in the row or in the hashed payload.
    logger = audit_module.get_audit_logger()
    _append()
    (row,) = _rows(isolated_audit_chain)
    row.engine_versions = None
    old_hash = logger._compute_hash(logger._reconstruct_pre_engine_log_data(row))
    _set(isolated_audit_chain, row.id, entry_hash=old_hash, hmac_signature=logger._compute_hmac(old_hash),
         engine_versions=None)

    assert _trail_valid()

    # Giving such a row engine versions later is caught: no older shape covers them.
    _set(isolated_audit_chain, row.id, engine_versions=engine_module.engine_versions())
    assert not _trail_valid()


def test_a_row_from_between_528_and_578_with_a_latency_still_verifies(isolated_audit_chain):
    # Hashed as those releases hashed it, written out field by field rather
    # than through the verifier's own helper: latency covered, no
    # engine_versions key.
    logger = audit_module.get_audit_logger()
    _append()
    (row,) = _rows(isolated_audit_chain)
    # Written outside a request: no caller key, no admission.
    assert (row.api_key_id, row.admission) == (None, None)
    payload = {
        "organization_id": row.organization_id,
        "user_id": row.user_id,
        "query": row.query,
        "result": json.loads(row.result),
        "is_verified": row.is_verified,
        "domain": row.domain,
        "timestamp": audit_module._canonical_ts(row.timestamp).isoformat(),
        "previous_hash": row.previous_hash,
        "raw_llm_output": row.raw_llm_output,
        "api_key_id": None,
        "verifier_version": row.verifier_version,
        "admission": None,
        "latency_ms": 42,
    }
    old_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    _set(isolated_audit_chain, row.id, latency_ms=42, engine_versions=None,
         entry_hash=old_hash, hmac_signature=logger._compute_hmac(old_hash))

    assert _trail_valid()

    _set(isolated_audit_chain, row.id, latency_ms=43)
    assert not _trail_valid()


def test_the_next_row_chains_onto_an_older_head(isolated_audit_chain):
    # An organisation whose newest row an older release wrote keeps appending.
    logger = audit_module.get_audit_logger()
    _append("old")
    (row,) = _rows(isolated_audit_chain)
    row.engine_versions = None
    old_hash = logger._compute_hash(logger._reconstruct_pre_engine_log_data(row))
    _set(isolated_audit_chain, row.id, entry_hash=old_hash, hmac_signature=logger._compute_hmac(old_hash),
         engine_versions=None)
    logger._last_hash_by_org[ORG_ID] = old_hash

    _append("new")

    old, new = _rows(isolated_audit_chain)
    assert new.previous_hash == old.entry_hash
    assert new.engine_versions is not None
    assert _trail_valid()


# ---------------------------------------------------------------- what the routes return

def test_audit_logs_return_the_stored_text_and_null_on_an_older_row(client, isolated_audit_chain):
    _append("current")
    _append("older")
    current, older = _rows(isolated_audit_chain)
    _set(isolated_audit_chain, older.id, engine_versions=None)

    logs = client.get("/audit/logs", headers=_owner()).json()["logs"]
    by_query = {log["request_input"]: log["engine_versions"] for log in logs}

    assert by_query == {"current": current.engine_versions, "older": None}
    detail = client.get(f"/audit/logs/{current.id}", headers=_owner()).json()
    assert detail["engine_versions"] == current.engine_versions


def test_the_log_detail_and_csv_carry_the_proof_evidence(client, isolated_audit_chain):
    # #578, gap 4: what the row's proof_ref hashes, and its length.
    audit_module.get_audit_logger().log_verification(
        ORG_ID, None, "q", {"status": "VERIFIED"}, True, "MATH", proof_evidence='{"a":1}',
    )
    _append("without")
    with_evidence, without = _rows(isolated_audit_chain)

    detail = client.get(f"/audit/logs/{with_evidence.id}", headers=_owner()).json()
    assert (detail["proof_evidence"], detail["proof_evidence_chars"]) == ('{"a":1}', 7)
    detail = client.get(f"/audit/logs/{without.id}", headers=_owner()).json()
    assert (detail["proof_evidence"], detail["proof_evidence_chars"]) == (None, None)

    rows = {r["Query"]: r for r in csv.DictReader(io.StringIO(client.get("/audit/export", headers=_owner()).text))}
    assert (rows["q"]["Proof Evidence"], rows["q"]["Proof Evidence Chars"]) == ('{"a":1}', "7")
    assert (rows["without"]["Proof Evidence"], rows["without"]["Proof Evidence Chars"]) == ("", "")


def test_the_csv_export_carries_them(client, isolated_audit_chain):
    _append()
    (row,) = _rows(isolated_audit_chain)

    rows = list(csv.DictReader(io.StringIO(client.get("/audit/export", headers=_owner()).text)))

    assert [r["Engine Versions"] for r in rows] == [row.engine_versions]


# ---------------------------------------------------------------- an existing database

def test_the_migration_adds_the_column(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE verificationlog (id INTEGER PRIMARY KEY, organization_id INTEGER, query VARCHAR)"
        ))
        connection.execute(text("INSERT INTO verificationlog (id, organization_id, query) VALUES (1, 1, 'old')"))

    added = add_missing_columns(engine)

    assert "verificationlog.engine_versions" in added
    assert "engine_versions" in {c["name"] for c in inspect(engine).get_columns("verificationlog")}
    # The existing row has SQL NULL, not a default: only a null field lets
    # an older row match the hash shapes before #578.
    with engine.connect() as connection:
        assert connection.execute(text("SELECT engine_versions IS NULL FROM verificationlog WHERE id = 1")).scalar() == 1


def _old_table(tmp_path, *extra_columns):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    columns = ", ".join(("id INTEGER PRIMARY KEY", "organization_id INTEGER", *extra_columns))
    with engine.begin() as connection:
        connection.execute(text(f"CREATE TABLE verificationlog ({columns})"))
    return engine


def test_a_column_another_process_added_first_is_not_an_error(tmp_path):
    # Two workers start together: both saw it missing, the other added it.
    engine = _old_table(tmp_path, "engine_versions VARCHAR")
    real = schema_migrations._columns
    calls = []

    def stale_then_real(engine_, table):
        calls.append(table)
        present = real(engine_, table)
        return present - {"engine_versions"} if len(calls) == 1 else present

    with patch.object(schema_migrations, "_columns", stale_then_real):
        added = add_missing_columns(engine)

    assert "verificationlog.engine_versions" not in added
    assert "verificationlog.latency_ms" in added  # the others are still added


def test_an_alter_that_fails_for_another_reason_still_raises(tmp_path):
    engine = _old_table(tmp_path)
    with patch.object(schema_migrations, "ADDED_COLUMNS", {"verificationlog": [("bad", "NOT A TYPE (")]}):
        with pytest.raises(SQLAlchemyError):
            add_missing_columns(engine)
