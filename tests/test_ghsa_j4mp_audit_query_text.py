"""GHSA-j4mp-cg2p-3fpf: a statement that is not text must not reach the audit chain.

/verify/math, /verify/code, /verify/sql, /verify/fact and /verify/batch
took the statement from a plain object. A number or a boolean sent there
was hashed as itself and stored as its text, so the row never verified
again, and the organisation could append nothing more: every later
verification was answered 500.
"""

import json
import math
import re
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings, strategies as st
from sqlmodel import Session, select

import qwed_new.api.main as api_main
from qwed_new.api.request_text import batch_items_refusal
from qwed_new.core import attestation
from qwed_new.core import audit_logger as audit_module
from qwed_new.core.attestation import SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV
from qwed_new.core.audit_logger import SecurityError, get_audit_logger
from qwed_new.core.audit_query_text import stored_query_readings
from qwed_new.core.batch import BatchVerificationService
from qwed_new.core.models import VerificationLog

ORG = 123
TENANT = MagicMock(organization_id=ORG, api_key=MagicMock(name="k"), user_id=456)


@pytest.fixture()
def client(isolated_audit_chain, monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: TENANT
    api_main.app.dependency_overrides[api_main.get_session] = lambda: MagicMock()
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app, raise_server_exceptions=False)
    finally:
        api_main.app.dependency_overrides.clear()


def _rows(engine):
    with Session(engine) as session:
        return session.exec(select(VerificationLog).order_by(VerificationLog.id)).all()


def _all_valid(engine):
    logger = get_audit_logger()
    with Session(engine) as session:
        rows = session.exec(select(VerificationLog).order_by(VerificationLog.id)).all()
        return [logger.verify_log_entry(row.id, session)["valid"] for row in rows]


VALID = {
    "/verify/math": {"expression": "2 + 2 = 4"},
    "/verify/code": {"code": "x = 1", "language": "python"},
    "/verify/sql": {"query": "SELECT a FROM t", "schema_ddl": "CREATE TABLE t (a INT)", "dialect": "sqlite"},
    "/verify/fact": {"claim": "a", "context": "c"},
}
STATEMENTS = [
    ("/verify/math", "expression"), ("/verify/code", "code"), ("/verify/sql", "query"),
    ("/verify/sql", "schema_ddl"), ("/verify/fact", "claim"), ("/verify/fact", "context"),
]
NOT_TEXT = {
    "7": 7, "-1": -1, "true": True, "2.5": 2.5, "10**30": 10**30, "1e100": 1e100,
    "a list": [1], "an empty list": [], "a list of text": ["2 + 2 = 4"], "an object": {"a": 1}, "an empty object": {},
}
# What the routes have always answered "Missing" for.
MISSING = {"null": None, "empty": "", "0": 0, "0.0": 0.0, "false": False}


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("route, field", STATEMENTS, ids=[f"{route} {field}" for route, field in STATEMENTS])
@pytest.mark.parametrize("value", NOT_TEXT.values(), ids=NOT_TEXT.keys())
def test_a_statement_that_is_not_text_is_refused_and_the_chain_goes_on(client, isolated_audit_chain, route, field, value):
    assert client.post(route, json=VALID[route]).status_code == 200

    answer = client.post(route, json={**VALID[route], field: value})

    assert (answer.status_code, answer.json()) == (400, {"detail": f"'{field}' must be text"})
    # Nothing was written for it, and the organisation still verifies.
    assert len(_rows(isolated_audit_chain)) == 1
    assert client.post(route, json=VALID[route]).status_code == 200
    assert client.post("/verify/math", json=VALID["/verify/math"]).status_code == 200
    assert _all_valid(isolated_audit_chain) == [True, True, True]


@pytest.mark.parametrize("route, field", STATEMENTS, ids=[f"{route} {field}" for route, field in STATEMENTS])
@pytest.mark.parametrize("value", MISSING.values(), ids=MISSING.keys())
def test_a_missing_statement_is_answered_as_before(client, route, field, value):
    answer = client.post(route, json={**VALID[route], field: value})

    detail = "Missing 'claim' or 'context'" if route == "/verify/fact" else f"Missing '{field}'"
    assert (answer.status_code, answer.json()) == (400, {"detail": detail})
    body = dict(VALID[route])
    del body[field]
    assert client.post(route, json=body).json() == {"detail": detail}


def test_a_json_nan_is_refused(client):
    # Python's json reads the bare word NaN, which no JSON text may hold.
    answer = client.post("/verify/math", content=b'{"expression": NaN}', headers={"content-type": "application/json"})

    assert (answer.status_code, answer.json()) == (400, {"detail": "'expression' must be text"})


@pytest.mark.parametrize("text", [
    "7", "true", "1", "0", "2.5", "{1}", "[1]", "null", "NaN", "1e100", " 7 ", "７", "7\u200b",
], ids=lambda text: repr(text))
def test_text_that_looks_like_another_value_is_still_text(client, isolated_audit_chain, text):
    # Text is verified as the text it is: the engine answers for it, its
    # row is written, and the chain goes on.
    answer = client.post("/verify/math", json={"expression": text})

    assert answer.status_code == 200
    assert client.post("/verify/math", json=VALID["/verify/math"]).status_code == 200
    rows = _rows(isolated_audit_chain)
    assert [row.query for row in rows][0] == text
    assert _all_valid(isolated_audit_chain) == [True, True]


BATCH_NOT_TEXT = {**NOT_TEXT, "0": 0, "false": False, "null": None}


@pytest.mark.parametrize("value", BATCH_NOT_TEXT.values(), ids=BATCH_NOT_TEXT.keys())
@pytest.mark.parametrize("position", [0, 1], ids=["first item", "second item"])
def test_a_batch_with_an_item_whose_query_is_not_text_is_refused_whole(client, isolated_audit_chain, value, position):
    items = [{"query": "1 + 1 = 2", "type": "math"}, {"query": "2 + 2 = 4", "type": "math"}]
    items[position] = {"query": value, "type": "math"}

    answer = client.post("/verify/batch", json={"items": items})

    assert (answer.status_code, answer.json()) == (400, {"detail": f"Item {position}: 'query' must be text"})
    assert _rows(isolated_audit_chain) == []
    assert client.post("/verify/math", json=VALID["/verify/math"]).status_code == 200


@pytest.mark.parametrize("kind", ["maths", "", "MATH", " math", 7, None, True, ["math"], {"a": 1}], ids=repr)
def test_a_batch_item_of_no_known_type_is_refused(client, kind):
    # It was a 500 from the middle of the route.
    answer = client.post("/verify/batch", json={"items": [{"query": "1 + 1 = 2", "type": kind}]})

    assert (answer.status_code, answer.json()) == (400, {"detail": "Item 0: unknown 'type'"})


def test_a_batch_of_text_items_is_taken_as_before(client, isolated_audit_chain):
    answer = client.post("/verify/batch", json={"items": [
        {"query": "1 + 1 = 2", "type": "math"}, {"query": "7", "type": "math"}, {"type": "math"}, {"query": ""},
    ]})

    assert answer.status_code == 200
    assert len(answer.json()["items"]) == 4
    assert all(_all_valid(isolated_audit_chain))


def test_the_batch_check_itself():
    assert batch_items_refusal([{"query": "a"}, {"query": "b", "type": "sql"}, {}]) is None
    assert batch_items_refusal([{"query": "a"}, 7]) == "Item 1 must be an object"
    assert batch_items_refusal([{"query": b"a"}]) == "Item 0: 'query' must be text"


def test_the_batch_service_refuses_a_query_that_is_not_text():
    # For a caller of the library, who does not come through the route.
    with pytest.raises(ValueError, match="Batch item 1: 'query' must be text"):
        BatchVerificationService().create_job(1, [{"query": "a", "type": "math"}, {"query": 7, "type": "math"}])


# ---------------------------------------------------------------------------
# The logger: whoever calls it
# ---------------------------------------------------------------------------

def _log(query="2 + 2 = 4", **fields):
    return get_audit_logger().log_verification(**{
        "organization_id": ORG, "user_id": None, "query": query, "result": {"status": "VERIFIED"},
        "is_verified": True, "domain": "MATH", **fields,
    })


@pytest.mark.parametrize("query", [7, True, False, 0, 2.5, [1], {"a": 1}, None, b"2 + 2 = 4", ("a",)], ids=repr)
def test_the_logger_refuses_a_query_that_is_not_text(isolated_audit_chain, query):
    _log()

    with pytest.raises(SecurityError, match="query must be text"):
        _log(query)

    assert len(_rows(isolated_audit_chain)) == 1
    _log()
    assert _all_valid(isolated_audit_chain) == [True, True]


@pytest.mark.parametrize("output", [7, True, [1], {"a": 1}, b"x"], ids=repr)
def test_the_logger_refuses_model_output_that_is_not_text(isolated_audit_chain, output):
    with pytest.raises(SecurityError, match="model output must be text"):
        _log(raw_llm_output=output)

    assert _rows(isolated_audit_chain) == []


@pytest.mark.parametrize("fields", [
    {"is_verified": 1}, {"is_verified": "yes"}, {"domain": 7}, {"admission": 7}, {"admission": True},
], ids=repr)
def test_a_row_that_would_not_verify_as_stored_is_never_committed(isolated_audit_chain, fields):
    # Whatever else is hashed as one thing and stored as another: the row
    # is read back and checked before it becomes the head of the chain.
    _log()

    with pytest.raises(Exception):
        _log(**fields)

    assert len(_rows(isolated_audit_chain)) == 1
    _log()
    assert _all_valid(isolated_audit_chain) == [True, True]


@settings(max_examples=60, deadline=None)
@given(query=st.one_of(
    st.text(max_size=40),
    st.sampled_from(["7", "0", "1", "true", "false", "2.5", "{1}", "{a,b}", "NaN", "-1", "1e+100", "{}", "{NULL}"]),
    st.integers().map(str), st.floats(allow_nan=False).map(repr),
))
def test_property_any_text_is_appended_and_verifies(query):
    from sqlmodel import SQLModel, create_engine

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    SQLModel.metadata.create_all(engine, tables=[VerificationLog.__table__])
    with patch.object(audit_module, "engine", engine), patch.object(audit_module, "_default_logger", None):
        try:
            _log(query)
        except Exception:
            # Text the database cannot hold (a lone surrogate): nothing is
            # written, and the chain goes on.
            assert _rows(engine) == []
        _log()
        assert all(_all_valid(engine))
    engine.dispose()


# ---------------------------------------------------------------------------
# A chain that was already broken can be appended to again
# ---------------------------------------------------------------------------

def _sqlite_text(value):
    """What SQLite itself stores for a value in a text column."""
    with closing(sqlite3.connect(":memory:")) as database:
        database.execute("CREATE TABLE log (query VARCHAR NOT NULL)")
        database.execute("INSERT INTO log VALUES (?)", (value,))
        return database.execute("SELECT query FROM log").fetchone()[0]


def _is_stored_as(value, stored):
    """A database stores a float as exactly this text: SQLite when asked,
    PostgreSQL as a numeric of its repr, or as a float8."""
    numeric = "0.0" if value == 0 else format(Decimal(repr(value)), "f")
    mantissa, _, exponent = repr(value).partition("e")
    float8 = {f"{mantissa}e{exponent}", mantissa.removesuffix(".0") if not exponent else None}
    if 1e15 <= abs(value) < 1e16:
        float8 = {f"{value:.16e}", re.sub(r"\.?0+e", "e", f"{value:.15e}")}
    return stored in {_sqlite_text(value), numeric} | float8


def _write_as_before_the_fix(engine, sent, stored):
    """The row 17.0.1 and earlier wrote for a query that was not text: the
    hash covers what was sent, the column holds what the database made of
    it."""
    logger = get_audit_logger()
    with Session(engine) as session:
        head = logger._get_latest_log(session, organization_id=ORG)
        previous = head.entry_hash if head is not None else None
        timestamp = datetime.now(timezone.utc)
        result = {"status": "BLOCKED"}
        data = {
            "organization_id": ORG, "user_id": None, "query": sent, "result": result, "is_verified": False,
            "domain": "MATH", "timestamp": timestamp.isoformat(), "previous_hash": previous, "raw_llm_output": None,
            "api_key_id": None, "verifier_version": "17.0.1", "admission": "BLOCKED", "latency_ms": None,
            "engine_versions": None, "proof_evidence": None, "proof_evidence_chars": None,
        }
        entry_hash = logger._compute_hash(data)
        session.add(VerificationLog(
            organization_id=ORG, user_id=None, query=stored, result=json.dumps(result), is_verified=False,
            domain="MATH", timestamp=timestamp, entry_hash=entry_hash, hmac_signature=logger._compute_hmac(entry_hash),
            previous_hash=previous, verifier_version="17.0.1", admission="BLOCKED",
        ))
        session.commit()
    logger._last_hash_by_org[ORG] = entry_hash


# What was sent, and the text each database stored for it.
BROKEN = {
    "SQLite 7": (7, "7"), "SQLite -1": (-1, "-1"), "SQLite true": (True, "1"), "SQLite false": (False, "0"),
    "SQLite 2.5": (2.5, "2.5"), "SQLite 0": (0, "0"), "SQLite 1e100": (1e100, "1e+100"), "SQLite 7.0": (7.0, "7.0"),
    "SQLite 10**18": (10**18, "1000000000000000000"),
    "PostgreSQL true": (True, "true"), "PostgreSQL false": (False, "false"), "PostgreSQL [1]": ([1], "{1}"),
    "PostgreSQL [1, 2]": ([1, 2], "{1,2}"), "PostgreSQL [[1], [2]]": ([[1], [2]], "{{1},{2}}"),
    "PostgreSQL [text]": (["2 + 2 = 4", "a"], '{"2 + 2 = 4",a}'), "PostgreSQL [quote]": (['a"b\\c'], '{"a\\"b\\\\c"}'),
    "PostgreSQL [true]": ([True, False], "{t,f}"), "PostgreSQL [2.5]": ([2.5, 1.0], "{2.5,1.0}"),
    "PostgreSQL [null]": ([None, 1], "{NULL,1}"), "PostgreSQL []": ([], "{}"),
    "PostgreSQL [1, 2.5]": ([1, 2.5], "{1,2.5}"), "PostgreSQL [1e100]": ([1e100], "{1" + "0" * 100 + "}"),
    "PostgreSQL 10**30": (10**30, "1" + "0" * 30), "PostgreSQL 1e100": (1e100, "1" + "0" * 100),
    "PostgreSQL 7.0": (7.0, "7.0"), "PostgreSQL Infinity": (math.inf, "Infinity"),
    # An integer larger than any float, up to the 4300 digits Python reads
    # (CodeRabbit on the 17.0.2 release PR).
    "PostgreSQL 308 digits": (int("9" * 308), "9" * 308), "PostgreSQL 309 digits": (int("9" * 309), "9" * 309),
    "PostgreSQL 400 digits": (int("9" * 400), "9" * 400), "PostgreSQL 401 digits": (int("9" * 401), "9" * 401),
    "PostgreSQL -400 digits": (-int("9" * 400), "-" + "9" * 400),
    "PostgreSQL 4300 digits": (int("9" * 4300), "9" * 4300), "PostgreSQL -4300 digits": (-int("9" * 4300), "-" + "9" * 4300),
    "PostgreSQL [309 digits]": ([1, int("9" * 309)], "{1," + "9" * 309 + "}"),
    "PostgreSQL [4300 digits]": ([int("9" * 4300)], "{" + "9" * 4300 + "}"),
    # psycopg 3 sends a float as float8, psycopg2 as a decimal.
    "float8 1e15": (1e15, "1e+15"), "float8 -0.0": (-0.0, "-0"), "float8 [1e15, 2.5]": ([1e15, 2.5], "{1e+15,2.5}"),
    "float8 [1e15, 1e15]": ([1e15, 1e15], "{1e+15,1e+15}"), "PostgreSQL [1e15, 1e15]": ([1e15, 1e15], "{1000000000000000.0,1000000000000000.0}"),
    "float8 [1e-05]": ([1e-05, 7.0], "{1e-05,7}"), "PostgreSQL [1, 2.5, Infinity]": ([1, 2.5, math.inf], "{1,2.5,Infinity}"),
    "float8 [1.0, Infinity]": ([1.0, math.inf], "{1,Infinity}"), "PostgreSQL [1, -Infinity]": ([1, -math.inf], "{1,-Infinity}"),
    # Half way to the next float: repr takes 4.6169873320282e+17, PostgreSQL does not.
    "float8 not repr's digits": (4.6169873320282e17, "4.6169873320281997e+17"),
    "SQLite -0.0": (-0.0, "0.0"), "SQLite 1e15": (1e15, "1.0e+15"), "SQLite 1e-05": (1e-05, "1.0e-05"),
    "SQLite 1/3": (1 / 3, "0.333333333333333"), "SQLite 0.1 + 0.2": (0.1 + 0.2, "0.3"),
    "SQLite the largest": (sys.float_info.max, "1.79769313486232e+308"), "SQLite 1e999": (math.inf, "Inf"),
    "SQLite -1e999": (-math.inf, "-Inf"), "SQLite the smallest": (5e-324, "4.94065645841247e-324"),
}


@pytest.mark.parametrize("sent, stored", BROKEN.values(), ids=BROKEN.keys())
def test_a_chain_broken_before_the_fix_verifies_and_is_appended_to_again(client, isolated_audit_chain, sent, stored):
    assert client.post("/verify/math", json=VALID["/verify/math"]).status_code == 200
    _write_as_before_the_fix(isolated_audit_chain, sent, stored)

    # Before the fix this was 500, "audit persistence failed", for good.
    assert client.post("/verify/math", json=VALID["/verify/math"]).status_code == 200
    assert _all_valid(isolated_audit_chain) == [True, True, True]
    # And for a server started after it.
    audit_module._default_logger = None
    assert client.post("/verify/math", json=VALID["/verify/math"]).status_code == 200
    trail = get_audit_logger().verify_audit_trail(ORG)
    assert (trail["valid"], trail["verified_entries"], trail["failed_entries"]) == (True, 4, [])


# Floats next to a rounding tie, some of which SQLite 3.45 rounds the wrong way.
TIES = [
    9.075190915881225e-309, 1.906931491088565e-308, 1.829572012227465e-308, -1.931044395521795e-308,
    -8.789944466400104e+237, 1.1453448442279648e+266, 9.096985375266046e+250, 4.4025313026706254e-128,
    7397728558447245.0, 213399436976680.5, -108150571773686.5, -4.4270954447254247e-218, 2.500000000000005, 2.5000000000000053,
]


@pytest.mark.parametrize("sent", TIES)
def test_a_float_next_to_a_tie_verifies_as_sqlite_stored_it(isolated_audit_chain, sent):
    _write_as_before_the_fix(isolated_audit_chain, sent, _sqlite_text(sent))

    assert _all_valid(isolated_audit_chain) == [True]


@pytest.mark.parametrize("sent", TIES)
def test_a_float_next_to_a_tie_is_not_read_from_the_text_on_the_other_side(sent):
    # CodeRabbit on the 17.0.2 release PR: 2.5000000000000053 is stored as
    # 2.50000000000001, and was read back from "2.5" for being near it; and
    # -108150571773686.5 from the text correct rounding gives, not SQLite's.
    for other in {_sqlite_text(_steps(sent, count)) for count in range(-12, 13)}:
        assert (sent in stored_query_readings(other)) == _is_stored_as(sent, other)


def _steps(value, count):
    for _ in range(abs(count)):
        value = math.nextafter(value, math.copysign(math.inf, count))
    return value


@pytest.mark.skipif(not hasattr(sys, "set_int_max_str_digits"), reason="Python 3.10.0 to 3.10.6 has no digit limit")
def test_an_integer_over_a_lower_digit_limit_is_not_read_and_not_an_error():
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        assert stored_query_readings("9" * 641) == []
        assert stored_query_readings("9" * 640) == [int("9" * 640)]
    finally:
        sys.set_int_max_str_digits(limit)


def test_a_long_list_of_the_slowest_floats_is_read_in_time():
    started = time.perf_counter()

    assert len(stored_query_readings("{" + ",".join(["4.6169873320281997e+17"] * 20_000) + "}")) == 2
    assert time.perf_counter() - started < 20


def test_without_sqlite_only_postgresqls_texts_are_read(monkeypatch):
    monkeypatch.setitem(sys.modules, "sqlite3", None)

    assert stored_query_readings("0.333333333333333") == [0.333333333333333]
    assert stored_query_readings("1.0e+15") == []


def test_a_broken_row_holding_nan_verifies(isolated_audit_chain):
    _write_as_before_the_fix(isolated_audit_chain, math.nan, "NaN")
    _write_as_before_the_fix(isolated_audit_chain, [2.5, math.nan], "{2.5,NaN}")

    assert _all_valid(isolated_audit_chain) == [True, True]


@pytest.mark.parametrize("digits", [309, 400, 4300, 4301, 100_000])
def test_a_long_number_that_fails_is_a_failed_row_not_an_error(isolated_audit_chain, digits):
    # Reading one as a float raised OverflowError out of the verification.
    _write_as_before_the_fix(isolated_audit_chain, 7, "9" * digits)

    assert _all_valid(isolated_audit_chain) == [False]
    assert get_audit_logger().verify_audit_trail(ORG)["valid"] is False


@pytest.mark.parametrize("sent, stored", [
    (7, "8"), (7, "07"), (7, "7.0"), (7, " 7"), (7, "7 "), (7, "+7"), (7, "\uff17"), (7, "seven"), (7, ""),
    (True, "True"), (True, "TRUE"), (True, "t"), (True, "yes"), (False, "1"), (True, "0"),
    (2.5, "2.50"), (2.5, "2,5"), (2.5, "25e-1"), ([1], "[1]"), ([1], "{2}"), ([1], "{1"), ([1], "{1}}"),
    (1 / 3, "0.33333333333333"), (1 / 3, "0.333333333333334"), (0.1 + 0.2, "0.30"), (1e15, "1e15"), (1e15, "1.00e+15"),
    (2.5000000000000053, "2.5"),
    # CodeRabbit: a text that only rounds to the value, and is no database's for it.
    (1e100, "1.0000000000000001e+100"), ([1e100], "{1.0000000000000001e+100}"), (2.5, "2.5000000000000001"),
    (1e19, "10000000000000000001"), ([1e19, 2.5], "{10000000000000000001,2.5}"), (1e100, "1" + "0" * 99 + "1"),
    (1e15, "1.0e+015"), (-0.0, "-0.0"), (7.0, "7.00"), ([1.0, math.inf], "{1,Inf}"),
    # CodeRabbit: a list is sent in one type, so its text is not half one spelling and half another.
    ([1e15, 1e15], "{1e+15,1000000000000000.0}"), ([1.0, 2.5], "{1,2.50}"), ([1.0, 1.0], "{1,1.0}"), ([1e-05, 1e-05], "{1e-05,0.00001}"),
    ([1, 1e-05], "{1,1e-05}"), ([1e100, math.inf], "{1" + "0" * 100 + ",Infinity}"), ([7.0, math.nan], "{7.0,NaN}"), ([[1e15], [1e15]], "{{1e+15},{1000000000000000.0}}"),
    # A list's text, quoted or escaped as PostgreSQL does not.
    (["a"], '{"a"}'), (["a"], '{"\\a"}'), (["a b"], "{a b}"), (["null"], "{null}"), (["1"], '{"1"}'), ([None], '{"NULL"}'),
    (1e5, "1e+05"), (1e5, "1.0e+05"), (int("9" * 309), "9" * 308 + "8"), (math.inf, "inf"),
    (sys.float_info.max, "1e+309"), (-sys.float_info.max, "-1e+400"), (sys.float_info.max, "1.8e+308"),
    (0.0, "1e-400"), (5e-324, "1e-400"), (0.0, "5e-324"), (-5e-324, "5e-324"), (0.0, "0." + "0" * 400 + "1"), (2.5, "2.50000000000000000001"),
    ([0.0], "{1e-400}"), ([2.5], "{2.50000000000000000001}"), ([1], "{1,}"), ([1], "{ 1}"), ([1, 2], "{2,1}"), ([[1]], "{1}"), ("7", "{7}"),
], ids=repr)
def test_a_row_whose_text_was_changed_still_fails(isolated_audit_chain, sent, stored):
    # The readings are of the one text a database writes for a value, and
    # only against the hash the row holds: an edited row is still caught.
    _write_as_before_the_fix(isolated_audit_chain, sent, stored)

    assert _all_valid(isolated_audit_chain) == [False]
    with pytest.raises(SecurityError):
        _log()


def test_a_row_written_as_text_cannot_be_reread_into_another_row(isolated_audit_chain):
    # A row for the text "7" verifies as it always did, and editing its
    # text to another spelling of a number does not.
    _log("7")
    with Session(isolated_audit_chain) as session:
        row = session.exec(select(VerificationLog)).one()
        row.query = "7.0"
        session.add(row)
        session.commit()

    assert _all_valid(isolated_audit_chain) == [False]


# ---------------------------------------------------------------------------
# The readings
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("stored, readings", [
    ("7", [7, 7.0]), ("-12", [-12, -12.0]), ("0", [0, 0.0, False]), ("1", [1, 1.0, True]),
    ("true", [True]), ("false", [False]), ("2.5", [2.5]), ("7.0", [7.0]), ("1e+100", [1e100]), ("1e-07", [1e-07]),
    ("0.0000001", [1e-07]), ("{1}", [[1], [1.0], ["1"]]), ("{t,f}", [[True, False], ["t", "f"]]),
    ('{a,"b c"}', [["a", "b c"]]), ('{"NULL"}', [["NULL"]]), ("{NULL}", [[None]]), ("{}", [[]]),
    ("{1,2.5}", [[1, 2.5], [1.0, 2.5], ["1", "2.5"]]), ("{2.5,1.0}", [[2.5, 1.0], ["2.5", "1.0"]]),
    ("{{1,2},{3,4}}", [[[1, 2], [3, 4]], [[1.0, 2.0], [3.0, 4.0]], [["1", "2"], ["3", "4"]]]),
    ("Infinity", [math.inf]), ("-Infinity", [-math.inf]),
])
def test_what_a_stored_text_can_have_been(stored, readings):
    found = stored_query_readings(stored)

    assert found[:len([r for r in readings if not isinstance(r, bool)])] == [r for r in readings if not isinstance(r, bool)]
    assert [r for r in found if isinstance(r, bool)] == [r for r in readings if isinstance(r, bool)]
    # The rest are the floats SQLite rounds to this text.
    extra = [r for r in found if not any(type(r) is type(known) and r == known for known in readings)]
    assert all(isinstance(r, float) and _is_stored_as(r, stored) for r in extra)
    assert len(found) <= 110


@pytest.mark.parametrize("stored", [
    "", " ", "hello", "SELECT 1", "2 + 2 = 4", "07", "+7", "-00", "7.", ".5", "7.00", "0x10", "1_000", "\uff11", "\u0667",
    " 7", "7 ", "7\n", "\t7", "7\u200b", "7\u00a0", "True", "TRUE", "False", "t", "f", "yes", "null", "None", "nan",
    "NAN", "inf", "infinity", "1e5", "1E+100", "1e+0100", "1e+05", "1.0e-04", "1.00e+15", "10e+15", "INF", "+Inf", "1e+309", "-1e+400", "2e+308", "9e+999", "1.8e+308", "1e-400", "-9e-999", "1e-324",
    "0." + "0" * 400 + "1", "2.50000000000000000001", "9" * 310 + ".5", "{", "}", "{1", "1}", "{1}}", "{{1}", "{1,}", "{,1}",
    "{1,,2}", "{ 1}", "{1 }", "{1, 2}", '{"a}', '{a"b}', "{a\\}", "{{{{{{{1}}}}}}}", "[1]", "(1)", "{1}\n", " {1}",
    "9" * 4301, "-" + "9" * 4301,
    # A digit of another script in each place a digit is read.
    "1\uff12", "1\u0667", "1\uff12.5", "2.\uff155", "2.\u06675", "1.\uff155e+15", "1.5e+1\uff15", "1.5e+\u0661\u0665",
], ids=repr)
def test_text_that_no_database_writes_for_a_value_has_no_reading(stored):
    assert stored_query_readings(stored) == []


@pytest.mark.parametrize("stored", [7, True, None, b"7", ["7"], 2.5])
def test_only_text_has_readings(stored):
    assert stored_query_readings(stored) == []


def test_a_long_array_is_read_in_time_and_a_longer_one_is_not_read():
    assert len(stored_query_readings("{" + ",".join(["1"] * 100_000) + "}")) == 3
    assert stored_query_readings("{" + "1," * 500_000 + "1}") == []


@settings(max_examples=300, deadline=None)
@given(value=st.one_of(
    st.integers(min_value=-10**40, max_value=10**40), st.booleans(),
    st.floats(allow_nan=False, allow_infinity=False),
))
def test_property_a_value_written_exactly_reads_back_as_it(value):
    stored = str(int(value)) if isinstance(value, bool) else repr(value)
    if stored == "-0.0":  # no database writes this one
        stored = "-0"

    readings = stored_query_readings(stored)

    assert any(type(reading) is type(value) and reading == value for reading in readings)


@settings(max_examples=500, deadline=None)
@given(value=st.one_of(
    st.integers(min_value=-2**63, max_value=2**63 - 1), st.booleans(), st.floats(allow_nan=False),
))
def test_property_what_sqlite_itself_stores_for_a_value_reads_back_as_it(value):
    # SQLite's own text, not Python's: it rounds a float to 15 digits.
    stored = _sqlite_text(value)

    readings = stored_query_readings(stored)

    assert repr(value) in [repr(reading) for reading in readings]
    # And nothing it would not store so.
    assert all(_is_stored_as(reading, stored) for reading in readings if type(reading) is float and math.isfinite(reading))


@settings(max_examples=200, deadline=None)
@given(value=st.integers(min_value=-10**4299, max_value=10**4299), alone=st.booleans())
def test_property_an_integer_of_any_length_reads_back_as_it(value, alone):
    stored = str(value) if alone else "{1," + str(value) + "}"

    assert (value if alone else [1, value]) in stored_query_readings(stored)


@settings(max_examples=300, deadline=None)
@given(stored=st.text(max_size=30))
def test_property_a_reading_is_never_the_text_and_always_writes_back_to_it(stored):
    for reading in stored_query_readings(stored):
        assert not isinstance(reading, str)
        if isinstance(reading, bool):
            assert stored in ("0", "1", "true", "false")
        elif isinstance(reading, int):
            assert str(reading) == stored
        elif isinstance(reading, float) and math.isfinite(reading):
            assert _is_stored_as(reading, stored)


# ---------------------------------------------------------------------------
# Every value of every body of every route that writes an audit row
# ---------------------------------------------------------------------------

_DOCUMENT = {
    "spec_version": "1.0",
    "object": {"formal_statement": "2 + 2 = 4"},
    "context": {"interpretation": {}, "proof": {}, "evidence": {}, "decision": {"admission": "ADMIT"}},
    "verdict": "VERIFIED",
    "proof_ref": "sha256:" + "0" * 64,
}
SWEEP_BODIES = {
    **VALID,
    "/verify/batch": {"items": [{"query": "1 + 1 = 2", "type": "math", "params": {"context": None}}]},
    "/verify/logic": {"query": "x > 1 and x < 3", "provider": None},
    "/verify/natural_language": {"query": "what is 2 + 2", "provider": None},
    "/verify/consensus": {"query": "2 + 2 = 4", "verification_mode": "single", "min_confidence": 0.95},
    "/verify/rag": {"target_document_id": "doc-1", "chunks": [{"document_id": "doc-1", "text": "a"}], "max_drm_rate": "0"},
    "/verify/process": {"trace": "Issue: a. Rule: b. Application: c. Conclusion: d.", "mode": "irac", "milestones": None},
    "/verification-context/resolve": {"document": _DOCUMENT},
    "/verification-context/validate": {"document": _DOCUMENT},
    "/verification-context/from-diagnostic": {
        "diagnostic": {"status": "VERIFIED", "proof_ref": "sha256:" + "0" * 64},
        "formal_statement": "2 + 2 = 4", "engine": "math", "engine_inputs": {"expression": "2 + 2 = 4"},
    },
}
SWEEP_VALUES = {"7": 7, "true": True, "false": False, "0": 0, "2.5": 2.5, "a list": [1], "a list of text": ["a"], "an object": {"a": 1}}


def _paths(value, prefix=()):
    """Every place in a body: each key of each object, each item of each list."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield prefix + (key,)
            yield from _paths(inner, prefix + (key,))
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield prefix + (index,)
            yield from _paths(inner, prefix + (index,))


def _with(body, path, value):
    body = json.loads(json.dumps(body))
    target = body
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = value
    return body


SWEEP = [(route, path) for route, body in SWEEP_BODIES.items() for path in _paths(body)]


@pytest.mark.parametrize("route, path", SWEEP, ids=[f"{route} {'.'.join(map(str, path))}" for route, path in SWEEP])
def test_no_value_anywhere_in_a_body_stops_the_organisation_from_verifying(client, isolated_audit_chain, route, path):
    # Whatever a route answers for it, what it wrote verifies, and the next
    # request is served. Before the fix a number in the statement of
    # /verify/math, /code, /sql, /fact or a batch item failed this.
    for name, value in SWEEP_VALUES.items():
        client.post(route, json=_with(SWEEP_BODIES[route], path, value))

        after = client.post("/verify/math", json=VALID["/verify/math"])
        assert after.status_code == 200, f"{name} at {path} of {route}"
        assert all(_all_valid(isolated_audit_chain)), f"{name} at {path} of {route}"
