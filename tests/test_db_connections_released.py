"""A request waits for the database off the event loop, and keeps no connection
while an engine, a model or a password hash runs.

get_session kept the request's connection until the request ended, and
get_current_tenant queried on the event loop. Once 15 slow requests held the
pool's 15 connections, the next one waited for a connection on the event loop:
nothing else ran, so no request could finish and give its own back. /health
did not answer for 30 seconds at a time.
"""

import asyncio
import io
import secrets
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from types import SimpleNamespace

import anyio.to_thread
import httpx
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlmodel import Session, SQLModel, create_engine, select

from qwed_new.api import main
from qwed_new.auth import routes as auth_routes
from qwed_new.auth.security import create_access_token, generate_api_key, hash_password
from qwed_new.core import audit_logger, database
from qwed_new.core.agent_models import Agent
from qwed_new.core.agent_registry import agent_registry
from qwed_new.core.batch import BatchVerificationService
from qwed_new.core.database import get_session, release_connection
from qwed_new.core.fact_verifier import FactVerifier
from qwed_new.core.models import ApiKey, Organization, User, VerificationLog

# Made up for each run: no password is written here.
PASSWORD = secrets.token_urlsafe(16)


def _on_event_loop():
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


@pytest.fixture
def env(tmp_path, monkeypatch):
    """The application on a database of its own, which counts the connections
    taken on the event loop."""
    engine = create_engine(
        f"sqlite:///{tmp_path / 'app.db'}", connect_args={"check_same_thread": False},
        pool_size=3, max_overflow=0, pool_timeout=10,
    )
    SQLModel.metadata.create_all(engine)
    shared = database.engine
    for module in list(sys.modules.values()):
        if getattr(module, "__name__", "").startswith("qwed_new") and getattr(module, "engine", None) is shared:
            monkeypatch.setattr(module, "engine", engine)
    monkeypatch.setattr(main, "check_rate_limit", lambda *_: None)
    monkeypatch.setattr(auth_routes, "check_auth_rate_limit", lambda *_: None)
    monkeypatch.setenv("QWED_ENABLE_AUDIT_SEED", "1")

    with Session(engine) as session:
        # An id of its own: CI counts an organisation's requests in one Redis,
        # so requests of organisation 1 here would use up other tests' limit.
        org = Organization(id=10**6 + secrets.randbelow(10**8), name="acme", display_name="Acme")
        session.add(org)
        session.commit()
        owner = User(email="owner@example.com", password_hash=hash_password(PASSWORD), organization_id=org.id, role="owner")
        session.add(owner)
        session.commit()
        raw, digest = generate_api_key()
        # Used within the minute: the first use writes last_used_at, and that
        # commit gave the connection back, which hid the defect.
        key = ApiKey(
            name="k", key_hash=digest, key_preview="k", organization_id=org.id, user_id=owner.id, last_used_at=datetime.now(timezone.utc),
        )
        session.add(key)
        session.commit()
        agent, agent_token = agent_registry.register_agent(session, org.id, "bot", permissions=["use_tool_query_data"])
        seeded = SimpleNamespace(
            engine=engine, org=org.id, key_id=key.id, agent=agent.id, key={"x-api-key": raw},
            user={"Authorization": f"Bearer {create_access_token({'sub': str(owner.id)})}"},
            token={"x-agent-token": agent_token}, on_loop=[],
        )

    def taken(*_):
        if _on_event_loop():
            seeded.on_loop.append("".join(_stack()))

    for pool_owner in (engine, audit_logger.engine):
        event.listen(pool_owner, "checkout", taken)
    yield seeded
    engine.dispose()


def _stack():
    return [line for line in traceback.format_stack() if "qwed_new" in line][-3:]


def _requests(env):
    """One request for every route that uses the database: its handler's name,
    then what to send."""
    statement = {"query": "What is 2 plus 2?"}
    document = {"document": {"spec_version": "1.0"}, "require_attestation": False}
    png = io.BytesIO(b"\x89PNG\r\n\x1a\n")
    return {
        "signup": ("POST", "/auth/signup", {"json": {"email": "new@example.com", "password": PASSWORD, "organization_name": "globex"}}),
        "signin": ("POST", "/auth/signin", {"json": {"email": "owner@example.com", "password": PASSWORD}}),
        "get_me": ("GET", "/auth/me", {"headers": env.user}),
        "create_api_key_endpoint": ("POST", "/auth/api-keys", {"headers": env.user, "json": {"name": "k2"}}),
        "list_api_keys": ("GET", "/auth/api-keys", {"headers": env.user}),
        "revoke_api_key_endpoint": ("DELETE", "/auth/api-keys/999", {"headers": env.user}),
        "get_logs": ("GET", "/audit/logs", {"headers": env.user}),
        "get_log_detail": ("GET", "/audit/logs/1", {"headers": env.user}),
        "export_logs": ("GET", "/audit/export", {"headers": env.user}),
        "get_checkpoint": ("GET", "/audit/checkpoint", {"headers": env.user}),
        "post_checkpoint_check": ("POST", "/audit/checkpoint/check", {"headers": env.user, "json": {"checkpoint": "x"}}),
        "seed_sample_data": ("POST", "/audit/seed", {"headers": env.user}),
        "create_verification_context_from_diagnostic": ("POST", "/verification-context/from-diagnostic", {
            "headers": env.key, "json": {"query": "2 + 2 = 4", "verifier": "v", "diagnostic": {"status": "BLOCKED"}}}),
        "validate_verification_context": ("POST", "/verification-context/validate", {"headers": env.key, "json": document}),
        "resolve_verification_context": ("POST", "/verification-context/resolve", {"headers": env.key, "json": document}),
        "verify_audit_trail": ("GET", f"/admin/compliance/verify-trail?organization_id={env.org}", {"headers": env.key}),
        "export_audit_csv": ("GET", f"/admin/compliance/export/csv?organization_id={env.org}", {"headers": env.user}),
        "list_security_events": ("GET", "/admin/security/events", {"headers": env.key}),
        "list_org_users": ("GET", "/auth/users", {"headers": env.user}),
        "list_agents": ("GET", "/agents", {"headers": env.key}),
        "get_agent_activity": ("GET", f"/agents/{env.agent}/activity", {"headers": env.user}),
        "verify_natural_language": ("POST", "/verify/natural_language", {"headers": env.key, "json": statement}),
        "verify_logic": ("POST", "/verify/logic", {"headers": env.key, "json": statement}),
        "verify_stats": ("POST", "/verify/stats", {
            "headers": env.key, "data": {"query": "mean of a"}, "files": {"file": ("a.csv", b"a\n1\n2\n", "text/csv")}}),
        "verify_fact": ("POST", "/verify/fact", {"headers": env.key, "json": {"claim": "a", "context": "a b"}}),
        "verify_code": ("POST", "/verify/code", {"headers": env.key, "json": {"code": "x = 1", "language": "python"}}),
        "verify_math": ("POST", "/verify/math", {"headers": env.key, "json": {"expression": "2 + 2 = 4"}}),
        "verify_sql": ("POST", "/verify/sql", {
            "headers": env.key, "json": {"query": "SELECT a FROM t", "schema_ddl": "CREATE TABLE t (a INT)", "dialect": "sqlite"}}),
        "verify_image": ("POST", "/verify/image", {
            "headers": env.key, "data": {"claim": "The image is 1x1"}, "files": {"image": ("a.png", png, "image/png")}}),
        "verify_rag": ("POST", "/verify/rag", {
            "headers": env.key, "json": {"target_document_id": "d", "chunks": [{"document_id": "d", "text": "a"}]}}),
        "verify_process": ("POST", "/verify/process", {"headers": env.key, "json": {"trace": "Issue: a.", "mode": "irac"}}),
        "get_global_metrics": ("GET", "/metrics", {"headers": env.key}),
        "prometheus_metrics": ("GET", "/metrics/prometheus", {"headers": env.user}),
        "get_tenant_metrics": ("GET", f"/metrics/{env.org}", {"headers": env.key}),
        "get_tenant_logs": ("GET", "/logs", {"headers": env.key}),
        "register_agent": ("POST", "/agents/register", {"headers": env.key, "json": {"name": "b2", "agent_type": "autonomous"}}),
        "agent_verify": ("POST", f"/agents/{env.agent}/verify", {"headers": env.token, "json": statement}),
        "agent_tool_call": ("POST", f"/agents/{env.agent}/tools/query_data", {"headers": env.token, "json": {"tool_params": {}}}),
        "verify_with_consensus": ("POST", "/verify/consensus", {"headers": env.key, "json": statement}),
        "verify_audit_log_entry": ("GET", "/admin/compliance/verify/1", {"headers": env.key}),
        "generate_soc2_report": ("GET", f"/admin/compliance/report/soc2/{env.org}", {"headers": env.user}),
        "get_threat_summary": ("GET", f"/admin/security/threats/{env.org}", {"headers": env.key}),
        "rotate_api_key": ("POST", f"/admin/keys/rotate?key_id={env.key_id}", {"headers": env.user}),
        "reissue_agent_token": ("POST", f"/agents/{env.agent}/token/reissue", {"headers": env.key}),
        "batch_verify": ("POST", "/verify/batch", {"headers": env.key, "json": {"items": [{**statement, "type": "natural_language"}]}}),
        "get_batch_status": ("GET", "/verify/batch/none", {"headers": env.key}),
    }


def _database_routes():
    def uses(dependant):
        return dependant.call is get_session or any(uses(inner) for inner in dependant.dependencies)

    def flat(routes):
        for route in routes:
            # Newer FastAPI keeps an included router as one entry.
            router = getattr(route, "original_router", None)
            yield from flat(router.routes) if router is not None else [route]

    return {r.endpoint.__name__ for r in flat(main.app.routes) if isinstance(r, APIRoute) and uses(r.dependant)}


NAMES = sorted(_requests(SimpleNamespace(org=1, key_id=1, agent=1, key={}, user={}, token={})))


def test_every_route_that_uses_the_database_is_tried():
    # A new route has to be added to _requests, and so is held to the rule.
    assert _database_routes() == set(NAMES)


# Every other route answers its request 200.
ANSWERS = {
    "get_checkpoint": 409,  # no chained entry yet
    "get_log_detail": 404,
    "verify_audit_log_entry": 404,
    "get_batch_status": 404,
    "revoke_api_key_endpoint": 404,
    "get_global_metrics": 403,  # not a platform operator
    "prometheus_metrics": 403,
}


@pytest.mark.parametrize("name", NAMES)
def test_no_route_takes_a_connection_on_the_event_loop(env, name):
    method, path, sent = _requests(env)[name]

    with_errors = TestClient(main.app, raise_server_exceptions=False)
    answer = with_errors.request(method, path, **sent)

    # What the route answers for this request: a 500, or a request refused
    # before the database work, would not have tried it.
    assert answer.status_code == ANSWERS.get(name, 200), answer.text
    assert env.on_loop == []
    assert env.engine.pool.checkedout() == 0


@pytest.mark.parametrize("name", NAMES)
def test_no_route_holds_a_connection_while_it_waits_for_a_thread(env, monkeypatch, name):
    # With every thread waiting for a connection, a request that holds one and
    # needs a thread to go on never gets it. FastAPI also takes a thread after
    # a plain ``def`` route returns, to build its response.
    held, run_sync, to_thread = [], anyio.to_thread.run_sync, asyncio.to_thread

    def note(func):
        if env.engine.pool.checkedout():
            held.append(getattr(func, "__qualname__", repr(func)))

    async def run_sync_noted(func, *args, limiter=None, **kwargs):
        # A dependency's exit, which gives the connection back, has a limiter
        # of its own and so never waits for these threads.
        if limiter is None:
            note(func)
        return await run_sync(func, *args, limiter=limiter, **kwargs)

    async def to_thread_noted(func, *args, **kwargs):
        note(func)
        return await to_thread(func, *args, **kwargs)

    monkeypatch.setattr(anyio.to_thread, "run_sync", run_sync_noted)
    monkeypatch.setattr(asyncio, "to_thread", to_thread_noted)
    method, path, sent = _requests(env)[name]

    TestClient(main.app, raise_server_exceptions=False).request(method, path, **sent)

    assert held == []


# ---------------------------------------------------------------------------
# No connection is kept while the slow part runs
# ---------------------------------------------------------------------------

def _slow_parts():
    from qwed_new.auth import routes
    from qwed_new.core.code_verifier import CodeVerifier
    from qwed_new.core.image_verifier import ImageVerifier
    from qwed_new.core.stats_verifier import StatsVerifier

    return {
        "verify_natural_language": (main.control_plane, "process_natural_language", main.control_plane.process_natural_language),
        "verify_logic": (main.control_plane, "process_logic_query", main.control_plane.process_logic_query),
        "agent_verify": (main.control_plane, "process_natural_language", main.control_plane.process_natural_language),
        "verify_with_consensus": (main.consensus_verifier, "verify_async", main.consensus_verifier.verify_async),
        "batch_verify": (main.batch_service, "process_job", main.batch_service.process_job),
        "verify_fact": (FactVerifier, "verify_fact", FactVerifier.verify_fact),
        "verify_code": (CodeVerifier, "verify_code", CodeVerifier.verify_code),
        "verify_image": (ImageVerifier, "verify_image", ImageVerifier.verify_image),
        "verify_stats": (StatsVerifier, "verify_stats", StatsVerifier.verify_stats),
        "signin": (routes, "verify_password", routes.verify_password),
        "signup": (routes, "hash_password", routes.hash_password),
    }


@pytest.mark.parametrize("name", sorted(_slow_parts()))
def test_no_connection_is_kept_while_the_slow_part_runs(env, monkeypatch, name):
    owner, attribute, real = _slow_parts()[name]
    held = []

    def watched(*args, **kwargs):
        held.append(env.engine.pool.checkedout())
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, attribute, watched)
    method, path, sent = _requests(env)[name]
    TestClient(main.app, raise_server_exceptions=False).request(method, path, **sent)

    assert held
    assert set(held) == {0}


@pytest.mark.serial
def test_more_slow_requests_than_connections_do_not_stop_the_server(env, monkeypatch):
    # The pool has 3 connections and waits 10 seconds for one. Before the fix
    # the fourth request waited for it on the event loop, and /health with it.
    async def slow(*_args, **_kwargs):
        await asyncio.sleep(1)
        return {"status": "BLOCKED", "error": "slow"}

    monkeypatch.setattr(main.control_plane, "process_natural_language", slow)
    method, path, sent = _requests(env)["verify_natural_language"]

    async def run():
        transport = httpx.ASGITransport(app=main.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test", timeout=60) as client:
            slow_ones = [asyncio.create_task(client.request(method, path, **sent)) for _ in range(12)]
            worst = 0.0
            while not all(task.done() for task in slow_ones):
                started = time.perf_counter()
                assert (await client.get("/health")).status_code == 200
                worst = max(worst, time.perf_counter() - started)
                await asyncio.sleep(0.05)
            return worst, [task.result().status_code for task in slow_ones]

    started = time.perf_counter()
    worst, statuses = asyncio.run(run())

    assert statuses == [200] * 12
    assert worst < 2
    assert time.perf_counter() - started < 8


# ---------------------------------------------------------------------------
# release_connection
# ---------------------------------------------------------------------------

def test_release_connection_gives_it_back_and_keeps_what_it_is_told_to(env):
    with Session(env.engine) as session:
        kept, other = session.get(User, 1), session.get(Organization, env.org)
        assert env.engine.pool.checkedout() == 1

        release_connection(session, kept)

        assert env.engine.pool.checkedout() == 0
        assert kept.email == "owner@example.com"
        assert env.engine.pool.checkedout() == 0
        # The session goes on working, with a connection taken again.
        assert other.name == "acme"
        assert env.engine.pool.checkedout() == 1


def test_a_refused_key_gives_its_connection_back(env):
    raw, _ = generate_api_key()

    assert TestClient(main.app).post("/verify/math", headers={"x-api-key": raw}, json={"expression": "1 = 1"}).status_code == 401
    assert env.engine.pool.checkedout() == 0


# ---------------------------------------------------------------------------
# What the event loop used to serialise
# ---------------------------------------------------------------------------

def _at_once(count, call):
    start, results = threading.Barrier(count), []

    def run():
        start.wait()
        results.append(call())

    threads = [threading.Thread(target=run) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def test_every_call_of_an_agent_counts_against_its_budget(env):
    # log_activity read the cost and wrote it back, so calls that ended
    # together counted once.
    def log():
        with Session(env.engine) as session:
            agent_registry.log_activity(session, env.agent, env.org, "verification_request", "q", "VERIFIED", cost=0.5)

    _at_once(8, log)

    with Session(env.engine) as session:
        assert session.get(Agent, env.agent).current_cost_today == 4.0


def test_two_sign_ups_for_one_name_at_once_make_one_account(env, monkeypatch):
    # Both pass the check before the password is hashed. The second was
    # answered 500 by the database's unique index.
    together, real = threading.Barrier(2), auth_routes.hash_password

    def hash_together(password):
        together.wait(timeout=20)
        return real(password)

    monkeypatch.setattr(auth_routes, "hash_password", hash_together)
    _, path, sent = _requests(env)["signup"]
    client = TestClient(main.app, raise_server_exceptions=False)

    answers = _at_once(2, lambda: client.post(path, **sent))

    assert sorted(answer.status_code for answer in answers) == [200, 400]
    assert [a.json()["detail"] for a in answers if a.status_code == 400] == ["Email already registered"]


def test_only_one_of_two_reissues_is_told_its_token_works(env):
    with Session(env.engine) as first, Session(env.engine) as second:
        seen_first, seen_second = first.get(Agent, env.agent), second.get(Agent, env.agent)
        for session in (first, second):
            session.expunge_all()
            session.rollback()
        first.add(seen_first)
        second.add(seen_second)

        token = agent_registry.reissue_agent_token(first, seen_first)
        refused = agent_registry.reissue_agent_token(second, seen_second)

        assert refused is None
        assert agent_registry.authenticate_agent(first, token).id == env.agent


def test_a_reissue_that_lost_is_answered_409(env, monkeypatch):
    monkeypatch.setattr(agent_registry, "reissue_agent_token", lambda *_: None)
    method, path, sent = _requests(env)["reissue_agent_token"]

    answer = TestClient(main.app).request(method, path, **sent)

    assert answer.status_code == 409
    assert "agent_token" not in answer.json()


# ---------------------------------------------------------------------------
# Threads: none is kept waiting for what another thread has to give
# ---------------------------------------------------------------------------

async def _all_at_once(count, env, name):
    method, path, sent = _requests(env)[name]
    transport = httpx.ASGITransport(app=main.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test", timeout=60) as client:
        answers = await asyncio.gather(*(client.request(method, path, **sent) for _ in range(count)))
    return {answer.status_code for answer in answers}


@pytest.mark.serial
@pytest.mark.parametrize("name", ["get_me", "list_api_keys", "list_org_users", "list_agents", "get_tenant_logs"])
def test_more_requests_than_threads_are_all_answered(env, name):
    # Greptile on PR #812: a dependency that returned with its connection left
    # the next one, in a thread of its own, to give it back. With every thread
    # waiting for a connection, it never ran.
    started = time.perf_counter()

    assert asyncio.run(_all_at_once(120, env, name)) == {200}
    assert time.perf_counter() - started < 10


@pytest.mark.serial
def test_a_slow_audit_append_does_not_keep_the_other_requests_waiting(env, monkeypatch):
    # CodeAnt and CodeRabbit on PR #812: appends wait for one lock, and
    # waited for it in the threads that authenticate requests.
    stuck, real = threading.Event(), main._safe_commit_log

    def slow(log):
        stuck.wait(timeout=30)
        real(log)

    monkeypatch.setattr(main, "_safe_commit_log", slow)

    async def run():
        waiting = asyncio.create_task(_all_at_once(60, env, "verify_process"))
        await asyncio.sleep(1)
        started = time.perf_counter()
        others = await _all_at_once(5, env, "get_tenant_logs")
        took = time.perf_counter() - started
        assert not waiting.done()
        stuck.set()
        return others, took, await waiting

    others, took, waited = asyncio.run(run())

    assert (others, waited) == ({200}, {200})
    assert took < 5


@pytest.mark.serial
def test_an_audit_row_keeps_the_caller_and_the_routes_own_time(env):
    _, path, sent = _requests(env)["verify_math"]
    release, client = threading.Event(), TestClient(main.app)
    # The first one starts the math worker, which takes its time.
    assert client.post(path, **sent).status_code == 200
    from qwed_new.core import audit_queue

    audit_queue._APPENDS.submit(release.wait, 30)
    answers = []
    request = threading.Thread(target=lambda: answers.append(client.post(path, **sent)))
    request.start()
    time.sleep(1.5)
    release.set()
    request.join()

    assert answers[0].status_code == 200
    with Session(audit_logger.engine) as session:
        row = session.exec(select(VerificationLog).order_by(VerificationLog.id.desc())).first()
    assert row.api_key_id == env.key_id
    # Not the 1.5 seconds it waited behind another append (#528).
    assert row.latency_ms < 1400


# ---------------------------------------------------------------------------
# A batch item is shown only once its audit row is written
# ---------------------------------------------------------------------------

def _poll_while_auditing(audit_fails):
    """What a poll shows of a two-item batch while the first item's append
    waits, and after it."""
    service = BatchVerificationService()
    job = service.create_job(1, [{"query": "1 + 1 = 2", "type": "math"}, {"query": "2 + 2 = 5", "type": "math"}])

    async def verified(item, _organization_id):
        return {"status": "VERIFIED", "of": item.query}

    service._verify_item = verified

    async def run():
        waiting, go_on = asyncio.Event(), asyncio.Event()

        async def audit(_job, item):
            # The append reads the finished item.
            assert (item.status, item.result["of"]) == ("completed", item.query)
            if item is job.items[0]:
                waiting.set()
                await go_on.wait()
                if audit_fails:
                    raise RuntimeError("the append failed")

        running = asyncio.create_task(service.process_job(job, audit=audit))
        await waiting.wait()
        await asyncio.sleep(0.05)
        during = service.get_job_results(job.job_id)
        go_on.set()
        await running
        return during, service.get_job_results(job.job_id)

    return asyncio.run(run())


@pytest.mark.parametrize("audit_fails", [False, True], ids=["the append succeeds", "the append fails"])
def test_a_poll_shows_no_batch_item_before_its_audit_row(audit_fails):
    # CodeRabbit on PR #812: the item was "completed", with its verdict, while
    # its append waited; if that failed, the verdict was already delivered.
    during, after = _poll_while_auditing(audit_fails)

    waiting, audited = during["items"]
    assert (waiting["status"], waiting["result"], waiting["error"], waiting["latency_ms"]) == ("pending", None, None, 0.0)
    assert (audited["status"], audited["result"]["status"]) == ("completed", "VERIFIED")
    assert (during["status"], during["completed_items"], during["failed_items"], during["progress_percent"]) == ("processing", 1, 0, 50.0)

    first = after["items"][0]
    if audit_fails:
        assert (first["status"], first["result"], first["error"]) == ("failed", None, "audit persistence failed")
        assert (after["status"], after["completed_items"], after["failed_items"]) == ("partial", 2, 1)
    else:
        assert (first["status"], first["result"]["status"], first["error"]) == ("completed", "VERIFIED", None)
        assert (after["status"], after["completed_items"], after["failed_items"]) == ("completed", 2, 0)


def test_a_batch_item_that_failed_is_also_shown_only_once_audited():
    service = BatchVerificationService()
    job = service.create_job(1, [{"query": "1 + 1 = 2", "type": "math"}])
    seen = []

    async def fails(_item, _organization_id):
        raise ValueError("no verdict")

    async def audit(_job, item):
        seen.append((item.status, item.error, service.get_job_results(job.job_id)["items"][0]["status"]))

    service._verify_item = fails
    asyncio.run(service.process_job(job, audit=audit))

    assert seen == [("failed", "no verdict", "pending")]
    result = service.get_job_results(job.job_id)
    assert (result["status"], result["completed_items"], result["failed_items"]) == ("failed", 1, 1)
    assert result["items"][0]["error"] == "no verdict"


def test_a_batch_run_again_hides_the_earlier_answer_until_the_new_one_is_audited():
    service = BatchVerificationService()
    job = service.create_job(1, [{"query": "1 + 1 = 2", "type": "math"}])
    seen = []

    async def verified(_item, _organization_id):
        return {"status": "VERIFIED"}

    async def audit(_job, _item):
        seen.append(service.get_job_results(job.job_id)["items"][0]["status"])

    service._verify_item = verified
    for _ in range(2):
        asyncio.run(service.process_job(job, audit=audit))

    assert seen == ["pending", "pending"]
    assert service.get_job_results(job.job_id)["items"][0]["status"] == "completed"
