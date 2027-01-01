import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, SQLModel, create_engine, select

from qwed_new.core.agent_models import AgentActivity, AgentPermission, ToolCall
from qwed_new.core.agent_registry import AgentRegistry
from qwed_new.core.models import Organization
from qwed_new.core.tool_approval import ToolApprovalSystem


@pytest.fixture
def db(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'test.db'}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        org = Organization(name="acme", display_name="Acme")
        session.add(org)
        session.commit()
        session.refresh(org)
        yield SimpleNamespace(engine=engine, session=session, org=org)
    engine.dispose()


def _register_with_limit(
    registry: AgentRegistry,
    session: Session,
    org_id: int,
    permissions: list[str],
    limits: dict[str, int],
):
    agent, _ = registry.register_agent(session, org_id, "bot", permissions=permissions)
    for perm_type, limit in limits.items():
        perm = session.exec(
            select(AgentPermission).where(
                AgentPermission.agent_id == agent.id,
                AgentPermission.permission_type == perm_type,
            )
        ).one()
        perm.max_uses_per_day = limit
        session.add(perm)
    session.commit()
    session.refresh(agent)
    return agent


def _call_tool(
    registry: AgentRegistry,
    approval: ToolApprovalSystem,
    session: Session,
    agent_id: int,
    org_id: int,
    tool_name: str,
    *,
    execute: bool = True,
):
    allowed, reason = registry.check_permission(session, agent_id, f"use_tool_{tool_name}")
    if not allowed:
        registry.log_activity(
            session, agent_id, org_id, "tool_call_blocked", reason or "", "blocked"
        )
        return False, reason
    approved, blocked_reason, tool_call = approval.approve_tool_call(
        session, agent_id, tool_name, {"arg": "value"}
    )
    if not approved:
        return False, blocked_reason
    if execute:
        approval.execute_tool_call(session, tool_call.id)
        registry.log_activity(
            session, agent_id, org_id, "tool_call_success", f"Tool '{tool_name}' executed", "success"
        )
    return True, None


def test_limit_of_one_refuses_second_tool_call(db):
    registry = AgentRegistry()
    approval = ToolApprovalSystem()
    agent = _register_with_limit(
        registry, db.session, db.org.id, ["use_tool_send_email"], {"use_tool_send_email": 1}
    )

    first_ok, first_reason = _call_tool(
        registry, approval, db.session, agent.id, db.org.id, "send_email"
    )
    second_ok, second_reason = _call_tool(
        registry, approval, db.session, agent.id, db.org.id, "send_email"
    )

    assert (first_ok, first_reason) == (True, None)
    assert second_ok is False
    assert "Daily limit (1) exceeded" in second_reason


def test_limit_of_n_refuses_call_n_plus_one(db):
    registry = AgentRegistry()
    approval = ToolApprovalSystem()
    agent = _register_with_limit(
        registry, db.session, db.org.id, ["use_tool_send_email"], {"use_tool_send_email": 3}
    )

    results = [
        _call_tool(registry, approval, db.session, agent.id, db.org.id, "send_email")
        for _ in range(4)
    ]

    assert [ok for ok, _ in results] == [True, True, True, False]
    assert "Daily limit (3) exceeded" in results[3][1]


def test_unexecuted_permitted_attempt_counts_toward_limit(db):
    registry = AgentRegistry()
    approval = ToolApprovalSystem()
    agent = _register_with_limit(
        registry, db.session, db.org.id, ["use_tool_send_email"], {"use_tool_send_email": 1}
    )

    first_ok, _ = _call_tool(
        registry, approval, db.session, agent.id, db.org.id, "send_email", execute=False
    )
    second_ok, second_reason = _call_tool(
        registry, approval, db.session, agent.id, db.org.id, "send_email"
    )

    assert first_ok is True
    assert second_ok is False
    assert "Daily limit (1) exceeded" in second_reason


def test_other_tool_and_yesterday_and_tomorrow_calls_do_not_count(db):
    registry = AgentRegistry()
    approval = ToolApprovalSystem()
    agent = _register_with_limit(
        registry,
        db.session,
        db.org.id,
        ["use_tool_send_email", "use_tool_query_data"],
        {"use_tool_send_email": 1},
    )

    # Yesterday's and tomorrow's send_email calls must not count toward today.
    yesterday = ToolCall(
        agent_id=agent.id,
        tool_name="send_email",
        tool_params="{}",
        approved=True,
        executed=True,
        timestamp=datetime.now(timezone.utc) - timedelta(days=1),
    )
    tomorrow = ToolCall(
        agent_id=agent.id,
        tool_name="send_email",
        tool_params="{}",
        approved=True,
        executed=True,
        timestamp=datetime.now(timezone.utc) + timedelta(days=1),
    )
    db.session.add(yesterday)
    db.session.add(tomorrow)
    db.session.commit()

    # Another tool's call today must not count.
    other_ok, _ = _call_tool(registry, approval, db.session, agent.id, db.org.id, "query_data")
    assert other_ok is True

    allowed, reason = _call_tool(registry, approval, db.session, agent.id, db.org.id, "send_email")
    assert (allowed, reason) == (True, None)


def test_future_dated_activity_does_not_count_toward_today(db):
    registry = AgentRegistry()
    agent, _ = registry.register_agent(db.session, db.org.id, "bot")
    registry.add_permission(db.session, agent.id, "read_db", max_uses_per_day=1)

    future = AgentActivity(
        agent_id=agent.id,
        organization_id=db.org.id,
        activity_type="read_db",
        description="future read",
        status="success",
        timestamp=datetime.now(timezone.utc) + timedelta(days=1),
    )
    db.session.add(future)
    db.session.commit()

    allowed, reason = registry.check_permission(db.session, agent.id, "read_db")
    assert (allowed, reason) == (True, None)


def test_prefix_sharing_tools_do_not_count_for_each_other(db):
    registry = AgentRegistry()
    agent, _ = registry.register_agent(db.session, db.org.id, "bot")
    registry.add_permission(db.session, agent.id, "use_tool_send_email", max_uses_per_day=1)
    registry.add_permission(db.session, agent.id, "use_tool_send_email_bulk", max_uses_per_day=1)

    bulk_call = ToolCall(
        agent_id=agent.id,
        tool_name="send_email_bulk",
        tool_params="{}",
        approved=True,
        executed=True,
    )
    db.session.add(bulk_call)
    db.session.commit()

    email_ok, _ = registry.check_permission(db.session, agent.id, "use_tool_send_email")
    bulk_ok, bulk_reason = registry.check_permission(
        db.session, agent.id, "use_tool_send_email_bulk"
    )

    assert email_ok is True
    assert bulk_ok is False
    assert "Daily limit (1) exceeded" in bulk_reason


def test_non_tool_permission_uses_exact_activity_type_match(db):
    registry = AgentRegistry()
    agent, _ = registry.register_agent(db.session, db.org.id, "bot")
    registry.add_permission(db.session, agent.id, "read_db", max_uses_per_day=1)

    registry.log_activity(db.session, agent.id, db.org.id, "read_db_admin", "admin read", "success")
    allowed, _ = registry.check_permission(db.session, agent.id, "read_db")
    assert allowed is True

    registry.log_activity(db.session, agent.id, db.org.id, "read_db", "normal read", "success")
    blocked, reason = registry.check_permission(db.session, agent.id, "read_db")
    assert blocked is False
    assert "Daily limit (1) exceeded" in reason


def test_denied_check_releases_sqlite_lock(db):
    registry = AgentRegistry()
    agent, _ = registry.register_agent(db.session, db.org.id, "bot")
    agent_id = agent.id
    db.session.rollback()

    # Missing permission denial must roll back the BEGIN IMMEDIATE transaction.
    assert not db.session.in_transaction()
    allowed, _ = registry.check_permission(db.session, agent_id, "use_tool_send_email")
    assert allowed is False
    assert not db.session.in_transaction()

    # Exhausted daily limit denial must also release the lock.
    registry.add_permission(db.session, agent_id, "use_tool_send_email", max_uses_per_day=0)
    db.session.rollback()
    assert not db.session.in_transaction()
    allowed, reason = registry.check_permission(db.session, agent_id, "use_tool_send_email")
    assert allowed is False
    assert "Daily limit (0) exceeded" in reason
    assert not db.session.in_transaction()

    # Another session must be able to acquire a write lock immediately.
    with Session(db.engine) as other:
        other.connection().exec_driver_sql("BEGIN IMMEDIATE")
        other.rollback()


def _tool_calls(engine, agent_id):
    with Session(engine) as session:
        return len(session.exec(select(ToolCall).where(ToolCall.agent_id == agent_id)).all())


def _registered(db, limit):
    registry = AgentRegistry()
    agent, _ = registry.register_agent(db.session, db.org.id, "bot")
    registry.add_permission(db.session, agent.id, "use_tool_send_email", max_uses_per_day=limit)
    return registry, agent.id


@pytest.mark.parametrize(
    ("first_in_transaction", "second_in_transaction"),
    [(False, False), (True, False), (False, True), (True, True)],
)
def test_a_second_check_cannot_count_while_the_first_holds_the_lock(
    db, first_in_transaction, second_in_transaction
):
    # The second session's connection does not wait for a lock, so it fails at
    # once where it would have to wait: no timing is involved. Without the lock
    # it would count 0, before the first attempt is recorded, and be allowed.
    registry, agent_id = _registered(db, 1)
    nowait = create_engine(db.engine.url, connect_args={"check_same_thread": False, "timeout": 0})
    try:
        with Session(db.engine) as first:
            if first_in_transaction:
                first.exec(select(Organization)).all()
            assert registry.check_permission(first, agent_id, "use_tool_send_email") == (True, None)
            with Session(nowait) as second:
                if second_in_transaction:
                    second.exec(select(Organization)).all()
                with pytest.raises(OperationalError, match="database is locked"):
                    registry.check_permission(second, agent_id, "use_tool_send_email")
            ToolApprovalSystem().approve_tool_call(first, agent_id, "send_email", {})

        with Session(db.engine) as third:
            allowed, reason = registry.check_permission(third, agent_id, "use_tool_send_email")
        assert allowed is False
        assert "Daily limit (1) exceeded" in reason
        assert _tool_calls(db.engine, agent_id) == 1
    finally:
        nowait.dispose()


@pytest.mark.parametrize("held", ["open transaction", "kept after commit"])
def test_a_limit_another_session_lowered_is_read_under_the_lock_and_kept(db, held):
    registry, agent_id = _registered(db, 10)
    with Session(db.engine, expire_on_commit=held != "kept after commit") as first:
        perm = first.exec(select(AgentPermission).where(AgentPermission.agent_id == agent_id)).one()
        assert perm.max_uses_per_day == 10
        if held == "kept after commit":
            first.commit()
            assert not first.in_transaction()
        with Session(db.engine) as other:
            lowered = other.exec(select(AgentPermission).where(AgentPermission.agent_id == agent_id)).one()
            lowered.max_uses_per_day = 0
            other.add(lowered)
            other.commit()

        allowed, reason = registry.check_permission(first, agent_id, "use_tool_send_email")
        first.commit()

    assert allowed is False
    assert "Daily limit (0) exceeded" in reason
    with Session(db.engine) as check:
        stored = check.exec(select(AgentPermission).where(AgentPermission.agent_id == agent_id)).one()
        assert stored.max_uses_per_day == 0


def test_an_error_under_the_lock_is_raised_and_releases_the_lock(db, monkeypatch):
    registry, agent_id = _registered(db, 1)
    db.session.rollback()

    def broken_count(*_args):
        raise RuntimeError("count failed")

    monkeypatch.setattr(registry, "_count_permission_usage_today", broken_count)
    with pytest.raises(RuntimeError, match="count failed"):
        registry.check_permission(db.session, agent_id, "use_tool_send_email")
    assert not db.session.in_transaction()

    nowait = create_engine(db.engine.url, connect_args={"check_same_thread": False, "timeout": 0})
    try:
        with Session(nowait) as other:
            other.connection().exec_driver_sql("BEGIN IMMEDIATE")
            other.rollback()
    finally:
        nowait.dispose()


def test_a_permission_for_one_resource_does_not_allow_another(db):
    registry = AgentRegistry()
    agent, _ = registry.register_agent(db.session, db.org.id, "bot")
    registry.add_permission(db.session, agent.id, "read_db", resource="orders", max_uses_per_day=1)

    assert registry.check_permission(db.session, agent.id, "read_db", resource="orders") == (True, None)
    db.session.rollback()
    allowed, reason = registry.check_permission(db.session, agent.id, "read_db", resource="users")
    assert allowed is False
    assert "does not have 'read_db' permission" in reason


def test_a_limit_of_zero_refuses_every_use(db):
    registry, agent_id = _registered(db, 0)
    allowed, reason = registry.check_permission(db.session, agent_id, "use_tool_send_email")
    assert allowed is False
    assert "Daily limit (0) exceeded" in reason


@pytest.fixture
def route(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from qwed_new.api import main

    engine = create_engine(
        f"sqlite:///{tmp_path / 'route.db'}",
        connect_args={"check_same_thread": False, "timeout": 30},
        pool_size=2,
        max_overflow=0,
    )
    SQLModel.metadata.create_all(engine)

    def session_of_the_request():
        with Session(engine) as session:
            yield session

    main.app.dependency_overrides[main.get_session] = session_of_the_request
    registry = main.agent_registry
    with Session(engine) as session:
        # An id of its own: the organisation's rate limit is shared in CI.
        org = Organization(id=10**6 + secrets.randbelow(10**8), name="acme", display_name="Acme")
        session.add(org)
        session.commit()
        agent, token = registry.register_agent(session, org.id, "bot")
        registry.add_permission(session, agent.id, "use_tool_send_email", max_uses_per_day=1)
        agent_id = agent.id
    try:
        yield SimpleNamespace(engine=engine, agent_id=agent_id, token=token, client=TestClient(main.app))
    finally:
        main.app.dependency_overrides.clear()
        engine.dispose()


def test_the_tool_call_route_refuses_the_call_past_the_limit(route):
    def call():
        return route.client.post(
            f"/agents/{route.agent_id}/tools/send_email",
            headers={"x-agent-token": route.token},
            json={"tool_params": {"to": "a@example.com"}},
        )

    first, second = call(), call()

    assert first.status_code == 200
    assert second.status_code == 403
    assert "Daily limit (1) exceeded" in second.json()["detail"]
    assert _tool_calls(route.engine, route.agent_id) == 1
    assert route.engine.pool.checkedout() == 0
    with Session(route.engine) as session:
        types = [
            row.activity_type
            for row in session.exec(select(AgentActivity).where(AgentActivity.agent_id == route.agent_id)).all()
        ]
    assert types.count("tool_call_success") == 1
    assert types.count("tool_call_blocked") == 1


def _postgres_url():
    url = os.environ.get("DATABASE_URL", "")
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    return url if url.startswith("postgresql") else None


@pytest.fixture
def pg():
    url = _postgres_url()
    if url is None:
        pytest.skip("needs DATABASE_URL to name a PostgreSQL database, as in the CI test job")
    # A schema of its own, so that tests running in parallel on the same
    # database do not share tables.
    schema = f"test_804_{uuid.uuid4().hex[:12]}"
    admin = create_engine(url)
    with admin.begin() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
    try:
        SQLModel.metadata.create_all(engine)
        with Session(engine) as session:
            org = Organization(name="acme", display_name="Acme")
            session.add(org)
            session.commit()
            session.refresh(org)
            yield SimpleNamespace(engine=engine, session=session, org=org)
    finally:
        engine.dispose()
        with admin.begin() as connection:
            connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()


def test_postgres_a_second_check_cannot_count_while_the_first_holds_the_lock(pg):
    registry, agent_id = _registered(pg, 1)
    with Session(pg.engine) as first:
        assert registry.check_permission(first, agent_id, "use_tool_send_email") == (True, None)
        with Session(pg.engine) as second:
            # Fail at once where the row lock would make it wait.
            second.exec(text("SET LOCAL lock_timeout = '100ms'"))
            with pytest.raises(OperationalError, match="lock timeout"):
                registry.check_permission(second, agent_id, "use_tool_send_email")
            second.rollback()
        ToolApprovalSystem().approve_tool_call(first, agent_id, "send_email", {})

    with Session(pg.engine) as third:
        allowed, reason = registry.check_permission(third, agent_id, "use_tool_send_email")
        third.rollback()
    assert allowed is False
    assert "Daily limit (1) exceeded" in reason
    assert _tool_calls(pg.engine, agent_id) == 1


def test_postgres_a_limit_another_session_lowered_is_read_under_the_lock(pg):
    registry, agent_id = _registered(pg, 10)
    with Session(pg.engine) as first:
        perm = first.exec(select(AgentPermission).where(AgentPermission.agent_id == agent_id)).one()
        assert perm.max_uses_per_day == 10
        with Session(pg.engine) as other:
            lowered = other.exec(select(AgentPermission).where(AgentPermission.agent_id == agent_id)).one()
            lowered.max_uses_per_day = 0
            other.add(lowered)
            other.commit()

        allowed, reason = registry.check_permission(first, agent_id, "use_tool_send_email")
        first.rollback()

    assert allowed is False
    assert "Daily limit (0) exceeded" in reason
