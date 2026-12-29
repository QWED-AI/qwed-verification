from datetime import datetime, timedelta, timezone
import threading
from types import SimpleNamespace

import pytest
from sqlmodel import Session, SQLModel, create_engine, select

from qwed_new.core.agent_models import AgentPermission, ToolCall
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
    from qwed_new.core.agent_models import AgentActivity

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
    approval = ToolApprovalSystem()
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


def test_concurrent_calls_respect_limit_of_one(db):
    registry = AgentRegistry()
    approval = ToolApprovalSystem()
    agent = _register_with_limit(
        registry, db.session, db.org.id, ["use_tool_send_email"], {"use_tool_send_email": 1}
    )
    agent_id = agent.id
    count_barrier = threading.Barrier(2)
    real_count = registry._count_permission_usage_today

    def synced_count(session, aid, perm_type):
        count = real_count(session, aid, perm_type)
        # With the lock held, the second worker cannot enter _count_permission_usage_today,
        # so the first worker times out and proceeds to insert. Without the lock, both
        # workers count 0 together and both get allowed.
        try:
            count_barrier.wait(timeout=0.3)
        except threading.BrokenBarrierError:
            pass
        return count

    registry._count_permission_usage_today = synced_count
    start_barrier = threading.Barrier(2)
    results: list[tuple[bool, str | None]] = []
    results_lock = threading.Lock()

    def worker():
        with Session(db.engine) as worker_session:
            start_barrier.wait()
            allowed, reason = registry.check_permission(
                worker_session, agent_id, "use_tool_send_email"
            )
            if allowed:
                approval.approve_tool_call(worker_session, agent_id, "send_email", {})
            with results_lock:
                results.append((allowed, reason))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(ok for ok, _ in results) == [False, True]
    rejected_reasons = [reason for ok, reason in results if not ok]
    assert "Daily limit (1) exceeded" in rejected_reasons[0]


def test_concurrent_call_with_open_read_transaction_respects_limit(db):
    registry = AgentRegistry()
    approval = ToolApprovalSystem()
    agent = _register_with_limit(
        registry, db.session, db.org.id, ["use_tool_send_email"], {"use_tool_send_email": 1}
    )
    agent_id = agent.id
    first_counted = threading.Event()
    second_done = threading.Event()
    real_count = registry._count_permission_usage_today
    calls = 0
    calls_lock = threading.Lock()

    def paused_first_count(session, aid, perm_type):
        nonlocal calls
        count = real_count(session, aid, perm_type)
        with calls_lock:
            calls += 1
            is_first = calls == 1
        if is_first:
            first_counted.set()
            # Give the second worker time to run; with the permission-row UPDATE
            # holding the SQLite write lock, the second worker must wait until commit.
            second_done.wait(timeout=0.3)
        return count

    registry._count_permission_usage_today = paused_first_count
    results: list[tuple[bool, str | None]] = []
    results_lock = threading.Lock()

    def first_worker():
        with Session(db.engine) as s1:
            # Open a read transaction so check_permission skips BEGIN IMMEDIATE.
            s1.exec(select(Organization)).all()
            assert s1.in_transaction()
            allowed, reason = registry.check_permission(s1, agent_id, "use_tool_send_email")
            if allowed:
                approval.approve_tool_call(s1, agent_id, "send_email", {})
            with results_lock:
                results.append((allowed, reason))

    def second_worker():
        first_counted.wait(timeout=5)
        with Session(db.engine) as s2:
            allowed, reason = registry.check_permission(s2, agent_id, "use_tool_send_email")
            if allowed:
                approval.approve_tool_call(s2, agent_id, "send_email", {})
            with results_lock:
                results.append((allowed, reason))
        second_done.set()

    t1 = threading.Thread(target=first_worker)
    t2 = threading.Thread(target=second_worker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert sorted(ok for ok, _ in results) == [False, True]
    rejected_reasons = [reason for ok, reason in results if not ok]
    assert "Daily limit (1) exceeded" in rejected_reasons[0]
