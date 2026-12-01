"""Registering an agent needs an owner or an admin (GHSA-hg68-hg59-ph4v).

POST /agents/register depended only on get_current_tenant, so any live API
key of an organisation, a viewer's included, could register an agent with
any permissions and any daily budget, and created_by_user_id stayed empty.
The other agent routes require an owner or an admin.
"""
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine, select

from qwed_new.api import main
from qwed_new.auth.security import generate_api_key
from qwed_new.core.agent_models import Agent, AgentPermission
from qwed_new.core.agent_registry import (
    AGENT_TOOLS,
    KNOWN_AGENT_PERMISSIONS,
    MAX_AGENT_COST_PER_DAY,
    AgentRegistry,
    registration_error,
)
from qwed_new.core.models import ApiKey, Organization, User
from qwed_new.core.tool_approval import SAFE_OPERATIONS, ToolApprovalSystem


@pytest.fixture
def api(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'agents.db'}")
    SQLModel.metadata.create_all(engine)
    session = Session(engine)
    org = Organization(name="acme", display_name="Acme")
    session.add(org)
    session.commit()
    session.refresh(org)
    users, keys = {}, {}
    for role in ("viewer", "member", "admin", "owner"):
        user = User(email=f"{role}@acme.example.com", password_hash="x", organization_id=org.id, role=role)
        session.add(user)
        session.commit()
        session.refresh(user)
        raw, digest = generate_api_key()
        session.add(ApiKey(key_hash=digest, key_preview=raw[:8], organization_id=org.id, user_id=user.id))
        session.commit()
        users[role], keys[role] = user, raw
    main.app.dependency_overrides[main.get_session] = lambda: session
    client = TestClient(main.app)

    def register(who=None, **body):
        headers = {"x-api-key": keys[who]} if who else {}
        return client.post("/agents/register", headers=headers, json={"name": "bot", **body})

    def use_tool(agent, tool):
        return client.post(
            f"/agents/{agent['agent_id']}/tools/{tool}",
            headers={"x-agent-token": agent["agent_token"]},
            json={"tool_params": {"q": "x"}},
        )

    yield SimpleNamespace(register=register, use_tool=use_tool, session=session, users=users)
    main.app.dependency_overrides.clear()
    session.close()


@pytest.mark.parametrize("who", ["viewer", "member"])
def test_a_viewer_or_member_cannot_register_an_agent(api, who):
    # The advisory's row: a viewer asking for code execution and a huge budget.
    response = api.register(who, permissions=["use_tool_execute_code", "use_tool_database_write"], max_cost_per_day=100.0)
    assert response.status_code == 403
    assert api.session.exec(select(Agent)).all() == []


def test_without_a_key_or_session_registration_is_refused(api):
    assert api.register().status_code == 401


@pytest.mark.parametrize("who", ["admin", "owner"])
def test_an_owner_or_admin_registers_and_the_agent_names_them(api, who):
    response = api.register(who, permissions=["use_tool_query_data"], max_cost_per_day=50.0)
    assert response.status_code == 200
    assert response.json()["agent_token"]
    (agent,) = api.session.exec(select(Agent)).all()
    assert agent.created_by_user_id == api.users[who].id
    assert agent.max_cost_per_day == 50.0
    (permission,) = api.session.exec(select(AgentPermission)).all()
    assert permission.permission_type == "use_tool_query_data"


@pytest.mark.parametrize("tool", sorted(SAFE_OPERATIONS))
def test_every_permission_that_can_be_granted_lets_the_agent_use_its_tool(api, tool):
    agent = api.register("owner", permissions=[f"use_tool_{tool}"]).json()
    used = api.use_tool(agent, tool)
    assert used.status_code == 200
    assert used.json()["approved"] is True
    # The permission grants that tool only.
    other = next(t for t in sorted(SAFE_OPERATIONS) if t != tool)
    assert api.use_tool(agent, other).status_code == 403


@pytest.mark.parametrize("permissions", [
    ["execute_code"],
    ["database_write"],
    ["use_tool_execute_code", "admin"],
    ["USE_TOOL_QUERY_DATA"],
    ["use_tool_query_data "],
    ["use_tool_"],
    ["use_tool_anything"],
    [""],
    # Names of the agent service's own tool list, which the tool route never
    # approves, and a tool it holds for manual approval.
    ["use_tool_database_read"],
    ["use_tool_execute_code"],
    ["use_tool_send_money"],
    # A known name twice.
    ["use_tool_query_data", "use_tool_query_data"],
])
def test_an_unknown_or_repeated_permission_is_refused(api, permissions):
    assert api.register("owner", permissions=permissions).status_code == 422
    assert api.session.exec(select(Agent)).all() == []


@pytest.mark.parametrize("budget", [0, -1, MAX_AGENT_COST_PER_DAY + 0.01, 1e9, "1e9", "inf", "nan"])
def test_a_daily_budget_outside_the_bound_is_refused(api, budget):
    assert api.register("owner", max_cost_per_day=budget).status_code == 422


@pytest.mark.parametrize("budget", [0.01, 100.0, MAX_AGENT_COST_PER_DAY])
def test_a_daily_budget_inside_the_bound_is_accepted(api, budget):
    assert api.register("owner", max_cost_per_day=budget).status_code == 200


def test_the_registry_refuses_the_same_directly(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        with pytest.raises(ValueError, match="Unknown permission"):
            AgentRegistry().register_agent(session, 1, "bot", permissions=["execute_code"])
        with pytest.raises(ValueError, match="max_cost_per_day"):
            AgentRegistry().register_agent(session, 1, "bot", max_cost_per_day=float("inf"))
        with pytest.raises(ValueError, match="list of permission names"):
            AgentRegistry().register_agent(session, 1, "bot", permissions=[None])
        with pytest.raises(ValueError, match="list of permission names"):
            AgentRegistry().register_agent(session, 1, "bot", permissions="use_tool_query_data")
        assert session.exec(select(Agent)).all() == []


def test_the_known_permissions_are_the_tools_the_tool_route_approves():
    assert set(AGENT_TOOLS) == SAFE_OPERATIONS == ToolApprovalSystem().safe_operations
    assert KNOWN_AGENT_PERMISSIONS == {f"use_tool_{tool}" for tool in SAFE_OPERATIONS}
    assert registration_error(sorted(KNOWN_AGENT_PERMISSIONS), 100.0) is None
    # The names tests/test_agents.ps1 registers with.
    assert registration_error(["use_tool_send_email", "use_tool_query_data"], 100.0) is None
    assert registration_error([], True) is not None


def test_an_unknown_name_in_the_refusal_is_cut_short():
    error = registration_error(["x" * 10_000], 100.0)
    assert len(error) < 1_000
