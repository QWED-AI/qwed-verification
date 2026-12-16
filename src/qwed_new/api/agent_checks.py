"""What an agent's /agents/{id}/verify request must pass before a model sees it:
its token, its daily budget and the guards. Kept out of api/main.py, which is
at the size limit of the deterministic security scan.
"""

from typing import Optional, Protocol

from fastapi import HTTPException
from sqlmodel import Session

from qwed_new.core.agent_models import Agent
from qwed_new.core.agent_registry import agent_registry
from qwed_new.core.database import release_connection


class AgentRequest(Protocol):
    query: str
    tool_schema: Optional[dict]


def _require_authenticated_agent(session: Session, agent_id: int, x_agent_token: str) -> Agent:
    agent = agent_registry.authenticate_agent(session, x_agent_token)
    if not agent or agent.id != agent_id:
        raise HTTPException(status_code=401, detail="Invalid agent token")
    return agent


def _enforce_agent_budget(session: Session, agent_id: int, agent: Agent, query: str) -> None:
    budget_ok, budget_reason = agent_registry.check_budget(session, agent_id)
    if budget_ok:
        return

    agent_registry.log_activity(
        session, agent_id, agent.organization_id,
        "verification_request", "Budget exceeded", "blocked",
        input_data=query
    )
    raise HTTPException(status_code=403, detail=budget_reason)


def _run_exfiltration_check(session: Session, agent_id: int, agent: Agent, query: str) -> None:
    from qwed_sdk.guards.exfiltration_guard import ExfiltrationGuard

    guard = ExfiltrationGuard()
    res = guard.scan_payload(query)
    if res.get("verified"):
        return

    agent_registry.log_activity(
        session, agent_id, agent.organization_id,
        "verification_request", "Exfiltration blocked", "blocked",
        input_data=None
    )
    raise HTTPException(status_code=403, detail="Potential exfiltration detected: " + res.get("message", ""))


def _run_mcp_poison_check(session: Session, agent_id: int, agent: Agent, tool_schema: Optional[dict]) -> None:
    if not tool_schema:
        raise HTTPException(
            status_code=400,
            detail="'tool_schema' is required when mcp_poison check is enabled"
        )

    from qwed_sdk.guards.mcp_poison_guard import MCPPoisonGuard

    guard = MCPPoisonGuard()
    res = guard.verify_tool_definition(tool_schema)
    if res.get("verified"):
        return

    agent_registry.log_activity(
        session, agent_id, agent.organization_id,
        "verification_request", "MCP Poisoning blocked", "blocked",
        input_data=None
    )
    raise HTTPException(status_code=403, detail="Potential MCP Model Context Poisoning detected")


def _run_agent_security_checks(
    session: Session,
    agent_id: int,
    agent: Agent,
    request: AgentRequest,
) -> None:
    _run_exfiltration_check(session, agent_id, agent, request.query)
    if request.tool_schema:
        _run_mcp_poison_check(session, agent_id, agent, request.tool_schema)


def admit_agent_request(session: Session, agent_id: int, x_agent_token: str, request: AgentRequest) -> Agent:
    """The agent, once its token, budget and request are accepted. Holds no
    connection after it returns, so none is kept while the model answers."""
    agent = _require_authenticated_agent(session, agent_id, x_agent_token)
    _enforce_agent_budget(session, agent_id, agent, request.query)
    _run_agent_security_checks(session, agent_id, agent, request)
    # An earlier commit expired it, and it is kept as loaded.
    session.refresh(agent)
    release_connection(session, agent)
    return agent
