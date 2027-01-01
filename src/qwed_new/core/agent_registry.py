"""
Agent Registry: Registration and management service for AI agents.

This module handles:
- Agent registration
- Authentication
- Permission management
- Activity logging
"""

import secrets
from typing import List, Optional, Tuple
from sqlalchemy import func, update
from sqlmodel import Session, col, select
from datetime import datetime, timedelta, timezone

from qwed_new.auth.security import AGENT_TOKEN_HASH_PREFIX, hash_agent_token

from qwed_new.core.agent_models import (
    Agent, AgentPermission, AgentActivity, ToolCall,
    AgentType, AgentStatus
)
from qwed_new.core.tool_approval import SAFE_OPERATIONS

def _as_utc(value: datetime) -> datetime:
    """Treat a naive stored datetime as UTC so it compares with aware ones."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


# The tools the tool route (/agents/{id}/tools/{tool}) can approve: it checks
# the permission use_tool_<tool>, then approves only these
# (ToolApprovalSystem). No other name grants anything (GHSA-hg68-hg59-ph4v).
AGENT_TOOLS = tuple(sorted(SAFE_OPERATIONS))
KNOWN_AGENT_PERMISSIONS = frozenset(f"use_tool_{tool}" for tool in AGENT_TOOLS)
# The largest daily budget an agent may be given, in USD.
MAX_AGENT_COST_PER_DAY = 10_000.0


def registration_error(permissions: Optional[List[str]], max_cost_per_day: float) -> Optional[str]:
    """Why an agent cannot be registered with these permissions and this
    daily budget, or None: the permissions must be a list of known names,
    each once (so at most one per known tool), and the budget a number above
    0 and at most MAX_AGENT_COST_PER_DAY."""
    permissions = [] if permissions is None else permissions
    if not isinstance(permissions, (list, tuple)) or not all(isinstance(p, str) for p in permissions):
        return "permissions must be a list of permission names."
    if len(set(permissions)) != len(permissions):
        return "Each permission may be given once."
    unknown = sorted(repr(p[:64]) for p in permissions if p not in KNOWN_AGENT_PERMISSIONS)
    if unknown:
        return f"Unknown permission(s): {', '.join(unknown[:10])}. Known: {', '.join(sorted(KNOWN_AGENT_PERMISSIONS))}."
    if not isinstance(max_cost_per_day, (int, float)) or isinstance(max_cost_per_day, bool) or not (
        0 < max_cost_per_day <= MAX_AGENT_COST_PER_DAY
    ):
        return f"max_cost_per_day must be above 0 and at most {MAX_AGENT_COST_PER_DAY:g}."
    return None


class AgentRegistry:
    """
    Central registry for managing AI agents.
    Similar to how an OS manages processes.
    """
    
    def __init__(self):
        pass
    
    def register_agent(
        self,
        session: Session,
        organization_id: int,
        name: str,
        agent_type: str = AgentType.AUTONOMOUS,
        description: Optional[str] = None,
        permissions: Optional[List[str]] = None,
        max_cost_per_day: float = 100.0,
        created_by_user_id: Optional[int] = None
    ) -> Tuple[Agent, str]:
        """
        Register a new AI agent with QWED.
        
        Returns:
            (Agent object, agent_token). The token is returned once; only its
            digest is stored (#478).

        Raises:
            ValueError: an unknown permission, or a daily budget outside the
                bound (registration_error).
        """
        error = registration_error(permissions, max_cost_per_day)
        if error:
            raise ValueError(error)
        # Generate secure token
        agent_token = self._generate_agent_token()

        # Create agent
        agent = Agent(
            organization_id=organization_id,
            name=name,
            agent_type=agent_type,
            description=description,
            agent_token=hash_agent_token(agent_token),
            max_cost_per_day=max_cost_per_day,
            created_by_user_id=created_by_user_id
        )
        
        session.add(agent)
        session.commit()
        session.refresh(agent)
        
        # Add default permissions
        if permissions:
            for perm in permissions:
                self.add_permission(session, agent.id, perm)
        
        return agent, agent_token
    
    def authenticate_agent(
        self,
        session: Session,
        agent_token: str
    ) -> Optional[Agent]:
        """
        Verify agent token and return agent if valid.

        The token is looked up by its digest, so a row that still holds a
        plaintext token (not yet migrated) never matches: fail closed.
        """
        if not isinstance(agent_token, str) or not agent_token:
            return None
        statement = select(Agent).where(
            Agent.agent_token == hash_agent_token(agent_token),
            Agent.status == AgentStatus.ACTIVE
        )
        agent = session.exec(statement).first()

        if agent:
            # Update last active timestamp
            agent.last_active = datetime.now(timezone.utc)
            session.add(agent)
            session.commit()
        
        return agent
    
    def add_permission(
        self,
        session: Session,
        agent_id: int,
        permission_type: str,
        resource: Optional[str] = None,
        max_uses_per_day: Optional[int] = None,
        expires_at: Optional[datetime] = None
    ) -> AgentPermission:
        """
        Grant a permission to an agent.
        """
        permission = AgentPermission(
            agent_id=agent_id,
            permission_type=permission_type,
            resource=resource,
            max_uses_per_day=max_uses_per_day,
            expires_at=expires_at
        )
        
        session.add(permission)
        session.commit()
        session.refresh(permission)
        
        return permission
    
    def check_permission(
        self,
        session: Session,
        agent_id: int,
        permission_type: str,
        resource: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if agent has a specific permission.
        
        Returns:
            (allowed: bool, reason: Optional[str])

        The permission rows are locked before they are read, and an answer
        of True leaves the lock held, so that the caller records the attempt
        (``approve_tool_call``) before another check can count: the caller
        must then commit or roll back. A denial releases a lock this call
        took; one taken inside the caller's transaction ends with it.
        """
        bind = session.get_bind()
        dialect = bind.dialect.name if bind is not None else ""
        in_existing_tx = session.in_transaction()
        began_immediate = False
        if dialect == "sqlite":
            if in_existing_tx:
                # SQLite has no row locks, and the caller's transaction may
                # not have begun one yet: writing the rows takes the database's
                # write lock. The value is assigned to itself, so a limit
                # another session has just changed is kept, not overwritten.
                session.exec(
                    update(AgentPermission)
                    .where(
                        col(AgentPermission.agent_id) == agent_id,
                        col(AgentPermission.permission_type) == permission_type,
                    )
                    .values(max_uses_per_day=AgentPermission.max_uses_per_day)
                    .execution_options(synchronize_session=False)
                )
            else:
                session.connection().exec_driver_sql("BEGIN IMMEDIATE")
                began_immediate = True

        def _deny(reason: str) -> Tuple[bool, str]:
            if began_immediate:
                session.rollback()
            return False, reason

        try:
            # Get all permissions for this agent
            statement = select(AgentPermission).where(
                AgentPermission.agent_id == agent_id,
                AgentPermission.permission_type == permission_type
            )

            if resource:
                statement = statement.where(AgentPermission.resource == resource)

            if dialect and dialect != "sqlite":
                # Lock the permission row(s) until commit so concurrent requests serialize.
                statement = statement.with_for_update()

            # Read under the lock, over any copy the session already holds.
            permissions = session.exec(
                statement.execution_options(populate_existing=True)
            ).all()

            if not permissions:
                return _deny(f"Agent does not have '{permission_type}' permission")

            # Check if any permission is valid
            for perm in permissions:
                # Check expiration
                if perm.expires_at and _as_utc(perm.expires_at) < datetime.now(timezone.utc):
                    continue

                # Check daily usage limit
                if perm.max_uses_per_day is not None:
                    today_usage = self._count_permission_usage_today(
                        session, agent_id, permission_type
                    )
                    if today_usage >= perm.max_uses_per_day:
                        return _deny(f"Daily limit ({perm.max_uses_per_day}) exceeded for '{permission_type}'")

                # Permission is valid
                return True, None

            return _deny(f"All permissions for '{permission_type}' are expired or exhausted")
        except Exception:
            if began_immediate:
                session.rollback()
            raise
    
    def log_activity(
        self,
        session: Session,
        agent_id: int,
        organization_id: int,
        activity_type: str,
        description: str,
        status: str,
        input_data: Optional[str] = None,
        output_data: Optional[str] = None,
        cost: float = 0.0,
        latency_ms: Optional[float] = None,
        ip_address: Optional[str] = None
    ) -> AgentActivity:
        """
        Log an agent activity (audit trail).
        """
        activity = AgentActivity(
            agent_id=agent_id,
            organization_id=organization_id,
            activity_type=activity_type,
            description=description,
            status=status,
            input_data=input_data,
            output_data=output_data,
            cost=cost,
            latency_ms=latency_ms,
            ip_address=ip_address
        )
        
        session.add(activity)
        
        # Added by the database, not read here and written back: calls of one
        # agent log at the same time, and each of their costs must count
        # against its budget.
        session.exec(
            update(Agent)
            .where(col(Agent.id) == agent_id)
            .values(current_cost_today=Agent.current_cost_today + cost)
            .execution_options(synchronize_session=False)
        )

        session.commit()
        session.refresh(activity)
        
        return activity
    
    def check_budget(
        self,
        session: Session,
        agent_id: int
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if agent has budget remaining for today.
        """
        agent = session.get(Agent, agent_id)
        
        if not agent:
            return False, "Agent not found"
        
        if agent.current_cost_today >= agent.max_cost_per_day:
            return False, f"Daily budget ({agent.max_cost_per_day}) exceeded"
        
        return True, None
    
    def reset_daily_costs(self, session: Session):
        """
        Reset all agents' daily costs (should be run daily via cron).
        """
        statement = select(Agent).where(Agent.current_cost_today > 0)
        agents = session.exec(statement).all()
        
        for agent in agents:
            agent.current_cost_today = 0.0
            session.add(agent)
        
        session.commit()
    
    def suspend_agent(
        self,
        session: Session,
        agent_id: int,
        reason: str
    ):
        """
        Suspend an agent (stops it from operating).
        """
        agent = session.get(Agent, agent_id)
        if agent:
            agent.status = AgentStatus.SUSPENDED
            session.add(agent)
            session.commit()
            
            # Log suspension
            self.log_activity(
                session,
                agent_id,
                agent.organization_id,
                "suspension",
                f"Agent suspended: {reason}",
                "suspended"
            )
    
    def reissue_agent_token(self, session: Session, agent: Agent) -> Optional[str]:
        """Give an agent a new token, returned once; the old one stops working.

        None if the agent's token is no longer the one ``agent`` was loaded
        with: another request re-issued it, and only one of them may be told
        that its token works.

        Optional after the #478 migration: hashing in place keeps existing
        tokens valid, but a token that sat in plaintext may also sit in a
        database backup, so its owner may want a new one.
        """
        agent_token = self._generate_agent_token()
        result = session.exec(
            update(Agent)
            .where(col(Agent.id) == agent.id, col(Agent.agent_token) == agent.agent_token)
            .values(agent_token=hash_agent_token(agent_token))
            .execution_options(synchronize_session=False)
        )
        session.commit()
        session.refresh(agent)
        return agent_token if result.rowcount else None

    def migrate_plaintext_agent_tokens(self, session: Session) -> int:
        """Hash every agent token still stored in plaintext (#478).

        Idempotent: a hashed row carries AGENT_TOKEN_HASH_PREFIX and is left
        alone, so running this again changes nothing. Existing tokens keep
        working. Returns how many rows were hashed.

        Each row is updated only if it still holds the plaintext that was
        read, so a token re-issued (or hashed by another worker) in between
        is never overwritten with the old token's digest.
        """
        statement = select(Agent.id, Agent.agent_token).where(
            ~col(Agent.agent_token).startswith(AGENT_TOKEN_HASH_PREFIX)
        )
        migrated = 0
        for agent_id, plaintext in session.exec(statement).all():
            result = session.exec(
                update(Agent)
                .where(col(Agent.id) == agent_id, col(Agent.agent_token) == plaintext)
                .values(agent_token=hash_agent_token(plaintext))
            )
            migrated += result.rowcount
        session.commit()
        return migrated

    def _generate_agent_token(self) -> str:
        """
        Generate a secure agent authentication token.
        Format: agent_<64 random hex chars>
        """
        return f"agent_{secrets.token_hex(32)}"
    
    def _count_permission_usage_today(
        self,
        session: Session,
        agent_id: int,
        permission_type: str
    ) -> int:
        """
        Count how many times an agent used a permission today (UTC).

        For tool permissions (``use_tool_<tool>``), counts every ``ToolCall`` row
        with the exact ``tool_name`` recorded today—i.e., every attempt that was
        permitted by ``check_permission`` and reached ``approve_tool_call``,
        whether or not the tool subsequently ran or succeeded. Matching
        ``tool_name`` exactly prevents prefix-sharing tools (e.g.
        ``send_email`` vs ``send_email_bulk``) from counting for each other.

        For non-tool permissions, matches ``AgentActivity.activity_type`` exactly.
        """
        today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        tomorrow_start = today_start + timedelta(days=1)

        if permission_type.startswith("use_tool_"):
            tool_name = permission_type[len("use_tool_"):]
            statement = select(func.count(col(ToolCall.id))).where(
                ToolCall.agent_id == agent_id,
                ToolCall.tool_name == tool_name,
                ToolCall.timestamp >= today_start,
                ToolCall.timestamp < tomorrow_start,
            )
            return int(session.exec(statement).one())

        statement = select(func.count(col(AgentActivity.id))).where(
            AgentActivity.agent_id == agent_id,
            AgentActivity.activity_type == permission_type,
            AgentActivity.timestamp >= today_start,
            AgentActivity.timestamp < tomorrow_start,
        )
        return int(session.exec(statement).one())

# Global singleton
agent_registry = AgentRegistry()
