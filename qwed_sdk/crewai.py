"""
QWED CrewAI Integration

Provides seamless integration with CrewAI for automatic verification
of agent outputs and task results.

Usage:
    from qwed_sdk.crewai import QWEDVerifiedAgent, QWEDVerificationTool

    # Wrap any CrewAI agent
    agent = QWEDVerifiedAgent(
        role="Analyst",
        goal="Perform accurate calculations",
        verification_enabled=True
    )
"""

from typing import Any, Dict, List, Optional, Callable
from dataclasses import dataclass, field

from ._tool_answers import (
    NO_SQL_SCHEMA,
    code_issue_lines,
    natural_language_answer,
    server_message,
    undecided_answer,
)

# Import QWED client
try:
    from qwed_sdk import QWEDClient
except ImportError:
    from ..client import QWEDClient


# ============================================================================
# CrewAI Imports
# ============================================================================

try:
    from crewai import Agent, Crew
    from crewai.tools import BaseTool
    CREWAI_AVAILABLE = True
except ImportError:
    CREWAI_AVAILABLE = False
    # Stub classes
    class Agent:
        pass
    class Crew:
        pass
    class BaseTool:
        pass


# ============================================================================
# QWED Verification Tool for CrewAI
# ============================================================================

class QWEDVerificationTool(BaseTool if CREWAI_AVAILABLE else object):
    """
    CrewAI Tool that provides deterministic verification capabilities.
    
    Example:
        from crewai import Agent
        from qwed_sdk.crewai import QWEDVerificationTool
        
        agent = Agent(
            role="Mathematician",
            goal="Solve math problems accurately",
            tools=[QWEDVerificationTool()]
        )
    """
    
    name: str = "QWED Verification"
    description: str = (
        "Verify mathematical expressions, logical statements, code security, "
        "and SQL queries for correctness. Use this tool to confirm calculations, "
        "check code for vulnerabilities, and validate logical reasoning."
    )
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        if CREWAI_AVAILABLE:
            super().__init__()
        self._client = QWEDClient(
            api_key=api_key or "",
            base_url=base_url or "http://localhost:8000"
        )
    
    def _run(self, query: str) -> str:
        """Run verification on the given query."""
        try:
            result = self._client.verify(query)
            # /verify/natural_language admits nothing while the translation is
            # unverified, so not admitted is not "failed" (#606).
            return natural_language_answer(result, f"✅ VERIFIED: The statement '{query[:50]}...' is correct.")
        except Exception as e:
            return f"⚠️ ERROR: Unable to verify - {str(e)}"


class QWEDMathTool(QWEDVerificationTool):
    """Specialized tool for mathematical verification."""
    
    name: str = "QWED Math Verifier"
    description: str = (
        "Verify mathematical expressions and calculations with 100% accuracy. "
        "Input should be a mathematical expression like '2+2=4' or an equation to verify."
    )
    
    def _run(self, expression: str) -> str:
        try:
            result = self._client.verify_math(expression)
            if result.is_verified:
                return f"✅ VERIFIED: {expression} is mathematically correct."
            # Incorrect only when proven false; undecided is not wrong (#606).
            return undecided_answer(result) or f"❌ INCORRECT: {expression} is false. {server_message(result)}".rstrip()
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"


class QWEDCodeTool(QWEDVerificationTool):
    """Specialized tool for code security verification."""
    
    name: str = "QWED Code Security"
    description: str = (
        "Check code for security vulnerabilities before execution. "
        "Detects dangerous patterns like eval(), os.system(), SQL injection, etc."
    )
    
    def _run(self, code: str) -> str:
        try:
            result = self._client.verify_code(code)
            if result.is_verified:
                return "✅ SAFE: No security vulnerabilities detected in the code."
            # Unsafe only when proven unsafe: code that does not parse is
            # BLOCKED, not a vulnerability (#606).
            undecided = undecided_answer(result)
            if undecided is not None:
                return undecided
            lines = code_issue_lines(result, 3)
            if lines:
                return "⚠️ SECURITY ISSUES FOUND:\n" + "\n".join(f"• {line}" for line in lines)
            return f"❌ UNSAFE: {server_message(result) or 'Code contains security vulnerabilities.'}"
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"


class QWEDSQLTool(QWEDVerificationTool):
    """Specialized tool for SQL validation against a schema.

    /verify/sql checks a query against the tables it runs on, so the tool
    takes their schema when it is built (#608). Without one it answers
    UNVERIFIABLE and sends nothing.

    Example:
        tool = QWEDSQLTool(schema_ddl="CREATE TABLE users (id INT, name TEXT)")
    """

    name: str = "QWED SQL Validator"
    description: str = (
        "Validate SQL queries for security and correctness. "
        "Detects SQL injection patterns and dangerous operations."
    )

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        schema_ddl: str = "",
        dialect: str = "sqlite",
    ):
        super().__init__(api_key=api_key, base_url=base_url)
        self._schema_ddl = schema_ddl or ""
        # Only a dialect that is not given is SQLite (#556): an empty one is
        # sent as it is, and the server refuses it.
        self._dialect = "sqlite" if dialect is None else dialect

    def _run(self, query: str) -> str:
        if not self._schema_ddl.strip():
            return (
                f"⚠️ UNVERIFIABLE: {NO_SQL_SCHEMA}. Build the tool with schema_ddl, "
                "the CREATE TABLE statements the query runs against."
            )
        try:
            result = self._client.verify_sql(query, self._schema_ddl, self._dialect)
            if result.is_verified:
                return "✅ SAFE: SQL query is valid and secure."
            # Unsafe only when proven unsafe: SQL that does not parse is
            # BLOCKED, not an injection (#606).
            return undecided_answer(result) or f"❌ UNSAFE: {server_message(result) or 'the SQL query is not safe to execute'}"
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"


# ============================================================================
# QWED Verified Agent
# ============================================================================

@dataclass
class VerificationConfig:
    """Configuration for agent verification."""
    enabled: bool = True
    verify_math: bool = True
    verify_code: bool = True
    verify_sql: bool = True
    auto_correct: bool = False
    block_on_failure: bool = False
    log_results: bool = True
    # The schema and dialect the agent's SQL tool checks queries against
    # (#608). Without a schema, its SQL checks are UNVERIFIABLE.
    sql_schema_ddl: str = ""
    sql_dialect: str = "sqlite"


class QWEDVerifiedAgent:
    """
    Wrapper around CrewAI Agent that enforces verification.
    
    All task outputs are verified before being accepted.
    
    Example:
        from crewai import Task, Crew
        from qwed_sdk.crewai import QWEDVerifiedAgent
        
        analyst = QWEDVerifiedAgent(
            role="Financial Analyst",
            goal="Perform accurate financial calculations",
            backstory="Expert in financial modeling",
            verification_config=VerificationConfig(
                verify_math=True,
                auto_correct=True
            )
        )
        
        task = Task(
            description="Calculate compound interest...",
            agent=analyst.agent
        )
        
        crew = Crew(agents=[analyst.agent], tasks=[task])
        result = crew.kickoff()
        
        # Check verification status
        print(analyst.verification_summary())
    """
    
    def __init__(
        self,
        role: str,
        goal: str,
        backstory: str = "",
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        verification_config: Optional[VerificationConfig] = None,
        tools: Optional[List[Any]] = None,
        **agent_kwargs
    ):
        self._client = QWEDClient(
            api_key=api_key or "",
            base_url=base_url or "http://localhost:8000"
        )
        self.config = verification_config or VerificationConfig()
        
        # Track verifications
        self.verification_results: List[Dict[str, Any]] = []
        
        # Add QWED tools to agent
        qwed_tools = []
        if self.config.enabled:
            qwed_tools = [
                QWEDVerificationTool(api_key=api_key, base_url=base_url),
            ]
            if self.config.verify_math:
                qwed_tools.append(QWEDMathTool(api_key=api_key, base_url=base_url))
            if self.config.verify_code:
                qwed_tools.append(QWEDCodeTool(api_key=api_key, base_url=base_url))
            if self.config.verify_sql:
                qwed_tools.append(QWEDSQLTool(
                    api_key=api_key,
                    base_url=base_url,
                    schema_ddl=self.config.sql_schema_ddl,
                    dialect=self.config.sql_dialect,
                ))
        
        all_tools = (tools or []) + qwed_tools
        
        # Create the underlying CrewAI agent
        if CREWAI_AVAILABLE:
            self.agent = Agent(
                role=role,
                goal=goal,
                backstory=backstory or f"A {role} focused on {goal}",
                tools=all_tools,
                **agent_kwargs
            )
        else:
            self.agent = None
    
    def verify_output(self, output: str) -> Dict[str, Any]:
        """Verify an agent output."""
        # Not verified until a check says so (GHSA-83v6-6h23-pvp4): a
        # disabled config or an error leaves it unverified.
        result = {
            "output": output[:100] + "..." if len(output) > 100 else output,
            "verified": False,
            "status": "SKIPPED",
            "checks": []
        }

        try:
            # Verify if enabled
            if self.config.enabled:
                verification = self._client.verify(output)
                result["verified"] = verification.is_verified
                result["status"] = verification.status
                result["checks"].append({
                    "type": "general",
                    "verified": verification.is_verified
                })
                
                if self.config.log_results:
                    status = "✅" if verification.is_verified else "❌"
                    print(f"[QWED] {status} Agent output verified: {verification.status}")
        except Exception as e:
            result["verified"] = False
            result["status"] = "ERROR"
            result["error"] = str(e)

        self.verification_results.append(result)
        return result
    
    def verification_summary(self) -> Dict[str, Any]:
        """Get summary of all verifications."""
        total = len(self.verification_results)
        verified = sum(1 for r in self.verification_results if r.get("verified", False))
        
        return {
            "total_outputs": total,
            "verified": verified,
            "failed": total - verified,
            "verification_rate": verified / total if total > 0 else 0,
        }


# ============================================================================
# QWED Verified Crew
# ============================================================================

class QWEDVerifiedCrew:
    """
    Wrapper around CrewAI Crew that enforces verification on all outputs.
    
    Example:
        from qwed_sdk.crewai import QWEDVerifiedCrew, QWEDVerifiedAgent
        
        analyst = QWEDVerifiedAgent(role="Analyst", goal="Analyze data")
        writer = QWEDVerifiedAgent(role="Writer", goal="Write reports")
        
        crew = QWEDVerifiedCrew(
            agents=[analyst, writer],
            tasks=[task1, task2],
            verify_final_output=True
        )
        
        result = crew.kickoff()
        print(result.verified)
    """
    
    def __init__(
        self,
        agents: List[QWEDVerifiedAgent],
        tasks: List[Any],
        api_key: Optional[str] = None,
        verify_final_output: bool = True,
        **crew_kwargs
    ):
        self._client = QWEDClient(api_key=api_key or "")
        self.verified_agents = agents
        self.verify_final_output = verify_final_output
        
        # Create underlying Crew
        if CREWAI_AVAILABLE:
            crew_agents = [a.agent for a in agents if a.agent is not None]
            self.crew = Crew(
                agents=crew_agents,
                tasks=tasks,
                **crew_kwargs
            )
        else:
            self.crew = None
    
    def kickoff(self, **kwargs) -> "CrewVerifiedResult":
        """Execute the crew with verification."""
        if not self.crew:
            raise RuntimeError("CrewAI not available")
        
        result = self.crew.kickoff(**kwargs)
        result_text = str(result)
        
        # Verify final output
        verification = {"verified": False, "status": "SKIPPED"}
        if self.verify_final_output:
            try:
                v = self._client.verify(result_text)
                verification = {
                    "verified": v.is_verified,
                    "status": v.status,
                }
            except Exception as e:
                verification = {"verified": False, "status": "ERROR", "error": str(e)}
        
        # Collect agent verification summaries
        agent_summaries = [a.verification_summary() for a in self.verified_agents]
        
        return CrewVerifiedResult(
            output=result_text,
            verified=verification["verified"],
            status=verification["status"],
            agent_summaries=agent_summaries,
        )


@dataclass
class CrewVerifiedResult:
    """Result from a verified crew execution."""
    output: str
    verified: bool
    status: str
    agent_summaries: List[Dict[str, Any]] = field(default_factory=list)
    
    def __str__(self):
        return self.output
    
    @property
    def total_verifications(self) -> int:
        return sum(s.get("total_outputs", 0) for s in self.agent_summaries)
    
    @property
    def overall_verification_rate(self) -> float:
        total = self.total_verifications
        verified = sum(s.get("verified", 0) for s in self.agent_summaries)
        return verified / total if total > 0 else 0


# ============================================================================
# Task Decorator
# ============================================================================

def verified_task(
    verify_output: bool = True,
    api_key: Optional[str] = None,
):
    """
    Decorator to add verification to a CrewAI task callback.
    
    Example:
        @verified_task(verify_output=True)
        def process_result(output):
            return output.upper()
    """
    def decorator(func: Callable) -> Callable:
        client = QWEDClient(api_key=api_key or "")
        
        def wrapper(output: str, *args, **kwargs):
            # Verify before processing
            if verify_output:
                result = client.verify(output)
                if not result.is_verified:
                    print(f"[QWED] ⚠️ Task output verification failed: {result.status}")
            
            return func(output, *args, **kwargs)
        
        return wrapper
    return decorator


# ============================================================================
# Exports
# ============================================================================

__all__ = [
    "QWEDVerificationTool",
    "QWEDMathTool",
    "QWEDCodeTool",
    "QWEDSQLTool",
    "QWEDVerifiedAgent",
    "QWEDVerifiedCrew",
    "CrewVerifiedResult",
    "VerificationConfig",
    "verified_task",
    "CREWAI_AVAILABLE",
]
