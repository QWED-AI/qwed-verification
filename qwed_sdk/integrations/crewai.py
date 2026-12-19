"""
QWED CrewAI Integration

Provides seamless integration with CrewAI for automatic verification
of agent outputs and task results.

Usage:
    from qwed_sdk.integrations.crewai import QWEDVerifiedAgent

    # Drop-in replacement for Agent
    agent = QWEDVerifiedAgent(
        role="Analyst",
        goal="Perform accurate calculations",
        # QWED specific config
        verify_math=True,
        verify_code=True
    )
"""

import inspect
from typing import Any, Dict, List, Optional
from dataclasses import dataclass

# Import QWED client
try:
    from qwed_sdk import QWEDClient
except ImportError:
    # Fallback for local dev
    from ..client import QWEDClient

from ..crewai import EXCLUDED_REFUSE, EXCLUDED_SEND, UnreadableOutput, structured_text

# CrewAI Imports
try:
    from crewai import Agent
    from pydantic import Field
    CREWAI_AVAILABLE = True
except ImportError:
    CREWAI_AVAILABLE = False
    class Agent:
        pass

    def _no_field(default=None, **_kwargs):
        # Without CrewAI the class is a plain object, and a field is its default.
        return default

    Field = _no_field

@dataclass
class VerificationConfig:
    """Configuration for agent verification."""
    enabled: bool = True
    verify_math: bool = True
    verify_code: bool = True
    verify_sql: bool = True
    log_results: bool = True
    # Fields declared with exclude=True are sent to the QWED server only
    # when this is True; otherwise an output with one is replaced (#821).
    send_excluded_fields: bool = False

class QWEDVerifiedAgent(Agent if CREWAI_AVAILABLE else object):
    """
    Specialized CrewAI Agent that enforces deterministic verification.
    
    It refuses to execute dangerous code or unverified logic: the output of
    a task (sync or async) or of ``kickoff`` that QWED did not verify is
    replaced with an error message.
    """

    # CrewAI's Agent is a pydantic model, which takes only declared fields.
    client: Any = Field(default=None, exclude=True)
    verification_config: VerificationConfig = Field(default_factory=VerificationConfig)
    qwed_api_key: str = Field(default="", repr=False, exclude=True)
    qwed_base_url: str = Field(default="http://localhost:8000")
    allow_dangerous_code: bool = False
    
    def __init__(
        self,
        verification_config: Optional[VerificationConfig] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        **kwargs
    ):
        if not CREWAI_AVAILABLE:
            raise ImportError("CrewAI is not installed. Run `pip install crewai`")

        # Agent.copy (Crew.kickoff_for_each) passes the fields back by name.
        copied_key = kwargs.pop("qwed_api_key", "")
        copied_url = kwargs.pop("qwed_base_url", None)
        api_key = api_key if api_key is not None else copied_key
        base_url = base_url or copied_url or "http://localhost:8000"
        kwargs.pop("client", None)
        super().__init__(
            verification_config=verification_config or VerificationConfig(),
            qwed_base_url=base_url,
            **kwargs
        )
        self.qwed_api_key = api_key or ""
        self.client = QWEDClient(api_key=self.qwed_api_key, base_url=base_url)

        # Security: Default to disallowing dangerous code unless explicitly overridden 
        # (CrewAI might have its own allow_code_execution, we enforce our own check too)
        self.allow_dangerous_code = False

    def copy(self):
        new = super().copy()
        new.qwed_api_key = self.qwed_api_key
        new.client = self.client
        return new

    def execute_task(self, task: Any, context: Optional[str] = None, tools: Optional[List[Any]] = None) -> str:
        """
        Intercept the task execution to verify the output.
        """
        # Execute the task using the parent Agent method
        result = super().execute_task(task, context=context, tools=tools)
        return self._checked(result)

    async def aexecute_task(self, task: Any, context: Optional[str] = None, tools: Optional[List[Any]] = None) -> str:
        """The same check on the async path (Crew.akickoff)."""
        result = await super().aexecute_task(task, context=context, tools=tools)
        return self._checked(result)

    def kickoff(self, *args: Any, **kwargs: Any) -> Any:
        """The same check on an agent run without a crew."""
        result = super().kickoff(*args, **kwargs)
        if inspect.isawaitable(result):
            # Inside an event loop: kickoff_async's coroutine, checked there.
            return result
        return self._checked_output(result)

    async def kickoff_async(self, *args: Any, **kwargs: Any) -> Any:
        return self._checked_output(await super().kickoff_async(*args, **kwargs))

    def _checked_output(self, output: Any) -> Any:
        if not self.verification_config.enabled:
            return output
        raw = getattr(output, "raw", None)
        texts = [raw if isinstance(raw, str) else str(output)]
        # A structured answer (response_format) may come from another model
        # call, and say something else than the text.
        # An empty json_dict says nothing to check, as in the gate.
        pydantic_value, json_dict = getattr(output, "pydantic", None), getattr(output, "json_dict", None)
        structured = [value for value in (pydantic_value,) if value is not None]
        if json_dict:
            structured.append(json_dict)
        for value in structured:
            try:
                texts.append(structured_text(
                    value, EXCLUDED_SEND if self.verification_config.send_excluded_fields else EXCLUDED_REFUSE))
            except UnreadableOutput as error:
                return _replaced_output(output, f"Error: Output could not be verified. {error.reason}")
        for text in texts:
            checked = self._checked(text)
            if checked is not text:
                return _replaced_output(output, checked)
        return output

    def _checked(self, result: Any) -> Any:
        """The result if QWED verified it, else an error message."""
        if self.verification_config.enabled:
            verification = self._verify_safety(str(result))
            
            if not verification['verified']:
                error_msg = f"❌ Verification Failed: {verification.get('status', 'Unknown error')}"
                if self.verification_config.log_results:
                    print(f"[QWED] {error_msg}")
                return f"Error: Output failed deterministic verification. {error_msg}"
                
            if self.verification_config.log_results:
                print(f"[QWED] ✅ Output Verified: {verification.get('status', 'OK')}")
                
        return result

    def _verify_safety(self, content: str) -> Dict[str, Any]:
        """Internal verification logic: verified only when the server
        admitted the output (``is_verified``), and an error fails closed
        (GHSA-83v6-6h23-pvp4). The client's result is a dataclass, so the
        earlier ``model_dump()`` raised and every output was refused."""
        try:
            result = self.client.verify(content)
            return {
                "verified": getattr(result, "is_verified", False) is True,
                "status": getattr(result, "status", "UNKNOWN"),
            }
        except Exception as e:
            return {"verified": False, "status": f"Error during verification: {str(e)}"}

# The fields of a kickoff result that hold no text of the model's.
_KEPT_FIELDS = ("agent_role", "usage_metrics")


def _replaced_output(output: Any, message: str) -> Any:
    """A kickoff result that holds only ``message``: the model's text is in
    more fields than ``raw`` (its messages, a structured output, a plan),
    so every other field is reset to its default."""
    fields = getattr(type(output), "model_fields", None)
    if not fields:
        return message
    update: Dict[str, Any] = {"raw": message}
    for name, info in fields.items():
        if name == "raw" or name in _KEPT_FIELDS:
            continue
        if info.is_required():
            # A field with no default may hold the model's text.
            return message
        update[name] = info.get_default(call_default_factory=True)
    return output.model_copy(update=update)


__all__ = ["QWEDVerifiedAgent", "VerificationConfig"]
