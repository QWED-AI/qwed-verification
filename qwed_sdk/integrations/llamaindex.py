"""
QWED LlamaIndex Integration

Provides seamless integration with LlamaIndex for automatic verification
of LLM outputs, including Fact Checking against retrieved context.

Usage:
    from qwed_sdk.integrations.llamaindex import QWEDQueryEngine

    # Wrap any query engine
    verified_engine = QWEDQueryEngine(base_engine)
"""

from typing import Any, Dict, List, Optional
from dataclasses import dataclass

# Import QWED client
try:
    from qwed_sdk import QWEDClient
except ImportError:
    from ..client import QWEDClient

def _verification(result: Any) -> Dict[str, Any]:
    """A QWEDClient result as the engine's verification dict: verified only
    when the server admitted it (``is_verified``)."""
    return {
        "verified": getattr(result, "is_verified", False) is True,
        "status": getattr(result, "status", "UNKNOWN"),
    }


@dataclass
class VerifiedResponse:
    """Response with verification metadata."""
    response: str
    verified: bool
    status: str
    confidence: float = 1.0
    source_nodes: List[Any] = None
    
    def __str__(self):
        return self.response

class QWEDQueryEngine:
    """
    Wrapper that adds verification to any LlamaIndex query engine.
    
    Features:
    - Math Verification: Checks calculations
    - Fact Guard: Verifies answers against retrieved source nodes (NLI)
    """
    
    def __init__(
        self,
        query_engine: Any,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        verify_math: bool = True,
        verify_facts: bool = True,
    ):
        self.query_engine = query_engine
        self.client = QWEDClient(
            api_key=api_key or "",
            base_url=base_url or "http://localhost:8000"
        )
        self.verify_math = verify_math
        self.verify_facts = verify_facts
    
    def query(self, query: str, **kwargs) -> VerifiedResponse:
        """Query and verify the response."""
        # Get response from base engine
        response = self.query_engine.query(query, **kwargs)
        response_text = str(response)
        source_nodes = getattr(response, "source_nodes", [])
        
        # Verify the response
        verification = self._verify_response(response_text, query, source_nodes)
        
        return VerifiedResponse(
            response=response_text,
            verified=verification["verified"],
            status=verification["status"],
            confidence=verification.get("confidence", 1.0),
            source_nodes=source_nodes,
        )
    
    def _verify_response(self, response: str, query: str, source_nodes: List[Any]) -> Dict[str, Any]:
        """Verify report based on content and context.

        Verified only when a QWED engine verified the response
        (GHSA-83v6-6h23-pvp4): a response no engine checked is UNVERIFIABLE,
        never PASSED, and an error fails closed.
        """
        try:
            # 1. Math Verification
            math_result = None
            if self.verify_math and self._contains_math(response):
                math_result = _verification(self.client.verify_math(response))

            # 2. Fact Guard (RAG Verification)
            if self.verify_facts and source_nodes:
                # Extract context from nodes
                context_text = "\n".join([n.node.get_content() for n in source_nodes])

                # Check if response is supported by context
                # "Fact Guard" (TF-IDF + NLI)
                fact_result = _verification(self.client.verify_fact(claim=response, context=context_text))
                if math_result is not None and not math_result["verified"]:
                    return math_result
                return fact_result

            if math_result is not None:
                return math_result

            return {"verified": False, "status": "UNVERIFIABLE (no QWED engine checked the response)"}

        except Exception as e:
            return {"verified": False, "status": f"ERROR: {str(e)}"}
    
    def _contains_math(self, text: str) -> bool:
        """Check if text contains mathematical expressions."""
        from .._math_detection import contains_math

        return contains_math(text)

__all__ = ["QWEDQueryEngine", "VerifiedResponse"]
