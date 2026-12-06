"""
Enterprise Reasoning Verification Engine.

Validates that LLMs correctly understand natural language queries.

Enhanced Features:
1. Multi-LLM cross-validation
2. Semantic fact extraction
3. Chain-of-thought verification
4. Formula caching
5. Provider flexibility
6. Confidence scoring
"""

import ast
import copy
from decimal import Decimal, localcontext
import functools
import logging
import operator
import os
import re
from typing import Dict, Any, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from enum import Enum
import time

from qwed_new.core.diagnostics import DiagnosticResult, AdvisoryCheck
from qwed_new.providers.base import RETIRED_PROVIDERS, ProviderConfigError

from .verification_context import VerificationContextDocument

logger = logging.getLogger(__name__)

# The provider names ReasoningVerifier can load: ACTIVE_PROVIDER's values,
# plus "azure", the name it took before.
_PROVIDER_NAMES = (
    "anthropic",
    "azure",
    "azure_openai",
    "openai",
    "openai_direct",
    "openai_compat",
    "gemini",
    "ollama",
    "auto",
)


@dataclass
class ReasoningValidation:
    """Result of reasoning verification."""
    is_valid: bool
    confidence: float  # 0.0 to 1.0
    reasoning_trace: List[str]
    issues: List[str]
    primary_formula: str
    alternative_formula: Optional[str] = None
    semantic_facts: Optional[Dict[str, Any]] = None
    cached: bool = False
    verification_time_ms: float = 0.0


# A validation whose query, formula and reasoning are longer than this
# together is not cached: the cache key keeps them, and the cache bounds the
# number of its entries, not their size.
_MAX_CACHED_INPUT_CHARS = 64_000


@dataclass
class ReasoningCacheEntry:
    """A cached reasoning validation bound to its creation time."""
    result: ReasoningValidation
    created_at: float


@dataclass
class ChainOfThoughtStep:
    """A step in chain-of-thought reasoning."""
    step_number: int
    description: str
    operation: Optional[str] = None
    input_values: List[Any] = field(default_factory=list)
    output_value: Optional[Any] = None
    confidence: float = 1.0




class ReasoningVerifier:
    """
    Enterprise Reasoning Verification Engine (Engine 8).
    
    Uses multi-LLM cross-validation to catch "translation errors"
    where the LLM generates the wrong formula for a correctly-stated problem.
    
    Enhanced Features:
    - Multiple LLM providers
    - Result caching for identical queries
    - Chain-of-thought parsing and validation
    - Semantic consistency checking

    Attributes:
        provider_names (List[str]): List of configured provider names.
        enable_cache (bool): Whether results are cached.
        cache_ttl (int): Cache Time-To-Live in seconds.
    """
    
    # Operation keywords for extraction
    OPERATION_KEYWORDS = {
        "add": ["add", "plus", "sum", "total", "together", "combined", "more", "increase"],
        "subtract": ["subtract", "minus", "less", "remove", "eat", "lose", "decrease", "spent", "gave"],
        "multiply": ["multiply", "times", "of", "each", "per", "rate"],
        "divide": ["divide", "per", "split", "share", "ratio", "average"],
        "exponent": ["squared", "cubed", "power", "exponential", "^"],
        "percentage": ["percent", "%", "percentage", "rate"],
    }
    
    _cache_max_size: int = 1000
    NON_SUBSTANTIVE_TRACE_MARKERS = (
        "no llm provider",
        "could not generate reasoning trace",
        "no structured reasoning trace generated",
        "failed to generate reasoning trace",
        "n/a",
        "unavailable",
        "no reasoning",
        "rate limit exceeded",
    )

    def __init__(
        self, 
        providers: Optional[List[str]] = None,
        enable_cache: bool = True,
        cache_ttl_seconds: int = 3600
    ):
        """
        Initialize Reasoning Verifier.
        
        Args:
            providers: Provider names, as ACTIVE_PROVIDER takes them
                ("anthropic", "azure_openai", "openai", "gemini", "ollama", ...).
                Defaults to the configured ACTIVE_PROVIDER.
            enable_cache: Whether to cache results.
            cache_ttl_seconds: Cache time-to-live.

        Example:
            >>> verifier = ReasoningVerifier(providers=["openai"], enable_cache=True)
        """
        # The provider the server is configured for: ACTIVE_PROVIDER, which
        # Settings reads as Ollama when it is unset.
        self.provider_names = (
            providers if providers is not None else [os.getenv("ACTIVE_PROVIDER") or "ollama"]
        )
        self.enable_cache = enable_cache
        self.cache_ttl = cache_ttl_seconds
        self._cache: Dict[Tuple[Any, ...], ReasoningCacheEntry] = {}

        # Lazy-loaded providers
        self._providers: Dict[str, Any] = {}
        # The first provider that could not run as configured (no model, say).
        self._provider_config_error: Optional[ProviderConfigError] = None
        self._provider_loaders: Dict[str, Callable] = {
            name: functools.partial(self._load_provider, name) for name in _PROVIDER_NAMES
        }

    # =========================================================================
    # Provider Loading
    # =========================================================================

    @staticmethod
    def _load_provider(name: str):
        """Build the named provider, which runs the model configured for it.

        A provider that cannot be built (not installed, say) is no provider:
        the error is logged and None returned. ProviderConfigError (no model
        set, say) is raised, so the result can name the setting to fix.
        """
        try:
            if name == "anthropic":
                from qwed_new.providers.anthropic import AnthropicProvider as provider_cls
            elif name in ("azure", "azure_openai"):
                from qwed_new.providers.azure_openai import AzureOpenAIProvider as provider_cls
            elif name in ("openai", "openai_direct"):
                from qwed_new.providers.openai_direct import OpenAIDirectProvider as provider_cls
            elif name == "openai_compat":
                from qwed_new.providers.openai_compat import OpenAICompatProvider as provider_cls
            elif name == "gemini":
                from qwed_new.providers.gemini_provider import GeminiProvider as provider_cls
            elif name == "ollama":
                from qwed_new.providers.ollama_provider import OllamaProvider as provider_cls
            elif name == "auto":
                from qwed_new.providers.auto_shift import AutoShiftProvider as provider_cls
            else:
                return None
            return provider_cls()
        except ProviderConfigError:
            raise
        except Exception as exc:
            logger.warning("Reasoning provider %r is unavailable: %s", name, exc)
            return None

    @staticmethod
    def _provider_key(name: Any) -> str:
        """The loader key for a provider name, as ACTIVE_PROVIDER takes it."""
        key = str(name.value if isinstance(name, Enum) else name)
        key = key.strip().lower().replace("-", "_")
        return "openai_compat" if key == "openai_compatible" else key

    def _get_provider(self, name: str):
        """Get or load a provider by name."""
        name = self._provider_key(name)
        if name not in self._providers:
            loader = self._provider_loaders.get(name)
            if loader is None:
                # A name QWED does not know: the setting to fix. The name is
                # not repeated, since a caller can pass it.
                names = ", ".join(sorted(_PROVIDER_NAMES))
                if name in RETIRED_PROVIDERS:
                    replacement, settings_to_set = RETIRED_PROVIDERS[name]
                    message = (
                        "The reasoning verifier was given a provider QWED no longer has. "
                        f"Set ACTIVE_PROVIDER, or pass providers, to {replacement}, with {settings_to_set}."
                    )
                else:
                    message = (
                        "The reasoning verifier was given a provider QWED does not know. "
                        f"Set ACTIVE_PROVIDER, or pass providers, to one of: {names}."
                    )
                self._record_config_error(ProviderConfigError(message))
                self._providers[name] = None
            else:
                try:
                    self._providers[name] = loader()
                except ProviderConfigError as exc:
                    self._record_config_error(exc)
                    self._providers[name] = None
        return self._providers.get(name)

    def _record_config_error(self, exc: ProviderConfigError) -> None:
        """Log a provider that cannot run as configured, and keep the first."""
        logger.warning("Reasoning provider unavailable: %s", exc)
        if self._provider_config_error is None:
            self._provider_config_error = exc

    def _refuses_a_configured_name(self) -> bool:
        """Whether a configured name is one the verifier cannot load by name:
        retired, or not one QWED knows.

        Such a name refuses the whole configuration, even when another
        configured provider could run, so no provider runs in its place.
        _get_provider records it as the setting to fix.
        """
        for name in self.provider_names:
            if self._provider_key(name) not in self._provider_loaders:
                self._get_provider(name)
                return True
        return False
    
    @property
    def primary_llm(self):
        """Get primary LLM provider."""
        if self._refuses_a_configured_name():
            return None
        for name in self.provider_names:
            provider = self._get_provider(name)
            if provider:
                return provider
        return None
    
    @property
    def secondary_llm(self):
        """Get secondary LLM provider (different from primary)."""
        if self._refuses_a_configured_name():
            return None
        primary = self.primary_llm
        for name in self.provider_names:
            provider = self._get_provider(name)
            if provider and provider != primary:
                return provider
        return None
    
    # =========================================================================
    # Main Verification
    # =========================================================================
    
    def verify_understanding(
        self,
        query: str,
        primary_task: Any,
        enable_cross_validation: bool = True
    ) -> DiagnosticResult:
        """
        Validate that the LLM correctly understood the query.

        Returns:
            DiagnosticResult — VERIFIED only with provider-based proof;
            UNVERIFIABLE when no provider path is available; BLOCKED, naming
            the setting to fix, when a provider cannot run as configured.
        """
        start_time = time.time()

        cache_key = self._get_cache_key(
            query,
            primary_task.expression,
            enable_cross_validation=enable_cross_validation,
            # _parse_chain_of_thought reads it, so it is part of the key (#738).
            reasoning=getattr(primary_task, "reasoning", None),
        )
        if self.enable_cache and cache_key is not None:
            cached = self._get_cached_result(cache_key, start_time)
            if cached is not None:
                return self._to_diagnostic_result(cached, self.primary_llm is not None)

        issues = []

        facts = self._extract_semantic_facts(query)
        cot_steps = self._parse_chain_of_thought(query, primary_task)
        cot_issues = self._validate_chain_of_thought(cot_steps, facts)
        issues.extend(cot_issues)

        reasoning_trace = self._generate_reasoning_trace(query, primary_task)
        issues.extend(self._validate_reasoning_trace(reasoning_trace))

        formula_issues = self._validate_formula_semantics(facts, primary_task.expression)
        issues.extend(formula_issues)

        alternative_formula = None
        if enable_cross_validation:
            secondary = self.secondary_llm
            if not secondary:
                issues.append("Cross-validation requested but no distinct secondary provider is available")
            else:
                alt_result = self._cross_validate(query, primary_task.expression)
                alternative_formula = alt_result.get("formula")
                if alt_result.get("issues"):
                    issues.extend(alt_result["issues"])

        has_provider = self.primary_llm is not None
        confidence = self._calculate_confidence(issues, facts, reasoning_trace, cot_steps)

        internal = ReasoningValidation(
            is_valid=len(issues) == 0,
            confidence=confidence,
            reasoning_trace=reasoning_trace,
            issues=issues,
            primary_formula=primary_task.expression,
            alternative_formula=alternative_formula,
            semantic_facts=facts,
            cached=False,
            verification_time_ms=(time.time() - start_time) * 1000,
        )

        if self.enable_cache and cache_key is not None:
            self._cache_result(cache_key, internal)

        return self._to_diagnostic_result(internal, has_provider)

    def _to_diagnostic_result(
        self, rv: ReasoningValidation, has_provider: bool
    ) -> DiagnosticResult:
        """Convert internal ReasoningValidation to DiagnosticResult.

        Heuristic validation + LLM reasoning trace is advisory only — never VERIFIED.
        Only a deterministic proof artifact can produce VERIFIED.
        """
        advisory = []
        if rv.issues:
            advisory.append(AdvisoryCheck(
                name="heuristic_consistency",
                constraint_id="reasoning_verifier.heuristic_advisory_only",
                details={"issues": rv.issues},
            ))

        fields: Dict[str, Any] = {
            "advisory_checks": advisory,
            "cached": rv.cached,
        }

        if not has_provider and self._provider_config_error is not None:
            # The setting to fix, as on the stats and fact paths. Its message
            # carries nothing from a provider.
            fields["constraint_id"] = "reasoning_verifier.provider_config_error"
            return DiagnosticResult.blocked(str(self._provider_config_error), fields)
        if not has_provider:
            fields["constraint_id"] = "reasoning_verifier.no_provider"
        elif rv.is_valid:
            fields["constraint_id"] = "reasoning_verifier.advisory_valid"
            fields["alternative_formula"] = rv.alternative_formula
        else:
            fields["constraint_id"] = "reasoning_verifier.inconclusive"

        return DiagnosticResult.unverifiable(
            "Understanding could not be deterministically verified — heuristic analysis is advisory only",
            fields,
        )
    
    # =========================================================================
    # Semantic Fact Extraction
    # =========================================================================
    
    def _extract_semantic_facts(self, query: str) -> Dict[str, Any]:
        """Extract entities, numbers, and operations from query."""
        facts = {
            "numbers": [],
            "entities": [],
            "operations": [],
            "keywords": [],
            "question_type": None,
            "unit": None
        }
        
        # Extract numbers (including decimals and percentages)
        number_pattern = r'\b\d+(?:\.\d+)?%?\b'
        numbers = re.findall(number_pattern, query)
        for n in numbers:
            if n.endswith('%'):
                facts["numbers"].append(float(n[:-1]) / 100)
                facts["operations"].append("percentage")
            else:
                facts["numbers"].append(float(n))
        
        # Extract operation keywords
        query_lower = query.lower()
        for op_type, keywords in self.OPERATION_KEYWORDS.items():
            for keyword in keywords:
                if keyword in query_lower:
                    if op_type not in facts["operations"]:
                        facts["operations"].append(op_type)
                    facts["keywords"].append(keyword)
        
        # Extract question type
        if "how many" in query_lower or "how much" in query_lower:
            facts["question_type"] = "quantity"
        elif "what is" in query_lower:
            facts["question_type"] = "calculation"
        elif "percent" in query_lower or "%" in query:
            facts["question_type"] = "percentage"
        
        # Extract units
        unit_patterns = [
            r'\$?\d+(?:\.\d+)?(?:\s*(dollars?|cents?|euros?|pounds?))?',
            r'\d+(?:\.\d+)?\s*(apples?|oranges?|items?|people?|days?|hours?)',
        ]
        for pattern in unit_patterns:
            matches = re.findall(pattern, query_lower)
            if matches:
                facts["unit"] = matches[0] if isinstance(matches[0], str) else matches[0][0]
                break
        
        # Extract named entities (capitalized words)
        words = query.split()
        for word in words:
            if word and word[0].isupper() and len(word) > 1 and word.isalpha():
                if word not in ["I", "A", "The", "What", "How", "If"]:
                    facts["entities"].append(word)
        
        return facts
    
    # =========================================================================
    # Chain-of-Thought Parsing
    # =========================================================================
    
    def _parse_chain_of_thought(self, query: str, task: Any) -> List[ChainOfThoughtStep]:
        """Parse the reasoning into chain-of-thought steps."""
        steps = []
        
        # If task has a reasoning attribute, parse it
        if hasattr(task, 'reasoning') and task.reasoning:
            lines = task.reasoning.split('\n')
            for i, line in enumerate(lines):
                line = line.strip()
                if line and (line[0].isdigit() or line.startswith('-')):
                    steps.append(ChainOfThoughtStep(
                        step_number=i + 1,
                        description=line
                    ))
        
        # If no explicit reasoning, try to infer from expression
        if not steps and hasattr(task, 'expression'):
            # Parse expression into steps
            expr = task.expression
            
            # Detect operations
            if '+' in expr:
                steps.append(ChainOfThoughtStep(
                    step_number=1,
                    description="Addition operation",
                    operation="add"
                ))
            if '-' in expr:
                steps.append(ChainOfThoughtStep(
                    step_number=len(steps) + 1,
                    description="Subtraction operation",
                    operation="subtract"
                ))
            if '*' in expr:
                steps.append(ChainOfThoughtStep(
                    step_number=len(steps) + 1,
                    description="Multiplication operation",
                    operation="multiply"
                ))
            if '/' in expr:
                steps.append(ChainOfThoughtStep(
                    step_number=len(steps) + 1,
                    description="Division operation",
                    operation="divide"
                ))
        
        return steps
    
    def _validate_chain_of_thought(
        self, 
        steps: List[ChainOfThoughtStep], 
        facts: Dict[str, Any]
    ) -> List[str]:
        """Validate that chain-of-thought steps are consistent with facts."""
        issues = []
        
        # Check if operations in CoT match expected operations
        cot_operations = {s.operation for s in steps if s.operation}
        expected_operations = set(facts["operations"])
        
        if expected_operations and cot_operations:
            missing = expected_operations - cot_operations
            if missing:
                issues.append(f"Expected operations not in reasoning: {missing}")
        
        # Check for coherent step sequence
        if len(steps) < 1 and facts["operations"]:
            issues.append("No reasoning steps found for complex operation")
        
        return issues

    def _validate_reasoning_trace(self, reasoning_trace: List[str]) -> List[str]:
        """Fail closed when the reasoning trace lacks substantive reasoning steps."""
        if not reasoning_trace:
            return ["Reasoning trace missing"]

        substantive = [
            entry for entry in reasoning_trace
            if (
                entry
                and (entry[0].isdigit() or entry.startswith("-"))
                and not any(
                    marker in entry.strip().lower()
                    for marker in self.NON_SUBSTANTIVE_TRACE_MARKERS
                )
            )
        ]
        if not substantive:
            return ["Reasoning trace unavailable or non-substantive"]
        return []
    
    # =========================================================================
    # Reasoning Trace Generation
    # =========================================================================
    
    def _generate_reasoning_trace(self, query: str, task: Any) -> List[str]:
        """Generate reasoning trace using LLM."""
        if not self.primary_llm:
            return ["No LLM provider available for reasoning trace"]
        
        prompt = f"""Given this problem:
"{query}"

You generated the formula: {task.expression}

Explain your reasoning step-by-step. For each step, state:
1. What information you extracted
2. What operation you performed
3. Why you chose that operation

Format as a numbered list."""
        
        try:
            # Try to use the LLM's complete method
            if hasattr(self.primary_llm, 'complete'):
                response = self.primary_llm.complete(prompt)
                trace_text = response if isinstance(response, str) else str(response)
            else:
                # The trace comes only from the provider's own completion
                # call, which runs the model configured for it. QWED never
                # reaches into a provider's client or names a model itself.
                return ["Could not generate reasoning trace"]
            
            # Parse into list
            lines = trace_text.split('\n')
            trace = []
            for line in lines:
                stripped = line.strip()
                if stripped and (stripped[0].isdigit() or stripped.startswith('-')):
                    trace.append(stripped)
            
            return trace if trace else ["No structured reasoning trace generated"]
            
        except Exception as e:
            return [f"Failed to generate reasoning trace: {str(e)}"]
    
    # =========================================================================
    # Formula Validation
    # =========================================================================
    
    def _validate_formula_semantics(self, facts: Dict, formula: str) -> List[str]:
        """Check if the formula makes semantic sense given the facts."""
        issues = []
        
        # Check: Are all numbers from the query in the formula?
        formula_numbers = set(float(n) for n in re.findall(r'\b\d+\.?\d*\b', formula))
        query_numbers = set(facts["numbers"])
        
        # Allow for small differences (percentages converted)
        missing_numbers = []
        for qn in query_numbers:
            found = False
            for fn in formula_numbers:
                if abs(qn - fn) < 0.001 or abs(qn * 100 - fn) < 0.001:
                    found = True
                    break
            if not found:
                missing_numbers.append(qn)
        
        if missing_numbers:
            issues.append(f"Formula missing numbers from query: {missing_numbers}")
        
        # Check: Do operations match keywords?
        if "multiply" in facts["operations"] or "times" in facts["keywords"]:
            if "*" not in formula and "**" not in formula:
                issues.append("Query mentions multiplication but formula doesn't contain '*'")
        
        if "subtract" in facts["operations"] or any(k in facts["keywords"] for k in ["eat", "lose", "spent"]):
            if "-" not in formula:
                issues.append("Query mentions subtraction but formula doesn't contain '-'")
        
        if "divide" in facts["operations"] or "per" in facts["keywords"]:
            if "/" not in formula:
                issues.append("Query mentions division but formula doesn't contain '/'")
        
        return issues
    
    # =========================================================================
    # Cross-Validation
    # =========================================================================
    
    def _cross_validate(self, query: str, primary_formula: str) -> Dict[str, Any]:
        """Cross-validate with secondary LLM."""
        result = {"formula": None, "issues": []}
        
        if not self.secondary_llm:
            return result
        
        try:
            secondary_task = self.secondary_llm.translate(query)
            result["formula"] = secondary_task.expression
            
            # Compare formulas
            if not self._formulas_equivalent(primary_formula, secondary_task.expression):
                result["issues"].append(
                    f"LLM disagreement: Primary='{primary_formula}' vs Secondary='{secondary_task.expression}'"
                )
        except Exception as e:
            result["issues"].append(f"Cross-validation failed: {str(e)}")
        
        return result
    
    def _formulas_equivalent(self, formula1: str, formula2: str) -> bool:
        """Check if two formulas are semantically equivalent."""
        # Normalize
        f1 = formula1.replace(" ", "").lower()
        f2 = formula2.replace(" ", "").lower()
        
        if f1 == f2:
            return True
        
        # Try to evaluate both (if simple enough)
        try:
            # Only evaluate if they look safe
            if re.match(r'^[\d\+\-\*/\.\(\)]+$', f1) and re.match(r'^[\d\+\-\*/\.\(\)]+$', f2):
                v1 = self._safe_arithmetic_eval(f1)
                v2 = self._safe_arithmetic_eval(f2)
                return abs(v1 - v2) < Decimal("0.0001")
        except Exception as e:
            # Best-effort numeric fallback; treat evaluation failures as non-equivalent.
            logger.debug("Safe arithmetic fallback failed for formulas %s vs %s: %s", f1, f2, e)
        
        return False

    def _safe_arithmetic_eval(self, expr: str) -> Decimal:
        """Safely evaluate a simple arithmetic expression for formula fallback checks."""
        allowed_binops = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: lambda left, right: left / right,
            ast.Pow: operator.pow,
        }
        allowed_unary = {
            ast.UAdd: operator.pos,
            ast.USub: operator.neg,
        }

        def _eval(node):
            if isinstance(node, ast.Expression):
                return _eval(node.body)
            if isinstance(node, ast.Constant) and type(node.value) in (int, float):
                literal = ast.get_source_segment(expr, node)
                if literal is not None:
                    return Decimal(literal)
                return Decimal(str(node.value))
            if isinstance(node, ast.BinOp) and type(node.op) in allowed_binops:
                return allowed_binops[type(node.op)](_eval(node.left), _eval(node.right))
            if isinstance(node, ast.UnaryOp) and type(node.op) in allowed_unary:
                return allowed_unary[type(node.op)](_eval(node.operand))
            raise ValueError("Unsafe arithmetic expression")

        tree = ast.parse(expr, mode="eval")
        with localcontext() as ctx:
            ctx.prec = 50
            return _eval(tree)
    
    # =========================================================================
    # Confidence Calculation
    # =========================================================================
    
    def _calculate_confidence(
        self,
        issues: List[str],
        facts: Dict,
        reasoning_trace: List[str],
        cot_steps: List[ChainOfThoughtStep]
    ) -> float:
        """Calculate confidence score based on validation results."""
        if not issues:
            return 1.0
        
        confidence = 1.0
        
        for issue in issues:
            issue_lower = issue.lower()
            if "missing numbers" in issue_lower:
                confidence -= 0.4
            elif "disagreement" in issue_lower:
                confidence -= 0.5  # LLM disagreement is serious
            elif "operation" in issue_lower:
                confidence -= 0.3
            elif "formula" in issue_lower or "reasoning" in issue_lower:
                confidence -= 0.3
            else:
                confidence -= 0.15
        
        # Penalty for weak reasoning trace
        if len(reasoning_trace) < 2:
            confidence -= 0.2
        
        # Penalty for missing CoT steps
        if len(cot_steps) < 1 and facts["operations"]:
            confidence -= 0.1
        
        return max(confidence, 0.0)
    
    # =========================================================================
    # Caching
    # =========================================================================
    
    def _get_cache_key(
        self,
        query: str,
        formula: str,
        *,
        enable_cross_validation: bool,
        reasoning: Any = None,
    ) -> Optional[Tuple[Any, ...]]:
        """The cache key of a validation: everything the validation reads,
        as a tuple of the values themselves. None for inputs that are not
        cached.

        The values are the query, the formula and the task's reasoning, each
        with its type (so the text "1" and the number 1, which Python counts
        as equal to True, are different keys), the provider names, and
        whether cross-validation runs, read as ``verify_understanding``
        reads it.

        The key was a hash of some of these joined with ``||`` (and the
        names with ``,``), cut to 64 bits. A query or formula that contains
        ``||``, or a provider name with a comma, gave the same text as other
        inputs, so one validation was served for another, and the reasoning,
        which the validation reads, was not in the key at all (#738). A
        tuple of the values has no separator to imitate and nothing to
        collide.

        Not cached: inputs that cannot be a dict key, and inputs whose texts
        are longer than ``_MAX_CACHED_INPUT_CHARS`` together, since the key
        keeps them. Such a validation simply runs each time.
        """
        texts = [value for value in (query, formula, reasoning) if isinstance(value, str)]
        if sum(len(text) for text in texts) > _MAX_CACHED_INPUT_CHARS:
            return None
        key = (
            type(query), query,
            type(formula), formula,
            type(reasoning), reasoning,
            tuple(self.provider_names),
            bool(enable_cross_validation),
        )
        try:
            hash(key)
        except TypeError:
            return None
        return key

    def _get_cached_result(self, key: Tuple[Any, ...], now: float) -> Optional[ReasoningValidation]:
        """Return a cached result only if it is still fresh."""
        entry = self._cache.get(key)
        if entry is None:
            return None
        if now - entry.created_at > self.cache_ttl:
            del self._cache[key]
            return None
        return self._clone_result(entry.result, cached=True)

    def _cache_result(self, key: Tuple[Any, ...], result: ReasoningValidation):
        """Cache a result with size limit."""
        if len(self._cache) >= self._cache_max_size:
            # Remove oldest entries (simple FIFO)
            oldest_keys = list(self._cache.keys())[:100]
            for k in oldest_keys:
                del self._cache[k]

        self._cache[key] = ReasoningCacheEntry(
            result=self._clone_result(result, cached=False),
            created_at=time.time(),
        )

    def _clone_result(
        self,
        source: ReasoningValidation,
        *,
        cached: bool,
    ) -> ReasoningValidation:
        """Return a defensive copy of a reasoning validation result."""
        return ReasoningValidation(
            is_valid=source.is_valid,
            confidence=source.confidence,
            reasoning_trace=copy.deepcopy(source.reasoning_trace),
            issues=copy.deepcopy(source.issues),
            primary_formula=source.primary_formula,
            alternative_formula=source.alternative_formula,
            semantic_facts=copy.deepcopy(source.semantic_facts),
            cached=cached,
            verification_time_ms=source.verification_time_ms,
        )
    
    def clear_cache(self):
        """
        Clear the result cache.

        Example:
            >>> verifier.clear_cache()
        """
        self._cache.clear()
    
    def get_cache_stats(self) -> Dict[str, int]:
        """
        Get cache statistics.

        Returns:
            Dict containing current size and max size.

        Example:
            >>> stats = verifier.get_cache_stats()
            >>> print(stats["size"])
        """
        return {
            "size": len(self._cache),
            "max_size": self._cache_max_size
        }

    def to_verification_context(self, result: "DiagnosticResult", query: str, attestation_token: Optional[str] = None) -> "VerificationContextDocument":
        """Map a DiagnosticResult to a Verification Context v1.0 document."""
        from .verification_context_bridge import verification_context_from_diagnostic_result
        return verification_context_from_diagnostic_result(
            result,
            formal_statement=query,
            attestation_token=attestation_token,
            verifier="ReasoningVerifier",
        )



