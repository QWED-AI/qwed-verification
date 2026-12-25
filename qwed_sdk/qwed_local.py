"""
QWEDLocal - Client-side verification without backend server.

Works with ANY LLM:
- Ollama (FREE local models)
- OpenAI
- Anthropic
- Google Gemini
- Any OpenAI-compatible API

Example:
    from qwed import QWEDLocal
    
    # Option 1: Ollama (FREE!)
    client = QWEDLocal(
        base_url="http://localhost:11434/v1",
        model="llama3"
    )
    
    # Option 2: OpenAI
    client = QWEDLocal(
        provider="openai",
        api_key="sk-proj-...",
        model="gpt-4o-mini"
    )
    
    result = client.verify("What is 2+2?")
    print(result.verified)  # False: the model's answer is not checked
    print(result.value)  # 4, from the model's own expression
"""

from typing import Optional, Dict, Any, List
import builtins
import json
import logging
import contextlib
import os
import sys
from dataclasses import dataclass
import operator

logger = logging.getLogger(__name__)

def _log_dropped(message: str, exc: object) -> None:
    """Note a dropped status line; a handler that cannot write loses the note.

    A log handler whose stream is gone raises when it writes, and that must not
    turn a console problem into a failed verify_* call (#651).
    """
    with contextlib.suppress(Exception):
        logger.debug(message, exc)

def _status(*args: object) -> None:
    """Write a status line; a console that cannot show it loses the line, not the call.

    A Windows console, or a redirected stream under cp1252, cannot write the
    status emoji. A closed pipe cannot be written to at all, and an unknown
    encoding name cannot encode. The line is written again with the characters
    the stream cannot take replaced, and dropped when even that fails, so
    console output never raises out of a verify_* call (#651). Nothing here
    takes the name of the builtin.
    """
    try:
        builtins.print(*args)
        return
    except UnicodeEncodeError as exc:
        _log_dropped("status line has characters the console cannot show: %s", exc)
    except (OSError, ValueError, LookupError) as exc:
        _log_dropped("status line dropped, the console took nothing: %s", exc)
        return
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    text = " ".join(str(arg) for arg in args)
    try:
        builtins.print(text.encode(encoding, "replace").decode(encoding, "replace"))
    except (OSError, ValueError, LookupError) as exc:
        _log_dropped("status line dropped after replacement: %s", exc)


# QWED Branding Colors
try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    
    # QWED Brand Colors
    class QWED:
        """QWED brand colors for terminal output."""
        BRAND = Fore.MAGENTA + Style.BRIGHT  # QWED signature color
        SUCCESS = Fore.GREEN + Style.BRIGHT
        ERROR = Fore.RED + Style.BRIGHT
        INFO = Fore.CYAN
        WARNING = Fore.YELLOW
        VALUE = Fore.BLUE + Style.BRIGHT
        EVIDENCE = Fore.WHITE + Style.DIM
        RESET = Style.RESET_ALL
        
    HAS_COLOR = True
except ImportError:
    # Fallback if colorama not installed
    class QWED:
        BRAND = SUCCESS = ERROR = INFO = WARNING = VALUE = EVIDENCE = RESET = ""
    HAS_COLOR = False


# LLM Clients
try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

try:
    from anthropic import Anthropic
except ImportError:
    Anthropic = None

try:
    import google.generativeai as genai
except ImportError:
    genai = None

# Verifiers (bundled with SDK)
try:
    import sympy
except ImportError:
    sympy = None

try:
    from z3 import Solver
except ImportError:
    Solver = None

try:
    # Hardened SymPy entry point for untrusted input (character allow-list,
    # AST allow-list, builtins stripped, cost-bounded). qwed_new ships in
    # the wheel alongside the SDK; a standalone SDK without it fails
    # closed at every call site that needs safe parsing.
    from qwed_new.core.safe_parser import safe_parse_expr
except ImportError:
    safe_parse_expr = None




# Validators
import ast


class UnsafeExpressionError(ValueError):
    """Raised when an expression fails AST safety validation."""


class InvalidExpressionSyntaxError(UnsafeExpressionError):
    """Raised when an expression is not valid Python syntax."""


class DisallowedExpressionError(UnsafeExpressionError):
    """Raised when an expression contains disallowed AST nodes."""


def _verify_expr_with_code_guard(expr_str: str) -> None:
    """Run CodeGuard on an expression when the full package is available."""
    try:
        from qwed_new.guards.code_guard import CodeGuard
    except ImportError:
        # The standalone SDK can still rely on AST validation if qwed_new is absent.
        return

    guard = CodeGuard()
    result = guard.verify_safety(expr_str, language="python")
    if not result.get("verified"):
        raise ValueError(f"Code blocked: {result.get('violations', [])}")


_BINARY_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

_UNARY_OPERATORS = {
    ast.USub: operator.neg,
}

_MISSING_LITERAL = object()


def _evaluate_literal_node(node: ast.AST):
    """Evaluate a literal AST node."""
    if isinstance(node, ast.Constant):
        return node.value
    return _MISSING_LITERAL


def _evaluate_name_node(node: ast.Name, namespace: dict):
    """Resolve a named symbol from the restricted namespace."""
    if node.id not in namespace:
        raise DisallowedExpressionError(f"Unknown symbol: {node.id}")
    return namespace[node.id]


def _evaluate_call_node(node: ast.Call, namespace: dict):
    """Evaluate a validated call expression."""
    func = _evaluate_validated_ast(node.func, namespace)
    args = [_evaluate_validated_ast(arg, namespace) for arg in node.args]
    kwargs = {}
    for keyword in node.keywords:
        if keyword.arg is None:
            raise DisallowedExpressionError("Keyword unpacking is not allowed")
        kwargs[keyword.arg] = _evaluate_validated_ast(keyword.value, namespace)
    return func(*args, **kwargs)


def _evaluate_binop_node(node: ast.BinOp, namespace: dict):
    """Evaluate a validated binary operation."""
    op_type = type(node.op)
    if op_type not in _BINARY_OPERATORS:
        raise DisallowedExpressionError(f"Unsupported operator: {op_type.__name__}")
    return _BINARY_OPERATORS[op_type](
        _evaluate_validated_ast(node.left, namespace),
        _evaluate_validated_ast(node.right, namespace),
    )


def _evaluate_unary_node(node: ast.UnaryOp, namespace: dict):
    """Evaluate a validated unary operation."""
    op_type = type(node.op)
    if op_type not in _UNARY_OPERATORS:
        raise DisallowedExpressionError(f"Unsupported unary operator: {op_type.__name__}")
    return _UNARY_OPERATORS[op_type](_evaluate_validated_ast(node.operand, namespace))


def _coerce_sympy_literal_value(value):
    """Convert numeric literals to SymPy-native values when available."""
    if sympy is None:
        return value
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return sympy.Integer(value)
    if isinstance(value, float):
        return sympy.Float(str(value))
    return value


def _evaluate_sympy_literal_node(node: ast.AST):
    """Evaluate a literal node for the SymPy-specific evaluator."""
    literal_value = _evaluate_literal_node(node)
    if literal_value is _MISSING_LITERAL:
        return _MISSING_LITERAL
    return _coerce_sympy_literal_value(literal_value)


def _evaluate_sympy_call_node(node: ast.Call, namespace: dict):
    """Evaluate a validated SymPy call expression."""
    func = _evaluate_sympy_ast(node.func, namespace)
    args = [_evaluate_sympy_ast(arg, namespace) for arg in node.args]
    kwargs = {}
    for keyword in node.keywords:
        if keyword.arg is None:
            raise DisallowedExpressionError("Keyword unpacking is not allowed")
        kwargs[keyword.arg] = _evaluate_sympy_ast(keyword.value, namespace)
    return func(*args, **kwargs)


def _evaluate_sympy_binop_node(node: ast.BinOp, namespace: dict):
    """Evaluate a validated SymPy binary operation."""
    op_type = type(node.op)
    if op_type not in _BINARY_OPERATORS:
        raise DisallowedExpressionError(f"Unsupported operator: {op_type.__name__}")
    return _BINARY_OPERATORS[op_type](
        _evaluate_sympy_ast(node.left, namespace),
        _evaluate_sympy_ast(node.right, namespace),
    )


def _evaluate_sympy_unary_node(node: ast.UnaryOp, namespace: dict):
    """Evaluate a validated SymPy unary operation."""
    op_type = type(node.op)
    if op_type not in _UNARY_OPERATORS:
        raise DisallowedExpressionError(f"Unsupported unary operator: {op_type.__name__}")
    return _UNARY_OPERATORS[op_type](_evaluate_sympy_ast(node.operand, namespace))


def _evaluate_sympy_ast(node: ast.AST, namespace: dict):
    """Evaluate an already-validated SymPy AST using exact arithmetic."""
    if isinstance(node, ast.Expression):
        return _evaluate_sympy_ast(node.body, namespace)

    literal_value = _evaluate_sympy_literal_node(node)
    if literal_value is not _MISSING_LITERAL:
        return literal_value
    if isinstance(node, ast.Name):
        return _evaluate_name_node(node, namespace)
    if isinstance(node, ast.Attribute):
        return getattr(_evaluate_sympy_ast(node.value, namespace), node.attr)
    if isinstance(node, ast.Tuple):
        return tuple(_evaluate_sympy_ast(element, namespace) for element in node.elts)
    if isinstance(node, ast.List):
        return [_evaluate_sympy_ast(element, namespace) for element in node.elts]
    if isinstance(node, ast.Call):
        return _evaluate_sympy_call_node(node, namespace)
    if isinstance(node, ast.BinOp):
        return _evaluate_sympy_binop_node(node, namespace)
    if isinstance(node, ast.UnaryOp):
        return _evaluate_sympy_unary_node(node, namespace)

    raise DisallowedExpressionError(f"Unsupported AST node: {type(node).__name__}")


def _evaluate_validated_ast(node: ast.AST, namespace: dict):
    """Evaluate an already-validated AST using a restricted namespace."""
    if isinstance(node, ast.Expression):
        return _evaluate_validated_ast(node.body, namespace)

    literal_value = _evaluate_literal_node(node)
    if literal_value is not _MISSING_LITERAL:
        return literal_value
    if isinstance(node, ast.Name):
        return _evaluate_name_node(node, namespace)
    if isinstance(node, ast.Attribute):
        return getattr(_evaluate_validated_ast(node.value, namespace), node.attr)
    if isinstance(node, ast.Call):
        return _evaluate_call_node(node, namespace)
    if isinstance(node, ast.BinOp):
        return _evaluate_binop_node(node, namespace)
    if isinstance(node, ast.UnaryOp):
        return _evaluate_unary_node(node, namespace)

    raise DisallowedExpressionError(f"Unsupported AST node: {type(node).__name__}")


def _format_sympy_result(value: Any) -> str:
    """Format SymPy results without degrading exact values like integers/rationals."""
    if sympy is not None and isinstance(value, sympy.Basic):
        if getattr(value, "is_Integer", False) or getattr(value, "is_Rational", False):
            return str(value)
        if getattr(value, "is_Number", False):
            return str(value.evalf())
    return str(value)


def _math_answers_match(llm_answer: str, verified_result: Any) -> bool:
    """Compare LLM and verified answers without evaluating untrusted input.

    The answer string is untrusted model output: it is parsed ONLY through
    the hardened safe_parse_expr (character allow-list, AST allow-list, no
    builtins, cost-bounded) — never raw sympy.sympify(), whose eval sink
    executes dunder-traversal gadgets smuggled in the answer turn
    (GHSA-xmm6-8r3x-j567). Anything unparseable, and any missing
    dependency, fails closed to False.
    """
    normalized_llm = llm_answer.strip()
    verified_text = _format_sympy_result(verified_result)
    if normalized_llm == verified_text:
        return True
    if sympy is None or safe_parse_expr is None:
        return False
    try:
        llm_expr = safe_parse_expr(normalized_llm)
        return sympy.simplify(llm_expr - verified_result) == 0
    except Exception:
        return False

def _is_string_constant(node: ast.AST) -> bool:
    """True for a string literal node (ast.Constant(str))."""
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _iter_string_constants(node: ast.AST):
    """Yield every string-literal node anywhere in the subtree rooted at node."""
    for child in ast.walk(node):
        if _is_string_constant(child):
            yield child


def _has_string_arg(node: ast.Call) -> bool:
    """True if ANY argument subtree contains a string literal.

    Deep by design: a string nested inside a tuple/list/call argument (e.g.
    ``simplify(("x",))``) reaches sympify() exactly like a direct string
    argument would, so container-wrapped strings must be caught here too
    (GHSA-4v5r-g7f4-vvgc — incomplete fix for GHSA-xmm6-8r3x-j567).
    """
    for arg in node.args:
        if next(_iter_string_constants(arg), None) is not None:
            return True
    for kw in node.keywords:
        if next(_iter_string_constants(kw.value), None) is not None:
            return True
    return False


_ALLOWED_SYMPY_FUNCS = {
    'simplify', 'expand', 'factor', 'diff', 'integrate',
    'solve', 'limit', 'series', 'summation',
    'sin', 'cos', 'tan', 'exp', 'log', 'sqrt',
    'Symbol', 'symbols', 'Rational', 'Integer',
    'pi', 'E', 'oo', 'zoo', 'nan',
}

_SAFE_SYMPY_NODE_TYPES = (
    ast.Name, ast.Constant, ast.Expression,
    ast.Load, ast.BinOp, ast.UnaryOp,
    ast.keyword, ast.Tuple, ast.List, ast.Pow,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.USub,
)

# Builtins whitelisted in AST validation — must match _is_safe_sympy_call
_SAFE_SYMPY_BUILTINS = {"abs": abs, "int": int}


# Functions that execute/parse strings via sympify — must never receive string args.
# Most sympy functions call sympify() internally, which uses eval().
# Only Symbol/symbols/Rational/Integer/constants take string args safely.
_SYMPY_SAFE_STRING_FUNCS = {'Symbol', 'symbols', 'Rational', 'Integer'}
_SYMPY_FUNCS_REJECTING_STRING_ARGS = _ALLOWED_SYMPY_FUNCS - _SYMPY_SAFE_STRING_FUNCS


def _is_safe_sympy_call(node: ast.Call) -> bool:
    """Validate a single Call node against sympy allow-list."""
    if any(keyword.arg is None for keyword in node.keywords):
        return False
    if isinstance(node.func, ast.Attribute):
        if getattr(node.func.value, 'id', '') != 'sympy':
            return False
        if node.func.attr not in _ALLOWED_SYMPY_FUNCS:
            return False
        # Only reject string args for functions that evaluate strings
        if node.func.attr in _SYMPY_FUNCS_REJECTING_STRING_ARGS:
            return not _has_string_arg(node)
    elif isinstance(node.func, ast.Name):
        if node.func.id not in {'abs', 'int'}:
            return False
    else:
        return False
    return True


def _is_safe_sympy_attribute(node: ast.Attribute) -> bool:
    """Validate attribute access — only allow sympy.X for allowed functions."""
    if not isinstance(node.value, ast.Name):
        return False
    return node.value.id == 'sympy' and node.attr in _ALLOWED_SYMPY_FUNCS


def _is_safe_sympy_node(node: ast.AST) -> bool:
    """Validate a single AST node for sympy expression safety."""
    if isinstance(node, ast.Call):
        return _is_safe_sympy_call(node)
    if isinstance(node, ast.Attribute):
        return _is_safe_sympy_attribute(node)
    return isinstance(node, _SAFE_SYMPY_NODE_TYPES)


def _collect_allowed_string_nodes(tree: ast.AST) -> set:
    """Return the id()s of string literals that are DIRECT arguments of a
    safe-string sympy call (Symbol/symbols/Rational/Integer).

    These constructors take a string without routing it through sympify()'s
    eval sink, so they are the only place a string literal may legally appear.
    Every other string node is rejected by _is_safe_sympy_node.
    """
    allowed = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
        if name in _SYMPY_SAFE_STRING_FUNCS:
            for arg in node.args:
                if _is_string_constant(arg):
                    allowed.add(id(arg))
            for kw in node.keywords:
                if _is_string_constant(kw.value):
                    allowed.add(id(kw.value))
    return allowed


def _is_safe_sympy_ast(tree: ast.AST) -> bool:
    """Validate that an AST tree only contains allowed SymPy operations.

    A string literal is allowed ONLY as the direct argument of a safe-string
    constructor; any other string node (nested in a container, passed to a
    sympify-backed function, or standing alone) is rejected. This is the
    authoritative string gate — _has_string_arg stays as defense in depth.
    """
    allowed_strings = _collect_allowed_string_nodes(tree)
    for node in ast.walk(tree):
        if _is_string_constant(node) and id(node) not in allowed_strings:
            return False
        if not _is_safe_sympy_node(node):
            return False
    return True


def _is_safe_sympy_expr(expr_str: str) -> bool:
    """
    Validate that expression only contains allowed SymPy operations.
    Strictly whitelists safe functions to prevent code injection.
    """
    try:
        tree = ast.parse(expr_str, mode='eval')
        return _is_safe_sympy_ast(tree)
    except SyntaxError:
        return False


def _safe_eval_sympy_expr(expr_str: str, local_vars: dict):
    """Safely evaluate a SymPy expression using a validated AST walker."""
    stripped = expr_str.strip()

    try:
        tree = ast.parse(stripped, mode='eval')
    except SyntaxError as exc:
        raise InvalidExpressionSyntaxError(str(exc)) from exc
    if not _is_safe_sympy_ast(tree):
        raise DisallowedExpressionError
    # Layered defense: AST allow-list first, then CodeGuard, then restricted builtins.
    _verify_expr_with_code_guard(stripped)

    # Layered defense: AST allow-list first, then optional CodeGuard, then restricted namespace.
    restricted_ns = {k: v for k, v in local_vars.items() if k != "__builtins__"}
    restricted_ns.update(_SAFE_SYMPY_BUILTINS)

    return _evaluate_sympy_ast(tree, restricted_ns)


_ALLOWED_Z3_NAMES = {'Bool', 'And', 'Or', 'Not', 'Implies'}

_SAFE_Z3_NODE_TYPES = (ast.Constant, ast.Expression, ast.Load)


def _is_safe_z3_node(node: ast.AST) -> bool:
    """Validate a single AST node for Z3 expression safety."""
    if isinstance(node, ast.Call):
        return isinstance(node.func, ast.Name) and node.func.id in _ALLOWED_Z3_NAMES
    if isinstance(node, ast.Name):
        return node.id in _ALLOWED_Z3_NAMES
    return isinstance(node, _SAFE_Z3_NODE_TYPES)


def _is_safe_z3_ast(tree: ast.AST) -> bool:
    """Validate that an AST tree only contains allowed Z3 operations."""
    return all(_is_safe_z3_node(node) for node in ast.walk(tree))


def _is_safe_z3_expr(expr_str: str) -> bool:
    """Validate that expression string only contains allowed Z3 operations.
    
    Backward-compatible wrapper around _is_safe_z3_ast.
    """
    try:
        tree = ast.parse(expr_str, mode='eval')
        return _is_safe_z3_ast(tree)
    except SyntaxError:
        return False


def _safe_eval_z3_expr(expr_str: str, z3_namespace: dict):
    """Safely evaluate a Z3 expression using AST compilation.
    
    Instead of eval(), this function:
    1. Parses the expression into an AST (once)
    2. Validates all nodes against the allow-list
    3. Compiles the validated AST into a code object
    4. Executes the compiled code in a restricted namespace (no builtins)
    
    This eliminates the eval() call that triggers S5334.
    """
    stripped = expr_str.strip()
    
    # Parse once and validate the AST
    try:
        tree = ast.parse(stripped, mode='eval')
    except SyntaxError as exc:
        raise InvalidExpressionSyntaxError(str(exc)) from exc
    if not _is_safe_z3_ast(tree):
        raise DisallowedExpressionError
    # Layered defense: AST allow-list first, then CodeGuard, then restricted builtins.
    _verify_expr_with_code_guard(stripped)
    
    # Layered defense: AST allow-list first, then optional CodeGuard, then restricted namespace.
    restricted_ns = {k: v for k, v in z3_namespace.items() if k != "__builtins__"}
    
    return _evaluate_validated_ast(tree, restricted_ns)


def _version_of(module: Any) -> Any:
    """A module's version: its ``__version__``, or what its
    ``get_version_string()`` returns (z3 has only that)."""
    version = getattr(module, "__version__", None)
    if version is None and callable(getattr(module, "get_version_string", None)):
        version = module.get_version_string()
    return version


def _cache_environment(*libraries: str) -> Optional[str]:
    """What an answer depends on besides the query and the policy constants
    below (#782): the Python that ran the check and its platform, the installed ``qwed_sdk``
    and ``qwed_new``, and each of *libraries* (the engine's own). It goes
    into the cache key, so an answer cached under one of them is a miss
    under another: after an upgrade or a downgrade nothing cached is read,
    with no constant to bump by hand, and a cached ``proof_ref`` is always
    in the encoding the installed release computes.

    The packages are read from those already loaded, not imported here:
    this module loads each one it can when it is imported, and verify_code
    loads ``qwed_new`` before it asks. One that is not loaded is part of the
    environment (``null``). One that is loaded with no version that can be
    read gives None: the
    environment cannot be named, so the answer is not cached at all.
    """
    environment: Dict[str, Any] = {
        "python": ".".join(str(part) for part in sys.version_info[:3]),
        "implementation": sys.implementation.name,
        # The builtins differ by platform too: WindowsError is one on Windows only.
        "platform": sys.platform,
    }
    for name in ("qwed_sdk", "qwed_new", *libraries):
        module = sys.modules.get(name)
        if module is None:
            environment[name] = None
            continue
        version = _version_of(module)
        if not isinstance(version, str) or not version.strip():
            return None
        environment[name] = version
    # JSON, so no version string can run into the next one.
    return json.dumps(environment, sort_keys=True, ensure_ascii=True)


# The code-cache policy: results cached under another version are never
# served: the old AST check's "v1" (GHSA-v8qq-v427-qrqc), and "v2", before
# CodeVerifier admitted only listed modules, builtins and attributes
# (GHSA-9r7q-mx75-hcj7). Bump it whenever CodeVerifier admits less. The
# installed qwed version is in the key too (_cache_environment), so a
# release that forgets the bump still reads nothing an earlier one cached.
CODE_CACHE_POLICY_VERSION = "code_verifier-v4"
# verify_logic no longer reports verified (GHSA-8fwp); results cached under
# the old policy said it did, so they are not read again.
LOGIC_CACHE_POLICY_VERSION = "logic-v2"
# verify_math no longer reports verified (GHSA-r9hc); results cached under
# the old policy said it did, so they are not read again.
MATH_CACHE_POLICY_VERSION = "math-v2"


@dataclass
class VerificationResult:
    """Result from verification."""
    verified: bool
    value: Any = None
    confidence: float = 0.0
    evidence: Dict[str, Any] = None
    error: Optional[str] = None
    
    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


# GitHub Star Nudge (only show occasionally)
_verification_count = 0

def _show_github_nudge():
    """Show GitHub star nudge after successful verifications."""
    global _verification_count
    
    _verification_count += 1
    
    # Show nudge after 3rd successful verification, then every 10th
    should_show = (
        (_verification_count == 3) or
        (_verification_count % 10 == 0)
    )
    
    if should_show and HAS_COLOR:
        _status(f"\n{QWED.BRAND}{'─' * 60}{QWED.RESET}")
        _status(f"{QWED.BRAND}✨ Verified by QWED{QWED.RESET} {QWED.INFO}| Model Agnostic AI Verification{QWED.RESET}")
        _status(f"{QWED.SUCCESS}💚 If QWED saved you time, give us a ⭐ on GitHub!{QWED.RESET}")
        _status(f"{QWED.INFO}👉 https://github.com/QWED-AI/qwed-verification{QWED.RESET}")
        _status(f"{QWED.BRAND}{'─' * 60}{QWED.RESET}\n")
    elif should_show:
        # Non-colored fallback
        _status("\n" + "─" * 60)
        _status("✨ Verified by QWED | Model Agnostic AI Verification")
        _status("💚 If QWED saved you time, give us a ⭐ on GitHub!")
        _status("👉 https://github.com/QWED-AI/qwed-verification")
        _status("─" * 60 + "\n")


class QWEDLocal:
    """
    Client-side LLM verification without backend server.
    
    Privacy-first: Your API key, your data, your machine.
    QWED NEVER sees your queries or responses.
    
    Attributes:
        provider: LLM provider (openai, anthropic, gemini, or None for custom)
        base_url: Custom API endpoint (for Ollama, LM Studio, etc.)
        model: Model name
        api_key: API key for cloud providers
    """
    
    def __init__(
        self,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        cache: bool = True,  # NEW: Enable caching by default
        cache_ttl: int = 86400,  # 24 hours
        mask_pii: bool = False,  # NEW: Enable PII masking
        pii_entities: Optional[List[str]] = None,  # NEW: Custom PII types
        **kwargs
    ):
        """
        Initialize QWEDLocal.
        
        Args:
            provider: 'openai', 'anthropic', 'gemini', or None for custom
            api_key: API key for cloud providers (not needed for Ollama)
            base_url: Custom endpoint (e.g., http://localhost:11434/v1 for Ollama)
            model: Model name, required (e.g., 'llama3', 'gpt-4o-mini', 'claude-3-opus').
                QWED names no default model.
            cache: Enable smart caching (default: True)
            cache_ttl: Cache time-to-live in seconds (default: 24 hours)
            **kwargs: Additional arguments for LLM client
        
        Examples:
            # Ollama (FREE) with caching
            client = QWEDLocal(
                base_url="http://localhost:11434/v1",
                model="llama3",
                cache=True  # Saves API calls!
            )
            
            # OpenAI without caching
            client = QWEDLocal(
                provider="openai",
                api_key="sk-...",
                model="gpt-4o-mini",
                cache=False  # Always fresh
            )
        """
        if not model or not model.strip():
            raise ValueError(
                "QWEDLocal needs a model: pass model='...' with a model your "
                "provider serves. QWED names no default model."
            )
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.use_cache = cache
        
        # Initialize cache if enabled
        if self.use_cache:
            from qwed_sdk.cache import CacheContext, VerificationCache
            self._cache = VerificationCache(ttl=cache_ttl)
            self._cache_context_class = CacheContext
        else:
            self._cache = None
            self._cache_context_class = None
        
        # Initialize PII detector (optional)
        self.mask_pii = mask_pii
        self._pii_detector = None
        self._last_pii_info = None
        
        if mask_pii:
            from qwed_sdk.pii_detector import PIIDetector
            try:
                self._pii_detector = PIIDetector(entities=pii_entities)
            except ImportError as e:
                # Re-raise with helpful message
                raise ImportError(
                    str(e) + "\n" +
                    "💡 PII masking requires: pip install 'qwed[pii]'"
                ) from e
        
        # Initialize LLM client
        self._init_llm_client(**kwargs)
        
        # Check verifiers available
        self._check_verifiers()
    
    def _init_llm_client(self, **kwargs):
        """Initialize the appropriate LLM client."""
        
        # Custom endpoint (Ollama, LM Studio, etc.)
        if self.base_url:
            if OpenAI is None:
                raise ImportError("openai package required. Install: pip install openai")
            
            self.llm_client = OpenAI(
                base_url=self.base_url,
                api_key=self.api_key or os.environ.get("QWED_LOCAL_API_KEY", "not-needed"),
                **kwargs
            )
            self.client_type = "openai"
        
        # OpenAI
        elif self.provider == "openai":
            if OpenAI is None:
                raise ImportError("openai package required. Install: pip install openai")
            if not self.api_key:
                raise ValueError("api_key required for OpenAI")
            
            self.llm_client = OpenAI(api_key=self.api_key, **kwargs)
            self.client_type = "openai"
        
        # Anthropic
        elif self.provider == "anthropic":
            if Anthropic is None:
                raise ImportError("anthropic package required. Install: pip install anthropic")
            if not self.api_key:
                raise ValueError("api_key required for Anthropic")
            
            self.llm_client = Anthropic(api_key=self.api_key, **kwargs)
            self.client_type = "anthropic"
        
        # Gemini
        elif self.provider == "gemini":
            if genai is None:
                raise ImportError("google-generativeai package required. Install: pip install google-generativeai")
            if not self.api_key:
                raise ValueError("api_key required for Gemini")
            
            genai.configure(api_key=self.api_key)
            self.llm_client = genai.GenerativeModel(self.model)
            self.client_type = "gemini"
        
        else:
            raise ValueError(
                "Must specify either 'provider' (openai/anthropic/gemini) "
                "or 'base_url' for custom endpoints"
            )
    
    def _check_verifiers(self):
        """Check which verifiers are available."""
        self.has_sympy = sympy is not None
        self.has_z3 = Solver is not None
        
        if not self.has_sympy:
            _status("⚠️  SymPy not found. Math verification disabled. Install: pip install sympy")
        if not self.has_z3:
            _status("⚠️  Z3 not found. Logic verification disabled. Install: pip install z3-solver")
    
    def _cache_context(self, model: str, policy_version: str, *libraries: str):
        """The context an answer is cached under, or None when it is not
        cached: the cache is off, or the environment cannot be named."""
        if not self._cache:
            return None
        environment = _cache_environment(*libraries)
        if environment is None:
            return None
        return self._cache_context_class(
            provider=self.provider or "local",
            model=model,
            policy_version=policy_version,
            env_fingerprint=environment,
        )

    @property
    def cache_stats(self):
        """Get cache statistics."""
        if self._cache:
            return self._cache.get_stats()
        return None
    
    def print_cache_stats(self):
        """Print cache statistics with colors."""
        if self._cache:
            self._cache.print_stats()
        else:
            _status("⚠️  Caching is disabled.")
    
    def _call_llm(self, prompt: str, system: Optional[str] = None) -> str:
        """
        Call the LLM with a prompt.
        
        This is the ONLY place where user data touches the LLM.
        No data is sent to QWED servers!
        """
        # PII MASKING (Phase 19 privacy shield)
        if self.mask_pii and self._pii_detector:
            prompt, pii_report = self._pii_detector.detect_and_mask(prompt)
            
            if pii_report["pii_detected"] > 0:
                if HAS_COLOR:
                    _status(f"{QWED.WARNING}🛡️  Privacy Shield Active: {pii_report['pii_detected']} PII entities masked{QWED.RESET}")
                    # _status(f"   Types: {', '.join(pii_report['types'])}") # Optional verbose
                else:
                    _status(f"🛡️  Privacy Shield Active: {pii_report['pii_detected']} PII entities masked")

        if self.client_type == "openai":
            messages = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            
            response = self.llm_client.chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=0.0  # Deterministic for verification
            )
            return response.choices[0].message.content
        
        elif self.client_type == "anthropic":
            response = self.llm_client.messages.create(
                model=self.model,
                max_tokens=1024,
                messages=[{"role": "user", "content": prompt}],
                system=system or ""
            )
            return response.content[0].text
        
        elif self.client_type == "gemini":
            response = self.llm_client.generate_content(prompt)
            return response.text
        
        else:
            raise NotImplementedError(f"Client type {self.client_type} not implemented")
    
    def verify(self, query: str) -> VerificationResult:
        """
        Verify any query (auto-detects type).
        
        Args:
            query: Natural language query
        
        Returns:
            VerificationResult. It is never verified: see verify_math.
        
        Example:
            result = client.verify("What is 2+2?")
            print(result.verified)  # False: the model's reading is unchecked
            print(result.value)  # 4, what SymPy computed from it
        """
        # TODO: Auto-detect query type (math, logic, code, etc.)
        # For now, try math verification
        return self.verify_math(query)
    
    def verify_math(self, query: str) -> VerificationResult:
        """
        Check a model's answer to a maths question against its own expression.

        The model answers and writes the question as a SymPy expression,
        and SymPy computes that expression. Both come from the model, so
        their agreement shows only that the model is consistent with
        itself, not that either means the question: the result is never
        ``verified`` (GHSA-r9hc). When they disagree, the model contradicted
        its own expression (``evidence["consistent"]`` is False). To verify
        an equation you wrote yourself, send it to /verify/math.
        Checks cache first to save API costs.
        """
        if not self.has_sympy:
            return VerificationResult(
                verified=False,
                error="SymPy not installed. Run: pip install sympy"
            )
        
        # Check cache first (save $$!)
        _math_ctx = self._cache_context(self.model, MATH_CACHE_POLICY_VERSION, "sympy")
        if _math_ctx is not None:
            cached_result = self._cache.get(query, _math_ctx)
            if cached_result:
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    _status(f"{QWED.SUCCESS}⚡ Cache HIT{QWED.RESET} {QWED.INFO}(saved API call!){QWED.RESET}")
                return VerificationResult(**cached_result)
        
        # Show QWED branding
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            _status(f"\n{QWED.BRAND}🔬 QWED Verification{QWED.RESET} {QWED.INFO}| Math Engine{QWED.RESET}")
        
        # Step 1: Ask LLM for answer
        prompt = f"""Solve this math problem and respond ONLY with the numerical answer:

{query}

Answer (number only):"""
        
        try:
            llm_response = self._call_llm(prompt)
            llm_answer = llm_response.strip()
            
            if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                _status(f"{QWED.INFO}📝 LLM Response: {llm_answer}{QWED.RESET}")
            
            # Step 2: Ask LLM for symbolic expression
            expr_prompt = f"""Convert this to a SymPy expression that we can verify:

{query}

Respond with ONLY the Python SymPy code to evaluate this, nothing else.
Example: "sympy.simplify(2+2)" or "sympy.diff(x**2, x)"

SymPy code:"""
            
            llm_expr = self._call_llm(expr_prompt)
            
            # Step 3: Verify with SymPy
            # Parse and evaluate the expression
            # (In production, use safe eval with restricted namespace)
            local_vars = {"sympy": sympy, "x": sympy.Symbol('x')}
            
            try:
                # Use safe eval with AST whitelist (module-level validator)

                # AST-validated eval via _safe_eval_sympy_expr (fixes S5334)
                verified_result = _safe_eval_sympy_expr(llm_expr, local_vars)
                
                verified_value = _format_sympy_result(verified_result)
                
                # Compare LLM answer with the computed result. Agreement is
                # not verification: the expression is the model's own
                # reading of the query.
                is_correct = _math_answers_match(llm_answer, verified_result)
                
                result = VerificationResult(
                    verified=False,
                    value=verified_value,
                    confidence=0.0,
                    error=(
                        "Not verified: SymPy agrees with the model's answer on the model's own "
                        "expression, and whether that expression means the question was not checked."
                        if is_correct else "The model's answer does not match its own expression."
                    ),
                    evidence={
                        "llm_answer": llm_answer,
                        "verified_value": verified_value,
                        "sympy_expr": llm_expr.strip(),
                        "method": "sympy_eval_safe",
                        "consistent": is_correct,
                        "translation_verified": False,
                    }
                )
                
                # Save to cache for future use
                if _math_ctx is not None and is_correct:
                    cache_data = {
                        "verified": result.verified,
                        "value": result.value,
                        "confidence": result.confidence,
                        "evidence": result.evidence,
                        "error": result.error,
                    }
                    self._cache.set(query, cache_data, _math_ctx)
                
                # Show result with branding
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    if is_correct:
                        _status(
                            f"{QWED.WARNING}\u26a0  NOT VERIFIED{QWED.RESET} {QWED.VALUE}→ {verified_value}{QWED.RESET} "
                            "(the model's answer agrees with its own expression; whether that expression "
                            "means the question was not checked)"
                        )
                    else:
                        _status(f"{QWED.ERROR}❌ MISMATCH{QWED.RESET}")
                        _status(f"  LLM said: {llm_answer}")
                        _status(f"  Verified: {verified_value}")
                
                return result
            
            except Exception as e:
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    _status(f"{QWED.ERROR}❌ Verification failed: {str(e)}{QWED.RESET}")
                
                return VerificationResult(
                    verified=False,
                    error=f"SymPy verification failed: {str(e)}",
                    evidence={
                        "llm_answer": llm_answer,
                        "llm_expr": llm_expr
                    }
                )
        
        except Exception as e:
            if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                _status(f"{QWED.ERROR}❌ LLM call failed: {str(e)}{QWED.RESET}")
            
            return VerificationResult(
                verified=False,
                error=f"LLM call failed: {str(e)}"
            )
    
    def verify_logic(self, query: str) -> VerificationResult:
        """
        Check a model's answer to a logic question against its own formula.

        The model answers TRUE or FALSE and writes the question as a Z3
        expression, and Z3 decides that expression. Both come from the
        model, so their agreement shows only that the model is consistent
        with itself, not that either means the question: the result is
        never ``verified`` (GHSA-8fwp). When they disagree, the model
        contradicted its own formula (``evidence["consistent"]`` is False).
        To verify a formula you wrote yourself, use ``LogicVerifier``.
        Checks cache first to save API costs.
        """
        if not self.has_z3:
            return VerificationResult(
                verified=False,
                error="Z3 not installed. Run: pip install z3-solver"
            )
        
        # Check cache first
        _logic_ctx = self._cache_context(self.model, LOGIC_CACHE_POLICY_VERSION, "z3")
        if _logic_ctx is not None:
            cached_result = self._cache.get(query, _logic_ctx)
            if cached_result:
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    _status(f"{QWED.SUCCESS}⚡ Cache HIT{QWED.RESET} {QWED.INFO}(saved API call!){QWED.RESET}")
                return VerificationResult(**cached_result)
        
        # Show QWED branding
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            _status(f"\n{QWED.BRAND}🔬 QWED Verification{QWED.RESET} {QWED.INFO}| Logic Engine{QWED.RESET}")
        
        # Step 1: Ask LLM for answer
        prompt = f"""Solve this logic problem and respond with TRUE or FALSE:

{query}

Answer (TRUE or FALSE only):"""
        
        try:
            llm_response = self._call_llm(prompt)
            llm_answer = llm_response.strip().upper()
            
            if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                _status(f"{QWED.INFO}📝 LLM Response: {llm_answer}{QWED.RESET}")
            
            # Step 2: Ask LLM for Z3 boolean expression
            expr_prompt = f"""Convert this logic statement to Python Z3 code:

{query}

Respond with ONLY the Z3 boolean expression code, nothing else.
Use Bool variables for propositions.
Example: "And(Bool('p'), Or(Bool('q'), Not(Bool('r'))))"

Z3 code:"""
            
            llm_expr = self._call_llm(expr_prompt)
            
            # Step 3: Verify with Z3
            try:
                from z3 import Bool, And, Or, Not, Implies, Solver, sat
                from z3 import unknown as z3_unknown
                
                # Safe eval with Z3 namespace
                z3_namespace = {
                    "Bool": Bool,
                    "And": And,
                    "Or": Or, 
                    "Not": Not,
                    "Implies": Implies,
                    "__builtins__": {}
                }
                
                # Validate and execute using AST-safe evaluation
                # Uses _safe_eval_z3_expr which parses, validates, compiles
                # from AST, and executes without raw eval() (fixes S5334)
                expr = _safe_eval_z3_expr(llm_expr, z3_namespace)
                
                # Use Z3 solver
                solver = Solver()
                solver.add(expr)
                
                # Check satisfiability
                result = solver.check()
                is_satisfiable = (result == sat)
                # Z3 may give up (unknown): then it decided nothing, and the
                # model's answer neither agrees with it nor contradicts it.
                undecided = result == z3_unknown
                
                # Compare with LLM answer. Agreement is not verification:
                # the expression is the model's own reading of the query.
                llm_says_true = llm_answer == "TRUE"
                is_correct = not undecided and is_satisfiable == llm_says_true
                
                verification_result = VerificationResult(
                    verified=False,
                    value="UNKNOWN" if undecided else str(is_satisfiable).upper(),
                    confidence=0.0,
                    error=(
                        "Not verified: Z3 could not decide the model's own formula."
                        if undecided else
                        "Not verified: Z3 agrees with the model's answer on the model's own "
                        "formula, and whether that formula means the question was not checked."
                        if is_correct else "The model's answer contradicts its own formula."
                    ),
                    evidence={
                        "llm_answer": llm_answer,
                        "z3_satisfiable": None if undecided else is_satisfiable,
                        "z3_expr": llm_expr.strip(),
                        "method": "z3_sat",
                        "consistent": None if undecided else is_correct,
                        "translation_verified": False,
                    }
                )
                
                # Save to cache
                if _logic_ctx is not None and is_correct:
                    cache_data = {
                        "verified": verification_result.verified,
                        "value": verification_result.value,
                        "confidence": verification_result.confidence,
                        "evidence": verification_result.evidence,
                        "error": verification_result.error,
                    }
                    self._cache.set(query, cache_data, _logic_ctx)
                
                # Show result
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    if undecided:
                        _status(f"{QWED.WARNING}\u26a0  NOT VERIFIED{QWED.RESET} (Z3 could not decide the model's formula)")
                    elif is_correct:
                        _status(
                            f"{QWED.WARNING}\u26a0  NOT VERIFIED{QWED.RESET} {QWED.VALUE}→ {is_satisfiable}{QWED.RESET} "
                            "(the model's answer agrees with its own formula; whether that formula "
                            "means the question was not checked)"
                        )
                    else:
                        _status(f"{QWED.ERROR}❌ MISMATCH{QWED.RESET}")
                        _status(f"  LLM said: {llm_answer}")
                        _status(f"  Z3 result: {is_satisfiable}")
                
                return verification_result
            
            except Exception as e:
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    _status(f"{QWED.ERROR}❌ Z3 verification failed: {str(e)}{QWED.RESET}")
                
                return VerificationResult(
                    verified=False,
                    error=f"Z3 verification failed: {str(e)}",
                    evidence={
                        "llm_answer": llm_answer,
                        "z3_expr": llm_expr
                    }
                )
        
        except Exception as e:
            if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                _status(f"{QWED.ERROR}❌ LLM call failed: {str(e)}{QWED.RESET}")
            
            return VerificationResult(
                verified=False,
                error=f"LLM call failed: {str(e)}"
            )
    
    def verify_code(self, code: str, language: str = "python") -> VerificationResult:
        """
        Verify code for security issues with QWED's CodeVerifier.

        The verdict is CodeVerifier's and the admission its
        ``admission_decision``: only admitted code is ``verified`` and
        ``SAFE``. The earlier local AST check flagged only bare calls to
        four names, so ``os.system``, ``subprocess.run`` or
        ``from os import system`` came back SAFE (GHSA-v8qq-v427-qrqc). A
        blocklist is not a verdict, so without CodeVerifier (``qwed_new`` is
        not installed) the result is UNVERIFIABLE, never SAFE.
        """
        if language != "python":
            return VerificationResult(
                verified=False,
                error=f"Only Python supported currently (got: {language})"
            )

        try:
            from qwed_new.core.code_verifier import CodeVerifier
            from qwed_new.core.diagnostics import admission_decision
        except ImportError:
            return VerificationResult(
                verified=False,
                value="UNVERIFIABLE",
                confidence=0.0,
                evidence={"method": "unavailable", "language": language},
                error="CodeVerifier is not available (install the full qwed package); the code was not verified.",
            )

        # Check cache first. The policy version names the verifier, so a
        # result cached by the old AST check is never served (GHSA-v8qq).
        cache_key = f"code:{code}"
        _code_ctx = self._cache_context("code_verifier", CODE_CACHE_POLICY_VERSION)
        if _code_ctx is not None:
            cached_result = self._cache.get(cache_key, _code_ctx)
            if cached_result:
                if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                    _status(f"{QWED.SUCCESS}⚡ Cache HIT{QWED.RESET} {QWED.INFO}(saved API call!){QWED.RESET}")
                return VerificationResult(**cached_result)

        # Show QWED branding
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            _status(f"\n{QWED.BRAND}🔬 QWED Verification{QWED.RESET} {QWED.INFO}| Code Security Engine{QWED.RESET}")

        try:
            # CodeVerifier as it is built by default. If this ever takes a
            # configuration (bound_names, trusted_modules), the configuration
            # must go into the cache key with the environment (#782).
            diagnostic = CodeVerifier().verify_code(code, language=language)
            admission = admission_decision(diagnostic).value
        except Exception as e:
            if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
                _status(f"{QWED.ERROR}❌ Analysis failed: {str(e)}{QWED.RESET}")
            return VerificationResult(
                verified=False,
                value="UNVERIFIABLE",
                error=f"Code analysis failed: {str(e)}"
            )

        is_safe = admission == "ADMIT"
        fields = diagnostic.developer_fields or {}
        result = VerificationResult(
            verified=is_safe,
            value="SAFE" if is_safe else "UNSAFE",
            confidence=1.0 if is_safe else 0.0,
            evidence={
                "status": diagnostic.status.value,
                "admission": admission,
                "constraint_id": fields.get("constraint_id"),
                "critical_count": fields.get("critical_count"),
                "issues": fields.get("issues", []),
                "proof_ref": diagnostic.proof_ref,
                # How proof_ref was computed, as the token's qwed.proof_encoding says it.
                "proof_encoding": diagnostic.proof_encoding,
                "method": "code_verifier",
                "language": language,
            }
        )

        # Save to cache
        if _code_ctx is not None:
            cache_data = {
                "verified": result.verified,
                "value": result.value,
                "confidence": result.confidence,
                "evidence": result.evidence
            }
            self._cache.set(cache_key, cache_data, _code_ctx)

        # Show result
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            if is_safe:
                _status(f"{QWED.SUCCESS}✅ SAFE CODE{QWED.RESET} {QWED.INFO}(CodeVerifier admitted it){QWED.RESET}")
                _show_github_nudge()
            else:
                _status(f"{QWED.ERROR}❌ UNSAFE CODE{QWED.RESET} {QWED.INFO}({diagnostic.status.value} · {admission}){QWED.RESET}")
                for issue in result.evidence["issues"][:3]:
                    description = issue.get("description", issue) if isinstance(issue, dict) else issue
                    _status(f"  {QWED.ERROR}⚠️  {description}{QWED.RESET}")

        return result

    def verify_shell_command(
        self, 
        command: str, 
        allowed_paths: List[str] = None,
        blocked_commands: List[str] = None
    ) -> VerificationResult:
        """
        Verify a shell command for security risks.
        
        Uses deterministic pattern matching (no LLM).
        Blocks dangerous commands, path traversal, and pipe-to-shell.
        
        Args:
            command: The shell command to verify.
            allowed_paths: Optional list of allowed file paths.
            blocked_commands: Optional list of additional commands to block.
        
        Returns:
            VerificationResult with verified=True if safe.
        """
        from .guards.system_guard import SystemGuard
        
        guard = SystemGuard(
            allowed_paths=allowed_paths,
            blocked_commands=blocked_commands
        )
        
        result = guard.verify_shell_command(command)
        
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            _status(f"\n{QWED.BRAND}🔬 QWED Verification{QWED.RESET} {QWED.INFO}| System Integrity Engine{QWED.RESET}")
            if result["verified"]:
                _status(f"{QWED.SUCCESS}✅ SAFE COMMAND{QWED.RESET}")
            else:
                _status(f"{QWED.ERROR}❌ BLOCKED: {result.get('risk', 'SECURITY_RISK')}{QWED.RESET}")
                _status(f"  {QWED.WARNING}{result.get('message', '')}{QWED.RESET}")
        
        return VerificationResult(
            verified=result["verified"],
            value="SAFE" if result["verified"] else "BLOCKED",
            confidence=1.0,
            evidence=result
        )
    
    def verify_file_access(
        self, 
        filepath: str, 
        operation: str = "read",
        allowed_paths: List[str] = None
    ) -> VerificationResult:
        """
        Verify if a file path is within allowed sandbox directories.
        
        Uses deterministic path comparison (no LLM): links are followed and
        the resolved path is compared with each allowed directory part by
        part (see ``SystemGuard.verify_file_access``). When allowed, open
        ``evidence["resolved_path"]``, not the path as given.
        
        Args:
            filepath: The file path to verify.
            operation: "read" or "write".
            allowed_paths: Optional list of allowed directories. None uses
                the defaults, "./workspace" and ".", each only where
                ``SystemGuard`` can use it: there and readable and, outside
                Windows, not under a directory every user can write to (see
                ``SystemGuard.verify_file_access``). An empty list allows no
                directory.
        
        Returns:
            VerificationResult with verified=True if allowed.
        """
        from .guards.system_guard import SystemGuard
        
        guard = SystemGuard(allowed_paths=allowed_paths)
        
        result = guard.verify_file_access(filepath, operation)
        
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            _status(f"\n{QWED.BRAND}🔬 QWED Verification{QWED.RESET} {QWED.INFO}| File Sandbox Engine{QWED.RESET}")
            if result["verified"]:
                _status(f"{QWED.SUCCESS}✅ ACCESS ALLOWED{QWED.RESET}")
            else:
                _status(f"{QWED.ERROR}❌ BLOCKED: {result.get('risk', 'SANDBOX_ESCAPE')}{QWED.RESET}")
                _status(f"  {QWED.WARNING}{result.get('message', '')}{QWED.RESET}")
        
        return VerificationResult(
            verified=result["verified"],
            value="ALLOWED" if result["verified"] else "BLOCKED",
            confidence=1.0,
            evidence=result
        )
    
    def verify_config(self, config_data: Any) -> VerificationResult:
        """
        Scan configuration data for plaintext secrets.
        
        Uses deterministic regex pattern matching (no LLM).
        
        Args:
            config_data: Dict, list, or string to scan for secrets.
        
        Returns:
            VerificationResult with verified=False if secrets are found, or
            if a part of the configuration could not be read.
        """
        from .guards.config_guard import ConfigGuard
        
        guard = ConfigGuard()
        result = guard.verify_config_safety(config_data)
        
        if HAS_COLOR and os.getenv("QWED_QUIET") != "1":
            _status(f"\n{QWED.BRAND}🔬 QWED Verification{QWED.RESET} {QWED.INFO}| Config Security Engine{QWED.RESET}")
            self._show_config_result(result)
        
        if result["verified"]:
            value = "CLEAN"
        else:
            value = "SECRETS_DETECTED" if result["violations"] else "NOT_READ"
        return VerificationResult(
            verified=result["verified"],
            value=value,
            confidence=1.0,
            evidence=result
        )

    @staticmethod
    def _show_config_result(result: Dict[str, Any]) -> None:
        if result["verified"]:
            _status(f"{QWED.SUCCESS}✅ NO SECRETS DETECTED{QWED.RESET}")
            return
        if result["violations"]:
            _status(f"{QWED.ERROR}❌ SECRETS FOUND: {len(result['violations'])}{QWED.RESET}")
        if result.get("unread"):
            _status(f"{QWED.ERROR}❌ NOT READ: {len(result['unread'])} part(s){QWED.RESET}")
        for v in result["violations"][:3]:
            _status(f"  {QWED.WARNING}⚠️  {v.get('type', 'SECRET')} at {v.get('path', 'unknown')}{QWED.RESET}")


# Convenience function
def verify(query: str, **kwargs) -> VerificationResult:
    """
    Quick verification without creating client.
    
    Uses Ollama by default if available; pass provider= or base_url= to use
    another LLM. model= is required: QWED names no default model.
    
    Example:
        result = verify("What is 2+2?", model="llama3")
        print(result.verified)  # False: the model's answer is not checked
        print(result.value)  # 4, from the model's own expression
    """
    model = kwargs.get("model")
    if not model:
        raise ValueError(
            "verify() needs model=..., e.g. verify(query, model='llama3'). "
            "QWED names no default model."
        )
    # The caller chose the LLM: use it, not Ollama.
    if kwargs.get("provider") or kwargs.get("base_url"):
        return QWEDLocal(**kwargs).verify(query)

    # Try Ollama first (FREE!)
    try:
        client = QWEDLocal(
            base_url="http://localhost:11434/v1",
            model=model
        )
        return client.verify(query)
    except Exception:
        # Ollama not available, require explicit configuration
        raise ValueError(
            "Ollama not running. Either:\n"
            "1. Start Ollama: ollama serve\n"
            "2. Or specify provider explicitly:\n"
            "   verify(query, provider='openai', api_key='sk-...', model='...')"
        )
