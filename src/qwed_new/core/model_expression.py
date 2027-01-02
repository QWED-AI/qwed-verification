"""A model's own SymPy or Z3 expression, evaluated through an allow-list.

``QWEDLocal`` asks a model for these expressions. ``check_math_expression`` is
the maths job the math worker runs for it (#716): this module loads without the
SDK and its model clients, so a worker is ready soon.
"""

import ast
import operator
from typing import Any, Dict

try:
    import sympy
except ImportError:
    sympy = None

# Hardened SymPy entry point for untrusted input: character allow-list, AST
# allow-list, builtins stripped, cost-bounded.
try:
    from qwed_new.core.safe_parser import safe_parse_expr
except ImportError:
    safe_parse_expr = None


class UnsafeExpressionError(ValueError):
    """Raised when an expression fails AST safety validation. ``reason`` is
    this module's own text, so a caller can show it."""

    def __init__(self, reason: str = ""):
        super().__init__(reason)
        self.reason = reason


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
        raise DisallowedExpressionError(f"Code blocked: {result.get('violations', [])}")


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


def _is_function_value(value) -> bool:
    """True for a function or class, which an argument must not be
    (GHSA-f779). A SymPy expression is a value, callable or not."""
    if sympy is not None and isinstance(value, sympy.Basic):
        return False
    if isinstance(value, (tuple, list)):
        return any(_is_function_value(element) for element in value)
    return callable(value)


def _evaluate_sympy_call_node(node: ast.Call, namespace: dict):
    """Evaluate a validated SymPy call expression."""
    func = _evaluate_sympy_ast(node.func, namespace)
    args = [_evaluate_sympy_ast(arg, namespace) for arg in node.args]
    kwargs = {}
    for keyword in node.keywords:
        if keyword.arg is None:
            raise DisallowedExpressionError("Keyword unpacking is not allowed")
        kwargs[keyword.arg] = _evaluate_sympy_ast(keyword.value, namespace)
    if any(_is_function_value(value) for value in [*args, *kwargs.values()]):
        raise DisallowedExpressionError("A function is passed as a value")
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


def _evaluate_sympy_attribute_node(node: ast.Attribute, namespace: dict):
    """An allowed name of the ``sympy`` module, and no other attribute."""
    if not _is_safe_sympy_attribute(node):
        raise DisallowedExpressionError(f"Unsupported attribute: {node.attr}")
    return vars(_evaluate_name_node(node.value, namespace))[node.attr]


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
        return _evaluate_sympy_attribute_node(node, namespace)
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


def raise_if_out_of_memory(error: Exception) -> None:
    """Raise the ``MemoryError`` that *error* is, wraps or was raised while
    handling: running out of memory decides nothing, so it is not an answer
    that does not match."""
    seen, chain = set(), [error]
    while chain:
        link = chain.pop()
        if link is None or id(link) in seen:
            continue
        if isinstance(link, MemoryError):
            raise link
        seen.add(id(link))
        chain += [link.__cause__, link.__context__]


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
    except Exception as exc:
        raise_if_out_of_memory(exc)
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
# The allowed names of the sympy module that are values, not functions.
_SYMPY_CONSTANTS = {'pi', 'E', 'oo', 'zoo', 'nan'}


def _is_bool_constant(node: ast.AST) -> bool:
    """True for a literal ``True`` or ``False``."""
    return isinstance(node, ast.Constant) and isinstance(node.value, bool)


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
        # A safe-string constructor takes assumptions (real=True) and nothing
        # else by keyword: symbols(cls=f) calls f on each name (GHSA-f779).
        if node.func.attr in _SYMPY_SAFE_STRING_FUNCS:
            return all(_is_bool_constant(keyword.value) for keyword in node.keywords)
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
    """Return the id()s of string literals that are DIRECT positional
    arguments of a safe-string sympy call (Symbol/symbols/Rational/Integer).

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
            allowed.update(id(argument) for argument in node.args if _is_string_constant(argument))
    return allowed


def _function_used_as_value(tree: ast.AST) -> bool:
    """True if a function is passed, not called: a function given as an
    argument can be called on a string a safe-string constructor accepted
    (``symbols("...", cls=sympy.simplify)``, GHSA-f779). ``sympy`` may only
    be read from, and ``abs``, ``int`` and the sympy functions only called;
    the constants (``sympy.pi``) are values."""
    callees, read_from = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callees.add(id(node.func))
        elif isinstance(node, ast.Attribute):
            read_from.add(id(node.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr not in _SYMPY_CONSTANTS and id(node) not in callees:
            return True
        if isinstance(node, ast.Name):
            if node.id == 'sympy' and id(node) not in read_from:
                return True
            if node.id in _SAFE_SYMPY_BUILTINS and id(node) not in callees:
                return True
    return False


def _is_safe_sympy_ast(tree: ast.AST) -> bool:
    """Validate that an AST tree only contains allowed SymPy operations.

    A string literal is allowed ONLY as the direct positional argument of a
    safe-string constructor; any other string node (nested in a container,
    passed to a sympify-backed function, a keyword value, or standing alone)
    is rejected. This is the authoritative string gate — _has_string_arg
    stays as defense in depth. A function may only be called, never passed
    as a value.
    """
    allowed_strings = _collect_allowed_string_nodes(tree)
    for node in ast.walk(tree):
        if _is_string_constant(node) and id(node) not in allowed_strings:
            return False
        if not _is_safe_sympy_node(node):
            return False
    return not _function_used_as_value(tree)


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
        raise InvalidExpressionSyntaxError(exc.msg) from exc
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
        raise InvalidExpressionSyntaxError(exc.msg) from exc
    if not _is_safe_z3_ast(tree):
        raise DisallowedExpressionError
    # Layered defense: AST allow-list first, then CodeGuard, then restricted builtins.
    _verify_expr_with_code_guard(stripped)
    
    # Layered defense: AST allow-list first, then optional CodeGuard, then restricted namespace.
    restricted_ns = {k: v for k, v in z3_namespace.items() if k != "__builtins__"}
    
    return _evaluate_validated_ast(tree, restricted_ns)


def check_math_expression(answer: str, expression: str) -> Dict[str, Any]:
    """The value of a model's SymPy *expression* and whether its *answer*
    agrees with it, or the ``error`` that stopped the evaluation. Both are the
    model's, so agreement verifies nothing (GHSA-r9hc)."""
    try:
        result = _safe_eval_sympy_expr(expression, {"sympy": sympy, "x": sympy.Symbol("x")})
        return {"value": _format_sympy_result(result), "consistent": bool(_math_answers_match(answer, result))}
    except UnsafeExpressionError as exc:
        return {"error": exc.reason or "the expression is not allowed"}
    except Exception as exc:
        raise_if_out_of_memory(exc)
        return {"error": f"SymPy raised {type(exc).__name__}"}
