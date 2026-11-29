"""
QWED DSL Compiler.

Compiles validated AST from the parser into Z3 constraints or SymPy expressions.
"""

from typing import Dict, Any, Optional
from dataclasses import dataclass
from fractions import Fraction

# Z3 imports (lazy to avoid import errors if Z3 not installed)
try:
    from z3 import (
        Int, Bool, Real, And, Or, Not, Implies, Xor,
        BoolVal, ForAll, Exists, is_bool,
    )
    from qwed_new.core import z3_exact
    from qwed_new.core.z3_definedness import definitely_true
    Z3_AVAILABLE = True
except ImportError:
    Z3_AVAILABLE = False

# SymPy imports (lazy)
try:
    import sympy
    SYMPY_AVAILABLE = True
except ImportError:
    SYMPY_AVAILABLE = False


# Cost bounds for statically-known integer exponentiation. z3/Python compute
# ``int ** int`` in full before the solver runs, so an unbounded POW in the DSL
# (e.g. (EQ x (POW 9 (POW 9 9)))) expands a huge integer on the request thread.
_MAX_POW_EXPONENT = 10_000
_MAX_POW_EXPANSION_DIGITS = 100_000
# A fractional power of a number makes SymPy look for an exact root of the
# base, when it is built and again when it is compared: bounded by the base's
# digits and the root's degree (a 1,000-digit base or a 20-digit degree takes
# well under a second; a 4,000-digit base or a 300-digit degree does not end).
_MAX_ROOT_BASE_DIGITS = 1_000
_MAX_ROOT_DEGREE_DIGITS = 20


def _check_pow_cost(base: Any, exponent: Any) -> None:
    """Reject a statically-known integer power beyond the expansion bounds."""
    if not isinstance(exponent, int) or isinstance(exponent, bool):
        return
    if abs(exponent) > _MAX_POW_EXPONENT:
        raise ValueError(
            f"POW exponent exceeds the maximum magnitude of {_MAX_POW_EXPONENT}"
        )
    if isinstance(base, int) and not isinstance(base, bool) and base != 0:
        if len(str(abs(base))) * abs(exponent) > _MAX_POW_EXPANSION_DIGITS:
            raise ValueError("POW demands unbounded exact-integer expansion")


def _digits(number: int) -> int:
    """The decimal digits of ``number``, found from its bits and one or two
    comparisons, as str() refuses an integer of more than 4,300 digits."""
    magnitude = abs(number)
    digits = magnitude.bit_length() * 30103 // 100000 + 1
    while digits > 1 and magnitude < 10 ** (digits - 1):
        digits -= 1
    return digits


def _exact_size(value: Any) -> int:
    """Digits of the exact numbers a numeric SymPy value is built from: a
    Rational's own, or those of every Rational inside an algebraic number such
    as 2**4999 * sqrt(2). An integer power expands about that many digits for
    each unit of the exponent."""
    rationals = [value] if isinstance(value, sympy.Rational) else value.atoms(sympy.Rational)
    return sum(_digits(r.p) + _digits(r.q) for r in rationals)


def _check_exact_pow_cost(base: Any, exponent: Any) -> None:
    """Reject an exact power of two SymPy numbers beyond the same bounds.

    SymPy expands such a power in full. A decimal is an exact Rational since
    #636, not a Float of fixed precision, so (POW 0.5 10000000000) would build
    a denominator of three billion digits; an integer base had no bound here
    at all. SymPy expands the whole part of the exponent, so that is what is
    bounded, and (POW 2 0.99999) stays an exact power; a fractional part asks
    for an exact root, bounded by the base's digits and the root's degree.
    An algebraic base, such as the sqrt(2) of (POW (POW 2.0 0.5) 9999), is
    bounded by the digits of the numbers it is built from, since SymPy
    distributes the power over them; so is the numeric part of a product
    with a symbol, such as the 1/2 of x/2. A symbol's own power stays
    symbolic and is not bounded.
    """
    if not isinstance(exponent, sympy.Rational):
        return
    if not getattr(base, "is_number", False):
        # SymPy distributes a power over a product and evaluates its numeric
        # factors, so (x/2)**10000000000 builds 2**10000000000: bound the
        # numeric part of the base; a symbol alone stays symbolic.
        numeric = [factor for factor in sympy.Mul.make_args(base) if getattr(factor, "is_number", False)]
        if not numeric:
            return
        base = sympy.Mul(*numeric)
    if isinstance(base, sympy.Pow) and isinstance(base.base, sympy.Rational) and base.base > 0             and isinstance(base.exp, sympy.Rational):
        # SymPy combines (b**e1)**e2 into b**(e1*e2) for a positive b, so
        # (POW (POW 2 0.0001) 20000) is 2**2: bound the combined power.
        base, exponent = base.base, base.exp * exponent
    if base in (0, 1, -1):
        return
    whole = abs(exponent.p) // exponent.q
    if whole > _MAX_POW_EXPONENT:
        raise ValueError(
            f"POW exponent exceeds the maximum magnitude of {_MAX_POW_EXPONENT}"
        )
    digits = _exact_size(base)
    if digits * whole > _MAX_POW_EXPANSION_DIGITS:
        raise ValueError("POW demands unbounded exact expansion")
    if exponent.q != 1 and (digits > _MAX_ROOT_BASE_DIGITS or _digits(exponent.q) > _MAX_ROOT_DEGREE_DIGITS):
        raise ValueError("POW asks for an exact root of a number too large to compute")


def _is_quoted_literal(token: str) -> bool:
    """True if a token is a quoted string literal (parser keeps the quotes)."""
    return len(token) >= 2 and token[0] in ("'", '"') and token[-1] == token[0]


def _is_declaration(node: Any) -> bool:
    """True for a ``(VAR name sort)`` statement."""
    return isinstance(node, list) and len(node) > 0 and isinstance(node[0], str) and node[0].upper() == 'VAR'


def _as_bool(value: Any, role: str) -> Any:
    """``value`` as a Z3 Bool, or ValueError when it is not Boolean.

    ``IFF`` is a biconditional, not equality: ``(IFF x y)`` on two Int
    variables must fail rather than silently compile to ``x == y``.
    """
    if isinstance(value, bool):
        return BoolVal(value)
    if is_bool(value):
        return value
    raise ValueError(f"{role} must be Boolean, got: {value}")


def _is_boolean(value: Any) -> bool:
    """True for a Python bool or a Z3 Boolean expression."""
    return isinstance(value, bool) or is_bool(value)


def _check_comparison_sorts(operator: str, left: Any, right: Any) -> tuple:
    """Reject comparisons that mix Boolean and non-Boolean operands.

    Python ``True``/``False`` are ints, and an undeclared name is auto-created
    as an Int, so ``(EQ flag True)`` used to compile to ``flag == 1`` and come
    back SAT with ``flag = 1``. z3 likewise coerces an Int compared with a Bool
    variable to ``x == If(b, 1, 0)``. Neither means what the constraint says,
    so fail closed instead of guessing the intended sort. Booleans have no
    ordering, so GT/LT/GTE/LTE reject any Boolean operand.

    Returns the operands, with Python bools lifted to Z3 for EQ/NEQ.
    """
    left_bool, right_bool = _is_boolean(left), _is_boolean(right)
    if operator in ('EQ', 'NEQ'):
        if left_bool and right_bool:
            return _as_bool(left, operator), _as_bool(right, operator)
        if left_bool or right_bool:
            literal = isinstance(left, bool) or isinstance(right, bool)
            kind = "a Boolean literal" if literal else "a Boolean value"
            raise ValueError(
                f"{operator} compares {kind} with a non-Boolean value: "
                f"{left} vs {right}. Declare Boolean variables with (VAR name Bool)."
            )
    elif left_bool or right_bool:
        raise ValueError(
            f"{operator} compares a Boolean value, which has no ordering: {left} vs {right}"
        )
    return left, right


_ARITHMETIC_OPERATORS = ('PLUS', 'MINUS', 'MULT', 'DIV', 'POW', 'MOD')


def _check_arithmetic_sorts(operator: str, operands: list) -> None:
    """Reject Boolean operands in arithmetic.

    ``True + 0`` is 1 in Python and z3 turns ``b + 0`` into ``If(b, 1, 0) + 0``,
    so without this check ``(EQ x (PLUS True 0))`` compiled to ``x == 1`` and
    slipped past the comparison check as a plain numeric equality.
    """
    for operand in operands:
        if _is_boolean(operand):
            raise ValueError(
                f"{operator} applies arithmetic to a Boolean value: {operand}"
            )


@dataclass
class CompileResult:
    """Result of compiling DSL to Z3/SymPy."""
    success: bool
    compiled: Optional[Any] = None
    variables: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class Z3Compiler:
    """
    Compiles QWED-DSL AST to Z3 constraints.
    
    Example:
        ['AND', ['GT', 'x', 5], ['LT', 'y', 10]]
        → And(x > 5, y < 10)
    """
    
    def __init__(self):
        if not Z3_AVAILABLE:
            raise ImportError("Z3 is not installed. Run: pip install z3-solver")
    
    def compile(
        self,
        ast: Any,
        var_declarations: Optional[Dict[str, Dict[str, str]]] = None
    ) -> CompileResult:
        """Compile AST to the Z3 condition under which it is true with every
        term in it defined, so a claim about (DIV x 0) or (POW 0 -1) is never
        satisfied or proved (see z3_definedness)."""
        result = self._compile(ast, var_declarations)
        if result.success and result.compiled is not None:
            try:
                result.compiled = definitely_true(result.compiled)
            except ValueError as e:
                return CompileResult(success=False, error=f"Z3 compilation error: {e}")
            except Exception as e:
                # A formula nested so deeply that the rewrite runs out of
                # Python's recursion limit, for one: refused, never raised.
                return CompileResult(
                    success=False,
                    error=f"Z3 compilation error: the formula could not be rewritten ({type(e).__name__})",
                )
        return result

    def _compile(
        self,
        ast: Any,
        var_declarations: Optional[Dict[str, Dict[str, str]]] = None
    ) -> CompileResult:
        """
        Compile AST to Z3 constraint.
        
        Args:
            ast: The validated AST from parser
            var_declarations: Dict of {var_name: {"type": "Int"|"Bool"|"Real"}}
            
        Returns:
            CompileResult with Z3 constraint or error
        """
        try:
            # Create Z3 variables from declarations
            z3_vars: Dict[str, Any] = {}

            # A list of statements: (VAR name sort) declarations and constraints
            if isinstance(ast, list) and len(ast) > 0 and isinstance(ast[0], list):
                return self._compile_statements(ast, z3_vars)

            # Also use provided var_declarations
            for name, spec in (var_declarations or {}).items():
                z3_vars[name] = self._create_z3_var(name, spec.get('type', 'Int'))

            if _is_declaration(ast):
                # A program that only declares a variable states no constraint.
                self._declare(ast, z3_vars)
                return CompileResult(success=True, compiled=None, variables=z3_vars)

            # Compile the expression
            constraint = self._compile_expr(ast, z3_vars)

            return CompileResult(success=True, compiled=constraint, variables=z3_vars)

        except Exception as e:
            return CompileResult(success=False, error=f"Z3 compilation error: {str(e)}")

    def _compile_statements(self, statements: list, z3_vars: Dict[str, Any]) -> CompileResult:
        """Compile a program of several statements in order: each
        ``(VAR name sort)`` declares a variable, every other statement is a
        constraint, and the constraints are joined with And."""
        constraints = []
        for stmt in statements:
            if _is_declaration(stmt):
                self._declare(stmt, z3_vars)
            elif isinstance(stmt, list) and len(stmt) > 0:
                constraints.append(self._compile_expr(stmt, z3_vars))
        if not constraints:
            return CompileResult(success=True, compiled=None, variables=z3_vars)
        compiled = constraints[0] if len(constraints) == 1 else And(*constraints)
        return CompileResult(success=True, compiled=compiled, variables=z3_vars)

    def _declare(self, declaration: list, z3_vars: Dict[str, Any]) -> None:
        """Create the variable a ``(VAR name sort)`` statement declares."""
        var_name, var_type = declaration[1], declaration[2]
        z3_vars[var_name] = self._create_z3_var(var_name, var_type)

    def _create_z3_var(self, name: str, var_type: str) -> Any:
        """Create a Z3 variable of the specified type."""
        type_upper = var_type.upper() if isinstance(var_type, str) else 'INT'
        
        if type_upper == 'INT':
            return Int(name)
        elif type_upper == 'BOOL':
            return Bool(name)
        elif type_upper == 'REAL':
            return Real(name)
        else:
            # Default to Int
            return Int(name)
    
    def _compile_expr(self, node: Any, z3_vars: Dict[str, Any]) -> Any:
        """
        Recursively compile AST node to Z3 expression.
        """
        # Atoms
        if isinstance(node, bool):
            return node
        if isinstance(node, (int, float, Fraction)):
            # A decimal literal is the exact value written (0.1 is 1/10), not
            # its binary float, so Python never adds two of them (GHSA-w73j).
            # The parser reads it from its text as a Fraction (#636).
            return z3_exact.literal(node)
        if isinstance(node, str):
            # A quoted string literal is not a variable name. The parser keeps
            # the surrounding quotes on such tokens, so ``"red"`` arrives here as
            # the 4-char string '"red"'. Auto-creating an Int for it invented a
            # fresh variable and made contradictory string constraints look SAT
            # (e.g. (AND (EQ color "red") (EQ color "blue")) → SAT)
            # (GHSA-mfh5-3c8f-975p). String literals are not a supported Z3 sort.
            if _is_quoted_literal(node):
                raise ValueError(
                    f"String literals are not supported in logic constraints: {node}"
                )
            # Bare identifier: variable reference - create if not exists
            if node not in z3_vars:
                # Auto-create as Int (fallback)
                z3_vars[node] = Int(node)
            return z3_vars[node]
        
        # List expression: [OPERATOR, arg1, arg2, ...]
        if not isinstance(node, list) or len(node) == 0:
            return node
        
        operator = node[0].upper() if isinstance(node[0], str) else node[0]
        args = node[1:]

        # A quantifier's first argument names the variable it binds; it must
        # not be compiled as a free variable reference.
        if operator in ('FORALL', 'EXISTS'):
            return self._compile_quantifier(operator, args, z3_vars)
        if operator == 'VAR':
            # A declaration has no value. Inside an expression it compiled to
            # None (so (NEQ (VAR x Real) 0) was true) and gave x a sort only
            # from that point on (#692).
            raise ValueError(
                "(VAR name sort) declares a variable and has no value; declare it as its own "
                "statement or in the variable list, not inside an expression"
            )

        # Compile arguments recursively
        compiled_args = [self._compile_expr(arg, z3_vars) for arg in args]
        
        # Map operators to Z3
        if operator == 'AND':
            return And(*compiled_args)
        elif operator == 'OR':
            return Or(*compiled_args)
        elif operator == 'NOT':
            return Not(compiled_args[0])
        elif operator == 'IMPLIES':
            return Implies(compiled_args[0], compiled_args[1])
        elif operator == 'XOR':
            return Xor(compiled_args[0], compiled_args[1])
        elif operator == 'IFF':
            return _as_bool(compiled_args[0], 'IFF operand') == _as_bool(compiled_args[1], 'IFF operand')

        if operator in ('EQ', 'NEQ', 'GT', 'LT', 'GTE', 'LTE'):
            if len(compiled_args) != 2:
                raise ValueError(f"{operator} requires exactly 2 operands")
            compiled_args = list(_check_comparison_sorts(operator, *compiled_args))
        elif operator in _ARITHMETIC_OPERATORS:
            _check_arithmetic_sorts(operator, compiled_args)

        if operator == 'EQ':
            return compiled_args[0] == compiled_args[1]
        elif operator == 'NEQ':
            return compiled_args[0] != compiled_args[1]
        elif operator == 'GT':
            return compiled_args[0] > compiled_args[1]
        elif operator == 'LT':
            return compiled_args[0] < compiled_args[1]
        elif operator == 'GTE':
            return compiled_args[0] >= compiled_args[1]
        elif operator == 'LTE':
            return compiled_args[0] <= compiled_args[1]
        elif operator == 'PLUS':
            result = compiled_args[0]
            for arg in compiled_args[1:]:
                result = result + arg
            return result
        elif operator == 'MINUS':
            return compiled_args[0] - compiled_args[1]
        elif operator == 'MULT':
            result = compiled_args[0]
            for arg in compiled_args[1:]:
                result = result * arg
            return result
        elif operator == 'DIV':
            return z3_exact.integer_divide(compiled_args[0], compiled_args[1])
        elif operator == 'POW':
            _check_pow_cost(compiled_args[0], compiled_args[1])
            return z3_exact.power(compiled_args[0], compiled_args[1], int_context=True)
        elif operator == 'MOD':
            return z3_exact.modulo(compiled_args[0], compiled_args[1])
        else:
            raise ValueError(f"Unknown operator: {operator}")

    def _compile_quantifier(self, operator: str, args: list, z3_vars: Dict[str, Any]) -> Any:
        """Compile ``(FORALL x body)`` / ``(EXISTS x body)``.

        The bound variable takes the sort of a ``VAR`` declaration or a
        declared variable of the same name, and is Int otherwise (the same
        default as a free variable). Inside the body the name refers to the
        bound variable; outside it, a free variable of the same name is
        unaffected. The body must be Boolean.
        """
        name, body = args
        if not isinstance(name, str) or _is_quoted_literal(name):
            raise ValueError(f"{operator} must bind a variable name, got: {name}")
        bound = z3_vars[name] if name in z3_vars else Int(name)
        had_free, previous = name in z3_vars, z3_vars.get(name)
        z3_vars[name] = bound
        try:
            compiled_body = _as_bool(self._compile_expr(body, z3_vars), f"{operator} body")
        finally:
            if had_free:
                z3_vars[name] = previous
            else:
                del z3_vars[name]
        quantifier = ForAll if operator == 'FORALL' else Exists
        return quantifier([bound], compiled_body)


class SymPyCompiler:
    """
    Compiles QWED-DSL AST to SymPy expressions.
    
    Used for mathematical verification (Engine 1: Math).
    
    Example:
        ['MULT', 0.15, 200]
        → 0.15 * 200
    """
    
    def __init__(self):
        if not SYMPY_AVAILABLE:
            raise ImportError("SymPy is not installed. Run: pip install sympy")
    
    def compile(self, ast: Any) -> CompileResult:
        """
        Compile AST to SymPy expression.
        
        Args:
            ast: The validated AST from parser
            
        Returns:
            CompileResult with SymPy expression or error
        """
        try:
            sympy_vars: Dict[str, Any] = {}
            expr = self._compile_expr(ast, sympy_vars)
            return CompileResult(success=True, compiled=expr, variables=sympy_vars)
        except Exception as e:
            return CompileResult(success=False, error=f"SymPy compilation error: {str(e)}")
    
    def _compile_expr(self, node: Any, sympy_vars: Dict[str, Any]) -> Any:
        """
        Recursively compile AST node to SymPy expression.
        """
        # Atoms
        if isinstance(node, Fraction):
            # A decimal literal, exact as the parser read it (#636).
            return sympy.Rational(node.numerator, node.denominator)
        if isinstance(node, (int, float)):
            return sympy.Number(node)
        if isinstance(node, bool):
            return sympy.true if node else sympy.false
        if isinstance(node, str):
            # Variable - create SymPy symbol
            if node not in sympy_vars:
                sympy_vars[node] = sympy.Symbol(node)
            return sympy_vars[node]
        
        # List expression
        if not isinstance(node, list) or len(node) == 0:
            return node
        
        operator = node[0].upper() if isinstance(node[0], str) else node[0]
        args = node[1:]
        
        # Compile arguments
        compiled_args = [self._compile_expr(arg, sympy_vars) for arg in args]
        
        # Map operators to SymPy
        if operator == 'PLUS':
            result = compiled_args[0]
            for arg in compiled_args[1:]:
                result = result + arg
            return result
        elif operator == 'MINUS':
            return compiled_args[0] - compiled_args[1]
        elif operator == 'MULT':
            result = compiled_args[0]
            for arg in compiled_args[1:]:
                result = result * arg
            return result
        elif operator == 'DIV':
            return compiled_args[0] / compiled_args[1]
        elif operator == 'POW':
            _check_exact_pow_cost(compiled_args[0], compiled_args[1])
            return compiled_args[0] ** compiled_args[1]
        elif operator == 'MOD':
            return sympy.Mod(compiled_args[0], compiled_args[1])
        elif operator == 'EQ':
            return sympy.Eq(compiled_args[0], compiled_args[1])
        elif operator == 'NEQ':
            return sympy.Ne(compiled_args[0], compiled_args[1])
        elif operator == 'GT':
            return sympy.Gt(compiled_args[0], compiled_args[1])
        elif operator == 'LT':
            return sympy.Lt(compiled_args[0], compiled_args[1])
        elif operator == 'GTE':
            return sympy.Ge(compiled_args[0], compiled_args[1])
        elif operator == 'LTE':
            return sympy.Le(compiled_args[0], compiled_args[1])
        elif operator == 'AND':
            return sympy.And(*compiled_args)
        elif operator == 'OR':
            return sympy.Or(*compiled_args)
        elif operator == 'NOT':
            return sympy.Not(compiled_args[0])
        else:
            raise ValueError(f"Unsupported SymPy operator: {operator}")


# Convenience functions

def compile_to_z3(ast: Any, var_declarations: Optional[Dict] = None) -> CompileResult:
    """Compile DSL AST to Z3 constraint."""
    compiler = Z3Compiler()
    return compiler.compile(ast, var_declarations)


def compile_to_sympy(ast: Any) -> CompileResult:
    """Compile DSL AST to SymPy expression."""
    compiler = SymPyCompiler()
    return compiler.compile(ast)


# --- DEMO / TEST ---
if __name__ == "__main__":
    from parser import QWEDLogicDSL
    
    parser = QWEDLogicDSL()
    
    print("=" * 60)
    print("QWED-Logic DSL Compiler Demo")
    print("=" * 60)
    
    # Test 1: Logic constraint to Z3
    print("\nTest 1: Compile to Z3")
    test1 = "(AND (GT x 5) (LT y 10))"
    result = parser.run(test1)
    if result['status'] == 'SUCCESS':
        z3_result = compile_to_z3(result['ast'])
        print(f"Input: {test1}")
        print(f"Z3 Constraint: {z3_result.compiled}")
        print(f"Variables: {z3_result.variables}")
    
    # Test 2: Math expression to SymPy
    print("\nTest 2: Compile to SymPy")
    test2 = "(MULT 0.15 200)"
    result = parser.run(test2)
    if result['status'] == 'SUCCESS':
        sympy_result = compile_to_sympy(result['ast'])
        print(f"Input: {test2}")
        print(f"SymPy Expression: {sympy_result.compiled}")
        # Evaluate
        if sympy_result.success:
            evaluated = sympy.simplify(sympy_result.compiled)
            print(f"Evaluated: {evaluated}")
    
    # Test 3: Enterprise rule
    print("\nTest 3: Enterprise Rule (IMPLIES)")
    test3 = "(IMPLIES (GT amount 10000) (EQ requires_approval True))"
    result = parser.run(test3)
    if result['status'] == 'SUCCESS':
        z3_result = compile_to_z3(result['ast'])
        print(f"Input: {test3}")
        print(f"Z3 Constraint: {z3_result.compiled}")
    
    print("\n" + "=" * 60)
    print("Compiler tests complete!")
