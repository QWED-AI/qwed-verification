"""
Logic Verification Engine with DSL Support.

This module provides a new logic verifier that uses the QWED-DSL
for secure, validated constraint parsing.
"""

import ast
import logging
import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Dict, List, Any, Optional
from dataclasses import dataclass

from z3 import And, BoolVal, Not, Solver, is_bool, is_expr, sat, unsat

from qwed_new.core.dsl import parse_and_validate, compile_to_z3
from qwed_new.core.translation_record import Translation, audit_record, translation_of
from qwed_new.core.failure_cause import NO_PROVIDER, TRANSLATION_FAILED, cause_of, message_of
from qwed_new.providers.base import ProviderConfigError

from .diagnostics import DiagnosticResult
from .verification_context import VerificationContextDocument

if TYPE_CHECKING:
    # Imported where a translation runs (#665): the translator loads the
    # settings and every provider module, and proving a claim needs neither.
    from qwed_new.core.translator import TranslationLayer

logger = logging.getLogger(__name__)


class UnsupportedGoalError(ValueError):
    """A logic translation whose goal the DSL step does not support.
    ``message`` names that goal and nothing else, so it may reach the
    caller (#519); any other error's text does not."""

    def __init__(self, goal: str):
        self.message = f"Unsupported logic goal: {goal}"
        super().__init__(self.message)


@dataclass
class DSLVerificationResult:
    """Result of DSL-based logic verification."""
    # "SAT", "UNSAT", "UNKNOWN", "ERROR", "BLOCKED"; and from prove_from_dsl
    # "VALID", "INVALID" (model is the counterexample) and "VACUOUS" (#631).
    status: str
    model: Optional[Dict[str, str]] = None
    dsl_code: Optional[str] = None
    parsed_ast: Optional[Any] = None
    error: Optional[str] = None
    rejection_reason: Optional[str] = None  # Human-readable explanation for UNSAT
    provider_used: Optional[str] = None
    constraint_id: Optional[str] = None  # Names the rule that blocked the result, where one does
    declarations: Optional[Dict[str, str]] = None  # Declared variable -> the sort Z3 decided it as
    translation_model: Optional[str] = None  # The model the provider asked runs, from its configuration (#585)
    raw_llm_output: Optional[str] = None  # The model's translation, as the audit record (#578)


# Text that ends an operand ("x", "3", ")" or "]"), unless that text is itself
# a connective keyword: in "not And(...)" the And is still a call.
_OPERAND_END = re.compile(r"[\w)\]]$")
_KEYWORD_END = re.compile(r"\b(?:and|or|not)$", re.IGNORECASE)


def _normalize_keyword(match: re.Match) -> str:
    """Lowercase a connective to the Python operator, or capitalize it to the
    And / Or call when it is in call position.

    A keyword followed by "(" is a call only when nothing before it is an
    operand: "And(a, b)" and "not Or(a, b)" are calls, but in "(a) AND (b)"
    and "a or (b)" the keyword joins two operands and stays an operator.
    """
    word = match.group(1).lower()
    before = match.string[: match.start()].rstrip()
    after_operand = bool(_OPERAND_END.search(before)) and not _KEYWORD_END.search(before)
    if match.group(2) and word in ("and", "or") and not after_operand:
        return word.capitalize()
    return word


class DSLLogicVerifier:
    """
    Logic Verifier using QWED-DSL.
    
    This replaces unsafe eval() with a secure, whitelist-based parser.
    
    Flow:
    1. Parse DSL code → AST
    2. Validate against whitelist
    3. Compile to Z3
    4. Solve and return result
    """
    
    # Operator names the natural-language bridge emits. They must be the DSL
    # parser's whitelist names (QWEDLogicDSL().operators): a name the parser
    # does not know comes back BLOCKED, so a drift here silently rejects valid
    # constraints. tests/test_dsl_bridge_operator_names.py pins the two together.
    # Python's / is not here: it is true division, but DSL DIV divides Int
    # terms as integers (#537), so x / 2 == 1 would hold for x = 3 (#631).
    _BINOP_DSL = {
        ast.Add: "PLUS",
        ast.Sub: "MINUS",
        ast.Mult: "MULT",
        ast.Mod: "MOD",
        ast.Pow: "POW",
    }
    _COMPARE_DSL = {
        ast.Eq: "EQ",
        ast.NotEq: "NEQ",
        ast.Gt: "GT",
        ast.Lt: "LT",
        ast.GtE: "GTE",
        ast.LtE: "LTE",
    }
    # AND/OR from boolean ops, chained comparisons and And()/Or(); NOT from
    # `not` and Not(); MINUS from unary minus, emitted as (MINUS 0 x).
    _STRUCTURAL_DSL = frozenset({"AND", "OR", "NOT", "MINUS"})
    BRIDGE_OPERATORS = frozenset(_BINOP_DSL.values()) | frozenset(_COMPARE_DSL.values()) | _STRUCTURAL_DSL

    def __init__(self, timeout_ms: int = 5000):
        self.timeout_ms = timeout_ms
    
    def verify_from_dsl(
        self, 
        dsl_code: str,
        variables: Optional[List[Dict[str, str]]] = None
    ) -> DSLVerificationResult:
        """
        Verify logic from QWED-DSL code.
        
        Args:
            dsl_code: The QWED-DSL S-expression string
            variables: Optional list of variable declarations [{"name": "x", "type": "Int"}, ...]
            
        Returns:
            DSLVerificationResult with status and model
        """
        checked = self._compile_checked(dsl_code, variables)
        if isinstance(checked, DSLVerificationResult):
            return checked
        ast, compile_result = checked

        if compile_result.compiled is None:
            # Declarations alone state no constraint. Every assignment
            # satisfies an empty set, so SAT would verify nothing (#579).
            return DSLVerificationResult(
                status="BLOCKED",
                error="Nothing to verify: the program declares variables but states no constraint",
                dsl_code=dsl_code,
                parsed_ast=ast,
                constraint_id="dsl_logic_verifier.no_constraint",
            )

        # The sort Z3 gave each declared variable. The DSL text alone does not
        # carry it (an undeclared name is an Int), so the decided statement is
        # the DSL together with these.
        declarations = {
            name: str(var.sort())
            for name, var in sorted((compile_result.variables or {}).items())
        }

        # 4. Solve with Z3
        try:
            solver = Solver()
            solver.set("timeout", self.timeout_ms)
            solver.add(compile_result.compiled)

            # Check satisfiability
            result = solver.check()

            if result == sat:
                model = solver.model()
                solution = {d.name(): str(model[d]) for d in model.decls()}
                return DSLVerificationResult(
                    status="SAT",
                    model=solution,
                    dsl_code=dsl_code,
                    parsed_ast=ast,
                    declarations=declarations,
                )
            elif result == unsat:
                # Generate human-readable rejection reason
                rejection_reason = self._explain_unsat(dsl_code, ast)
                return DSLVerificationResult(
                    status="UNSAT",
                    dsl_code=dsl_code,
                    parsed_ast=ast,
                    rejection_reason=rejection_reason,
                    declarations=declarations,
                )
            else:
                return DSLVerificationResult(
                    status="UNKNOWN",
                    error="Solver returned unknown (possibly timeout)",
                    dsl_code=dsl_code,
                    parsed_ast=ast,
                    declarations=declarations,
                )
        
        except Exception as e:
            return DSLVerificationResult(
                status="ERROR",
                error=f"Z3 solver error: {str(e)}",
                dsl_code=dsl_code,
                parsed_ast=ast
            )
    
    def _compile_checked(self, dsl_code: str, variables: Optional[List[Dict[str, str]]]):
        """Parse, validate and compile ``dsl_code``: ``(ast, compile_result)``,
        or the DSLVerificationResult that stops it."""
        # 1. Parse and Validate
        parse_result = parse_and_validate(dsl_code)

        if parse_result['status'] == 'BLOCKED':
            return DSLVerificationResult(
                status="BLOCKED",
                error=parse_result.get('error'),
                dsl_code=dsl_code
            )

        if parse_result['status'] == 'PARSE_ERROR':
            return DSLVerificationResult(
                status="ERROR",
                error=f"Parse error: {parse_result.get('error')}",
                dsl_code=dsl_code
            )

        if parse_result['status'] != 'SUCCESS':
            return DSLVerificationResult(
                status="ERROR",
                error=parse_result.get('error', 'Unknown error'),
                dsl_code=dsl_code
            )

        # 2. Convert variables list to dict format for compiler
        var_declarations = {}
        if variables:
            for var in variables:
                if isinstance(var, dict) and 'name' in var:
                    var_declarations[var['name']] = {'type': var.get('type', 'Int')}

        # 3. Compile to Z3
        ast = parse_result['ast']
        compile_result = compile_to_z3(ast, var_declarations)

        if not compile_result.success:
            return DSLVerificationResult(
                status="ERROR",
                error=compile_result.error,
                dsl_code=dsl_code,
                parsed_ast=ast
            )

        return ast, compile_result

    def _refute(
        self,
        premises_dsl: str,
        claim_dsl: str,
        variables: Optional[List[Dict[str, str]]],
        refutation: str,
    ) -> DSLVerificationResult:
        """Whether the premises can hold while the claim is not definitely true.

        The compiler gives each formula as the condition under which it is
        true with every term in it defined. Compiled as one formula,
        ``(AND premises (NOT claim))`` would read ``(NOT claim)`` as "the claim
        is definitely false", and a claim about an undefined term such as
        ``(POW 0 -1)`` would have no refutation and be VALID. So the premises
        and the claim are compiled apart, and the claim is negated after.
        """
        compiled = self._compile_parts(premises_dsl, claim_dsl, variables, refutation)
        if isinstance(compiled, DSLVerificationResult):
            return compiled
        parts, declarations = compiled
        *premises, claim = parts
        try:
            formula = And(*premises, Not(claim)) if premises else Not(claim)
            solver = Solver()
            solver.set("timeout", self.timeout_ms)
            solver.add(formula)
            result = solver.check()
        except Exception as error:
            logger.warning("Z3 failed on a refutation (%s)", type(error).__name__, exc_info=True)
            return DSLVerificationResult(
                status="ERROR", error=f"Z3 solver error ({type(error).__name__})", dsl_code=refutation
            )
        if result == sat:
            model = solver.model()
            solution = {d.name(): str(model[d]) for d in model.decls()}
            return DSLVerificationResult(
                status="SAT", model=solution, dsl_code=refutation, declarations=declarations
            )
        if result == unsat:
            return DSLVerificationResult(status="UNSAT", dsl_code=refutation, declarations=declarations)
        return DSLVerificationResult(
            status="UNKNOWN",
            error="Solver returned unknown (possibly timeout)",
            dsl_code=refutation,
            declarations=declarations,
        )

    def _compile_parts(
        self,
        premises_dsl: str,
        claim_dsl: str,
        variables: Optional[List[Dict[str, str]]],
        refutation: str,
    ):
        """The premises and the claim compiled apart, each a Boolean formula,
        and the sort of every variable in them: ``(parts, declarations)``, or
        the DSLVerificationResult that stops the proof. A variable must have
        one sort in both, or the two formulas would speak of different
        variables under one name."""
        parts = []
        declarations: Dict[str, str] = {}
        for text in ([premises_dsl] if premises_dsl else []) + [claim_dsl]:
            compiled = self._compile_part(text, variables, refutation)
            if isinstance(compiled, DSLVerificationResult):
                return compiled
            part, sorts = compiled
            clash = sorted(name for name, sort in sorts.items() if declarations.get(name, sort) != sort)
            if clash:
                return DSLVerificationResult(
                    status="ERROR",
                    error=f"Z3 compilation error: {', '.join(clash)} has one sort in the premises and another in the claim",
                    dsl_code=refutation,
                )
            parts.append(part)
            declarations.update(sorts)
        return parts, dict(sorted(declarations.items()))

    def _compile_part(self, text: str, variables: Optional[List[Dict[str, str]]], refutation: str):
        """One premise or claim program as a Boolean formula with the sorts of
        its variables, or the DSLVerificationResult that stops the proof."""
        checked = self._compile_checked(text, variables)
        if isinstance(checked, DSLVerificationResult):
            checked.dsl_code = refutation
            return checked
        ast, compile_result = checked
        if compile_result.compiled is None:
            return DSLVerificationResult(
                status="BLOCKED",
                error="Nothing to verify: the program declares variables but states no constraint",
                dsl_code=refutation,
                parsed_ast=ast,
                constraint_id="dsl_logic_verifier.no_constraint",
            )
        part = compile_result.compiled
        if isinstance(part, bool):
            part = BoolVal(part)
        if not (is_expr(part) and is_bool(part)):
            # (PLUS x 1) as a premise or a claim: not a statement that can hold.
            return DSLVerificationResult(
                status="ERROR",
                error="Z3 compilation error: the premises and the claim must each be a Boolean formula",
                dsl_code=refutation,
                parsed_ast=ast,
            )
        sorts = {name: str(var.sort()) for name, var in (compile_result.variables or {}).items()}
        return part, sorts

    def _explain_unsat(self, dsl_code: str, ast: Any) -> str:
        """
        Generate a human-readable explanation for why constraints are unsatisfiable.
        
        This analyzes the AST to identify conflicting constraints and generates
        a user-friendly message.
        
        Args:
            dsl_code: Original DSL code
            ast: Parsed AST
            
        Returns:
            Human-readable explanation string
        """
        # Extract constraint descriptions from AST
        constraints = self._extract_constraints_from_ast(ast)
        
        if len(constraints) == 0:
            return "The constraints are contradictory and cannot be satisfied."
        
        if len(constraints) == 1:
            return f"Rule violated: {constraints[0]}"
        
        # Try to identify specific conflicts
        conflict_msg = self._identify_conflicts(constraints)
        if conflict_msg:
            return conflict_msg
        
        # Default: List all constraints
        constraint_list = "\n  - ".join(constraints)
        return (
            f"No valid solution exists. The following constraints are in conflict:\n"
            f"  - {constraint_list}"
        )
    
    def _extract_constraints_from_ast(self, ast: Any) -> List[str]:
        """Extract human-readable constraint descriptions from AST."""
        constraints = []
        
        if ast is None:
            return constraints
        
        # Handle tuple format: (OPERATOR, operand1, operand2, ...)
        if isinstance(ast, tuple) and len(ast) >= 1:
            op = ast[0]
            
            # Comparison operators
            if op in ("GT", "LT", "GE", "LE", "GTE", "LTE", "EQ", "NE", "NEQ"):
                op_symbols = {
                    "GT": ">",
                    "LT": "<",
                    "GE": ">=",
                    "LE": "<=",
                    "GTE": ">=",
                    "LTE": "<=",
                    "EQ": "==",
                    "NE": "!=",
                    "NEQ": "!=",
                }
                if len(ast) >= 3:
                    left = self._format_operand(ast[1])
                    right = self._format_operand(ast[2])
                    constraints.append(f"{left} {op_symbols.get(op, op)} {right}")
            
            # Logical operators (recurse)
            elif op in ("AND", "OR", "NOT", "IMPLIES"):
                for operand in ast[1:]:
                    constraints.extend(self._extract_constraints_from_ast(operand))
            
            # Arithmetic (just describe)
            elif op in ("PLUS", "MINUS", "MUL", "MULT", "DIV", "MOD", "POW"):
                constraints.append("Arithmetic expression constraint")
        
        return constraints
    
    def _format_operand(self, operand: Any) -> str:
        """Format an operand for display."""
        if isinstance(operand, tuple):
            # Nested expression
            op = operand[0]
            if op in ("PLUS", "MINUS", "MUL", "MULT", "DIV", "MOD", "POW"):
                op_symbols = {
                    "PLUS": "+",
                    "MINUS": "-",
                    "MUL": "*",
                    "MULT": "*",
                    "DIV": "/",
                    "MOD": "%",
                    "POW": "**",
                }
                if len(operand) >= 3:
                    left = self._format_operand(operand[1])
                    right = self._format_operand(operand[2])
                    return f"({left} {op_symbols.get(op, op)} {right})"
            return str(operand)
        return str(operand)
    
    def _identify_conflicts(self, constraints: List[str]) -> Optional[str]:
        """Try to identify specific conflicts between constraints."""
        # Look for obvious contradictions like x > 5 AND x < 3
        for i, c1 in enumerate(constraints):
            for c2 in constraints[i+1:]:
                # Check if same variable has conflicting bounds
                if self._are_conflicting(c1, c2):
                    return (
                        f"Contradiction detected:\n"
                        f"  Rule 1: {c1}\n"
                        f"  Rule 2: {c2}\n"
                        f"These constraints cannot both be true."
                    )
        return None
    
    def _are_conflicting(self, c1: str, c2: str) -> bool:
        """Check if two constraints are obviously conflicting."""
        # Simple heuristic: same variable with > and < that overlap
        # E.g., "x > 5" and "x < 3"

        # Pattern: variable > number
        gt_pattern = r"(\w+)\s*>\s*([\d.]+)"
        lt_pattern = r"(\w+)\s*<\s*([\d.]+)"
        
        gt1 = re.search(gt_pattern, c1)
        lt1 = re.search(lt_pattern, c1)
        gt2 = re.search(gt_pattern, c2)
        lt2 = re.search(lt_pattern, c2)
        
        # Check x > a AND x < b where a >= b
        if gt1 and lt2:
            if gt1.group(1) == lt2.group(1):  # Same variable
                lower = float(gt1.group(2))
                upper = float(lt2.group(2))
                if lower >= upper:
                    return True
        
        if lt1 and gt2:
            if lt1.group(1) == gt2.group(1):  # Same variable
                upper = float(lt1.group(2))
                lower = float(gt2.group(2))
                if lower >= upper:
                    return True
        
        return False

    def _provider_label(self, provider: Any) -> str:
        """Normalize provider enum/string to a plain string label."""
        if provider is None:
            return "unknown"
        value = str(getattr(provider, "value", provider)).strip().lower()
        return value or "unknown"

    def _bool_literal(self, value: bool) -> str:
        """Convert Python booleans to DSL bool literals."""
        return "True" if value else "False"

    def _join_dsl(self, operator: str, parts: List[str]) -> str:
        """Join one or more DSL terms with a logical operator."""
        if len(parts) == 1:
            return parts[0]
        return f"({operator} {' '.join(parts)})"

    def _boolop_to_dsl(self, node: ast.BoolOp) -> str:
        """Convert boolean operations to DSL."""
        operator = "AND" if isinstance(node.op, ast.And) else "OR"
        parts = [self._ast_to_dsl(value) for value in node.values]
        return self._join_dsl(operator, parts)

    def _unary_to_dsl(self, node: ast.UnaryOp) -> str:
        """Convert unary operations to DSL."""
        if isinstance(node.op, ast.Not):
            return f"(NOT {self._ast_to_dsl(node.operand)})"
        if isinstance(node.op, ast.USub):
            if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, int):
                return str(-node.operand.value)
            if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, float):
                raise ValueError(
                    "Floating-point literals are not allowed in verification logic; use exact integer input."
                )
            return f"(MINUS 0 {self._ast_to_dsl(node.operand)})"
        raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")

    def _binop_to_dsl(self, node: ast.BinOp) -> str:
        """Convert arithmetic binary operations to DSL."""
        op = self._BINOP_DSL.get(type(node.op))
        if not op:
            raise ValueError(f"Unsupported arithmetic operator: {type(node.op).__name__}")
        # DSL MOD is Z3's Euclidean remainder (#537), which matches Python's %
        # only for a positive whole divisor: x % -2 == 1 would hold for
        # x = -7 (#631). Any other divisor fails closed.
        if isinstance(node.op, ast.Mod) and not self._positive_int_literal(node.right):
            raise ValueError("% is supported in a logic translation only with a positive whole-number divisor")
        return f"({op} {self._ast_to_dsl(node.left)} {self._ast_to_dsl(node.right)})"

    @staticmethod
    def _positive_int_literal(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Constant)
            and isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and node.value > 0
        )

    def _compare_to_dsl(self, node: ast.Compare) -> str:
        """Convert comparison expressions (including chains) to DSL."""
        if len(node.ops) != len(node.comparators):
            raise ValueError("Invalid comparison expression")

        comparisons: List[str] = []
        left = node.left
        for op_node, right in zip(node.ops, node.comparators, strict=False):
            op = self._COMPARE_DSL.get(type(op_node))
            if not op:
                raise ValueError(f"Unsupported comparison operator: {type(op_node).__name__}")
            comparisons.append(f"({op} {self._ast_to_dsl(left)} {self._ast_to_dsl(right)})")
            left = right
        return self._join_dsl("AND", comparisons)

    def _call_to_dsl(self, node: ast.Call) -> str:
        """Convert supported helper-call syntax to DSL."""
        if not isinstance(node.func, ast.Name):
            raise ValueError(f"Unsupported constraint node: {type(node).__name__}")

        func = node.func.id
        if node.keywords:
            # Only positional arguments are converted: a keyword argument
            # (And(a, **{"k": b})) would be dropped, deciding less than was
            # written (#631).
            raise ValueError(f"{func}(...) does not accept keyword arguments")
        if func in {"And", "Or"}:
            op = "AND" if func == "And" else "OR"
            args = [self._ast_to_dsl(arg) for arg in node.args]
            return self._join_dsl(op, args)
        if func == "Not":
            if len(node.args) != 1:
                raise ValueError("Not(...) requires one argument")
            return f"(NOT {self._ast_to_dsl(node.args[0])})"
        raise ValueError(f"Unsupported constraint node: {type(node).__name__}")

    def _constant_to_dsl(self, node: ast.Constant) -> str:
        """Convert constant literals to DSL-safe tokens."""
        value = node.value
        if isinstance(value, bool):
            return self._bool_literal(value)
        if isinstance(value, int):
            return str(value)
        if isinstance(value, float):
            raise ValueError(
                "Floating-point literals are not allowed in verification logic; use exact integer input."
            )
        if isinstance(value, str):
            # Reject string/categorical literals instead of mangling them into
            # bare tokens (GHSA-g25v, incomplete fix of GHSA-mfh5). The compiler's
            # quote-guard only fires on tokens that still carry quotes; a mangled
            # token auto-created a fresh Int variable, so distinct strings became
            # free integers and contradictory categorical constraints
            # (tier == 'gold' AND tier == 'silver') came back SAT/VERIFIED. There
            # is no Z3 string sort here, so fail closed (-> UNVERIFIABLE) like the
            # float case rather than invent an unsound encoding.
            raise ValueError(
                "String literals are not allowed in verification logic; the "
                "natural-language bridge cannot soundly model categorical string "
                "constants. Encode categories as explicit integers."
            )
        return str(value)

    def _name_to_dsl(self, node: ast.Name) -> str:
        """Convert identifier nodes to DSL variable names."""
        return node.id

    def _ast_to_dsl(self, node: ast.AST) -> str:
        """Convert Python AST node to QWED DSL."""
        handlers = (
            (ast.BoolOp, self._boolop_to_dsl),
            (ast.UnaryOp, self._unary_to_dsl),
            (ast.BinOp, self._binop_to_dsl),
            (ast.Compare, self._compare_to_dsl),
            (ast.Call, self._call_to_dsl),
            (ast.Name, self._name_to_dsl),
            (ast.Constant, self._constant_to_dsl),
        )
        for node_type, handler in handlers:
            if isinstance(node, node_type):
                return handler(node)
        raise ValueError(f"Unsupported constraint node: {type(node).__name__}")

    def _constraint_to_dsl(self, constraint: str, var_types: Optional[Dict[str, str]] = None) -> str:
        """Convert one Python-like logical constraint to DSL."""
        text = str(constraint or "").strip()
        if not text:
            raise ValueError("Empty constraint")

        var_types = var_types or {}

        def _required_literal(var_name: str, required: bool) -> str:
            var_type = str(var_types.get(var_name, "")).lower()
            if var_type == "bool":
                return self._bool_literal(required)
            return "1" if required else "0"

        def _replace_not_required(match: re.Match) -> str:
            var_name = match.group(1)
            return f"{var_name} == {_required_literal(var_name, required=False)}"

        def _replace_required(match: re.Match) -> str:
            var_name = match.group(1)
            return f"{var_name} == {_required_literal(var_name, required=True)}"

        # Normalize common natural-language boolean phrases.
        text = re.sub(
            r"\b([a-z_]\w*)\s+is\s+not\s+required\b",
            _replace_not_required,
            text,
            flags=re.IGNORECASE,
        )
        text = re.sub(
            r"\b([a-z_]\w*)\s+is\s+required\b",
            _replace_required,
            text,
            flags=re.IGNORECASE,
        )

        # Normalize keyword case from LLM outputs. AND / Or / not ... become the
        # Python operators, except in call position: "and(" is not valid
        # Python, so And(...) / OR(...) become the And / Or calls that
        # _call_to_dsl handles. "not (...)" is valid either way.
        text = re.sub(r"\b(and|or|not)\b(?=\s*(\()?)", _normalize_keyword, text, flags=re.IGNORECASE)

        # Replace accidental assignment-style "=" with comparison "==".
        text = re.sub(r"(?<![<>=!])=(?!=)", "==", text)

        parsed = ast.parse(text, mode="eval")
        return self._ast_to_dsl(parsed.body)

    def _logic_task_to_dsl(self, logic_task: Any) -> tuple[str, List[Dict[str, str]], Optional[str]]:
        """Convert LogicVerificationTask to DSL: the constraints (what the
        question takes as given, "" when there are none), the variable
        declarations, and the claim to prove from them, or None when the
        translation states no claim to prove (#631)."""
        goal = str(getattr(logic_task, "goal", "SATISFIABILITY")).strip().upper()
        if goal not in ("SATISFIABILITY", "VALIDITY"):
            raise UnsupportedGoalError(goal)

        constraints = [str(c).strip() for c in getattr(logic_task, "constraints", []) if str(c).strip()]
        claim = str(getattr(logic_task, "claim", None) or "").strip()
        if claim and goal == "SATISFIABILITY":
            # A claim beside a satisfiability goal is one more condition to
            # meet, as in "is there an x > 5": never proven or refuted for
            # every value (#631).
            constraints.append(claim)
            claim = ""
        if not constraints and not claim:
            return "", [], None

        variables_dict = getattr(logic_task, "variables", {}) or {}
        dsl_parts = [self._constraint_to_dsl(c, variables_dict) for c in constraints]
        dsl_code = dsl_parts[0] if len(dsl_parts) == 1 else f"(AND {' '.join(dsl_parts)})"
        if not dsl_parts:
            dsl_code = ""
        claim_dsl = self._constraint_to_dsl(claim, variables_dict) if claim else None
        variables = [{"name": str(name), "type": str(vtype)} for name, vtype in variables_dict.items()]
        return dsl_code, variables, claim_dsl

    def prove_from_dsl(
        self,
        premises_dsl: str,
        claim_dsl: str,
        variables: Optional[List[Dict[str, str]]] = None,
    ) -> DSLVerificationResult:
        """Decide whether *claim_dsl* follows from *premises_dsl* (#631).

        - ``VALID``: the premises can hold, and no assignment satisfies them
          with the claim not true.
        - ``INVALID``: one does; ``model`` is that counterexample.
        - ``VACUOUS``: the premises cannot hold together, so every claim
          follows from them and none is proven.

        A step the solver does not decide (UNKNOWN, ERROR, BLOCKED) comes back
        as ``verify_from_dsl`` returned it. ``dsl_code`` is always the
        statement decided: the claim, or ``(IMPLIES premises claim)``.

        With premises, ``(IMPLIES premises claim)`` names an entailment: the
        claim is definitely true wherever the premises are definitely true
        (#692). Where a premise has no value, as ``(EQ (POW x -1) 1)`` at
        x = 0, nothing is asked of the claim. Sent as one claim with no
        premises, the same text is read as one formula, and an IMPLIES whose
        premise has no value has none either, so it can be INVALID there.

        The refutation runs first: a counterexample meets the premises, so
        they can hold, and only a claim with none needs the premises checked.
        """
        statement = f"(IMPLIES {premises_dsl} {claim_dsl})" if premises_dsl else claim_dsl
        refutation = f"(AND {premises_dsl} (NOT {claim_dsl}))" if premises_dsl else f"(NOT {claim_dsl})"
        refuted = self._refute(premises_dsl, claim_dsl, variables, refutation)
        if refuted.status == "SAT":
            return DSLVerificationResult(
                status="INVALID", model=refuted.model, dsl_code=statement, declarations=refuted.declarations
            )
        if refuted.status != "UNSAT":
            refuted.dsl_code = statement
            return refuted
        if premises_dsl:
            premises = self.verify_from_dsl(premises_dsl, variables)
            if premises.status == "UNSAT":
                return DSLVerificationResult(
                    status="VACUOUS",
                    dsl_code=statement,
                    rejection_reason=premises.rejection_reason,
                    declarations=premises.declarations,
                    constraint_id="dsl_logic_verifier.vacuous_premises",
                )
            if premises.status != "SAT":
                premises.dsl_code = statement
                return premises
        return DSLVerificationResult(status="VALID", dsl_code=statement, declarations=refuted.declarations)
    
    def verify_from_natural_language(
        self,
        query: str,
        provider: Optional[str] = None
    ) -> DSLVerificationResult:
        """
        Full pipeline: Natural Language → DSL → Z3.
        
        Args:
            query: Natural language logic query
            provider: Which LLM provider to use. None, the default, uses the
                configured one (ACTIVE_PROVIDER).
            
        Returns:
            DSLVerificationResult
        """
        # Step 1 (provider translation) and step 2 (z3 solve) are separated so a
        # caller can run them on different threads: translation does blocking
        # provider I/O and can run concurrently, while the z3 solve must stay on
        # one thread (z3py's default context is not thread safe). See
        # control_plane.process_logic_query. This wrapper keeps the original
        # synchronous behaviour for direct callers.
        (
            dsl_code, variables, resolved_provider, error, claim_dsl, translation_model, translation,
        ) = self.translate_to_dsl(query, provider)
        if error is not None:
            error.translation_model = translation_model
            error.raw_llm_output = audit_record([translation])
            return error
        if claim_dsl is None:
            verification_result = self.verify_from_dsl(dsl_code, variables)
        else:
            verification_result = self.prove_from_dsl(dsl_code, claim_dsl, variables)
        verification_result.provider_used = resolved_provider
        verification_result.translation_model = translation_model
        verification_result.raw_llm_output = audit_record([translation])
        if not verification_result.dsl_code:
            verification_result.dsl_code = dsl_code
        return verification_result

    def translate_to_dsl(
        self,
        query: str,
        provider: Optional[str] = None,
        on_translation: Callable[[Translation], None] | None = None,
    ):
        """Provider translation step (no z3). Returns (dsl_code, variables,
        resolved_provider, error_result, claim_dsl, translation_model,
        translation); error_result is a DSLVerificationResult on failure and
        None on success, and claim_dsl is the claim to prove from dsl_code, or
        None when the translation states none (#631). translation_model is the
        model the provider asked runs, from its configuration, or None (#585),
        read on this thread, which auto-shift needs. translation is what the
        model returned, with that provider and model (#578), or None when the
        model returned nothing; a translation the DSL step refuses is kept
        too, since it decided the error. Safe to run in a
        worker thread concurrently — it performs no z3 work. A provider of None
        uses the configured one (ACTIVE_PROVIDER).

        on_translation, where given, receives the translation as soon as the
        model has answered, before the DSL step (#519): a caller whose
        deadline expires while this call runs can still tell an answer it
        never had from one the DSL step was still building, and keep it."""
        # None leaves the choice to the translator, which uses the configured
        # provider. The default was Azure OpenAI whatever was configured (#574).
        provider_label = None if provider is None else self._provider_label(provider)
        resolved_provider = provider_label
        # Here, not at the top of the module (#665): only a translation needs
        # the settings and the provider modules. A translator that cannot
        # load (a setting missing, a provider module that cannot be imported)
        # is a failed translation, returned like any other, not raised: no
        # model was asked anything. The cause is named here, not by cause_of,
        # which imports the translator itself.
        try:
            from qwed_new.core.translator import TranslationLayer

            translator = TranslationLayer()
        except Exception:
            # The log names what to fix; the caller reads only the cause.
            logger.warning("Logic translation stopped: the translator could not load", exc_info=True)
            return None, None, resolved_provider, DSLVerificationResult(
                status="ERROR",
                error="LLM translation failed",
                provider_used=resolved_provider,
                constraint_id=TRANSLATION_FAILED,
            ), None, None, None
        translation = None
        # Set once the model has answered: an error after that is the DSL
        # step refusing what it wrote, BLOCKED as before, not a translation
        # cause (#519).
        translated = False
        try:
            logic_result = translator.translate_logic(query, provider=provider_label)
            translated = True
            translation = translation_of(translator, "logic", logic_result, provider_label)
            if on_translation is not None:
                on_translation(translation)
            resolved_provider = self._provider_label(
                getattr(translator, "last_resolved_provider", None) or provider_label
            )
            dsl_code, variables, claim_dsl = self._logic_task_to_dsl(logic_result)
            if not dsl_code and claim_dsl is None:
                return None, None, resolved_provider, DSLVerificationResult(
                    status="ERROR",
                    error="No constraints generated from natural language query",
                    provider_used=resolved_provider,
                ), None, translator.translation_model(provider_label), translation
            return (
                dsl_code, variables, resolved_provider, None, claim_dsl,
                translator.translation_model(provider_label), translation,
            )
        except ProviderConfigError as e:
            # The setting to fix (no model, or an unknown ACTIVE_PROVIDER), not
            # a provider failure: it reaches the operator and the caller, as on
            # the math path. Its message carries nothing from a provider.
            logger.warning("Logic translation stopped: %s", e)
            resolved_provider = self._provider_label(
                getattr(translator, "last_resolved_provider", None) or resolved_provider
            )
            return None, None, resolved_provider, DSLVerificationResult(
                status="ERROR",
                error=str(e),
                provider_used=resolved_provider,
                constraint_id=NO_PROVIDER,  # #519: UNVERIFIABLE, as on every route
            ), None, translator.translation_model(provider_label), translation
        except ValueError as e:
            return self._translation_error(e, translated, translator, provider_label, resolved_provider, translation)
        except Exception as e:
            logger.debug(
                "Translation failed with unexpected error (last_resolved_provider=%s, resolved_provider=%s)",
                getattr(translator, "last_resolved_provider", None),
                resolved_provider,
                exc_info=True,
            )
            return self._translation_error(e, translated, translator, provider_label, resolved_provider, translation)

    def _translation_error(
        self,
        exc: Exception,
        translated: bool,
        translator: "TranslationLayer",
        provider_label: str | None,
        resolved_provider: str | None,
        translation: Any,
    ) -> tuple:
        """``translate_to_dsl``'s result for an error other than a missing
        provider. From the provider call, a refused text (the input or the
        model's output) or a failed translation is named, whatever wraps it
        (#519); the DSL step refusing what the model wrote stays BLOCKED,
        with no cause. A refusal reads its cause's own message, never the
        screen's reason, which names the pattern it matched; any other error
        reads "LLM translation failed", or names the unsupported goal, which
        is all an UnsupportedGoalError carries."""
        resolved_provider = self._provider_label(
            getattr(translator, "last_resolved_provider", None) or resolved_provider
        )
        cause = None if translated else cause_of(exc)
        if cause not in (None, TRANSLATION_FAILED):
            error = message_of(exc, cause)
        elif isinstance(exc, UnsupportedGoalError):
            error = exc.message
        else:
            error = "LLM translation failed"
        return None, None, resolved_provider, DSLVerificationResult(
            status="ERROR",
            error=error,
            provider_used=resolved_provider,
            constraint_id=cause,
        ), None, translator.translation_model(provider_label), translation

    def to_verification_context(self, result: "DiagnosticResult", query: str, attestation_token: Optional[str] = None) -> "VerificationContextDocument":
        """Map a DiagnosticResult to a Verification Context v1.0 document."""
        from .verification_context_bridge import verification_context_from_diagnostic_result
        return verification_context_from_diagnostic_result(
            result,
            formal_statement=query,
            attestation_token=attestation_token,
            verifier="DSLLogicVerifier",
        )



# Singleton for convenience
_dsl_verifier = None

def get_dsl_verifier() -> DSLLogicVerifier:
    """Get the singleton DSL verifier instance."""
    global _dsl_verifier
    if _dsl_verifier is None:
        _dsl_verifier = DSLLogicVerifier()
    return _dsl_verifier


def verify_logic_dsl(dsl_code: str, variables: Optional[List[Dict]] = None) -> DSLVerificationResult:
    """Convenience function to verify logic from DSL code."""
    return get_dsl_verifier().verify_from_dsl(dsl_code, variables)


# --- DEMO ---
if __name__ == "__main__":
    verifier = DSLLogicVerifier()
    
    print("=" * 60)
    print("QWED DSL Logic Verifier Demo")
    print("=" * 60)
    
    # Test 1: Valid constraint - SAT
    print("\nTest 1: x > 5 AND y < 10 (should be SAT)")
    result = verifier.verify_from_dsl(
        "(AND (GT x 5) (LT y 10))",
        [{"name": "x", "type": "Int"}, {"name": "y", "type": "Int"}]
    )
    print(f"Status: {result.status}")
    print(f"Model: {result.model}")
    
    # Test 2: Unsatisfiable
    print("\nTest 2: x > 10 AND x < 5 (should be UNSAT)")
    result = verifier.verify_from_dsl(
        "(AND (GT x 10) (LT x 5))",
        [{"name": "x", "type": "Int"}]
    )
    print(f"Status: {result.status}")
    
    # Test 3: Security block
    print("\nTest 3: Attempt IMPORT (should be BLOCKED)")
    result = verifier.verify_from_dsl("(IMPORT os)")
    print(f"Status: {result.status}")
    print(f"Error: {result.error}")
    
    # Test 4: Enterprise rule
    print("\nTest 4: If amount > 10000 then requires_approval = True")
    result = verifier.verify_from_dsl(
        "(IMPLIES (GT amount 10000) (EQ requires_approval True))",
        [{"name": "amount", "type": "Int"}, {"name": "requires_approval", "type": "Bool"}]
    )
    print(f"Status: {result.status}")
    print(f"Model: {result.model}")
    
    print("\n" + "=" * 60)
    print("Demo complete!")


