"""
JSON Schema Verifier: Deterministic Schema Validation.

100% Deterministic - No probability/ML involved.

Features:
1. Type checking (string, number, boolean, array, object)
2. Constraint validation (minimum, maximum, pattern, enum, required)
3. Nested object validation
4. Array item validation
5. Inline math consistency checks for numeric fields (price, tax, total)
6. UCP-specific validation rules

Example:
    schema = {"type": "object", "properties": {"price": {"type": "number", "minimum": 0}}}
    data = {"price": 99.99}
    result = verifier.verify(data, schema)  # VERIFIED - deterministic!
"""

from typing import Any, ClassVar, Dict, Iterator, List, Optional, Set, Tuple, Union
from collections import deque
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from decimal import (
    Context, Decimal, DivisionByZero, Inexact, InvalidOperation, Overflow, ROUND_HALF_EVEN, localcontext,
)
import math
import re
import json

from qwed_new.core.diagnostics import DiagnosticResult
from qwed_new.core.currency_minor_units import MINOR_UNITS, _minor_unit_problem, minor_units
from qwed_new.core.json_schema_values import (
    _as_json_slow, _copy_if_plain, all_different, comparable, has_format,
    is_integer, is_multiple, is_number, is_one_of, json_equal,
)

from .verification_context import VerificationContextDocument

# enable_math_delegation as one verdict reads it (#785). It is an attribute
# a caller may change, also from another thread while a verdict is being
# reached; a verdict reads it once, here, so the checks and the evidence
# cannot say different things. Held with the verifier it was read from, so
# one verifier's reading is never another's. None outside a verdict.
_MATH_DELEGATION: ContextVar[Optional[Tuple[Any, bool]]] = ContextVar("qwed_schema_math_delegation", default=None)

# Work bounds for schema meta-validation, node validation, and proof evidence
# serialization (#834). A Python caller can build a DAG by reusing one
# container along many routes; JSON serialization and validation expand every
# route, so depth alone does not bound work. Exceeding a bound fails closed
# with BLOCKED instead of spending exponential time.
_MAX_WORK_NODES = 10_000
_MAX_VALIDATION_VISITS = 50_000
_MAX_EVIDENCE_NODES = 100_000
_MAX_ENUM_ISSUE_PREVIEW = 20

_VALIDATION_VISITS: ContextVar[Optional[List[int]]] = ContextVar(
    "qwed_schema_validation_visits", default=None
)
_SHAPE_VISITS: ContextVar[Optional[List[int]]] = ContextVar(
    "qwed_schema_shape_visits", default=None
)
_BOUNDED_SCHEMA: ContextVar[Any] = ContextVar(
    "qwed_schema_bounded_schema", default=None
)


class WorkLimitExceeded(ValueError):
    """A schema, instance, or validation walk exceeded the work bound."""


class _CyclicStructure(ValueError):
    """A container references an ancestor along the current path."""


def _container_iter(node: Any) -> Optional[Iterator[Any]]:
    """Return an iterator of child values for a JSON-like container, or None.

    Uses base-class descriptors so container subclasses cannot hijack iteration.
    """
    t = type(node)
    if t is dict:
        return iter(dict.values(node))
    if t is list:
        return list.__iter__(node)
    if t is tuple:
        return tuple.__iter__(node)
    if isinstance(node, dict):
        return iter(dict.values(node))
    if isinstance(node, list):
        return list.__iter__(node)
    if isinstance(node, tuple):
        return tuple.__iter__(node)
    if isinstance(node, set):
        return set.__iter__(node)
    if isinstance(node, frozenset):
        return frozenset.__iter__(node)
    return None


def _charge_validation_visit(amount: int = 1) -> None:
    """Charge *amount* units against the active verdict's validation work bound."""
    visits = _VALIDATION_VISITS.get()
    if visits is not None:
        visits[0] += amount
        if visits[0] > _MAX_VALIDATION_VISITS:
            raise WorkLimitExceeded(
                f"schema validation exceeds maximum of {_MAX_VALIDATION_VISITS} node visits"
            )


def _charge_shape_visit(amount: int = 1) -> None:
    """Charge *amount* units against the active schema-shape work bound."""
    visits = _SHAPE_VISITS.get()
    if visits is not None:
        visits[0] += amount
        if visits[0] > _MAX_WORK_NODES:
            raise WorkLimitExceeded(
                f"schema shape validation exceeds maximum of {_MAX_WORK_NODES} visits"
            )


def _check_node_budget(value: Any, limit: int) -> int:
    """Count nodes along every route through *value*, bounded by *limit*.

    Walks iteratively with O(depth) stack space (iterators on the stack, never
    materializing wide sibling lists), expanding shared containers once per
    route as JSON serialization and validation do. Checks ancestor cycles
    before charging the work budget so cyclic structures keep their cycle
    classification, and raises ``WorkLimitExceeded`` as soon as more than
    *limit* nodes are visited.
    """
    count = 1
    if count > limit:
        raise WorkLimitExceeded(
            f"structure exceeds maximum of {limit} expanded nodes"
        )
    root_iter = _container_iter(value)
    if root_iter is None:
        return count
    root_id = id(value)
    on_path: Set[int] = {root_id}
    stack: List[Tuple[int, Iterator[Any]]] = [(root_id, root_iter)]
    while stack:
        node_id, it = stack[-1]
        try:
            child = next(it)
        except StopIteration:
            stack.pop()
            on_path.discard(node_id)
            continue
        child_iter = _container_iter(child)
        if child_iter is not None:
            child_id = id(child)
            if child_id in on_path:
                raise _CyclicStructure("cyclic container reference")
            count += 1
            if count > limit:
                raise WorkLimitExceeded(
                    f"structure exceeds maximum of {limit} expanded nodes"
                )
            on_path.add(child_id)
            stack.append((child_id, child_iter))
        else:
            count += 1
            if count > limit:
                raise WorkLimitExceeded(
                    f"structure exceeds maximum of {limit} expanded nodes"
                )
    return count


def _as_json_bounded(value: Any, limit: int) -> Any:
    """Normalize *value* to plain JSON values while enforcing *limit* nodes.

    For plain acyclic JSON trees (the common path), ``_copy_if_plain`` proves
    both acyclicity and the node bound in a single pass with no extra walk.
    When any container is reused, or when non-plain types (sets, frozensets,
    tuples, subclasses) or wide containers are present, ``_check_node_budget``
    runs before any non-plain expansion so nested shared sets cannot blow up
    normalization.
    """
    plain = _copy_if_plain(value, max_nodes=limit)
    if plain is not None:
        copied, reused = plain
        if reused:
            _check_node_budget(copied, limit)
        return copied
    _check_node_budget(value, limit)
    return _as_json_slow(value)


def _format_enum_preview(enum_values: List[Any]) -> str:
    """Format an enum list for diagnostics without materializing huge strings."""
    if len(enum_values) <= _MAX_ENUM_ISSUE_PREVIEW:
        return str(enum_values)
    head = ", ".join(repr(v) for v in enum_values[:_MAX_ENUM_ISSUE_PREVIEW])
    return f"[{head}, ... ({len(enum_values)} values)]"


def _reads_its_options_once(method):
    """For SchemaVerifier.verify and verify_ucp_transaction: the verdict is
    reached under one reading of ``enable_math_delegation``. A verdict
    reached inside another (UCP's base check) keeps the outer reading."""

    @wraps(method)
    def verdict(self, *args, **kwargs):
        reading = _MATH_DELEGATION.get()
        if reading is not None and reading[0] is self:
            return method(self, *args, **kwargs)
        token = _MATH_DELEGATION.set((self, bool(self.enable_math_delegation)))
        try:
            return method(self, *args, **kwargs)
        finally:
            _MATH_DELEGATION.reset(token)

    return verdict


@dataclass
class SchemaIssue:
    """A schema validation issue."""
    path: str           # JSON path to the issue (e.g., "$.items[0].price")
    issue_type: str     # "type_mismatch", "constraint_violation", etc.
    expected: str       # What was expected
    actual: str         # What was found
    severity: str = "ERROR"  # "ERROR", "WARNING"
    message: str = ""


# Constraint identifiers for DiagnosticResult developer_fields.
_CONSTRAINT_ID_PARSE_ERROR = "schema_verifier.parse_error"
_CONSTRAINT_ID_VALIDATION_ERROR = "schema_verifier.validation_error"
_CONSTRAINT_ID_SCHEMA_VALID = "schema_verifier.schema_valid"
_CONSTRAINT_ID_SCHEMA_VIOLATION = "schema_verifier.schema_violation"
_CONSTRAINT_ID_UCP_VALID = "schema_verifier.ucp_valid"
_CONSTRAINT_ID_UCP_VIOLATION = "schema_verifier.ucp_violation"
_CONSTRAINT_ID_UNKNOWN_CURRENCY = "schema_verifier.unknown_currency"


def _set_to_sorted_list(o: Any) -> Any:
    """json.dumps default: canonicalize sets to sorted lists; reject the rest.

    A member with a hostile ``__repr__`` (one that raises) must not let its
    exception escape unconverted: it is wrapped as ``TypeError`` so the
    evidence-normalization path returns the documented ``ValueError`` instead.
    """
    if isinstance(o, (set, frozenset)):
        try:
            return sorted(o, key=repr)
        except Exception as exc:  # noqa: BLE001 - hostile __repr__ must not escape
            raise TypeError("unsupported evidence value in set") from exc
    raise TypeError(f"unsupported evidence type: {type(o).__name__}")


# Reused across calls: constructing a JSONEncoder per proof is pure overhead.
# Settings match json.dumps(..., sort_keys=True, default=_set_to_sorted_list).
# Since #578 the proof_ref is over the values it writes, in the canonical
# encoding where that holds them (DiagnosticResult.verified's evidence_json);
# where it does not, over these serialized bytes, as before.
# encode() keeps no state between calls (fresh cycle markers per invocation).
# allow_nan=False rejects NaN/±inf floats with ValueError, because NaN /
# Infinity / -Infinity are not valid JSON tokens for proof evidence.
_EVIDENCE_ENCODER = json.JSONEncoder(sort_keys=True, allow_nan=False, default=_set_to_sorted_list)


def _evidence_proof_data(evidence: Dict[str, Any], plain: bool = False) -> str:
    """Serialize proof evidence to a canonical JSON string for proof_ref.

    Fails closed (raises ValueError) on unsupported values, non-string dict
    keys, or cycles so proof-bearing evidence never contains process-dependent
    representations (e.g. ``repr`` of arbitrary objects embeds memory
    addresses, making proof_ref unstable across processes). Sets are
    canonicalized to sorted lists.

    Cycles and unsupported types are detected by the encoder itself (it tracks
    containers along the current path and routes unknown types through
    ``_set_to_sorted_list``), so the fail-closed pre-pass reduces to the one
    check the encoder does not make: non-string mapping keys. *plain* says
    that all data in the evidence came from ``as_json``, which refused them.

    Raises:
        ValueError: if the evidence contains a cycle, a non-string key, a
            non-finite float, an unsupported type, or exceeds the node limit.
    """
    if not plain:
        _check_node_budget(evidence, _MAX_EVIDENCE_NODES)
    try:
        proof_data = _EVIDENCE_ENCODER.encode(evidence)
    except ValueError as exc:  # circular reference or NaN/±inf rejected by the encoder
        raise ValueError("cyclic or non-finite value cannot be serialized into proof evidence") from exc
    except (TypeError, RecursionError) as exc:
        raise ValueError("proof evidence could not be serialized deterministically") from exc
    if not plain:
        _assert_string_keys(evidence)
    return proof_data


def _verified_or_blocked(blocked_message: str, **verified: Any) -> DiagnosticResult:
    """``DiagnosticResult.verified(**verified)``, or BLOCKED as for evidence
    that cannot be normalized: hashing refuses evidence nested too deeply
    to encode (#578)."""
    try:
        return DiagnosticResult.verified(**verified)
    except ValueError as exc:
        return DiagnosticResult.blocked(
            blocked_message,
            {
                "constraint_id": _CONSTRAINT_ID_VALIDATION_ERROR,
                "error_type": type(exc).__name__,
            },
        )


def _serialize_issues(issues: List["SchemaIssue"]) -> Tuple[List[Dict[str, Any]], int, int]:
    """Serialize the issues and tally severities in one pass."""
    serialized: List[Dict[str, Any]] = []
    errors = warnings = 0
    for i in issues:
        if i.severity == "ERROR":
            errors += 1
        elif i.severity == "WARNING":
            warnings += 1
        serialized.append({
            "path": i.path,
            "type": i.issue_type,
            "expected": i.expected,
            "actual": i.actual,
            "severity": i.severity,
            "message": i.message,
        })
    return serialized, errors, warnings


def _children(node: Any, path: str):
    """The (path, key, value) of each member of a dict, or (path, None,
    value) of each item of a list or tuple, with validation's paths."""
    if isinstance(node, dict):
        return ((f"{path}.{key}", key, value) for key, value in node.items())
    return ((f"{path}[{i}]", None, value) for i, value in enumerate(node))


def _currency_name(currency: Any) -> str:
    """The currency as text for a verdict: itself when text, else only its
    type's name. No method of a caller's object runs (its ``__repr__`` could
    raise, or be slow), so the refusal cannot escape (#831 review)."""
    # type(), not isinstance(): isinstance reads ``__class__``, which a
    # caller's object can make raise (#831 review).
    if issubclass(type(currency), str):
        return str.__str__(currency)
    try:
        return f"<{type(currency).__name__}>"
    except Exception:  # noqa: BLE001 - a metaclass may make even this raise
        return "<object>"


def _unknown_currency(currency: Any, check: str, **fields: Any) -> DiagnosticResult:
    """UNVERIFIABLE for a currency whose minor unit is not known: an amount
    in it cannot be checked, so none is assumed (#818, #538)."""
    named = _currency_name(currency)
    return DiagnosticResult.unverifiable(
        f"{check} unverifiable: the currency {named!r} is not an ISO 4217 "
        "code with a minor unit, so its amounts cannot be checked.",
        {"constraint_id": _CONSTRAINT_ID_UNKNOWN_CURRENCY, **fields, "currency": named},
    )


def _assert_string_keys(evidence: Any) -> None:
    """Reject non-string mapping keys anywhere in the proof evidence.

    ``json`` silently coerces int/float/bool/None keys to strings, so
    ``{1: "a"}`` and ``{"1": "a"}`` would collapse onto the same proof_ref.
    Called only after serialization succeeded, which guarantees the structure
    is acyclic and JSON-safe — a flat stack walk over dicts/lists/tuples is
    then sufficient (sets and frozensets cannot contain a dict, since dicts
    are unhashable).

    Raises:
        ValueError: on a non-string dict key.
    """
    stack: List[Any] = [evidence]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            _assert_key_strings(node, stack)
        elif isinstance(node, (list, tuple)):
            _extend_stack_containers(stack, node)


def _assert_key_strings(node: Dict[str, Any], stack: List[Any]) -> None:
    """Reject non-str dict keys, and queue each value for container traversal."""
    for key, value in node.items():
        if not isinstance(key, str):
            raise ValueError(
                "non-string key in evidence object: "
                f"expected str, got {type(key).__name__}"
            )
        if isinstance(value, (dict, list, tuple)):
            stack.append(value)


def _extend_stack_containers(stack: List[Any], node: Any) -> None:
    """Queue the dict/list/tuple children of a list/tuple for traversal."""
    for value in node:
        if isinstance(value, (dict, list, tuple)):
            stack.append(value)


def _is_finite_number(value: Any) -> bool:
    """True for finite, non-bool ``int``/``float`` schema values.

    ``int`` is finite by construction; routing it through ``math.isfinite``
    would raise OverflowError for values beyond float range (e.g. 10**1000).
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


# Schema keywords grouped by the shape check they share, so meta-validation
# can dispatch on the keys the schema actually declares.
_NUMERIC_BOUND_KEYWORDS = frozenset(
    {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"}
)
_SIZE_KEYWORDS = frozenset(
    {"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"}
)
_STRING_KEYWORDS = frozenset({"pattern", "format"})

# Local decimal precision for money arithmetic. Generous so schema-accepted
# amounts of any magnitude (e.g. 1e300) are added exactly; a sum or product
# that would still need more digits raises Inexact, and the check fails
# closed, rather than being rounded to the 28 digits of the default context
# (#818: 10**30 + 1 was read as 10**30).
_UCP_TOTAL_PRECISION = 400
# Exponent bounds of the money context: decimal's own defaults, written out.
_MONEY_EXPONENT_BOUND = 999999

# How a computed tax (subtotal x tax_rate) is rounded to the currency's minor
# unit, once, before it is compared with the claimed tax. It is QWED's choice
# and is named in each verdict's evidence: UCP sets no rounding mode, it
# leaves rounding to the business (#818). A claimed amount is never rounded.
_TAX_ROUNDING = "ROUND_HALF_EVEN"

# Amount fields that must be written in the currency's minor unit when a
# currency is set: an amount finer than that cannot be paid in it (#818).
_MONEY_AMOUNT_FIELDS = frozenset({"subtotal", "tax", "tax_amount", "discount", "total"})

# Issues that state a fact about the data's amounts (a wrong total or tax,
# an amount finer than the currency allows), whichever subschema's property
# made the check run. They never decide whether a subschema of anyOf, oneOf
# or not matches, and they are never discarded with a probe: on main a wrong
# total inside ``not`` or ``oneOf`` made the branch fail, which made the
# instance valid (#818 review).
_MONEY_ISSUE_TYPES = frozenset({"math_verification_failed", "currency_precision"})


def _is_money_issue(issue: "SchemaIssue") -> bool:
    return issue.issue_type in _MONEY_ISSUE_TYPES


def _schema_errors(issues: List["SchemaIssue"]) -> bool:
    """Whether ``issues`` hold an ERROR about the schema's shape of the
    data, so a probed subschema does not match. Amount facts do not count."""
    return any(i.severity == "ERROR" and not _is_money_issue(i) for i in issues)


def _money_issues(issues: List["SchemaIssue"]) -> List["SchemaIssue"]:
    return [i for i in issues if _is_money_issue(i)]


def _money(value: Any) -> Decimal:
    """An amount as the exact decimal its JSON text spells."""
    return Decimal(str(value))


def _money_context(exact: bool) -> Context:
    """A Decimal context of its own for money arithmetic, so the caller's
    ambient context (its precision, rounding or traps) never changes a
    verdict (#831 review). ``exact`` traps Inexact: no rounding at all."""
    traps = [InvalidOperation, DivisionByZero, Overflow] + ([Inexact] if exact else [])
    # Every setting is given, so none is inherited from the mutable
    # decimal.DefaultContext (#831 review).
    return Context(
        prec=_UCP_TOTAL_PRECISION, rounding=ROUND_HALF_EVEN,
        Emin=-_MONEY_EXPONENT_BOUND, Emax=_MONEY_EXPONENT_BOUND,
        capitals=1, clamp=0, flags=[], traps=traps,
    )


def _exact_money(operation: Any) -> Decimal:
    """Run ``operation`` on Decimals with no rounding: a result that would
    need rounding raises Inexact, so no check compares a rounded value."""
    with localcontext(_money_context(exact=True)):
        return operation()


def _ucp_tax_key(transaction: Dict[str, Any]) -> str:
    """The field a transaction's tax is in: ``tax``, or ``tax_amount`` when
    there is no ``tax``, as the generic total check reads it."""
    return "tax" if "tax" in transaction else "tax_amount"


def _round_computed_tax(amount: Decimal, units: int) -> Decimal:
    """Round a computed tax once to ``units`` decimal places (_TAX_ROUNDING)."""
    with localcontext(_money_context(exact=False)):
        return amount.quantize(Decimal(1).scaleb(-units), rounding=ROUND_HALF_EVEN)


# Max entries in the per-instance schema-shape cache before it is cleared.
_SHAPE_CACHE_MAX = 128




class SchemaVerifier:
    """
    Deterministic JSON Schema Verifier.
    
    Validates JSON data against JSON Schema.
    
    All checks are 100% deterministic:
    - Type: Is value a string/number/boolean? YES or NO.
    - Range: Is 5 >= 0? YES or NO.
    - Pattern: Does "abc" match /^[a-z]+$/? YES or NO.
    
    UCP-Specific Features:
    - Currency precision validation
    - Tax calculation verification
    - Total computation checking
    """
    
    # JSON Schema type mapping
    TYPE_MAP = {
        "string": str,
        "number": (int, float),
        "integer": int,
        "boolean": bool,
        "array": list,
        "object": dict,
        "null": type(None)
    }
    
    # Fields that get inline math consistency checks
    MATH_FIELDS = {
        "total", "subtotal", "tax", "tax_amount", "discount",
        "grand_total", "net_total", "gross_total", "balance",
        "sum", "average", "mean", "computed", "calculated"
    }
    
    # Decimal places of each currency's minor unit: ISO 4217, plus BTC and
    # ETH (see currency_minor_units). A code not listed is UNVERIFIABLE.
    CURRENCY_PRECISION = MINOR_UNITS
    
    def __init__(self, enable_math_delegation: bool = True):
        """
        Initialize Schema Verifier.
        
        Args:
            enable_math_delegation: If True, run inline math consistency
                                    checks for computed numeric fields.
        """
        self.enable_math_delegation = enable_math_delegation
        # Schema meta-shape validation results, keyed by the schema's canonical
        # serialization. Content-keyed (not identity-keyed) so in-place schema
        # mutation invalidates the entry and every verify applies the schema's
        # current contents. Bounded: cleared when exceeding the budget.
        self._shape_cache: Dict[str, List[str]] = {}
    
    def _options_evidence(self, strict: Any, currency: Any) -> Dict[str, Any]:
        """The options a verdict was reached under, for its evidence (#785).
        Each changes the verdict: ``strict`` whether a property the schema
        does not name is refused, ``currency`` how a total is rounded, and
        ``enable_math_delegation`` whether totals are checked at all. Each
        is written as the checks read it: ``strict`` and
        ``enable_math_delegation`` by their truth, and a ``currency`` that is
        not text as none. With a currency, ``tax_rounding`` names how a
        computed tax was rounded to its minor unit (#818); without one there
        is no rounding, and the evidence is as it was before."""
        named = currency if isinstance(currency, str) else None
        options = {
            "strict": bool(strict),
            "currency": named,
            "enable_math_delegation": self._math_delegation(),
        }
        if named is not None:
            options["tax_rounding"] = _TAX_ROUNDING
        return options

    def _math_delegation(self) -> bool:
        """Whether totals are checked: this verdict's one reading of
        ``enable_math_delegation``, or the attribute outside a verdict."""
        reading = _MATH_DELEGATION.get()
        if reading is not None and reading[0] is self:
            return reading[1]
        return bool(self.enable_math_delegation)

    @staticmethod
    def _validation_error_blocked(exc: Exception) -> DiagnosticResult:
        """Fail closed on a work-limit or unexpected validation error."""
        message = (
            "Schema verification blocked: input or schema exceeds the validation work limit"
            if isinstance(exc, WorkLimitExceeded)
            else "Schema verification blocked: an unexpected validation error occurred"
        )
        return DiagnosticResult.blocked(
            message,
            {
                "constraint_id": _CONSTRAINT_ID_VALIDATION_ERROR,
                "error_type": type(exc).__name__,
            },
        )

    @_reads_its_options_once
    def verify(
        self, 
        data: Any, 
        schema: Dict[str, Any],
        strict: bool = True,
        currency: Optional[str] = None
    ) -> DiagnosticResult:
        """
        Verify data against a JSON Schema.
        
        Args:
            data: The JSON data to verify.
            schema: JSON Schema definition.
            strict: If True, fail on additional properties not in schema.
            currency: When set (an ISO 4217 code, or BTC or ETH), every
                numeric amount field (subtotal, tax, tax_amount, discount,
                total) anywhere in the instance, declared or not, is checked
                against the currency's minor unit (which types a field may
                have is the schema's to say); an object's tax and
                tax_amount, when both are numbers, must agree; and a
                computed tax is rounded once to the minor unit (half even,
                named in the evidence). A claimed amount is never rounded.
                Any value other than None that is not a listed code gives
                UNVERIFIABLE (#818).
            
        Returns:
            DiagnosticResult with:
            - VERIFIED when schema validation completed deterministically,
              with proof_ref binding the schema + instance evidence.
            - BLOCKED (constraint_id schema_verifier.parse_error) when the
              schema cannot be parsed as a schema object.
            - BLOCKED (constraint_id schema_verifier.validation_error) when
              an unexpected error occurs during validation, or the data or
              the schema holds what JSON does not have (a date, a name that
              is no string). A tuple is read as a list and a set as a sorted
              list, as the evidence writes them.
            - UNVERIFIABLE (constraint_id schema_verifier.unknown_currency)
              when ``currency`` is not None and names no listed currency
              (text that is not a listed code, or a value that is not text).
            
        Example:
            >>> schema = {"type": "object", "properties": {"name": {"type": "string"}}}
            >>> result = verifier.verify({"name": "John"}, schema)
            >>> print(result.status.value)
            VERIFIED
        """
        if not isinstance(schema, dict):
            return DiagnosticResult.blocked(
                "Schema verification blocked: the schema could not be parsed",
                {
                    "constraint_id": _CONSTRAINT_ID_PARSE_ERROR,
                    "error_type": f"expected dict, got {type(schema).__name__}",
                },
            )

        schema_token = _BOUNDED_SCHEMA.set(None)
        try:
            # Every check, the shape cache and the evidence read plain values.
            schema = _as_json_bounded(schema, _MAX_WORK_NODES)
            _BOUNDED_SCHEMA.set(schema)
            schema_errors = self._schema_shape_errors(schema)
        except _CyclicStructure:
            schema_errors = ["$: recursive schema definition"]
        except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected error
            return self._validation_error_blocked(exc)
        finally:
            _BOUNDED_SCHEMA.reset(schema_token)
        if schema_errors:
            return DiagnosticResult.blocked(
                "Schema verification blocked: the schema could not be parsed",
                {
                    "constraint_id": _CONSTRAINT_ID_PARSE_ERROR,
                    "errors": schema_errors,
                },
            )

        if currency is not None and minor_units(currency) is None:
            return _unknown_currency(currency, "Schema verification")

        issues: List[SchemaIssue] = []
        stats = {"paths_checked": 0, "constraints_checked": 0}

        visits_token = _VALIDATION_VISITS.set([0])
        try:
            data = _as_json_bounded(data, _MAX_WORK_NODES)
            self._validate_node(data, schema, "$", issues, stats, strict, currency)
            if currency is not None:
                self._check_amounts_in_minor_units(data, issues, stats, currency)
        except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected error
            return self._validation_error_blocked(exc)
        finally:
            _VALIDATION_VISITS.reset(visits_token)

        serialized_issues, error_count, warning_count = _serialize_issues(issues)

        is_valid = error_count == 0

        developer_fields = {
            "constraint_id": (
                _CONSTRAINT_ID_SCHEMA_VALID if is_valid
                else _CONSTRAINT_ID_SCHEMA_VIOLATION
            ),
            "is_valid": is_valid,
            "issues": serialized_issues,
            "summary": {
                "total_issues": len(issues),
                "errors": error_count,
                "warnings": warning_count,
                "paths_checked": stats["paths_checked"],
                "constraints_checked": stats["constraints_checked"],
            },
        }

        schema_evidence = {
            "schema": schema,
            "instance": data,
            "verdict": "VALID" if is_valid else "INVALID",
            "issues": serialized_issues,
            "paths_checked": stats["paths_checked"],
            "constraints_checked": stats["constraints_checked"],
            **self._options_evidence(strict, currency),
        }
        try:
            proof_data = _evidence_proof_data(schema_evidence, plain=True)
        except ValueError as exc:
            return DiagnosticResult.blocked(
                "Schema verification blocked: proof evidence could not be normalized",
                {
                    "constraint_id": _CONSTRAINT_ID_VALIDATION_ERROR,
                    "error_type": type(exc).__name__,
                },
            )

        if is_valid:
            agent_message = "Data conforms to the declared schema."
        else:
            agent_message = (
                "Data does not conform to the declared schema "
                f"({developer_fields['summary']['errors']} violation(s) detected)."
            )

        return _verified_or_blocked(
            "Schema verification blocked: proof evidence could not be normalized",
            agent_message=agent_message,
            developer_fields=developer_fields,
            evidence=schema_evidence,
            evidence_json=proof_data,
        )

    def _validate_schema_shape(self, schema: Any, path: str = "$") -> List[str]:
        """Recursively meta-validate schema keyword shapes.

        Malformed keyword values must be rejected as parse errors instead of
        being silently treated as empty/omitted. Returns a list of error
        messages; an empty list means the schema shape is well-formed.

        Dispatch table keeps per-keyword checks as small validators so the
        loop stays flat; recursion handles nested sub-schemas.
        """
        if not isinstance(schema, dict):
            return [f"{path}: schema must be a dict, got {type(schema).__name__}"]

        visits = _SHAPE_VISITS.get()
        if visits is None:
            token = _SHAPE_VISITS.set([0])
            try:
                return self._validate_schema_shape(schema, path)
            finally:
                _SHAPE_VISITS.reset(token)
        _charge_shape_visit(1 + len(schema))

        errors: List[str] = []
        for keyword, value in schema.items():
            errors.extend(self._shape_check(keyword, value, path))
        return errors

    def _schema_shape_errors(self, schema: Any) -> List[str]:
        """Return shape-validation errors for a schema, cached by content.

        Schemas are caller-owned and mutable, so an identity-keyed cache would
        serve stale results after an in-place mutation (e.g. ``schema`` edited
        between ``verify`` calls). The cache is keyed by the canonical
        serialization of the schema instead: any mutation changes the key and
        forces revalidation, while repeated identical schemas skip the
        recursive meta-validation walk. Schemas that cannot be serialized
        (cycles, non-finite values) are validated directly without caching.
        The cache is bounded: when it exceeds ``_SHAPE_CACHE_MAX`` entries it
        is cleared and rebuilt lazily.
        """
        if _BOUNDED_SCHEMA.get() is not schema:
            try:
                _check_node_budget(schema, _MAX_WORK_NODES)
            except _CyclicStructure:
                return ["$: recursive schema definition"]
        try:
            schema_key = _EVIDENCE_ENCODER.encode(schema)
        except (TypeError, ValueError, RecursionError):
            try:
                return self._validate_schema_shape(schema)
            except RecursionError:
                return ["$: recursive schema definition"]
        cached = self._shape_cache.get(schema_key)
        if cached is not None:
            return cached
        try:
            errors = self._validate_schema_shape(schema)
        except RecursionError:
            errors = ["$: recursive schema definition"]
        if len(self._shape_cache) >= _SHAPE_CACHE_MAX:
            self._shape_cache.clear()
        self._shape_cache[schema_key] = errors
        return errors

    def _shape_check(self, keyword: str, value: Any, path: str) -> List[str]:
        """Dispatch a keyword to its shape validator, or a shared keyword group."""
        checker = self._SHAPE_DISPATCH.get(keyword)
        if checker is not None:
            return checker(self, keyword, value, path)
        if keyword in _NUMERIC_BOUND_KEYWORDS:
            return self._shape_numeric_bound(keyword, value, path)
        if keyword in _SIZE_KEYWORDS:
            return self._shape_size(keyword, value, path)
        if keyword in _STRING_KEYWORDS:
            return self._shape_string(keyword, value, path)
        return []

    def _shape_type(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate the type keyword: a string or non-empty list of known types."""
        if isinstance(value, str):
            return [] if value in self.TYPE_MAP else [f"{path}.{keyword}: unknown type {value!r}"]
        if isinstance(value, list):
            _charge_shape_visit(len(value))
            if value and all(isinstance(t, str) and t in self.TYPE_MAP for t in value):
                return []
            return [f"{path}.{keyword}: must be a list of valid types"]
        return [f"{path}.{keyword}: must be a string or list of strings"]

    def _shape_properties(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate properties: dict mapping names to schema dicts, recursing."""
        if not isinstance(value, dict):
            return [f"{path}.{keyword}: must be a dict"]
        _charge_shape_visit(len(value))
        errors: List[str] = []
        for prop_name, prop_schema in value.items():
            if isinstance(prop_schema, dict):
                errors.extend(self._validate_schema_shape(prop_schema, f"{path}.{keyword}.{prop_name}"))
            else:
                errors.append(f"{path}.{keyword}.{prop_name}: must be a schema dict")
        return errors

    def _shape_required(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate required: must be a list of strings."""
        if isinstance(value, list):
            _charge_shape_visit(len(value))
            if all(isinstance(r, str) for r in value):
                return []
        return [f"{path}.{keyword}: must be a list of strings"]

    def _shape_items(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate items: must be a schema dict; recurses into it."""
        if isinstance(value, dict):
            return self._validate_schema_shape(value, f"{path}.{keyword}")
        return [f"{path}.{keyword}: must be a schema dict"]

    def _shape_additional_properties(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate additionalProperties: bool or schema dict; recurses into dicts."""
        if isinstance(value, dict):
            return self._validate_schema_shape(value, f"{path}.{keyword}")
        if isinstance(value, bool):
            return []
        return [f"{path}.{keyword}: must be a bool or schema dict"]

    def _shape_prefix_items(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate prefixItems: must be a list of schema dicts; recurses."""
        if not isinstance(value, list):
            return [f"{path}.{keyword}: must be a list of schemas"]
        _charge_shape_visit(len(value))
        errors: List[str] = []
        for i, item_schema in enumerate(value):
            if isinstance(item_schema, dict):
                errors.extend(self._validate_schema_shape(item_schema, f"{path}.{keyword}[{i}]"))
            else:
                errors.append(f"{path}.{keyword}[{i}]: must be a schema dict")
        return errors

    def _shape_enum(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate enum: must be a list."""
        if isinstance(value, list):
            _charge_shape_visit(len(value))
            return []
        return [f"{path}.{keyword}: must be a list"]

    def _shape_numeric_bound(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate numeric bounds (minimum/maximum/exclusive*): finite number."""
        if _is_finite_number(value):
            return []
        return [f"{path}.{keyword}: must be a finite number"]

    def _shape_multiple_of(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate multipleOf: must be a finite positive number."""
        if _is_finite_number(value) and value > 0:
            return []
        return [f"{path}.{keyword}: must be a finite positive number"]

    def _shape_size(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate size keywords (minLength/maxItems/etc.): non-negative int."""
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return []
        return [f"{path}.{keyword}: must be a non-negative integer"]

    def _shape_string(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate string keywords (pattern/format); pattern must also compile."""
        if not isinstance(value, str):
            return [f"{path}.{keyword}: must be a string"]
        if keyword == "pattern":
            try:
                re.compile(value)
            except re.error:
                return [f"{path}.{keyword}: must be a valid regular expression"]
        return []

    def _shape_unique_items(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate uniqueItems: must be a bool."""
        return [] if isinstance(value, bool) else [f"{path}.{keyword}: must be a bool"]

    def _shape_composition_list(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate allOf/anyOf/oneOf: a non-empty list of schema dicts."""
        sub_path = f"{path}.{keyword}"
        if not isinstance(value, list) or not value:
            return [f"{sub_path}: must be a non-empty list of schemas"]
        _charge_shape_visit(len(value))
        errors: List[str] = []
        for i, sub in enumerate(value):
            if isinstance(sub, dict):
                errors.extend(self._validate_schema_shape(sub, f"{sub_path}[{i}]"))
            else:
                errors.append(f"{sub_path}[{i}]: must be a schema dict")
        return errors

    def _shape_not(self, keyword: str, value: Any, path: str) -> List[str]:
        """Validate not: must be a schema dict."""
        if isinstance(value, dict):
            return self._validate_schema_shape(value, f"{path}.{keyword}")
        return [f"{path}.{keyword}: must be a schema dict"]

    # Function-object dispatch for schema meta-validation; built once at class
    # load time so the lookup is a plain dict get() — no runtime getattr.
    _SHAPE_DISPATCH: ClassVar[Dict[str, Any]] = {
        "type": _shape_type,
        "properties": _shape_properties,
        "required": _shape_required,
        "items": _shape_items,
        "additionalProperties": _shape_additional_properties,
        "prefixItems": _shape_prefix_items,
        "enum": _shape_enum,
        "multipleOf": _shape_multiple_of,
        "uniqueItems": _shape_unique_items,
        "allOf": _shape_composition_list,
        "anyOf": _shape_composition_list,
        "oneOf": _shape_composition_list,
        "not": _shape_not,
    }

    def _validate_node(
        self,
        data: Any,
        schema: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        strict: bool,
        currency: Optional[str] = None
    ) -> None:
        """Recursively validate a node against its schema."""
        _charge_validation_visit()
        stats["paths_checked"] += 1
        
        # Handle schema references — fail closed on unresolved $ref.
        # Without a schema registry, the referenced sub-schema cannot be
        # validated, so the result would silently skip constraints.
        if "$ref" in schema:
            issues.append(SchemaIssue(
                path=path,
                issue_type="unresolved_ref",
                expected="resolvable $ref",
                actual=str(schema["$ref"]),
                severity="ERROR",
                message=f"Unresolved $ref: {schema['$ref']} (no schema registry configured)"
            ))
            return  # Cannot validate further without the referenced schema
        
        # Type validation
        if "type" in schema:
            self._check_type(data, schema["type"], path, issues, stats)
        
        # Enum validation
        if "enum" in schema:
            self._check_enum(data, schema["enum"], path, issues, stats)
        
        # Const validation
        if "const" in schema:
            self._check_const(data, schema["const"], path, issues, stats)
        
        # Type-specific validations. For union types ("type": [..]), resolve
        # the concrete type the runtime value matches and apply that type's
        # constraints, so e.g. {"type": ["string", "null"], "minLength": 5}
        # still enforces minLength on string values. When the schema omits
        # ``type`` altogether, JSON Schema still requires the applicable
        # keyword constraints to run against data of the matching runtime
        # type (a ``required``/``properties`` subschema inside ``not`` must
        # still reject a dict missing the required keys). Dispatch therefore
        # falls back to the data's runtime type — but only when no type was
        # declared: when a type WAS declared and the data did not match it,
        # the type_mismatch ERROR above already accounted for the violation
        # and running the type's constraints on mismatched data would error
        # or double-count.
        resolved_type = self._dispatch_type(schema, data)

        if resolved_type == "string":
            self._validate_string(data, schema, path, issues, stats)

        elif resolved_type in ("number", "integer"):
            self._validate_number(data, schema, path, issues, stats)

        elif resolved_type == "array":
            self._validate_array(data, schema, path, issues, stats, strict, currency)

        elif resolved_type == "object":
            self._validate_object(data, schema, path, issues, stats, strict, currency)

        # Composition keywords (allOf/anyOf/oneOf/not) apply independently of
        # the concrete type and must be evaluated — they cannot be silently
        # skipped (a schema that passed shape meta-validation may still carry
        # composition constraints that the data violates).
        self._check_composition(data, schema, path, issues, stats, strict, currency)

    def _check_composition(
        self,
        data: Any,
        schema: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        strict: bool,
        currency: Optional[str] = None
    ) -> None:
        """Evaluate JSON Schema composition keywords against the data.

        Dispatches to per-keyword handlers. Shape meta-validation (which runs
        before any ``_validate_node``) guarantees ``allOf``/``anyOf``/``oneOf``
        are non-empty lists of schema dicts and ``not`` is a schema dict, so the
        handlers rely on that invariant.
        """
        all_of = schema.get("allOf")
        if isinstance(all_of, list) and all_of:
            self._check_all_of(data, all_of, path, issues, stats, strict, currency)

        any_of = schema.get("anyOf")
        if isinstance(any_of, list) and any_of:
            self._check_any_of(data, any_of, path, issues, stats, strict, currency)

        one_of = schema.get("oneOf")
        if isinstance(one_of, list) and one_of:
            self._check_one_of(data, one_of, path, issues, stats, strict, currency)

        not_schema = schema.get("not")
        if isinstance(not_schema, dict):
            self._check_not(data, not_schema, path, issues, stats, strict, currency)

    def _collect_amount_facts(
        self, data: Any, schema: Any, path: str,
        issues: List[SchemaIssue], currency: Optional[str],
        seen: Optional[set] = None,
    ) -> None:
        """Run, on ``data``, only the total and tax checks that validating it
        against ``schema`` would run, entering the same keywords under the
        same gates (an unresolved ``$ref`` stops it; properties apply only
        where the type dispatch is an object, items only where it is an
        array), with the same paths. Nothing else runs, and its stats are
        not counted. Each pair of a value and a subschema is walked once:
        its facts are the same on every route to it, so a schema that
        reuses one subschema many times stays linear (#831 review).
        Recursion follows the schema, a finite tree, so a cyclic instance
        cannot make it endless; any error fails the verdict closed."""
        if not isinstance(schema, dict) or "$ref" in schema or not self._math_delegation():
            return
        _charge_validation_visit()
        seen = set() if seen is None else seen
        if (id(data), id(schema)) in seen:
            return
        seen.add((id(data), id(schema)))
        walk = (issues, currency, seen)
        resolved_type = self._dispatch_type(schema, data)
        if resolved_type == "object":
            self._amount_facts_in_object(data, schema, path, walk)
        elif resolved_type == "array":
            self._amount_facts_in_array(data, schema, path, walk)
        for keyword in ("allOf", "anyOf", "oneOf"):
            subschemas = schema.get(keyword)
            for i, sub in enumerate(subschemas if isinstance(subschemas, list) else []):
                self._collect_amount_facts(data, sub, f"{path}.{keyword}[{i}]", *walk)
        not_schema = schema.get("not")
        if isinstance(not_schema, dict):
            self._collect_amount_facts(data, not_schema, f"{path}.not", *walk)

    def _amount_facts_in_object(self, data: Dict[str, Any], schema: Dict[str, Any], path: str, walk: Tuple) -> None:
        """The object part of ``_collect_amount_facts``, as ``_validate_object``
        enters properties and additionalProperties."""
        issues, currency, _ = walk
        properties = schema.get("properties")
        properties = properties if isinstance(properties, dict) else {}
        additional = schema.get("additionalProperties")
        scratch = {"paths_checked": 0, "constraints_checked": 0}
        for key, value in data.items():
            prop_path = f"{path}.{key}"
            if key in properties:
                if isinstance(key, str) and key.lower() in self.MATH_FIELDS:
                    self._check_math_field(key, value, data, prop_path, issues, scratch, currency)
                self._collect_amount_facts(value, properties[key], prop_path, *walk)
            elif isinstance(additional, dict):
                self._collect_amount_facts(value, additional, prop_path, *walk)

    def _amount_facts_in_array(self, data: List[Any], schema: Dict[str, Any], path: str, walk: Tuple) -> None:
        """The array part of ``_collect_amount_facts``, as ``_validate_array``
        enters prefixItems and items."""
        prefix = schema.get("prefixItems")
        prefix = prefix if isinstance(prefix, list) else []
        for i, sub in enumerate(prefix[:len(data)]):
            self._collect_amount_facts(data[i], sub, f"{path}[{i}]", *walk)
        items = schema.get("items")
        if isinstance(items, dict):  # as _validate_array: no items, no walk
            for i in range(len(prefix), len(data)):
                self._collect_amount_facts(data[i], items, f"{path}[{i}]", *walk)

    def _probe_subschema(
        self, data: Any, sub: Dict[str, Any], sub_path: str,
        strict: bool, currency: Optional[str]
    ) -> Tuple[List[SchemaIssue], Dict[str, int]]:
        """Validate ``data`` against one subschema in isolation.

        Probe validations (anyOf/oneOf/not) must not inflate the caller's
        evidence metrics: only the subschema that actually contributes to the
        final verdict has its stats merged back. Returns (issues, probe_stats).
        """
        probe_stats = {"paths_checked": 0, "constraints_checked": 0}
        sub_issues: List[SchemaIssue] = []
        self._validate_node(data, sub, sub_path, sub_issues, probe_stats, strict, currency)
        return sub_issues, probe_stats

    def _merge_stats(self, target: Dict[str, int], source: Dict[str, int]) -> None:
        """Add ``source`` stats into ``target``."""
        target["paths_checked"] += source["paths_checked"]
        target["constraints_checked"] += source["constraints_checked"]

    def _check_all_of(
        self, data: Any, subschemas: List[Dict[str, Any]], path: str,
        issues: List[SchemaIssue], stats: Dict[str, int], strict: bool,
        currency: Optional[str]
    ) -> None:
        """allOf: every subschema must pass; collect each subschema's issues."""
        stats["constraints_checked"] += 1
        for i, sub in enumerate(subschemas):
            if not isinstance(sub, dict):
                continue
            sub_issues, probe_stats = self._probe_subschema(
                data, sub, f"{path}.allOf[{i}]", strict, currency
            )
            self._merge_stats(stats, probe_stats)
            issues.extend(sub_issues)

    def _check_any_of(
        self, data: Any, subschemas: List[Dict[str, Any]], path: str,
        issues: List[SchemaIssue], stats: Dict[str, int], strict: bool,
        currency: Optional[str]
    ) -> None:
        """anyOf: at least one subschema must pass (first match wins)."""
        stats["constraints_checked"] += 1
        matched = False
        for i, sub in enumerate(subschemas):
            if not isinstance(sub, dict):
                continue
            sub_path = f"{path}.anyOf[{i}]"
            if matched:
                # After the first match only the total and tax checks a
                # later branch's properties would run, so its wrong amounts
                # are still reported; no other validator (a pattern, a
                # bound) runs on a branch that cannot change the match
                # (#831 review).
                self._collect_amount_facts(data, sub, sub_path, issues, currency)
                continue
            sub_issues, probe_stats = self._probe_subschema(data, sub, sub_path, strict, currency)
            issues.extend(_money_issues(sub_issues))
            if not _schema_errors(sub_issues):
                self._merge_stats(stats, probe_stats)
                matched = True
        if matched:
            return
        self._append_composition_issue(
            path, issues, "anyOf_match_failed", "at least one matching subschema", "none"
        )

    def _check_one_of(
        self, data: Any, subschemas: List[Dict[str, Any]], path: str,
        issues: List[SchemaIssue], stats: Dict[str, int], strict: bool,
        currency: Optional[str]
    ) -> None:
        """oneOf: exactly one subschema must pass."""
        stats["constraints_checked"] += 1
        passed = 0
        winner_stats: Optional[Dict[str, int]] = None
        for i, sub in enumerate(subschemas):
            if not isinstance(sub, dict):
                continue
            sub_issues, probe_stats = self._probe_subschema(
                data, sub, f"{path}.oneOf[{i}]", strict, currency
            )
            issues.extend(_money_issues(sub_issues))
            if not _schema_errors(sub_issues):
                passed += 1
                winner_stats = probe_stats
        if passed == 1 and winner_stats is not None:
            self._merge_stats(stats, winner_stats)
        elif passed != 1:
            self._append_composition_issue(
                path, issues, "oneOf_match_failed",
                "exactly one matching subschema", f"{passed}",
            )

    def _check_not(
        self, data: Any, not_schema: Dict[str, Any], path: str,
        issues: List[SchemaIssue], stats: Dict[str, int], strict: bool,
        currency: Optional[str]
    ) -> None:
        """not: the subschema must fail (data must not satisfy it)."""
        stats["constraints_checked"] += 1
        sub_issues, probe_stats = self._probe_subschema(
            data, not_schema, f"{path}.not", strict, currency
        )
        issues.extend(_money_issues(sub_issues))
        if not _schema_errors(sub_issues):
            self._append_composition_issue(
                path, issues, "not_violation", "not subschema to fail", "subschema passed"
            )
        else:
            # The subschema failed as required — its validation is the path
            # that satisfied ``not``, so its stats count.
            self._merge_stats(stats, probe_stats)

    def _append_composition_issue(
        self,
        path: str,
        issues: List[SchemaIssue],
        issue_type: str,
        expected: str,
        actual: str,
    ) -> None:
        """Append an ERROR composition violation (deterministic)."""
        issues.append(SchemaIssue(
            path=path,
            issue_type=issue_type,
            expected=expected,
            actual=actual,
            message=f"{path}: composition {issue_type} (expected {expected}, got {actual})",
        ))
    
    def _dispatch_type(self, schema: Dict[str, Any], data: Any) -> Optional[str]:
        """The JSON type whose keyword constraints apply to ``data`` under
        ``schema``: the declared type it matches, or, when no type is
        declared, its runtime type. Shared by validation and the amount
        walk after an anyOf match, so both enter the same keywords."""
        schema_type = schema.get("type")
        resolved_type = self._resolve_schema_type(schema_type, data)
        if resolved_type is None and schema_type is None:
            resolved_type = self._runtime_type(data)
        return resolved_type

    def _resolve_schema_type(self, schema_type: Any, data: Any) -> Optional[str]:
        """Resolve which concrete JSON type a runtime value matches within a
        single-type or union-type schema declaration (None if no match)."""
        if schema_type is None:
            return None
        type_names = schema_type if isinstance(schema_type, list) else [schema_type]
        for type_name in type_names:
            if self._is_type(data, type_name):
                return type_name
        return None

    def _runtime_type(self, data: Any) -> Optional[str]:
        """Return the JSON type name matching a runtime value, or None.

        Used to dispatch type-specific keyword constraints when a schema omits
        ``type`` (so a typeless ``required`` subschema still validates a dict).
        Mirrors ``_is_type`` precedence: bool is not recognized as number.
        """
        if isinstance(data, bool):
            return "boolean"
        if isinstance(data, str):
            return "string"
        if isinstance(data, int):
            return "integer"
        if isinstance(data, float):
            return "number"
        if isinstance(data, list):
            return "array"
        if isinstance(data, dict):
            return "object"
        if data is None:
            return "null"
        return None
    
    def _check_type(
        self,
        data: Any,
        expected_type: Union[str, List[str]],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int]
    ) -> bool:
        """Check if data matches expected type."""
        stats["constraints_checked"] += 1
        
        # Handle union types
        if isinstance(expected_type, list):
            for t in expected_type:
                if self._is_type(data, t):
                    return True
            issues.append(SchemaIssue(
                path=path,
                issue_type="type_mismatch",
                expected=f"one of {expected_type}",
                actual=type(data).__name__,
                message=f"Expected {expected_type}, got {type(data).__name__}"
            ))
            return False
        
        if not self._is_type(data, expected_type):
            issues.append(SchemaIssue(
                path=path,
                issue_type="type_mismatch",
                expected=expected_type,
                actual=type(data).__name__,
                message=f"Expected {expected_type}, got {type(data).__name__}"
            ))
            return False
        
        return True
    
    def _is_type(self, data: Any, type_name: str) -> bool:
        """Check if data is of the specified JSON type."""
        if type_name not in self.TYPE_MAP:
            return False
        
        expected_types = self.TYPE_MAP[type_name]
        
        # Special handling: integer vs number
        if type_name == "integer":
            return is_integer(data)
        if type_name == "number":
            return is_number(data)
        if type_name == "boolean":
            return isinstance(data, bool)
        
        return isinstance(data, expected_types)
    
    def _check_enum(
        self,
        data: Any,
        enum_values: List[Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int]
    ) -> None:
        """Check if data is in the allowed enum values."""
        stats["constraints_checked"] += 1
        _charge_validation_visit(len(enum_values))

        if not is_one_of(data, enum_values):
            preview = _format_enum_preview(enum_values)
            issues.append(SchemaIssue(
                path=path,
                issue_type="enum_violation",
                expected=f"one of {preview}",
                actual=str(data),
                message=f"Value must be one of {preview}"
            ))
    
    def _check_const(
        self,
        data: Any,
        const_value: Any,
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int]
    ) -> None:
        """Check if data equals the const value."""
        stats["constraints_checked"] += 1
        
        if not json_equal(data, const_value):
            issues.append(SchemaIssue(
                path=path,
                issue_type="const_violation",
                expected=str(const_value),
                actual=str(data),
                message=f"Value must be exactly {const_value}"
            ))
    
    def _validate_string(
        self,
        data: str,
        schema: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int]
    ) -> None:
        """Validate string constraints."""
        
        # minLength
        if "minLength" in schema:
            stats["constraints_checked"] += 1
            if len(data) < schema["minLength"]:
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"minLength {schema['minLength']}",
                    actual=f"length {len(data)}",
                    message=f"String too short (min: {schema['minLength']})"
                ))
        
        # maxLength
        if "maxLength" in schema:
            stats["constraints_checked"] += 1
            if len(data) > schema["maxLength"]:
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"maxLength {schema['maxLength']}",
                    actual=f"length {len(data)}",
                    message=f"String too long (max: {schema['maxLength']})"
                ))
        
        # pattern
        if "pattern" in schema:
            stats["constraints_checked"] += 1
            if not re.search(schema["pattern"], data):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="pattern_violation",
                    expected=f"pattern /{schema['pattern']}/",
                    actual=data[:50] + "..." if len(data) > 50 else data,
                    message="String does not match pattern"
                ))
        
        # format (common formats)
        if "format" in schema:
            self._check_format(data, schema["format"], path, issues, stats)
    
    def _check_format(
        self,
        data: str,
        format_name: str,
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int]
    ) -> None:
        """Validate string format."""
        stats["constraints_checked"] += 1
        
        if has_format(data, format_name) is False:
            issues.append(SchemaIssue(
                path=path,
                issue_type="format_violation",
                expected=f"format '{format_name}'",
                actual=data[:30] + "..." if len(data) > 30 else data,
                severity="WARNING",  # Format is advisory per spec
                message=f"String does not match format '{format_name}'"
            ))
    
    def _validate_number(
        self,
        data: Union[int, float],
        schema: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int]
    ) -> None:
        """Validate numeric constraints."""
        number = comparable(data)
        
        # minimum
        if "minimum" in schema:
            stats["constraints_checked"] += 1
            if number < comparable(schema["minimum"]):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f">= {schema['minimum']}",
                    actual=str(data),
                    message=f"Value below minimum ({schema['minimum']})"
                ))
        
        # maximum
        if "maximum" in schema:
            stats["constraints_checked"] += 1
            if number > comparable(schema["maximum"]):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"<= {schema['maximum']}",
                    actual=str(data),
                    message=f"Value above maximum ({schema['maximum']})"
                ))
        
        # exclusiveMinimum
        if "exclusiveMinimum" in schema:
            stats["constraints_checked"] += 1
            if number <= comparable(schema["exclusiveMinimum"]):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"> {schema['exclusiveMinimum']}",
                    actual=str(data),
                    message=f"Value must be greater than {schema['exclusiveMinimum']}"
                ))
        
        # exclusiveMaximum
        if "exclusiveMaximum" in schema:
            stats["constraints_checked"] += 1
            if number >= comparable(schema["exclusiveMaximum"]):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"< {schema['exclusiveMaximum']}",
                    actual=str(data),
                    message=f"Value must be less than {schema['exclusiveMaximum']}"
                ))
        
        # multipleOf
        if "multipleOf" in schema:
            stats["constraints_checked"] += 1
            if not is_multiple(data, schema["multipleOf"]):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"multiple of {schema['multipleOf']}",
                    actual=str(data),
                    message=f"Value not a multiple of {schema['multipleOf']}"
                ))
    
    def _validate_array(
        self,
        data: List[Any],
        schema: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        strict: bool,
        currency: Optional[str] = None
    ) -> None:
        """Validate array constraints."""
        
        # minItems
        if "minItems" in schema:
            stats["constraints_checked"] += 1
            if len(data) < schema["minItems"]:
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"minItems {schema['minItems']}",
                    actual=f"{len(data)} items",
                    message=f"Array too short (min: {schema['minItems']} items)"
                ))
        
        # maxItems
        if "maxItems" in schema:
            stats["constraints_checked"] += 1
            if len(data) > schema["maxItems"]:
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"maxItems {schema['maxItems']}",
                    actual=f"{len(data)} items",
                    message=f"Array too long (max: {schema['maxItems']} items)"
                ))
        
        # uniqueItems
        if schema.get("uniqueItems"):
            stats["constraints_checked"] += 1
            if not all_different(data):
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="uniqueness_violation",
                    expected="unique items",
                    actual="duplicate found",
                    message="Array contains duplicate items"
                ))

        # prefixItems (tuple validation) - validates the leading elements.
        prefix_len = 0
        if "prefixItems" in schema:
            prefix = schema["prefixItems"]
            prefix_len = len(prefix)
            for i, item_schema in enumerate(prefix):
                if i < len(data):
                    self._validate_node(data[i], item_schema, f"{path}[{i}]", issues, stats, strict, currency)

        # items (single schema for the remaining elements after the prefix).
        if "items" in schema and isinstance(schema["items"], dict):
            for i, item in enumerate(data[prefix_len:], start=prefix_len):
                self._validate_node(item, schema["items"], f"{path}[{i}]", issues, stats, strict, currency)
    
    def _validate_object(
        self,
        data: Dict[str, Any],
        schema: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        strict: bool,
        currency: Optional[str] = None
    ) -> None:
        """Validate object constraints."""
        
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        additional = schema.get("additionalProperties", True)
        
        # Check required properties
        if required:
            _charge_validation_visit(len(required))
            for prop in required:
                stats["constraints_checked"] += 1
                if prop not in data:
                    issues.append(SchemaIssue(
                        path=f"{path}.{prop}",
                        issue_type="missing_required",
                        expected="required property",
                        actual="missing",
                        message=f"Required property '{prop}' is missing"
                    ))
        
        # Validate each property
        for key, value in data.items():
            prop_path = f"{path}.{key}"
            
            if key in properties:
                self._validate_node(value, properties[key], prop_path, issues, stats, strict, currency)
                
                # Check for math delegation
                if self._math_delegation() and key.lower() in self.MATH_FIELDS:
                    self._check_math_field(key, value, data, prop_path, issues, stats, currency)
            
            elif strict and additional is False:
                _charge_validation_visit()
                stats["constraints_checked"] += 1
                issues.append(SchemaIssue(
                    path=prop_path,
                    issue_type="additional_property",
                    expected="no additional properties",
                    actual=key,
                    severity="ERROR",
                    message=f"Additional property '{key}' not allowed"
                ))
            
            elif isinstance(additional, dict):
                # additionalProperties is a schema
                self._validate_node(value, additional, prop_path, issues, stats, strict, currency)
        
        # minProperties
        if "minProperties" in schema:
            stats["constraints_checked"] += 1
            if len(data) < schema["minProperties"]:
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"minProperties {schema['minProperties']}",
                    actual=f"{len(data)} properties",
                    message="Object has too few properties"
                ))
        
        # maxProperties
        if "maxProperties" in schema:
            stats["constraints_checked"] += 1
            if len(data) > schema["maxProperties"]:
                issues.append(SchemaIssue(
                    path=path,
                    issue_type="constraint_violation",
                    expected=f"maxProperties {schema['maxProperties']}",
                    actual=f"{len(data)} properties",
                    message="Object has too many properties"
                ))
    
    def _check_math_field(
        self,
        field_name: str,
        value: Any,
        parent_data: Dict[str, Any],
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        currency: Optional[str] = None
    ) -> None:
        """
        Check computed fields using inline arithmetic consistency.

        For fields like 'total', 'tax', etc., verify against related fields
        with exact Decimal arithmetic: no float noise, and no rounding to the
        default context's 28 digits. A claimed amount is never rounded (#818).
        When a currency is supplied, each amount field must be written in
        its minor unit, and the computed tax (subtotal x tax_rate) is rounded
        once to it, half even, before the claimed tax is compared with it.
        """
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return
        name = field_name.lower()
        units = minor_units(currency)

        # Example: total = subtotal + tax - discount
        if name == "total":
            subtotal = parent_data.get("subtotal")
            tax_key = "tax" if "tax" in parent_data else "tax_amount"
            tax = parent_data.get(tax_key, 0)
            discount = parent_data.get("discount", 0)

            if (
                subtotal is not None
                and isinstance(subtotal, (int, float)) and not isinstance(subtotal, bool)
                and isinstance(tax, (int, float)) and not isinstance(tax, bool)
                and isinstance(discount, (int, float)) and not isinstance(discount, bool)
            ):
                stats["constraints_checked"] += 1
                expected = _exact_money(lambda: _money(subtotal) + _money(tax) - _money(discount))
                actual = _money(value)
                if actual != expected:
                    issues.append(SchemaIssue(
                        path=path,
                        issue_type="math_verification_failed",
                        expected=str(expected),
                        actual=str(actual),
                        message=f"Total mismatch: expected {expected}, got {actual}"
                    ))

        # Example: tax = subtotal * tax_rate
        elif name in ("tax", "tax_amount"):
            subtotal = parent_data.get("subtotal")
            tax_rate = parent_data.get("tax_rate")

            if (
                subtotal is not None and tax_rate is not None
                and isinstance(subtotal, (int, float)) and not isinstance(subtotal, bool)
                and isinstance(tax_rate, (int, float)) and not isinstance(tax_rate, bool)
            ):
                stats["constraints_checked"] += 1
                expected = _exact_money(lambda: _money(subtotal) * _money(tax_rate))
                rounded = ""
                if units is not None:
                    expected = _round_computed_tax(expected, units)
                    rounded = f" (subtotal x tax_rate, rounded half even to {units} places)"
                actual = _money(value)
                if actual != expected:
                    issues.append(SchemaIssue(
                        path=path,
                        issue_type="math_verification_failed",
                        expected=str(expected),
                        actual=str(actual),
                        message=f"Tax mismatch: expected {expected}{rounded}, got {actual}"
                    ))

    def _check_amounts_in_minor_units(
        self,
        data: Any,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        currency: str,
    ) -> None:
        """With a currency, check every amount field in the instance against
        its minor unit, declared by the schema or not, at any depth, once,
        whether or not math delegation is on. It runs outside schema
        validation, so it never decides whether a subschema matches (#818,
        #831 review). Each container is visited once."""
        if not isinstance(data, (dict, list, tuple)):
            return  # a scalar root has no amount field
        pending = deque([(data, "$")])
        seen = set()
        while pending:
            node, path = pending.popleft()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if isinstance(node, dict):
                self._check_tax_claims_agree(node, path, issues, stats)
            for item_path, key, value in _children(node, path):
                if isinstance(key, str):
                    self._check_minor_unit(key, value, item_path, issues, stats, currency)
                # Queue containers only: a long array of scalars adds no
                # entry per item (#831 review).
                if isinstance(value, (dict, list, tuple)):
                    pending.append((value, item_path))

    def _check_tax_claims_agree(
        self, node: Dict[str, Any], path: str,
        issues: List[SchemaIssue], stats: Dict[str, int],
    ) -> None:
        """An ERROR when an object gives both ``tax`` and ``tax_amount`` as
        numbers and they differ: two tax claims that differ cannot both be
        right, and a total check reads only one of them (#831 review)."""
        tax, alias = node.get("tax"), node.get("tax_amount")
        if not (is_number(tax) and is_number(alias)):
            return
        stats["constraints_checked"] += 1
        claimed, alias_claimed = _money(tax), _money(alias)
        # compare() is exact for any length, unlike a subtraction in the
        # 400-digit context (#831 review).
        if claimed.compare(alias_claimed).is_zero():
            return
        issues.append(SchemaIssue(
            path=f"{path}.tax_amount",
            issue_type="math_verification_failed",
            expected=str(claimed),
            actual=str(alias_claimed),
            message="tax and tax_amount disagree: an amount claims one tax",
        ))

    def _check_minor_unit(
        self,
        field_name: str,
        value: Any,
        path: str,
        issues: List[SchemaIssue],
        stats: Dict[str, int],
        currency: Optional[str],
    ) -> None:
        """An ERROR when an amount field (subtotal, tax, tax_amount, discount,
        total) written as an int or a float is finer than the currency's
        minor unit (#818). Nothing to check without a listed currency; a
        value that is not a number is not read as an amount by any check."""
        units = minor_units(currency)
        if units is None or field_name.lower() not in _MONEY_AMOUNT_FIELDS:
            return
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return
        stats["constraints_checked"] += 1
        problem = _minor_unit_problem(_money(value), units)
        if problem is not None:
            issues.append(SchemaIssue(
                path=path,
                issue_type="currency_precision",
                expected=f"at most {units} decimal places for {currency}",
                actual=problem,
                message=f"Amount is finer than the minor unit of {currency}",
            ))

    def _check_ucp_business_rules(
        self,
        transaction: Dict[str, Any],
        currency: str,
        issues: List[Dict[str, Any]]
    ) -> None:
        """Run UCP-specific consistency checks (computed tax and total).

        ``currency`` is the effective currency, already resolved by the caller
        from the transaction's declared ``currency`` field (or the argument),
        and known to have a minor unit.
        """
        # The minor unit of each amount is checked by the base check's pass
        # over the whole instance (any finer amount makes it invalid, and
        # these rules then do not run), with math delegation on or off.
        self._check_ucp_computed_tax(transaction, currency, issues)
        self._check_ucp_computed_total(transaction, currency, issues)

    def _check_ucp_computed_tax(
        self,
        transaction: Dict[str, Any],
        currency: str,
        issues: List[Dict[str, Any]]
    ) -> None:
        """Verify each tax the transaction claims. With a tax rate, ``tax``
        and ``tax_amount`` each must be subtotal x tax_rate, rounded once to
        the minor unit half even. It holds with math delegation off, as the
        total check does (#818, #831 review)."""
        claims = [
            (key, transaction[key]) for key in ("tax", "tax_amount")
            if key in transaction and is_number(transaction[key])
        ]
        # Two claims that differ are refused by the base check's pass over
        # the instance, before these rules run.
        subtotal, rate = transaction.get("subtotal"), transaction.get("tax_rate")
        # No tax claimed: nothing to compare, so nothing is computed.
        if not claims or "tax_rate" not in transaction or not (is_number(subtotal) and is_number(rate)):
            return
        units = minor_units(currency)
        expected = _round_computed_tax(_exact_money(lambda: _money(subtotal) * _money(rate)), units)
        for key, tax in claims:
            actual = _money(tax)
            if actual != expected:
                issues.append({
                    "path": f"$.{key}",
                    "type": "math_verification_failed",
                    "expected": str(expected),
                    "actual": str(actual),
                    "severity": "ERROR",
                    "message": (
                        f"Tax mismatch: {subtotal} x {rate} = {expected} {currency} "
                        f"(rounded half even to {units} places), got {actual}"
                    )
                })

    def _check_ucp_computed_total(
        self,
        transaction: Dict[str, Any],
        currency: str,
        issues: List[Dict[str, Any]]
    ) -> None:
        """Verify total = subtotal + tax - discount exactly. Neither side is
        rounded: each amount is in the currency's minor unit, so their sum
        is too, and the claimed total must equal it (#818)."""
        subtotal = transaction.get("subtotal", 0)
        tax = transaction.get(_ucp_tax_key(transaction), 0)
        discount = transaction.get("discount", 0)
        total = transaction.get("total", 0)

        expected_total = _exact_money(lambda: _money(subtotal) + _money(tax) - _money(discount))
        actual = _money(total)

        if actual != expected_total:
            issues.append({
                "path": "$.total",
                "type": "math_verification_failed",
                "expected": str(expected_total),
                "actual": str(actual),
                "severity": "ERROR",
                "message": (
                    f"Total mismatch: {subtotal} + {tax} - {discount} = "
                    f"{expected_total} {currency}, got {actual}"
                )
            })

    @_reads_its_options_once
    def verify_ucp_transaction(
        self,
        transaction: Dict[str, Any],
        currency: str = "USD"
    ) -> DiagnosticResult:
        """
        Verify a commerce transaction in QWED's flat format: decimal amounts
        in major units (``subtotal``, ``tax`` or ``tax_amount``,
        ``discount``, ``total``, with a positive ``discount``) and an
        optional ``tax_rate``. This is not
        the wire format of a Universal Commerce Protocol checkout, whose
        amounts are integers in minor units in a ``totals[]`` array.

        Validations:
        1. Every amount, int or float, is in the currency's minor unit (ISO
           4217): a finer one is an ERROR. No claim is rounded.
        2. ``tax`` and ``tax_amount``, when both are given, agree.
        3. Total = Subtotal + Tax - Discount, exactly (``tax_amount`` when
           there is no ``tax``).
        4. Each tax claim = Subtotal x Tax rate, rounded once to the minor
           unit, half even (QWED's choice, named in the evidence; UCP sets
           none).
        5. All amounts >= 0, and required fields present.
        Rules 1 to 4 hold with math delegation off too.

        Args:
            transaction: Transaction data.
            currency: Currency code, used when the transaction declares none.
            
        Returns:
            DiagnosticResult:
            - VERIFIED when the transaction deterministically conforms to the
              UCP schema and arithmetic rules, with proof_ref binding the
              schema + instance evidence.
            - Passed through BLOCKED when the schema itself cannot be parsed
              or validation errors occur.
            - UNVERIFIABLE (constraint_id schema_verifier.unknown_currency)
              when the currency is not listed, so no amount is assumed to
              have two decimal places.
        """
        schema = {
            "type": "object",
            "required": ["subtotal", "total"],
            "properties": {
                "subtotal": {"type": "number", "minimum": 0},
                "tax": {"type": "number", "minimum": 0},
                # Read when there is no ``tax``, so held to the same rules.
                "tax_amount": {"type": "number", "minimum": 0},
                "tax_rate": {"type": "number", "minimum": 0, "maximum": 1},
                "discount": {"type": "number", "minimum": 0},
                "total": {"type": "number", "minimum": 0},
                "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["name", "price", "quantity"],
                        "properties": {
                            "name": {"type": "string"},
                            "price": {"type": "number", "minimum": 0},
                            "quantity": {"type": "integer", "minimum": 1}
                        }
                    }
                }
            }
        }
        
        try:
            # The base check, the arithmetic and the evidence read one copy.
            transaction = _as_json_bounded(transaction, _MAX_WORK_NODES)
        except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected error
            message = (
                "UCP transaction verification blocked: "
                "input exceeds the validation work limit"
                if isinstance(exc, WorkLimitExceeded)
                else "UCP transaction verification blocked: "
                "an unexpected validation error occurred"
            )
            return DiagnosticResult.blocked(
                message,
                {
                    "constraint_id": _CONSTRAINT_ID_VALIDATION_ERROR,
                    "error_type": type(exc).__name__,
                },
            )

        # The transaction may declare its own currency (e.g. "JPY"). Resolve
        # the effective currency ONCE so validation, developer fields, and
        # proof evidence all report and use the same value — otherwise the
        # reported currency would contradict the precision rules actually
        # applied (CodeRabbit/Sentry/Greptile). Guard for non-dict payloads.
        declared_currency = (
            transaction.get("currency") if issubclass(type(transaction), dict) else None
        )
        effective_currency = (
            declared_currency if issubclass(type(declared_currency), str) else currency
        )
        if minor_units(effective_currency) is None:
            return _unknown_currency(
                effective_currency,
                "UCP transaction verification",
                transaction_type="UCP",
            )

        result = self.verify(transaction, schema, strict=False, currency=effective_currency)
        # Fail closed: pass through BLOCKED results as-is. Every other path
        # (whether the base verdict was valid or a deterministic violation)
        # must still produce UCP-shaped developer_fields (transaction_type,
        # currency, ucp constraint ids) so downstream consumers never hit a
        # KeyError.
        if not result.is_verified:
            return result
        
        # Additional UCP-specific checks (issue dicts, JSON-safe).
        # Base violations are preserved — they are already structured issues.
        issues = list(result.developer_fields["issues"])
        base_valid = result.developer_fields.get("is_valid", True)
        
        # Only run UCP arithmetic when the mapping is usable — the base schema
        # already flagged unusable types, and arithmetic would otherwise raise
        # TypeError/AttributeError.
        if base_valid and isinstance(transaction, dict):
            try:
                self._check_ucp_business_rules(transaction, effective_currency, issues)
            except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected error
                return DiagnosticResult.blocked(
                    "UCP transaction verification blocked: an unexpected validation error occurred",
                    {
                        "constraint_id": _CONSTRAINT_ID_VALIDATION_ERROR,
                        "error_type": type(exc).__name__,
                    },
                )
        
        is_valid = len([i for i in issues if i.get("severity") == "ERROR"]) == 0
        
        developer_fields = {
            "constraint_id": (
                _CONSTRAINT_ID_UCP_VALID if is_valid
                else _CONSTRAINT_ID_UCP_VIOLATION
            ),
            "is_valid": is_valid,
            "issues": issues,
            "transaction_type": "UCP",
            "currency": effective_currency,
            "summary": {
                "total_issues": len(issues),
                "errors": sum(1 for i in issues if i.get("severity") == "ERROR"),
                "warnings": sum(1 for i in issues if i.get("severity") == "WARNING")
            },
        }
        
        try:
            ucp_evidence = {
                "schema": schema,
                "instance": transaction,
                "verdict": "VALID" if is_valid else "INVALID",
                "issues": issues,
                # As the base check above was run: not strict, in this currency.
                **self._options_evidence(False, effective_currency),
            }
            proof_data = _evidence_proof_data(ucp_evidence, plain=True)
        except ValueError as exc:
            return DiagnosticResult.blocked(
                "UCP transaction verification blocked: proof evidence could not be normalized",
                {
                    "constraint_id": _CONSTRAINT_ID_VALIDATION_ERROR,
                    "error_type": type(exc).__name__,
                },
            )
        
        agent_message = (
            "UCP transaction conforms to the declared schema."
            if is_valid else
            "UCP transaction does not conform to the declared schema "
            f"({developer_fields['summary']['errors']} violation(s) detected)."
        )
        
        return _verified_or_blocked(
            "UCP transaction verification blocked: proof evidence could not be normalized",
            agent_message=agent_message,
            developer_fields=developer_fields,
            evidence=ucp_evidence,
            evidence_json=proof_data,
        )

    def to_verification_context(self, result: "DiagnosticResult", query: str, attestation_token: Optional[str] = None) -> "VerificationContextDocument":
        """Map a DiagnosticResult to a Verification Context v1.0 document."""
        from .verification_context_bridge import verification_context_from_diagnostic_result
        return verification_context_from_diagnostic_result(
            result,
            formal_statement=query,
            attestation_token=attestation_token,
            verifier="SchemaVerifier",
        )



