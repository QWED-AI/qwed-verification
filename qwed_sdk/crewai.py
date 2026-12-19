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

import asyncio
import contextvars
import copy
import dataclasses
import datetime
import decimal
import enum
import functools
import inspect
import ipaddress
import json
import operator
import pathlib
import threading
import typing
import uuid
import warnings
from typing import Any, Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field

try:
    from pydantic import TypeAdapter as _TypeAdapter
    from pydantic.fields import FieldInfo as _FieldInfo
except ImportError:  # pragma: no cover - pydantic is a dependency
    _TypeAdapter = _FieldInfo = None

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
    from pydantic import PrivateAttr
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


# The QWED server used when no base_url is given.
DEFAULT_BASE_URL = "http://localhost:8000"


class QWEDVerificationBlocked(Exception):
    """Raised under ``VerificationConfig(block_on_failure=True)`` when QWED
    did not verify an output, UNVERIFIABLE included, or when a run could not
    be checked (streaming, a tool that is not a QWED tool). ``results`` holds
    the record of that output, as in ``verification_results``."""

    def __init__(self, results: Dict[str, Any]):
        self.results = results
        reason = results.get("reason")
        super().__init__(
            f"QWED did not verify the output ({results.get('status')}"
            + (f": {reason}" if reason else "") + ")"
        )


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
            base_url=base_url or DEFAULT_BASE_URL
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
    """Configuration for agent verification.

    ``block_on_failure=True`` makes the agent a gate: each output of its
    tasks and of ``kickoff`` is sent to QWED, and one QWED did not verify
    raises ``QWEDVerificationBlocked`` instead of being returned. The agent
    may then use only the QWED tools, and a run that streams is refused.
    ``auto_correct`` has no effect.
    """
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
    # A structured output's fields its normal serialization leaves out
    # (exclude=True, or an exclude_if true for the value) may hold what
    # should not leave the process. They are sent to the QWED server only
    # when this is True; otherwise an output with one blocks, since it
    # cannot be checked in full (#821).
    send_excluded_fields: bool = False

    def __post_init__(self):
        if self.auto_correct:
            # Nothing ever read it: no output was corrected.
            warnings.warn(
                "VerificationConfig(auto_correct=True) has no effect: an output "
                "is never replaced. Use block_on_failure=True to stop an output "
                "QWED did not verify.",
                DeprecationWarning,
                stacklevel=3,
            )


_QWED_TOOL_TYPES = (QWEDVerificationTool, QWEDMathTool, QWEDCodeTool, QWEDSQLTool)

# The agent options that give an agent tools other than the QWED ones.
_OTHER_TOOL_OPTIONS = ("mcps", "apps", "allow_delegation", "allow_code_execution")
_NOT_QWED_TOOLS = "tools that are not QWED tools: "
# The agent options that hand the model's text to the caller's code during a
# run, before the output is checked.
_EARLY_OUTPUT_OPTIONS = ("step_callback", "callbacks")
_EARLY_OUTPUT = "callbacks that get the model's text before it is checked: "
# CrewAI saves the model's text to memory, and an artifact of kickoff,
# before it returns the output, so before it is checked.
_EARLY_SAVE = "CrewAI saves the output before it is checked: "
# kickoff(messages, response_format, input_files, from_checkpoint, artifact)
_KICKOFF_ARTIFACT_POSITION = 4


def _any_memory(memory: Any) -> bool:
    # An agent's own memory, read-only too: kickoff sends the output to
    # its extract_memories (a model call) without looking at read_only.
    return memory is not None and memory is not False


def _writable_memory(memory: Any) -> bool:
    # A crew's memory: the task executor saves nothing to a read-only one.
    return _any_memory(memory) and not getattr(memory, "read_only", False)


def _is_qwed_tool(tool: Any) -> bool:
    # The exact classes: a subclass can run anything in its _run.
    return type(tool) in _QWED_TOOL_TYPES


def _other_tools(tools: Any) -> List[str]:
    return [
        str(getattr(tool, "name", type(tool).__name__))
        for tool in (tools or [])
        if not _is_qwed_tool(tool)
    ]


def _output_text(result: Any) -> str:
    if isinstance(result, str):
        return result
    raw = getattr(result, "raw", None)
    if isinstance(raw, str):
        return raw
    if hasattr(result, "model_dump_json"):
        return result.model_dump_json()
    return str(result)


class UnreadableOutput(Exception):
    """A structured output QWED cannot read in full, so it cannot say it
    checked it: a value of a type outside the ones it reads
    (``status`` UNVERIFIABLE), or an error while reading it (``status``
    ERROR, the error on the exception chain). Under ``block_on_failure``
    it becomes ``QWEDVerificationBlocked``."""

    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


# The structured types QWED reads, beside text, numbers, booleans, None,
# lists, tuples, sets, dicts, pydantic models and dataclasses. Each has
# one text, the same in every process. Any other type is refused: its str
# or repr need not hold all of it, and may hold a memory address.
_AS_TEXT: tuple = (decimal.Decimal, uuid.UUID, pathlib.PurePath,
                   ipaddress.IPv4Address, ipaddress.IPv6Address,
                   ipaddress.IPv4Network, ipaddress.IPv6Network,
                   ipaddress.IPv4Interface, ipaddress.IPv6Interface,
                   datetime.timedelta)
# A secret is refused too: only its mask could be checked, and the caller
# could still read the value it hides with get_secret_value().
_SECRETS: tuple = ()
try:
    from pydantic import SecretBytes, SecretStr
    from pydantic_core import MultiHostUrl, Url
    _AS_TEXT += (Url, MultiHostUrl)
    _SECRETS += (SecretStr, SecretBytes)
except ImportError:  # pragma: no cover - pydantic is a dependency
    pass
try:
    # The base of every pydantic secret, Secret[T] too (pydantic 2.7+).
    from pydantic.types import _SecretBase
    _SECRETS += (_SecretBase,)
except ImportError:  # pragma: no cover - older pydantic has no Secret[T]
    pass
try:
    # Pydantic's URL types (AnyUrl, HttpUrl and the others) share these
    # base classes since pydantic 2.10.
    from pydantic.networks import _BaseMultiHostUrl, _BaseUrl
    _AS_TEXT += (_BaseUrl, _BaseMultiHostUrl)
except ImportError:  # pragma: no cover - older pydantic uses pydantic_core's Url
    pass



# What happens to a field serialization leaves out (#821).
EXCLUDED_REFUSE = "refuse"  # the output cannot be checked in full
EXCLUDED_OMIT = "omit"      # left out of the text, when nothing blocks
EXCLUDED_SEND = "send"      # sent, with the caller's consent
_EXCLUDED_POLICY: contextvars.ContextVar = contextvars.ContextVar("qwed_excluded_fields", default=EXCLUDED_REFUSE)
# How many excluded fields were left out so far in this structured_text.
_OMITTED: contextvars.ContextVar = contextvars.ContextVar("qwed_omitted_fields", default=None)


def _excluded_policy(send_excluded_fields: bool, block_on_failure: bool) -> str:
    if send_excluded_fields:
        return EXCLUDED_SEND
    return EXCLUDED_REFUSE if block_on_failure else EXCLUDED_OMIT


def _is_excluded(info: Any, value: Any, where: str) -> bool:
    """Whether serialization leaves a field out: exclude=True, or an
    exclude_if (pydantic 2.12+) that is true for its value, as pydantic
    calls it when it serializes. A predicate that raises counts as true;
    where the output is refused, the refusal is an ERROR that keeps it."""
    if getattr(info, "exclude", None) is True:
        return True
    exclude_if = getattr(info, "exclude_if", None)
    if not callable(exclude_if):
        return False
    try:
        return bool(exclude_if(value))
    except Exception as error:
        if _EXCLUDED_POLICY.get() == EXCLUDED_REFUSE:
            raise UnreadableOutput(
                "ERROR", f"the exclude_if of {where} could not be evaluated ({type(error).__name__})",
            ) from error
        return True


class _Declared:
    """A field's exclude and exclude_if, wherever they were declared."""

    __slots__ = ("exclude", "exclude_if")

    def __init__(self, exclude: Any, exclude_if: Any) -> None:
        self.exclude = exclude
        self.exclude_if = exclude_if


class _AnyOf:
    """Several declarations of one field: excluded if any excludes it."""

    __slots__ = ("exclude", "exclude_if")

    def __init__(self, declarations: List[Any]) -> None:
        self.exclude = True if any(getattr(item, "exclude", None) is True for item in declarations) else None
        predicates = [item.exclude_if for item in declarations if callable(getattr(item, "exclude_if", None))]
        self.exclude_if = (lambda value: any(bool(check(value)) for check in predicates)) if predicates else None


# The built core schemas of the pydantic classes read so far in one
# structured_text call. A standard dataclass nested in one may resolve only
# there (a type alias defined beside both, in a function); a parent's
# fields are always read before what they hold, on every path.
_SEEN_SCHEMAS: contextvars.ContextVar[Optional[list]] = contextvars.ContextVar("qwed_seen_schemas", default=None)


def _note_schema(cls: type) -> None:
    seen = _SEEN_SCHEMAS.get()
    schema = vars(cls).get("__pydantic_core_schema__")
    # Not built (a mock), not a pydantic class, or outside structured_text.
    if seen is not None and isinstance(schema, dict) and not any(schema is other for other in seen):
        seen.append(schema)


def _dataclass_args(node: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The dataclass-args node of a dataclass schema node, through the
    validator wrappers (function-before, function-wrap...) around it;
    None when there is none."""
    inner = node.get("schema")
    while isinstance(inner, dict):
        if inner.get("type") == "dataclass-args":
            return inner
        inner = inner.get("schema")
    return None


def _exclusions_in(schema: Any, klass: type) -> Optional[Dict[str, Any]]:
    """The exclude and exclude_if of a standard dataclass's fields as a
    core schema has them, which is what serialization uses; None when the
    schema does not hold the dataclass's fields. Every node for the class
    counts (inline and under definitions); one whose fields cannot be read
    adds nothing, and the class is known only if one can be read."""
    pending, found, visited = [schema], None, set()
    while pending:
        node = pending.pop()
        if not isinstance(node, (list, dict)) or id(node) in visited:
            continue
        # Each container once: a schema holds field defaults, which may be
        # a list or dict that contains itself.
        visited.add(id(node))
        if isinstance(node, list):
            pending.extend(node)
            continue
        args = _dataclass_args(node) if node.get("type") == "dataclass" and node.get("cls") is klass else None
        if args is not None:
            found = _merged(found, {item["name"]: _Declared(item.get("serialization_exclude"),
                                                             item.get("serialization_exclude_if"))
                                    for item in args.get("fields", ())})
        pending.extend(node.values())
    return found


def _merged(first: Optional[Dict[str, Any]], second: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Two descriptions of one dataclass's fields: a field is excluded if
    either excludes it."""
    if first is None or second is None:
        return second if first is None else first
    merged = dict(first)
    for name, declared in second.items():
        merged[name] = _AnyOf([merged[name], declared]) if name in merged else declared
    return merged


def _schema_exclusions(klass: type) -> Optional[Dict[str, Any]]:
    """What a standard dataclass excludes, by pydantic's own schema for it;
    None when pydantic cannot build one, or it does not hold the fields."""
    try:
        schema = _TypeAdapter(klass).core_schema
    except Exception:
        return None
    return _exclusions_in(schema, klass)


def _field_declarations(item: Any, hint: Any) -> List[Any]:
    """Every place a standard dataclass field can declare exclude or
    exclude_if: a Field as its default, each Field in Annotated, and its
    metadata. An annotation written as a string is not evaluated here;
    pydantic's schema has it."""
    found = []
    if _FieldInfo is None:
        return found
    if isinstance(item.default, _FieldInfo):
        found.append(item.default)
    if typing.get_origin(hint) is typing.Annotated:
        found.extend(extra for extra in typing.get_args(hint)[1:] if isinstance(extra, _FieldInfo))
    metadata = item.metadata or {}
    if "exclude" in metadata or "exclude_if" in metadata:
        found.append(_Declared(metadata.get("exclude"), metadata.get("exclude_if")))
    return found


def _combined_declarations(klass: type, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """What a standard dataclass excludes of its fields: by the schema, and
    by every declaration of each field, so one missed by another counts."""
    found = {}
    for name, item in vars(klass)["__dataclass_fields__"].items():
        declarations = _field_declarations(item, item.type)
        if schema and name in schema:
            declarations.append(schema[name])
        if declarations:
            found[name] = _AnyOf(declarations)
    return found


class _Undescribed(Exception):
    """pydantic could not describe a standard dataclass (yet)."""


@functools.lru_cache(maxsize=256)
def _cached_own_exclusions(klass: type) -> Dict[str, Any]:
    # Raises when pydantic cannot describe the class, so that a failure is
    # not cached (lru_cache keeps no raise): a forward reference may
    # resolve before the next check.
    schema = _schema_exclusions(klass)
    if schema is None:
        raise _Undescribed(klass.__qualname__)
    return schema


def _own_exclusions(klass: type) -> Optional[Dict[str, Any]]:
    """What a standard dataclass's own schema excludes; None, and asked
    again next time, when pydantic cannot describe it."""
    try:
        return _cached_own_exclusions(klass)
    except _Undescribed:
        return None


def _stdlib_dataclass_declarations(klass: type) -> Tuple[bool, Dict[str, Any]]:
    """Whether pydantic could describe a standard dataclass, and what it
    excludes of its fields: by its own schema and by the schema of every
    model read so far that holds it, which may resolve what its own cannot,
    so that a field one of them excludes counts."""
    found = _own_exclusions(klass)
    for schema in _SEEN_SCHEMAS.get() or ():
        found = _merged(found, _exclusions_in(schema, klass))
    return found is not None, _combined_declarations(klass, found)


_stdlib_dataclass_declarations.cache_clear = _cached_own_exclusions.cache_clear  # type: ignore[attr-defined]


def _declared_fields(cls: type) -> List[Dict[str, Any]]:
    """The fields each pydantic class in ``cls``'s MRO declares. A parent
    model serializes a subclass instance by the schema of the field's
    declared type, which may be any of these, so a field excluded in one of
    them may be left out of what the parent sends."""
    found = []
    for klass in inspect.getmro(cls):
        own = vars(klass)
        fields = own.get("__pydantic_fields__") or own.get("model_fields")
        if isinstance(fields, dict) and fields:
            found.append(fields)
            continue
        if isinstance(own.get("__dataclass_fields__"), dict):
            # Without pydantic no schema builds, so this refuses too.
            described, declared = _stdlib_dataclass_declarations(klass)
            if not described and _EXCLUDED_POLICY.get() != EXCLUDED_SEND:
                raise UnreadableOutput(
                    "UNVERIFIABLE",
                    f"pydantic could not describe the fields of {klass.__qualname__}, so which of them its "
                    "serialization leaves out is not known; it is sent only with send_excluded_fields=True",
                )
            found.append(declared)
    # A computed field takes no exclude in pydantic 2.12 to 2.14; one that
    # does is treated the same.
    computed = getattr(cls, "model_computed_fields", None)
    if isinstance(computed, dict) and computed:
        found.append(computed)
    return found


def _without_excluded(cls: type, data: Dict[str, Any]) -> Dict[str, Any]:
    """The fields of a pydantic model or dataclass as the policy allows: a
    field serialization leaves out (exclude=True, exclude_if), in this class
    or a pydantic base class, is kept only with consent."""
    # Noted before what the fields hold is read, on every path that reads
    # them, so a dataclass nested in this class can be described by it.
    _note_schema(cls)
    excluded = []
    for fields in _declared_fields(cls):
        for name, info in fields.items():
            if name in data and name not in excluded and _is_excluded(info, data[name], f"{cls.__qualname__}.{name}"):
                excluded.append(name)
    if not excluded:
        return data
    policy = _EXCLUDED_POLICY.get()
    if policy == EXCLUDED_SEND:
        return data
    if policy == EXCLUDED_REFUSE:
        raise UnreadableOutput(
            "UNVERIFIABLE",
            f"{cls.__qualname__}.{excluded[0]} is excluded from serialization (exclude=True or exclude_if), "
            "so it is not sent to the QWED server without send_excluded_fields=True, and the output "
            "cannot be checked in full",
        )
    omitted = _OMITTED.get()
    if omitted is not None:
        omitted[0] += len(excluded)
    return {name: item for name, item in data.items() if name not in excluded}


class _Unordered(list):
    """The items of a set, sorted: their order in the set follows the hash
    seed, so it carries nothing."""


def _model_fields(value: Any) -> Dict[str, Any]:
    """Every field of a pydantic model, read from the instance: the
    declared ones (a RootModel's as "root"), the extra ones (extra="allow")
    and the computed ones. A field its serialization leaves out is kept
    only as the policy allows (#821)."""
    data = dict(vars(value))
    data.update(getattr(value, "__pydantic_extra__", None) or {})
    for name in getattr(type(value), "model_computed_fields", None) or {}:
        data.setdefault(name, operator.attrgetter(name)(value))
    return _without_excluded(type(value), data)


def _dataclass_fields(value: Any) -> Dict[str, Any]:
    """Every field of a dataclass instance. Not its repr, which leaves out
    a field declared with repr=False; not vars alone, which misses a field
    kept in slots or on the class; not asdict, which copies every value."""
    data = dict(vars(value)) if hasattr(value, "__dict__") else {}
    for item in dataclasses.fields(value):
        try:
            data[item.name] = operator.attrgetter(item.name)(value)
        except AttributeError:
            # A field with init=False and no default that was never set.
            continue
    # A pydantic dataclass declares its fields as a model does.
    return _without_excluded(type(value), data)


def _serialized(value: Any) -> List[Any]:
    """What the model gives when serialized, in Python and in JSON mode: a
    field_serializer or model_serializer can change or add to it, in one
    mode only (when_used="json"). A mode that fails raises: what a caller
    would get from it was not checked."""
    dump = getattr(value, "model_dump", None)
    if not callable(dump):
        return []
    return [dump(mode=mode) for mode in ("python", "json")]


def _covered(serialized: Any, read: Any) -> bool:
    """Whether every serialized value is already among the fields read."""
    if isinstance(serialized, dict):
        return isinstance(read, dict) and all(
            key in read and _covered(item, read[key]) for key, item in serialized.items()
        )
    if isinstance(serialized, list):
        if not isinstance(read, list) or len(serialized) != len(read):
            return False
        # In order, also against a set's sorted items: a list JSON mode
        # makes from a set is sorted by now, and one a serializer returns
        # keeps the order the caller gets, so it is checked in that order.
        return all(_covered(a, b) for a, b in zip(serialized, read))
    # Compared as the text that is checked: == can return something other
    # than a bool, and 1 == True although the texts differ.
    return _canonical(serialized) == _canonical(read)


def _source_value(source: Any) -> Any:
    """What a serialized form is made from, as plain containers: a model or
    dataclass as its fields, an enum as its value, a RootModel as its root."""
    if isinstance(source, enum.Enum):
        return _source_value(source.value)
    if isinstance(getattr(type(source), "model_fields", None), dict):
        if getattr(type(source), "__pydantic_root_model__", False):
            return _source_value(vars(source).get("root"))
        return _model_fields(source)
    if dataclasses.is_dataclass(source) and not isinstance(source, type):
        return _dataclass_fields(source)
    return source


def _aligned_mapping(form: Dict[str, Any], source: Dict[Any, Any]) -> Dict[str, Any]:
    if all(isinstance(key, str) for key in source):
        # A key the Python form does not have (a serializer added it in
        # JSON mode only) keeps its list as serialized: nothing ties it to
        # a set, and its order may mean something (a ranking).
        return {key: _aligned(item, source.get(key)) for key, item in form.items()}
    if len(form) != len(source):
        return form
    # Keys that are not text: pydantic writes them as text, its own way, in
    # the mapping's order, so they are paired by position.
    return {key: _aligned(item, other) for (key, item), other in zip(form.items(), source.values())}


def _aligned_pair(entry: Any, source: Any) -> Any:
    # A mapping with keys that are not text is read as [key, value] pairs.
    if isinstance(entry, list) and len(entry) == 2:
        return [entry[0], _aligned(entry[1], source)]
    return _aligned(entry, source)


def _aligned(form: Any, source: Any) -> Any:
    """The JSON form of a model, with each list JSON mode made from a set
    sorted, so that it gives the same text in every process. It is matched
    with the Python form, which keeps a set a set: a mapping by key, or by
    position when its keys are not text. A list that is a list in the
    Python form too came from a serializer, and keeps its order, which may
    mean something; the caller gets it in that order."""
    source = _source_value(source)
    if isinstance(source, (set, frozenset)) and isinstance(form, list):
        return sorted(form, key=_canonical)
    if isinstance(form, dict) and isinstance(source, dict):
        return _aligned_mapping(form, source)
    if isinstance(form, list) and isinstance(source, dict) and len(form) == len(source):
        return [_aligned_pair(entry, other) for entry, other in zip(form, source.values())]
    if isinstance(form, list) and isinstance(source, (list, tuple)) and len(form) == len(source):
        return [_aligned(a, b) for a, b in zip(form, source)]
    return form


# How the JSON form under a key is matched. A list is sorted only where it
# is known that JSON mode made it from a set. Whatever a serializer
# returns keeps its order, which is the order the caller gets: in any
# mode, since a serializer can read info.mode and return a set in Python
# mode and an ordered list in JSON mode.
_PLAIN = "plain"  # no serializer: matched with the instance
_KEEP = "keep"    # a serializer, or a key that cannot be placed: as is
_TYPED = "typed"  # a serializer inside the field's type: walked by that type
_SERIALIZER_TYPES = ("PlainSerializer", "WrapSerializer")


def _stricter(first: Optional[str], second: str) -> str:
    order = (None, _PLAIN, _TYPED, _KEEP)
    return first if order.index(first) > order.index(second) else second


# A generic type alias whose arguments cannot be put in its body.
_UNRESOLVED = object()


def _filled_alias(origin: Any, args: tuple) -> Any:
    """A generic alias's body with each declared parameter replaced by its
    own argument, or _UNRESOLVED."""
    body, params = origin.__value__, tuple(getattr(origin, "__type_params__", ()) or ())
    if not params:
        return body
    # The body takes its parameters in the order they appear in it, which
    # need not be the alias's declared order.
    order = tuple(getattr(body, "__parameters__", ()) or ())
    if len(args) != len(params) or not set(order) <= set(params):
        return _UNRESOLVED
    given = dict(zip(params, args))
    for param in params:
        # By identity: the body need not be hashable (Annotated metadata).
        if body is param:
            # The body is one of the parameters itself (Identity[T] = T).
            return given[param]
    try:
        return body[tuple(given[param] for param in order)] if order else body
    except (TypeError, IndexError, KeyError):
        return _UNRESOLVED


def _alias_body(annotation: Any) -> Any:
    """The type a type alias (type X = ..., TypeAliasType) stands for; a
    generic alias (X[int]) by its filled-in body, or _UNRESOLVED when that
    cannot be made, or would lose a serializer given in an argument."""
    origin = typing.get_origin(annotation)
    if type(origin).__name__ == "TypeAliasType":
        args = typing.get_args(annotation)
        resolved = _filled_alias(origin, args)
        if resolved is not _UNRESOLVED and any(_holds_serializer(a) for a in args) and not _holds_serializer(resolved):
            return _UNRESOLVED
        return resolved
    if type(annotation).__name__ == "TypeAliasType":
        return annotation.__value__
    return annotation


def _holds_serializer(annotation: Any, seen: frozenset = frozenset()) -> bool:
    """Whether a serializer is attached anywhere in a type, an item type
    too (list[Annotated[set, PlainSerializer(...)]])."""
    if type(annotation).__name__ in _SERIALIZER_TYPES:
        return True
    if id(annotation) in seen:
        return False
    origin = typing.get_origin(annotation)
    if type(origin).__name__ == "TypeAliasType":
        if id(origin) in seen:
            # A generic alias that holds itself: each expansion is a new
            # object, so it is not walked again; its order is kept.
            return True
        seen = seen | {id(origin)}
    body = _alias_body(annotation)
    if body is _UNRESOLVED:
        # A generic alias whose arguments cannot be put in: its own
        # arguments may hold a serializer, so look at both.
        body = typing.get_origin(annotation).__value__
        args = typing.get_args(body) + typing.get_args(annotation)
        return any(_holds_serializer(arg, seen | {id(annotation)}) for arg in args)
    annotation = body
    args = getattr(annotation, "__metadata__", ()) + typing.get_args(annotation)
    return any(_holds_serializer(arg, seen | {id(annotation)}) for arg in args)


def _declared(cls: type) -> Dict[str, Any]:
    """The declared and computed fields of a pydantic class, or the type
    hints of a dataclass, by name."""
    fields = getattr(cls, "model_fields", None) or getattr(cls, "__pydantic_fields__", None)
    if isinstance(fields, dict):
        return {**fields, **(getattr(cls, "model_computed_fields", None) or {})}
    try:
        return typing.get_type_hints(cls, include_extras=True)
    except Exception:
        return {item.name: _KEEP for item in dataclasses.fields(cls)}


def _serializers_mode(metadata: Any) -> Optional[str]:
    """_KEEP when a serializer is among a type's metadata, else None."""
    return _KEEP if any(type(meta).__name__ in _SERIALIZER_TYPES for meta in metadata) else None


def _field_mode(info: Any, decorated: Optional[str]) -> tuple:
    """How a field's JSON form is matched, and the type to walk it by when
    a serializer is attached inside its type (_TYPED)."""
    if info == _KEEP:
        return _KEEP, None
    if not hasattr(info, "annotation") and not hasattr(info, "return_type"):
        annotation, metadata = info, ()  # a dataclass's type hint
    else:
        annotation = getattr(info, "annotation", None) or getattr(info, "return_type", None)
        metadata = getattr(info, "metadata", ())
    mode = _stricter(decorated, _serializers_mode(metadata) or _PLAIN)
    if mode == _PLAIN and _holds_serializer(annotation):
        return _TYPED, annotation
    return mode, None


def _aligned_annotated(form: Any, value: Any, python: Any, annotation: Any) -> Any:
    if _serializers_mode(annotation.__metadata__) == _KEEP:
        return form
    return _aligned_typed(form, value, python, typing.get_args(annotation)[0])


def _item_types(annotation: Any, origin: Any, count: int) -> Optional[list]:
    """The type of each item of a list or tuple, or None when they cannot
    be placed."""
    args = typing.get_args(annotation)
    if origin is list and args:
        return [args[0]] * count
    if origin is tuple and len(args) == 2 and args[1] is Ellipsis:
        return [args[0]] * count
    if origin is tuple and len(args) == count:
        return list(args)
    return None


def _aligned_typed_items(form: Any, value: Any, python: Any, annotation: Any, origin: Any) -> Any:
    types = _item_types(annotation, origin, len(value))
    if types is None or len(form) != len(value):
        return form
    pythons = python if isinstance(python, (list, tuple)) and len(python) == len(value) else [None] * len(value)
    return [_aligned_typed(*parts) for parts in zip(form, value, pythons, types)]


def _aligned_typed_mapping(form: Dict[str, Any], value: Dict[Any, Any], python: Any, annotation: Any) -> Any:
    item_type = typing.get_args(annotation)[1]
    python = python if isinstance(python, dict) else {}
    if all(isinstance(key, str) for key in value):
        return {key: _aligned_typed(item, value[key], python.get(key), item_type) if key in value else item
                for key, item in form.items()}
    if len(form) != len(value):
        return form
    # Keys that are not text: pydantic writes them its own way, in the
    # mapping's order, so they are paired by position.
    pythons = python.values() if len(python) == len(value) else [None] * len(value)
    return {key: _aligned_typed(item, other, other_python, item_type)
            for (key, item), other, other_python in zip(form.items(), value.values(), pythons)}


def _aligned_typed(form: Any, value: Any, python: Any, annotation: Any) -> Any:
    """A JSON form walked by its declared type, so that a serializer is
    matched where it is attached and the rest is aligned as usual. A part
    whose serializer cannot be placed keeps its order."""
    if not _holds_serializer(annotation):
        return _aligned_json(form, value, python)
    body = _alias_body(annotation)
    if body is not annotation:
        # A generic alias whose arguments cannot be put in keeps its order.
        return form if body is _UNRESOLVED else _aligned_typed(form, value, python, body)
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        return _aligned_annotated(form, value, python, annotation)
    if origin in (set, frozenset) and type(value) in (set, frozenset) and isinstance(form, list):
        # Its order is the set's, whatever its items' serializers write.
        return sorted(form, key=_canonical)
    if origin in (list, tuple) and isinstance(form, list) and isinstance(value, (list, tuple)):
        return _aligned_typed_items(form, value, python, annotation, origin)
    if origin is dict and isinstance(form, dict) and isinstance(value, dict):
        return _aligned_typed_mapping(form, value, python, annotation)
    return form


@functools.lru_cache(maxsize=512)
def _key_plan(cls: type) -> tuple:
    """How each key of a class's JSON form is matched, and whether a model
    serializer writes it (_KEEP, else None). A key is the field's name or
    its alias; a key two fields could have written cannot be placed."""
    decorators = getattr(cls, "__pydantic_decorators__", None)
    declared = _declared(cls)
    model_mode = _KEEP if getattr(decorators, "model_serializers", None) else None
    decorated: Dict[str, str] = {}
    for item in getattr(decorators, "field_serializers", {}).values():
        for name in (declared if "*" in item.info.fields else item.info.fields):
            decorated[name] = _KEEP
    claims: Dict[str, List[tuple]] = {}
    for name, info in declared.items():
        mode = _field_mode(info, decorated.get(name))
        keys = {name, getattr(info, "alias", None), getattr(info, "serialization_alias", None)} - {None}
        for key in keys:
            claims.setdefault(key, []).append((name, *mode))
    plan = {key: entries[0] if len(entries) == 1 else (None, _KEEP, None) for key, entries in claims.items()}
    return model_mode, plan


def _aligned_entry(item: Any, entry: tuple, fields: Dict[str, Any], python: Any) -> Any:
    name, mode, annotation = entry
    if mode == _KEEP:
        return item
    if name not in fields:
        # Matched with the Python form, which keeps a set a set.
        return _aligned(item, python)
    if mode == _TYPED:
        return _aligned_typed(item, fields[name], python, annotation)
    return _aligned_json(item, fields[name], python)


def _aligned_model(form: Any, value: Any, python: Any) -> Any:
    cls = type(value)
    model_mode, plan = _key_plan(cls)
    if model_mode == _KEEP:
        return form
    fields = _model_fields(value) if isinstance(getattr(cls, "model_fields", None), dict) else _dataclass_fields(value)
    if getattr(cls, "__pydantic_root_model__", False):
        return _aligned_entry(form, plan.get("root", ("root", _PLAIN, None)), fields, python)
    if not isinstance(form, dict):
        return form
    python = python if isinstance(python, dict) else {}
    # A key no field claims is an extra field (extra="allow"), by its name.
    return {key: _aligned_entry(item, plan.get(key, (key, _PLAIN, None)), fields, python.get(key))
            for key, item in form.items()}


def _aligned_json_mapping(form: Any, value: Dict[Any, Any], python: Dict[Any, Any]) -> Any:
    if isinstance(form, dict) and all(isinstance(key, str) for key in value):
        return {key: _aligned_json(item, value[key], python.get(key)) if key in value else item
                for key, item in form.items()}
    if len(form) != len(value) or len(python) != len(value):
        return form
    # Keys that are not text: pydantic writes them its own way, in the
    # mapping's order, so they are paired by position.
    pairs = zip(value.values(), python.values())
    if isinstance(form, dict):
        return {key: _aligned_json(item, *pair) for (key, item), pair in zip(form.items(), pairs)}
    return [[entry[0], _aligned_json(entry[1], *pair)] if isinstance(entry, list) and len(entry) == 2 else entry
            for entry, pair in zip(form, pairs)]


def _aligned_json(form: Any, value: Any, python: Any) -> Any:
    """The JSON form of a value, matched with the instance and with its
    Python form, so that a list JSON mode made from a set is sorted. What
    a serializer returns, in any mode and wherever it is attached, keeps
    its order: it is the order the caller gets."""
    if isinstance(value, enum.Enum):
        return _aligned_json(form, value.value, python)
    cls = type(value)
    if isinstance(getattr(cls, "model_fields", None), dict) or hasattr(cls, "__pydantic_fields__") or (
            dataclasses.is_dataclass(value) and not isinstance(value, type)):
        return _aligned_model(form, value, python)
    # Only a set itself: a subclass may serialize its own way.
    if type(value) in (set, frozenset) and isinstance(form, list):
        return sorted(form, key=_canonical)
    if isinstance(value, dict) and isinstance(python, dict) and isinstance(form, (dict, list)):
        return _aligned_json_mapping(form, value, python)
    if isinstance(form, list) and isinstance(value, (list, tuple)) and len(form) == len(value):
        pythons = python if isinstance(python, (list, tuple)) and len(python) == len(value) else [None] * len(value)
        return [_aligned_json(a, b, c) for a, b, c in zip(form, value, pythons)]
    return form


def _model(value: Any, path: frozenset) -> Any:
    omitted = _OMITTED.get()
    before = omitted[0] if omitted is not None else 0
    read = _mapping(_model_fields(value), path)
    if omitted is not None and omitted[0] > before:
        # An excluded field was left out here or below. A serialized form
        # may still hold it (a serializer, a field dumped by a base class's
        # schema), so none is sent; this happens only where nothing blocks.
        return read
    # A RootModel serializes to its root value alone.
    if getattr(type(value), "__pydantic_root_model__", False) and isinstance(read, dict):
        target = read.get("root")
    else:
        target = read
    extra: Dict[str, Any] = {}
    forms = _serialized(value)
    for form in forms:
        # The Python form keeps a set a set, which _every_field sorts. A
        # list in it, under a set field too, came from a serializer and
        # keeps its order. The JSON form is matched with the instance and
        # the Python form.
        plain = _every_field(form, path)
        if form is not forms[0]:
            plain = _aligned_json(plain, value, forms[0])
        if not _covered(plain, target):
            extra.setdefault(_canonical(plain), plain)
    if not extra:
        return read
    return {"fields": read, "serialized": list(extra.values())}


def _mapping(value: Dict[Any, Any], path: frozenset) -> Any:
    if all(isinstance(key, str) for key in value):
        return {key: _every_field(item, path) for key, item in value.items()}
    # Keys of other types are kept as pairs: 1 and "1" would collide as
    # text, and one value would not be checked.
    return [[_every_field(key, path), _every_field(item, path)] for key, item in value.items()]


def _leaf(value: Any) -> Any:
    """A value of a type that holds no other value, as plain data."""
    if value is None or isinstance(value, (str, int, float)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "backslashreplace")
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    # Before the types read as text, so that no secret is read as one.
    if isinstance(value, _SECRETS):
        raise UnreadableOutput(
            "UNVERIFIABLE",
            f"a {type(value).__qualname__} is a secret: QWED would check only its mask",
        )
    if isinstance(value, _AS_TEXT):
        return str(value)
    raise UnreadableOutput(
        "UNVERIFIABLE",
        f"a value of type {type(value).__qualname__} is not one of the structured types QWED reads",
    )


def _every_field(value: Any, path: frozenset = frozenset()) -> Any:
    """A structured value as plain data, with every field of it. A value
    that contains itself, or of any other type, raises UnreadableOutput:
    a marker in place of the inner reference would be checked, while the
    caller gets the value that contains itself."""
    if id(value) in path:
        raise UnreadableOutput("UNVERIFIABLE", f"a {type(value).__qualname__} that contains itself")
    if isinstance(value, enum.Enum):
        # Its value may be a tuple or another container.
        return _every_field(value.value, path | {id(value)})
    if isinstance(getattr(type(value), "model_fields", None), dict):
        return _model(value, path | {id(value)})
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _mapping(_dataclass_fields(value), path | {id(value)})
    if isinstance(value, dict):
        return _mapping(value, path | {id(value)})
    if isinstance(value, (set, frozenset)):
        inner = path | {id(value)}
        return _Unordered(sorted((_every_field(item, inner) for item in value), key=_canonical))
    if isinstance(value, (list, tuple)):
        inner = path | {id(value)}
        return [_every_field(item, inner) for item in value]
    return _leaf(value)


def _canonical(value: Any) -> str:
    # No default: anything that is not plain data by now raises.
    return json.dumps(value, sort_keys=True)


def structured_text(value: Any, excluded: str = EXCLUDED_REFUSE) -> str:
    """The text of a structured value, every field of it. Raises
    UnreadableOutput when a value is not one of the types QWED reads, or
    reading it fails. A field serialization leaves out (exclude=True, or an
    exclude_if true for its value) raises too (``excluded``
    EXCLUDED_REFUSE), is left out (EXCLUDED_OMIT), or is read
    (EXCLUDED_SEND). Any other ``excluded`` raises ValueError."""
    return _structured_text_counted(value, excluded)[0]


def _structured_text_counted(value: Any, excluded: str = EXCLUDED_REFUSE) -> Tuple[str, int]:
    """structured_text, and how many excluded fields it left out."""
    if excluded not in (EXCLUDED_REFUSE, EXCLUDED_OMIT, EXCLUDED_SEND):
        raise ValueError(f"excluded must be one of refuse, omit, send; got {excluded!r}")
    token = _EXCLUDED_POLICY.set(excluded)
    omitted = [0]
    counted = _OMITTED.set(omitted)
    seen = _SEEN_SCHEMAS.set([])
    try:
        return _canonical(_every_field(value)), omitted[0]
    except UnreadableOutput:
        raise
    except Exception as error:
        raise UnreadableOutput(
            "ERROR", f"the structured output could not be read ({type(error).__name__})",
        ) from error
    finally:
        _SEEN_SCHEMAS.reset(seen)
        _OMITTED.reset(counted)
        _EXCLUDED_POLICY.reset(token)


def _output_texts(result: Any, excluded: str = EXCLUDED_REFUSE) -> List[str]:
    """Every text an output carries: its text, and the structured value
    CrewAI keeps beside it (``pydantic``, ``json_dict``), which a separate
    model call may have produced and so may say something else."""
    try:
        text = _output_text(result)
        structured = [value for value in (getattr(result, "pydantic", None),) if value is not None]
        as_json = getattr(result, "json_dict", None)
        # An empty json_dict says nothing to check.
        if as_json:
            structured.append(as_json)
        projections, projected_without = [], []
        for value in structured:
            projected, omitted = _structured_text_counted(value, excluded)
            projections.append(projected)
            if omitted:
                projected_without.append(projected)
    except UnreadableOutput:
        raise
    except Exception as error:
        raise UnreadableOutput(
            "ERROR", f"the output could not be read ({type(error).__name__})",
        ) from error
    if projected_without:
        # The text, and a structured value nothing was left out of, may
        # hold what the excluded fields hold; only the projections that
        # left them out are sent (#821).
        return projected_without
    return [text] + projections


def _current_owner() -> tuple:
    """The thread and asyncio task a run belongs to."""
    try:
        task = asyncio.current_task()
    except RuntimeError:
        task = None
    return threading.get_ident(), task


class _Run:
    """One gated run of an agent: who runs it, whether it is still running,
    and the tools the hook refused during it."""

    __slots__ = ("owner", "active", "refused")

    def __init__(self) -> None:
        self.owner = _current_owner()
        self.active = True
        self.refused: List[str] = []

    def covers_this_call(self) -> bool:
        # A call is inside this run only while it runs, and in the same
        # thread and task: a task the run started gets the context too, and
        # may call the agent after the run ends.
        owner = _current_owner()
        return self.active and owner[0] == self.owner[0] and owner[1] is self.owner[1]


# The gated runs in this context, by the agent's id.
_RUNS: contextvars.ContextVar[Optional[Dict[int, _Run]]] = contextvars.ContextVar("qwed_crewai_runs", default=None)
_TOOL_HOOK = {"registered": False}


def _refuse_other_tools(context: Any) -> Optional[bool]:
    """A CrewAI before-tool-call hook: a gated agent's call of a tool that
    is not a QWED tool does not run, and blocks the agent's output."""
    agent = getattr(context, "agent", None)
    if not CREWAI_AVAILABLE or not isinstance(agent, _QWEDGatedAgent):
        return None
    if _is_qwed_tool(getattr(getattr(context, "tool", None), "_original_tool", None)):
        return None
    run = (_RUNS.get() or {}).get(id(agent))
    if run is not None and run.active:
        run.refused.append(str(getattr(context, "tool_name", "a tool")))
    return False


# The first CrewAI release with tool hooks.
_FIRST_WITH_HOOKS = (1, 5)


def _crewai_version() -> tuple:
    try:
        from importlib.metadata import version

        parts = version("crewai").split(".")[:2]
        return tuple(int("".join(ch for ch in part if ch.isdigit()) or 0) for part in parts)
    except Exception:
        # Unknown: treated as a release that has the hooks.
        return _FIRST_WITH_HOOKS


def _register_tool_hook() -> None:
    if _TOOL_HOOK["registered"]:
        return
    try:
        from crewai.hooks import register_before_tool_call_hook
    except ImportError:
        if _crewai_version() >= _FIRST_WITH_HOOKS:
            # From this release on, kickoff gives the model tools of its own
            # (files) that only the hook stops.
            raise ValueError(
                "block_on_failure=True needs CrewAI's tool hooks "
                "(crewai.hooks.register_before_tool_call_hook), which this "
                "CrewAI release should have and does not"
            ) from None
        # Releases before it have no hooks, and give the model no tools but
        # the agent's own and those of mcps and apps, which are checked
        # before each run.
        return
    register_before_tool_call_hook(_refuse_other_tools)
    _TOOL_HOOK["registered"] = True


if CREWAI_AVAILABLE:

    class _QWEDGatedAgent(Agent):
        """The CrewAI agent of ``QWEDVerifiedAgent`` under
        ``block_on_failure=True``: each output of a task or of ``kickoff``
        passes only if QWED verified it."""

        _qwed_gate: Any = PrivateAttr(default=None)

        def copy(self):
            # Crew.copy (kickoff_for_each) copies its agents.
            new = super().copy()
            new._qwed_gate = self._qwed_gate
            return new

        def _qwed(self) -> "QWEDVerifiedAgent":
            gate = self._qwed_gate
            if gate is None:
                raise QWEDVerificationBlocked({
                    "output": "", "verified": False, "status": "UNVERIFIABLE",
                    "reason": "the agent has no QWED gate", "checks": [],
                })
            return gate

        def _qwed_enter(self, tools: Any):
            """Checks a run can be verified and marks it as running; None
            when this agent's run is already gated further up."""
            runs = _RUNS.get() or {}
            outer = runs.get(id(self))
            if outer is not None and outer.covers_this_call():
                return None
            gate = self._qwed()
            if getattr(getattr(self, "llm", None), "stream", False) is True:
                gate._refuse("a streamed token reaches the caller before the output can be checked")
            other = _other_tools(list(tools or []) + list(self.tools or []))
            fields = vars(self)
            other += [name for name in ("mcps", "apps") if fields.get(name)]
            if other:
                gate._refuse(_NOT_QWED_TOOLS + ", ".join(other))
            # A crew's step_callback is set on its agents when it starts.
            early = [name for name in _EARLY_OUTPUT_OPTIONS if fields.get(name)]
            if early:
                gate._refuse(_EARLY_OUTPUT + ", ".join(early))
            crew = fields.get("crew")
            if _any_memory(fields.get("memory")) or _writable_memory(getattr(crew, "_memory", None)):
                gate._refuse(_EARLY_SAVE + "memory")
            run = _Run()
            return _RUNS.set({**runs, id(self): run}), run

        @staticmethod
        def _qwed_leave(entered) -> None:
            token, run = entered
            run.active = False
            _RUNS.reset(token)

        def _qwed_exit(self, entered, result: Any) -> Any:
            self._qwed_leave(entered)
            refused = entered[1].refused
            gate = self._qwed()
            if refused:
                gate._refuse("the model called tools that are not QWED tools: " + ", ".join(refused))
            texts: List[str] = []
            try:
                texts = _output_texts(result, _excluded_policy(gate.config.send_excluded_fields, True))
            except UnreadableOutput as error:
                gate._refuse(error.reason, status=error.status, cause=error)
            for text in texts:
                gate.verify_output(text)
            return result

        def create_agent_executor(self, *args: Any, **kwargs: Any) -> Any:
            result = super().create_agent_executor(*args, **kwargs)
            executor = getattr(self, "agent_executor", None)
            tools = getattr(executor, "original_tools", None)
            if tools is None:
                tools = getattr(executor, "tools", None) or []
            # CrewAI adds tools of its own here (memory, files, skills).
            other = _other_tools(tools)
            if other:
                message = _NOT_QWED_TOOLS + ", ".join(other)
                if self._qwed_gate is None:
                    raise ValueError(f"block_on_failure=True allows only the QWED tools; got {message}")
                self._qwed_gate._refuse(message)
            return result

        def _qwed_task_exit(self, run, task: Any, result: Any) -> Any:
            if isinstance(result, str) and (getattr(task, "output_pydantic", None) or getattr(task, "output_json", None)):
                # The task turns the text into its structured output after it
                # is checked, with a model call of its own.
                self._qwed_leave(run)
                self._qwed()._refuse("the task's structured output is made after the check")
            return self._qwed_exit(run, result)

        def execute_task(self, task: Any, context: Optional[str] = None, tools: Optional[List[Any]] = None) -> Any:
            run = self._qwed_enter(tools)
            if run is None:
                return super().execute_task(task, context=context, tools=tools)
            try:
                result = super().execute_task(task, context=context, tools=tools)
            except BaseException:
                self._qwed_leave(run)
                raise
            return self._qwed_task_exit(run, task, result)

        async def aexecute_task(self, task: Any, context: Optional[str] = None, tools: Optional[List[Any]] = None) -> Any:
            run = self._qwed_enter(tools)
            if run is None:
                return await super().aexecute_task(task, context=context, tools=tools)
            try:
                result = await super().aexecute_task(task, context=context, tools=tools)
            except BaseException:
                self._qwed_leave(run)
                raise
            return self._qwed_task_exit(run, task, result)

        def _qwed_refuse_artifact(self, args: tuple, kwargs: Dict[str, Any]) -> None:
            artifact = kwargs.get("artifact")
            if artifact is None and len(args) > _KICKOFF_ARTIFACT_POSITION:
                artifact = args[_KICKOFF_ARTIFACT_POSITION]
            if artifact:
                self._qwed()._refuse(_EARLY_SAVE + "artifact")

        def kickoff(self, *args: Any, **kwargs: Any) -> Any:
            self._qwed_refuse_artifact(args, kwargs)
            run = self._qwed_enter(None)
            if run is None:
                return super().kickoff(*args, **kwargs)
            try:
                result = super().kickoff(*args, **kwargs)
            except BaseException:
                self._qwed_leave(run)
                raise
            if inspect.isawaitable(result):
                # Inside an event loop kickoff returns kickoff_async's
                # coroutine, which gates itself when it is awaited.
                self._qwed_leave(run)
                return result
            return self._qwed_exit(run, result)

        async def kickoff_async(self, *args: Any, **kwargs: Any) -> Any:
            self._qwed_refuse_artifact(args, kwargs)
            run = self._qwed_enter(None)
            if run is None:
                return await super().kickoff_async(*args, **kwargs)
            try:
                result = await super().kickoff_async(*args, **kwargs)
            except BaseException:
                self._qwed_leave(run)
                raise
            return self._qwed_exit(run, result)

        if hasattr(Agent, "akickoff"):

            async def akickoff(self, *args: Any, **kwargs: Any) -> Any:
                self._qwed_refuse_artifact(args, kwargs)
                run = self._qwed_enter(None)
                if run is None:
                    return await super().akickoff(*args, **kwargs)
                try:
                    result = await super().akickoff(*args, **kwargs)
                except BaseException:
                    self._qwed_leave(run)
                    raise
                return self._qwed_exit(run, result)


class QWEDVerifiedAgent:
    """
    Wrapper around CrewAI Agent that enforces verification.
    
    ``verify_output`` sends an output to QWED and records it. Under
    ``VerificationConfig(block_on_failure=True)`` the agent is a gate:
    every output of its tasks and of ``kickoff`` is verified, and one QWED
    did not verify raises ``QWEDVerificationBlocked``. It may then use only
    the QWED tools (a call of any other tool does not run and blocks the
    output), and a run that streams is refused.
    
    Example:
        from crewai import Task, Crew
        from qwed_sdk.crewai import QWEDVerifiedAgent
        
        analyst = QWEDVerifiedAgent(
            role="Financial Analyst",
            goal="Perform accurate financial calculations",
            backstory="Expert in financial modeling",
            verification_config=VerificationConfig(
                verify_math=True,
                block_on_failure=True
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
            base_url=base_url or DEFAULT_BASE_URL
        )
        # A copy: a config shared with other agents and changed later does
        # not change this agent, which is a gate or not from here on.
        self.config = copy.copy(verification_config) if verification_config else VerificationConfig()
        self._blocks = self.config.block_on_failure
        if self.config.block_on_failure:
            self._refuse_unverifiable_setup(self.config, tools, agent_kwargs)

        # Track verifications
        self.verification_results: List[Dict[str, Any]] = []
        
        all_tools = (tools or []) + self._qwed_tools(api_key, base_url)

        # Create the underlying CrewAI agent
        self.agent = None
        if CREWAI_AVAILABLE:
            self.agent = self._build_agent(role, goal, backstory, all_tools, agent_kwargs)

    def _qwed_tools(self, api_key: Optional[str], base_url: Optional[str]) -> List[Any]:
        """The QWED tools the config turns on."""
        if not self.config.enabled:
            return []
        qwed_tools = [QWEDVerificationTool(api_key=api_key, base_url=base_url)]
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
        return qwed_tools

    def _build_agent(self, role: str, goal: str, backstory: str, tools: List[Any], agent_kwargs: Dict[str, Any]) -> Any:
        gated = self.config.block_on_failure
        if gated:
            _register_tool_hook()
        agent = (_QWEDGatedAgent if gated else Agent)(
            role=role,
            goal=goal,
            backstory=backstory or f"A {role} focused on {goal}",
            tools=tools,
            **agent_kwargs
        )
        if gated:
            agent._qwed_gate = self
        return agent

    @staticmethod
    def _refuse_unverifiable_setup(config: VerificationConfig, tools: Optional[List[Any]], agent_kwargs: Dict[str, Any]) -> None:
        problems = []
        if not config.enabled:
            problems.append("enabled=False, so no output would be checked")
        other = _other_tools(tools)
        if other:
            problems.append(_NOT_QWED_TOOLS + ", ".join(other))
        problems += [option for option in _OTHER_TOOL_OPTIONS if agent_kwargs.get(option)]
        early = [option for option in _EARLY_OUTPUT_OPTIONS if agent_kwargs.get(option)]
        if early:
            problems.append(_EARLY_OUTPUT + ", ".join(early))
        if _any_memory(agent_kwargs.get("memory")):
            problems.append(_EARLY_SAVE + "memory")
        if problems:
            raise ValueError(
                "block_on_failure=True allows only the QWED tools, which check "
                "their own input; a tool that runs before the output is checked "
                "is not verified. Got " + "; ".join(problems)
            )

    def _refuse(self, reason: str, status: str = "UNVERIFIABLE", cause: Optional[BaseException] = None) -> None:
        """Records a run that could not be checked, and raises."""
        result = {"output": "", "verified": False, "status": status, "reason": reason, "checks": []}
        self.verification_results.append(result)
        raise QWEDVerificationBlocked(result) from cause
    
    def verify_output(self, output: str) -> Dict[str, Any]:
        """Verify an agent output. Under ``block_on_failure=True`` an output
        QWED did not verify raises ``QWEDVerificationBlocked``."""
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
        # Bound when the agent was built, as its gate was.
        if self._blocks and result["verified"] is not True:
            raise QWEDVerificationBlocked(result)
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

    ``block_on_failure`` (by default True when any agent blocks) makes
    ``kickoff`` raise ``QWEDVerificationBlocked`` when QWED did not verify
    the crew's final output, and refuses a crew that streams.
    """
    
    def __init__(
        self,
        agents: List[QWEDVerifiedAgent],
        tasks: List[Any],
        api_key: Optional[str] = None,
        verify_final_output: bool = True,
        block_on_failure: Optional[bool] = None,
        base_url: Optional[str] = None,
        **crew_kwargs
    ):
        self.verified_agents = agents
        self.verify_final_output = verify_final_output
        if block_on_failure is None:
            block_on_failure = any(getattr(a, "_blocks", a.config.block_on_failure) for a in agents)
        self.block_on_failure = block_on_failure
        self._client = self._final_output_client(agents, api_key, base_url, block_on_failure)
        if block_on_failure and crew_kwargs.get("stream"):
            raise ValueError(
                "block_on_failure=True refuses stream=True: a streamed token "
                "reaches the caller before the output can be checked"
            )
        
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
    
    @staticmethod
    def _final_output_client(agents: List[Any], api_key: Optional[str], base_url: Optional[str],
                             blocks: bool) -> Any:
        """The client that checks the final output: the server and key the
        crew is given. They are not taken from the agents: the crew's
        output holds the whole crew's work, which the agents' server was
        not chosen for, and their key would be used for it. A blocking
        crew whose agents use another server than the default needs its
        own base_url, so that its check does not go to the default one."""
        default = DEFAULT_BASE_URL.rstrip("/")
        servers = {str(getattr(getattr(a, "_client", None), "base_url", default)).rstrip("/") for a in agents}
        elsewhere = sorted(servers - {default})
        if blocks and base_url is None and elsewhere:
            raise ValueError(
                "block_on_failure=True checks the crew's final output on base_url, which "
                f"is not given, while its agents use {', '.join(map(str, elsewhere))}: pass "
                "base_url (and api_key) for the crew's check"
            )
        return QWEDClient(api_key=api_key or "", base_url=base_url or DEFAULT_BASE_URL)

    def kickoff(self, **kwargs) -> "CrewVerifiedResult":
        """Execute the crew with verification."""
        if not self.crew:
            raise RuntimeError("CrewAI not available")
        
        if self.block_on_failure and getattr(self.crew, "stream", False):
            raise QWEDVerificationBlocked({
                "output": "", "verified": False, "status": "UNVERIFIABLE",
                "reason": "a streamed token reaches the caller before the output can be checked",
            })
        result = self.crew.kickoff(**kwargs)
        try:
            result_text = str(result)
        except Exception as error:
            if not self.block_on_failure:
                raise
            raise QWEDVerificationBlocked({
                "output": "", "verified": False, "status": "ERROR",
                "reason": f"the crew's output could not be read ({type(error).__name__})",
            }) from error

        # Verify final output
        verification = {"verified": False, "status": "SKIPPED"}
        if self.verify_final_output or self.block_on_failure:
            try:
                v = self._client.verify(result_text)
                verification = {
                    "verified": v.is_verified,
                    "status": v.status,
                }
            except Exception as e:
                verification = {"verified": False, "status": "ERROR", "error": str(e)}
        if self.block_on_failure and verification["verified"] is not True:
            raise QWEDVerificationBlocked({"output": result_text[:100], **verification})
        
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

def _unreadable_fallback(output: Any, send_excluded_fields: bool) -> List[str]:
    """What a recording verified_task sends of an output it could not read
    in full: its text, unless a structured value beside it (``pydantic``,
    ``json_dict``) may have excluded fields the text holds too (#821),
    which could not be told apart."""
    raw = getattr(output, "raw", output)
    if not isinstance(raw, str):
        return []
    if send_excluded_fields:
        return [raw]
    if getattr(output, "pydantic", None) is not None or getattr(output, "json_dict", None):
        return []
    return [raw]


def _check_task_output(client: Any, output: Any, block_on_failure: bool, send_excluded_fields: bool = False) -> None:
    """Verifies a task output for ``verified_task``; under
    ``block_on_failure`` an output QWED did not verify, or could not check,
    raises ``QWEDVerificationBlocked``."""
    # CrewAI calls a task callback with a TaskOutput, whose structured value
    # is checked beside its text.
    try:
        texts = _output_texts(output, _excluded_policy(send_excluded_fields, block_on_failure))
    except UnreadableOutput as error:
        if block_on_failure:
            raise QWEDVerificationBlocked({
                "output": "", "verified": False, "status": error.status, "reason": error.reason,
            }) from error
        print(f"[QWED] Task output could not be read in full: {error.reason}")
        texts = _unreadable_fallback(output, send_excluded_fields)
    for text in texts:
        try:
            result = client.verify(text)
        except Exception as error:
            if not block_on_failure:
                raise
            # The error itself stays on the exception chain, not in the record.
            raise QWEDVerificationBlocked({
                "output": text[:100], "verified": False, "status": "ERROR",
                "reason": f"the check could not run ({type(error).__name__})",
            }) from error
        if result.is_verified:
            continue
        if block_on_failure:
            raise QWEDVerificationBlocked({"output": text[:100], "verified": False, "status": result.status})
        print(f"[QWED] ⚠️ Task output verification failed: {result.status}")


def verified_task(
    verify_output: bool = True,
    api_key: Optional[str] = None,
    block_on_failure: bool = False,
    base_url: Optional[str] = None,
    send_excluded_fields: bool = False,
):
    """
    Decorator to add verification to a CrewAI task callback.

    With ``block_on_failure=True`` an output QWED did not verify raises
    ``QWEDVerificationBlocked`` and the callback does not run; so does a
    structured output QWED cannot read in full (``UnreadableOutput``).
    ``base_url`` is the QWED server (by default http://localhost:8000).
    A structured output's fields its serialization leaves out
    (``exclude=True``, or an ``exclude_if`` true for the value) are sent to
    it only with ``send_excluded_fields=True``; without it they are left
    out, and under ``block_on_failure`` the output blocks (#821).
    
    Example:
        @verified_task(verify_output=True)
        def process_result(output):
            return output.upper()
    """
    def decorator(func: Callable) -> Callable:
        client = QWEDClient(api_key=api_key or "", base_url=base_url or DEFAULT_BASE_URL)
        
        def wrapper(output: str, *args, **kwargs):
            # Verify before processing
            if verify_output or block_on_failure:
                _check_task_output(client, output, block_on_failure, send_excluded_fields)
            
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
    "QWEDVerificationBlocked",
    "UnreadableOutput",
    "EXCLUDED_OMIT",
    "EXCLUDED_REFUSE",
    "EXCLUDED_SEND",
    "verified_task",
    "CREWAI_AVAILABLE",
]
