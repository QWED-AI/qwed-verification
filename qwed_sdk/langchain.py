"""
QWED LangChain Integration

Tools, a callback and a chain wrapper that verify LLM output through a QWED
server, for LangChain 1.x (``langchain-core``). Install with
``pip install 'qwed[langchain]'``.

Usage:
    from langchain.agents import create_agent
    from qwed_sdk.langchain import QWEDMathTool, QWEDVerificationCallback

    # As tools of an agent
    agent = create_agent(model, tools=[QWEDMathTool()])

    # As a callback: every output is checked, and with block_on_failure=True
    # an output that is not verified raises QWEDVerificationBlocked
    callback = QWEDVerificationCallback(block_on_failure=True)
    agent.invoke({"messages": [...]}, config={"callbacks": [callback]})

Without LangChain the module still imports, but building a tool or the
callback raises ImportError: it never builds an object that looks like a
guard and checks nothing.
"""

import asyncio
import json
import logging
import re
import threading
import warnings
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple
from dataclasses import dataclass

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
# LangChain Tool
# ============================================================================

_DEFAULT_BASE_URL = "http://localhost:8000"

_LANGCHAIN_MISSING = (
    "qwed_sdk.langchain needs LangChain (langchain-core): pip install 'qwed[langchain]'"
)

try:
    from langchain_core.agents import AgentFinish
    from langchain_core.callbacks import BaseCallbackHandler
    from langchain_core.messages import BaseMessage
    from langchain_core.outputs import LLMResult
    from langchain_core.tools import BaseTool
    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    # Without LangChain the module imports, so that it can be inspected, but
    # nothing in it can be built: a tool or a callback that is not LangChain's
    # would look like a guard and check nothing.
    class BaseTool:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError(_LANGCHAIN_MISSING)

    class BaseCallbackHandler:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError(_LANGCHAIN_MISSING)

    class BaseMessage:  # type: ignore[no-redef]
        pass


class QWEDVerificationBlocked(Exception):
    """Raised by ``QWEDVerificationCallback(block_on_failure=True)`` when an
    output has a check that QWED did not verify, UNVERIFIABLE included.
    ``results`` holds the record of that output, as in
    ``verification_results``."""

    def __init__(self, results: Dict[str, Any]):
        self.results = results
        failed = [
            f"{check.get('type')}: {check.get('status')}"
            for check in results.get("verifications", [])
            if check.get("verified") is not True
        ]
        super().__init__("QWED did not verify the output (" + (", ".join(failed) or "no check") + ")")


class QWEDTool(BaseTool):
    """
    LangChain Tool that verifies mathematical and logical claims.
    
    Use in agents to give them deterministic verification capabilities.
    
    Example:
        from langchain.agents import create_agent
        from qwed_sdk.langchain import QWEDTool

        # "openai:..." needs langchain-openai: pip install langchain-openai
        agent = create_agent("openai:gpt-4o-mini", tools=[QWEDTool()])
        result = agent.invoke(
            {"messages": [{"role": "user", "content": "Verify: is 2+2 equal to 5?"}]}
        )
    """
    
    name: str = "qwed_verify"
    description: str = (
        "Deterministically verify mathematical expressions, logical statements, "
        "and factual claims. Use this tool when you need to confirm the correctness "
        "of a calculation or logical reasoning. Input should be the expression or "
        "claim to verify."
    )
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        **kwargs
    ):
        # The tag tells the callback this tool is QWED's (QWED_TOOL_TAG).
        tags = [*(kwargs.pop("tags", None) or []), QWED_TOOL_TAG]
        # Raises ImportError without LangChain.
        super().__init__(tags=tags, **kwargs)
        self._client = QWEDClient(
            api_key=api_key or "",
            base_url=base_url or _DEFAULT_BASE_URL
        )
    
    def _run(self, query: str) -> str:
        """Synchronous verification."""
        try:
            result = self._client.verify(query)
            # /verify/natural_language admits nothing while the translation is
            # unverified, so not admitted is not "failed" (#606).
            return natural_language_answer(result, f"✅ VERIFIED: {server_message(result) or 'Correct'}")
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"
    
    async def _arun(self, *args: Any, **kwargs: Any) -> str:
        """Async verification (uses sync under the hood). The arguments are
        passed on as they came, so a subclass's own (``expression``,
        ``code``) reach its ``_run``."""
        return self._run(*args, **kwargs)


class QWEDMathTool(QWEDTool):
    """Specialized tool for mathematical verification."""
    
    name: str = "qwed_math"
    description: str = (
        "Verify mathematical expressions and calculations with 100% accuracy. "
        "Input should be a mathematical expression like '2+2=4' or 'sqrt(16)=4'."
    )
    
    def _run(self, expression: str) -> str:
        try:
            result = self._client.verify_math(expression)
            if result.is_verified:
                return f"✅ VERIFIED: {expression} is correct"
            # Incorrect only when proven false; undecided is not wrong (#606).
            return undecided_answer(result) or f"❌ INCORRECT: {server_message(result) or 'the claim is false'}"
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"


class QWEDLogicTool(QWEDTool):
    """Specialized tool for logical verification."""
    
    name: str = "qwed_logic"
    description: str = (
        "Check whether a claim follows from the conditions a question states, "
        "for every value of the variables. Input: the question, with its "
        "conditions and the claim, e.g. 'x is greater than 5. Is x greater than 3?'"
    )
    
    def _run(self, query: str) -> str:
        try:
            return _logic_answer(self._client.verify_logic(query))
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"


# An LLM writes the constraints from the query, and nothing verifies that they
# mean what was asked yet (#585), so /verify/logic admits no result.
_LOGIC_TRANSLATION_NOT_VERIFIED = (
    "the constraints were translated from your query by an LLM, "
    "and that translation is not verified"
)


def _decided_logic_answer(result, data) -> str:
    """``_logic_answer`` for a ``VERIFIED`` result: the claim follows, or,
    with ``is_valid`` false, the model is a counterexample (#631)."""
    if data.get("is_valid") is False:
        return (
            f"❌ DOES NOT FOLLOW: the translated claim fails for {data.get('model')}. "
            f"Not admitted: {_LOGIC_TRANSLATION_NOT_VERIFIED}."
        )
    if result.is_verified:
        return "✅ VALID: the claim follows from the constraints."
    reason = (
        _LOGIC_TRANSLATION_NOT_VERIFIED
        if data.get("query_semantics_verified") is not True
        else "the server did not admit it"
    )
    return (
        "⚠️ HOLDS, NOT ADMITTED: the translated claim follows from the "
        f"translated constraints, but {reason}."
    )


def _logic_answer(result) -> str:
    """What QWEDLogicTool tells the agent about a /verify/logic result (#600).

    ``is_verified`` is the server's admission, and a logic result is not
    admitted while its translation is unverified. Read as SAT or UNSAT, it
    told the agent that no assignment existed for every satisfiable query.
    The answer follows the status instead, and says why a result is not
    admitted. Since #631 the route decides a claim: ``VERIFIED`` means the
    claim follows from the constraints (or, with ``is_valid`` false, that the
    model is a counterexample), and constraints with no claim are
    ``UNVERIFIABLE``, however satisfiable.
    """
    data = result.result or {}
    message = data.get("agent_message") or data.get("error") or ""
    model = data.get("model")
    if result.status == "VERIFIED":
        return _decided_logic_answer(result, data)
    engine = data.get("developer_fields")
    engine_status = engine.get("status") if isinstance(engine, dict) else None
    if result.status == "UNVERIFIABLE" and engine_status == "UNSAT":
        return (
            "❌ UNSAT: no assignment satisfies the translated constraints. "
            f"Not admitted: {_LOGIC_TRANSLATION_NOT_VERIFIED}."
        )
    if result.status == "UNVERIFIABLE" and engine_status == "SAT":
        return (
            f"⚠️ SATISFIABLE, NOT PROVEN: the translated constraints hold for {model}, "
            "but the translation states no claim, so nothing was proven."
        )
    if result.status == "UNVERIFIABLE":
        return f"⚠️ UNVERIFIABLE: {message or 'the constraints could not be decided'}"
    return f"⛔ {result.status}: {message or 'logic verification failed'}"


class QWEDCodeTool(QWEDTool):
    """Specialized tool for code security verification."""
    
    name: str = "qwed_code"
    description: str = (
        "Check code for security vulnerabilities. "
        "Input should be Python or JavaScript code to analyze."
    )
    
    def _run(self, code: str) -> str:
        try:
            result = self._client.verify_code(code)
            if result.is_verified:
                return "✅ SAFE: No security issues detected"
            # Unsafe only when proven unsafe: code that does not parse is
            # BLOCKED, not a list of issues (#606).
            undecided = undecided_answer(result)
            if undecided is not None:
                return undecided
            lines = code_issue_lines(result, 5)
            if lines:
                return "⚠️ SECURITY ISSUES:\n" + "\n".join(f"- {line}" for line in lines)
            return f"⚠️ SECURITY ISSUES: {server_message(result) or 'the code is not safe'}"
        except Exception as e:
            return f"⚠️ ERROR: {str(e)}"


# ============================================================================
# LangChain Callback Handler
# ============================================================================

# A fenced block (#608). A fence is three or more backticks or tildes, and
# the info string after it starts with the language. The block closes at a
# line of the same character, at least as long, with nothing after it, or else
# at the end of the text. A fence may be indented, as in a list item, and its
# body loses that indent. Each line is read once, with string methods, so a
# long output costs linear time.
# Tags of a SQL block. Each is checked in the dialect the callback is given,
# as that is how the user's database reads it.
_SQL_TAGS = frozenset({"sql", "postgresql", "postgres", "pgsql", "mysql", "sqlite", "tsql", "plsql"})

# SQL outside a fenced block (#608). QWED cannot tell where such SQL starts
# and ends: a blank line can sit inside a statement, and a ";" in a string or
# a comment, so a part could pass where the whole statement would not. So it
# is found, not extracted, and recorded as UNVERIFIABLE. The text outside
# fenced blocks is cut into pieces at each ";" and blank line. A piece holds a
# statement when a keyword in capitals, as SQL is written in text, starts one
# with the shape of a statement: SELECT ... FROM, WITH ... AS (, INSERT INTO,
# UPDATE ... SET, DELETE FROM, MERGE INTO, REPLACE INTO, TRUNCATE, GRANT,
# REVOKE, or CREATE, DROP or ALTER of a table, view, index, schema or
# database. "Select a few items from your list" is prose. A statement that
# creates, drops, alters or truncates a table is found in any case when it
# reads as one: its piece ends with ";", or the table name, which may be
# quoted and hold spaces, is followed by the end of its line, "(", a comment
# or a clause such as ADD or AS. So "drop table t" is SQL, and "create table
# of contents" and "alter table settings in the panel" are prose. Each piece
# is read a fixed number of times, so a long output costs linear time, with
# no limit on length.
_SQL_BREAK = re.compile(r";|```|\n[ \t]*\n")
_SQL_START = re.compile(
    r"\b(?:SELECT|WITH|INSERT\s+INTO|UPDATE|DELETE\s+FROM|MERGE\s+INTO|REPLACE\s+INTO|TRUNCATE|GRANT|REVOKE"
    r"|(?:CREATE|DROP|ALTER)\s+(?:TABLE|VIEW|INDEX|SCHEMA|DATABASE))\b"
)
_SQL_TABLE_CHANGE = re.compile(r"\b(?:CREATE|DROP|ALTER|TRUNCATE)\s+TABLE\b", re.IGNORECASE)
# After TABLE: IF EXISTS or IF NOT EXISTS, then the table name, in parts
# joined by ".", each a word or a quoted name.
_SQL_IF_EXISTS = re.compile(r"IF\s+(?:NOT\s+)?EXISTS\b", re.IGNORECASE)
_SQL_QUOTES = {'"': '"', "`": "`", "[": "]"}
_SQL_WORD = re.compile(r"\w+")
_SQL_TABLE_CLAUSES = frozenset({"ADD", "DROP", "RENAME", "ALTER", "MODIFY", "AS", "CASCADE", "RESTRICT"})
# What only Python puts after the word select: an assignment, an attribute
# or a comma, as in select = Select(driver) or select.select(...).
_SQL_SELECT_PYTHON = re.compile(r"SELECT[ \t]*(?:=(?!=)|\.[A-Z_]|,)")
_SQL_FROM = re.compile(r"\bFROM\b")
_SQL_AS = re.compile(r"\bAS\s*\(")
_SQL_UPDATE = re.compile(r"UPDATE\s+\S+\s+SET\b")
_SQL_OUTSIDE_A_BLOCK = "the SQL is not in a ```sql block, so QWED cannot tell where it starts and ends"
# What /verify/sql and /verify/code answer when they cannot parse their input.
# Each also blocks for other reasons, such as a schema it cannot read.
_PARSE_ERRORS = frozenset({"sql_verifier.parse_error", "code_verifier.parse_error"})
_SPACE = re.compile(r"\s*")
_BLANK = re.compile(r"[ \t]*")
# Fence tags /verify/code does not map to a language it supports.
_LANGUAGES = {"python3": "python", "py3": "python"}

_logger = logging.getLogger(__name__)


class _Block(NamedTuple):
    """A fenced block (#608): its language in lower case ("" without a tag),
    its body, and whether it may be SQL and may be code. An untagged block
    that starts with a SQL statement may be either."""

    language: str
    body: str
    may_be_sql: bool
    may_be_code: bool


def _opening(line: str) -> Optional[Tuple[str, str]]:
    """The fence and language of the block *line* opens, or None."""
    stripped = line.lstrip(" \t")
    mark = stripped[:1]
    if mark not in ("`", "~"):
        return None
    info = stripped.lstrip(mark)
    fence = stripped[:len(stripped) - len(info)]
    if len(fence) < 3 or (mark == "`" and "`" in info):
        # A backtick after a backtick fence makes it inline code, as ```x```.
        return None
    words = info.split()
    return fence, words[0].lower() if words else ""


def _closes(line: str, fence: str) -> bool:
    """Whether *line* closes a block opened by *fence*."""
    mark = line.strip()
    return len(mark) >= len(fence) and mark == fence[0] * len(mark)


def _dedent(lines: List[str], indent: int) -> str:
    """*lines* joined, each without up to *indent* leading spaces or tabs."""
    return "\n".join(line[min(indent, len(line) - len(line.lstrip(" \t"))):] for line in lines)


def _parse(text: str) -> Tuple[List[_Block], str]:
    """The fenced blocks with a body in *text*, and the text outside them,
    with a blank line where each block was."""
    lines = text.splitlines()
    blocks: List[_Block] = []
    outside: List[str] = []
    i = 0
    while i < len(lines):
        opening = _opening(lines[i])
        if opening is None:
            outside.append(lines[i])
            i += 1
            continue
        fence, language = opening
        end = i + 1
        while end < len(lines) and not _closes(lines[end], fence):
            end += 1
        body = _dedent(lines[i + 1:end], len(lines[i]) - len(lines[i].lstrip(" \t"))).strip()
        if body:
            blocks.append(_Block(language, body, _may_be_sql(language, body), language not in _SQL_TAGS))
        outside.append("")
        i = end + 1
    return blocks, "\n".join(outside)


def _may_be_sql(language: str, body: str) -> bool:
    """Whether a block may be SQL: its tag names SQL, or it has no tag and
    starts with a SQL statement, in any case, after any comments and blank
    lines (#608). The rest of the block is read whole, so a ";" in a string
    does not hide its FROM. SQL words later in a block, as in Python that runs
    a query, do not make it SQL. A SELECT needs no FROM, as in SELECT 1, so
    one counts unless what follows the word can only be Python."""
    if language:
        return language in _SQL_TAGS
    text = _after_leading_comments(body).upper()
    start = _SQL_START.match(text)
    if start is None:
        return False
    if start.group() == "SELECT":
        return _SQL_SELECT_PYTHON.match(text) is None
    return _starts_a_statement(start, text, _last_start(_SQL_FROM, text), _last_start(_SQL_AS, text))


def _after_leading_comments(body: str) -> str:
    """*body* after its leading space and SQL comments ("--" and "/* */")."""
    at = 0
    while True:
        at = _SPACE.match(body, at).end()
        if body.startswith("--", at):
            end = body.find("\n", at)
        elif body.startswith("/*", at):
            end = body.find("*/", at + 2)
            end = end + 1 if end >= 0 else end
        else:
            return body[at:]
        if end < 0:
            return ""
        at = end + 1


def _sql_pieces(text: str) -> Iterator[str]:
    """*text* cut at each ";" (kept with the piece before it), code fence
    and blank line."""
    start = 0
    for cut in _SQL_BREAK.finditer(text):
        yield text[start:cut.end() if cut.group() == ";" else cut.start()]
        start = cut.end()
    yield text[start:]


def _last_start(pattern: "re.Pattern[str]", piece: str) -> int:
    """Where *pattern* last starts in *piece*, or -1."""
    return max((match.start() for match in pattern.finditer(piece)), default=-1)


def _starts_a_statement(start: "re.Match[str]", piece: str, last_from: int, last_as: int) -> bool:
    """Whether the keyword at *start* begins a statement in *piece*, given
    where FROM and AS ( last start in it."""
    keyword = start.group()
    if keyword == "SELECT":
        return last_from >= start.end()
    if keyword == "WITH":
        return last_as >= start.end()
    if keyword == "UPDATE":
        return _SQL_UPDATE.match(piece, start.start()) is not None
    return True


def _holds_a_statement(piece: str) -> bool:
    """Whether a SQL statement starts in *piece*."""
    if _changes_a_table(piece):
        return True
    last_from, last_as = _last_start(_SQL_FROM, piece), _last_start(_SQL_AS, piece)
    return any(_starts_a_statement(start, piece, last_from, last_as) for start in _SQL_START.finditer(piece))


def _changes_a_table(piece: str) -> bool:
    """Whether *piece* holds a statement, in any case, that creates, drops,
    alters or truncates a table: the piece ends with ";", or the table name is
    followed by the end of its line, "(", a comment or a clause such as ADD."""
    if piece.rstrip().endswith(";"):
        return _SQL_TABLE_CHANGE.search(piece) is not None
    name_end = 0
    for change in _SQL_TABLE_CHANGE.finditer(piece):
        if change.start() < name_end:
            # Inside the table name of the table change before it.
            continue
        name_end = _table_name_end(piece, change.end())
        if name_end >= 0 and _ends_a_statement(piece, name_end):
            return True
    return False


def _table_name_end(piece: str, at: int) -> int:
    """Where the table name after TABLE, at *at*, ends, or -1 if no name
    follows. A quote that does not close runs to the end of the piece."""
    start = _SPACE.match(piece, at).end()
    if start == at:
        return -1
    exists = _SQL_IF_EXISTS.match(piece, start)
    if exists:
        start = _SPACE.match(piece, exists.end()).end()
    end = _name_part_end(piece, start)
    while end >= 0 and piece.startswith(".", end):
        part = _name_part_end(piece, end + 1)
        if part < 0:
            break
        end = part
    return end


def _name_part_end(piece: str, at: int) -> int:
    """Where the part of a name at *at*, a word or a quoted name, ends, or -1."""
    close = _SQL_QUOTES.get(piece[at:at + 1])
    if close:
        end = piece.find(close, at + 1)
        while end >= 0 and piece.startswith(close, end + 1):
            # A doubled closing quote is part of the name, as in "a""b".
            end = piece.find(close, end + 2)
        return len(piece) if end < 0 else end + 1
    word = _SQL_WORD.match(piece, at)
    return word.end() if word else -1


def _ends_a_statement(piece: str, at: int) -> bool:
    """Whether what follows a table name, at *at*, reads as the rest of a
    statement: the end of its line, "(", a comment or a clause such as ADD."""
    at = _BLANK.match(piece, at).end()
    rest = piece[at:at + 2]
    if not rest or rest[0] in "\r\n(" or rest in ("--", "/*"):
        return True
    word = _SQL_WORD.match(piece, at)
    return word is not None and word.group().upper() in _SQL_TABLE_CLAUSES


def _sql_in(text: str) -> bool:
    """Whether *text*, the text outside the fenced blocks, holds a SQL
    statement. SQL in a block, such as a query in Python, is part of that
    block, which its own check reads."""
    return any(_holds_a_statement(piece) for piece in _sql_pieces(text))


def _unparsed(result: Any) -> bool:
    """Whether a route answered that it could not parse its input (#608)."""
    data = result.result if isinstance(result.result, dict) else {}
    return result.status == "BLOCKED" and data.get("constraint_id") in _PARSE_ERRORS


class _NotText(NamedTuple):
    """A value in a run's output that is not text, so no QWED check can read
    it: recorded as UNVERIFIABLE, never skipped."""

    what: str


# The tools QWED provides, here and in qwed_sdk.integrations.langchain: each
# verifies its own input. With block_on_failure, a model may call only these.
_QWED_TOOL_NAMES = frozenset({"qwed_verify", "qwed_math", "qwed_logic", "qwed_code"})
# The tag every QWED tool carries. A tool registered under one of those names
# without it is not QWED's, and with block_on_failure it is stopped in
# on_tool_start, before it runs: the name alone is not trusted.
QWED_TOOL_TAG = "qwed:verifier"


class _ToolCall(NamedTuple):
    """A model's call of a tool that is not a QWED tool: its arguments are
    model output that no QWED check reads, so it is UNVERIFIABLE. ``key``
    tells one call from another in a run: its id, or, without one, its name
    and arguments."""

    name: str
    key: str = ""


def _tool_call_items(message: Any, items: List[Any]) -> None:
    """A ``_ToolCall`` for each call in *message* of a tool QWED does not
    provide."""
    for call in getattr(message, "tool_calls", None) or ():
        name = call.get("name") if isinstance(call, dict) else getattr(call, "name", None)
        if name not in _QWED_TOOL_NAMES:
            items.append(_ToolCall(str(name), _call_key(call, name)))


def _call_key(call: Any, name: Any) -> str:
    """A tool call's id, or its name and arguments when it has none."""
    if isinstance(call, dict):
        call_id, args = call.get("id"), call.get("args")
    else:
        call_id, args = getattr(call, "id", None), getattr(call, "args", None)
    if call_id:
        return f"id:{call_id}"
    return f"call:{name}:" + json.dumps(args, sort_keys=True, default=str)


def _is_text_block(block: Any) -> bool:
    """Whether a block of a message's content holds text."""
    if isinstance(block, str):
        return block.strip() != ""
    return isinstance(block, dict) and block.get("type") == "text" and bool(block.get("text"))


def _has_text(content: Any) -> bool:
    """Whether a message's content holds any text: a non-blank string, or a
    list with a text block (some providers write a tool call as a list of
    blocks, such as ``tool_use``, with no text)."""
    if isinstance(content, str):
        return content.strip() != ""
    if isinstance(content, list):
        return any(_is_text_block(block) for block in content)
    return content is not None


def _only_calls_tools(message: Any) -> bool:
    """Whether a model's message only calls tools: tool calls and no text.
    It is not an answer; the tools QWED provides check their own input."""
    return bool(getattr(message, "tool_calls", None)) and not _has_text(getattr(message, "content", None))


def _this_turn(values: List[Any]) -> List[Any]:
    """The values after the last message from the user: in a conversation,
    what this run added. Earlier messages are history, not this answer."""
    last = -1
    for index, value in enumerate(values):
        if isinstance(value, BaseMessage) and getattr(value, "type", None) == "human":
            last = index
    return values[last + 1:]


def _is_other_message(value: Any) -> bool:
    """Whether *value* is one message that is not a model's: the user's,
    the system's or a tool's."""
    return isinstance(value, BaseMessage) and getattr(value, "type", None) != "ai"


def _message_items(message: Any, items: List[Any]) -> None:
    """An AI message's text, or a ``_NotText`` for content that is not text,
    and a ``_ToolCall`` for each call of a tool that is not QWED's. The
    user's, the system's and the tools' messages are not a run's answer, and
    a message that only calls tools has no text to check."""
    if getattr(message, "type", None) != "ai":
        return
    _tool_call_items(message, items)
    if _only_calls_tools(message):
        return
    content = message.content
    items.append(content if isinstance(content, str) else _NotText(f"message content ({type(content).__name__})"))


def _output_items(value: Any, items: List[Any]) -> List[Any]:
    """The texts in a run's output, and a ``_NotText`` for each value that is
    not text. Dicts are read through; a list or tuple with a model's message
    in it (a transcript) from the last user message on, and any other whole;
    None is nothing."""
    if value is None:
        return items
    if isinstance(value, str):
        items.append(value)
    elif isinstance(value, BaseMessage):
        _message_items(value, items)
    elif isinstance(value, dict):
        for item in value.values():
            if _is_other_message(item):
                # A field that holds a user, system or tool message is a
                # result no model answered, not a transcript.
                items.append(_NotText(f"{item.type} message"))
            else:
                _output_items(item, items)
    elif isinstance(value, (list, tuple)):
        values = list(value)
        # A transcript is read from the last user message on; a list with no
        # model's message in it is read whole, so its messages are not lost.
        _list_items(_this_turn(values) if _has_a_models_message(values) else values, items)
    else:
        items.append(_NotText(type(value).__name__))
    return items


def _has_a_models_message(values: List[Any]) -> bool:
    return any(isinstance(value, BaseMessage) and getattr(value, "type", None) == "ai" for value in values)


def _list_items(values: List[Any], items: List[Any]) -> None:
    """A list's items. A transcript, with a model's message in it, is read
    for that answer; a list of user, system or tool messages with no
    model's message is a result no model answered, each UNVERIFIABLE."""
    answered = _has_a_models_message(values)
    for value in values:
        if not answered and _is_other_message(value):
            items.append(_NotText(f"{value.type} message"))
        else:
            _output_items(value, items)


def _input_texts(value: Any, texts: set) -> set:
    """Every text in a run's input, the user's included: what the run was
    given is not its output."""
    if isinstance(value, str):
        texts.add(value)
    elif isinstance(value, BaseMessage):
        if isinstance(value.content, str):
            texts.add(value.content)
    elif isinstance(value, dict):
        for item in value.values():
            _input_texts(item, texts)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _input_texts(item, texts)
    return texts


def _all_verified(record: Dict[str, Any]) -> bool:
    """Whether a record had a check and QWED verified every check."""
    checks = record.get("verifications") or []
    return bool(checks) and all(check.get("verified") is True for check in checks)


def _unverified_check(kind: str, reason: str) -> Dict[str, Any]:
    """The record of a check the callback could not make (#608). It is not
    verified, so get_summary does not count the output as verified."""
    return {"type": kind, "verified": False, "status": "UNVERIFIABLE", "reason": reason}


def _check_not_run(kind: str, exc: Exception) -> Dict[str, Any]:
    """The record of a check that raised: not verified (#608). The exception
    is logged, so a bug in the check stays visible without interrupting the
    LangChain run."""
    _logger.warning("QWED %s check could not be run", kind, exc_info=exc)
    return _unverified_check(kind, f"the check could not be run ({type(exc).__name__})")


class QWEDVerificationCallback(BaseCallbackHandler):
    """
    LangChain Callback that automatically verifies all LLM outputs.

    Attaches verification results to each generation. Every fenced block is
    checked: a block tagged ``sql`` or a SQL dialect as SQL, against
    ``sql_schema_ddl``, the tables it runs on, and a block with another tag
    as code (#608). An untagged block that starts with a SQL statement may be
    either, so it gets both checks, and a check that cannot parse it does not
    count when the other can; any other untagged block is code. SQL outside a
    fenced block is recorded as UNVERIFIABLE, as QWED cannot tell where it
    starts and ends, and so is SQL without a schema. A check that cannot run
    is recorded as UNVERIFIABLE too, never left out.

    With ``block_on_failure=True`` the callback is a gate: an output passes
    only if it had a check and QWED verified every check. Otherwise it raises
    ``QWEDVerificationBlocked`` from the callback, and LangChain passes it to
    the caller, so ``invoke`` returns nothing. That covers a failed, BLOCKED
    or UNVERIFIABLE check, a check that could not run, an output with no
    check (such as prose with no math, code or SQL in it), and a value in a
    run's output that is not text. Streaming is refused: a streamed token
    reaches the consumer before the output can be checked, so the first one
    raises. A model may call the QWED tools (``qwed_verify``, ``qwed_math``,
    ``qwed_logic``, ``qwed_code``), which check their own input; a call of
    any other tool is UNVERIFIABLE, as no check reads its arguments, and
    blocks before the tool runs. A tool registered under one of those names
    that does not carry ``QWED_TOOL_TAG`` is not QWED's, and is stopped when
    it starts. Streaming from a model is refused, but a runnable that is not
    a model and yields its own chunks is not gated during ``stream``:
    LangChain gives a callback no event for those chunks, so they reach the
    consumer before ``on_chain_end`` checks the output.

    LangChain sends no callback event for a completion its LLM cache
    answers, or for a chat model's stream that uses the v3 event protocol
    without token callbacks: a cached answer from a model run on its own,
    and such a stream, are not gated. A model inside a chain is covered by
    the chain's ``on_chain_end``.

    In a model's own output (``on_llm_end``) a check reads the message's
    text, as LangChain extracts it, and its tool calls; other content blocks
    there (an image, a model's reasoning) are not checked. In a run's output
    (``on_chain_end``) a message whose content is not a string is
    UNVERIFIABLE, as a whole. A
    ``with_fallbacks`` runnable catches every ``Exception`` by default,
    ``QWEDVerificationBlocked`` included, and runs its fallback; pass
    ``exceptions_to_handle`` without it if a refusal must stop the run. With
    ``block_on_failure`` false, results are recorded and logged, and nothing
    is stopped.

    Where an output is checked: every model's output in ``on_llm_end``; every
    run's output in ``on_chain_end``. The outermost run the callback sees is
    the gate above. A run nested in it is checked too, so a step cannot act
    on refused output, but a nested text with no check passes (a router's
    "tools", a template's text), and what is not text there is not read.
    Within one outermost run, text a model already passed, and the run's own
    input, are not sent again. A conversation's history is not checked: in
    a list with a model's message in it, only the messages after the last
    user message are read. A list with no model's message is read whole.

    Example:
        from langchain.chat_models import init_chat_model
        from qwed_sdk.langchain import QWEDVerificationBlocked, QWEDVerificationCallback

        callback = QWEDVerificationCallback(
            verify_math=True,
            verify_code=True,
            block_on_failure=True,
            sql_schema_ddl="CREATE TABLE users (id INT, name TEXT)",
        )
        model = init_chat_model("openai:gpt-4o-mini")  # needs langchain-openai
        try:
            answer = model.invoke("What is 15% of 200?", config={"callbacks": [callback]})
        except QWEDVerificationBlocked as blocked:
            print(blocked.results)
    """
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        verify_math: bool = True,
        verify_code: bool = True,
        verify_sql: bool = True,
        block_on_failure: bool = False,
        log_results: bool = True,
        sql_schema_ddl: str = "",
        sql_dialect: str = "sqlite",
    ):
        # Raises ImportError without LangChain.
        super().__init__()
        self._client = QWEDClient(
            api_key=api_key or "",
            base_url=base_url or _DEFAULT_BASE_URL
        )
        self.verify_math = verify_math
        self.verify_code = verify_code
        self.verify_sql = verify_sql
        self.block_on_failure = block_on_failure
        self.log_results = log_results
        self.sql_schema_ddl = sql_schema_ddl or ""
        # Only a dialect that is not given is SQLite (#556): an empty one is
        # sent as it is, and the server refuses it.
        self.sql_dialect = "sqlite" if sql_dialect is None else sql_dialect
        
        # Track verifications
        self.verification_results: List[Dict[str, Any]] = []
        # Per outermost run (its "root"), kept until it ends: its runs, the
        # text its checks passed, and its input. One callback may serve
        # runs at the same time, so nothing is shared between roots.
        self._lock = threading.Lock()
        self._root_of: Dict[Any, Any] = {}
        self._runs: Dict[Any, set] = {}
        self._passed: Dict[Any, set] = {}
        self._inputs: Dict[Any, set] = {}
        self._calls: Dict[Any, set] = {}
    
    @property
    def raise_error(self) -> bool:
        """LangChain logs a callback's exception and carries on unless the
        handler says otherwise, so a block would be lost without this. Read
        from block_on_failure each time, so setting that after the callback
        is built still blocks."""
        return bool(self.block_on_failure)

    def on_llm_new_token(self, token: str, **kwargs) -> None:
        """A streamed token reaches the consumer before the output is
        complete and can be checked, so with block_on_failure the first one
        stops the run."""
        if self.block_on_failure:
            record = {"text": "", "verifications": [_unverified_check(
                "stream",
                "a streamed token reaches the consumer before QWED can check the output; "
                "with block_on_failure, call invoke on a model that does not stream",
            )]}
            self.verification_results.append(record)
            raise QWEDVerificationBlocked(record)

    # ---- which outermost run a run belongs to

    def _start(self, run_id: Any, parent_run_id: Any, inputs: Any = None) -> None:
        """Record a run under its root: its parent's root, or itself when the
        callback has not seen its parent (it is then the outermost run this
        callback sees, also when it is attached to a nested runnable)."""
        if run_id is None:
            return
        with self._lock:
            root = self._root_of.get(parent_run_id, run_id)
            self._root_of[run_id] = root
            self._runs.setdefault(root, set()).add(run_id)
            if root == run_id and inputs is not None:
                self._inputs[root] = _input_texts(inputs, set())

    def _root(self, run_id: Any) -> Any:
        with self._lock:
            return self._root_of.get(run_id, run_id)

    def _known(self, root: Any) -> Tuple[set, set]:
        """The text the root's checks passed, and the root's input."""
        with self._lock:
            return set(self._passed.get(root, ())), set(self._inputs.get(root, ()))

    def _new_calls(self, root: Any, items: List[Any]) -> List[Any]:
        """*items* without the tool calls *root* already recorded: one call
        appears in the model's output and again in each run that passes it
        on. Only a call recorded without blocking is skipped (see
        ``_seen_calls``); a blocked one is checked, and blocked, again."""
        if self.block_on_failure:
            # Under blocking every call is checked, and blocks: a call that
            # was recorded before blocking was turned on is not let through.
            return list(items)
        with self._lock:
            seen = self._calls.get(root, set())
            return [item for item in items if not (isinstance(item, _ToolCall) and item.key in seen)]

    def _seen_calls(self, root: Any, items: List[Any]) -> None:
        """Remember the tool calls of *items*, after their checks returned
        without blocking: with block_on_failure a tool call always blocks,
        so a refused call is never remembered."""
        with self._lock:
            if root in self._runs:
                self._calls.setdefault(root, set()).update(item.key for item in items if isinstance(item, _ToolCall))

    def _pass(self, root: Any, items: List[Any], records: List[Dict[str, Any]]) -> None:
        """Mark as passed for *root* each text whose record had a check and
        whose every check QWED verified. Text with no check, or one that was
        not verified, is never marked: the outermost gate still reads it."""
        if root is None:
            return
        verified = [item for item, record in zip(items, records)
                    if isinstance(item, str) and _all_verified(record)]
        with self._lock:
            # Only while the root is running: a parallel branch that ends
            # after its root failed must not leave the root's state behind.
            if root in self._runs:
                self._passed.setdefault(root, set()).update(verified)

    def _end(self, root: Any) -> None:
        """Forget an outermost run that ended or failed."""
        with self._lock:
            for run in self._runs.pop(root, ()):
                self._root_of.pop(run, None)
            self._root_of.pop(root, None)
            self._passed.pop(root, None)
            self._inputs.pop(root, None)
            self._calls.pop(root, None)

    def on_tool_start(self, serialized: Any, input_str: str, *, tags: Optional[List[str]] = None,
                      **kwargs) -> None:
        """A tool is about to run. With block_on_failure, one that uses a
        QWED tool's name without carrying QWED_TOOL_TAG is stopped here: it
        is not QWED's, and no check read the arguments it was given."""
        name = (serialized or {}).get("name")
        if self.block_on_failure and name in _QWED_TOOL_NAMES and QWED_TOOL_TAG not in (tags or ()):
            record = {"text": f"<tool call: {name}>", "verifications": [_unverified_check(
                "tool_call", f"{name} is not a QWED tool: it does not carry {QWED_TOOL_TAG}",
            )]}
            self.verification_results.append(record)
            raise QWEDVerificationBlocked(record)

    def on_chain_start(self, serialized: Any, inputs: Any, *, run_id: Any = None,
                       parent_run_id: Any = None, **kwargs) -> None:
        self._start(run_id, parent_run_id, inputs)

    def on_llm_start(self, serialized: Any, prompts: Any, *, run_id: Any = None,
                     parent_run_id: Any = None, **kwargs) -> None:
        self._start(run_id, parent_run_id)

    def on_chat_model_start(self, serialized: Any, messages: Any, *, run_id: Any = None,
                            parent_run_id: Any = None, **kwargs) -> None:
        self._start(run_id, parent_run_id)

    # ---- outputs

    def on_llm_end(self, response: "LLMResult", *, run_id: Any = None, **kwargs) -> None:
        """Called after LLM generates output: every generation is checked,
        and with block_on_failure one that is not verified blocks. A message
        that only calls tools is not an answer. Text is marked as passed for
        its outermost run only after its checks pass."""
        texts: List[Any] = []
        for generation_list in response.generations:
            for generation in generation_list:
                message = getattr(generation, "message", None)
                _tool_call_items(message, texts)
                if not _only_calls_tools(message):
                    texts.append(generation.text)
        root = self._root(run_id)
        try:
            texts = self._new_calls(root, texts)
            self._pass(root, texts, self._check_all(texts))
            self._seen_calls(root, texts)
        finally:
            if root == run_id:
                self._end(root)

    def on_chain_end(self, outputs: Any, *, run_id: Any = None, **kwargs) -> None:
        """Called after a chain or runnable completes. Its output is read
        through messages, dicts and lists (a transcript from the last user
        message on).
        Text the outermost run's checks already passed is not sent again.
        The outermost run is the gate; a nested run's text is checked too,
        except the run's input, but passes without a check, and what is not
        text there is not read."""
        root = self._root(run_id)
        outermost = root == run_id
        try:
            passed, given = self._known(root)
            items = [item for item in _output_items(outputs, []) if not (isinstance(item, str) and item in passed)]
            if outermost and _is_other_message(outputs):
                # A runnable whose whole result is a user, system or tool
                # message: not text a model answered, and not checked.
                items.append(_NotText(f"{outputs.type} message"))
            if not outermost:
                # A tool call is kept: a later step may run it.
                items = [item for item in items
                         if isinstance(item, _ToolCall) or (isinstance(item, str) and item not in given)]
            items = self._new_calls(root, items)
            self._pass(root, items, self._check_all(items, gate_unchecked=outermost))
            self._seen_calls(root, items)
        finally:
            if outermost:
                self._end(root)

    def on_chain_error(self, error: BaseException, *, run_id: Any = None, **kwargs) -> None:
        """An outermost run that failed: forget it."""
        root = self._root(run_id)
        if root == run_id:
            self._end(root)

    def on_llm_error(self, error: BaseException, *, run_id: Any = None, **kwargs) -> None:
        """A model run with no outer run that failed: forget it."""
        root = self._root(run_id)
        if root == run_id:
            self._end(root)

    def on_agent_finish(self, finish: "AgentFinish", **kwargs) -> None:
        """Called when a legacy agent completes: its return values are read
        as a run's output."""
        self._check_all(_output_items(finish.return_values, []))

    def _check_all(self, items, gate_unchecked: bool = True) -> List[Dict[str, Any]]:
        """Check and record each item, then, with block_on_failure, raise for
        the first that is not verified: a check QWED did not verify, or, when
        ``gate_unchecked``, no check at all. Every item is recorded first, so
        the record is complete when it raises. Without ``gate_unchecked`` a
        text with no check is not recorded either: it is an intermediate
        value, not an output."""
        records = [self._record(item, record_unchecked=gate_unchecked) for item in items]
        if self.block_on_failure:
            for record in records:
                checks = record["verifications"]
                if (not checks and gate_unchecked) or any(check.get("verified") is not True for check in checks):
                    raise QWEDVerificationBlocked(record)
        return records

    def _record(self, item: Any, record_unchecked: bool = True) -> Dict[str, Any]:
        """The record of a text, checked, of a value that is not text, or of
        a call of a tool that is not QWED's."""
        if isinstance(item, _ToolCall):
            record = {"text": f"<tool call: {item.name}>", "verifications": [_unverified_check(
                "tool_call", f"the model calls {item.name}, which is not a QWED tool, so no check reads its arguments",
            )]}
            self.verification_results.append(record)
            return record
        if isinstance(item, _NotText):
            record = {"text": f"<{item.what}>", "verifications": [
                _unverified_check("output", f"the output is not text ({item.what}), so QWED cannot check it"),
            ]}
            self.verification_results.append(record)
            return record
        return self._verify_output(item, record_unchecked=record_unchecked)
    
    def _verify_output(self, text: str, record_unchecked: bool = True) -> Dict[str, Any]:
        """Verify an output and record the result. Every fenced block is
        checked, as SQL, as code or as both (#608)."""
        checks: List[Dict[str, Any]] = []
        results = {
            "text": text[:100] + "..." if len(text) > 100 else text,
            "verifications": checks
        }
        blocks, outside = _parse(text)

        # Auto-detect and verify mathematical content
        if self.verify_math and self._contains_math(text):
            checks.append(self._check("math", self._math_check, text))

        # Verify each block, and record SQL that no check reads: outside the
        # blocks, or in code that no check reads, read whole, as a ";" in a
        # string does not end a statement there.
        unread: List[str] = []
        for block in blocks:
            checks.extend(self._block_checks(block, unread))
        if self.verify_sql and (_sql_in(outside) or any(_holds_a_statement(code) for code in unread)):
            checks.append(_unverified_check("sql", _SQL_OUTSIDE_A_BLOCK))

        if checks or record_unchecked:
            self.verification_results.append(results)

        if self.log_results and checks:
            self._log_results(results)

        return results

    @staticmethod
    def _check(kind: str, run: Callable[[Any], Dict[str, Any]], content: Any) -> Dict[str, Any]:
        """The record of *run* on *content*. Optional auto-verification should
        not interrupt LangChain execution, but a check that could not run is
        not verified (#608)."""
        try:
            return run(content)
        except Exception as exc:
            return _check_not_run(kind, exc)

    def _math_check(self, text: str) -> Dict[str, Any]:
        """Check the math in an output."""
        result = self._client.verify(text)
        return {"type": "math", "verified": result.is_verified, "status": result.status}

    def _code_check(self, block: _Block) -> Tuple[Dict[str, Any], bool]:
        """Check a code block in the language of its tag; an untagged block
        is checked as Python (#608). /verify/code refuses a language it does
        not support. Also whether the route could not parse the block."""
        language = _LANGUAGES.get(block.language, block.language) or "python"
        result = self._client.verify_code(block.body, language=language)
        # /verify/code lists them as "issues" (#608).
        issues = (result.result or {}).get("issues")
        return {
            "type": "code",
            "verified": result.is_verified,
            "status": result.status,
            "vulnerabilities": len(issues) if isinstance(issues, list) else 0
        }, _unparsed(result)

    def _sql_check(self, sql: str) -> Tuple[Dict[str, Any], Optional[bool]]:
        """Check a SQL block against the schema (#608). It is sent whole,
        and /verify/sql does not admit more than one statement. Also whether
        the route could not parse the block: None without a schema, as
        /verify/sql refuses a query without one, so the record is
        UNVERIFIABLE and nothing is sent."""
        if not self.sql_schema_ddl.strip():
            return _unverified_check("sql", NO_SQL_SCHEMA), None
        result = self._client.verify_sql(sql, self.sql_schema_ddl, self.sql_dialect)
        return {"type": "sql", "verified": result.is_verified, "status": result.status}, _unparsed(result)

    def _block_checks(self, block: _Block, unread: List[str]) -> List[Dict[str, Any]]:
        """The checks of a fenced block (#608): as SQL if it may be SQL, and
        as code if it may be code. An untagged block that starts with a SQL
        statement may be either, as select(x) is a call in both, and each
        check alone has passed what the other refuses. A check whose route
        could not parse the block does not count when the other route parsed
        it, as the block is in the other language. Every other result counts,
        BLOCKED included, as a route also blocks for a schema it cannot read
        or a limit. A block that may be code, and that no check reads, goes
        to *unread*, to be searched for SQL."""
        readings: List[Tuple[Dict[str, Any], Optional[bool]]] = []
        if block.may_be_sql and self.verify_sql:
            readings.append(self._reading("sql", self._sql_check, block.body))
        if block.may_be_code and self.verify_code:
            readings.append(self._reading("code", self._code_check, block))
        if block.may_be_code and not self.verify_code and not readings:
            unread.append(block.body.upper())
        parsed = any(unparsed is False for _, unparsed in readings)
        return [check for check, unparsed in readings if not (unparsed and parsed)]

    @staticmethod
    def _reading(
        kind: str, run: Callable[[Any], Tuple[Dict[str, Any], Optional[bool]]], content: Any,
    ) -> Tuple[Dict[str, Any], Optional[bool]]:
        """*run* on a block: its record, and whether the route could not
        parse the block (None when no route answered). A check that could
        not run is not verified, as in _check."""
        try:
            return run(content)
        except Exception as exc:
            return _check_not_run(kind, exc), None

    def _contains_math(self, text: str) -> bool:
        """Check if text contains mathematical content."""
        import re
        math_patterns = [
            r'\d+\s*[+\-*/]\s*\d+',  # Basic arithmetic
            r'=\s*\d+',              # Equations
            r'\d+%',                 # Percentages
            r'sqrt|sin|cos|tan',    # Functions
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in math_patterns)
    
    def _log_results(self, results: Dict[str, Any]) -> None:
        """Log verification results, through logging: printing could fail on
        a console that cannot encode them, inside LangChain's run."""
        for v in results["verifications"]:
            _logger.info("QWED %s check: verified=%s status=%s",
                         str(v.get("type")).upper(), v.get("verified"), v.get("status"))
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary of all verifications.

        An output counts as verified only when it had a check and every check
        verified it (#608). One with no check, such as SQL the callback did
        not recognise, is not: ``all()`` of no checks is true, and counted it.

        The callback checks what it recognises: the math it finds, each
        fenced block, and SQL outside a block written as SQL is in text, or
        in a code block when the code check is off.
        Anything else, such as a claim in prose, is not checked, so a verified
        output is one whose checks all passed, not one checked in full.
        """
        total = len(self.verification_results)
        verified = sum(
            1 for r in self.verification_results
            if r.get("verifications") and all(v.get("verified", False) for v in r["verifications"])
        )
        return {
            "total_outputs": total,
            "verified": verified,
            "verification_rate": verified / total if total > 0 else 0
        }


# ============================================================================
# LangChain Chain Wrapper
# ============================================================================

def _output_text(output: Any) -> Optional[str]:
    """The text of a runnable's output: a string, or a message's content when
    that is a string. None for anything else, which is not verified."""
    if isinstance(output, str):
        return output
    content = getattr(output, "content", None)
    return content if isinstance(content, str) else None


class QWEDVerifiedChain:
    """
    Wrapper that runs a LangChain runnable and verifies its output.

    The runnable's output is returned as it is (a message keeps its tool
    calls and metadata). Its text is verified: a string, or a message whose
    content is a string. Anything else is returned with ``verified=False``
    and status ``UNVERIFIABLE``, and nothing is sent to QWED.

    Example:
        from langchain.chat_models import init_chat_model
        from langchain_core.output_parsers import StrOutputParser
        from langchain_core.prompts import ChatPromptTemplate
        from qwed_sdk.langchain import QWEDVerifiedChain

        # init_chat_model("openai:...") needs langchain-openai.
        chain = ChatPromptTemplate.from_template("{question}") | init_chat_model("openai:gpt-4o-mini") | StrOutputParser()
        result = QWEDVerifiedChain(chain).invoke({"question": "Calculate 15% of 200"})
        print(result.verified)  # True only if QWED admitted it
        print(result.output)    # The model's output, as it was
    """

    def __init__(
        self,
        chain: Any,
        api_key: Optional[str] = None,
        auto_correct: bool = False,
        base_url: Optional[str] = None,
    ):
        self.chain = chain
        self._client = QWEDClient(api_key=api_key or "", base_url=base_url or _DEFAULT_BASE_URL)
        if auto_correct:
            # It replaced the output with a "corrected" text that QWED never
            # verified, and no QWED route returns one. The output is always
            # the runnable's own.
            warnings.warn(
                "QWEDVerifiedChain(auto_correct=True) has no effect: the output is never replaced "
                "by text QWED did not verify.",
                DeprecationWarning,
                stacklevel=2,
            )
        self.auto_correct = False

    def _verified(self, output: Any) -> "VerifiedOutput":
        text = _output_text(output)
        if text is None:
            return VerifiedOutput(output=output, verified=False, status="UNVERIFIABLE")
        verification = self._client.verify(text)
        return VerifiedOutput(
            output=output,
            verified=verification.is_verified,
            status=verification.status,
            attestation=getattr(verification, 'attestation', None)
        )

    def invoke(self, input: Any, config: Optional[Dict[str, Any]] = None, **kwargs) -> "VerifiedOutput":
        """Invoke the runnable and verify its output."""
        return self._verified(self.chain.invoke(input, config=config, **kwargs))

    async def ainvoke(self, input: Any, config: Optional[Dict[str, Any]] = None, **kwargs) -> "VerifiedOutput":
        """Invoke the runnable asynchronously and verify its output. The
        QWED request runs in a thread, off the event loop."""
        output = await self.chain.ainvoke(input, config=config, **kwargs)
        return await asyncio.to_thread(self._verified, output)

    def run(self, input: Any, **kwargs) -> "VerifiedOutput":
        """``invoke``, under the name earlier releases used."""
        return self.invoke(input, **kwargs)

    async def arun(self, input: Any, **kwargs) -> "VerifiedOutput":
        """``ainvoke``, under the name earlier releases used."""
        return await self.ainvoke(input, **kwargs)


@dataclass
class VerifiedOutput:
    """Output with verification metadata. ``verified`` is true only when
    QWED admitted the output."""
    output: Any
    verified: bool
    status: str
    attestation: Optional[str] = None

    def __str__(self):
        return str(self.output)


# ============================================================================
# Exports
# ============================================================================

__all__ = [
    "QWEDVerificationBlocked",
    "QWED_TOOL_TAG",
    "QWEDTool",
    "QWEDMathTool",
    "QWEDLogicTool",
    "QWEDCodeTool",
    "QWEDVerificationCallback",
    "QWEDVerifiedChain",
    "VerifiedOutput",
    "LANGCHAIN_AVAILABLE",
]
