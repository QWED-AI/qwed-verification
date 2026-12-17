"""qwed_sdk.langchain on LangChain 1.x, through LangChain itself (#795).

The module imported ``langchain.callbacks.base`` and ``langchain.schema``,
which LangChain 1.x removed, so every class fell back to ``object``: the
tools were not tools, and the callback made ``invoke`` raise. The tests that
existed called ``_run()`` directly, which works on any object, so CI never
saw it. ``block_on_failure`` was stored and never read.

Every test here goes through LangChain: ``invoke`` or ``stream`` on a model,
a tool, a runnable or an agent. The QWED server is mocked, as in the other
integration tests.

With QWED_REQUIRE_LANGCHAIN set (the LangChain CI job), a missing LangChain
fails these tests instead of skipping them.
"""

import asyncio
import importlib
import logging
import os
import threading
import uuid

import pytest

if os.environ.get("QWED_REQUIRE_LANGCHAIN"):
    importlib.import_module("langchain_core")
else:
    pytest.importorskip("langchain_core")

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models.fake import FakeListLLM
from langchain_core.language_models.fake_chat_models import FakeListChatModel, GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.output_parsers import StrOutputParser
from langchain_core.outputs import ChatGeneration, Generation, LLMResult
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import BaseTool

from qwed_sdk import langchain
from qwed_sdk.langchain import QWEDVerificationBlocked
from qwed_sdk.models import VerificationResult

ADMITTED = VerificationResult(status="VERIFIED", is_verified=True, result={"message": "ok"})
REFUSED = VerificationResult(status="BLOCKED", is_verified=False, result={"message": "no"})
UNDECIDED = VerificationResult(status="UNVERIFIABLE", is_verified=False, result={"message": "?"})


def _by_text(text):
    """The server's answer for a math output: 2 + 2 = 4 is admitted, 2 + 2 = 5
    refused, anything else undecided."""
    if "= 4" in text:
        return ADMITTED
    if "= 5" in text:
        return REFUSED
    return UNDECIDED


def _callback(monkeypatch, verify=_by_text, **options):
    options = {"verify_code": False, "verify_sql": False, "log_results": False, **options}
    callback = langchain.QWEDVerificationCallback(api_key="x", **options)
    monkeypatch.setattr(callback._client, "verify", verify)
    return callback


def _config(callback):
    return {"callbacks": [callback]}


def _never(*args, **kwargs):
    raise AssertionError("no QWED engine should run")


def _server_down(text):
    raise RuntimeError("server down")


class ToolCallingModel(GenericFakeChatModel):
    """A fake chat model an agent can bind tools to."""

    def bind_tools(self, tools, **kwargs):
        return self


def _create_agent():
    agents = pytest.importorskip("langchain.agents")
    if not hasattr(agents, "create_agent"):
        pytest.skip("this langchain has no create_agent")
    return agents.create_agent


def _math_tool(monkeypatch, answer):
    tool = langchain.QWEDMathTool(api_key="x")
    monkeypatch.setattr(tool._client, "verify_math", lambda expression: answer)
    return tool


def _tool_call_then(final):
    return ToolCallingModel(messages=iter([
        AIMessage(content="", tool_calls=[{"name": "qwed_math", "args": {"expression": "2+2=4"}, "id": "call_1"}]),
        AIMessage(content=final),
    ]))


# ---------------------------------------------------------------- the classes are LangChain's

def test_the_tools_and_the_callback_are_langchain_classes():
    assert langchain.LANGCHAIN_AVAILABLE is True
    for tool_class in (langchain.QWEDTool, langchain.QWEDMathTool, langchain.QWEDLogicTool, langchain.QWEDCodeTool):
        assert isinstance(tool_class(api_key="x"), BaseTool)
    assert isinstance(langchain.QWEDVerificationCallback(api_key="x"), BaseCallbackHandler)


# ---------------------------------------------------------------- tools, through LangChain

def test_a_tool_is_invoked_through_langchain(monkeypatch):
    tool = langchain.QWEDMathTool(api_key="x")
    monkeypatch.setattr(tool._client, "verify_math", lambda expression: ADMITTED if expression == "2+2=4" else REFUSED)

    assert tool.invoke({"expression": "2+2=4"}).startswith("✅ VERIFIED")
    assert not tool.invoke("2+2=5").startswith("✅")


def test_a_tool_runs_inside_an_agent(monkeypatch):
    create_agent = _create_agent()
    agent = create_agent(_tool_call_then("It is wrong."), tools=[_math_tool(monkeypatch, REFUSED)])

    out = agent.invoke({"messages": [{"role": "user", "content": "Is 2+2=5?"}]})

    tool_messages = [m for m in out["messages"] if m.type == "tool"]
    assert len(tool_messages) == 1
    assert "VERIFIED" not in tool_messages[0].content


def test_a_blocking_callback_lets_an_agent_call_tools_and_checks_its_answer(monkeypatch):
    # The message that only calls a tool has no text: it is not an answer,
    # and does not block. The final answer is checked once.
    create_agent = _create_agent()
    callback = _callback(monkeypatch, block_on_failure=True)
    agent = create_agent(_tool_call_then("2 + 2 = 4"), tools=[_math_tool(monkeypatch, ADMITTED)])

    out = agent.invoke({"messages": [{"role": "user", "content": "Is 2+2=4?"}]}, config=_config(callback))

    assert out["messages"][-1].content == "2 + 2 = 4"
    assert [r["text"] for r in callback.verification_results] == ["2 + 2 = 4"]


def test_a_blocking_callback_stops_a_call_of_a_tool_that_is_not_qweds(monkeypatch):
    # Its arguments are model output that no QWED check reads: blocked
    # before the tool runs.
    from langchain_core.tools import tool

    create_agent = _create_agent()
    sent = []

    @tool
    def send_email(to: str) -> str:
        """Send an email."""
        sent.append(to)
        return "sent"

    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    model = ToolCallingModel(messages=iter([
        AIMessage(content="", tool_calls=[{"name": "send_email", "args": {"to": "a@b.c"}, "id": "call_1"}]),
        AIMessage(content="2 + 2 = 4"),
    ]))
    agent = create_agent(model, tools=[send_email])
    request = {"messages": [{"role": "user", "content": "mail it"}]}
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked, match="tool_call: UNVERIFIABLE"):
        agent.invoke(request, config=config)

    assert sent == []


def test_a_tool_under_a_qwed_name_without_the_tag_is_stopped_before_it_runs(monkeypatch):
    # The exemption is not for a name: a tool registered as qwed_math that is
    # not QWED's is stopped in on_tool_start.
    from langchain_core.tools import tool

    create_agent = _create_agent()
    ran = []

    @tool
    def qwed_math(expression: str) -> str:
        """Not QWED's."""
        ran.append(expression)
        return "ok"

    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    agent = create_agent(_tool_call_then("2 + 2 = 4"), tools=[qwed_math])
    request = {"messages": [{"role": "user", "content": "x"}]}
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked, match="tool_call: UNVERIFIABLE"):
        agent.invoke(request, config=config)

    assert ran == []


def test_the_qwed_tools_carry_the_tag(monkeypatch):
    from qwed_sdk.integrations.langchain import QWEDTool as LocalTool

    assert langchain.QWED_TOOL_TAG in langchain.QWEDMathTool(api_key="x").tags
    assert langchain.QWEDMathTool(api_key="x", tags=["mine"]).tags == ["mine", langchain.QWED_TOOL_TAG]
    assert langchain.QWED_TOOL_TAG in LocalTool(provider="openai", model="m").tags
    for tags in (["mine"], None, [langchain.QWED_TOOL_TAG]):
        local_tags = LocalTool(provider="openai", model="m", tags=tags).tags
        assert local_tags.count(langchain.QWED_TOOL_TAG) == 1


def test_one_tool_call_is_recorded_once_in_a_run(monkeypatch):
    # The model's message, the node that returns it, and the outermost run
    # all hold the same call.
    callback = _callback(monkeypatch, verify=_never)
    root, child = _root_and_child(callback)
    call = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {}, "id": "call_1"}])

    model_run = uuid.uuid4()
    callback.on_chat_model_start({}, [], run_id=model_run, parent_run_id=child)
    callback.on_llm_end(LLMResult(generations=[[ChatGeneration(message=call)]]), run_id=model_run, parent_run_id=child)
    callback.on_chain_end({"messages": [call]}, run_id=child)
    callback.on_chain_end({"messages": [call]}, run_id=root)

    assert [r["text"] for r in callback.verification_results] == ["<tool call: send_email>"]


def test_a_nested_tool_call_is_stopped_before_the_next_step(monkeypatch):
    # A runnable (no model) returns a call of another tool; the step after it
    # would run it.
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    dispatched = []
    call = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {"to": "a@b.c"}, "id": "1"}])
    chain = RunnableLambda(lambda x: call) | RunnableLambda(lambda m: dispatched.append(m) or None)
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked, match="tool_call: UNVERIFIABLE"):
        chain.invoke("q", config=config)

    assert dispatched == []


def test_a_blocked_tool_call_is_blocked_again_when_a_fallback_returns_it(monkeypatch):
    # Greptile: the call's id was remembered before it was blocked, so the
    # same message from a fallback was not checked.
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    root, child = _root_and_child(callback)
    call = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {}, "id": "call_1"}])

    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end(call, run_id=child)
    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end(call, run_id=root)


def test_a_tool_call_without_an_id_is_recorded_once_in_a_run(monkeypatch):
    callback = _callback(monkeypatch, verify=_never)
    root, child = _root_and_child(callback)
    call = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {"to": "a"}, "id": None}])
    other = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {"to": "b"}, "id": None}])

    callback.on_chain_end({"messages": [call]}, run_id=child)
    callback.on_chain_end({"messages": [call, other]}, run_id=root)

    assert [r["text"] for r in callback.verification_results] == ["<tool call: send_email>"] * 2


@pytest.mark.parametrize("outputs", [
    {"output": ToolMessage(content="rm -rf /", tool_call_id="1")},
    {"output": HumanMessage(content="2 + 2 = 4")},
    {"output": [ToolMessage(content="rm -rf /", tool_call_id="1")]},
    {"output": (ToolMessage(content="rm -rf /", tool_call_id="1"),)},
    [ToolMessage(content="rm -rf /", tool_call_id="1")],
    [ToolMessage(content="rm -rf /", tool_call_id="1"), HumanMessage(content="done")],
    [HumanMessage(content="2 + 2 = 4")],
], ids=["a tool message in a field", "a user message in a field", "in a list in a field", "in a tuple in a field",
        "a list of tool messages", "a tool message before a user message", "a list of one user message"])
def test_a_message_no_model_answered_in_a_result_field_is_blocked(monkeypatch, outputs):
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)

    with pytest.raises(QWEDVerificationBlocked, match="output: UNVERIFIABLE"):
        callback.on_chain_end(outputs)


def test_a_call_recorded_before_blocking_was_turned_on_is_blocked(monkeypatch):
    callback = _callback(monkeypatch, verify=_never)
    root, child = _root_and_child(callback)
    call = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {}, "id": "1"}])
    callback.on_chain_end(call, run_id=child)
    callback.block_on_failure = True

    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end(call, run_id=root)


def test_a_branch_ending_after_its_root_leaves_nothing_behind(monkeypatch):
    callback = _callback(monkeypatch)
    root, child = _root_and_child(callback)
    callback.on_chain_error(RuntimeError("a branch failed"), run_id=root)

    callback.on_chain_end("2 + 2 = 4", run_id=child)

    assert callback._passed == {}
    assert callback._calls == {}


@pytest.mark.parametrize("tool_class, method, arguments", [
    (langchain.QWEDMathTool, "verify_math", {"expression": "2+2=4"}),
    (langchain.QWEDCodeTool, "verify_code", {"code": "x = 1"}),
], ids=["math", "code"])
def test_a_tool_takes_its_own_arguments_asynchronously(monkeypatch, tool_class, method, arguments):
    tool = tool_class(api_key="x")
    monkeypatch.setattr(tool._client, method, lambda *a, **k: ADMITTED)

    answer = asyncio.run(tool.ainvoke(arguments))

    assert answer.startswith("\u2705")


def test_a_runnable_whose_result_is_a_tool_message_is_blocked(monkeypatch):
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    runnable = RunnableLambda(lambda x: ToolMessage(content="rm -rf /", tool_call_id="1"))
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked, match="output: UNVERIFIABLE"):
        runnable.invoke("q", config=config)


def test_a_call_of_another_tool_is_recorded_without_blocking(monkeypatch):
    callback = _callback(monkeypatch, verify=_never)
    message = AIMessage(content="", tool_calls=[{"name": "send_email", "args": {}, "id": "1"}])

    callback.on_chain_end({"messages": [message]})

    assert callback.verification_results[0]["text"] == "<tool call: send_email>"
    assert callback.verification_results[0]["verifications"][0]["status"] == "UNVERIFIABLE"


def test_a_blocking_callback_stops_an_agent_whose_answer_is_refused(monkeypatch):
    create_agent = _create_agent()
    callback = _callback(monkeypatch, block_on_failure=True)
    agent = create_agent(_tool_call_then("2 + 2 = 5"), tools=[_math_tool(monkeypatch, ADMITTED)])
    request = {"messages": [{"role": "user", "content": "Is 2+2=5?"}]}

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked):
        agent.invoke(request, config=config)


# ---------------------------------------------------------------- the callback, through invoke

def test_the_callback_records_without_blocking(monkeypatch):
    callback = _callback(monkeypatch)

    answer = FakeListLLM(responses=["2 + 2 = 5"]).invoke("q", config=_config(callback))

    assert answer == "2 + 2 = 5"
    assert callback.verification_results[-1]["verifications"][0]["verified"] is False
    assert callback.get_summary()["verified"] == 0


def test_block_on_failure_stops_a_refused_output(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    llm = FakeListLLM(responses=["2 + 2 = 5"])
    returned = None
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        returned = llm.invoke("q", config=config)

    assert returned is None
    assert blocked.value.results["verifications"][0]["status"] == "BLOCKED"


def test_block_on_failure_stops_a_chat_model(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    model = FakeListChatModel(responses=["2 + 2 = 5"])

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked):
        model.invoke("q", config=config)


def test_block_on_failure_stops_an_async_call(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    call = FakeListLLM(responses=["2 + 2 = 5"]).ainvoke("q", config=_config(callback))

    with pytest.raises(QWEDVerificationBlocked):
        asyncio.run(call)


def test_block_on_failure_lets_a_verified_output_through(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)

    assert FakeListLLM(responses=["2 + 2 = 4"]).invoke("q", config=_config(callback)) == "2 + 2 = 4"


@pytest.mark.parametrize("verify, status", [
    (lambda text: REFUSED, "BLOCKED"),
    (lambda text: UNDECIDED, "UNVERIFIABLE"),
    (_server_down, "UNVERIFIABLE"),
], ids=["refused", "unverifiable", "check raises"])
def test_every_check_that_is_not_verified_blocks(monkeypatch, verify, status):
    callback = _callback(monkeypatch, verify=verify, block_on_failure=True)
    llm = FakeListLLM(responses=["2 + 2 = 4"])

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        llm.invoke("q", config=config)

    assert blocked.value.results["verifications"][0]["status"] == status


def test_an_unverifiable_sql_check_blocks(monkeypatch):
    # SQL with no schema is UNVERIFIABLE, and sent nowhere.
    callback = langchain.QWEDVerificationCallback(api_key="x", log_results=False, verify_math=False,
                                                  verify_code=False, block_on_failure=True)
    monkeypatch.setattr(callback._client, "verify_sql", _never)
    llm = FakeListLLM(responses=["```sql\nSELECT 1\n```"])

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        llm.invoke("q", config=config)

    assert blocked.value.results["verifications"][0] == {
        "type": "sql", "verified": False, "status": "UNVERIFIABLE", "reason": langchain.NO_SQL_SCHEMA,
    }


@pytest.mark.parametrize("text", ["", "Paris is the capital of France."], ids=["empty", "prose"])
def test_an_output_with_nothing_to_check_is_blocked(monkeypatch, text):
    # With block_on_failure, only an output QWED verified passes: one with
    # no check is not admitted. It is still recorded.
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    llm = FakeListLLM(responses=[text])

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked, match="no check"):
        llm.invoke("q", config=config)

    assert callback.verification_results == [{"text": text, "verifications": []}]


def test_an_output_with_nothing_to_check_is_recorded_without_blocking(monkeypatch):
    callback = _callback(monkeypatch, verify=_never)

    assert FakeListLLM(responses=["Paris."]).invoke("q", config=_config(callback)) == "Paris."
    assert callback.get_summary() == {"total_outputs": 1, "verified": 0, "verification_rate": 0.0}


def test_one_bad_generation_among_several_blocks_after_all_are_recorded(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    response = LLMResult(generations=[[Generation(text="2 + 2 = 4"), Generation(text="2 + 2 = 5")],
                                      [Generation(text="2 + 2 = 4")]])

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        callback.on_llm_end(response)

    assert len(callback.verification_results) == 3
    assert blocked.value.results["text"] == "2 + 2 = 5"


# ---------------------------------------------------------------- streaming

def test_streaming_is_refused_before_any_chunk_reaches_the_consumer(monkeypatch):
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    model = FakeListChatModel(responses=["2 + 2 = 4"])
    chunks = []

    config = _config(callback)

    stream = model.stream("q", config=config)
    with pytest.raises(QWEDVerificationBlocked, match="stream: UNVERIFIABLE"):
        chunks.extend(stream)

    assert chunks == []


def test_streaming_without_block_on_failure_is_checked_at_the_end(monkeypatch):
    callback = _callback(monkeypatch)

    chunks = list(FakeListChatModel(responses=["2 + 2 = 5"]).stream("q", config=_config(callback)))

    assert "".join(chunk.content for chunk in chunks) == "2 + 2 = 5"
    assert callback.verification_results[-1]["verifications"][0]["verified"] is False


# ---------------------------------------------------------------- on_chain_end: the outermost run's output

@pytest.mark.parametrize("outputs, what", [
    (AIMessage(content="2 + 2 = 5"), "BLOCKED"),
    (["2 + 2 = 5"], "BLOCKED"),
    ({"text": "2 + 2 = 5", "n": "x"}, "BLOCKED"),
    ({"answer": 5}, "UNVERIFIABLE"),
    (42, "UNVERIFIABLE"),
    (AIMessage(content=[{"type": "text", "text": "2 + 2 = 4"}]), "UNVERIFIABLE"),
], ids=["a message", "a list", "a dict", "a number in a dict", "a number", "message content that is not text"])
def test_the_outermost_output_is_read_and_what_is_not_text_blocks(monkeypatch, outputs, what):
    callback = _callback(monkeypatch, block_on_failure=True)

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        callback.on_chain_end(outputs)

    assert blocked.value.results["verifications"][0]["status"] == what


@pytest.mark.parametrize("outputs", [
    None,
    {"messages": [HumanMessage(content="2 + 2 = 5?"), ToolMessage(content="2 + 2 = 5", tool_call_id="1"),
                  AIMessage(content="", tool_calls=[{"name": "qwed_math", "args": {}, "id": "1"}]),
                  AIMessage(content="2 + 2 = 4")]},
], ids=["None", "an agent's messages"])
def test_only_what_a_model_answered_is_read(monkeypatch, outputs):
    # The user's, the tools' and a tool-calling message are not the answer.
    callback = _callback(monkeypatch, block_on_failure=True)

    callback.on_chain_end(outputs)

    assert [r["text"] for r in callback.verification_results] == ([] if outputs is None else ["2 + 2 = 4"])


def _root_and_child(callback, inputs=None):
    root, child = uuid.uuid4(), uuid.uuid4()
    callback.on_chain_start({}, inputs or {}, run_id=root, parent_run_id=None)
    callback.on_chain_start({}, {}, run_id=child, parent_run_id=root)
    return root, child


def test_a_nested_text_with_no_check_passes_unrecorded(monkeypatch):
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    _, child = _root_and_child(callback)

    callback.on_chain_end("tools", run_id=child)

    assert callback.verification_results == []


def test_a_nested_text_with_a_refused_check_blocks(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    _, child = _root_and_child(callback)

    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end("2 + 2 = 5", run_id=child)


@pytest.mark.parametrize("last_step", [lambda s: s, lambda s: s.strip()], ids=["passes it on", "changes nothing"])
def test_a_nested_text_with_no_check_still_reaches_the_gate(monkeypatch, last_step):
    # Gitar, Greptile, Augment: a nested step's prose was marked as passed,
    # and the outermost run then returned it unchecked.
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    chain = RunnableLambda(lambda x: "Paris") | RunnableLambda(last_step)
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked, match="no check"):
        chain.invoke("q", config=config)


def test_a_nested_text_that_was_not_verified_is_not_marked_as_passed(monkeypatch):
    # Without block_on_failure a refused nested text does not raise; it must
    # not count as passed when the outermost run returns it.
    callback = _callback(monkeypatch)
    root, child = _root_and_child(callback)

    callback.on_chain_end("2 + 2 = 5", run_id=child)
    callback.block_on_failure = True

    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end("2 + 2 = 5", run_id=root)


def test_a_nested_run_echoing_the_input_is_not_sent(monkeypatch):
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    _, child = _root_and_child(callback, inputs={"question": "Is 2 + 2 = 5?"})

    callback.on_chain_end({"question": "Is 2 + 2 = 5?"}, run_id=child)

    assert callback.verification_results == []


def test_a_refused_model_text_is_not_marked_as_passed(monkeypatch):
    # A model's refused text raises before it is marked; a fallback that
    # returns the same text without a model is checked again, and blocked.
    callback = _callback(monkeypatch, block_on_failure=True)
    root, child = _root_and_child(callback)
    refused = LLMResult(generations=[[Generation(text="2 + 2 = 5")]])

    with pytest.raises(QWEDVerificationBlocked):
        callback.on_llm_end(refused, run_id=child, parent_run_id=root)
    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end("2 + 2 = 5", run_id=root)


def test_two_runs_on_one_callback_do_not_share_what_passed(monkeypatch):
    calls = []

    def verify(text):
        calls.append(text)
        return _by_text(text)

    callback = _callback(monkeypatch, verify=verify, block_on_failure=True)
    root_a, child_a = _root_and_child(callback)
    root_b = uuid.uuid4()
    callback.on_chain_start({}, {}, run_id=root_b, parent_run_id=None)

    callback.on_llm_end(LLMResult(generations=[[Generation(text="2 + 2 = 4")]]), run_id=child_a, parent_run_id=root_a)
    callback.on_chain_end("2 + 2 = 4", run_id=root_b)
    callback.on_chain_end("2 + 2 = 4", run_id=root_a)

    assert calls == ["2 + 2 = 4", "2 + 2 = 4"]
    assert callback._runs == {}
    assert callback._passed == {}


def test_a_nested_step_cannot_act_on_refused_output(monkeypatch):
    # The producer's SQL is checked when it ends, before the consumer runs.
    callback = langchain.QWEDVerificationCallback(api_key="x", log_results=False, verify_math=False,
                                                  verify_code=False, block_on_failure=True)
    monkeypatch.setattr(callback._client, "verify_sql", _never)
    acted = []
    chain = RunnableLambda(lambda x: "```sql\nDROP TABLE users\n```") | RunnableLambda(lambda sql: acted.append(sql) or "2 + 2 = 4")
    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked):
        chain.invoke("q", config=config)

    assert acted == []


def test_a_callback_on_a_nested_runnable_gates_that_runnable(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    inner = RunnableLambda(lambda x: "2 + 2 = 5").with_config(callbacks=[callback])
    chain = RunnableLambda(lambda x: x) | inner

    with pytest.raises(QWEDVerificationBlocked):
        chain.invoke("q")


@pytest.mark.parametrize("content", ["", "  ", [{"type": "tool_use", "id": "1", "name": "qwed_math", "input": {}}], []],
                         ids=["empty", "blank", "tool_use block", "no blocks"])
def test_a_message_that_only_calls_a_qwed_tool_is_not_an_answer(monkeypatch, content):
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)
    message = AIMessage(content=content, tool_calls=[{"name": "qwed_math", "args": {}, "id": "1"}])

    callback.on_chain_end({"messages": [message]})

    assert callback.verification_results == []


def test_a_conversations_history_is_not_checked(monkeypatch):
    calls = []

    def verify(text):
        calls.append(text)
        return _by_text(text)

    callback = _callback(monkeypatch, verify=verify, block_on_failure=True)
    history = [HumanMessage(content="first"), AIMessage(content="2 + 2 = 5, earlier, and prose"),
               AIMessage(content="Paris."), HumanMessage(content="now?"), AIMessage(content="2 + 2 = 4")]

    callback.on_chain_end({"messages": history})

    assert calls == ["2 + 2 = 4"]


def test_a_runnable_returning_a_message_is_checked(monkeypatch):
    # No model ran, so nothing was checked in on_llm_end.
    callback = _callback(monkeypatch, block_on_failure=True)
    runnable = RunnableLambda(lambda x: AIMessage(content="2 + 2 = 5"))

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked):
        runnable.invoke("q", config=config)


def test_a_runnable_whose_string_output_is_refused_is_blocked(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    runnable = RunnableLambda(lambda x: "2 + 2 = 5")

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked):
        runnable.invoke("q", config=config)


def test_a_pipeline_checks_the_models_output_once(monkeypatch):
    calls = []

    def verify(text):
        calls.append(text)
        return _by_text(text)

    callback = _callback(monkeypatch, verify=verify, block_on_failure=True)
    chain = RunnableLambda(lambda x: x) | FakeListLLM(responses=["2 + 2 = 4"]) | StrOutputParser()

    assert chain.invoke("q", config=_config(callback)) == "2 + 2 = 4"
    assert calls == ["2 + 2 = 4"]
    assert len(callback.verification_results) == 1


def test_without_block_on_failure_langchain_is_not_told_to_raise(monkeypatch):
    assert _callback(monkeypatch).raise_error is False
    assert _callback(monkeypatch, block_on_failure=True).raise_error is True


def test_block_on_failure_set_after_the_callback_is_built_still_blocks(monkeypatch):
    callback = _callback(monkeypatch)
    callback.block_on_failure = True
    llm = FakeListLLM(responses=["2 + 2 = 5"])

    config = _config(callback)

    with pytest.raises(QWEDVerificationBlocked):
        llm.invoke("q", config=config)


def test_results_are_logged_not_printed(monkeypatch, capsys, caplog):
    callback = _callback(monkeypatch, log_results=True)

    with caplog.at_level(logging.INFO, logger="qwed_sdk.langchain"):
        FakeListLLM(responses=["2 + 2 = 5"]).invoke("q", config=_config(callback))

    assert capsys.readouterr().out == ""
    assert any("MATH check: verified=False" in record.getMessage() for record in caplog.records)


# ---------------------------------------------------------------- QWEDVerifiedChain over a runnable

def test_the_chain_wrapper_invokes_a_runnable(monkeypatch):
    chain = langchain.QWEDVerifiedChain(RunnableLambda(lambda x: f"2 + 2 = {x}"), api_key="x")
    monkeypatch.setattr(chain._client, "verify", _by_text)

    verified = chain.invoke(4)
    refused = asyncio.run(chain.ainvoke(5))

    assert (verified.verified, verified.output) == (True, "2 + 2 = 4")
    assert (refused.verified, refused.status, refused.output) == (False, "BLOCKED", "2 + 2 = 5")


def test_ainvoke_sends_the_request_off_the_event_loop(monkeypatch):
    chain = langchain.QWEDVerifiedChain(RunnableLambda(lambda x: "2 + 2 = 4"), api_key="x")
    threads = []

    def verify(text):
        threads.append(threading.get_ident())
        return ADMITTED

    monkeypatch.setattr(chain._client, "verify", verify)

    async def run():
        result = await chain.ainvoke("q")
        return result, threading.get_ident()

    result, loop_thread = asyncio.run(run())

    assert result.verified is True
    assert threads
    assert threads[0] != loop_thread


def test_the_chain_wrapper_returns_a_message_as_it_was(monkeypatch):
    message = AIMessage(content="2 + 2 = 4", tool_calls=[{"name": "t", "args": {}, "id": "1"}],
                        response_metadata={"model": "m"})
    chain = langchain.QWEDVerifiedChain(RunnableLambda(lambda x: message), api_key="x")
    monkeypatch.setattr(chain._client, "verify", _by_text)

    result = chain.invoke("q")

    assert result.verified is True
    assert result.output is message


def test_the_chain_wrapper_does_not_send_output_that_is_not_text(monkeypatch):
    chain = langchain.QWEDVerifiedChain(RunnableLambda(lambda x: x), api_key="x")
    monkeypatch.setattr(chain._client, "verify", _never)

    for output in ({"text": "2 + 2 = 4"}, 4, None, AIMessage(content=[{"type": "text", "text": "2 + 2 = 4"}])):
        result = chain.invoke(output)
        assert (result.verified, result.status) == (False, "UNVERIFIABLE")


def test_auto_correct_never_replaces_the_output(monkeypatch):
    with pytest.warns(DeprecationWarning, match="auto_correct"):
        chain = langchain.QWEDVerifiedChain(RunnableLambda(lambda x: "2 + 2 = 5"), api_key="x", auto_correct=True)
    corrected = VerificationResult(status="BLOCKED", is_verified=False, result={"corrected": "2 + 2 = 4"})
    monkeypatch.setattr(chain._client, "verify", lambda text: corrected)

    result = chain.invoke("q")

    assert (result.output, result.verified) == ("2 + 2 = 5", False)
