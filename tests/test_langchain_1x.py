"""qwed_sdk.langchain on LangChain 1.x, through LangChain itself (#795).

The module imported ``langchain.callbacks.base`` and ``langchain.schema``,
which LangChain 1.x removed, so every class fell back to ``object``: the
tools were not tools, and the callback made ``invoke`` raise. The tests that
existed called ``_run()`` directly, which works on any object, so CI never
saw it. ``block_on_failure`` was stored and never read.

Every test here goes through LangChain: ``invoke`` on a model, a tool or an
agent. The QWED server is mocked, as in the other integration tests.

With QWED_REQUIRE_LANGCHAIN set (the LangChain CI job), a missing LangChain
fails these tests instead of skipping them.
"""

import asyncio
import logging
import os

import pytest

if os.environ.get("QWED_REQUIRE_LANGCHAIN"):
    import langchain_core  # noqa: F401
else:
    pytest.importorskip("langchain_core")

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models.fake import FakeListLLM
from langchain_core.language_models.fake_chat_models import FakeListChatModel, GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import Generation, LLMResult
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


def _never(*args, **kwargs):
    raise AssertionError("no QWED engine should run")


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
    agents = pytest.importorskip("langchain.agents")
    if not hasattr(agents, "create_agent"):
        pytest.skip("this langchain has no create_agent")

    class ToolCallingModel(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

    tool = langchain.QWEDMathTool(api_key="x")
    monkeypatch.setattr(tool._client, "verify_math", lambda expression: REFUSED)
    model = ToolCallingModel(messages=iter([
        AIMessage(content="", tool_calls=[{"name": "qwed_math", "args": {"expression": "2+2=5"}, "id": "call_1"}]),
        AIMessage(content="It is wrong."),
    ]))

    out = agents.create_agent(model, tools=[tool]).invoke({"messages": [{"role": "user", "content": "Is 2+2=5?"}]})

    tool_messages = [m for m in out["messages"] if m.type == "tool"]
    assert len(tool_messages) == 1
    assert "VERIFIED" not in tool_messages[0].content


# ---------------------------------------------------------------- the callback, through invoke

def test_the_callback_records_without_blocking(monkeypatch):
    callback = _callback(monkeypatch)

    answer = FakeListLLM(responses=["2 + 2 = 5"]).invoke("q", config={"callbacks": [callback]})

    assert answer == "2 + 2 = 5"
    assert callback.verification_results[-1]["verifications"][0]["verified"] is False
    assert callback.get_summary()["verified"] == 0


def test_block_on_failure_stops_a_refused_output(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    returned = []

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        returned.append(FakeListLLM(responses=["2 + 2 = 5"]).invoke("q", config={"callbacks": [callback]}))

    assert returned == []
    assert blocked.value.results["verifications"][0]["status"] == "BLOCKED"


def test_block_on_failure_stops_a_chat_model_and_an_async_call(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)

    with pytest.raises(QWEDVerificationBlocked):
        FakeListChatModel(responses=["2 + 2 = 5"]).invoke("q", config={"callbacks": [callback]})
    with pytest.raises(QWEDVerificationBlocked):
        asyncio.run(FakeListLLM(responses=["2 + 2 = 5"]).ainvoke("q", config={"callbacks": [callback]}))


def test_block_on_failure_lets_a_verified_output_through(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)

    assert FakeListLLM(responses=["2 + 2 = 4"]).invoke("q", config={"callbacks": [callback]}) == "2 + 2 = 4"


@pytest.mark.parametrize("verify, status", [
    (lambda text: REFUSED, "BLOCKED"),
    (lambda text: UNDECIDED, "UNVERIFIABLE"),
    (lambda text: (_ for _ in ()).throw(RuntimeError("server down")), "UNVERIFIABLE"),
], ids=["refused", "unverifiable", "check raises"])
def test_every_check_that_is_not_verified_blocks(monkeypatch, verify, status):
    callback = _callback(monkeypatch, verify=verify, block_on_failure=True)

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        FakeListLLM(responses=["2 + 2 = 4"]).invoke("q", config={"callbacks": [callback]})

    assert blocked.value.results["verifications"][0]["status"] == status


def test_an_unverifiable_sql_or_code_check_blocks(monkeypatch):
    # SQL with no schema is UNVERIFIABLE, and sent nowhere.
    callback = langchain.QWEDVerificationCallback(api_key="x", log_results=False, verify_math=False,
                                                  verify_code=False, block_on_failure=True)
    monkeypatch.setattr(callback._client, "verify_sql", _never)

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        FakeListLLM(responses=["```sql\nSELECT 1\n```"]).invoke("q", config={"callbacks": [callback]})

    assert blocked.value.results["verifications"][0] == {
        "type": "sql", "verified": False, "status": "UNVERIFIABLE", "reason": langchain.NO_SQL_SCHEMA,
    }


def test_an_output_with_nothing_to_check_is_not_blocked(monkeypatch):
    # The callback gates what it checks; prose with no math, code or SQL has
    # no check, and get_summary does not count it as verified.
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)

    for text in ("", "Paris is the capital of France."):
        assert FakeListLLM(responses=[text]).invoke("q", config={"callbacks": [callback]}) == text
    assert callback.get_summary() == {"total_outputs": 2, "verified": 0, "verification_rate": 0.0}


def test_one_bad_generation_among_several_blocks_after_all_are_recorded(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)
    response = LLMResult(generations=[[Generation(text="2 + 2 = 4"), Generation(text="2 + 2 = 5")],
                                      [Generation(text="2 + 2 = 4")]])

    with pytest.raises(QWEDVerificationBlocked) as blocked:
        callback.on_llm_end(response)

    assert len(callback.verification_results) == 3
    assert blocked.value.results["text"] == "2 + 2 = 5"


@pytest.mark.parametrize("outputs", [
    {"answer": 5, "messages": [AIMessage(content="2 + 2 = 5")], "none": None},
    AIMessage(content="2 + 2 = 5"),
    42,
    None,
    ["2 + 2 = 5"],
], ids=["dict of non-strings", "a message", "an int", "None", "a list"])
def test_on_chain_end_skips_values_that_are_not_text(monkeypatch, outputs):
    # Messages are checked where the model made them, in on_llm_end.
    callback = _callback(monkeypatch, verify=_never, block_on_failure=True)

    callback.on_chain_end(outputs)

    assert callback.verification_results == []


@pytest.mark.parametrize("outputs", ["2 + 2 = 5", {"text": "2 + 2 = 5", "n": 1}], ids=["a string", "a dict"])
def test_on_chain_end_checks_text_from_a_runnable_or_a_chain(monkeypatch, outputs):
    callback = _callback(monkeypatch, block_on_failure=True)

    with pytest.raises(QWEDVerificationBlocked):
        callback.on_chain_end(outputs)


def test_a_runnable_whose_output_is_refused_is_blocked(monkeypatch):
    callback = _callback(monkeypatch, block_on_failure=True)

    with pytest.raises(QWEDVerificationBlocked):
        RunnableLambda(lambda x: "2 + 2 = 5").invoke("q", config={"callbacks": [callback]})


def test_without_block_on_failure_langchain_is_not_told_to_raise(monkeypatch):
    assert _callback(monkeypatch).raise_error is False
    assert _callback(monkeypatch, block_on_failure=True).raise_error is True


def test_block_on_failure_set_after_the_callback_is_built_still_blocks(monkeypatch):
    callback = _callback(monkeypatch)
    callback.block_on_failure = True

    with pytest.raises(QWEDVerificationBlocked):
        FakeListLLM(responses=["2 + 2 = 5"]).invoke("q", config={"callbacks": [callback]})


def test_results_are_logged_not_printed(monkeypatch, capsys, caplog):
    callback = _callback(monkeypatch, log_results=True)

    with caplog.at_level(logging.INFO, logger="qwed_sdk.langchain"):
        FakeListLLM(responses=["2 + 2 = 5"]).invoke("q", config={"callbacks": [callback]})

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


def test_the_chain_wrapper_reads_a_message_and_refuses_other_output(monkeypatch):
    chain = langchain.QWEDVerifiedChain(RunnableLambda(lambda x: x), api_key="x")
    monkeypatch.setattr(chain._client, "verify", _by_text)

    assert chain.invoke(AIMessage(content="2 + 2 = 4")).verified is True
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
