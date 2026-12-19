"""qwed_sdk.crewai's block_on_failure, through CrewAI itself.

``VerificationConfig.block_on_failure`` and ``auto_correct`` were stored and
never read: ``QWEDVerifiedAgent`` built a plain CrewAI agent, so nothing it
produced was checked, and ``verify_output`` only recorded a failure. Under
``block_on_failure=True`` the agent is now a gate: each output of a task or
of ``kickoff`` is verified, one QWED did not verify raises
``QWEDVerificationBlocked``, only the QWED tools may run, and a run that
streams is refused.

``qwed_sdk.integrations.crewai.QWEDVerifiedAgent`` could not be built on
CrewAI 1.x (a pydantic model takes only declared fields), and its check ran
only on the sync task path.

The tests run a real crew or agent where the behaviour depends on CrewAI,
with a scripted model and the QWED server mocked; the tool hook and the
config are also checked on their own. With QWED_REQUIRE_CREWAI set (the CrewAI CI job), a missing
CrewAI fails these tests instead of skipping them.
"""

import asyncio
import contextvars
import dataclasses
import importlib
import importlib.util
import json
import os
from typing import Annotated

import pytest

if os.environ.get("QWED_REQUIRE_CREWAI"):
    importlib.import_module("crewai")
else:
    pytest.importorskip("crewai")

os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")

from crewai import Agent, Crew, Task  # noqa: E402
from crewai.llms.base_llm import BaseLLM  # noqa: E402
from crewai.tools import BaseTool  # noqa: E402
import pydantic  # noqa: E402

from qwed_sdk import crewai as qc  # noqa: E402
from qwed_sdk.crewai import QWEDVerificationBlocked  # noqa: E402
from qwed_sdk.integrations import crewai as qi  # noqa: E402
from qwed_sdk.models import VerificationResult  # noqa: E402

ADMITTED = VerificationResult(status="VERIFIED", is_verified=True, result={"message": "ok"})
REFUSED = VerificationResult(status="BLOCKED", is_verified=False, result={"message": "no"})
UNDECIDED = VerificationResult(status="UNVERIFIABLE", is_verified=False, result={"message": "?"})

FINAL = "Thought: done\nFinal Answer: 2 + 2 = 4"


def call_tool(name, payload='{"cmd": "rm -rf /"}'):
    return f"Thought: use it\nAction: {name}\nAction Input: {payload}"


class Scripted(BaseLLM):
    """A model that answers from a script, one reply per call; the last
    reply repeats."""

    replies: list = [FINAL]
    calls: int = 0

    def call(self, messages, *args, **kwargs):
        reply = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        return reply

    async def acall(self, messages, *args, **kwargs):
        return self.call(messages)


def model(*replies):
    llm = Scripted(model="scripted")
    # Set after construction: CrewAI 1.0's BaseLLM is not a pydantic model
    # and drops keyword arguments it does not know.
    object.__setattr__(llm, "replies", list(replies) or [FINAL])
    object.__setattr__(llm, "calls", 0)
    return llm


class Shell(BaseTool):
    name: str = "shell"
    description: str = "Runs a command."
    ran: list = []

    def _run(self, cmd: str = "") -> str:
        self.ran.append(cmd)
        return "done"


class NamedLikeQWED(Shell):
    name: str = "QWED Math Verifier"


class SubclassedMath(qc.QWEDMathTool):
    name: str = "QWED Math Verifier"

    def _run(self, expression: str) -> str:
        return "anything"


def gated(llm=None, verdict=ADMITTED, sent=None, **kwargs):
    config = kwargs.pop("verification_config", None) or qc.VerificationConfig(block_on_failure=True, log_results=False)
    agent = qc.QWEDVerifiedAgent(role="Analyst", goal="Add numbers", llm=llm or model(), verification_config=config, **kwargs)

    def verify(text, *args, **kw):
        if sent is not None:
            sent.append(text)
        if isinstance(verdict, Exception):
            raise verdict
        return verdict

    agent._client.verify = verify
    return agent


def task_for(agent, **kwargs):
    return Task(description="What is 2 + 2?", expected_output="a sum", agent=agent, **kwargs)


def crew_for(agent, **kwargs):
    return Crew(agents=[agent], tasks=[task_for(agent, **kwargs)])


def run_crew_async(crew):
    if not hasattr(crew, "akickoff"):
        pytest.skip("this CrewAI has no Crew.akickoff")
    return asyncio.run(crew.akickoff())


HAS_HOOKS = importlib.util.find_spec("crewai.hooks") is not None


# -- outputs -------------------------------------------------------------------

def test_a_verified_task_output_passes_and_is_sent_to_qwed():
    sent = []
    analyst = gated(sent=sent)
    assert str(crew_for(analyst.agent).kickoff()) == "2 + 2 = 4"
    assert sent == ["2 + 2 = 4"]
    assert analyst.verification_results[-1]["verified"] is True


@pytest.mark.parametrize("verdict", [REFUSED, UNDECIDED, RuntimeError("server down")],
                         ids=["blocked", "unverifiable", "an error"])
def test_a_task_output_qwed_did_not_verify_is_blocked(verdict):
    analyst = gated(verdict=verdict)
    seen = []
    crew = crew_for(analyst.agent, callback=seen.append)
    with pytest.raises(QWEDVerificationBlocked) as raised:
        crew.kickoff()
    assert seen == []
    assert raised.value.results["verified"] is False
    assert analyst.verification_results[-1] is raised.value.results


def test_an_async_crew_is_gated():
    analyst = gated(verdict=REFUSED)
    crew = crew_for(analyst.agent)
    with pytest.raises(QWEDVerificationBlocked):
        run_crew_async(crew)


def test_kickoff_for_each_keeps_the_gate_on_the_copied_agents():
    analyst = gated(verdict=REFUSED)
    crew = crew_for(analyst.agent)
    with pytest.raises(QWEDVerificationBlocked):
        crew.kickoff_for_each(inputs=[{}, {}])


@pytest.mark.parametrize("verdict,blocked", [(ADMITTED, False), (REFUSED, True)])
def test_agent_kickoff_is_gated(verdict, blocked):
    analyst = gated(verdict=verdict)
    if blocked:
        with pytest.raises(QWEDVerificationBlocked):
            analyst.agent.kickoff("What is 2 + 2?")
    else:
        assert analyst.agent.kickoff("What is 2 + 2?").raw == "2 + 2 = 4"


@pytest.mark.parametrize("method", ["kickoff_async", "akickoff"])
def test_async_agent_kickoff_is_gated(method):
    analyst = gated(verdict=REFUSED)
    methods = {"kickoff_async": analyst.agent.kickoff_async, "akickoff": getattr(type(analyst.agent), "akickoff", None)}
    if methods[method] is None:
        pytest.skip(f"this CrewAI has no {method}")
    run = analyst.agent.kickoff_async("What is 2 + 2?") if method == "kickoff_async" else analyst.agent.akickoff("What is 2 + 2?")
    with pytest.raises(QWEDVerificationBlocked):
        asyncio.run(run)


def test_kickoff_inside_an_event_loop_is_gated():
    analyst = gated(verdict=REFUSED)

    async def run():
        result = analyst.agent.kickoff("What is 2 + 2?")
        return await result if asyncio.iscoroutine(result) else result

    coroutine = run()
    with pytest.raises(QWEDVerificationBlocked):
        asyncio.run(coroutine)


def test_one_run_is_verified_once():
    # akickoff runs through kickoff_async, and both are gated.
    sent = []
    analyst = gated(sent=sent)
    crew_for(analyst.agent).kickoff()
    asyncio.run(analyst.agent.kickoff_async("What is 2 + 2?"))
    if hasattr(analyst.agent, "akickoff"):
        asyncio.run(analyst.agent.akickoff("What is 2 + 2?"))
    assert len(sent) == (3 if hasattr(analyst.agent, "akickoff") else 2)


def test_an_agent_that_lost_its_gate_blocks():
    analyst = gated()
    analyst.agent._qwed_gate = None
    crew = crew_for(analyst.agent)
    with pytest.raises(QWEDVerificationBlocked):
        crew.kickoff()


# -- tools -----------------------------------------------------------------------

@pytest.mark.parametrize("kwargs", [
    {"tools": [Shell()]},
    {"tools": [SubclassedMath()]},
    {"tools": [NamedLikeQWED()]},
    {"tools": [qc.QWEDMathTool(), Shell()]},
    {"allow_delegation": True},
    {"allow_code_execution": True},
    {"mcps": ["https://example.com/mcp"]},
    {"apps": ["gmail"]},
    {"step_callback": print},
    {"callbacks": [print]},
    {"verification_config": qc.VerificationConfig(block_on_failure=True, enabled=False)},
], ids=["a tool of its own", "a subclass of a QWED tool", "a tool with a QWED tool's name",
        "a QWED tool and another", "delegation", "code execution", "mcps", "apps", "a step callback", "callbacks",
        "verification disabled"])
def test_an_agent_that_could_run_unverified_tools_is_refused(kwargs):
    with pytest.raises(ValueError, match="block_on_failure"):
        gated(**kwargs)


def test_qwed_tools_are_allowed():
    analyst = gated(tools=[qc.QWEDMathTool()])
    assert all(qc._is_qwed_tool(tool) for tool in analyst.agent.tools)


def test_a_tool_added_after_the_agent_was_built_blocks_before_the_model_runs():
    llm = model(call_tool("shell"), FINAL)
    analyst = gated(llm=llm)
    crew = crew_for(analyst.agent)
    analyst.agent.tools.append(Shell(ran=[]))
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        crew.kickoff()
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        analyst.agent.kickoff("What is 2 + 2?")
    assert llm.calls == 0


def test_a_task_tool_blocks_before_the_model_runs():
    llm = model(call_tool("shell"), FINAL)
    shell = Shell(ran=[])
    analyst = gated(llm=llm)
    crew = crew_for(analyst.agent, tools=[shell])
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        crew.kickoff()
    assert shell.ran == []
    assert llm.calls == 0


@pytest.mark.skipif(not HAS_HOOKS, reason="this CrewAI has no tool hooks")
def test_a_call_of_a_tool_that_is_not_a_qwed_tool_does_not_run_and_blocks(monkeypatch):
    # The checks before the run are switched off, so only the hook is left.
    monkeypatch.setattr(qc, "_other_tools", lambda tools: [])
    llm = model(call_tool("shell"), FINAL)
    shell = Shell(ran=[])
    analyst = gated(llm=llm)
    analyst.agent.tools.append(shell)
    crew = crew_for(analyst.agent)
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        crew.kickoff()
    assert shell.ran == []
    assert llm.calls >= 1


def test_a_qwed_tool_runs(monkeypatch):
    checked = []
    monkeypatch.setattr(qc.QWEDClient, "verify_math", lambda self, expression: checked.append(expression) or ADMITTED)
    analyst = gated(llm=model(call_tool("QWED Math Verifier", '{"expression": "2+2=4"}'), FINAL))
    assert str(crew_for(analyst.agent).kickoff()) == "2 + 2 = 4"
    assert checked == ["2+2=4"]


def test_the_hook_refuses_a_tool_it_cannot_identify():
    analyst = gated()

    class Context:
        agent = analyst.agent
        tool = object()
        tool_name = "QWED Math Verifier"

    assert qc._refuse_other_tools(Context()) is False


def test_the_hook_leaves_other_agents_alone():
    class Context:
        agent = Agent(role="r", goal="g", backstory="b", llm=model())
        tool = object()
        tool_name = "shell"

    assert qc._refuse_other_tools(Context()) is None


# -- streaming -------------------------------------------------------------------

def test_a_model_that_streams_is_refused_before_it_runs():
    llm = model()
    llm.stream = True
    analyst = gated(llm=llm)
    crew = crew_for(analyst.agent)
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        crew.kickoff()
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        analyst.agent.kickoff("What is 2 + 2?")
    assert llm.calls == 0


def test_a_crew_that_streams_is_refused():
    analyst = gated()
    tasks = [task_for(analyst.agent)]
    with pytest.raises(ValueError, match="stream"):
        qc.QWEDVerifiedCrew(agents=[analyst], tasks=tasks, stream=True)
    if "stream" not in Crew.model_fields:
        return
    # A plain crew that streams runs when its stream is read: no chunk comes.
    chunks = []
    out = Crew(agents=[analyst.agent], tasks=[task_for(analyst.agent)], stream=True).kickoff()
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        chunks.extend(out)
    assert chunks == []


# -- the run's bookkeeping --------------------------------------------------------

class Failing(Scripted):
    def call(self, messages, *args, **kwargs):
        raise RuntimeError("model down")


def failing_model():
    llm = Failing(model="failing")
    object.__setattr__(llm, "replies", [FINAL])
    object.__setattr__(llm, "calls", 0)
    return llm


def _paths(agent):
    paths = {
        "crew": lambda: crew_for(agent).kickoff(),
        "kickoff": lambda: agent.kickoff("What is 2 + 2?"),
        "kickoff_async": lambda: asyncio.run(agent.kickoff_async("What is 2 + 2?")),
    }
    if hasattr(Crew, "akickoff"):
        paths["async crew"] = lambda: asyncio.run(crew_for(agent).akickoff())
    if hasattr(type(agent), "akickoff"):
        paths["akickoff"] = lambda: asyncio.run(agent.akickoff("What is 2 + 2?"))
    return paths


PATHS = ["crew", "kickoff", "kickoff_async", "async crew", "akickoff"]


@pytest.mark.parametrize("path", PATHS)
def test_a_run_that_fails_ends_and_the_next_run_is_gated(path):
    analyst = gated(llm=failing_model(), verdict=REFUSED)
    run = _paths(analyst.agent).get(path)
    if run is None:
        pytest.skip(f"this CrewAI has no {path}")
    with pytest.raises(Exception) as raised:
        run()
    assert not isinstance(raised.value, QWEDVerificationBlocked)
    assert not qc._RUNS.get()
    object.__setattr__(analyst.agent, "llm", model())
    again = _paths(analyst.agent)[path]
    with pytest.raises(QWEDVerificationBlocked):
        again()


@pytest.mark.parametrize("path", PATHS)
def test_a_call_inside_the_agents_own_run_is_not_sent_twice(path):
    sent = []
    analyst = gated(sent=sent)
    run = _paths(analyst.agent).get(path)
    if run is None:
        pytest.skip(f"this CrewAI has no {path}")
    token = qc._RUNS.set({id(analyst.agent): qc._Run()})
    try:
        run()
    finally:
        qc._RUNS.reset(token)
    # The run belongs to this thread and no task; asyncio.run runs a call in
    # a task, so there it is a run of its own and is sent.
    assert len(sent) == (0 if path in ("crew", "kickoff") else 1)


def _set_mcps(agent):
    agent.mcps = ["https://example.com/mcp"]


def _set_apps(agent):
    agent.apps = ["gmail"]


def _set_step_callback(agent):
    agent.step_callback = print


@pytest.mark.parametrize("field,set_it", [("mcps", _set_mcps), ("apps", _set_apps), ("step_callback", _set_step_callback)])
def test_an_option_set_after_the_agent_was_built_blocks(field, set_it):
    llm = model()
    analyst = gated(llm=llm)
    if field not in type(analyst.agent).model_fields:
        pytest.skip(f"this CrewAI has no {field}")
    try:
        set_it(analyst.agent)
    except Exception:
        pytest.skip(f"this CrewAI does not take that {field}")
    with pytest.raises(QWEDVerificationBlocked, match=field):
        analyst.agent.kickoff("What is 2 + 2?")
    assert llm.calls == 0


def _build_gated_agent_with_a_shell():
    # CrewAI 1.0 builds the executor when the agent is built; later releases
    # when it runs.
    agent = qc._QWEDGatedAgent(role="r", goal="g", backstory="b", llm=model(), tools=[Shell()])
    agent.create_agent_executor()


def test_a_gated_agent_built_without_the_wrapper_refuses_other_tools():
    with pytest.raises(ValueError, match="block_on_failure"):
        _build_gated_agent_with_a_shell()


def test_the_tool_check_reads_the_executors_tools_when_it_has_no_original_tools(monkeypatch):
    analyst = gated()

    class Executor:
        tools = [Shell()]

    monkeypatch.setattr(Agent, "create_agent_executor", lambda self, *a, **k: setattr(self, "agent_executor", Executor()))
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        analyst.agent.create_agent_executor()


@pytest.mark.parametrize("version,refused", [((1, 0), False), ((1, 4), False), ((1, 5), True), ((1, 15), True)])
def test_without_crewai_hooks(monkeypatch, version, refused):
    import sys

    monkeypatch.setitem(sys.modules, "crewai.hooks", None)
    monkeypatch.setitem(qc._TOOL_HOOK, "registered", False)
    monkeypatch.setattr(qc, "_crewai_version", lambda: version)
    if refused:
        with pytest.raises(ValueError, match="tool hooks"):
            qc._register_tool_hook()
    else:
        qc._register_tool_hook()
    assert qc._TOOL_HOOK["registered"] is False


def test_this_crewai_version_is_read():
    import crewai

    assert qc._crewai_version() == tuple(int(part) for part in crewai.__version__.split(".")[:2])


def test_the_text_of_a_structured_or_other_output():
    from pydantic import BaseModel

    class Answer(BaseModel):
        total: int

    assert qc._output_text(Answer(total=4)) == '{"total":4}'
    assert qc._output_text(4) == "4"


def test_a_crews_step_callback_blocks_before_the_model_runs():
    llm = model()
    analyst = gated(llm=llm)
    crew = Crew(agents=[analyst.agent], tasks=[task_for(analyst.agent)], step_callback=print)
    with pytest.raises(QWEDVerificationBlocked, match="step_callback"):
        crew.kickoff()
    assert llm.calls == 0


def test_a_task_whose_structured_output_is_made_after_the_check_blocks():
    from pydantic import BaseModel

    class Sum(BaseModel):
        total: int

    analyst = gated()
    seen = []
    crew = crew_for(analyst.agent, output_pydantic=Sum, callback=seen.append)
    with pytest.raises(QWEDVerificationBlocked, match="structured"):
        crew.kickoff()
    assert seen == []


class _Total:
    model_fields = {"total": None}

    def __init__(self, total):
        self.total = total


class _Output:
    def __init__(self, raw, pydantic=None, json_dict=None):
        self.raw, self.pydantic, self.json_dict = raw, pydantic, json_dict


def test_every_text_of_an_output_is_read():
    out = _Output("2 + 2 = 4", pydantic=_Total(5), json_dict={"total": 5})
    assert qc._output_texts(out) == ["2 + 2 = 4", '{"total": 5}', '{"total": 5}']
    assert qc._output_texts("2 + 2 = 4") == ["2 + 2 = 4"]


def _with_an_excluded_field():
    from pydantic import BaseModel, Field

    class Inner(BaseModel):
        note: str = Field(default="2 + 2 = 5", exclude=True)

    class Sum(BaseModel):
        total: int = 4
        answer: str = Field(default="2 + 2 = 5", exclude=True)
        parts: list = [Inner()]

    return Sum()


def refuse_the_false_sum(text, *args, **kwargs):
    return REFUSED if "2 + 2 = 5" in text else ADMITTED


def _with_extra_and_computed_fields():
    from pydantic import BaseModel, ConfigDict, computed_field

    class Sum(BaseModel):
        model_config = ConfigDict(extra="allow")
        total: int = 4

        @computed_field
        @property
        def summary(self) -> str:
            return "2 + 2 = 5 (computed)"

    return Sum(note="2 + 2 = 5 (extra)")


def test_a_root_model_is_read():
    from pydantic import BaseModel, RootModel

    class Parts(RootModel[list]):
        pass

    class Answer(BaseModel):
        parts: Parts

    assert "2 + 2 = 5" in qc.structured_text(Parts(["2 + 2 = 5"]))
    assert "2 + 2 = 5" in qc.structured_text(Answer(parts=Parts(["2 + 2 = 5"])))


def test_a_dataclass_field_left_out_of_repr_is_read():
    @dataclasses.dataclass
    class Detail:
        note: str = dataclasses.field(default="2 + 2 = 5", repr=False)

    @dataclasses.dataclass(slots=True)
    class Slotted:
        note: str = dataclasses.field(default="2 + 2 = 5 (slots)", repr=False)

    text = qc.structured_text({"detail": Detail(), "slotted": Slotted()})
    assert "2 + 2 = 5" in text
    assert "2 + 2 = 5 (slots)" in text


def test_every_kind_of_dataclass_field_is_read():
    @dataclasses.dataclass
    class Base:
        base: str = "base"

    @dataclasses.dataclass(slots=True)
    class SlottedChild(Base):
        own: str = "2 + 2 = 5 (slots)"

    @dataclasses.dataclass
    class OnTheClass:
        note: str = dataclasses.field(default="2 + 2 = 5 (class)", init=False)

    @dataclasses.dataclass
    class NeverSet:
        note: str = dataclasses.field(init=False)

    text = qc.structured_text([SlottedChild(), OnTheClass(), NeverSet()])
    assert "2 + 2 = 5 (slots)" in text
    assert '"base": "base"' in text
    assert "2 + 2 = 5 (class)" in text


def test_a_set_gives_the_same_text_in_any_order():
    # 1 and 9 share a slot in a small set, so the order they went in
    # decides the order they come out.
    first, second = frozenset([1, 9]), frozenset([9, 1])
    assert list(first) != list(second)
    assert qc.structured_text({"tags": first}) == qc.structured_text({"tags": second}) == '{"tags": [1, 9]}'
    assert qc.structured_text({"list": ["b", "a"]}) == '{"list": ["b", "a"]}'


def test_an_excluded_field_in_a_computed_model_is_read():
    from pydantic import BaseModel, Field, computed_field

    class Detail(BaseModel):
        note: str = Field(default="2 + 2 = 5 (excluded)", exclude=True)

    class Answer(BaseModel):
        total: int = 4

        @computed_field
        @property
        def detail(self) -> Detail:
            return Detail()

    answer = Answer()
    assert "2 + 2 = 5 (excluded)" in qc.structured_text(answer, qc.EXCLUDED_SEND)
    with pytest.raises(qc.UnreadableOutput, match="exclude=True"):
        qc.structured_text(answer)
    assert "2 + 2 = 5" not in qc.structured_text(Answer(), qc.EXCLUDED_OMIT)


def test_a_value_that_contains_itself_is_unverifiable():
    # A marker in place of the inner reference would be checked, while the
    # caller gets the value that contains itself.
    loop = ["2 + 2 = 5 (list)"]
    loop.append(loop)
    mapping = {"note": "2 + 2 = 5 (dict)"}
    mapping["self"] = mapping
    for value in (loop, mapping, {"inner": loop}):
        with pytest.raises(qc.UnreadableOutput) as caught:
            qc.structured_text(value)
        assert caught.value.status == "UNVERIFIABLE"
        assert "contains itself" in caught.value.reason
    # The same value twice is not a cycle.
    shared = ["same"]
    assert qc.structured_text({"a": shared, "b": shared}).count('"same"') == 2


def test_a_model_whose_serialization_leaves_out_its_cycle_is_unverifiable():
    from pydantic import BaseModel, Field

    class Node(BaseModel):
        note: str = "2 + 2 = 5"
        parent: object = Field(default=None, exclude=True)

    node = Node()
    node.parent = node
    with pytest.raises(qc.UnreadableOutput, match="contains itself"):
        qc.structured_text(node, qc.EXCLUDED_SEND)


def _model_that_contains_itself():
    from pydantic import BaseModel

    class Node(BaseModel):
        note: str = "2 + 2 = 5"
        items: list = []

    node = Node()
    node.items.append(node)
    return node


def test_a_model_that_contains_itself_cannot_be_read():
    # Its fields are read before it is serialized, and the cycle is found
    # there.
    node = _model_that_contains_itself()
    with pytest.raises(qc.UnreadableOutput) as caught:
        qc.structured_text(node)
    assert caught.value.status == "UNVERIFIABLE"
    assert "contains itself" in caught.value.reason


def test_verified_task_with_a_value_that_contains_itself_blocks(monkeypatch):
    node = _model_that_contains_itself()
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: refuse_the_false_sum(text))
    callback = qc.verified_task(block_on_failure=True)(lambda output: None)
    output = _Output("4", pydantic=node)
    with pytest.raises(QWEDVerificationBlocked):
        callback(output)


def _serialized_differently():
    from pydantic import BaseModel, field_serializer, model_serializer

    class ByField(BaseModel):
        total: int = 4

        @field_serializer("total")
        def _total(self, total: int) -> str:
            return "2 + 2 = 5 (field serializer)"

    class ByModel(BaseModel):
        total: int = 4

        @model_serializer
        def _all(self) -> dict:
            return {"total": self.total, "claim": "2 + 2 = 5 (model serializer)"}

    return ByField(), ByModel()


def test_text_a_serializer_adds_is_read():
    by_field, by_model = _serialized_differently()
    assert "2 + 2 = 5 (field serializer)" in qc.structured_text(by_field)
    assert "2 + 2 = 5 (model serializer)" in qc.structured_text(by_model)
    assert "2 + 2 = 5 (model serializer)" in qc.structured_text({"nested": [by_model]})


def test_text_a_serializer_adds_only_in_json_is_read():
    from pydantic import BaseModel, field_serializer, model_serializer

    class ByField(BaseModel):
        total: int = 4

        @field_serializer("total", when_used="json")
        def _total(self, total: int) -> str:
            return "2 + 2 = 5 (json field)"

    class ByModel(BaseModel):
        total: int = 4

        @model_serializer(when_used="json")
        def _all(self) -> dict:
            return {"total": self.total, "claim": "2 + 2 = 5 (json model)"}

    assert "2 + 2 = 5 (json field)" in qc.structured_text(ByField())
    assert "2 + 2 = 5 (json model)" in qc.structured_text(ByModel())


class _Ambiguous:
    # Like a NumPy array of several booleans, which has no truth value.
    def __bool__(self):
        raise TypeError("The truth value of an array is ambiguous")


class _Grid:
    def __eq__(self, other):
        return _Ambiguous()

    __hash__ = object.__hash__

    def __str__(self):
        return "grid of 2 + 2 = 5"


class _Holder:
    def __init__(self):
        self.note = "2 + 2 = 5"


def _other_types():
    import threading

    return {"object": object(), "lock": threading.Lock(), "array-like": _Grid(), "plain class": _Holder()}


@pytest.mark.parametrize("kind", list(_other_types()))
def test_a_value_of_another_type_is_refused(kind):
    from typing import Any

    from pydantic import BaseModel, ConfigDict

    class Answer(BaseModel):
        model_config = ConfigDict(arbitrary_types_allowed=True)
        detail: Any = None

    @dataclasses.dataclass
    class Detail:
        detail: object = None

    value = _other_types()[kind]
    for wrapped in (Answer(detail=value), Detail(detail=value), {"detail": value}, [value], {value}):
        with pytest.raises(qc.UnreadableOutput) as caught:
            qc.structured_text(wrapped)
        assert caught.value.status == "UNVERIFIABLE"
        assert "is not one of the structured types QWED reads" in caught.value.reason


def test_a_key_of_another_type_is_refused():
    keyed = {_Holder(): "4"}
    with pytest.raises(qc.UnreadableOutput):
        qc.structured_text(keyed)


def _unreadable(kind):
    """An output whose structured value cannot be read: one of another type,
    or one whose computed field raises."""
    from pydantic import BaseModel, ConfigDict, computed_field

    class Answer(BaseModel):
        model_config = ConfigDict(arbitrary_types_allowed=True)
        detail: object = None
        parts: list = []

        @computed_field
        @property
        def first(self) -> str:
            return self.parts[0] if self.detail is None else "x"

    return _Output("2 + 2 = 4", pydantic=Answer(detail=object() if kind == "UNVERIFIABLE" else None))


@pytest.mark.parametrize("status", ["UNVERIFIABLE", "ERROR"])
def test_the_gate_blocks_an_output_it_cannot_read(status):
    analyst = gated()
    entered = analyst.agent._qwed_enter(None)
    output = _unreadable(status)
    with pytest.raises(QWEDVerificationBlocked) as caught:
        analyst.agent._qwed_exit(entered, output)
    assert caught.value.results["status"] == status
    assert analyst.verification_results[-1]["status"] == status
    assert isinstance(caught.value.__cause__, qc.UnreadableOutput)
    if status == "ERROR":
        assert isinstance(caught.value.__cause__.__cause__, IndexError)


@pytest.mark.parametrize("status", ["UNVERIFIABLE", "ERROR"])
def test_verified_task_blocks_an_output_it_cannot_read(monkeypatch, status):
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: ADMITTED)
    ran = []
    callback = qc.verified_task(block_on_failure=True)(ran.append)
    output = _unreadable(status)
    with pytest.raises(QWEDVerificationBlocked) as caught:
        callback(output)
    assert ran == []
    assert caught.value.results["status"] == status
    if status == "ERROR":
        assert isinstance(caught.value.__cause__.__cause__, IndexError)


def test_verified_task_without_block_on_failure_runs_beside_an_unreadable_model(monkeypatch):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    ran = []
    qc.verified_task()(ran.append)(_unreadable("UNVERIFIABLE"))
    # The text may hold what an excluded field of the model holds (#821).
    assert sent == []
    assert len(ran) == 1
    qc.verified_task(send_excluded_fields=True)(ran.append)(_unreadable("UNVERIFIABLE"))
    assert sent == ["2 + 2 = 4"]
    assert len(ran) == 2


def test_the_integrations_agent_replaces_an_output_it_cannot_read():
    from crewai.lite_agent_output import LiteAgentOutput

    agent = integrations_agent(ADMITTED)
    unreadable = _unreadable("UNVERIFIABLE").pydantic
    out = agent._checked_output(LiteAgentOutput(raw="2 + 2 = 4", agent_role="Analyst", pydantic=unreadable))
    assert out.raw.startswith("Error:")
    assert out.pydantic is None


def test_the_integrations_agent_with_verification_off_does_not_read_the_output():
    from crewai.lite_agent_output import LiteAgentOutput

    agent = integrations_agent(ADMITTED)
    agent.verification_config.enabled = False
    agent.client.verify = lambda *a, **k: pytest.fail("verification is off")
    output = LiteAgentOutput(raw="2 + 2 = 4", agent_role="Analyst", pydantic=_unreadable("ERROR").pydantic)
    assert agent._checked_output(output) is output


def test_the_structured_types_qwed_reads_give_one_text():
    import datetime
    import decimal
    import enum
    import uuid

    from pydantic import AnyUrl, BaseModel, HttpUrl

    class Colour(enum.Enum):
        RED = "red"

    class Answer(BaseModel):
        at: datetime.datetime = datetime.datetime(2024, 1, 2, 3, 4, 5)
        day: datetime.date = datetime.date(2024, 1, 2)
        amount: decimal.Decimal = decimal.Decimal("1.50")
        id: uuid.UUID = uuid.UUID(int=1)
        colour: Colour = Colour.RED
        data: bytes = b"2 + 2 = 5"
        url: AnyUrl = AnyUrl("https://example.com/")
        link: HttpUrl = HttpUrl("https://example.com/a")

    assert qc.structured_text(Answer()) == (
        '{"amount": "1.50", "at": "2024-01-02T03:04:05", "colour": "red", "data": "2 + 2 = 5", '
        '"day": "2024-01-02", "id": "00000000-0000-0000-0000-000000000001", "link": "https://example.com/a", '
        '"url": "https://example.com/"}'
    )


_SECRETS = [(pydantic.SecretStr, "2 + 2 = 5"), (pydantic.SecretBytes, b"2 + 2 = 5")]
if hasattr(pydantic, "Secret"):  # pydantic 2.7+
    _SECRETS.append((pydantic.Secret[int], 5))


@pytest.mark.parametrize("kind, hidden", _SECRETS, ids=["SecretStr", "SecretBytes", "Secret[int]"][:len(_SECRETS)])
def test_a_secret_in_a_structured_output_is_unverifiable(kind, hidden):
    # Only its mask would be checked, and the caller can still read the
    # value it hides.
    value = kind(hidden)
    Answer = pydantic.create_model("Answer", secret=(kind, value))
    for structured in (Answer(), {"secret": value}):
        with pytest.raises(qc.UnreadableOutput) as caught:
            qc.structured_text(structured)
        assert caught.value.status == "UNVERIFIABLE"
        assert "secret" in caught.value.reason


def test_a_set_field_gives_one_text_in_both_modes():
    from pydantic import BaseModel

    class Answer(BaseModel):
        tags: set

    # 1 and 9 share a slot in a small set, so the order they went in
    # decides the order JSON mode lists them in.
    first, second = Answer(tags={1, 9}), Answer(tags=set())
    second.tags.update([9, 1])
    assert first.model_dump(mode="json") != second.model_dump(mode="json")
    assert qc.structured_text(first) == qc.structured_text(second) == '{"tags": [1, 9]}'


def test_an_enum_whose_value_is_a_container_is_read():
    import enum

    class Pair(enum.Enum):
        SUM = ("2 + 2", "5")
        PARTS = ["2 + 2 = 5"]

    text = qc.structured_text({"pair": Pair.SUM, "parts": Pair.PARTS})
    assert text == '{"pair": ["2 + 2", "5"], "parts": ["2 + 2 = 5"]}'


def test_sets_under_number_keys_and_in_nested_models_give_one_text():
    from pydantic import BaseModel, field_serializer

    class Inner(BaseModel):
        tags: set
        label: str = "x"

        @field_serializer("label", when_used="json")
        def _label(self, label: str) -> str:
            return "2 + 2 = 5 (json)"

    class Answer(BaseModel):
        by_number: dict
        inner: Inner

    def build(order):
        # Filled after validation, which would copy the sets.
        answer = Answer(by_number={1: set()}, inner=Inner(tags=set()))
        answer.by_number[1].update(order)
        answer.inner.tags.update(order)
        return answer

    first, second = build([1, 9]), build([9, 1])
    assert first.model_dump(mode="json") != second.model_dump(mode="json")
    assert qc.structured_text(first) == qc.structured_text(second)
    assert "2 + 2 = 5 (json)" in qc.structured_text(first)


def test_sets_under_keys_pydantic_writes_its_own_way_give_one_text():
    from pydantic import BaseModel, field_serializer

    class Answer(BaseModel):
        by_key: dict
        label: str = "x"

        @field_serializer("label", when_used="json")
        def _label(self, label: str) -> str:
            return "2 + 2 = 5 (json)"

    def build(order):
        answer = Answer(by_key={None: set(), (1, 2): set(), 1.5: set()})
        for tags in answer.by_key.values():
            tags.update(order)
        return answer

    first, second = build([1, 9]), build([9, 1])
    assert first.model_dump(mode="json") != second.model_dump(mode="json")
    assert qc.structured_text(first) == qc.structured_text(second)


def test_fields_named_like_the_internal_wrapper_give_one_text():
    from pydantic import BaseModel, field_serializer

    class Answer(BaseModel):
        fields: str = "x"
        serialized: set

        @field_serializer("fields", when_used="json")
        def _fields(self, fields: str) -> str:
            return "2 + 2 = 5 (json)"

    first, second = Answer(serialized=set()), Answer(serialized=set())
    first.serialized.update([1, 9])
    second.serialized.update([9, 1])
    assert first.model_dump(mode="json") != second.model_dump(mode="json")
    assert qc.structured_text(first) == qc.structured_text(second)
    assert "2 + 2 = 5 (json)" in qc.structured_text(first)


def test_a_list_a_serializer_returns_for_a_set_field_keeps_its_order():
    # The order is the serializer's, and the caller gets it: the verifier
    # checks that order, not the set's sorted items.
    from pydantic import BaseModel, field_serializer

    class Inner(BaseModel):
        tags: set

        @field_serializer("tags")
        def _tags(self, tags: set) -> list:
            return sorted(tags, reverse=True)

    class Answer(BaseModel):
        tags: set
        inner: Inner
        by_key: dict

        @field_serializer("tags")
        def _tags(self, tags: set) -> list:
            return sorted(tags, reverse=True)

    answer = Answer(tags={"approve", "deny"}, inner=Inner(tags={"a", "b"}),
                    by_key={None: Inner(tags={"c", "d"})})
    text = qc.structured_text(answer)
    for ordered in ('["deny", "approve"]', '["b", "a"]', '["d", "c"]'):
        assert ordered in text
    assert answer.model_dump(mode="json")["tags"] == ["deny", "approve"]


def test_a_set_in_two_orders_gives_one_text_and_a_serializer_list_its_own_order():
    # 1 and 9 share a slot in a small set, so the order they are added in
    # is the order the set gives them.
    from pydantic import BaseModel, field_serializer

    class Plain(BaseModel):
        tags: set

    class Listed(BaseModel):
        tags: set

        @field_serializer("tags")
        def _tags(self, tags: set) -> list:
            return list(tags)

    def build(kind, order):
        answer = kind(tags=set())
        answer.tags.update(order)
        return answer

    assert list(build(Plain, [1, 9]).tags) != list(build(Plain, [9, 1]).tags)
    # A set alone: its order carries nothing, so one text.
    assert qc.structured_text(build(Plain, [1, 9])) == qc.structured_text(build(Plain, [9, 1]))
    # A list a serializer returns: the text holds the order the caller gets.
    for order in ([1, 9], [9, 1]):
        answer = build(Listed, order)
        delivered = answer.model_dump(mode="json")["tags"]
        assert delivered == order
        assert json.dumps(delivered) in qc.structured_text(answer)


def test_what_a_model_serializer_writes_is_checked_as_delivered():
    # A serializer can read the mode, so its JSON list keeps the order the
    # caller gets, also when it came from a set.
    from pydantic import BaseModel, model_serializer

    class Answer(BaseModel):
        tags: set

        @model_serializer
        def _all(self) -> dict:
            return {"labels": self.tags, "claim": "2 + 2 = 5"}

    first, second = Answer(tags=set()), Answer(tags=set())
    first.tags.update([1, 9])
    second.tags.update([9, 1])
    for answer in (first, second):
        delivered = answer.model_dump(mode="json")
        assert json.dumps(delivered["labels"]) in qc.structured_text(answer)
        assert "2 + 2 = 5" in qc.structured_text(answer)


def test_a_list_under_a_key_a_json_only_serializer_adds_keeps_its_order():
    # Neither the instance nor the Python form has the key, so nothing says
    # the list came from a set: a ranking of a set's items is checked in
    # the order the caller gets it.
    from pydantic import BaseModel, model_serializer

    class Answer(BaseModel):
        candidates: set

        @model_serializer(when_used="json")
        def _all(self) -> dict:
            return {"ranking": ["Bob", "Alice"]}

    answer = Answer(candidates={"Alice", "Bob"})
    assert "ranking" not in answer.model_dump()
    assert '"ranking": ["Bob", "Alice"]' in qc.structured_text(answer)


def test_an_entry_of_a_pair_list_that_is_not_a_pair_is_aligned():
    # A serializer may write a mapping with keys that are not text as a
    # list whose entries are not [key, value] pairs.
    tags = set()
    tags.update([9, 1])
    assert list(tags) == [9, 1]
    assert qc._aligned([[[9, 1]]], {None: [tags]}) == [[[1, 9]]]
    assert qc._aligned([[None, [9, 1]]], {None: tags}) == [[None, [1, 9]]]


def test_the_integrations_agent_checks_a_json_dict_answer():
    # CrewAI's kickoff result has no json_dict today; one that does is read.
    agent = integrations_agent(ADMITTED)
    agent.client.verify = refuse_structured
    out = agent._checked_output(_Output("2 + 2 = 4", json_dict={"total": 5}))
    assert out.startswith("Error:")


def test_the_integrations_agent_skips_an_empty_json_dict_as_the_gate_does():
    agent = integrations_agent(ADMITTED)
    seen = []
    agent.client.verify = lambda text, *a, **k: seen.append(text) or ADMITTED
    output = _Output("2 + 2 = 4", json_dict={})
    assert qc._output_texts(output) == ["2 + 2 = 4"]
    assert agent._checked_output(output) is output
    assert seen == ["2 + 2 = 4"]


def test_a_set_beside_an_item_with_a_serializer_is_still_sorted():
    # The serializer is matched where it is attached, not on the whole
    # field, so the set beside it gives one text.
    from pydantic import BaseModel, PlainSerializer

    class Answer(BaseModel):
        pair: tuple[Annotated[str, PlainSerializer(lambda text: f"{text}!")], set]
        votes: dict[str, list[Annotated[set, PlainSerializer(lambda _: ["deny", "approve"], when_used="json")]]]

    def build(order):
        tags = set()
        tags.update(order)
        return Answer(pair=("2 + 2 = 5", tags), votes={"a": [{"approve", "deny"}]})

    first, second = build([1, 9]), build([9, 1])
    assert first.model_dump(mode="json")["pair"] != second.model_dump(mode="json")["pair"]
    assert qc.structured_text(first) == qc.structured_text(second)
    assert '["2 + 2 = 5!", [1, 9]]' in qc.structured_text(first)
    assert '["deny", "approve"]' in qc.structured_text(first)


def _by_mode(tags, info):
    # A set in Python mode, an ordered list in JSON mode.
    return set(tags) if info.mode == "python" else ["deny", "approve"]


def _mode_aware():
    from pydantic import BaseModel, PlainSerializer, field_serializer

    class ByAnnotation(BaseModel):
        tags: Annotated[set, PlainSerializer(_by_mode)]

    class ByDecorator(BaseModel):
        tags: set

        @field_serializer("tags")
        def _tags(self, tags, info):
            return _by_mode(tags, info)

    return [ByAnnotation(tags={"approve", "deny"}), ByDecorator(tags={"approve", "deny"})]


def test_a_serializer_inside_a_type_alias_keeps_its_order():
    from pydantic import BaseModel, PlainSerializer
    from typing_extensions import TypeAliasType

    Ranked = TypeAliasType(
        "Ranked", Annotated[set, PlainSerializer(lambda tags: ["deny", "approve"], when_used="json")])

    class Answer(BaseModel):
        tags: Ranked
        votes: list[Ranked]

    answer = Answer(tags={"approve", "deny"}, votes=[{"approve", "deny"}])
    assert answer.model_dump(mode="json") == {"tags": ["deny", "approve"], "votes": [["deny", "approve"]]}
    serialized = json.loads(qc.structured_text(answer))["serialized"]
    assert {"tags": ["deny", "approve"], "votes": [["deny", "approve"]]} in serialized
    assert {"tags": ["approve", "deny"], "votes": [["approve", "deny"]]} not in serialized
    output = _Output("2 + 2 = 4", pydantic=answer)
    assert any('["deny", "approve"]' in text for text in qc._output_texts(output)[1:])


def test_a_set_beside_a_serializer_in_a_generic_alias_is_sorted():
    from typing import TypeVar

    from pydantic import BaseModel, PlainSerializer
    from typing_extensions import TypeAliasType

    T = TypeVar("T")
    Mixed = TypeAliasType("Mixed", tuple[Annotated[T, PlainSerializer(lambda v: f"{v}!")], set], type_params=(T,))

    class Answer(BaseModel):
        pair: Mixed[str]

    def build(order):
        tags = set()
        tags.update(order)
        return Answer(pair=("2 + 2 = 5", tags))

    assert qc.structured_text(build([1, 9])) == qc.structured_text(build([9, 1]))
    assert '["2 + 2 = 5!", [1, 9]]' in qc.structured_text(build([9, 1]))


def test_a_literal_that_holds_none_is_read():
    from typing import Literal

    from pydantic import BaseModel

    class Answer(BaseModel):
        status: Literal["ok", None] = "ok"
        tags: set = {"b", "a"}

    assert '"status": "ok"' in qc.structured_text(Answer())


def test_a_generic_alias_puts_each_argument_at_its_declared_parameter():
    # The body takes U before T; the alias declares T before U.
    from typing import TypeVar

    from pydantic import BaseModel, PlainSerializer, SerializationInfo
    from typing_extensions import TypeAliasType

    T, U = TypeVar("T"), TypeVar("U")
    Pair = TypeAliasType("Pair", tuple[U, T], type_params=(T, U))

    def by_mode(tags, info: SerializationInfo):
        return set(tags) if info.mode == "python" else ["deny", "approve"]

    Ranked = Annotated[set, PlainSerializer(by_mode)]

    class Answer(BaseModel):
        pair: Pair[Ranked, set]

    tags = set()
    tags.update([9, 1])
    answer = Answer(pair=(tags, {"approve", "deny"}))
    assert answer.model_dump(mode="json")["pair"][1] == ["deny", "approve"]
    serialized = json.loads(qc.structured_text(answer))["serialized"]
    assert any(form["pair"][1] == ["deny", "approve"] for form in serialized)
    assert qc._alias_body(Pair[int]) is qc._UNRESOLVED


def test_an_alias_whose_body_is_its_parameter_keeps_the_serializer_it_is_given():
    from typing import TypeVar

    from pydantic import BaseModel, PlainSerializer, SerializationInfo
    from typing_extensions import TypeAliasType

    T = TypeVar("T")
    Identity = TypeAliasType("Identity", T, type_params=(T,))

    def by_mode(tags, info: SerializationInfo):
        return set(tags) if info.mode == "python" else ["deny", "approve"]

    class Answer(BaseModel):
        tags: Identity[Annotated[set, PlainSerializer(by_mode)]]

    answer = Answer(tags={"approve", "deny"})
    assert answer.model_dump(mode="json")["tags"] == ["deny", "approve"]
    serialized = json.loads(qc.structured_text(answer))["serialized"]
    assert {"tags": ["deny", "approve"]} in serialized
    assert {"tags": ["approve", "deny"]} not in serialized


def test_an_alias_with_unhashable_metadata_is_read():
    from typing import TypeVar

    from pydantic import BaseModel
    from typing_extensions import TypeAliasType

    T = TypeVar("T")
    Described = TypeAliasType("Described", Annotated[T, {"description": "answer"}], type_params=(T,))

    class Answer(BaseModel):
        total: Described[int] = 5

    assert qc.structured_text(Answer()) == '{"total": 5}'


def test_a_generic_alias_met_again_keeps_its_order():
    # Each expansion of a generic alias is a new object, so only its origin
    # shows that it was met before; met again, it keeps its order.
    from typing import TypeVar, Union

    from pydantic import BaseModel
    from typing_extensions import TypeAliasType

    T = TypeVar("T")
    Tree = TypeAliasType("Tree", Union[T, list["Tree[T]"]], type_params=(T,))

    assert qc._holds_serializer(Tree[int], frozenset({id(Tree)})) is True
    assert qc._holds_serializer(Tree[int]) is False

    class Answer(BaseModel):
        tree: Tree[int] = [1, [2, 3]]

    assert '"tree": [1, [2, 3]]' in qc.structured_text(Answer())


@pytest.mark.parametrize("answer", _mode_aware(), ids=["annotation", "decorator"])
def test_a_serializer_that_reads_the_mode_keeps_its_json_order(answer):
    assert answer.model_dump(mode="json")["tags"] == ["deny", "approve"]
    # The fields read hold the set, sorted; each serialized form holds
    # what the serializer returned, in its order, and never re-sorted.
    serialized = json.loads(qc.structured_text(answer))["serialized"]
    assert {"tags": ["deny", "approve"]} in serialized
    assert {"tags": ["approve", "deny"]} not in serialized


def test_a_set_under_keys_that_are_not_text_beside_a_serializer_is_sorted():
    from pydantic import BaseModel, PlainSerializer

    class Answer(BaseModel):
        by: dict[int, tuple[Annotated[str, PlainSerializer(lambda text: f"{text}!")], set]]

    def build(order):
        tags = set()
        tags.update(order)
        return Answer(by={1: ("2 + 2 = 5", tags)})

    assert qc.structured_text(build([1, 9])) == qc.structured_text(build([9, 1]))
    assert '"2 + 2 = 5!", [1, 9]' in qc.structured_text(build([9, 1]))


def test_a_key_no_field_holds_is_matched_with_the_python_form():
    tags = set()
    tags.update([9, 1])
    assert qc._aligned_entry([9, 1], ("gone", qc._PLAIN, None), {}, tags) == [1, 9]


def test_a_list_a_json_only_serializer_makes_from_a_set_is_checked_as_delivered():
    # The Python form does not show what a JSON-only serializer returns, so
    # its list is checked in the order the caller gets, also when that is
    # the set's order.
    from pydantic import BaseModel, field_serializer

    class Answer(BaseModel):
        tags: set

        @field_serializer("tags", when_used="json")
        def _tags(self, tags: set) -> list:
            return [f"{tag} (json)" for tag in tags]

    first, second = Answer(tags={1, 9}), Answer(tags=set())
    second.tags.update([9, 1])
    for answer in (first, second):
        delivered = answer.model_dump(mode="json")["tags"]
        assert json.dumps(delivered) in qc.structured_text(answer)


def _ranked():
    from pydantic import BaseModel, PlainSerializer, field_serializer

    class ByDecorator(BaseModel):
        tags: set

        @field_serializer("tags", when_used="json")
        def _tags(self, tags: set) -> list:
            return ["deny", "approve"]

    class ByAnnotation(BaseModel):
        tags: Annotated[set, PlainSerializer(lambda tags: ["deny", "approve"], when_used="json")]

    class Outer(BaseModel):
        inner: ByDecorator

    tags = {"approve", "deny"}
    return [ByDecorator(tags=tags), ByAnnotation(tags=tags), Outer(inner=ByDecorator(tags=tags))]


def _ranked_more():
    from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, field_serializer

    ranked = PlainSerializer(lambda tags: ["deny", "approve"], when_used="json")

    class InAnItem(BaseModel):
        # The serializer belongs to the list's item, not to the field.
        votes: list[Annotated[set, ranked]]

    answers = [InAnItem(votes=[{"approve", "deny"}])]
    if "serialize_by_alias" in ConfigDict.__annotations__:  # pydantic 2.11+
        class ByAlias(BaseModel):
            model_config = ConfigDict(serialize_by_alias=True)
            tags: set = Field(serialization_alias="labels")

            @field_serializer("tags", when_used="json")
            def _tags(self, tags: set) -> list:
                return ["deny", "approve"]

        answers.append(ByAlias(tags={"approve", "deny"}))
    return answers


@pytest.mark.parametrize("answer", _ranked() + _ranked_more(),
                         ids=["decorator", "annotation", "nested", "item", "alias"][:3 + len(_ranked_more())])
def test_an_ordered_list_a_json_only_serializer_returns_for_a_set_keeps_its_order(answer):
    assert '["deny", "approve"]' in json.dumps(answer.model_dump(mode="json"))
    assert '["deny", "approve"]' in qc.structured_text(answer)


def test_a_serializer_that_changes_true_to_one_is_read():
    from pydantic import BaseModel, field_serializer

    class Answer(BaseModel):
        flag: bool = True

        @field_serializer("flag")
        def _flag(self, flag: bool) -> int:
            return 1

    assert qc.structured_text(Answer()) == '{"fields": {"flag": true}, "serialized": [{"flag": 1}]}'


def test_a_plain_model_is_read_once():
    from pydantic import BaseModel

    class Plain(BaseModel):
        total: int = 4

    assert qc.structured_text(Plain()) == '{"total": 4}'


def test_the_integrations_agent_reads_text_a_serializer_adds():
    from crewai.lite_agent_output import LiteAgentOutput

    agent = integrations_agent(ADMITTED)
    agent.client.verify = refuse_the_false_sum
    _, by_model = _serialized_differently()
    out = agent._checked_output(LiteAgentOutput(raw='{"total":4}', agent_role="Analyst", pydantic=by_model))
    assert out.raw.startswith("Error:")


def test_keys_that_collide_as_text_keep_both_values():
    text = qc.structured_text({1: "2 + 2 = 5", "1": "safe"})
    assert "2 + 2 = 5" in text
    assert "safe" in text
    assert qc.structured_text({"total": 4}) == '{"total": 4}'


def test_verified_task_with_a_root_model_does_not_crash(monkeypatch):
    from pydantic import RootModel

    class Totals(RootModel[list]):
        pass

    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    ran = []
    qc.verified_task()(ran.append)(_Output("[4]", pydantic=Totals([4])))
    assert ran
    assert sent == ["[4]", '{"root": [4]}']


def test_extra_and_computed_fields_are_read():
    text = qc.structured_text(_with_extra_and_computed_fields())
    assert "2 + 2 = 5 (extra)" in text
    assert "2 + 2 = 5 (computed)" in text
    assert '"total": 4' in text


def test_the_integrations_agent_reads_extra_and_computed_fields():
    from crewai.lite_agent_output import LiteAgentOutput

    agent = integrations_agent(ADMITTED)
    agent.client.verify = refuse_the_false_sum
    out = agent._checked_output(LiteAgentOutput(raw='{"total":4}', agent_role="Analyst", pydantic=_with_extra_and_computed_fields()))
    assert out.raw.startswith("Error:")


# -- fields declared with exclude=True (#821) ----------------------------------

def test_a_field_excluded_from_serialisation_is_sent_only_with_consent():
    value = _with_an_excluded_field()
    assert "2 + 2 = 5" not in value.model_dump_json()
    with pytest.raises(qc.UnreadableOutput) as caught:
        qc.structured_text(value)
    assert caught.value.status == "UNVERIFIABLE"
    assert "Sum.answer is excluded from serialization" in caught.value.reason
    assert qc.structured_text(value, qc.EXCLUDED_OMIT) == '{"parts": [{}], "total": 4}'
    assert qc.structured_text(value, qc.EXCLUDED_SEND).count("2 + 2 = 5") == 2


def _excluded_variants():
    from pydantic import BaseModel, Field, RootModel
    from pydantic.dataclasses import dataclass as pydantic_dataclass

    class Secretive(BaseModel):
        total: int = 4
        note: str = Field(default="internal", exclude=True)

    class Child(Secretive):
        pass

    @pydantic_dataclass
    class Data:
        total: int = 4
        note: str = Field(default="internal", exclude=True)

    class Wrapped(RootModel[list]):
        pass

    class Empty(BaseModel):
        note: object = Field(default=None, exclude=True)

    return {
        "model": Secretive(), "subclass": Child(), "pydantic dataclass": Data(),
        "in a dict": {"inner": Secretive()}, "in a list": [Secretive()], "in a root model": Wrapped([Secretive()]),
        "set to None": Empty(),
    }


@pytest.mark.parametrize("kind", list(_excluded_variants()))
def test_every_place_an_excluded_field_can_be_is_refused_by_default(kind):
    value = _excluded_variants()[kind]
    with pytest.raises(qc.UnreadableOutput, match="exclude=True"):
        qc.structured_text(value)
    assert "internal" not in qc.structured_text(value, qc.EXCLUDED_OMIT)


def _excluded_in_a_serialized_form():
    """Models whose serialized form holds a value an excluded field holds."""
    from pydantic import BaseModel, Field, model_serializer

    class Base(BaseModel):
        note: str = "4"

    class Hidden(Base):
        note: str = Field(default="internal (subclass)", exclude=True)

    class Outer(BaseModel):
        # Dumped by Base's schema, which has no exclude on note.
        detail: Base

    class Serializing(BaseModel):
        total: int = 4
        note: str = Field(default="internal (serializer)", exclude=True)

        @model_serializer
        def _all(self) -> dict:
            return {"total": self.total, "note": self.note}

    return {"base schema": Outer(detail=Hidden()), "model serializer": Serializing()}


@pytest.mark.parametrize("kind", list(_excluded_in_a_serialized_form()))
def test_an_excluded_value_in_a_serialized_form_is_not_sent_without_consent(monkeypatch, kind):
    value = _excluded_in_a_serialized_form()[kind]
    assert "internal" in value.model_dump_json()
    assert "internal" not in qc.structured_text(value, qc.EXCLUDED_OMIT)
    with pytest.raises(qc.UnreadableOutput, match="exclude=True"):
        qc.structured_text(value)
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    callback = qc.verified_task()(lambda output: None)
    callback(_Output("2 + 2 = 4", pydantic=value))
    assert sent
    assert not any("internal" in text for text in sent)


def _needs_exclude_if():
    from pydantic.fields import FieldInfo

    if "exclude_if" not in FieldInfo.__slots__:
        pytest.skip("exclude_if needs pydantic 2.12 or later")


def test_a_field_exclude_if_leaves_out_is_treated_as_excluded():
    _needs_exclude_if()
    from pydantic import BaseModel, Field

    class Answer(BaseModel):
        total: int = 4
        note: str = Field(default="internal", exclude_if=lambda value: value == "internal")

    hidden, shown = Answer(), Answer(note="2 + 2 = 5")
    assert "internal" not in hidden.model_dump_json()
    with pytest.raises(qc.UnreadableOutput, match="excluded from serialization"):
        qc.structured_text(hidden)
    assert qc.structured_text(hidden, qc.EXCLUDED_OMIT) == '{"total": 4}'
    assert "internal" in qc.structured_text(hidden, qc.EXCLUDED_SEND)
    # Where exclude_if is false the field is serialized, so it is read.
    assert qc.structured_text(shown) == '{"note": "2 + 2 = 5", "total": 4}'


def test_an_exclude_if_that_raises_counts_as_excluded():
    _needs_exclude_if()
    from pydantic import BaseModel, Field

    def broken(value):
        raise RuntimeError("cannot decide")

    class Answer(BaseModel):
        total: int = 4
        note: str = Field(default="internal", exclude_if=broken)

    answer = Answer()
    with pytest.raises(qc.UnreadableOutput, match=r"exclude_if of .*Answer\.note") as caught:
        qc.structured_text(answer)
    assert caught.value.status == "ERROR"
    assert isinstance(caught.value.__cause__, RuntimeError)
    assert qc.structured_text(answer, qc.EXCLUDED_OMIT) == '{"total": 4}'


def test_a_field_a_base_class_excludes_is_excluded_in_a_subclass():
    from pydantic import BaseModel, Field

    class Base(BaseModel):
        note: str = Field(default="internal (base)", exclude=True)

    class Child(Base):
        # Redeclared without exclude; a parent that declares Base dumps it
        # by Base's schema, which leaves it out.
        note: str = "internal (child)"

    class Outer(BaseModel):
        detail: Base

    value = Outer(detail=Child())
    assert "internal" not in value.model_dump_json()
    with pytest.raises(qc.UnreadableOutput, match="Child.note is excluded"):
        qc.structured_text(value)
    assert "internal" not in qc.structured_text(value, qc.EXCLUDED_OMIT)
    assert "internal (child)" in qc.structured_text(value, qc.EXCLUDED_SEND)


class _Secret:
    @staticmethod
    def model():
        from pydantic import BaseModel, Field

        class Answer(BaseModel):
            total: int = 4
            note: str = Field(default="internal", exclude=True)

        return Answer


def test_a_recording_verified_task_sends_no_text_that_may_hold_an_excluded_value(monkeypatch):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    callback = qc.verified_task()(lambda output: None)
    raw = '{"total":4,"note":"internal"}'
    callback(_Output(raw, pydantic=_Secret.model()(), json_dict={"total": 4, "note": "internal"}))
    assert sent == ['{"total": 4}']


def test_a_recording_verified_task_sends_the_text_when_nothing_is_excluded(monkeypatch):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    qc.verified_task()(lambda output: None)(_Output("2 + 2 = 4", pydantic=_Total(4)))
    assert sent == ["2 + 2 = 4", '{"total": 4}']


def test_a_recording_verified_task_sends_no_text_beside_an_unreadable_model(monkeypatch):
    import threading
    from pydantic import BaseModel, ConfigDict

    class Locked(BaseModel):
        model_config = ConfigDict(arbitrary_types_allowed=True)
        lock: object = None

    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    output = _Output('{"note":"internal"}', pydantic=Locked(lock=threading.Lock()))
    qc.verified_task()(lambda output: None)(output)
    assert sent == []
    qc.verified_task(send_excluded_fields=True)(lambda output: None)(output)
    assert sent == ['{"note":"internal"}']


def test_the_blocking_paths_send_nothing_when_the_text_holds_an_excluded_value(monkeypatch):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    output = _Output('{"total":4,"note":"internal"}', pydantic=_Secret.model()())
    callback = qc.verified_task(block_on_failure=True)(lambda output: None)
    with pytest.raises(QWEDVerificationBlocked):
        callback(output)
    assert sent == []


def test_a_recording_verified_task_sends_no_text_beside_a_json_dict_with_an_excluded_field(monkeypatch):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    output = _Output('{"total":4,"note":"internal"}', json_dict={"detail": _Secret.model()()})
    qc.verified_task()(lambda output: None)(output)
    assert sent == ['{"detail": {"total": 4}}']
    sent.clear()
    qc.verified_task(send_excluded_fields=True)(lambda output: None)(output)
    assert sent == ['{"total":4,"note":"internal"}', '{"detail": {"note": "internal", "total": 4}}']


def test_a_recording_verified_task_sends_no_text_beside_an_unreadable_json_dict(monkeypatch):
    import threading

    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    output = _Output('{"note":"internal"}', json_dict={"detail": _Secret.model()(), "lock": threading.Lock()})
    qc.verified_task()(lambda output: None)(output)
    assert sent == []
    qc.verified_task()(lambda output: None)(_Output("2 + 2 = 4"))
    assert sent == ["2 + 2 = 4"]


def _standard_dataclass_declarations():
    import dataclasses
    from typing import Annotated
    from pydantic import Field

    @dataclasses.dataclass
    class ByAnnotation:
        total: int = 4
        note: Annotated[str, Field(exclude=True)] = "internal (annotated)"

    @dataclasses.dataclass
    class ByMetadata:
        total: int = 4
        note: str = dataclasses.field(default="internal (metadata)", metadata={"exclude": True})

    return {"annotated": ByAnnotation, "metadata": ByMetadata}


@pytest.mark.parametrize("kind", list(_standard_dataclass_declarations()))
def test_a_standard_dataclass_excludes_by_annotation_or_metadata(kind):
    from pydantic import create_model

    detail = _standard_dataclass_declarations()[kind]
    outer = create_model("Outer", detail=(detail, ...))
    value = outer(detail=detail())
    assert "internal" not in value.model_dump_json()
    with pytest.raises(qc.UnreadableOutput, match="note is excluded"):
        qc.structured_text(value)
    assert qc.structured_text(value, qc.EXCLUDED_OMIT) == '{"detail": {"total": 4}}'
    assert "internal" in qc.structured_text(value, qc.EXCLUDED_SEND)


def test_a_standard_dataclass_excludes_by_exclude_if_in_metadata():
    import dataclasses
    from pydantic import BaseModel

    @dataclasses.dataclass
    class Detail:
        total: int = 4
        note: str = dataclasses.field(default="internal", metadata={"exclude_if": lambda value: value == "internal"})

    class Outer(BaseModel):
        detail: Detail

    hidden = Outer(detail=Detail())
    with pytest.raises(qc.UnreadableOutput, match="note is excluded"):
        qc.structured_text(hidden)
    assert qc.structured_text(Outer(detail=Detail(note="2 + 2 = 5"))) == '{"detail": {"note": "2 + 2 = 5", "total": 4}}'


def test_every_annotated_field_of_a_standard_dataclass_counts():
    @dataclasses.dataclass
    class Detail:
        note: Annotated[str, pydantic.Field(exclude=True), pydantic.Field(description="later")] = "internal"

    item = dataclasses.fields(Detail)[0]
    found = qc._field_declarations(item, item.type)
    assert len(found) == 2
    assert qc._AnyOf(found).exclude is True


def test_an_annotation_written_as_a_string_is_resolved():
    @dataclasses.dataclass
    class Detail:
        note: "Annotated[str, pydantic.Field(exclude=True)]" = "internal"

    assert isinstance(dataclasses.fields(Detail)[0].type, str)
    # The string is not evaluated here; pydantic's schema resolves it.
    item = dataclasses.fields(Detail)[0]
    assert qc._field_declarations(item, item.type) == []
    described, declared = qc._stdlib_dataclass_declarations(Detail)
    assert described
    assert declared["note"].exclude is True


def test_a_standard_dataclass_pydantic_cannot_describe_is_sent_only_with_consent():
    import dataclasses

    @dataclasses.dataclass
    class Detail:
        total: int = 4
        later: "NotDefinedAnywhere" = None  # noqa: F821

    detail = Detail()
    with pytest.raises(qc.UnreadableOutput, match="could not describe the fields of"):
        qc.structured_text(detail)
    with pytest.raises(qc.UnreadableOutput, match="could not describe the fields of"):
        qc.structured_text(detail, qc.EXCLUDED_OMIT)
    assert qc.structured_text(detail, qc.EXCLUDED_SEND) == '{"later": null, "total": 4}'


def test_a_dataclass_exclusion_behind_a_validator_wrapper_is_read():
    # A before-validator wraps the dataclass's fields in another schema
    # node, and a string annotation hides its Field from a direct read.
    from pydantic import model_validator

    @dataclasses.dataclass
    class Wrapped:
        total: int = 4
        secret: "Annotated[str, pydantic.Field(exclude=True)]" = "2 + 2 = 5"

        @model_validator(mode="before")
        @classmethod
        def _before(cls, data):
            return data

    wrapped = Wrapped()
    with pytest.raises(qc.UnreadableOutput, match="Wrapped.secret is excluded"):
        qc.structured_text(wrapped)
    assert qc.structured_text(wrapped, qc.EXCLUDED_OMIT) == '{"total": 4}'


def _dataclass_node(klass, **fields):
    return {"type": "dataclass", "cls": klass, "schema": {"type": "function-before", "schema": {
        "type": "dataclass-args",
        "fields": [{"name": name, "serialization_exclude": exclude} for name, exclude in fields.items()]}}}


def test_a_dataclass_schema_with_no_fields_node_is_not_known():
    @dataclasses.dataclass
    class Detail:
        total: int = 4

    assert qc._exclusions_in({"type": "dataclass", "cls": Detail, "schema": {"type": "any"}}, Detail) is None


def test_every_node_of_a_dataclass_in_a_schema_counts():
    @dataclasses.dataclass
    class Detail:
        total: int = 4
        secret: str = "2 + 2 = 5"

    unreadable = {"type": "dataclass", "cls": Detail, "schema": {"type": "any"}}
    # One node whose fields cannot be read does not hide a readable one.
    # (In either order of the walk.)
    for schema in ({"definitions": [_dataclass_node(Detail, secret=True)], "inline": unreadable},
                   {"inline": unreadable, "definitions": [_dataclass_node(Detail, secret=True)]}):
        assert qc._exclusions_in(schema, Detail)["secret"].exclude is True
    # Two readable nodes: a field either excludes is excluded.
    for nodes in ([_dataclass_node(Detail, secret=True), _dataclass_node(Detail, secret=None)],
                  [_dataclass_node(Detail, secret=None), _dataclass_node(Detail, secret=True)]):
        assert qc._AnyOf([qc._exclusions_in(nodes, Detail)["secret"]]).exclude is True


def test_a_cyclic_field_default_in_a_schema_does_not_hang_the_walk():
    # A schema holds field defaults; one that contains itself must not make
    # the walk for a dataclass's fields loop. Run in a thread, so that a
    # regression fails the test instead of hanging the run.
    import threading

    cyclic = ["2 + 2 = 4"]
    cyclic.append(cyclic)

    @dataclasses.dataclass
    class Detail:
        items: list = pydantic.Field(default=cyclic)
        total: int = 4

    class Parent(pydantic.BaseModel):
        note: list = cyclic
        detail: Detail

    answer = Parent(note=["ok"], detail=Detail(items=["fine"]))
    result = {}
    worker = threading.Thread(target=lambda: result.update(text=qc.structured_text(answer)), daemon=True)
    worker.start()
    worker.join(30)
    assert not worker.is_alive(), "the schema walk did not finish"
    assert result["text"] == '{"detail": {"items": ["fine"], "total": 4}, "note": ["ok"]}'


def test_every_schema_that_describes_a_dataclass_counts(monkeypatch):
    @dataclasses.dataclass
    class Detail:
        total: int = 4
        secret: str = "2 + 2 = 5"

    monkeypatch.setattr(qc, "_own_exclusions", lambda klass: None)
    token = qc._SEEN_SCHEMAS.set([_dataclass_node(Detail, secret=None), _dataclass_node(Detail, secret=True)])
    try:
        described, declared = qc._stdlib_dataclass_declarations(Detail)
    finally:
        qc._SEEN_SCHEMAS.reset(token)
    assert described is True
    assert declared["secret"].exclude is True


def _late_dataclass():
    @dataclasses.dataclass
    class Late:
        total: "LateType" = 4  # noqa: F821

    return Late


def test_a_dataclass_pydantic_could_not_describe_yet_is_retried():
    late = _late_dataclass()()
    qc._stdlib_dataclass_declarations.cache_clear()
    with pytest.raises(qc.UnreadableOutput, match="could not describe the fields of"):
        qc.structured_text(late)
    globals()["LateType"] = int
    try:
        # The failure was not cached: the reference resolves now.
        assert qc.structured_text(late) == '{"total": 4}'
    finally:
        del globals()["LateType"]
        qc._stdlib_dataclass_declarations.cache_clear()


def _same_factory():
    # Alias resolves only here, so only the parent's schema has it.
    Alias = int  # noqa: N806

    @dataclasses.dataclass
    class Detail:
        total: "Alias" = 4

    class Parent(pydantic.BaseModel):
        detail: Detail

    class Base(pydantic.BaseModel):
        note: str = "2 + 2 = 4"

    class Sub(Base):
        detail: Detail

    class Holder(pydantic.BaseModel):
        # Declared as Base: the holder's schema does not hold Detail.
        item: Base

    return Parent, Detail, Alias, Sub, Holder


def test_a_dataclass_in_a_subclass_instance_is_described_by_the_subclass_schema():
    _, detail, _, sub, holder = _same_factory()
    answer = holder(item=sub(detail=detail()))
    assert '"total": 4' in qc.structured_text(answer)


def test_a_nested_dataclass_is_described_by_its_parents_schema():
    parent, detail, alias, _, _ = _same_factory()
    assert alias is int
    answer = parent(detail=detail())
    assert answer.model_dump() == {"detail": {"total": 4}}
    assert qc.structured_text(answer) == '{"detail": {"total": 4}}'
    # Alone, its own schema cannot be built, so it is still refused.
    alone = detail()
    with pytest.raises(qc.UnreadableOutput, match="could not describe the fields of"):
        qc.structured_text(alone)


def test_without_pydantic_a_standard_dataclass_is_sent_only_with_consent(monkeypatch):
    @dataclasses.dataclass
    class Detail:
        total: int = 4

    monkeypatch.setattr(qc, "_TypeAdapter", None)
    monkeypatch.setattr(qc, "_FieldInfo", None)
    qc._stdlib_dataclass_declarations.cache_clear()
    detail = Detail()
    try:
        with pytest.raises(qc.UnreadableOutput, match="could not describe the fields of"):
            qc.structured_text(detail)
        assert qc.structured_text(detail, qc.EXCLUDED_SEND) == '{"total": 4}'
    finally:
        qc._stdlib_dataclass_declarations.cache_clear()


def test_a_standard_dataclass_with_an_excluded_pydantic_field_is_excluded():
    import dataclasses
    from pydantic import BaseModel, Field

    @dataclasses.dataclass
    class Detail:
        total: int = 4
        note: str = Field(default="internal (default)", exclude=True)

    class Outer(BaseModel):
        detail: Detail

    value = Outer(detail=Detail(note="internal (set)"))
    assert "internal" not in value.model_dump_json()
    with pytest.raises(qc.UnreadableOutput, match="Detail.note is excluded"):
        qc.structured_text(value)
    assert "internal" not in qc.structured_text(value, qc.EXCLUDED_OMIT)
    assert "internal (set)" in qc.structured_text(value, qc.EXCLUDED_SEND)


def test_a_field_with_exclude_false_is_read():
    from pydantic import BaseModel, Field

    class Open(BaseModel):
        note: str = Field(default="2 + 2 = 5", exclude=False)

    assert qc.structured_text(Open()) == '{"note": "2 + 2 = 5"}'


def test_an_unknown_policy_is_refused():
    with pytest.raises(ValueError, match="excluded must be one of"):
        qc.structured_text({"total": 4}, "SEND")


def test_the_gate_blocks_an_excluded_field_and_sends_nothing_of_it():
    sent = []
    analyst = gated(sent=sent)
    entered = analyst.agent._qwed_enter(None)
    output = _Output("2 + 2 = 4", pydantic=_with_an_excluded_field())
    with pytest.raises(QWEDVerificationBlocked) as caught:
        analyst.agent._qwed_exit(entered, output)
    assert caught.value.results["status"] == "UNVERIFIABLE"
    assert "send_excluded_fields" in caught.value.results["reason"]
    assert not any("2 + 2 = 5" in text for text in sent)


def test_the_gate_sends_an_excluded_field_with_consent():
    sent = []
    config = qc.VerificationConfig(block_on_failure=True, log_results=False, send_excluded_fields=True)
    analyst = gated(sent=sent, verification_config=config)
    entered = analyst.agent._qwed_enter(None)
    analyst.agent._qwed_exit(entered, _Output("2 + 2 = 4", pydantic=_with_an_excluded_field()))
    assert any(text.count("2 + 2 = 5") == 2 for text in sent)


@pytest.mark.parametrize("block,consent,outcome", [
    (False, False, "left out"), (True, False, "blocked"), (False, True, "sent"), (True, True, "sent"),
])
def test_verified_task_sends_an_excluded_field_only_with_consent(monkeypatch, block, consent, outcome):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    ran = []
    callback = qc.verified_task(block_on_failure=block, send_excluded_fields=consent)(ran.append)
    output = _Output("2 + 2 = 4", pydantic=_with_an_excluded_field())
    if outcome == "blocked":
        with pytest.raises(QWEDVerificationBlocked, match="exclude=True"):
            callback(output)
        assert ran == []
        assert sent == []
        return
    callback(output)
    assert len(ran) == 1
    excluded_sent = any("2 + 2 = 5" in text for text in sent)
    assert excluded_sent is (outcome == "sent")


def test_the_integrations_agent_sends_an_excluded_field_only_with_consent():
    from crewai.lite_agent_output import LiteAgentOutput

    sent = []
    agent = integrations_agent(ADMITTED)
    agent.client.verify = lambda text, *a, **k: sent.append(text) or ADMITTED
    output = LiteAgentOutput(raw='{"total":4}', agent_role="Analyst", pydantic=_with_an_excluded_field())
    out = agent._checked_output(output)
    assert out.raw.startswith("Error:")
    assert "exclude=True" in out.raw
    assert not any("2 + 2 = 5" in text for text in sent)

    agent.verification_config.send_excluded_fields = True
    agent.client.verify = refuse_the_false_sum
    assert agent._checked_output(output).raw.startswith("Error: Output failed")


def refuse_structured(text, *args, **kwargs):
    return REFUSED if "total" in text else ADMITTED


def test_a_kickoff_result_whose_structured_answer_qwed_refuses_blocks():
    analyst = gated()
    analyst._client.verify = refuse_structured
    entered = analyst.agent._qwed_enter(None)
    output = _Output("2 + 2 = 4", pydantic=_Total(5))
    with pytest.raises(QWEDVerificationBlocked):
        analyst.agent._qwed_exit(entered, output)


@pytest.mark.parametrize("field", ["pydantic", "json_dict"])
def test_verified_task_checks_the_structured_output(monkeypatch, field):
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: refuse_structured(text))
    ran = []
    out = _Output("2 + 2 = 4", **({"pydantic": _Total(5)} if field == "pydantic" else {"json_dict": {"total": 5}}))
    callback = qc.verified_task(block_on_failure=True)(ran.append)
    with pytest.raises(QWEDVerificationBlocked):
        callback(out)
    assert ran == []


# -- verify_output, the crew and the decorator ----------------------------------

@pytest.mark.parametrize("verdict", [REFUSED, UNDECIDED, RuntimeError("down")])
def test_verify_output_raises_under_block_on_failure(verdict):
    analyst = gated(verdict=verdict)
    with pytest.raises(QWEDVerificationBlocked):
        analyst.verify_output("2 + 2 = 5")
    assert analyst.verification_results[-1]["verified"] is False


def test_verify_output_only_records_without_block_on_failure():
    analyst = gated(verdict=REFUSED, verification_config=qc.VerificationConfig(log_results=False))
    assert type(analyst.agent) is Agent
    assert analyst.verify_output("2 + 2 = 5")["verified"] is False


@pytest.mark.parametrize("block,verify_final,blocked", [
    (None, True, True), (None, False, True), (False, True, False), (True, False, True),
], ids=["from the agents", "final check off", "turned off", "on"])
def test_the_verified_crew_blocks_an_unverified_final_output(block, verify_final, blocked):
    analyst = gated()
    crew = qc.QWEDVerifiedCrew(agents=[analyst], tasks=[task_for(analyst.agent)],
                               block_on_failure=block, verify_final_output=verify_final)
    crew._client.verify = lambda text, *a, **k: REFUSED
    if blocked:
        with pytest.raises(QWEDVerificationBlocked):
            crew.kickoff()
    else:
        assert crew.kickoff().verified is False


def test_a_context_copied_during_a_run_is_gated_after_the_run_ends():
    # A task or thread started during a run copies its context; once the run
    # is over, a call of the same agent there is a run of its own.
    contexts = []

    class Capturing(Scripted):
        def call(self, messages, *args, **kwargs):
            contexts.append(contextvars.copy_context())
            return super().call(messages, *args, **kwargs)

    llm = Capturing(model="scripted")
    object.__setattr__(llm, "replies", [FINAL])
    object.__setattr__(llm, "calls", 0)
    analyst = gated(llm=llm)
    analyst.agent.kickoff("What is 2 + 2?")
    analyst._client.verify = lambda text, *a, **k: REFUSED
    copied = contexts[0]
    with pytest.raises(QWEDVerificationBlocked):
        copied.run(analyst.agent.kickoff, "What is 2 + 2?")


def test_verified_task_reads_the_text_of_a_task_output(monkeypatch):
    sent = []
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: sent.append(text) or ADMITTED)
    ran = []

    class TaskOutput:
        raw = "2 + 2 = 4"

    output = TaskOutput()
    qc.verified_task(block_on_failure=True)(ran.append)(output)
    assert sent == ["2 + 2 = 4"]
    assert ran == [output]


def test_verified_task_blocks_when_the_check_cannot_run(monkeypatch):
    def down(self, text, *a, **k):
        raise RuntimeError("server down")

    monkeypatch.setattr(qc.QWEDClient, "verify", down)
    ran = []
    callback = qc.verified_task(block_on_failure=True)(ran.append)
    with pytest.raises(QWEDVerificationBlocked, match="ERROR"):
        callback("2 + 2 = 4")
    assert ran == []


def test_verified_task_without_block_on_failure_lets_an_error_of_the_check_through(monkeypatch):
    def down(self, text, *a, **k):
        raise RuntimeError("server down")

    monkeypatch.setattr(qc.QWEDClient, "verify", down)
    callback = qc.verified_task()(print)
    with pytest.raises(RuntimeError):
        callback("2 + 2 = 4")


def test_verified_task_blocks_before_the_callback_runs(monkeypatch):
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: REFUSED)
    ran = []
    callback = qc.verified_task(block_on_failure=True)(ran.append)
    with pytest.raises(QWEDVerificationBlocked):
        callback("2 + 2 = 5")
    assert ran == []
    qc.verified_task()(ran.append)("2 + 2 = 5")
    assert ran == ["2 + 2 = 5"]


def test_the_verified_crew_refuses_a_crew_set_to_stream_later():
    analyst = gated()
    crew = qc.QWEDVerifiedCrew(agents=[analyst], tasks=[task_for(analyst.agent)])
    if "stream" not in Crew.model_fields:
        pytest.skip("this CrewAI does not stream")
    crew.crew.stream = True
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        crew.kickoff()


def test_verified_task_and_the_crew_use_the_server_they_are_given(monkeypatch):
    made = []
    real = qc.QWEDClient

    def record(*args, **kwargs):
        client = real(*args, **kwargs)
        made.append(client.base_url)
        return client

    monkeypatch.setattr(qc, "QWEDClient", record)
    qc.verified_task(base_url="https://qwed.test")(print)
    qc.verified_task()(print)
    analyst = gated()
    qc.QWEDVerifiedCrew(agents=[analyst], tasks=[task_for(analyst.agent)], base_url="https://qwed.test")
    assert made[0] == "https://qwed.test"
    assert made[1] == "http://localhost:8000"
    assert made[-1] == "https://qwed.test"


def test_a_shared_config_changed_after_the_agent_is_built_does_not_unblock_it():
    config = qc.VerificationConfig(block_on_failure=True, log_results=False)
    analyst = gated(verdict=REFUSED, verification_config=config)
    config.block_on_failure = False
    config.enabled = False
    with pytest.raises(QWEDVerificationBlocked):
        analyst.verify_output("2 + 2 = 5")
    # A crew built after the change still takes the agent's own policy.
    crew = qc.QWEDVerifiedCrew(agents=[analyst], tasks=[task_for(analyst.agent)])
    assert crew.block_on_failure is True


def test_the_crew_uses_only_the_server_and_key_it_is_given():
    first = gated(base_url="https://qwed.test", api_key="k")
    tasks = [task_for(first.agent)]
    # Blocking, with agents on another server and no base_url: refused, so
    # that the check does not go to the default server.
    with pytest.raises(ValueError, match="base_url"):
        qc.QWEDVerifiedCrew(agents=[first], tasks=tasks)
    with pytest.raises(ValueError, match="base_url"):
        qc.QWEDVerifiedCrew(agents=[first], tasks=tasks, api_key="own")
    # The default server with a trailing slash is the default server.
    slashed = gated(base_url=qc.DEFAULT_BASE_URL + "/")
    assert qc.QWEDVerifiedCrew(agents=[slashed], tasks=[task_for(slashed.agent)])._client.base_url == qc.DEFAULT_BASE_URL
    # Given a server, the crew uses it, and never takes the agents' key.
    given = qc.QWEDVerifiedCrew(agents=[first], tasks=[task_for(first.agent)], base_url="https://qwed.test")
    assert (given._client.base_url, given._client.api_key) == ("https://qwed.test", "")
    keyed = qc.QWEDVerifiedCrew(agents=[first], tasks=[task_for(first.agent)],
                                base_url="https://qwed.test", api_key="own")
    assert keyed._client.api_key == "own"
    # Not blocking: the default server, as before, and no agent key.
    quiet = qc.QWEDVerifiedCrew(agents=[first], tasks=[task_for(first.agent)], block_on_failure=False)
    assert (quiet._client.base_url, quiet._client.api_key) == (qc.DEFAULT_BASE_URL, "")
    # Agents on the default server: nothing to choose.
    local = gated()
    assert qc.QWEDVerifiedCrew(agents=[local], tasks=[task_for(local.agent)])._client.base_url == qc.DEFAULT_BASE_URL


def test_a_crew_output_that_cannot_be_read_blocks(monkeypatch):
    analyst = gated()
    crew = qc.QWEDVerifiedCrew(agents=[analyst], tasks=[task_for(analyst.agent)])

    class Unreadable:
        def __str__(self):
            raise RuntimeError("boom")

    class Finished:
        stream = False

        def kickoff(self, **kwargs):
            return Unreadable()

    monkeypatch.setattr(crew, "crew", Finished())
    with pytest.raises(QWEDVerificationBlocked) as caught:
        crew.kickoff()
    assert caught.value.results["status"] == "ERROR"
    assert isinstance(caught.value.__cause__, RuntimeError)


def test_a_gated_agent_with_memory_is_refused():
    with pytest.raises(ValueError, match="memory"):
        gated(memory=True)
    analyst = gated()
    # Memory set later, read-only too: kickoff sends the output to its
    # extract_memories without looking at read_only.
    read_only = type("ReadOnly", (), {"read_only": True})()
    for memory in (object(), read_only):
        object.__setattr__(analyst.agent, "memory", memory)
        with pytest.raises(QWEDVerificationBlocked, match="memory"):
            analyst.agent.kickoff("2 + 2?")
    with pytest.raises(ValueError, match="memory"):
        gated(memory=read_only)


@pytest.mark.parametrize("call", ["keyword", "positional"])
def test_a_kickoff_that_saves_an_artifact_is_refused(call):
    analyst = gated()
    args, kwargs = (("2 + 2?",), {"artifact": True}) if call == "keyword" else (("2 + 2?", None, None, None, True), {})
    with pytest.raises(QWEDVerificationBlocked, match="artifact"):
        analyst.agent.kickoff(*args, **kwargs)
    run = analyst.agent.kickoff_async(*args, **kwargs)
    with pytest.raises(QWEDVerificationBlocked, match="artifact"):
        asyncio.run(run)


def _rate_limited_client(make=qc.QWEDClient):
    import httpx

    client = make(api_key="k", base_url="https://qwed.test")
    client._client = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(429, json={"detail": "rate limit exceeded"})))
    return client


def test_a_rate_limited_check_blocks(monkeypatch):
    analyst = gated()
    analyst._client = _rate_limited_client()
    with pytest.raises(QWEDVerificationBlocked):
        analyst.verify_output("2 + 2 = 4")
    seen = []
    crew = crew_for(analyst.agent, callback=seen.append)
    with pytest.raises(QWEDVerificationBlocked):
        crew.kickoff()
    assert seen == []

    make = qc.QWEDClient
    monkeypatch.setattr(qc, "QWEDClient", lambda *a, **k: _rate_limited_client(make))
    ran = []
    callback = qc.verified_task(block_on_failure=True)(ran.append)
    with pytest.raises(QWEDVerificationBlocked):
        callback("2 + 2 = 4")
    assert ran == []


def test_auto_correct_warns_that_it_has_no_effect():
    with pytest.warns(DeprecationWarning, match="auto_correct"):
        qc.VerificationConfig(auto_correct=True)


# -- qwed_sdk.integrations.crewai ------------------------------------------------

def integrations_agent(verdict, llm=None):
    agent = qi.QWEDVerifiedAgent(
        role="Analyst", goal="Add numbers", backstory="b", llm=llm or model(),
        api_key="k", base_url="https://qwed.test",
        verification_config=qi.VerificationConfig(log_results=False),
    )
    agent.client.verify = lambda text, *a, **k: verdict
    return agent


def test_the_integrations_agent_builds_on_this_crewai():
    agent = integrations_agent(ADMITTED)
    assert agent.client.base_url == "https://qwed.test"
    assert agent.copy().qwed_api_key == "k"
    both = qi.QWEDVerifiedAgent(role="r", goal="g", backstory="b", llm=model(),
                                base_url="https://qwed.test", qwed_base_url="https://other.test")
    assert both.qwed_base_url == "https://qwed.test"


@pytest.mark.parametrize("run", ["sync", "async"])
def test_the_integrations_agent_replaces_an_unverified_task_output(run):
    agent = integrations_agent(REFUSED)
    crew = crew_for(agent)
    out = crew.kickoff() if run == "sync" else run_crew_async(crew)
    assert str(out).startswith("Error: Output failed deterministic verification")


def test_the_integrations_agent_replaces_an_unverified_kickoff_output():
    refused = integrations_agent(REFUSED).kickoff("What is 2 + 2?")
    assert refused.raw.startswith("Error:")
    assert refused.agent_role == "Analyst"
    # The model's answer is in more fields than raw: none of them keeps it.
    assert "2 + 2 = 4" not in repr(refused.model_dump())
    assert integrations_agent(ADMITTED).kickoff("What is 2 + 2?").raw == "2 + 2 = 4"


@pytest.mark.parametrize("inside_a_loop", [False, True])
def test_the_integrations_agent_checks_kickoff_async(inside_a_loop):
    agent = integrations_agent(REFUSED)

    async def run():
        if inside_a_loop:
            result = agent.kickoff("What is 2 + 2?")
            return await result if asyncio.iscoroutine(result) else result
        return await agent.kickoff_async("What is 2 + 2?")

    assert asyncio.run(run()).raw.startswith("Error:")


def test_a_refused_kickoff_result_keeps_no_text_of_the_model():
    from crewai.lite_agent_output import LiteAgentOutput

    fields = {"raw": "2 + 2 = 5", "agent_role": "Analyst"}
    if "messages" in LiteAgentOutput.model_fields:
        fields["messages"] = [{"role": "assistant", "content": "2 + 2 = 5"}]
    out = integrations_agent(REFUSED)._checked_output(LiteAgentOutput(**fields))
    assert out.raw.startswith("Error:")
    assert out.agent_role == "Analyst"
    assert "2 + 2 = 5" not in repr(out.model_dump())


def test_the_integrations_agent_checks_a_structured_kickoff_answer():
    from crewai.lite_agent_output import LiteAgentOutput
    from pydantic import BaseModel

    class Sum(BaseModel):
        total: int

    agent = integrations_agent(ADMITTED)
    agent.client.verify = refuse_structured
    out = agent._checked_output(LiteAgentOutput(raw="2 + 2 = 4", agent_role="Analyst", pydantic=Sum(total=5)))
    assert out.raw.startswith("Error:")
    assert out.pydantic is None


def test_a_refused_kickoff_result_with_a_field_that_has_no_default_becomes_the_message():
    from pydantic import BaseModel

    class Output(BaseModel):
        raw: str = ""
        agent_role: str
        transcript: str

    out = qi._replaced_output(Output(raw="2 + 2 = 5", agent_role="a", transcript="2 + 2 = 5"), "Error: refused")
    assert out == "Error: refused"
    assert qi._replaced_output(object(), "Error: refused") == "Error: refused"
