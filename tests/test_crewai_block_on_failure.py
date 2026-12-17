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

Every test runs a real crew or agent, with a scripted model and the QWED
server mocked. With QWED_REQUIRE_CREWAI set (the CrewAI CI job), a missing
CrewAI fails these tests instead of skipping them.
"""

import asyncio
import importlib
import importlib.util
import os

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
    with pytest.raises(QWEDVerificationBlocked) as raised:
        crew_for(analyst.agent, callback=seen.append).kickoff()
    assert seen == []
    assert raised.value.results["verified"] is False
    assert analyst.verification_results[-1] is raised.value.results


def test_an_async_crew_is_gated():
    analyst = gated(verdict=REFUSED)
    with pytest.raises(QWEDVerificationBlocked):
        run_crew_async(crew_for(analyst.agent))


def test_kickoff_for_each_keeps_the_gate_on_the_copied_agents():
    analyst = gated(verdict=REFUSED)
    with pytest.raises(QWEDVerificationBlocked):
        crew_for(analyst.agent).kickoff_for_each(inputs=[{}, {}])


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
    if not hasattr(analyst.agent, method):
        pytest.skip(f"this CrewAI has no {method}")
    with pytest.raises(QWEDVerificationBlocked):
        asyncio.run(getattr(analyst.agent, method)("What is 2 + 2?"))


def test_kickoff_inside_an_event_loop_is_gated():
    analyst = gated(verdict=REFUSED)

    async def run():
        result = analyst.agent.kickoff("What is 2 + 2?")
        return await result if asyncio.iscoroutine(result) else result

    with pytest.raises(QWEDVerificationBlocked):
        asyncio.run(run())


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
    with pytest.raises(QWEDVerificationBlocked):
        crew_for(analyst.agent).kickoff()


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
    {"verification_config": qc.VerificationConfig(block_on_failure=True, enabled=False)},
], ids=["a tool of its own", "a subclass of a QWED tool", "a tool with a QWED tool's name",
        "a QWED tool and another", "delegation", "code execution", "mcps", "apps",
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
    analyst.agent.tools.append(Shell(ran=[]))
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        crew_for(analyst.agent).kickoff()
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        analyst.agent.kickoff("What is 2 + 2?")
    assert llm.calls == 0


def test_a_task_tool_blocks_before_the_model_runs():
    llm = model(call_tool("shell"), FINAL)
    shell = Shell(ran=[])
    analyst = gated(llm=llm)
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        crew_for(analyst.agent, tools=[shell]).kickoff()
    assert shell.ran == [] and llm.calls == 0


@pytest.mark.skipif(not HAS_HOOKS, reason="this CrewAI has no tool hooks")
def test_a_call_of_a_tool_that_is_not_a_qwed_tool_does_not_run_and_blocks(monkeypatch):
    # The checks before the run are switched off, so only the hook is left.
    monkeypatch.setattr(qc, "_other_tools", lambda tools: [])
    llm = model(call_tool("shell"), FINAL)
    shell = Shell(ran=[])
    analyst = gated(llm=llm)
    analyst.agent.tools.append(shell)
    with pytest.raises(QWEDVerificationBlocked, match="shell"):
        crew_for(analyst.agent).kickoff()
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
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        crew_for(analyst.agent).kickoff()
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        analyst.agent.kickoff("What is 2 + 2?")
    assert llm.calls == 0


def test_a_crew_that_streams_is_refused():
    analyst = gated()
    with pytest.raises(ValueError, match="stream"):
        qc.QWEDVerifiedCrew(agents=[analyst], tasks=[task_for(analyst.agent)], stream=True)
    if "stream" not in Crew.model_fields:
        return
    # A plain crew that streams runs when its stream is read: no chunk comes.
    chunks = []
    with pytest.raises(QWEDVerificationBlocked, match="stream"):
        out = Crew(agents=[analyst.agent], tasks=[task_for(analyst.agent)], stream=True).kickoff()
        chunks.extend(out)
    assert chunks == []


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


def test_verified_task_blocks_before_the_callback_runs(monkeypatch):
    monkeypatch.setattr(qc.QWEDClient, "verify", lambda self, text, *a, **k: REFUSED)
    ran = []
    callback = qc.verified_task(block_on_failure=True)(ran.append)
    with pytest.raises(QWEDVerificationBlocked):
        callback("2 + 2 = 5")
    assert ran == []
    qc.verified_task()(ran.append)("2 + 2 = 5")
    assert ran == ["2 + 2 = 5"]


def test_auto_correct_warns_that_it_has_no_effect():
    with pytest.warns(DeprecationWarning, match="auto_correct"):
        qc.VerificationConfig(auto_correct=True)


# -- qwed_sdk.integrations.crewai ------------------------------------------------

def integrations_agent(verdict, llm=None):
    agent = qi.QWEDVerifiedAgent(
        role="Analyst", goal="Add numbers", backstory="b", llm=llm or model(),
        api_key="k", base_url="http://qwed.test",
        verification_config=qi.VerificationConfig(log_results=False),
    )
    agent.client.verify = lambda text, *a, **k: verdict
    return agent


def test_the_integrations_agent_builds_on_this_crewai():
    agent = integrations_agent(ADMITTED)
    assert agent.client.base_url.startswith("http://qwed.test")
    assert agent.copy().qwed_api_key == "k"


@pytest.mark.parametrize("run", ["sync", "async"])
def test_the_integrations_agent_replaces_an_unverified_task_output(run):
    agent = integrations_agent(REFUSED)
    crew = crew_for(agent)
    out = crew.kickoff() if run == "sync" else run_crew_async(crew)
    assert str(out).startswith("Error: Output failed deterministic verification")


def test_the_integrations_agent_replaces_an_unverified_kickoff_output():
    assert integrations_agent(REFUSED).kickoff("What is 2 + 2?").raw.startswith("Error:")
    assert integrations_agent(ADMITTED).kickoff("What is 2 + 2?").raw == "2 + 2 = 4"
