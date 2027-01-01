"""Regression tests for shared math detection in LangChain and LlamaIndex integrations (#626)."""

import time
from types import SimpleNamespace

import pytest
from qwed_sdk import langchain, llamaindex
from qwed_sdk._math_detection import contains_math
from qwed_sdk.integrations import llamaindex as llamaindex_integration
from qwed_sdk.models import VerificationResult

ADMITTED = VerificationResult(status="VERIFIED", is_verified=True, result={"message": "ok"})
MATH_REFUSED = VerificationResult(
    status="MATH_REFUSED", is_verified=False, result={"message": "wrong calculation"}
)
FACT_REFUSED = VerificationResult(
    status="FACT_UNVERIFIABLE", is_verified=False, result={"message": "unsupported claim"}
)


class _Response:
    def __init__(self, text, source_nodes=()):
        self.text = text
        self.source_nodes = list(source_nodes)

    def __str__(self):
        return self.text


class _Engine:
    def __init__(self, response):
        self.response = response

    def query(self, query, **kwargs):
        return self.response


def _node(text):
    return SimpleNamespace(node=SimpleNamespace(get_content=lambda: text, metadata={}), score=1.0)


@pytest.mark.parametrize(
    "text",
    [
        "using a new strategy",
        "the cost went down",
        "a single option remains",
        "this is important to note",
        "Published on 2026-11-16",
        "Founded in 2019 - see the report",
        "Report dated 2026/11/16",
        "2026-11-16T10:30:00Z",
        "11/16/2026",
        "16-11-2026",
        "16.11.2026",
    ],
)
def test_ordinary_words_and_dates_do_not_trigger_math_detection(text):
    callback = object.__new__(langchain.QWEDVerificationCallback)
    legacy_engine = llamaindex.QWEDQueryEngine(_Engine(_Response(text)), api_key="x")
    integration_engine = llamaindex_integration.QWEDQueryEngine(
        _Engine(_Response(text)), api_key="x"
    )

    assert callback._contains_math(text) is False
    assert legacy_engine._contains_math(text) is False
    assert integration_engine._contains_math(text) is False


@pytest.mark.parametrize(
    "text",
    [
        "2 + 2 = 4",
        "10-3",
        "15%",
        "sqrt(16)",
        "sin (0)",
        "cos(x)",
        "TAN(theta)",
        "The result is 42",
        "equals 7",
        "2026-11-16: revenue grew 15%",
        "1 + -2 = -1",
        "5 * (-2) = -10",
        "2 * (3) = (6)",
        "0.5 * (-2) = -1",
        "x = -3",
        "1000-50-20",
        "2026-13-40",
        "2026-11/16",
    ],
)
def test_real_math_expressions_trigger_math_detection(text):
    callback = object.__new__(langchain.QWEDVerificationCallback)
    legacy_engine = llamaindex.QWEDQueryEngine(_Engine(_Response(text)), api_key="x")
    integration_engine = llamaindex_integration.QWEDQueryEngine(
        _Engine(_Response(text)), api_key="x"
    )

    assert callback._contains_math(text) is True
    assert legacy_engine._contains_math(text) is True
    assert integration_engine._contains_math(text) is True


def test_llamaindex_date_runs_fact_check_not_math_check(monkeypatch):
    nodes = [_node("The company was founded on 2026-11-16.")]
    engine = llamaindex_integration.QWEDQueryEngine(
        _Engine(_Response("Founded on 2026-11-16", nodes)),
        api_key="x",
        verify_math=True,
        verify_facts=True,
    )
    calls = []

    def fail_math(_text):
        raise AssertionError("verify_math should not run for a date")

    def check_fact(claim, context):
        calls.append((claim, context))
        return ADMITTED

    monkeypatch.setattr(engine.client, "verify_math", fail_math)
    monkeypatch.setattr(engine.client, "verify_fact", check_fact)

    result = engine.query("When was it founded?")
    assert result.verified is True
    assert len(calls) == 1


def test_llamaindex_math_with_source_nodes_still_runs_fact_check(monkeypatch):
    nodes = [_node("Revenue grew 10% in Paris.")]
    engine = llamaindex_integration.QWEDQueryEngine(
        _Engine(_Response("Revenue grew 15% in Berlin.", nodes)),
        api_key="x",
        verify_math=True,
        verify_facts=True,
    )
    calls = []

    def check_math(text):
        calls.append("math")
        return ADMITTED

    def check_fact(claim, context):
        calls.append("fact")
        return FACT_REFUSED

    monkeypatch.setattr(engine.client, "verify_math", check_math)
    monkeypatch.setattr(engine.client, "verify_fact", check_fact)

    result = engine.query("How did revenue change?")
    assert calls == ["math", "fact"]
    assert result.verified is False
    assert result.status == "FACT_UNVERIFIABLE"


def test_llamaindex_math_refusal_returns_before_fact_check_when_facts_pass(monkeypatch):
    nodes = [_node("2 + 2 = 5.")]
    engine = llamaindex_integration.QWEDQueryEngine(
        _Engine(_Response("2 + 2 = 5", nodes)),
        api_key="x",
        verify_math=True,
        verify_facts=True,
    )
    calls = []

    def check_math(text):
        calls.append("math")
        return MATH_REFUSED

    def check_fact(claim, context):
        calls.append("fact")
        return ADMITTED

    monkeypatch.setattr(engine.client, "verify_math", check_math)
    monkeypatch.setattr(engine.client, "verify_fact", check_fact)

    result = engine.query("What is 2 + 2?")
    assert calls == ["math"]
    assert result.verified is False
    assert result.status == "MATH_REFUSED"


def test_llamaindex_math_refusal_preserved_when_fact_check_would_raise(monkeypatch):
    nodes = [_node("2 + 2 = 5.")]
    engine = llamaindex_integration.QWEDQueryEngine(
        _Engine(_Response("2 + 2 = 5", nodes)),
        api_key="x",
        verify_math=True,
        verify_facts=True,
    )
    fact_calls = 0

    def check_math(text):
        return MATH_REFUSED

    def check_fact(claim, context):
        nonlocal fact_calls
        fact_calls += 1
        raise RuntimeError("HTTP 503")

    monkeypatch.setattr(engine.client, "verify_math", check_math)
    monkeypatch.setattr(engine.client, "verify_fact", check_fact)

    result = engine.query("What is 2 + 2?")
    assert fact_calls == 0
    assert result.verified is False
    assert result.status == "MATH_REFUSED"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1" * 200_000, False),
        ("1" + " " * 200_000 + "a", False),
        ("1-" * 100_000, True),
        ("= (" * 66_667, False),
    ],
    ids=["digits", "spaces", "alternating-minus", "equals-parens"],
)
def test_contains_math_handles_long_inputs_in_linear_time(text, expected):
    start = time.perf_counter()
    assert contains_math(text) is expected
    assert time.perf_counter() - start < 1.0
