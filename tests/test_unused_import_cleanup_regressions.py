import builtins
import importlib
import sys

import pytest

from src.qwed_new.core.money import Money, verify_invoice_total
from src.qwed_new.core.reasoning_verifier import ReasoningVerifier
from src.qwed_new.core.dsl.parser import parse_and_validate
from src.qwed_new.guards.pii_guard import PIIGuard


def _import_with_blocked_prefixes(monkeypatch, module_name, blocked_prefixes):
    real_import = builtins.__import__

    def fake_import(name, globals_=None, locals_=None, fromlist=(), level=0):
        for prefix in blocked_prefixes:
            if name == prefix or name.startswith(prefix + "."):
                raise ImportError(f"blocked optional dependency: {name}")
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    keys_to_remove = [
        key for key in list(sys.modules.keys())
        if key == module_name or key.startswith(module_name + ".")
    ]
    # Through monkeypatch, so the real modules are back after the test: a
    # module imported with its dependency blocked must not be the one later
    # tests in this process import.
    for key in {*keys_to_remove, module_name}:
        # setitem remembers the module there, or that there was none.
        monkeypatch.setitem(sys.modules, key, sys.modules.get(key))
        sys.modules.pop(key, None)
    parent_name, _, child = module_name.rpartition(".")
    parent = sys.modules.get(parent_name)
    if parent is not None:
        monkeypatch.setattr(parent, child, getattr(parent, child, None), raising=False)
    return importlib.import_module(module_name)


def test_optional_sdk_imports_fall_back_cleanly(monkeypatch):
    crewai_module = _import_with_blocked_prefixes(monkeypatch, "qwed_sdk.crewai", ["crewai"])
    langchain_module = _import_with_blocked_prefixes(
        monkeypatch, "qwed_sdk.langchain", ["langchain", "langchain_core"]
    )
    llamaindex_module = _import_with_blocked_prefixes(monkeypatch, "qwed_sdk.llamaindex", ["llama_index"])

    assert crewai_module.CREWAI_AVAILABLE is False
    assert langchain_module.LANGCHAIN_AVAILABLE is False
    assert llamaindex_module.LLAMAINDEX_AVAILABLE is False
    assert hasattr(crewai_module, "Agent")
    assert hasattr(langchain_module, "BaseTool")
    # Without LangChain nothing that looks like a guard can be built (#795).
    with pytest.raises(ImportError, match="qwed\\[langchain\\]"):
        langchain_module.QWEDMathTool(api_key="x")
    with pytest.raises(ImportError, match="qwed\\[langchain\\]"):
        langchain_module.QWEDVerificationCallback(api_key="x")
    assert hasattr(llamaindex_module, "BaseNodePostprocessor")


def test_money_invoice_verification_still_works():
    subtotal = Money("100.00", "INR")
    tax = Money("18.00", "INR")
    total = Money("118.00", "INR")

    is_valid, message = verify_invoice_total(subtotal, tax, total)

    assert is_valid is True
    assert message == "Invoice total is correct"


def test_pii_guard_detects_secret_like_value():
    guard = PIIGuard()

    result = guard.scan("api=sk-proj-abcdefghijklmnopqrstuvwxyz123456")

    assert result["verified"] is False
    assert "openai_api_key" in result["types"]


def test_reasoning_verifier_reports_cache_stats():
    verifier = ReasoningVerifier(providers=["anthropic"], enable_cache=False)

    stats = verifier.get_cache_stats()

    assert stats["size"] >= 0
    assert isinstance(stats["max_size"], int)
    assert stats["max_size"] >= 0


def test_dsl_parser_parse_and_validate_success():
    result = parse_and_validate("(AND (GT x 5) (LT y 10))")

    assert result["status"] == "SUCCESS"
    assert result["ast"] == ["AND", ["GT", "x", 5], ["LT", "y", 10]]
