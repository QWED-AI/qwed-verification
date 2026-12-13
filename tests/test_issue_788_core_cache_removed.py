"""#788: ``qwed_new.core.cache`` is removed.

The module (``VerificationCache``, ``RedisCache``, ``get_cache``,
``cached_verify``) had no caller in the server, the SDK, the integrations or
any other QWED repository: only its own tests imported it. Its key left out
the engine, the result type and the QWED version, so a caller of the library
could be answered with another engine's result for the same text, or with
one from before an upgrade. Nothing was served from it, so it is removed
with the Redis helpers that only it used, not rebuilt.

The SDK's own result cache (``qwed_sdk.cache``, used by ``QWEDLocal``) is
another module and is unchanged.
"""

import ast
import importlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIRS = [ROOT / "src", ROOT / "qwed_sdk", ROOT / "evals", ROOT / "examples", ROOT / "scripts"]


def test_the_module_is_gone():
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("qwed_new.core.cache")

    assert not (ROOT / "src" / "qwed_new" / "core" / "cache.py").exists()


def _imported_modules(path):
    """Every module a source file imports, as dotted names."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names.append(module)
            names.extend(f"{module}.{alias.name}" for alias in node.names)
    return names


def _source_files():
    return [path for folder in SOURCE_DIRS if folder.exists() for path in sorted(folder.rglob("*.py"))]


def test_no_source_file_imports_it():
    assert len(_source_files()) > 100, "the search must cover the source tree"

    importers = [
        str(path.relative_to(ROOT))
        for path in _source_files()
        if any(name == "qwed_new.core.cache" or name.startswith("qwed_new.core.cache.") for name in _imported_modules(path))
    ]
    # A relative import inside qwed_new/core reads as "cache".
    core = ROOT / "src" / "qwed_new" / "core"
    importers += [
        str(path.relative_to(ROOT))
        for path in sorted(core.glob("*.py"))
        if any(name in ("cache", ".cache") for name in _imported_modules(path))
    ]

    assert importers == []


@pytest.mark.parametrize("name", ["invalidate_redis_client"])
def test_the_helper_only_the_cache_called_is_gone(name):
    from qwed_new.core import redis_config

    assert not hasattr(redis_config, name)


def test_redis_holds_no_verification_key_or_result_lifetime():
    from qwed_new.core.redis_config import CacheKeys, CacheTTL

    assert not hasattr(CacheKeys, "verification_key")
    assert not hasattr(CacheKeys, "VERIFICATION")
    for result in ("MATH_RESULT", "LOGIC_RESULT", "SQL_RESULT", "CODE_RESULT"):
        assert not hasattr(CacheTTL, result)


def test_what_the_rate_limiter_uses_of_redis_is_still_there():
    from qwed_new.core import policy, redis_config

    assert callable(redis_config.get_redis_client)
    assert callable(redis_config.is_redis_available)
    assert callable(redis_config.reset_redis_state)
    assert redis_config.CacheKeys.rate_limit_key(7, "w") == "qwed:ratelimit:7:w"
    assert hasattr(policy, "RateLimiter")


def test_the_sdks_own_cache_is_another_module_and_is_unchanged():
    from qwed_sdk import cache as sdk_cache

    context = sdk_cache.CacheContext(provider="local", model="code_verifier", policy_version="v")
    assert context.canonical_dict()["provider"] == "local"
    assert hasattr(sdk_cache, "VerificationCache")
