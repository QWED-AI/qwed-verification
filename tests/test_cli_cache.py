"""
Smoke test for VerificationCache context-bound API.

Updated for Issue #187: get/set now require a CacheContext argument.
"""

import sys
import tempfile
sys.path.insert(0, ".")

from qwed_sdk.cache import CacheContext, VerificationCache

print("=" * 60)
print("🧪 Testing VerificationCache (context-bound, Issue #187)")
print("=" * 60)

ctx = CacheContext(provider="openai", model="gpt-4o", policy_version="v1")

# Test 1: Cache Basic Functionality
print("\n1️⃣ Testing Cache...")
# A cache directory of its own: every pytest-xdist worker imports this module,
# and in a shared ~/.qwed/cache one worker's clear() landed between another's
# set() and get().
_cache_dir = tempfile.TemporaryDirectory(prefix="qwed-cache-smoke-", ignore_cleanup_errors=True)
cache = VerificationCache(cache_dir=_cache_dir.name)
cache.clear()
print("  ✅ Cache cleared (starting fresh)")

# Cache miss
result = cache.get("2+2", ctx)
assert result is None, "Should be cache MISS"
print("  ✅ Cache MISS works")

# Set cache
cache.set("2+2", {"verified": True, "value": 4, "confidence": 1.0, "evidence": {}}, ctx)
print("  ✅ Cache SET works")

# Cache hit
result = cache.get("2+2", ctx)
assert result is not None, "Should be cache HIT"
assert result["value"] == 4, "Value should be 4"
print("  ✅ Cache HIT works")

# The query is matched as given (GHSA-44m4-j26j-rg3w): another case is a miss
cache.set("Verify Math Query", {"verified": True, "value": "ok"}, ctx)
result = cache.get("verify math query", ctx)   # lowercase lookup
assert result is None, "A query in another case is another claim"
assert cache.get("Verify Math Query", ctx) is not None, "The same query should HIT"
print("  ✅ A query in another case is a MISS")

# So is other whitespace
cache.set("   Test   Query   ", {"verified": True, "value": "test"}, ctx)
result = cache.get("Test Query", ctx)
assert result is None, "A query with other whitespace is another claim"
print("  ✅ A query with other whitespace is a MISS")

# Context mismatch → miss
ctx_b = CacheContext(provider="claude", model="claude-opus-4-5", policy_version="v1")
result = cache.get("2+2", ctx_b)
assert result is None, "Cross-context lookup must be a miss"
print("  ✅ Cross-context miss works (replay prevention)")

# Print stats
print("\n📊 Cache Stats:")
cache.print_stats()

cache.clear()
_cache_dir.cleanup()
print("✅ Cache cleared")

print("\n" + "=" * 60)
print("✅ All automated tests PASSED!")
print("=" * 60)
