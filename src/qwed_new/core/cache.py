"""
QWED Verification Cache.

Caches verification results to reduce latency for repeated queries.
Logic is universal - same problem = same answer.

Addresses Gemini's feedback on latency:
- Monty Hall: 12,115ms -> ~1ms (cached)
- Hamiltonian Path: 21,163ms -> ~1ms (cached)

Issue #189: Redis fallback is now fail-closed by default.
RedisCache in STRICT_DISTRIBUTED mode raises CacheBackendUnavailableError
when Redis is unavailable instead of silently degrading to node-local state.
"""

import hashlib
import copy
import json
import time
from enum import Enum
from typing import Callable, Dict, Any, Optional, Union
from dataclasses import dataclass, field
from threading import Event, Lock
from collections import OrderedDict

import logging

_security_logger = logging.getLogger("qwed.cache.security")

_STRICT_UNAVAILABLE_MSG = "RedisCache(mode=STRICT_DISTRIBUTED): Redis backend is unavailable. "
_STRICT_COOLDOWN_MSG = "Fail-closed -- client in cooldown, not falling back to node-local cache."
MSG_BACKEND_RECOVERED = "Redis connection restored; exiting node-local fallback mode."


# ---------------------------------------------------------------------------
# Backend mode contract
# ---------------------------------------------------------------------------

class CacheBackendMode(str, Enum):
    """
    Explicit contract for cache backend failure semantics.

    STRICT_DISTRIBUTED (default for security-sensitive paths):
        Redis unavailable at startup or runtime -> raise CacheBackendUnavailableError.
        Never silently falls back to node-local state.
        Use this wherever cache-backed enforcement (rate limits, replay
        protection, policy gates) must be consistent across nodes.

    EXPLICIT_DEGRADED:
        Redis unavailable -> fall back to node-local VerificationCache,
        but only if the caller explicitly opts in.
        Every result from the fallback path is tagged with
        _degraded_mode=True and _cache_backend="local_degraded" so
        callers and auditors can detect the downgrade.
        A structured security event is emitted on mode activation.

    LOCAL_ONLY:
        Never touches Redis. Pure in-memory VerificationCache.
        For single-process use, tests, and the cached_verify() convenience
        wrapper where distributed semantics are not required.
    """
    STRICT_DISTRIBUTED = "STRICT_DISTRIBUTED"
    EXPLICIT_DEGRADED  = "EXPLICIT_DEGRADED"
    LOCAL_ONLY         = "LOCAL_ONLY"


class CacheBackendUnavailableError(RuntimeError):
    """
    Raised when STRICT_DISTRIBUTED mode cannot reach the Redis backend.

    This is intentional fail-closed behavior. The caller must handle this
    exception explicitly -- it must not be silently swallowed.

    In distributed deployments this typically means the request should be
    responded to with an UNVERIFIABLE result rather than proceeding with
    a node-local cache state that may diverge from other nodes.
    """


# ---------------------------------------------------------------------------
# The claim an entry answers for
# ---------------------------------------------------------------------------

# A claim whose material is longer than this is not cached: a miss on get,
# nothing stored on set. It bounds one entry, not the cache: an in-memory
# entry keeps the text and the material, so a full cache can hold up to
# max_size * 2 * this many characters (128 million at the default size of
# 1000), and each tenant has a cache of its own. A text the DSL can parse is
# far shorter than this.
_MAX_CLAIM_CHARS = 64_000


def _refuse_inexact(value: Any) -> None:
    """Raise TypeError for variables JSON would not write exactly, at any
    depth (#744): an object key that is not text, which JSON writes as text,
    so ``{1: ...}`` and ``{"1": ...}`` would be one claim; and a tuple, which
    JSON writes as a list, so ``(1, 2)`` and ``[1, 2]`` would be one claim.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"variables: an object key is not text: {key!r}")
            _refuse_inexact(item)
    elif isinstance(value, tuple):
        raise TypeError("variables: a tuple is written as a list; pass a list")
    elif isinstance(value, list):
        for item in value:
            _refuse_inexact(item)


def _claim_material(dsl_code: str, variables: Optional[list], tenant_id: Any) -> str:
    """What an entry answers for, as canonical JSON: the DSL text exactly as
    given, the variables, and the tenant where there is one (#744).

    The text is not changed in any way. Collapsing its whitespace is harmless
    for today's DSL, which has no comments or string literals, but the cache
    does not check what it is given, and the same rule let two different
    claims share an entry in the SDK's cache (GHSA-44m4-j26j-rg3w).

    Characters are written as they are, not as JSON's ASCII escapes: escaped,
    a character outside the Basic Multilingual Plane and the two surrogates
    that spell it would be the same text.

    Raises TypeError for a text that is not a string or variables JSON cannot
    write exactly, and ValueError for a NaN or an infinity.
    """
    if not isinstance(dsl_code, str):
        raise TypeError(f"dsl_code must be a string, not {type(dsl_code).__name__}")
    _refuse_inexact(variables)
    material: Dict[str, Any] = {"dsl": dsl_code, "vars": variables}
    if tenant_id is not None:
        # #274: 42 and "42" are one tenant.
        material["tenant"] = _normalize_tenant_key(tenant_id)
    return json.dumps(
        material, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False,
    )


def _claim_bytes(material: str) -> bytes:
    """The material as bytes. ``surrogatepass`` gives an unpaired surrogate
    bytes of its own, different from those of any other character."""
    return material.encode("utf-8", "surrogatepass")


def _claim_key(material: str) -> str:
    """The key of a claim: the whole SHA-256 of its material."""
    return hashlib.sha256(_claim_bytes(material)).hexdigest()


def _claim_check(material: str) -> str:
    """A second digest of a claim, SHA-512, kept beside a result in Redis and
    compared on a hit. Redis holds this, not the claim's text: the text of a
    claim is never written to a shared store (#744)."""
    return hashlib.sha512(_claim_bytes(material)).hexdigest()


def _cacheable(material: str) -> bool:
    return len(material) <= _MAX_CLAIM_CHARS


# ---------------------------------------------------------------------------
# Cache entry
# ---------------------------------------------------------------------------

@dataclass
class CacheEntry:
    """A cached verification result."""
    key: str
    dsl_code: str
    result: Dict[str, Any]
    created_at: float
    # The claim's material (``_claim_material``), compared on every hit.
    claim: str = ""
    hit_count: int = 0
    last_accessed: float = field(default_factory=time.time)


# ---------------------------------------------------------------------------
# In-memory LRU cache (unchanged, LOCAL_ONLY / EXPLICIT_DEGRADED fallback)
# ---------------------------------------------------------------------------

class VerificationCache:
    """
    LRU Cache for verification results.

    Features:
    - Thread-safe
    - LRU eviction
    - TTL (time-to-live) support
    - Hit rate tracking

    #274 tenant isolation: pass tenant_id to get/set/invalidate to isolate
    cache keyspace per tenant. With tenant_id=None the key material has no
    tenant field. The key is not the one releases before #744 made: it is
    the whole SHA-256 of the exact text, the variables and the tenant.

    A claim longer than ``_MAX_CLAIM_CHARS`` is not cached.
    """

    def __init__(
        self,
        max_size: int = 1000,
        ttl_seconds: int = 3600,  # 1 hour default
        enabled: bool = True
    ):
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
        self.enabled = enabled

        self._cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self._lock = Lock()

        # Metrics
        self._hits = 0
        self._misses = 0

    def _generate_key(self, dsl_code: str, variables: Optional[list] = None,
                      tenant_id: Optional[str] = None) -> str:
        """The key of the claim (dsl_code, variables, tenant_id): the whole
        SHA-256 of ``_claim_material`` (#744). A tenant_id adds "tenant" to
        the material, so each tenant has its own keys (#274)."""
        return _claim_key(_claim_material(dsl_code, variables, tenant_id))

    def get(self, dsl_code: str, variables: Optional[list] = None,
            tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """
        Get cached result for DSL code.

        Args:
            dsl_code: QWED-DSL expression
            variables: Variable declarations
            tenant_id: Optional tenant identifier for multi-tenant key isolation (#274)

        Returns:
            Cached result dict or None if not found/expired
        """
        if not self.enabled:
            return None

        claim = _claim_material(dsl_code, variables, tenant_id)
        if not _cacheable(claim):
            with self._lock:
                self._misses += 1
            return None
        key = _claim_key(claim)

        with self._lock:
            if key not in self._cache:
                self._misses += 1
                return None

            entry = self._cache[key]

            # The key is a hash of the claim; the claim itself is compared
            # too, so an entry that holds another claim is not served (#744).
            if entry.claim != claim:
                self._misses += 1
                return None

            # Check TTL
            if time.time() - entry.created_at > self.ttl_seconds:
                # Expired - remove and return None
                del self._cache[key]
                self._misses += 1
                return None

            # Hit! Update stats and move to end (LRU)
            entry.hit_count += 1
            entry.last_accessed = time.time()
            self._cache.move_to_end(key)
            self._hits += 1

            return copy.deepcopy(entry.result)

    def set(
        self,
        dsl_code: str,
        result: Dict[str, Any],
        variables: Optional[list] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        """Cache a verification result.

        Args:
            dsl_code: QWED-DSL expression
            result: Verification result dict
            variables: Variable declarations
            tenant_id: Optional tenant identifier for multi-tenant key isolation (#274)
        """
        if not self.enabled:
            return

        claim = _claim_material(dsl_code, variables, tenant_id)
        if not _cacheable(claim):
            return
        key = _claim_key(claim)

        with self._lock:
            # If the key already exists, remove it first so the size
            # calculation below is accurate (update-in-place, no extra eviction).
            self._cache.pop(key, None)
            # Evict oldest only when adding a genuinely new key would exceed capacity.
            while len(self._cache) >= self.max_size:
                self._cache.popitem(last=False)

            self._cache[key] = CacheEntry(
                key=key,
                dsl_code=dsl_code,
                result=copy.deepcopy(result),
                created_at=time.time(),
                claim=claim,
            )

    def invalidate(self, dsl_code: str, variables: Optional[list] = None,
                   tenant_id: Optional[str] = None) -> bool:
        """Remove a specific entry from cache.

        Unlike get and set, this works on a disabled cache too: an entry
        stored while the cache was on is removed, so turning the cache on
        again cannot serve a result the caller removed. It therefore reads
        its arguments, and refuses ones that have no exact form, whether the
        cache is on or off.
        """
        claim = _claim_material(dsl_code, variables, tenant_id)
        key = _claim_key(claim)

        with self._lock:
            entry = self._cache.get(key)
            if entry is not None and entry.claim == claim:
                del self._cache[key]
                return True
            return False

    def clear(self) -> int:
        """Clear all cached entries. Returns count of cleared entries."""
        with self._lock:
            count = len(self._cache)
            self._cache.clear()
            self._hits = 0
            self._misses = 0
            return count

    @property
    def stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        with self._lock:
            total = self._hits + self._misses
            hit_rate = (self._hits / total * 100) if total > 0 else 0

            return {
                "size": len(self._cache),
                "max_size": self.max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate_percent": round(hit_rate, 2),
                "ttl_seconds": self.ttl_seconds,
                "enabled": self.enabled
            }

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)

    def __contains__(self, dsl_code: str) -> bool:
        # Delegate to get() so TTL is respected and _lock is acquired.
        return self.get(dsl_code) is not None


# ---------------------------------------------------------------------------
# Redis-backed distributed cache (fail-closed by default)
# ---------------------------------------------------------------------------

class RedisCache:
    """
    Redis-backed verification cache for distributed deployments.

    Backend failure semantics are controlled by the ``mode`` parameter:

    * STRICT_DISTRIBUTED (default) -- Redis unavailable at startup or
      during a get/set/invalidate/clear call raises
      CacheBackendUnavailableError.  No silent node-local fallback.

    * EXPLICIT_DEGRADED -- Redis unavailable activates a node-local
      VerificationCache fallback, but only after emitting a structured
      security event.  Every result served from the fallback is tagged
      with ``_degraded_mode=True`` and
      ``_cache_backend="local_degraded"``.

    Issue #189: the previous behaviour of silently falling back to
    in-memory (fail-open) has been removed for STRICT_DISTRIBUTED mode.
    """

    def __init__(
        self,
        ttl_math: int = 3600,      # 1 hour for deterministic math
        ttl_logic: int = 300,       # 5 minutes for logic
        ttl_default: int = 600,     # 10 minutes default
        tenant_id: Optional[int] = None,
        enabled: bool = True,
        mode: CacheBackendMode = CacheBackendMode.STRICT_DISTRIBUTED,
    ):
        self.ttl_math = ttl_math
        self.ttl_logic = ttl_logic
        self.ttl_default = ttl_default
        self.tenant_id = tenant_id
        self.enabled = enabled
        self.mode = mode

        # LOCAL_ONLY is not valid for RedisCache -- use VerificationCache directly
        # or get_cache(use_redis=False). Reject at construction to surface misuse early.
        if self.mode == CacheBackendMode.LOCAL_ONLY:
            raise ValueError(
                "RedisCache does not support mode=LOCAL_ONLY. "
                "Use VerificationCache() directly, or get_cache(use_redis=False)."
            )

        # Import here to avoid circular imports
        from qwed_new.core.redis_config import get_redis_client, CacheKeys

        self._client = get_redis_client()
        self._cache_keys = CacheKeys

        # Metrics
        self._hits = 0
        self._misses = 0

        # Fallback cache -- only allowed in EXPLICIT_DEGRADED mode
        self._fallback_cache: Optional[VerificationCache] = None
        self._fallback_lock = Lock()

        if self._client is None:
            if self.mode == CacheBackendMode.STRICT_DISTRIBUTED:
                raise CacheBackendUnavailableError(
                    _STRICT_UNAVAILABLE_MSG +
                    "Fail-closed -- refusing to silently degrade to node-local cache. "
                    "To allow node-local fallback, use mode=EXPLICIT_DEGRADED explicitly. "
                    "To disable Redis entirely, use mode=LOCAL_ONLY or VerificationCache directly."
                )
            elif self.mode == CacheBackendMode.EXPLICIT_DEGRADED:
                self._fallback_cache = VerificationCache()
                self._emit_security_event(
                    "BACKEND_UNAVAILABLE_AT_STARTUP",
                    "Redis unavailable at construction; activating node-local fallback. "
                    "Results served from this node may diverge from other nodes."
                )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _recover_from_fallback(self) -> None:
        """Clear fallback state and emit recovery event (only on real transition)."""
        with self._fallback_lock:
            if self._fallback_cache is None:
                return
            self._fallback_cache = None
            self._emit_security_event("BACKEND_RECOVERED", MSG_BACKEND_RECOVERED)

    # Minimum seconds between connection retries when Redis is unavailable.
    # Prevents hammering Redis on every request and keeps tests isolated.
    _CLIENT_RETRY_INTERVAL: float = 30.0

    def _try_get_client(self):
        if self._client is not None:
            return self._client
        retry_after = getattr(self, "_client_retry_after", 0.0)
        if time.time() < retry_after:
            return None  # Still in cooldown
        from qwed_new.core.redis_config import get_redis_client
        client = get_redis_client()
        if client is not None:
            self._client = client
        else:
            self._client_retry_after = time.time() + self._CLIENT_RETRY_INTERVAL
        return client

    def _emit_security_event(self, event_type: str, detail: str) -> None:
        """Emit a structured security event when backend state changes."""
        _security_logger.warning(json.dumps({
            "event": event_type,
            "backend": "redis",
            "mode": self.mode,
            "tenant_id": self.tenant_id,
            "detail": detail,
            "timestamp": time.time(),
        }))

    def _get_ttl(self, result_type: str = "default") -> int:
        """Get TTL based on result type."""
        if result_type == "math":
            return self.ttl_math
        elif result_type == "logic":
            return self.ttl_logic
        return self.ttl_default

    def _claim(self, dsl_code: str, variables: Optional[list] = None) -> str:
        """The material of the claim (dsl_code, variables) for this cache's
        tenant. The tenant is in the material, not only in the key's prefix:
        the prefix of the tenant "global", and of an empty tenant id, is the
        one calls with no tenant use (#744)."""
        return _claim_material(dsl_code, variables, self.tenant_id)

    def _redis_key(self, claim: str) -> str:
        # The prefix takes the tenant as the material has it (#274), so 0
        # and "0" are one tenant here as well.
        tenant = _normalize_tenant_key(self.tenant_id)
        return self._cache_keys.verification_key(tenant, _claim_key(claim))

    def _generate_key(self, dsl_code: str, variables: Optional[list] = None) -> str:
        """The Redis key of the claim (dsl_code, variables): this tenant's
        prefix, then the whole SHA-256 of the claim's material (#744)."""
        return self._redis_key(self._claim(dsl_code, variables))

    @staticmethod
    def _result_for(claim: str, cached: Any) -> Optional[Dict[str, Any]]:
        """The result a stored value holds for ``claim``, or None.

        A value is ``{"claim_sha512": ..., "result": ...}``. One whose digest
        is not this claim's, or that is not of that form (the result alone,
        as an earlier release stored it), is not served (#744). Text that is
        not JSON raises, as before.
        """
        stored = json.loads(cached)
        if not isinstance(stored, dict) or stored.get("claim_sha512") != _claim_check(claim):
            return None
        result = stored.get("result")
        return result if isinstance(result, dict) else None

    def _handle_runtime_redis_error(self, operation: str, exc: Exception) -> None:
        """
        Handle a Redis error that occurs during get/set/invalidate/clear.

        STRICT_DISTRIBUTED: raises CacheBackendUnavailableError immediately.
        EXPLICIT_DEGRADED:  emits a security event (fallback already active
                            from __init__, or activates it now if Redis died
                            at runtime after a successful startup).
        """
        # Mark the client dead immediately so _try_get_client's cooldown path
        # kicks in instead of retrying the same broken connection on every call.
        self._client = None
        self._client_retry_after = time.time() + self._CLIENT_RETRY_INTERVAL
        # Also clear the module-level cached client so get_redis_client()
        # creates a fresh connection instead of returning the stale object.
        from qwed_new.core.redis_config import invalidate_redis_client
        invalidate_redis_client()

        if self.mode == CacheBackendMode.STRICT_DISTRIBUTED:
            raise CacheBackendUnavailableError(
                f"RedisCache(mode=STRICT_DISTRIBUTED): Redis {operation} failed: {exc}. "
                "Fail-closed -- not falling back to node-local cache."
            ) from exc

        # EXPLICIT_DEGRADED: activate fallback lazily on runtime loss
        with self._fallback_lock:
            if self._fallback_cache is None:
                self._fallback_cache = VerificationCache()
                self._emit_security_event(
                    "BACKEND_UNAVAILABLE_AT_RUNTIME",
                    f"Redis {operation} failed: {exc}. "
                    "Activating node-local fallback; results may diverge across nodes."
                )

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def get(self, dsl_code: str, variables: Optional[list] = None) -> Optional[Dict[str, Any]]:
        """
        Get cached result for DSL code.

        Raises:
            CacheBackendUnavailableError: in STRICT_DISTRIBUTED mode when
                Redis is unavailable (startup or runtime).
        """
        if not self.enabled:
            return None

        claim = self._claim(dsl_code, variables)
        if not _cacheable(claim):
            self._misses += 1
            return None
        key = self._redis_key(claim)

        client = self._try_get_client()
        if client is None and self.mode == CacheBackendMode.STRICT_DISTRIBUTED:
            raise CacheBackendUnavailableError(
                _STRICT_UNAVAILABLE_MSG +
                _STRICT_COOLDOWN_MSG
            )

        cached = None
        if client is not None:
            try:
                cached = client.get(key)
            except Exception as exc:
                self._handle_runtime_redis_error("get", exc)
            else:
                self._recover_from_fallback()
                if cached is None:
                    self._misses += 1
                    return None
                result = self._result_for(claim, cached)  # JSON errors propagate naturally
                if result is None:
                    self._misses += 1
                    return None
                self._hits += 1
                return result

        # Snapshot under lock to avoid TOCTOU race with _recover_from_fallback()
        with self._fallback_lock:
            fallback = self._fallback_cache

        if fallback is not None:
            # EXPLICIT_DEGRADED path -- tag result so callers can detect downgrade
            result = fallback.get(dsl_code, variables, tenant_id=self.tenant_id)
            if result is not None:
                result = dict(result)
                result["_degraded_mode"] = True
                result["_cache_backend"] = "local_degraded"
            return result
            
        return None

    def set(
        self,
        dsl_code: str,
        result: Dict[str, Any],
        variables: Optional[list] = None,
        result_type: str = "default"
    ) -> None:
        """
        Cache a verification result.

        Raises:
            CacheBackendUnavailableError: in STRICT_DISTRIBUTED mode when
                Redis is unavailable.
        """
        if not self.enabled:
            return

        claim = self._claim(dsl_code, variables)
        if not _cacheable(claim):
            return
        key = self._redis_key(claim)
        ttl = self._get_ttl(result_type)

        client = self._try_get_client()
        if client is None and self.mode == CacheBackendMode.STRICT_DISTRIBUTED:
            raise CacheBackendUnavailableError(
                _STRICT_UNAVAILABLE_MSG +
                _STRICT_COOLDOWN_MSG
            )
        if client is not None:
            # A second digest of the claim is stored beside the result and
            # compared on a hit (#744); the claim's text is not stored.
            payload = json.dumps({"claim_sha512": _claim_check(claim), "result": result})  # JSON errors propagate naturally -- not a Redis issue
            try:
                client.setex(key, ttl, payload)
            except Exception as exc:
                self._handle_runtime_redis_error("set", exc)
            else:
                self._recover_from_fallback()
                return

        # Snapshot under lock to avoid TOCTOU race with _recover_from_fallback()
        with self._fallback_lock:
            fallback = self._fallback_cache

        if fallback is not None:
            fallback.set(dsl_code, result, variables, tenant_id=self.tenant_id)

    def invalidate(self, dsl_code: str, variables: Optional[list] = None) -> bool:
        """
        Remove a specific entry from cache.

        Raises:
            CacheBackendUnavailableError: in STRICT_DISTRIBUTED mode when
                Redis is unavailable.
        """
        key = self._generate_key(dsl_code, variables)
        client = self._try_get_client()
        if client is None and self.mode == CacheBackendMode.STRICT_DISTRIBUTED:
            raise CacheBackendUnavailableError(
                _STRICT_UNAVAILABLE_MSG +
                _STRICT_COOLDOWN_MSG
            )

        redis_failed = False
        if client is not None:
            try:
                ret = client.delete(key) > 0
                
                self._recover_from_fallback()
                return ret

            except Exception as exc:
                self._handle_runtime_redis_error("invalidate", exc)
                redis_failed = True

        fallback = None
        with self._fallback_lock:
            fallback = self._fallback_cache

        if redis_failed:
            raise CacheBackendUnavailableError(
                "RedisCache(mode=EXPLICIT_DEGRADED): Redis invalidate failed. "
                "Cannot confirm distributed deletion from node-local fallback."
            )

        if fallback is not None:
            return fallback.invalidate(dsl_code, variables, tenant_id=self.tenant_id)
        return False

    def _clear_redis_pattern(self, client, pattern: str) -> int:
        """Helper to scan and delete keys matching a pattern.

        Args:
            client: Active Redis client (already validated by caller).
            pattern: Key pattern to match.
        """
        cursor = 0
        deleted = 0
        while True:
            cursor, keys = client.scan(cursor, match=pattern, count=100)
            if keys:
                deleted += client.delete(*keys)
            if cursor == 0:
                break
        return deleted

    def clear(self, pattern: Optional[str] = None) -> int:
        """
        Clear cached entries.

        Args:
            pattern: Optional pattern to match (e.g., "qwed:verify:*")
                    If None, clears all QWED verification cache

        Raises:
            CacheBackendUnavailableError: in STRICT_DISTRIBUTED mode when
                Redis is unavailable.
        """
        client = self._try_get_client()
        if client is None and self.mode == CacheBackendMode.STRICT_DISTRIBUTED:
            raise CacheBackendUnavailableError(
                _STRICT_UNAVAILABLE_MSG +
                _STRICT_COOLDOWN_MSG
            )
        redis_failed = False
        if client is not None:
            try:
                if pattern is None:
                    pattern = f"{self._cache_keys.VERIFICATION}:*"

                deleted = self._clear_redis_pattern(client, pattern)

                self._hits = 0
                self._misses = 0

                self._recover_from_fallback()
                return deleted

            except Exception as exc:
                self._handle_runtime_redis_error("clear", exc)
                redis_failed = True

        fallback = None
        with self._fallback_lock:
            fallback = self._fallback_cache

        if redis_failed:
            raise CacheBackendUnavailableError(
                "RedisCache(mode=EXPLICIT_DEGRADED): Redis clear failed. "
                "Cannot confirm distributed deletion from node-local fallback."
            )

        if fallback is not None:
            return fallback.clear()
        return 0

    @property
    def stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        with self._fallback_lock:
            fallback = self._fallback_cache
        if fallback is not None:
            stats = fallback.stats
            stats["backend"] = "local_degraded"
            stats["mode"] = self.mode
            stats["degraded"] = True
            return stats

        total = self._hits + self._misses
        hit_rate = (self._hits / total * 100) if total > 0 else 0

        try:
            info = self._client.info("memory")
            return {
                "backend": "redis",
                "mode": self.mode,
                "degraded": False,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate_percent": round(hit_rate, 2),
                "redis_used_memory": info.get("used_memory_human"),
                "enabled": self.enabled,
                "tenant_id": self.tenant_id,
            }
        except Exception:
            with self._fallback_lock:
                degraded = self._fallback_cache is not None
            return {
                "backend": "redis",
                "mode": self.mode,
                "degraded": degraded,
                "backend_error": True,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate_percent": round(hit_rate, 2),
                "enabled": self.enabled,
                "tenant_id": self.tenant_id,
            }


# ---------------------------------------------------------------------------
# Global cache factory
# ---------------------------------------------------------------------------

# Global singletons (kept for backward compat with existing callers)
# _verification_caches is a per-tenant mapping to prevent cross-tenant leakage
# in LOCAL_ONLY / no-Redis paths: VerificationCache._generate_key has no tenant
# context, so we maintain separate instances per tenant_id.
_verification_caches: Dict[Optional[str], VerificationCache] = {}
# Per-(tenant_id, mode) RedisCache map — protected by _cache_factory_lock
# to prevent concurrent callers racing and crossing tenant boundaries.
_redis_caches: Dict[tuple, RedisCache] = {}
# Per-(tenant_id, mode) timestamp — prevents get_cache() from holding the factory
# lock while hammering a dead Redis connection on every call.
_redis_cache_retry_after: Dict[tuple, float] = {}
_constructing_events: Dict[tuple, Event] = {}  # signals when construction completes


def _normalize_tenant_key(tenant_id: int | str | None) -> Optional[str]:
    """Normalize tenant_id to canonical string form for cross-backend singleton identity.

    ( #274 ) Both local (VerificationCache) and distributed (RedisCache) singleton
    factories must use the same canonical key so tenant_id=42 (int) and tenant_id="42" (str)
    land in the same tenant singleton (no accidental duplication by type)."""
    if tenant_id is None:
        return None
    return str(tenant_id)
_cache_factory_lock = Lock()


def _get_or_create_local_cache(tenant_id: Optional[int | str]) -> VerificationCache:
    """Get a tenant-scoped VerificationCache singleton.

    Accepts int or str tenant_id; normalizes to string key via _normalize_tenant_key
    so tenant_id=42 (int) and tenant_id="org-42" (str) land in the same tenant
    singleton (no duplicate LRU by cast inconsistency). #274
    """
    tenant_key = _normalize_tenant_key(tenant_id)
    with _cache_factory_lock:
        cache = _verification_caches.get(tenant_key)
        if cache is None:
            cache = VerificationCache()
            _verification_caches[tenant_key] = cache
    return cache


def _raise_if_retry_cooldown_active(cache_key: tuple, mode: CacheBackendMode) -> None:
    retry_after = _redis_cache_retry_after.get(cache_key, 0.0)
    if time.time() < retry_after:
        raise CacheBackendUnavailableError(
            f"RedisCache(mode={mode.value}): Redis backend unavailable "
            f"(cooldown active for {retry_after - time.time():.0f}s). "
            "Fail-closed."
        )


def _await_or_claim_redis_cache_construction(
    cache_key: tuple,
    mode: CacheBackendMode,
) -> tuple[Optional[RedisCache], Event]:
    while True:
        with _cache_factory_lock:
            cache = _redis_caches.get(cache_key)
            if cache is not None:
                return cache, Event()
            _raise_if_retry_cooldown_active(cache_key, mode)
            event = _constructing_events.get(cache_key)
            if event is None:
                event = Event()
                _constructing_events[cache_key] = event
                return None, event

        completed = event.wait(timeout=10.0)
        if not completed and mode == CacheBackendMode.STRICT_DISTRIBUTED:
            raise CacheBackendUnavailableError(
                f"RedisCache(mode={mode.value}): Cache construction timed out. "
                "Fail-closed."
            )


def _record_redis_cache_construction_failure(cache_key: tuple) -> None:
    with _cache_factory_lock:
        _constructing_events.pop(cache_key, None)
        _redis_cache_retry_after[cache_key] = time.time() + RedisCache._CLIENT_RETRY_INTERVAL


def get_cache(
    use_redis: bool = True,
    tenant_id: int | str | None = None,
    mode: CacheBackendMode = CacheBackendMode.STRICT_DISTRIBUTED,
) -> "Union[VerificationCache, RedisCache]":
    """
    Get the appropriate verification cache.

    Args:
        use_redis: Whether to use the Redis backend.
        tenant_id: Optional tenant ID for multi-tenant isolation.
        mode: Backend failure semantics (see CacheBackendMode).
              Defaults to STRICT_DISTRIBUTED -- Redis unavailable raises
              CacheBackendUnavailableError instead of silently degrading.

    Returns:
        Cache instance.  May be RedisCache or VerificationCache depending
        on use_redis and mode.

    Raises:
        CacheBackendUnavailableError: when use_redis=True,
            mode=STRICT_DISTRIBUTED, and Redis is unavailable.
    """
    if not use_redis or mode == CacheBackendMode.LOCAL_ONLY:
        return _get_or_create_local_cache(tenant_id)

    # Redis path — per-(tenant, mode) singleton, locked to prevent races
    # #274: use canonicalized tenant_key so int/str tenant_id resolve to one singleton
    tenant_key = _normalize_tenant_key(tenant_id)
    cache_key = (tenant_key, mode)

    cache, event = _await_or_claim_redis_cache_construction(cache_key, mode)
    if cache is not None:
        return cache

    # Construct outside the lock -- RedisCache.__init__ calls
    # get_redis_client() which may block on a 5-second network timeout.
    try:
        new_cache = RedisCache(tenant_id=tenant_key, mode=mode)
    except CacheBackendUnavailableError:
        _record_redis_cache_construction_failure(cache_key)
        event.set()  # Wake waiters after state is consistent
        raise
    except Exception:
        _record_redis_cache_construction_failure(cache_key)
        event.set()
        raise

    # Insert into dict, THEN signal waiters so they always find the cache.
    with _cache_factory_lock:
        _constructing_events.pop(cache_key, None)
        cache = _redis_caches.get(cache_key)
        if cache is not None:
            event.set()
            return cache
        _redis_caches[cache_key] = new_cache
    event.set()  # Wake waiters — cache is now in the dict
    return new_cache


def cached_verify(
    dsl_code: str,
    variables: Optional[list] = None,
    verify_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Verify with caching (single-process convenience wrapper).

    Uses LOCAL_ONLY mode -- no Redis, no distributed semantics.
    For distributed deployments, call get_cache(mode=STRICT_DISTRIBUTED)
    directly and manage the cache lifecycle explicitly.

    Args:
        dsl_code: The QWED-DSL expression
        variables: Variable declarations
        verify_fn: Function to call on cache miss (should return result dict)
        tenant_id: Optional tenant identifier. When provided, cache keys are
            isolated per tenant so different tenants cannot share results
            (#274). Backward compat: absent tenant_id uses the old global key.

    Returns:
        Verification result (from cache or fresh)
    """
    # LOCAL_ONLY: deterministic, no distributed concerns
    # (#274) Pass tenant_id so factory returns a tenant-scoped singleton (LRU capacity, eviction, lifecycle stay per-tenant).
    cache = get_cache(use_redis=False, tenant_id=tenant_id, mode=CacheBackendMode.LOCAL_ONLY)

    # Check cache first
    cached_result = cache.get(dsl_code, variables, tenant_id=tenant_id)
    if cached_result is not None:
        cached_result['_cached'] = True
        return cached_result

    # Cache miss - compute result
    if verify_fn is None:
        raise ValueError("verify_fn required on cache miss")

    result = verify_fn()
    result['_cached'] = False

    # Only cache successful results
    if result.get('status') in ['SAT', 'UNSAT', 'SUCCESS']:
        cache.set(dsl_code, result, variables, tenant_id=tenant_id)

    return result


# --- DEMO ---
if __name__ == "__main__":  # pragma: no cover
    import time

    print("=" * 60)
    print("QWED Verification Cache Demo")
    print("=" * 60)

    cache = VerificationCache()

    # Test DSL
    test_dsl = "(AND (GT x 5) (LT y 10))"
    test_result = {"status": "SAT", "model": {"x": "6", "y": "9"}}

    # First access - cache miss
    print("\n1. First access (cache miss):")
    result = cache.get(test_dsl)
    print(f"   Result: {result}")
    print(f"   Stats: {cache.stats}")

    # Set cache
    print("\n2. Caching result...")
    cache.set(test_dsl, test_result)

    # Second access - cache hit
    print("\n3. Second access (cache hit):")
    result = cache.get(test_dsl)
    print(f"   Result: {result}")
    print(f"   Stats: {cache.stats}")

    # Simulate latency savings
    print("\n4. Latency simulation:")
    print("   Without cache: ~12,000ms (Monty Hall benchmark)")
    print("   With cache:    ~0.01ms")

    start = time.perf_counter()
    for _ in range(1000):
        cache.get(test_dsl)
    elapsed = (time.perf_counter() - start) * 1000
    print(f"   1000 cache lookups: {elapsed:.2f}ms ({elapsed/1000:.4f}ms per lookup)")

    print(f"\n5. Final Stats: {cache.stats}")
    print("\n" + "=" * 60)
