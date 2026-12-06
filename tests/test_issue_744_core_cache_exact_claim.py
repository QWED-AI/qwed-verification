"""The core verification cache answers only for the claim it stored (#744).

``qwed_new.core.cache`` keyed an entry by its DSL text with every run of
whitespace collapsed to one space, kept 128 bits of the hash, and never
compared a hit with what was stored. In ``RedisCache`` the tenant was only a
prefix of the key, so the tenant ``global`` shared the keys of calls with no
tenant. Now the key is the whole SHA-256 of the exact text, the variables and
the tenant, and that material is kept with the entry and compared on a hit.
"""

import hashlib
import json
import unicodedata
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.cache import (
    _MAX_CLAIM_CHARS,
    CacheBackendMode,
    RedisCache,
    VerificationCache,
    _claim_check,
    _claim_material,
    cached_verify,
)

NL, TAB, CR, FF, VT = "\n", "\t", "\r", "\x0c", "\x0b"
NBSP, EM_SPACE, LINE_SEP, ZWSP = "\u00a0", "\u2003", "\u2028", "\u200b"

E_ACUTE, BACKSLASH = chr(0xE9), chr(92)
# One character outside the Basic Multilingual Plane, and the two surrogates
# that spell it in UTF-16: different Python strings.
ASTRAL, ITS_SURROGATES = chr(0x1F600), chr(0xD83D) + chr(0xDE00)

STORED = "(AND (GT x 5) (LT y 10))"
VARIANTS = {
    "lower case": STORED.lower(),
    "upper case": STORED.upper(),
    "leading space": " " + STORED,
    "trailing space": STORED + " ",
    "trailing newline": STORED + NL,
    "two spaces": STORED.replace(" ", "  ", 1),
    "tab": STORED.replace(" ", TAB, 1),
    "newline": STORED.replace(" ", NL, 1),
    "carriage return": STORED.replace(" ", CR, 1),
    "CRLF": STORED.replace(" ", CR + NL, 1),
    "form feed": STORED.replace(" ", FF, 1),
    "vertical tab": STORED.replace(" ", VT, 1),
    "U+00A0": STORED.replace(" ", NBSP, 1),
    "em space": STORED.replace(" ", EM_SPACE, 1),
    "line separator": STORED.replace(" ", LINE_SEP, 1),
    "zero-width space": STORED.replace("x", "x" + ZWSP, 1),
    "space inside the brackets": STORED.replace("(GT", "( GT"),
    "words glued": STORED.replace(" ", ""),
    "underscore": STORED.replace(" ", "_", 1),
    "Cyrillic look-alike": STORED.replace("x", "\u0445"),
    "Greek look-alike": STORED.replace("A", "\u0391"),
    "fullwidth digit": STORED.replace("5", "\uff15"),
    "NUL appended": STORED + "\x00",
    "one character short": STORED[:-1],
    "one character more": STORED + ")",
    "empty": "",
}
SAT = {"status": "SAT", "model": {"x": 6}}
UNSAT = {"status": "UNSAT"}


class FakeRedis:
    """The few commands RedisCache uses, over a dict."""

    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def setex(self, key, ttl, value):
        self.data[key] = value

    def delete(self, *keys):
        return sum(1 for key in keys if self.data.pop(key, None) is not None)

    def scan(self, cursor, match=None, count=100):
        prefix = match[:-1] if match and match.endswith("*") else match
        return 0, [key for key in self.data if prefix is None or key.startswith(prefix)]


def _redis_cache(client, **kwargs):
    with patch("qwed_new.core.redis_config.get_redis_client", return_value=client):
        cache = RedisCache(mode=CacheBackendMode.STRICT_DISTRIBUTED, **kwargs)
    cache._client = client
    return cache


@pytest.fixture(params=["memory", "redis"])
def cache(request):
    """Each backend, behind the same get / set / invalidate."""
    if request.param == "memory":
        return VerificationCache()
    return _redis_cache(FakeRedis())


# ---------------------------------------------------------------------------
# The text is matched as given, on both backends
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("variant", VARIANTS.values(), ids=VARIANTS.keys())
def test_a_text_that_differs_is_a_miss(cache, variant):
    assert variant != STORED
    cache.set(STORED, SAT)

    assert cache.get(variant) is None
    assert cache.get(STORED) == SAT


@pytest.mark.parametrize("variant", VARIANTS.values(), ids=VARIANTS.keys())
def test_two_texts_that_differ_are_stored_apart(cache, variant):
    cache.set(STORED, SAT)
    cache.set(variant, UNSAT)

    assert cache.get(STORED) == SAT
    assert cache.get(variant) == UNSAT


@pytest.mark.parametrize("variant", VARIANTS.values(), ids=VARIANTS.keys())
def test_invalidating_a_text_that_differs_leaves_the_entry(cache, variant):
    cache.set(STORED, SAT)

    assert cache.invalidate(variant) is False
    assert cache.get(STORED) == SAT
    assert cache.invalidate(STORED) is True
    assert cache.get(STORED) is None


def test_the_empty_text_and_a_blank_one_are_different(cache):
    cache.set("", SAT)

    assert cache.get(" ") is None
    assert cache.get(NL) is None
    assert cache.get("") == SAT


def test_a_long_text_is_matched_to_its_last_character(cache):
    long = "(GT x 5) " * 7_000
    assert _MAX_CLAIM_CHARS - 10_000 < len(long) < _MAX_CLAIM_CHARS - 100
    cache.set(long, SAT)

    assert cache.get(long) == SAT
    assert cache.get(long[:-1]) is None
    assert cache.get(long + " ") is None
    assert cache.get(long.lower()) is None


def test_storing_a_text_again_replaces_its_result(cache):
    cache.set(STORED, SAT)
    cache.set(STORED, UNSAT)

    assert cache.get(STORED) == UNSAT


@pytest.mark.parametrize("text", [None, 7, b"(GT x 5)", ["(GT x 5)"], {"dsl": "(GT x 5)"}], ids=repr)
def test_a_text_that_is_not_a_string_is_refused(cache, text):
    with pytest.raises(TypeError):
        cache.set(text, SAT)
    with pytest.raises(TypeError):
        cache.get(text)
    with pytest.raises(TypeError):
        cache.invalidate(text)


def test_a_cache_that_is_off_stores_and_refuses_nothing():
    """As before: a disabled cache does no work, so it raises for nothing."""
    client = FakeRedis()
    with patch("qwed_new.core.redis_config.get_redis_client", return_value=client):
        redis = RedisCache(mode=CacheBackendMode.STRICT_DISTRIBUTED, enabled=False)
    memory = VerificationCache(enabled=False)
    for off in (memory, redis):
        off.set(STORED, SAT)
        off.set(None, SAT)

        assert off.get(STORED) is None
        assert off.get(None) is None

    # Nothing was written, so turning the cache on later serves nothing.
    assert len(memory._cache) == 0
    assert client.data == {}
    memory.enabled = redis.enabled = True
    assert memory.get(STORED) is None
    assert redis.get(STORED) is None


def test_invalidate_removes_an_entry_from_a_cache_that_was_turned_off(cache):
    """Else turning the cache on again would serve a result the caller removed."""
    cache.set(STORED, SAT)
    cache.enabled = False

    assert cache.invalidate(STORED) is True
    with pytest.raises(TypeError):
        cache.invalidate(None)

    cache.enabled = True
    assert cache.get(STORED) is None


def test_a_text_with_an_unpaired_surrogate_is_its_own_entry(cache):
    cache.set("(GT x \ud800)", SAT)

    assert cache.get("(GT x \ud800)") == SAT
    assert cache.get("(GT x \udfff)") is None
    assert cache.get("(GT x ?)") is None


_CHANGES = st.sampled_from([
    str.lower, str.upper, str.swapcase, str.strip, str.title, str.casefold,
    lambda s: " ".join(s.split()),  # the old key's own change
    lambda s: s.replace(" ", NL),
    lambda s: s.replace(NL, " "),
    lambda s: s.replace(" ", TAB),
    lambda s: s.replace(" ", NBSP),
    lambda s: s.replace(" ", "  "),
    lambda s: s.replace(" ", ""),
    lambda s: s.replace("(", "( "),
    lambda s: s + NL,
    lambda s: " " + s,
    lambda s: s + ZWSP,
    lambda s: unicodedata.normalize("NFKC", s),
    lambda s: unicodedata.normalize("NFD", s),
])
_TEXTS = st.text(
    alphabet=st.one_of(
        st.sampled_from(list(" \t\n\r\x0b\x0c()") + [NBSP, EM_SPACE, LINE_SEP, ZWSP, "\u00e9", "\uff15", "x", "X", "5"]),
        st.characters(),
    ),
    max_size=40,
)


@settings(max_examples=200, deadline=None)
@given(text=_TEXTS, change=_CHANGES)
def test_property_a_changed_text_never_hits_the_original_entry(text, change):
    changed = change(text)
    for cache in (VerificationCache(), _redis_cache(FakeRedis())):
        cache.set(text, SAT)

        assert cache.get(changed) == (SAT if changed == text else None)


@settings(max_examples=100, deadline=None)
@given(first=_TEXTS, second=_TEXTS)
def test_property_two_texts_share_an_entry_only_if_they_are_equal(first, second):
    for cache in (VerificationCache(), _redis_cache(FakeRedis())):
        cache.set(first, SAT)
        cache.set(second, UNSAT)

        assert cache.get(second) == UNSAT
        assert cache.get(first) == (UNSAT if first == second else SAT)


# ---------------------------------------------------------------------------
# The variables are part of the claim
# ---------------------------------------------------------------------------

DECLARED = [{"name": "x", "type": "Int"}, {"name": "y", "type": "Int"}]
OTHER_VARIABLES = {
    "none": None,
    "empty": [],
    "another type": [{"name": "x", "type": "Real"}, {"name": "y", "type": "Int"}],
    "another name": [{"name": "X", "type": "Int"}, {"name": "y", "type": "Int"}],
    "another order": [{"name": "y", "type": "Int"}, {"name": "x", "type": "Int"}],
    "one fewer": [{"name": "x", "type": "Int"}],
    "a number for a text": [{"name": "x", "type": 1}, {"name": "y", "type": "Int"}],
    "a text for a number": [{"name": "x", "type": "1"}, {"name": "y", "type": "Int"}],
    "true for 1": [{"name": "x", "type": True}, {"name": "y", "type": "Int"}],
    "1.0 for 1": [{"name": "x", "type": 1.0}, {"name": "y", "type": "Int"}],
}


@pytest.mark.parametrize("other", OTHER_VARIABLES.values(), ids=OTHER_VARIABLES.keys())
def test_other_variables_are_a_miss(cache, other):
    cache.set(STORED, SAT, DECLARED)

    assert cache.get(STORED, other) is None
    assert cache.get(STORED, DECLARED) == SAT


def test_number_and_text_and_boolean_values_are_stored_apart(cache):
    for index, value in enumerate([1, "1", True, 1.0]):
        cache.set(STORED, {"status": "SAT", "which": index}, [{"name": "x", "type": value}])

    found = [cache.get(STORED, [{"name": "x", "type": value}])["which"] for value in [1, "1", True, 1.0]]

    assert found == [0, 1, 2, 3]


@pytest.mark.parametrize(
    "variables",
    [
        [{1: "Int"}], [{None: "Int"}], [{True: "Int"}], [{("x",): "Int"}], [{"x": {2: "Int"}}],
        [{"x": float("nan")}], [{"x": {1, 2}}],
        ({"name": "x", "type": "Int"},), [("x", "Int")], [{"x": ("Int",)}],
    ],
    ids=[
        "number key", "None key", "boolean key", "tuple key", "nested number key", "NaN", "a set",
        "a tuple for the list", "a tuple in the list", "a nested tuple",
    ],
)
def test_variables_json_cannot_write_exactly_are_refused(cache, variables):
    """A key that is not text would be written as text, so ``{1: ...}`` and
    ``{"1": ...}`` would share an entry; a tuple would be written as a list;
    a NaN or a set has no JSON form."""
    with pytest.raises((TypeError, ValueError)):
        cache.set(STORED, SAT, variables)
    with pytest.raises((TypeError, ValueError)):
        cache.get(STORED, variables)


# ---------------------------------------------------------------------------
# The tenant is part of the claim
# ---------------------------------------------------------------------------

TENANTS = [None, "global", 0, "0", "", 1, "1", 42, "org-42", "a:b", "*"]


def _same_tenant(a, b):
    """42 and "42" are one tenant (#274); None is no tenant."""
    return (a is None and b is None) or (a is not None and b is not None and str(a) == str(b))


@pytest.mark.parametrize("writer", TENANTS, ids=repr)
@pytest.mark.parametrize("reader", TENANTS, ids=repr)
def test_memory_cache_serves_an_entry_only_to_its_tenant(writer, reader):
    cache = VerificationCache()
    cache.set(STORED, SAT, tenant_id=writer)

    assert cache.get(STORED, tenant_id=reader) == (SAT if _same_tenant(writer, reader) else None)


@pytest.mark.parametrize("writer", TENANTS, ids=repr)
@pytest.mark.parametrize("reader", TENANTS, ids=repr)
def test_redis_cache_serves_an_entry_only_to_its_tenant(writer, reader):
    """One Redis, two RedisCache objects: the tenant ``global``, and a tenant
    id of 0 or the empty text, used to share the keys of calls with no tenant."""
    client = FakeRedis()
    _redis_cache(client, tenant_id=writer).set(STORED, SAT)

    found = _redis_cache(client, tenant_id=reader).get(STORED)

    assert found == (SAT if _same_tenant(writer, reader) else None)


def test_cached_verify_keeps_tenants_and_texts_apart():
    calls = []

    def verify(status):
        def run():
            calls.append(status)
            return {"status": status}
        return run

    with patch("qwed_new.core.cache._verification_caches", {}):
        assert cached_verify("(GT x 5)", verify_fn=verify("SAT"), tenant_id="a")["_cached"] is False
        assert cached_verify("(GT x 5)", verify_fn=verify("SAT"), tenant_id="a")["_cached"] is True
        assert cached_verify("(GT  x 5)", verify_fn=verify("UNSAT"), tenant_id="a") == {"status": "UNSAT", "_cached": False}
        assert cached_verify("(GT x 5)", verify_fn=verify("UNSAT"), tenant_id="b") == {"status": "UNSAT", "_cached": False}

    assert calls == ["SAT", "UNSAT", "UNSAT"]


# ---------------------------------------------------------------------------
# The key, and what is kept with an entry
# ---------------------------------------------------------------------------

def _material(**fields):
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(material):
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def test_the_key_is_the_whole_sha256_of_the_exact_claim():
    memory = VerificationCache()
    redis = _redis_cache(FakeRedis(), tenant_id=7)
    text = "(GT  x " + E_ACUTE + ")"
    no_tenant = _material(dsl=text, vars=DECLARED)
    tenant_7 = _material(dsl=text, vars=DECLARED, tenant="7")

    assert E_ACUTE in no_tenant, "characters are written as they are, not escaped"
    assert memory._generate_key(text, DECLARED) == _sha256(no_tenant)
    assert memory._generate_key(text, DECLARED, tenant_id=7) == _sha256(tenant_7)
    assert redis._generate_key(text, DECLARED) == "qwed:verify:7:" + _sha256(tenant_7)


def test_memory_entry_whose_stored_claim_is_another_claim_is_a_miss():
    cache = VerificationCache()
    cache.set(STORED, SAT)
    [entry] = cache._cache.values()
    entry.claim = entry.claim.replace("GT", "LT")

    assert cache.get(STORED) is None
    assert cache.stats["misses"] == 1
    assert cache.stats["hits"] == 0


def test_redis_stores_a_digest_of_the_claim_not_its_text():
    client = FakeRedis()
    cache = _redis_cache(client, tenant_id=7)
    cache.set(STORED, SAT, DECLARED)

    [(key, stored)] = client.data.items()
    material = _claim_material(STORED, DECLARED, 7)

    assert json.loads(stored) == {
        "claim_sha512": hashlib.sha512(material.encode("utf-8")).hexdigest(),
        "result": SAT,
    }
    assert _claim_check(material) == hashlib.sha512(material.encode("utf-8")).hexdigest()
    for text in (STORED, "GT x 5", "name", "Int"):
        assert text not in stored
        assert text not in key


_ABSENT = object()


def _value(cache, text=STORED, **changes):
    """What ``cache`` stores for ``text``, with fields changed or (_ABSENT) removed."""
    envelope = {"claim_sha512": _claim_check(cache._claim(text)), "result": SAT}
    envelope.update(changes)
    return json.dumps({name: value for name, value in envelope.items() if value is not _ABSENT})


REDIS_VALUES = {
    "the result alone": lambda cache: json.dumps(SAT),  # what an earlier release stored
    "another claim's digest": lambda cache: _value(cache, text=STORED + " "),
    "the SHA-256, not the SHA-512": lambda cache: _value(
        cache, claim_sha512=cache._generate_key(STORED).rsplit(":", 1)[1]
    ),
    "the claim's text": lambda cache: _value(cache, claim_sha512=cache._claim(STORED)),
    "digest null": lambda cache: _value(cache, claim_sha512=None),
    "no digest": lambda cache: _value(cache, claim_sha512=_ABSENT),
    "no result": lambda cache: _value(cache, result=_ABSENT),
    "result null": lambda cache: _value(cache, result=None),
    "result a list": lambda cache: _value(cache, result=[SAT]),
    "result a text": lambda cache: _value(cache, result="SAT"),
    "a list": lambda cache: json.dumps([SAT]),
    "a text": lambda cache: json.dumps("SAT"),
    "null": lambda cache: "null",
}


@pytest.mark.parametrize("make", REDIS_VALUES.values(), ids=REDIS_VALUES.keys())
def test_redis_value_that_does_not_hold_this_claim_is_a_miss(make):
    client = FakeRedis()
    cache = _redis_cache(client)
    client.data[cache._generate_key(STORED)] = make(cache)

    assert cache.get(STORED) is None
    assert cache.stats["misses"] == 1
    assert cache.stats["hits"] == 0


def test_redis_value_with_this_claims_digest_is_served():
    client = FakeRedis()
    cache = _redis_cache(client)
    client.data[cache._generate_key(STORED)] = _value(cache)

    assert cache.get(STORED) == SAT


# ---------------------------------------------------------------------------
# Texts JSON's escapes would make equal, and claims too large to keep
# ---------------------------------------------------------------------------

def test_a_character_and_the_surrogates_that_spell_it_are_different_texts(cache):
    assert ASTRAL != ITS_SURROGATES
    cache.set("(GT x " + ASTRAL + ")", SAT)

    assert cache.get("(GT x " + ITS_SURROGATES + ")") is None
    cache.set("(GT x " + ITS_SURROGATES + ")", UNSAT)
    assert cache.get("(GT x " + ASTRAL + ")") == SAT
    assert cache.get("(GT x " + ITS_SURROGATES + ")") == UNSAT


def test_a_character_and_its_surrogates_differ_in_variables_and_tenant(cache):
    cache.set(STORED, SAT, [{"name": ASTRAL, "type": "Int"}])

    assert cache.get(STORED, [{"name": ITS_SURROGATES, "type": "Int"}]) is None
    assert cache.get(STORED, [{ITS_SURROGATES: "name", "type": "Int"}]) is None
    assert _claim_material(STORED, None, ASTRAL) != _claim_material(STORED, None, ITS_SURROGATES)
    assert VerificationCache()._generate_key(STORED, tenant_id=ASTRAL) != VerificationCache()._generate_key(
        STORED, tenant_id=ITS_SURROGATES
    )


def test_a_text_and_its_json_escape_are_different_texts(cache):
    cache.set("(GT x " + E_ACUTE + ")", SAT)

    assert cache.get("(GT x " + BACKSLASH + "u00e9)") is None
    assert cache.get("(GT x " + BACKSLASH + BACKSLASH + "u00e9)") is None
    assert cache.get("(GT x " + E_ACUTE + ")") == SAT


def test_a_claim_over_the_bound_is_not_cached(cache):
    at_bound = "x" * (_MAX_CLAIM_CHARS - len(_claim_material("", None, getattr(cache, "tenant_id", None))))
    over = at_bound + "x"

    cache.set(at_bound, SAT)
    cache.set(over, UNSAT)

    assert cache.get(at_bound) == SAT
    assert cache.get(over) is None
    assert cache.invalidate(over) is False
    assert cache.get(at_bound) == SAT


def test_variables_over_the_bound_are_not_cached(cache):
    big = [{"name": "x" * _MAX_CLAIM_CHARS, "type": "Int"}]
    cache.set(STORED, SAT, big)

    assert cache.get(STORED, big) is None
    assert cache.get(STORED) is None


def test_an_entry_stored_under_the_old_key_is_not_read():
    """An earlier release keyed "(GT x 5)" by 32 hex characters of the hash of
    its whitespace-collapsed text, and stored the result alone."""
    client = FakeRedis()
    cache = _redis_cache(client)
    old_material = json.dumps({"dsl": "(GT x 5)", "vars": None}, sort_keys=True, separators=(",", ":"))
    old_key = "qwed:verify:global:" + hashlib.sha256(old_material.encode()).hexdigest()[:32]
    client.data[old_key] = json.dumps(SAT)

    assert cache.get("(GT x 5)") is None
    assert cache.get("(GT  x 5)") is None


# ---------------------------------------------------------------------------
# The degraded fallback keeps the same rule
# ---------------------------------------------------------------------------

def test_the_degraded_fallback_matches_the_text_as_given():
    with patch("qwed_new.core.redis_config.get_redis_client", return_value=None):
        cache = RedisCache(mode=CacheBackendMode.EXPLICIT_DEGRADED, tenant_id=7)
    with patch.object(cache, "_try_get_client", return_value=None):
        cache.set(STORED, SAT, DECLARED)

        assert cache.get(STORED.replace(" ", "  ", 1), DECLARED) is None
        assert cache.get(STORED, None) is None
        found = cache.get(STORED, DECLARED)

    assert found["status"] == "SAT"
    assert found["_degraded_mode"] is True
