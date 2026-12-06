"""The verification cache answers only for the exact claim it stored (GHSA-44m4-j26j-rg3w).

The cache key was the hash of the query after ``lower()`` and after every run
of whitespace was collapsed to one space. Python is case-sensitive and a
newline ends a comment, so a harmless snippet and an unsafe one could share a
key: with the harmless one verified first, ``QWEDLocal.verify_code`` answered
the unsafe one from the cache as verified, SAFE and ADMIT, with the harmless
one's ``proof_ref``. Now the key is the hash of the claim's exact text, the
stored claim is compared on a hit, and entries stored under the old key are
never read.
"""

import hashlib
import json
import sqlite3
import time
import unicodedata
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

import qwed_sdk.cache as cache_module
from qwed_sdk import QWEDLocal

NL, TAB, CR, FF, VT = "\n", "\t", "\r", "\x0c", "\x0b"
NBSP, EM_SPACE, LINE_SEP, ZWSP = "\u00a0", "\u2003", "\u2028", "\u200b"

# (how the two differ, a snippet CodeVerifier admits, one it blocks). Under the
# old key each pair was one cache entry.
PAIRS = [
    ("newline for a space", "x = 1 # c open('f','w')", f"x = 1 # c{NL}open('f','w')"),
    ("case and a newline", "x = 1 # c EVAL('1')", f"x = 1 # c{NL}eval('1')"),
    ("tab for the newline", f"x = 2 # c{TAB}import subprocess", f"x = 2 # c{NL}import subprocess"),
    ("CRLF for a space", "x = 3 # c import socket", f"x = 3 # c{CR}{NL}import socket"),
    ("form feed for the newline", f"x = 4 # c{FF}import pickle", f"x = 4 # c{NL}import pickle"),
    ("U+00A0 for the newline", f"x = 5 # c{NBSP}import ctypes", f"x = 5 # c{NL}import ctypes"),
    ("upper-case comment", "x = 6 # C IMPORT SUBPROCESS", f"x = 6 # c{NL}import subprocess"),
    ("several spaces for the newline", "x = 7 # c    import socket", f"x = 7 # c{NL}import socket"),
    ("trailing newline after the call", "x = 8 # c eval('1')", f"x = 8 # c{NL}eval('1'){NL}"),
]
PAIR_IDS = [pair[0] for pair in PAIRS]
PAIR_CODE = [pair[1:] for pair in PAIRS]


def _ctx(**overrides):
    fields = {"provider": "openai", "model": "gpt-4o", "policy_version": "v1"}
    fields.update(overrides)
    return cache_module.CacheContext(**fields)


@pytest.fixture
def cache(tmp_path):
    return cache_module.VerificationCache(cache_dir=str(tmp_path))


@pytest.fixture
def local(monkeypatch, tmp_path):
    """A QWEDLocal with the cache on, as by default, in a directory of its own."""
    monkeypatch.setenv("QWED_QUIET", "1")
    client = QWEDLocal(base_url="http://localhost:11434/v1", model="llama3", cache=False)
    client._cache = cache_module.VerificationCache(cache_dir=str(tmp_path))
    client._cache_context_class = cache_module.CacheContext
    return client


# ---------------------------------------------------------------------------
# QWEDLocal.verify_code: the advisory's pairs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("benign, unsafe", PAIR_CODE, ids=PAIR_IDS)
def test_unsafe_code_is_not_answered_from_a_harmless_snippets_entry(local, benign, unsafe):
    first = local.verify_code(benign)
    second = local.verify_code(unsafe)

    assert (first.verified, first.value) == (True, "SAFE")
    assert (second.verified, second.value) == (False, "UNSAFE")
    assert second.evidence["admission"] == "BLOCKED"
    assert second.evidence["proof_ref"] != first.evidence["proof_ref"]


@pytest.mark.parametrize("benign, unsafe", PAIR_CODE, ids=PAIR_IDS)
def test_the_order_of_the_two_snippets_does_not_matter(local, benign, unsafe):
    blocked = local.verify_code(unsafe)
    admitted = local.verify_code(benign)

    assert (blocked.verified, blocked.value) == (False, "UNSAFE")
    assert (admitted.verified, admitted.value) == (True, "SAFE")


def test_the_same_code_is_still_answered_from_the_cache(local, monkeypatch):
    from qwed_new.core import code_verifier

    code = "def add(a, b):\n    return a + b\n"
    first = local.verify_code(code)

    def not_called(self, code, language="python"):
        raise AssertionError("the second call must come from the cache")

    monkeypatch.setattr(code_verifier.CodeVerifier, "verify_code", not_called)
    second = local.verify_code(code)

    assert first.verified is second.verified is True
    assert second.evidence["proof_ref"] == first.evidence["proof_ref"]
    assert local._cache.stats.hits == 1


# ---------------------------------------------------------------------------
# QWEDLocal.verify_math and verify_logic share the cache and the key
# ---------------------------------------------------------------------------

def _scripted(client, replies):
    """Answer the model's calls from ``replies``, and keep the prompts."""
    prompts = []
    pending = iter(replies)

    def call(prompt):
        prompts.append(prompt)
        return next(pending)

    client._call_llm = call
    return prompts


@pytest.mark.parametrize(
    "first_query, second_query",
    [
        ("What is M + m if M is 2 and m is 3?", "what is m + m if m is 2 and m is 3?"),
        ("2 + 3", "2 +\n3"),
        ("2 + 3", " 2 + 3"),
    ],
    ids=["case", "newline", "leading space"],
)
def test_a_maths_query_that_differs_is_not_answered_from_the_cache(local, first_query, second_query):
    prompts = _scripted(local, ["5", "sympy.Integer(2) + 3", "6", "sympy.Integer(3) + 3"])

    first = local.verify_math(first_query)
    second = local.verify_math(second_query)

    assert len(prompts) == 4, "the second query must reach the model, not the first one's entry"
    assert (first.value, second.value) == ("5", "6")


def test_the_same_maths_query_is_still_answered_from_the_cache(local):
    prompts = _scripted(local, ["5", "sympy.Integer(2) + 3"])

    first = local.verify_math("2 + 3")
    second = local.verify_math("2 + 3")

    assert len(prompts) == 2
    assert first.value == second.value == "5"


def test_a_logic_query_that_differs_is_not_answered_from_the_cache(local):
    prompts = _scripted(local, ["TRUE", "Or(Bool('p'), Not(Bool('p')))", "TRUE", "Bool('q')"])

    first = local.verify_logic("Is P or not P true?")
    second = local.verify_logic(f"is p or{NL}not p true?")

    assert len(prompts) == 4, "the second query must reach the model, not the first one's entry"
    assert first.evidence["z3_expr"] != second.evidence["z3_expr"]


# ---------------------------------------------------------------------------
# VerificationCache: a hit needs the exact claim
# ---------------------------------------------------------------------------

STORED = "Verify x = 1 # c\u00e9"
VARIANTS = {
    "lower case": STORED.lower(),
    "upper case": STORED.upper(),
    "swapped case": STORED.swapcase(),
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
    "no space": STORED.replace(" ", "", 1),
    "words glued": STORED.replace(" ", ""),
    "underscore": STORED.replace(" ", "_", 1),
    "Cyrillic look-alike": STORED.replace("c", "\u0441"),
    "Greek look-alike": STORED.replace("V", "\u0392"),
    "fullwidth digit": STORED.replace("1", "\uff11"),
    "decomposed accent": unicodedata.normalize("NFD", STORED),
    "NUL appended": STORED + "\x00",
    "one character short": STORED[:-1],
    "one character more": STORED + "x",
    "empty": "",
}


@pytest.mark.parametrize("variant", VARIANTS.values(), ids=VARIANTS.keys())
def test_a_claim_that_differs_is_a_miss(cache, variant):
    assert variant != STORED
    cache.set(STORED, {"verified": True, "value": "SAFE"}, _ctx())

    assert cache.get(variant, _ctx()) is None
    assert cache.get(STORED, _ctx()) == {"verified": True, "value": "SAFE"}


@pytest.mark.parametrize("variant", VARIANTS.values(), ids=VARIANTS.keys())
def test_two_claims_that_differ_are_stored_apart(cache, variant):
    cache.set(STORED, {"value": "first"}, _ctx())
    cache.set(variant, {"value": "second"}, _ctx())

    assert cache.get(STORED, _ctx()) == {"value": "first"}
    assert cache.get(variant, _ctx()) == {"value": "second"}
    assert cache.stats.total_entries == 2


def test_the_empty_claim_and_a_blank_one_are_different_claims(cache):
    cache.set("", {"value": "empty"}, _ctx())

    assert cache.get(" ", _ctx()) is None
    assert cache.get(NL, _ctx()) is None
    assert cache.get("", _ctx()) == {"value": "empty"}


def test_a_long_claim_is_matched_to_its_last_character(cache):
    long = "x = 1\n" * 50_000
    cache.set(long, {"value": "long"}, _ctx())

    assert cache.get(long, _ctx()) == {"value": "long"}
    assert cache.get(long[:-1], _ctx()) is None
    assert cache.get(long + "x", _ctx()) is None
    assert cache.get(long[:-1] + " ", _ctx()) is None
    assert cache.get(long.upper(), _ctx()) is None


def test_storing_a_claim_again_replaces_its_result(cache):
    cache.set(STORED, {"value": "first"}, _ctx())
    cache.set(STORED, {"value": "second"}, _ctx())

    assert cache.get(STORED, _ctx()) == {"value": "second"}
    assert cache.stats.total_entries == 1


_CHANGES = st.sampled_from([
    str.lower, str.upper, str.swapcase, str.strip, str.title, str.casefold,
    lambda s: " ".join(s.split()),
    lambda s: " ".join(s.lower().strip().split()),  # the old key's own change
    lambda s: s.replace(" ", NL),
    lambda s: s.replace(NL, " "),
    lambda s: s.replace(" ", TAB),
    lambda s: s.replace(" ", NBSP),
    lambda s: s.replace(NL, CR + NL),
    lambda s: s.replace(" ", "  "),
    lambda s: s.replace(" ", ""),
    lambda s: s + NL,
    lambda s: " " + s,
    lambda s: s + ZWSP,
    lambda s: unicodedata.normalize("NFKC", s),
    lambda s: unicodedata.normalize("NFD", s),
])
_CLAIMS = st.text(
    alphabet=st.one_of(
        st.sampled_from(
            list(" \t\n\r\x0b\x0c") + [NBSP, EM_SPACE, LINE_SEP, ZWSP, "\u00e9", "\uff11", "\u0441", "c", "C", "#", "'"]
        ),
        st.characters(codec="utf-8"),
    ),
    max_size=40,
)
# One cache for a property's examples: each example clears it first.
_PROPERTY = settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])


@_PROPERTY
@given(claim=_CLAIMS, change=_CHANGES)
def test_property_a_changed_claim_never_hits_the_original_entry(cache, claim, change):
    cache.clear()
    changed = change(claim)
    cache.set(claim, {"value": "original"}, _ctx())

    assert cache.get(changed, _ctx()) == ({"value": "original"} if changed == claim else None)


@_PROPERTY
@given(first=_CLAIMS, second=_CLAIMS)
def test_property_two_claims_share_an_entry_only_if_they_are_equal(cache, first, second):
    cache.clear()
    cache.set(first, {"value": "first"}, _ctx())
    cache.set(second, {"value": "second"}, _ctx())

    assert cache.get(second, _ctx()) == {"value": "second"}
    assert cache.get(first, _ctx()) == {"value": "second" if first == second else "first"}


# ---------------------------------------------------------------------------
# Claims that cannot be stored, stored claims that do not match, old entries
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("claim", ["x = '\ud800'", "\udfff", None, 7, b"x = 1", ["x = 1"]], ids=ascii)
def test_a_claim_that_is_not_utf8_text_is_never_cached(cache, claim):
    cache.set(claim, {"verified": True}, _ctx())

    assert cache.get(claim, _ctx()) is None
    assert cache.stats.total_entries == 0
    assert cache.stats.misses == 1


def test_code_with_a_lone_surrogate_is_verified_each_time_and_not_cached(local):
    code = "x = 1 # \ud800"

    first = local.verify_code(code)
    second = local.verify_code(code)

    assert first.value == second.value
    assert local._cache.stats.total_entries == 0


def _rows(cache):
    with sqlite3.connect(str(cache.db_path)) as conn:
        return conn.execute("SELECT key, claim FROM cache_v3").fetchall()


def test_the_claim_is_stored_as_given(cache):
    claim = "  Verify\tX = 1 # C\r\n\x00"
    cache.set(claim, {"verified": True}, _ctx())

    [(key, stored)] = _rows(cache)

    assert bytes(stored) == claim.encode("utf-8")
    assert key == hashlib.sha256(claim.encode("utf-8")).hexdigest()


def test_an_entry_whose_stored_claim_is_another_claim_is_a_miss(cache):
    """A row filed under one claim's key but holding another claim (a changed
    database, or two claims with one hash) is not served."""
    cache.set(STORED, {"verified": True, "value": "SAFE"}, _ctx())
    with sqlite3.connect(str(cache.db_path)) as conn:
        conn.execute("UPDATE cache_v3 SET claim = ?", (b"import os",))
        conn.commit()

    assert cache.get(STORED, _ctx()) is None
    assert cache.stats.misses == 1
    assert cache.stats.hits == 0


def _write_old_database(db_path: Path, ctx, old_text: str) -> None:
    """A database as a release before the fix wrote it: one SAFE row."""
    context_json = json.dumps(ctx.canonical_dict(), sort_keys=True, separators=(",", ":"))
    now = int(time.time())
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "CREATE TABLE cache_v2 (key TEXT NOT NULL, context_fingerprint TEXT NOT NULL, "
            "query TEXT NOT NULL, context_json TEXT NOT NULL, result TEXT NOT NULL, "
            "created_at INTEGER NOT NULL, accessed_at INTEGER NOT NULL, "
            "access_count INTEGER DEFAULT 1, PRIMARY KEY (key, context_fingerprint))"
        )
        conn.execute(
            "INSERT INTO cache_v2 VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
            (
                hashlib.sha256(old_text.encode()).hexdigest(),
                hashlib.sha256(context_json.encode()).hexdigest(),
                old_text,
                context_json,
                '{"verified": true, "value": "SAFE"}',
                now,
                now,
            ),
        )
        conn.commit()


def test_an_entry_stored_under_the_old_key_is_never_read(tmp_path):
    ctx = _ctx()
    # Already lower case with single spaces, so its old key is also the hash
    # of its exact text: only leaving the old table unread keeps it out.
    old_text = "code:x = 1 # c open('f','w')"
    db_path = Path(tmp_path) / "verifications.db"
    _write_old_database(db_path, ctx, old_text)

    cache = cache_module.VerificationCache(cache_dir=str(tmp_path))

    assert cache.get(old_text, ctx) is None
    assert cache.get("code:x = 1 # c\nopen('f','w')", ctx) is None
    assert cache.stats.total_entries == 0
    with sqlite3.connect(str(db_path)) as conn:
        [(left,)] = conn.execute("SELECT COUNT(*) FROM cache_v2").fetchall()
    assert left == 0, "old entries are deleted, not kept beside the new table"


def test_a_database_with_no_old_table_opens(tmp_path):
    cache = cache_module.VerificationCache(cache_dir=str(tmp_path))
    again = cache_module.VerificationCache(cache_dir=str(tmp_path))
    cache.set(STORED, {"value": "kept"}, _ctx())

    assert again.get(STORED, _ctx()) == {"value": "kept"}


def test_qwed_local_does_not_serve_an_entry_an_older_release_stored(monkeypatch, tmp_path):
    from qwed_sdk import qwed_local

    monkeypatch.setenv("QWED_QUIET", "1")
    ctx = cache_module.CacheContext(
        provider="local", model="code_verifier", policy_version=qwed_local.CODE_CACHE_POLICY_VERSION,
    )
    _write_old_database(Path(tmp_path) / "verifications.db", ctx, "code:x = 1 # c open('f','w')")
    client = QWEDLocal(base_url="http://localhost:11434/v1", model="llama3", cache=False)
    client._cache = cache_module.VerificationCache(cache_dir=str(tmp_path))
    client._cache_context_class = cache_module.CacheContext

    result = client.verify_code("x = 1 # c\nopen('f','w')")

    assert (result.verified, result.value) == (False, "UNSAFE")
