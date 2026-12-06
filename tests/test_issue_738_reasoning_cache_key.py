"""The reasoning verifier's cache answers only for the inputs it stored (#738).

Its key was a hash of the query, the formula, the provider names and the
cross-validation setting joined with ``||`` (the names with ``,``), cut to 64
bits. A query or formula that contains ``||``, or a provider name with a
comma, gave the same text as other inputs, so one validation was served for
another. The key is now a tuple of the values themselves.
"""

import unicodedata
from types import SimpleNamespace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.reasoning_verifier import _MAX_CACHED_INPUT_CHARS, ReasoningVerifier

NL, TAB, NBSP, ZWSP = "\n", "\t", chr(0xA0), chr(0x200B)
E_ACUTE = chr(0xE9)
# One character outside the Basic Multilingual Plane, and the two surrogates
# that spell it in UTF-16: different Python strings.
ASTRAL, ITS_SURROGATES = chr(0x1F600), chr(0xD83D) + chr(0xDE00)


def _verifier(providers=("openai",)):
    return ReasoningVerifier(providers=list(providers), enable_cache=True)


def _copy(text):
    """An equal text that is another object, as a second caller would pass."""
    return "".join(list(text))


def _key(verifier, query, formula, cross=True, reasoning=None):
    return verifier._get_cache_key(query, formula, enable_cross_validation=cross, reasoning=reasoning)


# (what differs, one input, another input). Each pair gave one key before.
SAME_TEXT_BEFORE = [
    ("|| moved from the query to the formula", ("a||b", "c"), ("a", "b||c")),
    ("|| at the end of the query", ("a||", "b"), ("a", "||b")),
    ("an empty formula", ("a||b", ""), ("a", "b||")),
    ("the provider list imitated in the formula", ("q", "f||openai||cross_validation=on"), ("q||f", "openai||cross_validation=on")),
]


@pytest.mark.parametrize("first, second", [pair[1:] for pair in SAME_TEXT_BEFORE], ids=[pair[0] for pair in SAME_TEXT_BEFORE])
def test_inputs_that_joined_to_the_same_text_have_different_keys(first, second):
    verifier = _verifier()

    assert first != second
    assert _key(verifier, *first) != _key(verifier, *second)


def test_a_provider_name_with_a_comma_is_not_two_providers():
    assert _key(_verifier(["openai,anthropic"]), "q", "f") != _key(_verifier(["openai", "anthropic"]), "q", "f")
    assert _key(_verifier(["a", "b"]), "q", "f") != _key(_verifier(["b", "a"]), "q", "f")
    assert _key(_verifier(["a"]), "q", "f") != _key(_verifier([]), "q", "f")


def test_the_cross_validation_setting_is_part_of_the_key():
    verifier = _verifier()

    assert _key(verifier, "q", "f", cross=True) != _key(verifier, "q", "f", cross=False)
    assert _key(verifier, "q||cross_validation=on", "f", cross=False) != _key(verifier, "q", "f", cross=True)


QUERY, FORMULA = "What is 15% of 200?", "0.15 * 200"
VARIANTS = {
    "lower case": (QUERY.lower(), FORMULA),
    "upper case": (QUERY.upper(), FORMULA),
    "trailing space": (QUERY + " ", FORMULA),
    "leading space in the formula": (QUERY, " " + FORMULA),
    "newline for a space": (QUERY.replace(" ", NL, 1), FORMULA),
    "tab for a space": (QUERY.replace(" ", TAB, 1), FORMULA),
    "U+00A0 for a space": (QUERY.replace(" ", NBSP, 1), FORMULA),
    "zero-width space": (QUERY + ZWSP, FORMULA),
    "no spaces in the formula": (QUERY, FORMULA.replace(" ", "")),
    "fullwidth digit": (QUERY, FORMULA.replace("2", chr(0xFF12))),
    "Cyrillic look-alike": (QUERY.replace("o", chr(0x43E)), FORMULA),
    "one character short": (QUERY[:-1], FORMULA),
    "one character more": (QUERY, FORMULA + "0"),
    "empty query": ("", FORMULA),
    "empty formula": (QUERY, ""),
    "query and formula swapped": (FORMULA, QUERY),
    "a number for the formula's text": (QUERY, 30.0),
    "None for the formula": (QUERY, None),
}


@pytest.mark.parametrize("variant", VARIANTS.values(), ids=VARIANTS.keys())
def test_inputs_that_differ_have_different_keys(variant):
    verifier = _verifier()

    assert _key(verifier, *variant) != _key(verifier, QUERY, FORMULA)
    # Equal inputs, built again, on another verifier: the same key.
    assert _key(_verifier(), _copy(QUERY), _copy(FORMULA)) == _key(verifier, QUERY, FORMULA)


def test_values_python_counts_as_equal_have_different_keys():
    verifier = _verifier()
    keys = {_key(verifier, "q", value) for value in (1, 1.0, True, "1")}

    assert len(keys) == 4


def test_a_character_and_the_surrogates_that_spell_it_have_different_keys():
    verifier = _verifier()

    assert ASTRAL != ITS_SURROGATES
    assert _key(verifier, "q " + ASTRAL, "f") != _key(verifier, "q " + ITS_SURROGATES, "f")
    assert _key(verifier, "q", E_ACUTE) != _key(verifier, "q", unicodedata.normalize("NFD", E_ACUTE))


def test_a_long_query_is_matched_to_its_last_character():
    verifier = _verifier()
    long = "what is 2 + 2? " * 4_000
    assert _MAX_CACHED_INPUT_CHARS - 10_000 < len(long) < _MAX_CACHED_INPUT_CHARS - 100

    assert _key(_verifier(), _copy(long), "2 + 2") == _key(verifier, long, "2 + 2")
    assert _key(verifier, long, "2 + 2") != _key(verifier, long[:-1], "2 + 2")
    assert _key(verifier, long, "2 + 2") != _key(verifier, long.upper(), "2 + 2")


_TEXTS = st.text(alphabet=st.one_of(st.sampled_from(list("|, =onf") + [NL, NBSP, ZWSP]), st.characters()), max_size=20)


@settings(max_examples=300, deadline=None)
@given(q1=_TEXTS, f1=_TEXTS, q2=_TEXTS, f2=_TEXTS, c1=st.booleans(), c2=st.booleans())
def test_property_two_inputs_share_a_key_only_if_they_are_equal(q1, f1, q2, f2, c1, c2):
    verifier = _verifier()

    same_key = _key(verifier, q1, f1, cross=c1) == _key(verifier, q2, f2, cross=c2)

    assert same_key == ((q1, f1, c1) == (q2, f2, c2))


@settings(max_examples=200, deadline=None)
@given(q=_TEXTS, f=_TEXTS, cut=st.integers(min_value=0, max_value=20))
def test_property_moving_text_across_the_old_separator_changes_the_key(q, f, cut):
    """The old key joined query and formula with ``||``: moving text from one
    side of it to the other kept the joined text, and so the key."""
    verifier = _verifier()
    joined = q + "||" + f
    cut = min(cut, len(joined) - 2)
    if joined[cut:cut + 2] != "||":
        return
    other_q, other_f = joined[:cut], joined[cut + 2:]

    assert (_key(verifier, other_q, other_f) == _key(verifier, q, f)) == ((other_q, other_f) == (q, f))


# ---------------------------------------------------------------------------
# Everything the validation reads is in the key
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "first, second",
    [
        ("Step 1: add", "Step 1: subtract"),
        ("Step 1: add", "step 1: add"),
        ("Step 1: add", "Step 1: add" + NL + "Step 2: divide"),
        ("Step 1: add", ""),
        ("", None),
        ("1", 1),
    ],
    ids=["other steps", "case", "one more step", "empty", "empty against none", "text against number"],
)
def test_other_reasoning_is_another_key(first, second):
    verifier = _verifier()

    assert _key(verifier, "q", "f", reasoning=first) != _key(verifier, "q", "f", reasoning=second)
    again = _copy(first) if isinstance(first, str) else first
    assert _key(_verifier(), "q", "f", reasoning=again) == _key(verifier, "q", "f", reasoning=first)


@pytest.mark.parametrize("setting", [True, 1, "yes", [0]], ids=repr)
def test_a_truthy_setting_is_cross_validation_on(setting):
    """verify_understanding runs cross-validation for any truthy value, so
    the key must not file such a call under "off"."""
    verifier = _verifier()

    assert _key(verifier, "q", "f", cross=setting) == _key(verifier, "q", "f", cross=True)
    assert _key(verifier, "q", "f", cross=setting) != _key(verifier, "q", "f", cross=False)


@pytest.mark.parametrize("setting", [False, 0, "", None, []], ids=repr)
def test_a_falsy_setting_is_cross_validation_off(setting):
    verifier = _verifier()

    assert _key(verifier, "q", "f", cross=setting) == _key(verifier, "q", "f", cross=False)


# ---------------------------------------------------------------------------
# Inputs that are not cached
# ---------------------------------------------------------------------------

class _UnhashableText(str):
    """A text that compares by value and so has no hash."""

    def __eq__(self, other):
        return str.__eq__(self, other)

    __hash__ = None


@pytest.mark.parametrize(
    "query, formula, reasoning",
    [
        (_UnhashableText("q"), "f", None),
        ("q", _UnhashableText("f"), None),
        ("q", "f", _UnhashableText("r")),
        ("q", ["f"], None),
        ("q", "f", {"step": 1}),
    ],
    ids=["query", "formula", "reasoning", "a list for the formula", "a dict for the reasoning"],
)
def test_inputs_that_cannot_be_a_key_are_not_cached(query, formula, reasoning):
    assert _key(_verifier(), query, formula, reasoning=reasoning) is None


def test_inputs_over_the_bound_are_not_cached():
    verifier = _verifier()
    at_bound = "x" * (_MAX_CACHED_INPUT_CHARS - 2)

    assert _key(verifier, at_bound, "f", reasoning="r") is not None
    assert _key(verifier, at_bound + "x", "f", reasoning="r") is None
    assert _key(verifier, "q", at_bound + "x", reasoning="r") is None
    assert _key(verifier, "q", "f", reasoning=at_bound + "x") is None


def test_a_validation_that_is_not_cached_still_runs():
    verifier = _verifier()
    task = SimpleNamespace(expression="x" * (_MAX_CACHED_INPUT_CHARS + 1), reasoning="", confidence=1.0)

    first = verifier.verify_understanding("q", task, enable_cross_validation=False)
    second = verifier.verify_understanding("q", task, enable_cross_validation=False)

    assert len(verifier._cache) == 0
    assert first.status is second.status
    assert second.developer_fields.get("cached") is not True


# ---------------------------------------------------------------------------
# Through verify_understanding: the cached validation is the right one
# ---------------------------------------------------------------------------

def _task(expression, reasoning=""):
    return SimpleNamespace(expression=expression, reasoning=reasoning, confidence=1.0)


def test_a_validation_is_not_served_for_other_reasoning():
    verifier = _verifier()
    verifier.verify_understanding("q", _task("f", "Step 1: add"), enable_cross_validation=False)
    again = verifier.verify_understanding("q", _task("f", "Step 1: add"), enable_cross_validation=False)
    other = verifier.verify_understanding("q", _task("f", "Step 1: subtract"), enable_cross_validation=False)

    assert len(verifier._cache) == 2
    assert again.developer_fields.get("cached") is True
    assert other.developer_fields.get("cached") is not True


def test_a_validation_is_not_served_for_inputs_that_joined_to_the_same_text():
    verifier = _verifier()
    first = verifier.verify_understanding("a||b", _task("c"), enable_cross_validation=False)
    again = verifier.verify_understanding("a||b", _task("c"), enable_cross_validation=False)
    other = verifier.verify_understanding("a", _task("b||c"), enable_cross_validation=False)

    assert len(verifier._cache) == 2, "the second pair of inputs has an entry of its own"
    assert again.status is first.status
    assert again.developer_fields.get("cached") is True, "the same inputs are answered from the cache"
    assert other.developer_fields.get("cached") is not True, "other inputs are validated, not served the first entry"
