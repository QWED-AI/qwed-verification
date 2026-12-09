"""#578, gap 3: every engine's proof_ref in one canonical encoding.

An engine's ``proof_ref`` was SHA-256 of ``json.dumps(evidence,
sort_keys=True)``: Python's separators, ASCII escaping and float spelling,
which a checker in Go, Rust or TypeScript had to copy. The natural-language
maths path hashed ``str(evidence)``, a Python repr no other language writes.
Verification Context documents already used a strict canonical encoding
(spec v1.0 section 3.3).

Now a dict of evidence is hashed in that encoding wherever it can hold the
evidence, and the token names it (``qwed.proof_encoding``). Where it cannot
(a non-finite number, an integer no IEEE-754 double holds, a lone
surrogate), the earlier encoding is kept and the token names none: no
verdict changes. A string is still hashed as given.
"""

import hashlib
import json
import math
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core import attestation
from qwed_new.core.attestation import (
    SIGNING_KEY_ENV,
    SIGNING_KEY_FILE_ENV,
    TTL_ENV,
    VerificationResult,
    create_verification_attestation,
    get_attestation_service,
)
from qwed_new.core.attestation_formats import PROOF_ENCODING
from qwed_new.core.control_plane import ControlPlane
from qwed_new.core.diagnostics import (
    DiagnosticResult,
    compute_proof_ref,
    legacy_proof_ref,
    proof_ref_and_encoding,
)
from qwed_new.core.schema_verifier import SchemaVerifier, _evidence_proof_data
from qwed_new.core.trust import attest_and_enforce
from qwed_new.core.verification_context import _canonical_json, canonical_json, canonical_json_of_json_text


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _claims(token: str) -> dict:
    valid, claims, error = get_attestation_service().verify_attestation(token)
    assert valid, error
    return claims["qwed"]


@pytest.fixture
def fresh_service(monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


# ---------------------------------------------------------------- the encoding

def test_a_dict_is_hashed_in_the_canonical_encoding():
    evidence = {"b": 1.0, "a": "\u00e9", "c": [1e-7, None, True], "d": {"y": 2, "x": "\U0001f600"}}

    ref, encoding = proof_ref_and_encoding(evidence)

    assert ref == _sha('{"a":"\u00e9","b":1,"c":[1e-7,null,true],"d":{"x":"\U0001f600","y":2}}')
    assert encoding == PROOF_ENCODING
    assert compute_proof_ref(evidence) == ref


def test_the_earlier_encoding_is_kept_as_the_legacy_ref():
    evidence = {"b": 1.0, "a": "\u00e9"}

    assert legacy_proof_ref(evidence) == _sha(json.dumps(evidence, sort_keys=True))
    assert legacy_proof_ref(evidence) != compute_proof_ref(evidence)


def test_a_string_is_hashed_as_given_and_names_no_encoding():
    assert proof_ref_and_encoding("{'a': 1}") == (_sha("{'a': 1}"), None)


@pytest.mark.parametrize("value", [
    float("nan"), float("inf"), float("-inf"), 2**53 + 1, 2**63 - 1, "lone \ud800 surrogate",
], ids=["nan", "inf", "-inf", "2**53+1", "2**63-1", "lone surrogate"])
def test_evidence_the_encoding_cannot_hold_keeps_the_earlier_ref(value):
    evidence = {"value": value}

    ref, encoding = proof_ref_and_encoding(evidence)

    assert (ref, encoding) == (legacy_proof_ref(evidence), None)


@pytest.mark.parametrize("value", [2**53, -(2**53), 1e300, -0.0, "\u0430", "\u200b"],
                         ids=["2**53", "-2**53", "1e300", "-0.0", "cyrillic a", "zero-width space"])
def test_values_at_its_bounds_are_held(value):
    evidence = {"value": value}

    assert proof_ref_and_encoding(evidence) == (_sha(canonical_json(evidence)), PROOF_ENCODING)


@pytest.mark.parametrize("evidence", [{"value": {1, 2}}, {"value": object()}, {1: "non-string key? json coerces"}],
                         ids=["set", "object", "int key"])
def test_what_neither_encoding_holds_is_still_refused_or_kept_as_before(evidence):
    # A set or an object: refused, as before (fail closed). An int key:
    # json.dumps writes it as a string, so the earlier encoding holds it.
    if 1 in evidence:
        assert proof_ref_and_encoding(evidence) == (legacy_proof_ref(evidence), None)
        return
    with pytest.raises(ValueError):
        compute_proof_ref(evidence)


def test_key_order_is_by_utf16_code_units_not_code_points():
    # U+FFFF sorts after U+1F600 by code point, before it by UTF-16 units.
    evidence = {"\uffff": 1, "\U0001f600": 2}

    assert compute_proof_ref(evidence) == _sha('{"\U0001f600":2,"\uffff":1}')


# ---------------------------------------------------------------- results carry it

def test_a_verified_result_records_its_encoding_and_its_earlier_ref():
    evidence = {"expression": "2+2", "value": 4.0}

    result = DiagnosticResult.verified("ok", {}, evidence)

    assert result.proof_ref == _sha('{"expression":"2+2","value":4}')
    assert result.proof_encoding == PROOF_ENCODING
    assert result.legacy_proof_ref == legacy_proof_ref(evidence)
    # Neither is part of the result's own record.
    assert "proof_encoding" not in result.to_dict()
    assert "legacy_proof_ref" not in result.to_dict()


def test_proof_data_names_no_encoding():
    result = DiagnosticResult.verified("ok", {}, {"ignored": 1}, proof_data="as given")

    assert (result.proof_ref, result.proof_encoding, result.legacy_proof_ref) == (_sha("as given"), None, _sha("as given"))


def test_copies_keep_both(fresh_service):
    result = DiagnosticResult.verified("ok", {}, {"a": 1.5})

    for copy in (result.with_attestation("t.t.t"), result.with_audit_record("{}")):
        assert (copy.proof_encoding, copy.legacy_proof_ref) == (result.proof_encoding, result.legacy_proof_ref)


# ---------------------------------------------------------------- the token names it

def test_the_token_names_the_encoding_and_binds_the_proof_ref(fresh_service):
    result = DiagnosticResult.verified("ok", {"is_valid": True}, {"a": 1.5})

    signed = attest_and_enforce(result, engine="math", query="q")

    claims = _claims(signed.attestation)
    assert claims["proof_hash"] == result.proof_ref
    assert claims["proof_encoding"] == PROOF_ENCODING


def test_a_result_in_the_earlier_encoding_gets_a_token_that_names_none(fresh_service):
    result = DiagnosticResult.verified("ok", {"is_valid": True}, {"a": float("inf")})

    signed = attest_and_enforce(result, engine="math", query="q")

    claims = _claims(signed.attestation)
    assert claims["proof_hash"] == result.proof_ref == legacy_proof_ref({"a": float("inf")})
    assert "proof_encoding" not in claims


@pytest.mark.parametrize("value", [
    "Canonical-json-1", "CANONICAL-JSON-1", " canonical-json-1", "canonical-json-1 ", "canonical-json-1\n",
    "canonical_json_1", "canonical-json-2", "canonicaljson1", "\u0441anonical-json-1", "canonical-json-1\u200b",
    "",
], ids=["capital", "upper", "leading space", "trailing space", "newline", "underscores", "another version",
        "glued", "cyrillic c", "zero-width", "empty"])
def test_no_other_encoding_can_be_signed(fresh_service, value):
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query="q", proof_hash=_sha("x"), proof_encoding=value,
    )

    assert (issued.is_issued, issued.error_code) == (False, "INVALID_PROOF_ENCODING")
    service = get_attestation_service()
    result = VerificationResult(status="VERIFIED", verified=True, engine="math", confidence=1.0)
    proof_hash = _sha("x")
    with pytest.raises(ValueError):
        service.create_attestation(result, "q", proof_hash=proof_hash, proof_encoding=value, store=False)


def test_an_encoding_cannot_be_named_for_a_hash_of_proof_data(fresh_service):
    issued = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query="q", proof_data="x", proof_encoding=PROOF_ENCODING,
    )

    assert (issued.is_issued, issued.error_code) == (False, "INVALID_PROOF_ENCODING")


# ---------------------------------------------------------------- the engines

def test_natural_language_maths_hashes_the_evidence_not_its_repr(fresh_service):
    verification_result = {
        "status": "VERIFIED", "is_correct": True, "calculated_value": 4.0, "claimed_value": 4.0,
        "diff": 0.0, "precision_mode": "symbolic",
    }
    plane = ControlPlane.__new__(ControlPlane)

    with patch("qwed_new.core.control_plane.create_verification_attestation",
               wraps=create_verification_attestation) as attest:
        signed = plane._enforce_math_verdict("2+2", verification_result, {})

    evidence = {
        "expression": "2+2", "calculated_value": 4.0, "claimed_value": 4.0, "diff": 0.0,
        "precision_mode": "symbolic", "status": "VERIFIED",
    }
    assert signed.proof_ref == _sha(canonical_json(evidence))
    assert signed.proof_ref != _sha(str(evidence))
    (call,) = attest.call_args_list
    assert "proof_data" not in call.kwargs
    assert (call.kwargs["proof_hash"], call.kwargs["proof_encoding"]) == (signed.proof_ref, PROOF_ENCODING)


def test_schema_evidence_is_hashed_canonically():
    result = SchemaVerifier().verify({"price": 9.5, "name": "\u00e9"}, {"type": "object"})

    assert result.proof_encoding == PROOF_ENCODING
    assert result.proof_ref == compute_proof_ref(json.loads(_evidence_proof_data(_schema_evidence(result))))


def _schema_evidence(result):
    # Rebuilt from what the verifier returns, as a checker would.
    fields = result.developer_fields
    return {
        "schema": {"type": "object"},
        "instance": {"price": 9.5, "name": "\u00e9"},
        "verdict": "VALID" if fields["is_valid"] else "INVALID",
        "issues": fields["issues"],
        "paths_checked": fields["summary"]["paths_checked"],
        "constraints_checked": fields["summary"]["constraints_checked"],
    }


def test_schema_evidence_with_a_large_integer_keeps_its_earlier_ref():
    # An id no double holds: the canonical encoding refuses it, so the
    # proof_ref is the one releases before #578 gave, and still VERIFIED.
    data = {"id": 2**63 - 1}
    result = SchemaVerifier().verify(data, {"type": "object"})

    assert result.status.value == "VERIFIED"
    assert result.proof_encoding is None
    evidence = {**_schema_evidence(result), "instance": data}
    assert result.proof_ref == _sha(_evidence_proof_data(evidence))


def test_schema_sets_are_still_sorted_lists():
    with_set = SchemaVerifier().verify({"tags": {"b", "a"}}, {"type": "object"})
    with_list = SchemaVerifier().verify({"tags": ["a", "b"]}, {"type": "object"})

    assert with_set.proof_ref == with_list.proof_ref
    assert with_set.proof_encoding == PROOF_ENCODING


# ---------------------------------------------------------------- the fast path

_FLOAT_BOUNDS = [
    1e-4, math.nextafter(1e-4, 0), 1e16, math.nextafter(1e16, 0), 9999999999999998.0, 2.0**53 + 2,
    0.1 + 0.2, 123.456, -123.456, 5e-324, 1.7976931348623157e308, 1e-6, 1e-7, 1e20, 1e21,
]


def _same(value):
    """canonical_json and the reference encoder agree: the same text, or
    both refuse. So does the JSON-text path, for what json.dumps writes."""
    try:
        expected = _canonical_json(value)
    except ValueError:
        with pytest.raises(ValueError):
            canonical_json(value)
    else:
        assert canonical_json(value) == expected
    _same_from_text(value)


def _same_from_text(value):
    try:
        text = json.dumps(value, sort_keys=True)
    except (TypeError, ValueError):
        return
    try:
        expected = _canonical_json(json.loads(text))
    except ValueError:
        with pytest.raises(ValueError):
            canonical_json_of_json_text(text)
        return
    assert canonical_json_of_json_text(text) == expected


@pytest.mark.parametrize("value", [
    1000.0, -0.0, 0.5, 1e-7, 1e21, 1e16, 2.0**53, 2.0**53 + 2, float(2**60), float("nan"), float("inf"),
    2**53, 2**53 + 1, -(2**53), 2**60, 2**70, True, False, None, "", "\u00e9", "\U0001f600", "\ud800", "a\udfff",
    {"\uffff": 1, "\U0001f600": 2}, {"\ue000": 1, "\U00010000": 2}, {1: "x"}, {None: 1}, {True: 1},
    (1, 2.5), [1.0, [2.0, {"a": 3.0}]], {"a": {1, 2}}, {"s": "\x00\x1f\"\\/"},
    *_FLOAT_BOUNDS, {"price": 9.99, "items": [0.5, 1e-5, 2.5e15]},
], ids=repr)
def test_the_fast_path_writes_what_the_reference_encoder_writes(value):
    _same(value)


def test_subclasses_go_through_the_reference_encoder():
    import enum

    class Text(str):
        def __str__(self):
            return "changed"

    class Number(enum.IntEnum):
        ONE = 1

    _same({"a": Text("kept")})
    _same({"a": Number.ONE})


_SCALARS = (
    st.none() | st.booleans()
    | st.integers(min_value=-(2**64), max_value=2**64)
    | st.sampled_from([2**53, 2**53 + 1, -(2**53), -(2**53) - 1])
    | st.floats(allow_nan=True, allow_infinity=True)
    | st.integers(min_value=-(2**54), max_value=2**54).map(float)
    | st.sampled_from(_FLOAT_BOUNDS)
    | st.floats(min_value=1e-5, max_value=1e17)
    | st.text(alphabet=st.characters(codec=None, min_codepoint=0, max_codepoint=0x10FFFF), max_size=6)
)
_KEYS = st.text(alphabet=st.characters(min_codepoint=0, max_codepoint=0x10FFFF), max_size=4) | st.sampled_from(
    ["\uffff", "\U0001f600", "\ue000", "\U00010000", "\ud800", "a", "A", "\u0430"]
)
_VALUES = st.recursive(
    _SCALARS,
    lambda inner: st.lists(inner, max_size=4) | st.lists(inner, max_size=4).map(tuple)
    | st.dictionaries(_KEYS, inner, max_size=4),
    max_leaves=20,
)


@settings(max_examples=600, deadline=None)
@given(_VALUES)
def test_property_the_fast_path_never_writes_another_text(value):
    _same(value)
