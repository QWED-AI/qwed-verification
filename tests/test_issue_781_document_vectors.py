"""#781: shared vectors for resolving a Verification Context document.

sdk-fixtures/documents/verification-context.json holds documents as JSON
text with, for each, the canonical text its ``proof_ref`` is the SHA-256 of
(spec v1.0 section 3.3) and the canonical text its ``document_hash`` is the
SHA-256 of (v1.1 section 3), or the reason either is refused. The canonical
texts are written by hand from the spec, not produced by an encoder. The
TypeScript, Go and Rust SDKs' tests are to read the same file, so that a
document resolves the same way in every implementation.

This is the server's reading of them.
"""

import hashlib
import json
from pathlib import Path

import pytest

from qwed_new.core.diagnostics import PROOF_ENCODING
from qwed_new.core.verification_context import (
    VerificationContextValidationError,
    canonical_json_of_json_text,
    compute_document_hash,
    compute_document_proof_ref,
    is_valid_document,
    resolve_document_proof_ref,
)

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[1] / "sdk-fixtures" / "documents" / "verification-context.json").read_text(
        encoding="utf-8"
    )
)
DOCUMENTS = FIXTURE["documents"]
BY_NAME = {vector["name"]: vector for vector in DOCUMENTS}

# Refused while the text is read, before there is a document to compute on.
READ_REFUSALS = {"not_json", "inexact_integer", "lone_surrogate", "duplicate_key"}
# Refused by the function, for a text that was read.
COMPUTE_REFUSALS = {"not_an_object", "missing_bound_field"}


def _sha256_ref(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read(text: str):
    """The document the text holds, read as the canonical reader reads it:
    its canonical text is what json.loads is given. Raises ValueError for
    text the reader refuses."""
    return json.loads(canonical_json_of_json_text(text))


def _ids(vectors):
    return [vector["name"] for vector in vectors]


def _where(field, key):
    return [vector for vector in DOCUMENTS if key in vector[field]]


def test_the_vectors_are_whole():
    names = _ids(DOCUMENTS)
    assert len(names) == len(set(names)), "each vector has its own name"
    assert FIXTURE["encoding"] == PROOF_ENCODING
    assert len(_where("proof_ref", "value")) >= 20
    assert len(_where("document_hash", "value")) >= 30
    reasons = {vector[field]["refused"] for field in ("proof_ref", "document_hash") for vector in _where(field, "refused")}
    assert reasons == READ_REFUSALS | COMPUTE_REFUSALS
    assert reasons == set(FIXTURE["refusals"])
    assert sum(vector["resolves"] for vector in DOCUMENTS) >= 5
    assert not all(vector["resolves"] for vector in DOCUMENTS)


@pytest.mark.parametrize("field", ["proof_ref", "document_hash"])
def test_each_value_is_the_sha256_of_its_canonical_text(field):
    # hashlib alone: no QWED code takes part in what the vectors expect.
    for vector in _where(field, "value"):
        assert _sha256_ref(vector[field]["canonical"]) == vector[field]["value"], vector["name"]


@pytest.mark.parametrize("field", ["proof_ref", "document_hash"])
def test_each_canonical_text_is_canonical(field):
    for vector in _where(field, "value"):
        canonical = vector[field]["canonical"]
        assert canonical_json_of_json_text(canonical) == canonical, vector["name"]


@pytest.mark.parametrize("vector", _where("proof_ref", "value"), ids=_ids(_where("proof_ref", "value")))
def test_the_proof_ref_is_the_one_the_spec_gives(vector):
    document = _read(vector["json"])

    assert compute_document_proof_ref(document) == vector["proof_ref"]["value"]


@pytest.mark.parametrize("vector", _where("document_hash", "value"), ids=_ids(_where("document_hash", "value")))
def test_the_document_hash_is_the_one_the_spec_gives(vector):
    document = _read(vector["json"])

    assert compute_document_hash(document) == vector["document_hash"]["value"]


def _refused(field, reasons):
    return [vector for vector in _where(field, "refused") if vector[field]["refused"] in reasons]


@pytest.mark.parametrize("vector", _refused("proof_ref", READ_REFUSALS), ids=_ids(_refused("proof_ref", READ_REFUSALS)))
def test_text_the_reader_refuses_is_refused_for_both(vector):
    assert vector["document_hash"]["refused"] == vector["proof_ref"]["refused"]

    with pytest.raises(ValueError):
        _read(vector["json"])


@pytest.mark.parametrize(
    "vector", _refused("proof_ref", COMPUTE_REFUSALS), ids=_ids(_refused("proof_ref", COMPUTE_REFUSALS))
)
def test_a_document_with_no_bound_payload_has_no_proof_ref(vector):
    document = _read(vector["json"])

    with pytest.raises(VerificationContextValidationError):
        compute_document_proof_ref(document)


@pytest.mark.parametrize(
    "vector", _refused("document_hash", COMPUTE_REFUSALS), ids=_ids(_refused("document_hash", COMPUTE_REFUSALS))
)
def test_a_value_that_is_not_an_object_has_no_document_hash(vector):
    assert vector["document_hash"]["refused"] == "not_an_object"
    document = _read(vector["json"])

    with pytest.raises(VerificationContextValidationError):
        compute_document_hash(document)


def test_what_is_not_an_object_is_not_an_object():
    for vector in _refused("proof_ref", {"not_an_object"}):
        assert not isinstance(_read(vector["json"]), dict), vector["name"]
    for vector in _refused("proof_ref", {"missing_bound_field"}):
        assert isinstance(_read(vector["json"]), dict), vector["name"]


@pytest.mark.parametrize("vector", DOCUMENTS, ids=_ids(DOCUMENTS))
def test_the_server_resolves_what_resolves_and_is_valid_under_the_schema(vector):
    # 'resolves' is the rule every implementation applies: a VERIFIED verdict
    # and a stored proof_ref equal to the computed one. The server's resolve
    # also requires the document to be valid under the spec's schema.
    try:
        document = _read(vector["json"])
    except ValueError:
        assert vector["resolves"] is False
        return

    expected = vector["resolves"] and vector["schema_valid"]
    assert resolve_document_proof_ref(document) is expected


@pytest.mark.parametrize("vector", DOCUMENTS, ids=_ids(DOCUMENTS))
def test_resolves_is_a_verified_verdict_and_an_equal_stored_proof_ref(vector):
    # The rule itself, applied here without the server's resolve.
    try:
        document = _read(vector["json"])
    except ValueError:
        assert vector["resolves"] is False
        return
    if "refused" in vector["proof_ref"] or not isinstance(document, dict):
        assert vector["resolves"] is False
        return
    stored = document["context"]["evidence"].get("proof_ref")
    rule = document.get("verdict") == "VERIFIED" and stored == vector["proof_ref"]["value"]

    assert vector["resolves"] is rule


def test_schema_valid_is_what_the_schema_says():
    for vector in DOCUMENTS:
        if vector["resolves"]:
            assert is_valid_document(_read(vector["json"])) is vector["schema_valid"], vector["name"]
        else:
            assert "schema_valid" not in vector, vector["name"]
    assert [vector["name"] for vector in DOCUMENTS if vector["resolves"] and not vector["schema_valid"]] == [
        "the same v1.1 document with no attestation",
    ]


# ---------------------------------------------------------------------------
# What the vectors say about one another
# ---------------------------------------------------------------------------

def _values(name):
    vector = BY_NAME[name]
    return vector["proof_ref"]["value"], vector["document_hash"]["value"]


def test_key_order_and_whitespace_change_neither():
    assert _values("the same document, keys in another order and with whitespace") == _values("a verified document")


def test_the_stored_proof_ref_is_not_in_the_proof_ref_and_is_in_the_document_hash():
    first, first_hash = _values("a verified document")
    for name in (
        "the stored proof_ref is another document's", "the stored proof_ref is null",
        "the stored proof_ref is in upper case", "the stored proof_ref has a space after it",
    ):
        proof_ref, document_hash = _values(name)
        assert proof_ref == first, name
        assert document_hash != first_hash, name
        assert BY_NAME[name]["resolves"] is False, name


def test_the_attestation_is_in_neither():
    with_one = _values("a v1.1 document with its attestation")

    assert _values("the same v1.1 document with another attestation") == with_one
    assert _values("the same v1.1 document with no attestation") == with_one


def test_the_spec_version_and_the_verdict_are_in_the_document_hash_only():
    first, first_hash = _values("a verified document")
    for name in ("a v1.1 document with its attestation", "a verdict that is not VERIFIED over the same context"):
        proof_ref, document_hash = _values(name)
        assert proof_ref == first, name
        assert document_hash != first_hash, name
    assert BY_NAME["a verdict that is not VERIFIED over the same context"]["resolves"] is False


def test_the_formal_statement_is_in_both_and_the_formalization_in_the_document_hash_only():
    first, first_hash = _values("a verified document")

    other, other_hash = _values("another formal statement with its own proof_ref")
    assert other != first
    assert other_hash != first_hash
    assert BY_NAME["another formal statement under the first one's proof_ref"]["resolves"] is False

    same, formalized_hash = _values("another formalization, which the proof_ref does not cover")
    assert same == first
    assert formalized_hash != first_hash


def test_only_the_stored_proof_ref_is_left_out_of_the_bound_payload():
    smallest, smallest_hash = _values("the smallest document both can be computed for")
    for name in (
        "another layer of the context is bound", "a field beside the stored proof_ref is bound",
        "only evidence.proof_ref is left out: one deeper is bound",
        "only evidence.proof_ref is left out: one beside the evidence is bound",
    ):
        assert _values(name)[0] != smallest, name
    for name in (
        "a field at the top is in the document_hash only",
        "a field of the object beside the formal statement is in the document_hash only",
    ):
        proof_ref, document_hash = _values(name)
        assert proof_ref == smallest, name
        assert document_hash != smallest_hash, name


def test_escaped_and_unescaped_text_are_one_document():
    assert _values("escapes in the text are the characters they name") == _values(
        "text outside ASCII, and keys in the order of their UTF-16 code units"
    )


def test_a_document_with_no_bound_payload_still_has_a_document_hash():
    for vector in _refused("proof_ref", {"missing_bound_field"}):
        assert "value" in vector["document_hash"], vector["name"]
        assert vector["resolves"] is False, vector["name"]


def test_resolving_never_raises():
    for vector in DOCUMENTS:
        try:
            document = _read(vector["json"])
        except ValueError:
            continue
        assert resolve_document_proof_ref(document) in (True, False), vector["name"]
    for not_a_document in (None, [], "text", 7, True):
        assert resolve_document_proof_ref(not_a_document) is False


def test_the_verdict_is_read_as_the_exact_text():
    first, first_hash = _values("a verified document")
    for name in (
        "a verdict of verified in lower case", "a verdict of VERIFIED with a space after it",
        "a verdict that is a list holding VERIFIED", "a verdict that is true", "no verdict",
    ):
        proof_ref, document_hash = _values(name)
        assert proof_ref == first, name
        assert document_hash != first_hash, name
        assert BY_NAME[name]["resolves"] is False, name


def test_the_stored_proof_ref_is_read_as_text_and_nothing_else():
    first, first_hash = _values("a verified document")
    for name in (
        "the stored proof_ref is a list holding the right one", "the stored proof_ref is an object holding the right one",
        "the stored proof_ref is a number", "the stored proof_ref is true", "no stored proof_ref",
    ):
        proof_ref, document_hash = _values(name)
        assert proof_ref == first, name
        assert document_hash != first_hash, name
        assert BY_NAME[name]["resolves"] is False, name


def test_only_the_attestation_at_the_top_is_left_out():
    smallest, smallest_hash = _values("the smallest document both can be computed for")

    assert _values("an attestation at the top that is not text is left out all the same") == (smallest, smallest_hash)
    inside_context = _values("an attestation inside the context is not the one left out")
    assert inside_context[0] != smallest
    assert inside_context[1] != smallest_hash
    inside_object = _values("an attestation inside the object is in the document_hash")
    assert inside_object[0] == smallest
    assert inside_object[1] != smallest_hash
    in_another_case = _values("a key that differs from attestation in case is kept")
    assert in_another_case[0] == smallest
    assert in_another_case[1] != smallest_hash


def test_a_member_is_left_out_by_its_exact_name():
    smallest = _values("the smallest document both can be computed for")[0]
    bound = [
        _values(name)[0] for name in (
            "a key that differs from proof_ref in case is bound",
            "a key that looks like proof_ref, with a Cyrillic letter, is bound",
            "a key of proof_ref with a space after it is bound",
        )
    ]
    assert smallest not in bound
    assert len(set(bound)) == 3


def test_the_formal_statement_is_bound_as_it_is_written():
    statements = {
        _values(name)[0] for name in (
            "the smallest document both can be computed for",
            "a space after the formal statement is another statement",
            "an empty formal statement",
        )
    }
    assert len(statements) == 3


def test_a_document_that_names_a_key_twice_is_refused_whole():
    # GHSA-w56v-wqrj-8rxc: a first-wins reader and a last-wins reader would
    # read two documents from the one text.
    twice = _refused("proof_ref", {"duplicate_key"})
    assert len(twice) >= 5
    for vector in twice:
        assert vector["document_hash"] == {"refused": "duplicate_key"}, vector["name"]
        assert vector["resolves"] is False, vector["name"]
        # The default reader takes the text, which is what made it dangerous.
        assert isinstance(json.loads(vector["json"]), dict), vector["name"]
        with pytest.raises(ValueError):
            _read(vector["json"])
