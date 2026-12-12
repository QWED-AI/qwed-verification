"""#773: the canonical encoding's shared vectors, read by the server's tests
and by each SDK's.

sdk-fixtures/encoding/canonical-json.json holds JSON text, its canonical encoding
(spec v1.0 section 3.3, RFC 8785), written by hand from the spec and RFC
8785 rather than produced by an encoder, and the SHA-256 of it; and JSON
text that must be refused. The TypeScript, Go and Rust SDKs' tests read the
same file, so no implementation can drift from the others or from the spec.
"""

import hashlib
import json
from pathlib import Path

import pytest

from qwed_new.core.diagnostics import PROOF_ENCODING, proof_text_and_encoding_of_json
from qwed_new.core.verification_context import canonical_json, canonical_json_of_json_text

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "sdk-fixtures" / "encoding" / "canonical-json.json").read_text(encoding="utf-8")
)
ENCODES = VECTORS["encodes"]
REFUSES = VECTORS["refuses"]


def _text(vector) -> str:
    """The vector's JSON text: 'json', or 'json_parts' joined."""
    if "json" in vector:
        return vector["json"]
    return "".join(part * times for part, times in vector["json_parts"])


def _sha256_ref(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_the_vectors_are_whole():
    names = [vector["name"] for vector in ENCODES + REFUSES]
    assert len(names) == len(set(names)), "each vector has its own name"
    assert VECTORS["encoding"] == PROOF_ENCODING
    assert len(ENCODES) >= 50
    assert len(REFUSES) >= 20
    assert {vector["why"] for vector in REFUSES} == {
        "not_json", "non_finite", "inexact_integer", "lone_surrogate", "duplicate_key",
    }


@pytest.mark.parametrize("vector", ENCODES, ids=lambda vector: vector["name"])
def test_each_text_is_encoded_as_the_spec_says(vector):
    assert canonical_json_of_json_text(_text(vector)) == vector["canonical"]
    assert canonical_json(json.loads(_text(vector))) == vector["canonical"]
    assert _sha256_ref(vector["canonical"]) == vector["proof_ref"]
    # The canonical text encodes to itself, except where read back it holds
    # an integer literal no double holds exactly (canonical_reads_back false;
    # the same text is among the refused).
    if vector["canonical_reads_back"]:
        assert canonical_json_of_json_text(vector["canonical"]) == vector["canonical"]
    else:
        assert vector["canonical"] in {_text(refused) for refused in REFUSES}


@pytest.mark.parametrize("vector", REFUSES, ids=lambda vector: vector["name"])
def test_each_refused_text_is_refused(vector):
    text = _text(vector)

    with pytest.raises(ValueError):
        canonical_json_of_json_text(text)


@pytest.mark.parametrize("text", ["1" + "0" * 400, "-" + "9" * 4000], ids=["401 digits", "4001 digits"])
def test_an_integer_beyond_every_double_is_refused(text):
    # Built here: in the vectors file, a run of 40 such characters reads as a
    # key to the secret scanner.
    with pytest.raises(ValueError):
        canonical_json_of_json_text(text)


def test_nfc_and_nfd_are_not_normalised_into_one():
    by_name = {vector["name"]: vector for vector in ENCODES}
    nfc = by_name["NFC e-acute"]
    nfd = by_name["NFD e plus combining acute (differs from NFC)"]

    assert nfc["proof_ref"] != nfd["proof_ref"]


def test_explicit_null_and_an_omitted_field_differ():
    by_name = {vector["name"]: vector for vector in ENCODES}

    assert by_name["explicit null is kept"]["proof_ref"] != by_name["omitted field (differs from explicit null)"]["proof_ref"]


@pytest.mark.parametrize("text", [
    '{"a":1,"a":2}', '{"x":[{"b":true,"b":true}]}', '{"a":1,"\\u0061":2}', '{"\\u00e9":1,"\\u00e9":2}',
], ids=["plain", "nested in an array", "escaped", "non-ASCII"])
def test_a_duplicate_key_is_not_named_canonical(text):
    # The engine path (the schema verifier's evidence text): the text is
    # hashed as given, with no encoding named, as for any text the canonical
    # encoding cannot hold; never as the last value json.loads keeps.
    proof_text, encoding = proof_text_and_encoding_of_json(text)

    assert (proof_text, encoding) == (text, None)
