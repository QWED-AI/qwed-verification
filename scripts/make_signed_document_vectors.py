"""Write sdk-fixtures/documents/signed-by-another-issuer.json (#840).

The file holds Verification Context documents signed by an issuer that is
not a QWED server, with the keys and the issuer a consumer pins. A signature
cannot be written by hand, so this script makes them. It uses the standard
library and ``cryptography`` only, no QWED code and no JWT library, so that
the vectors do not agree with an implementation because it wrote them.

The private keys exist only while the script runs. Running it again
therefore replaces every key and every signature in the file:

    python scripts/make_signed_document_vectors.py

To add a vector, add it to ``vectors`` below, run the script, and commit the
script and the file together. sdk-fixtures/README.md describes the format.
"""

import base64
import copy
import hashlib
import hmac
import json
import re
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

OUTPUT = Path(__file__).resolve().parents[1] / "sdk-fixtures" / "documents" / "signed-by-another-issuer.json"

ISSUER = "did:web:issuer.example"
QWED_SERVER_ISSUER = "did:qwed:node:local"
CONTEXT_TYPE = "qwed-context+jwt"

ISSUED = 1796083200  # 2026-12-01T00:00:00Z
ONE_DAY_LATER = 1796169600  # 2026-12-02T00:00:00Z
FAR_FUTURE = 4102444800  # 2100-01-01T00:00:00Z

# Secret scanners take a long run of letters and digits for a key, so a
# signature is written in parts, and a public key with such a run is drawn
# again.
PART = 32
LONG_RUN = re.compile(r"[A-Za-z0-9]{40}")

DESCRIPTION = (
    "Verification Context documents (spec v1.1) signed by an issuer that is not a QWED server (#840). A consumer "
    "pins 'issuer' and 'jwks' beforehand and never takes either from a document. For each document, 'json' is its "
    "text without the attestation, and 'attestation' is the token in parts: base64url(header) + '.' + "
    "base64url(claims) + '.' + the parts of 'signature' joined, where header and claims are the exact text signed. "
    "'verifies' is whether the attestation shows that the pinned issuer signed this document, and 'refused' the "
    "reason it does not. 'admitted' is whether a consumer may act on the document after every check. The private "
    "keys were discarded when the file was made. Written by scripts/make_signed_document_vectors.py; see README.md."
)

REFUSALS = {
    "no_attestation": "the document carries no attestation",
    "algorithm": "the header's alg is not ES256",
    "signature": "no ES256 key in the pinned JWKS verifies the signature",
    "kid": "the header's kid does not name the key that verifies the signature",
    "type": "the header's typ is not qwed-context+jwt",
    "critical_extension": "the header names a critical extension",
    "issuer": "iss is not the pinned issuer, character for character",
    "expired": "the token has expired",
    "not_yet_valid": "the token's nbf has not come",
    "format": "qwed.version is not 1.1",
    "document": "the claims are for another document, or for this one before it was changed",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"))


def sha256_of_canonical(value) -> str:
    """The reference spec v1.0 section 3.3 gives ``value``. The documents
    here hold ASCII text, booleans and null only, for which sorted keys and no
    whitespace are the canonical encoding."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"))
    assert text.isascii()
    return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()


class ECKey:
    alg = "ES256"

    def __init__(self, kid: str):
        self.kid = kid
        while True:
            self.private = ec.generate_private_key(ec.SECP256R1())
            numbers = self.private.public_key().public_numbers()
            self.jwk = {
                "kty": "EC", "crv": "P-256", "use": "sig", "alg": self.alg, "kid": kid,
                "x": b64url(numbers.x.to_bytes(32, "big")), "y": b64url(numbers.y.to_bytes(32, "big")),
            }
            if not LONG_RUN.search(self.jwk["x"]) and not LONG_RUN.search(self.jwk["y"]):
                return

    def sign(self, data: bytes) -> bytes:
        r, s = decode_dss_signature(self.private.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def public_pem(self) -> bytes:
        return self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )


class RSAKey:
    alg = "RS256"

    def __init__(self, kid: str):
        self.kid = kid
        while True:
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            n = self.private.public_key().public_numbers().n
            self.jwk = {
                "kty": "RSA", "use": "sig", "alg": self.alg, "kid": kid,
                "n": b64url(n.to_bytes(256, "big")), "e": "AQAB",
            }
            if not LONG_RUN.search(self.jwk["n"]):
                return

    def sign(self, data: bytes) -> bytes:
        return self.private.sign(data, padding.PKCS1v15(), hashes.SHA256())


def document(statement: str, verdict: str = "VERIFIED", admission: str = "ADMIT") -> dict:
    """An unsigned v1.1 document of this issuer, whose proof_ref resolves
    where the verdict has one."""
    verified = verdict == "VERIFIED"
    evidence = {"status": verdict, "agent_message": "Review finished"}
    built = {
        "spec_version": "1.1",
        "object": {
            "formal_statement": statement,
            "formalization": {"verified": False, "source_query": statement, "translator": "example-review"},
        },
        "context": {
            "interpretation": {"theory": "pull request review"},
            "proof": {
                "verifier": "example-review",
                "verifier_version": "3.2.0",
                "outcome_treatment": "unknown/timeout/error resolve to UNVERIFIABLE or BLOCKED",
            },
            "evidence": {"evidence": evidence, "proof_ref": None},
            "decision": {"admission": admission},
        },
        "verdict": verdict,
    }
    if verified:
        built["context"]["evidence"]["proof_ref"] = proof_ref_of(built)
    return built


def proof_ref_of(built: dict) -> str:
    bound = copy.deepcopy({"formal_statement": built["object"]["formal_statement"], "context": built["context"]})
    del bound["context"]["evidence"]["proof_ref"]
    return sha256_of_canonical(bound)


def claims_for(built: dict) -> dict:
    digest = sha256_of_canonical(built)
    return {
        "iss": ISSUER, "sub": digest, "iat": ISSUED, "exp": FAR_FUTURE, "jti": "example-1",
        "qwed": {
            "version": "1.1", "document_hash": digest, "verdict": built["verdict"],
            "admission": built["context"]["decision"]["admission"],
            "proof_ref": built["context"]["evidence"]["proof_ref"],
        },
    }


ABSENT = object()


def changed(base: dict, changes: dict) -> dict:
    """``base`` with each dotted path in ``changes`` set, or removed for ABSENT."""
    result = copy.deepcopy(base)
    for path, value in changes.items():
        *parents, last = path.split(".")
        target = result
        for name in parents:
            target = target[name]
        if value is ABSENT:
            del target[last]
        else:
            target[last] = value
    return result


class Vectors:
    def __init__(self):
        self.first, self.second = ECKey("issuer-key-1"), ECKey("issuer-key-2")
        self.rsa = RSAKey("issuer-key-rsa")
        self.stranger = ECKey("another-key")
        self.entries = []

    def add(self, name, built, *, refused=None, admitted=False, key=None, header=None, claims=None, after=None,
            sign=None, signed_with=None, note=None):
        """One vector: ``built`` signed, with ``header`` and ``claims`` changed
        before signing and ``after`` changing the document once it is signed."""
        key = key or self.first
        header = compact(changed({"alg": key.alg, "typ": CONTEXT_TYPE, "kid": key.kid}, header or {}))
        claims = compact(changed(claims_for(built), claims or {}))
        signing_input = f"{b64url(header.encode())}.{b64url(claims.encode())}".encode("ascii")
        signature = b64url((sign or key.sign)(signing_input))
        entry = {"name": name, "json": compact(after(built) if after else built)}
        if note:
            entry["note"] = note
        entry["attestation"] = {
            "header": header, "claims": claims,
            "signature": [signature[i:i + PART] for i in range(0, len(signature), PART)],
        }
        entry["signed_with"] = signed_with or key.kid
        self._finish(entry, refused, admitted)

    def add_unsigned(self, name, built):
        self._finish({"name": name, "json": compact(built), "attestation": None}, "no_attestation", False)

    def _finish(self, entry, refused, admitted):
        assert refused is None or (refused in REFUSALS and not admitted)
        entry["verifies"] = refused is None
        if refused:
            entry["refused"] = refused
        entry["admitted"] = admitted
        self.entries.append(entry)


def vectors() -> Vectors:
    v = Vectors()
    admit = document("Pull request 7 at 0a1b2c3 is safe to merge")
    deny = document("Pull request 8 at 4d5e6f7 is safe to merge", "UNVERIFIABLE", "DENY")

    # What the pinned issuer signed.
    v.add("the issuer's document", admit, admitted=True)
    v.add("the issuer's document, signed with its second key", admit, admitted=True, key=v.second,
          note="an issuer that rotates its key publishes two for a while")
    v.add("a signed DENY", deny, note="the attestation verifies and the document still admits nothing")
    unresolved = changed(admit, {"context.evidence.proof_ref": "sha256:" + "0" * 64})
    v.add("a signed document whose proof_ref does not resolve", unresolved,
          note="the attestation does not replace resolving the proof_ref (spec v1.1 section 5)")

    # Another issuer.
    v.add("the issuer is a QWED server's", admit, refused="issuer", claims={"iss": QWED_SERVER_ISSUER})
    v.add("the issuer is another one", admit, refused="issuer", claims={"iss": "did:web:other.example"})
    for name, iss in (
        ("in upper case", ISSUER.upper()), ("with a slash after it", ISSUER + "/"),
        ("with a space after it", ISSUER + " "), ("with more text after it", ISSUER + ".evil.example"),
        ("cut short", ISSUER[:-1]), ("with a Cyrillic letter", ISSUER.replace("ss", "s\u0455")),
        ("with a zero-width space in it", ISSUER.replace(".", "\u200b.")), ("empty", ""),
        ("a list holding it", [ISSUER]),
    ):
        v.add(f"the issuer is the pinned one {name}" if iss else "the issuer is empty", admit, refused="issuer",
              claims={"iss": iss})
    v.add("the token names no issuer", admit, refused="issuer", claims={"iss": ABSENT})

    # A key the consumer did not pin.
    v.add("a key not in the JWKS", admit, refused="signature", key=v.stranger)
    v.add("a key not in the JWKS, under the kid of one that is", admit, refused="signature", key=v.stranger,
          header={"kid": v.first.kid}, signed_with=v.stranger.kid)
    v.add("a key not in the JWKS, brought by the token itself", admit, refused="signature", key=v.stranger,
          header={"jwk": v.stranger.jwk}, note="a document never chooses the key it is checked with")
    v.add("a key not in the JWKS, at an address the token names", admit, refused="signature", key=v.stranger,
          header={"jku": "https://other.example/.well-known/jwks.json"},
          note="nothing is fetched from an address in the token")
    v.add("the kid of the issuer's other key", admit, refused="kid", header={"kid": v.second.kid},
          signed_with=v.first.kid)
    v.add("no kid", admit, refused="kid", header={"kid": ABSENT})

    # Another algorithm.
    v.add("RS256, with an RSA key the issuer publishes", admit, refused="algorithm", key=v.rsa,
          note="another algorithm is another format version (spec v1.1 section 7)")
    v.add("HS256, with the issuer's public key as the secret", admit, refused="algorithm", header={"alg": "HS256"},
          sign=lambda data: hmac.new(v.first.public_pem(), data, hashlib.sha256).digest(),
          signed_with="HMAC")
    v.add("alg none and no signature", admit, refused="algorithm", header={"alg": "none"}, sign=lambda data: b"",
          signed_with="nothing")

    # Another type or format.
    v.add("a verdict's token in place of a document's", admit, refused="type", header={"typ": "qwed-attestation+jwt"})
    v.add("a plain JWT", admit, refused="type", header={"typ": "JWT"})
    v.add("no typ", admit, refused="type", header={"typ": ABSENT})
    v.add("a critical extension", admit, refused="critical_extension", header={"crit": ["exp"]})
    v.add("a format version that does not exist yet", admit, refused="format", claims={"qwed.version": "1.2"})
    v.add("the format version of a verdict's token", admit, refused="format", claims={"qwed.version": "1.0"})

    # Another time.
    v.add("a token that has expired", admit, refused="expired", claims={"exp": ONE_DAY_LATER})
    v.add("a token not valid yet", admit, refused="not_yet_valid", claims={"nbf": FAR_FUTURE - 1})

    # Another document.
    v.add("the statement changed after signing", admit, refused="document",
          after=lambda d: changed(d, {"object.formal_statement": "Pull request 9 at 0a1b2c3 is safe to merge"}))

    def restated(d):
        d = changed(d, {"object.formal_statement": "Pull request 9 at 0a1b2c3 is safe to merge"})
        d["context"]["evidence"]["proof_ref"] = proof_ref_of(d)
        return d

    v.add("the statement changed after signing, with a proof_ref that resolves", admit, refused="document",
          after=restated)

    def admitting(d):
        d = changed(d, {"verdict": "VERIFIED", "context.decision.admission": "ADMIT",
                        "context.evidence.evidence.status": "VERIFIED"})
        d["context"]["evidence"]["proof_ref"] = proof_ref_of(d)
        return d

    v.add("a signed DENY changed to an ADMIT that resolves", deny, refused="document", after=admitting)
    v.add("the verifier's version changed after signing", admit, refused="document",
          after=lambda d: changed(d, {"context.proof.verifier_version": "3.2.1"}))
    v.add("a field the proof_ref does not cover changed after signing", admit, refused="document",
          after=lambda d: changed(d, {"object.formalization.translator": "another"}))
    v.add("the attestation of another document", deny, refused="document", after=lambda d: copy.deepcopy(admit))
    v.add("a sub that is not the document hash", admit, refused="document", claims={"sub": "sha256:" + "0" * 64})
    v.add("a document_hash that is not the document's", admit, refused="document",
          claims={"qwed.document_hash": "sha256:" + "0" * 64})
    v.add("an admission that is not the document's", deny, refused="document", claims={"qwed.admission": "ADMIT"})
    v.add("no qwed.admission", admit, refused="document", claims={"qwed.admission": ABSENT})

    v.add_unsigned("no attestation", admit)
    return v


def main() -> None:
    v = vectors()
    fixture = {
        "description": DESCRIPTION,
        "issuer": ISSUER,
        "jwks": {"keys": [v.first.jwk, v.second.jwk, v.rsa.jwk]},
        "not_pinned": {"keys": [v.stranger.jwk]},
        "refusals": REFUSALS,
        "documents": v.entries,
    }
    OUTPUT.write_text(json.dumps(fixture, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(v.entries)} documents written to {OUTPUT}")


if __name__ == "__main__":
    main()
