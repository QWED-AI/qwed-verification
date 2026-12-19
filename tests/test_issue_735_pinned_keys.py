"""A client can pin the server's keys, and does not fetch them in the clear (#735).

Every SDK client verified an attestation with keys it fetched from the same
server, over the same connection, that returned the answer. Against someone
who controls that connection the check adds nothing: they replace the answer,
sign it with their own key, and serve that key as the JWKS.

- ``QWEDClient(..., jwks=...)`` pins the keys. The client then never fetches
  any, and a token no pinned key verifies is refused.
- Keys are not fetched over plain http from a host that is not this machine:
  nothing is requested, and the check fails with InsecureKeyFetchError.
  There is no option that turns this off: such a client pins its keys.
  https, and http on this machine, are as before.

The stand-in for "someone who controls the connection" is a second
attestation service with its own key, whose JWKS the stubbed connection
serves. No algorithm is attacked.
"""

import asyncio
import json

import pytest
from click.testing import CliRunner
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core import attestation
from qwed_new.core.attestation import (
    ISSUER_DID_ENV,
    AttestationService,
    VerificationResult,
    get_attestation_service,
)
from qwed_sdk import QWEDAsyncClient, QWEDClient
from qwed_sdk.attestation import (
    AttestationError,
    InsecureKeyFetchError,
    KeyMismatchError,
    KeysUnavailableError,
    key_fetch_refusal,
    pinned_keys,
)
from qwed_sdk.cli import cli

NL, TAB, ZWSP = chr(10), chr(9), chr(0x200B)
PROOF = "sha256:" + "a" * 64
QUERY = "2 + 2 = 4"


def _jwks_of(service):
    return {"keys": [{**key, "alg": "ES256", "use": "sig"} for key in service.get_issuer_info()["public_keys"]]}


def _answer(service, query=QUERY):
    """An answer ``service`` signed: its token and the proof_ref it binds."""
    signed = service.create_attestation(
        VerificationResult(status="VERIFIED", verified=True, engine="math", confidence=1.0),
        query, proof_hash=PROOF, store=False,
    )
    return {"attestation": signed.jwt_token, "proof_ref": PROOF}


@pytest.fixture
def server(monkeypatch):
    """The real server's service."""
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (attestation.SIGNING_KEY_ENV, attestation.SIGNING_KEY_FILE_ENV, attestation.TTL_ENV, ISSUER_DID_ENV):
        monkeypatch.delenv(name, raising=False)
    return get_attestation_service()


@pytest.fixture
def attacker():
    """Whoever controls the connection: the same issuer name, their own key."""
    return AttestationService()


class _Response:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


def _serving(client, jwks, requests):
    """Make ``client``'s connection answer every request with ``jwks``, and
    record each URL asked."""
    def get(url, *args, **kwargs):
        requests.append(url)
        return _Response(jwks)

    client._client.get = get
    return client


# ---------------------------------------------------------------------------
# The issue: keys from the connection are the connection's
# ---------------------------------------------------------------------------

def test_a_forged_answer_verifies_with_keys_the_same_connection_serves(server, attacker):
    """The gap, as it is without pinned keys and as it stays over https: the
    client asks the connection whose keys to trust."""
    requests = []
    client = _serving(QWEDClient(api_key="k", base_url="https://qwed.example.com"), _jwks_of(attacker), requests)

    assert client.verify_attestation(_answer(attacker))
    assert requests == ["https://qwed.example.com/.well-known/jwks.json"]


def test_with_pinned_keys_the_forged_answer_is_refused_and_no_keys_are_fetched(server, attacker):
    requests = []
    client = _serving(
        QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(server)), _jwks_of(attacker), requests,
    )

    answer_of_attacker = _answer(attacker)
    with pytest.raises(KeyMismatchError):
        client.verify_attestation(answer_of_attacker)
    assert client.verify_attestation(_answer(server)), "the real server's answer verifies"
    assert requests == [], "pinned keys are never replaced by fetched ones"


def test_the_async_client_pins_keys_too(server, attacker):
    async def run():
        client = QWEDAsyncClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(server))
        assert await client.verify_attestation(_answer(server))
        answer_of_attacker = _answer(attacker)
        with pytest.raises(KeyMismatchError):
            await client.verify_attestation(answer_of_attacker)
        # No connection was opened: the client was never entered.
        assert client._client is None

    asyncio.run(run())


@pytest.mark.parametrize("refresh", [False, True])
def test_pinned_keys_are_what_get_jwks_gives_refresh_or_not(server, attacker, refresh):
    requests = []
    pinned = _jwks_of(server)
    client = _serving(QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=pinned), _jwks_of(attacker), requests)

    assert client.get_jwks(refresh=refresh) == pinned
    assert requests == []


def test_a_mismatch_with_pinned_keys_is_not_followed_by_a_fetch_however_often(server, attacker):
    """Without pinned keys a mismatch fetches the keys once more, for a key
    rotation. With them there is nothing to fetch: a stream of forged tokens
    makes no request."""
    requests = []
    client = _serving(
        QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(server)), _jwks_of(attacker), requests,
    )
    forged = _answer(attacker)

    for _ in range(5):
        with pytest.raises(KeyMismatchError):
            client.verify_attestation(forged)
    assert requests == []


def test_the_pinned_keys_are_a_copy(server, attacker):
    held = _jwks_of(server)
    client = QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=held)

    held["keys"][:] = _jwks_of(attacker)["keys"]
    held["keys"].append({"kty": "EC"})

    assert client.verify_attestation(_answer(server))
    answer_of_attacker = _answer(attacker)
    with pytest.raises(KeyMismatchError):
        client.verify_attestation(answer_of_attacker)


def test_the_keys_get_jwks_gives_are_a_copy_too(server, attacker):
    """What a caller does with the keys it is shown does not change the pins."""
    client = QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(server))

    shown = client.get_jwks()
    shown["keys"][:] = _jwks_of(attacker)["keys"]
    client.get_jwks(refresh=True)["keys"].clear()

    assert client.get_jwks() == _jwks_of(server)
    assert client.verify_attestation(_answer(server))
    answer_of_attacker = _answer(attacker)
    with pytest.raises(KeyMismatchError):
        client.verify_attestation(answer_of_attacker)


def test_the_async_clients_keys_are_a_copy_too(server, attacker):
    async def run():
        client = QWEDAsyncClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(server))
        (await client.get_jwks())["keys"][:] = _jwks_of(attacker)["keys"]
        assert await client.verify_attestation(_answer(server))
        answer_of_attacker = _answer(attacker)
        with pytest.raises(KeyMismatchError):
            await client.verify_attestation(answer_of_attacker)

    asyncio.run(run())


def test_a_pinned_key_must_have_the_kid_a_token_names(server):
    """A key with no kid verifies no token: every token names its key."""
    nameless = {"keys": [{name: value for name, value in key.items() if name != "kid"} for key in _jwks_of(server)["keys"]]}
    empty = {"keys": [{**key, "kid": ""} for key in _jwks_of(server)["keys"]]}

    for jwks in (nameless, empty):
        with pytest.raises(ValueError, match="no usable ES256"):
            QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=jwks)


@pytest.mark.parametrize("option", ["allow_insecure_key_fetch", "insecure", "verify", "allow_http"])
def test_there_is_no_option_that_fetches_keys_in_the_clear(server, option):
    """The clients take no such argument, under this name or a likely other."""
    arguments = {"api_key": "k", "base_url": "http://qwed:8000", option: True}

    with pytest.raises(TypeError):
        QWEDClient(**arguments)
    with pytest.raises(TypeError):
        QWEDAsyncClient(**arguments)


def test_keys_are_not_fetched_through_a_redirect(server):
    """A server reached over https could answer with a redirect to plain
    http. The client does not follow redirects, so it never gets there."""
    client = QWEDClient(api_key="k", base_url="https://qwed.example.com")

    assert client._client.follow_redirects is False


def test_two_pinned_keys_serve_a_rotation(server, attacker):
    both = {"keys": _jwks_of(server)["keys"] + _jwks_of(attacker)["keys"]}
    client = QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=both)

    assert client.verify_attestation(_answer(server))
    assert client.verify_attestation(_answer(attacker))


NOT_KEYS = {
    "an empty object": {},
    "no keys": {"keys": []},
    "keys that is not a list": {"keys": "x"},
    "a key of another kind": {"keys": [{"kty": "RSA", "n": "x", "e": "AQAB"}]},
    "a key of another curve": {"keys": [{"kty": "EC", "crv": "P-384", "x": "x", "y": "y"}]},
    "a key for another algorithm": {"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES384", "x": "x", "y": "y"}]},
    "a key that is not an object": {"keys": ["key"]},
    "text": "jwks",
    "a list": [],
    "a number": 7,
    "true": True,
}


@pytest.mark.parametrize("jwks", NOT_KEYS.values(), ids=NOT_KEYS.keys())
def test_a_client_cannot_be_pinned_to_no_usable_key(jwks):
    with pytest.raises(ValueError, match="no usable ES256"):
        pinned_keys(jwks)
    with pytest.raises(ValueError, match="no usable ES256"):
        QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=jwks)
    with pytest.raises(ValueError, match="no usable ES256"):
        QWEDAsyncClient(api_key="k", base_url="https://qwed.example.com", jwks=jwks)


def test_a_signed_document_is_checked_with_pinned_keys(server, attacker, monkeypatch):
    from qwed_new.api.verification_context_routes import (
        DiagnosticVerificationContextRequest,
        create_verification_context_from_diagnostic,
    )
    from qwed_new.core.tenant_context import TenantContext

    tenant = TenantContext(organization_id=1, organization_name="Org", tier="free", api_key="k")
    payload = DiagnosticVerificationContextRequest(
        query=QUERY, verifier="v", diagnostic={"status": "UNVERIFIABLE", "agent_message": "m"},
    )
    document = create_verification_context_from_diagnostic(payload, tenant=tenant, session=None)
    requests = []
    mine = _serving(
        QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(server)), _jwks_of(attacker), requests,
    )
    theirs = QWEDClient(api_key="k", base_url="https://qwed.example.com", jwks=_jwks_of(attacker))

    assert mine._document_refusal(document) is None
    assert theirs._document_refusal(document) == "attestation_invalid"
    assert requests == []


# ---------------------------------------------------------------------------
# Keys are not fetched in the clear from another machine
# ---------------------------------------------------------------------------

FETCHED = [
    "https://qwed.example.com", "https://qwed.example.com:8443", "https://qwed.example.com/base/", "https://10.0.0.5",
    "https://localhost", "HTTPS://QWED.EXAMPLE.COM",
    "http://localhost:8000", "http://localhost", "http://LOCALHOST:8000", "HTTP://localhost:8000",
    "http://127.0.0.1:8000", "http://127.0.0.1", "http://127.5.5.5:9000", "http://[::1]:8000", "http://[::1]",
]

NOT_FETCHED = {
    "another host": "http://qwed.example.com",
    "a service name": "http://qwed:8000",
    "a private address": "http://10.0.0.5:8000",
    "another private address": "http://192.168.1.10",
    "every address": "http://" + ".".join("0000") + ":8000",
    "a link-local IPv6 address": "http://[fe80::1]:8000",
    "a host that only starts with localhost": "http://localhost.evil.example",
    "a host that only ends with localhost": "http://evil-localhost",
    "a host that only starts with a loopback address": "http://127.0.0.1.evil.example",
    "localhost as the user name": "http://localhost" + chr(64) + "evil.example",
    "localhost and a port as the user name": "http://localhost:8000" + chr(64) + "evil.example",
    "localhost in the path": "http://evil.example/localhost",
    "localhost in the fragment": "http://evil.example#localhost",
    "a loopback URL in the query": "http://evil.example?next=http://localhost",
    "localhost with a trailing dot": "http://localhost.:8000",
    "a Cyrillic look-alike": "http://l" + chr(0x43E) + "calhost:8000",
    "a short form of the loopback address": "http://127.1:8000",
    "the loopback address as one number": "http://2130706433",
    "the loopback address in hex": "http://0x7f000001",
    "another scheme": "ftp://localhost",
    "a websocket": "ws://localhost:8000",
    "a file": "file:///etc/passwd",
    "no scheme": "localhost:8000",
    "no scheme, two slashes": "//localhost:8000",
    "a scheme with no host": "https://",
    "http with no host": "http://",
    "https with a path only": "https:///path",
    "empty": "",
    "a space": " ",
    "not text": None,
    "a number": 8000,
}


@pytest.mark.parametrize("base_url", FETCHED)
def test_keys_are_fetched_over_https_and_from_this_machine(base_url):
    assert key_fetch_refusal(base_url) is None


@pytest.mark.parametrize("base_url", NOT_FETCHED.values(), ids=NOT_FETCHED.keys())
def test_keys_are_not_fetched_in_the_clear_from_anywhere_else(base_url):
    assert key_fetch_refusal(base_url)


_HOSTS = st.one_of(
    st.sampled_from(["localhost", "127.0.0.1", "[::1]", "qwed.example.com", "10.0.0.5", "localhost.evil.example"]),
    st.from_regex(r"[a-z0-9.-]{1,20}", fullmatch=True),
    st.ip_addresses(v=4).map(str),
)


@settings(max_examples=400, deadline=None)
@given(scheme=st.sampled_from(["http", "https", "HTTP", "ftp", "ws", ""]), host=_HOSTS, port=st.sampled_from(["", ":8000", ":443"]),
       prefix=st.sampled_from(["", "user@", "localhost@", "localhost:80@"]))
def test_property_plain_http_is_fetched_only_from_localhost_or_a_loopback_address(scheme, host, port, prefix):
    import ipaddress

    url = f"{scheme}://{prefix}{host}{port}"
    refusal = key_fetch_refusal(url)

    if refusal is None and scheme.lower() == "http":
        bare = host.strip("[]")
        assert bare == "localhost" or ipaddress.ip_address(bare).is_loopback, url
    if refusal is None:
        assert scheme.lower() in ("http", "https"), url


@pytest.mark.parametrize("base_url", ["http://qwed.example.com", "http://qwed:8000", "http://10.0.0.5:8000"])
def test_a_client_makes_no_request_for_keys_it_would_get_in_the_clear(server, base_url):
    requests = []
    client = _serving(QWEDClient(api_key="k", base_url=base_url, allow_insecure_http=True), _jwks_of(server), requests)

    answer_of_server = _answer(server)
    with pytest.raises(InsecureKeyFetchError, match="plain http"):
        client.verify_attestation(answer_of_server)
    with pytest.raises(InsecureKeyFetchError):
        client.get_jwks()
    with pytest.raises(InsecureKeyFetchError):
        client.get_jwks(refresh=True)
    assert requests == []
    # It is a failure to get keys, so every caller that handles that handles it.
    assert issubclass(InsecureKeyFetchError, KeysUnavailableError)
    assert issubclass(InsecureKeyFetchError, AttestationError)


def test_a_document_check_does_not_call_keys_it_cannot_fetch_safely_invalid(server):
    """Keys that cannot be had decide nothing: the error is raised, not
    reported as an invalid document."""
    client = QWEDClient(api_key="k", base_url="http://qwed.example.com", allow_insecure_http=True)

    with pytest.raises(InsecureKeyFetchError):
        client._document_refusal({"attestation": "x.y.z"})


@pytest.mark.parametrize("base_url", ["http://qwed.example.com", "http://qwed:8000"])
def test_the_same_client_with_pinned_keys_verifies_and_asks_nothing(server, base_url):
    requests = []
    client = _serving(QWEDClient(api_key="k", base_url=base_url, jwks=_jwks_of(server), allow_insecure_http=True), _jwks_of(server), requests)

    assert client.verify_attestation(_answer(server))
    assert requests == []


def test_the_default_client_still_fetches_from_this_machine(server):
    requests = []
    client = _serving(QWEDClient(api_key="k"), _jwks_of(server), requests)

    assert client.verify_attestation(_answer(server))
    assert requests == ["http://localhost:8000/.well-known/jwks.json"]


def test_the_async_client_makes_no_request_in_the_clear_either(server):
    async def run():
        async with QWEDAsyncClient(api_key="k", base_url="http://qwed.example.com", allow_insecure_http=True) as client:
            async def get(url, *args, **kwargs):
                raise AssertionError("a request was made")

            client._client.get = get
            answer_of_server = _answer(server)
            with pytest.raises(InsecureKeyFetchError):
                await client.verify_attestation(answer_of_server)
            with pytest.raises(InsecureKeyFetchError):
                await client.get_jwks(refresh=True)

    asyncio.run(run())


# ---------------------------------------------------------------------------
# The CLI
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("command", ["validate", "resolve"])
@pytest.mark.parametrize("server_url", ["http://qwed.example.com", "http://qwed:8000", "http://localhost" + chr(64) + "evil.example"])
def test_the_cli_does_not_fetch_keys_in_the_clear(tmp_path, monkeypatch, command, server_url):
    import httpx

    def get(*args, **kwargs):
        raise AssertionError("a request was made")

    monkeypatch.setattr(httpx, "get", get)
    document = tmp_path / "document.json"
    document.write_text(json.dumps({"spec_version": "1.1", "attestation": "x.y.z"}), encoding="utf-8")

    result = CliRunner().invoke(cli, ["context", command, str(document), "--server", server_url])

    assert result.exit_code == 1
    assert json.loads(result.output)["error"] == "attestation_keys_insecure"
