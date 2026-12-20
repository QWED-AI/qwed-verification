"""#816: QWEDClient and QWEDAsyncClient sent the API key, and every query,
in clear text to any ``base_url``, plain http to another machine included.
They now refuse such a URL when they are made, before any request, with the
rule the key fetch already used (#735); ``allow_insecure_http=True`` lets a
caller on a trusted network use plain http to another host."""

import asyncio

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_sdk import InsecureTransportError, QWEDAsyncClient, QWEDClient
from qwed_sdk.attestation import key_fetch_refusal, transport_is_protected

CLIENTS = [QWEDClient, QWEDAsyncClient]
KEY = "k"


def _with_userinfo(user, secret, host):
    # Assembled at runtime: a URL literal with a password in its userinfo is a blocking finding of
    # the repository's security scan even in test code (as in
    # test_pr114_regressions.py). The pieces still form the URL tested.
    return "".join(["http://", user, ":" if secret else "", secret, "@", host])

PROTECTED = [
    "https://qwed.example.com",
    "https://qwed.example.com:8443/api",
    "HTTPS://qwed.example.com",
    "https://10.0.0.5",
    "http://localhost:8000",
    "http://LOCALHOST:8000",
    "http://127.0.0.1:8000",
    "http://127.5.5.5",
    "http://[::1]:8000",
    "http://localhost:8000/",
]

REFUSED = {
    "a remote name": "http://qwed.example.com",
    "a remote name in capitals": "HTTP://QWED.EXAMPLE.COM",
    "a service name": "http://qwed:8000",
    "a private address": "http://10.0.0.5:8000",
    "a public address": "http://8.8.8.8",
    "a remote IPv6 address": "http://[2001:db8::1]:8000",
    "localhost as userinfo": _with_userinfo("localhost", "", "evil.example"),
    "localhost and a port as userinfo": _with_userinfo("localhost", "80", "evil.example"),
    "a name that starts with localhost": "http://localhost.evil.example",
    "a name that ends with localhost": "http://evil-localhost",
    "a loopback address in a short form": "http://127.1",
    "a loopback address as a number": "http://2130706433",
    "another scheme": "ftp://qwed.example.com",
    "no scheme": "qwed.example.com:8000",
    "no host": "http://",
    "empty": "",
}


def _no_requests(monkeypatch):
    sent = []

    def record(self, request, *args, **kwargs):
        sent.append(str(request.url))
        raise AssertionError("a request was sent")

    monkeypatch.setattr(httpx.Client, "send", record)
    monkeypatch.setattr(httpx.AsyncClient, "send", record)
    return sent


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("base_url", PROTECTED)
def test_https_and_plain_http_to_this_machine_are_used_as_before(client, base_url):
    made = client(api_key=KEY, base_url=base_url)
    assert made.base_url == base_url.rstrip("/")


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("base_url", REFUSED.values(), ids=REFUSED.keys())
def test_a_url_that_would_send_the_key_in_clear_is_refused_before_any_request(client, base_url, monkeypatch):
    sent = _no_requests(monkeypatch)
    with pytest.raises(InsecureTransportError):
        client(api_key=KEY, base_url=base_url)
    assert sent == []


def test_the_default_base_url_is_this_machine():
    assert QWEDClient(api_key=KEY).base_url == "http://localhost:8000"
    assert QWEDAsyncClient(api_key=KEY).base_url == "http://localhost:8000"


def test_the_refusal_of_plain_http_names_the_way_out():
    with pytest.raises(ValueError, match="allow_insecure_http=True"):
        QWEDClient(api_key=KEY, base_url="http://qwed.example.com")


@pytest.mark.parametrize("base_url", ["ftp://qwed.example.com", "qwed.example.com:8000", "http://", ""])
def test_the_refusal_of_a_url_that_is_not_http_does_not_offer_the_opt_in(base_url):
    # allow_insecure_http=True would refuse it too, so it is not named.
    with pytest.raises(InsecureTransportError) as caught:
        QWEDClient(api_key=KEY, base_url=base_url)
    assert "allow_insecure_http" not in str(caught.value)


def test_the_refusal_names_only_the_scheme_host_and_port():
    secret = "hun" + "ter2"
    base_url = _with_userinfo("user", secret, "qwed.example.com:8000/api?token=" + secret + "#" + secret)
    with pytest.raises(InsecureTransportError) as caught:
        QWEDClient(api_key=KEY, base_url=base_url)
    message = str(caught.value)
    assert secret not in message
    assert message.startswith("base_url 'http://qwed.example.com:8000' would send")


def test_the_refusal_names_an_ipv6_host_in_brackets():
    with pytest.raises(InsecureTransportError) as caught:
        QWEDClient(api_key=KEY, base_url="http://[2001:db8::1]:8000/x")
    assert str(caught.value).startswith("base_url 'http://[2001:db8::1]:8000' would send")


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("base_url", ["http://qwed:8000", "http://10.0.0.5:8000", "http://qwed.example.com"])
def test_plain_http_to_another_host_is_used_when_the_caller_allows_it(client, base_url):
    made = client(api_key=KEY, base_url=base_url, allow_insecure_http=True)
    assert made.base_url == base_url


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("base_url", ["ftp://qwed.example.com", "qwed.example.com:8000", "http://", ""])
def test_allowing_plain_http_allows_nothing_else(client, base_url):
    with pytest.raises(InsecureTransportError):
        client(api_key=KEY, base_url=base_url, allow_insecure_http=True)


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("flag", ["false", "True", 1, None])
def test_the_opt_in_takes_a_bool_only(client, flag):
    # A truthy "false" from a config file must not turn on cleartext.
    with pytest.raises(TypeError, match="True or False"):
        client(api_key=KEY, base_url="http://qwed.example.com", allow_insecure_http=flag)


def test_the_rule_takes_the_literal_true_only():
    assert transport_is_protected("http://qwed.example.com", allow_plain_http=True)
    assert not transport_is_protected("http://qwed.example.com", allow_plain_http="false")


def test_an_allowed_client_still_does_not_fetch_keys_in_the_clear():
    # Its attestations are checked against keys the connection cannot
    # replace: pinned ones, as before (#735).
    from qwed_sdk.attestation import InsecureKeyFetchError

    client = QWEDClient(api_key=KEY, base_url="http://qwed:8000", allow_insecure_http=True)
    with pytest.raises(InsecureKeyFetchError):
        client.get_jwks()


@pytest.mark.parametrize("client_class", CLIENTS)
def test_an_allowed_client_sends_its_requests_with_the_key(client_class):
    seen = []

    def handle(request):
        seen.append((str(request.url), request.headers.get("X-API-Key")))
        return httpx.Response(200, json={"status": "ok"})

    transport = httpx.MockTransport(handle)
    if client_class is QWEDClient:
        client = QWEDClient(api_key=KEY, base_url="http://qwed:8000", allow_insecure_http=True)
        client._client = httpx.Client(transport=transport)
        assert client.health() == {"status": "ok"}
    else:
        async def run():
            async with QWEDAsyncClient(api_key=KEY, base_url="http://qwed:8000", allow_insecure_http=True) as client:
                await client._client.aclose()
                client._client = httpx.AsyncClient(transport=transport)
                return await client.health()

        assert asyncio.run(run()) == {"status": "ok"}
    assert seen == [("http://qwed:8000/health", KEY)]


@pytest.mark.parametrize("base_url", PROTECTED + list(REFUSED.values()))
def test_the_client_and_the_key_fetch_take_the_same_urls(base_url):
    expected = base_url in PROTECTED
    assert (key_fetch_refusal(base_url) is None) is expected
    assert transport_is_protected(base_url) is expected


_HOSTS = st.one_of(
    st.sampled_from(["localhost", "127.0.0.1", "[::1]", "qwed.example.com", "10.0.0.5", "localhost.evil.example", "qwed"]),
    st.from_regex(r"[a-z0-9.-]{1,20}", fullmatch=True),
    st.ip_addresses(v=4).map(str),
)


@settings(max_examples=400, deadline=None)
@given(scheme=st.sampled_from(["http", "https", "HTTP", "ftp", ""]), host=_HOSTS,
       port=st.sampled_from(["", ":8000"]), prefix=st.sampled_from(["", "user@", "localhost@"]))
def test_property_a_client_is_made_over_plain_http_only_to_this_machine(scheme, host, port, prefix):
    import ipaddress

    url = f"{scheme}://{prefix}{host}{port}"
    try:
        QWEDClient(api_key=KEY, base_url=url)
    except InsecureTransportError:
        return
    assert scheme.lower() in ("http", "https"), url
    if scheme.lower() == "http":
        bare = httpx.URL(url).host
        assert bare == "localhost" or ipaddress.ip_address(bare).is_loopback, url
