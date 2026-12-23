"""#852: with HTTP_PROXY or ALL_PROXY set, or a proxy in the system settings,
httpx sent the requests for http://localhost to that proxy in clear text, API
key and query included, and took the attestation keys from it. They now go
straight to this machine, from the clients and from the CLI."""

import asyncio
import ipaddress
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from click.testing import CliRunner
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_sdk import QWEDAsyncClient, QWEDClient, cli, cli_audit
from qwed_sdk.attestation import direct_if_local

KEY = secrets.token_hex(8)
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


class _Handler(BaseHTTPRequestHandler):
    """Keeps every request, and gives each the same answer."""

    protocol_version = "HTTP/1.1"

    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.seen.append((f"{self.command} {self.path}", str(self.headers) + body))
        answer = json.dumps({
            "status": "VERIFIED", "keys": [], "access_token": "t", "key": "qwed_live_x", "checkpoint": "c",
            "identity": {},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_POST = _answer

    def do_CONNECT(self):
        self.server.seen.append((f"CONNECT {self.path}", str(self.headers)))
        self.send_error(502)

    def log_message(self, *args):
        """Quiet."""


def _serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def server():
    made = _serve()
    yield made
    made.shutdown()
    made.server_close()


@pytest.fixture
def proxy(monkeypatch):
    """A proxy that no variable names yet."""
    for name in PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    made = _serve()
    made.url = f"http://127.0.0.1:{made.server_port}"
    yield made
    made.shutdown()
    made.server_close()


def _in_the_system_settings(monkeypatch, proxy):
    # What Windows and macOS keep, as urllib reads it for httpx.
    monkeypatch.setattr("httpx._utils.getproxies", lambda: {"http": proxy.url, "https": proxy.url})


SET_BY = {
    "HTTP_PROXY": lambda patch, proxy: patch.setenv("HTTP_PROXY", proxy.url),
    "http_proxy": lambda patch, proxy: patch.setenv("http_proxy", proxy.url),
    "ALL_PROXY": lambda patch, proxy: patch.setenv("ALL_PROXY", proxy.url),
    "all_proxy": lambda patch, proxy: patch.setenv("all_proxy", proxy.url),
    "system settings": _in_the_system_settings,
}

# One request the client sends with the key, by each method that sends its own.
CALLS = {
    "health": lambda client: client.health(),
    "verify": lambda client: client.verify("the-query"),
    "verify_math": lambda client: client.verify_math("the-query"),
    "verify_code": lambda client: client.verify_code("the-query"),
    "get_jwks": lambda client: client.get_jwks(),
}


def _call(client_class, calls, base_url, **options):
    if client_class is QWEDClient:
        with QWEDClient(api_key=KEY, base_url=base_url, timeout=10, **options) as client:
            for call in calls:
                call(client)
        return

    async def run():
        async with QWEDAsyncClient(api_key=KEY, base_url=base_url, timeout=10, **options) as client:
            for call in calls:
                await call(client)

    asyncio.run(run())


@pytest.mark.parametrize("client_class", [QWEDClient, QWEDAsyncClient])
@pytest.mark.parametrize("set_by", SET_BY.values(), ids=SET_BY.keys())
def test_a_client_of_this_machine_does_not_use_the_proxy(client_class, set_by, server, proxy, monkeypatch):
    set_by(monkeypatch, proxy)
    _call(client_class, CALLS.values(), f"http://localhost:{server.server_port}")
    assert proxy.seen == []
    assert len(server.seen) == len(CALLS)
    assert sum(KEY in request for _line, request in server.seen) == len(CALLS) - 1  # not get_jwks


@pytest.mark.parametrize("client_class", [QWEDClient, QWEDAsyncClient])
@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "127.0.0.1", "user@localhost"])
@pytest.mark.parametrize("options", [{}, {"allow_insecure_http": True}], ids=["default", "allowed"])
def test_every_name_of_this_machine_is_asked_directly(client_class, host, options, server, proxy, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", proxy.url)
    _call(client_class, [CALLS["health"]], f"http://{host}:{server.server_port}/", **options)
    assert proxy.seen == []
    assert [line for line, _request in server.seen] == ["GET /health"]


@pytest.mark.parametrize("client_class", [QWEDClient, QWEDAsyncClient])
@pytest.mark.parametrize("host", ["127.5.5.5", "[::1]"])
def test_other_loopback_addresses_are_not_asked_through_the_proxy(client_class, host, proxy, monkeypatch):
    # Nothing need listen there: on main the proxy got the request, and answered it.
    monkeypatch.setenv("HTTP_PROXY", proxy.url)
    monkeypatch.setenv("ALL_PROXY", proxy.url)
    with pytest.raises(httpx.HTTPError):
        _call(client_class, [CALLS["health"]], f"http://{host}:1")
    assert proxy.seen == []


@pytest.mark.parametrize("client_class", [QWEDClient, QWEDAsyncClient])
def test_https_still_goes_through_the_proxy(client_class, proxy, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy.url)
    for host in ("qwed.example.com", "localhost"):
        with pytest.raises(httpx.HTTPError):
            _call(client_class, [CALLS["health"]], f"https://{host}:8443")
        line, headers = proxy.seen.pop()
        # Asked for a tunnel only: the proxy sees no key.
        assert line == f"CONNECT {host}:8443"
        assert KEY not in headers
        assert proxy.seen == []


@pytest.mark.parametrize("client_class", [QWEDClient, QWEDAsyncClient])
def test_plain_http_to_another_machine_still_uses_the_proxy_where_it_is_allowed(client_class, proxy, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", proxy.url)
    _call(client_class, [CALLS["health"]], "http://qwed.example.com", allow_insecure_http=True)
    assert [line for line, _request in proxy.seen] == ["GET http://qwed.example.com/health"]


@pytest.mark.parametrize("client_class", [QWEDClient, QWEDAsyncClient])
@pytest.mark.parametrize("url", ["http://localhost:8000", "https://qwed.example.com", "http://qwed.example.com"])
def test_the_base_url_of_a_client_cannot_be_changed(client_class, url):
    # The check of the URL, the proxy choice and the cached keys were made
    # for the first one: a request to another would go out without them.
    client = client_class(api_key=KEY, base_url="https://first.example.com/")
    with pytest.raises(AttributeError):
        client.base_url = url
    assert client.base_url == "https://first.example.com"


def _checkpoint(server, tmp_path):
    output = tmp_path / "checkpoint.json"
    result = CliRunner().invoke(
        cli_audit.audit, ["checkpoint", "--server", server, "--token", "the-token", "--output", str(output)]
    )
    assert result.exit_code == 0, result.output


def _refused_identity(server, _tmp_path):
    # The server proves nothing; what matters is that it was the one asked.
    with pytest.raises(RuntimeError, match="server identity check failed"):
        cli._verify_server_identity(server, "jwt", "lookup", "nonce")


CLI_CALLS = {
    "health": (lambda server, _tmp: cli._check_server_health(server), ["GET /health"]),
    "signup": (
        lambda server, _tmp: cli._bootstrap_api_key(server, "Acme", ("owner@example.com", "the-password")),
        ["POST /auth/signup", "POST /auth/api-keys"],
    ),
    "identity": (_refused_identity, ["GET /health/identity?nonce=nonce"]),
    "context keys": (
        lambda server, _tmp: cli._context_attestation_refusal(
            {"spec_version": "1.1", "attestation": "x.y.z"}, None, server
        ),
        ["GET /.well-known/jwks.json"],
    ),
    "audit keys": (lambda server, _tmp: cli_audit._keys(None, server), ["GET /.well-known/jwks.json"]),
    "audit checkpoint": (_checkpoint, ["GET /audit/checkpoint"]),
}


@pytest.mark.parametrize("call, expected", CLI_CALLS.values(), ids=CLI_CALLS.keys())
@pytest.mark.parametrize("set_by", SET_BY.values(), ids=SET_BY.keys())
def test_the_cli_does_not_send_what_is_for_this_machine_to_the_proxy(
    call, expected, set_by, server, proxy, monkeypatch, tmp_path
):
    set_by(monkeypatch, proxy)
    call(f"http://localhost:{server.server_port}", tmp_path)
    assert proxy.seen == []
    assert [line for line, _request in server.seen] == expected


@pytest.mark.parametrize("url", ["", "http://", "http:/", "localhost:8000", "http://[::1", "ftp://localhost", None, 1])
def test_a_url_that_is_not_plain_http_to_this_machine_changes_nothing(url):
    # No error either: the caller's own check, or httpx, says what is wrong.
    assert direct_if_local(url) == {}


def _is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_HOSTS = st.one_of(
    st.sampled_from([
        "localhost", "LocalHost", "127.0.0.1", "127.5.5.5", "[::1]", "[0:0:0:0:0:0:0:1]", "\uff4cocalhost",
        "localhost.", "localhost.evil.example", "evil-localhost", "l\u043ecalhost", "localhost\u200b", "127.1",
        "2130706433", "0.0.0.0", "[::]", "10.0.0.5", "qwed.example.com",
    ]),
    st.from_regex(r"[a-z0-9.-]{1,20}", fullmatch=True),
    st.ip_addresses(v=4).map(str),
    st.ip_addresses(v=6).map(lambda address: f"[{address}]"),
)


@settings(max_examples=400, deadline=None)
@given(scheme=st.sampled_from(["http", "https", "HTTP", "HTTPS", "ftp", ""]), host=_HOSTS,
       port=st.sampled_from(["", ":", ":8000"]), prefix=st.sampled_from(["", "user@", "localhost@", "localhost:80@"]),
       path=st.sampled_from(["", "/", "/@localhost", "?a=localhost", "#localhost"]))
def test_property_plain_http_is_direct_to_this_machine_and_only_there(scheme, host, port, prefix, path):
    url = f"{scheme}://{prefix}{host}{port}{path}"
    try:
        asked = httpx.URL(url).host
    except httpx.InvalidURL:
        asked = ""
    here = scheme.lower() == "http" and (asked == "localhost" or _is_loopback(asked))
    assert direct_if_local(url) == ({"trust_env": False} if here else {}), url
