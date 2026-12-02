"""validate_fetch_url refuses a host part that a client could read as
another host (GHSA-5rmp-p632-6prf).

It read urlparse's hostname, which keeps %XX, so an address written with
escapes was not recognised as one, while urllib.request and requests decode
the host before they connect: http://%31%36%39.254.169.254/ passed and
fetched the cloud metadata address. The same holds for a backslash, where
requests ends the host and urlparse does not: in
https://169.254.169.254\\@evil.example/ urlparse reads evil.example and
requests connects to 169.254.169.254.
"""
import urllib.parse
import urllib.request

import pytest
import requests
import urllib3
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.url_guard import _RedirectLimitHandler, validate_fetch_url

NOT_PLAIN = "not plainly written"


def _with_login(login, rest, scheme="https"):
    """A URL with userinfo, built here so that no literal in this file holds
    a user:password@host connection string."""
    return f"{scheme}://{login}@{rest}"


@pytest.mark.parametrize("url", [
    # The advisory's rows.
    "http://%31%36%39.254.169.254/latest/meta-data/",
    "http://%31%32%37.0.0.1:6379/",
    "http://%5b::ffff:a9fe:a9fe%5d/",
    # Other ways to write them.
    "http://%5B::1%5D/",
    "https://169%2e254%2e169%2e254/",
    "https://%2531%2536%2539.254.169.254/",
    _with_login("user:pw", "%31%32%37.0.0.1/"),
    "https://%31%30.0.0.1:8443/admin",
    "http://[fe80::1%25eth0]/",
    "https://evil%2eexample/",
    "https://" + "".join(chr(0xFF10 + int(d)) if d.isdigit() else d for d in "127.0.0.1") + "/",
    "https://m" + chr(0xFC) + "nchen.example/",
    # A backslash: urlparse reads the host after the @, requests the one
    # before the backslash.
    "https://169.254.169.254\\@evil.example/hook",
    "https://0x7f.1\\@evil.example/hook",
    "https://127.0.0.1\\@evil.example/hook",
    "https://169.254.169.254\\\\@evil.example/hook",
    _with_login("user\\:pw", "evil.example/hook"),
    "https://evil.example\\@169.254.169.254/hook",
    "https://169.254.169.254\\/@evil.example/hook",
    # Whitespace and control characters, which urlparse drops or keeps.
    "https://169.254.169.254 @evil.example/hook",
    "https://169.254.169.254\t@evil.example/hook",
    "https://169.254.169.254\n@evil.example/hook",
    "https://169.254.169.254\x00@evil.example/hook",
    "https://api.example.com/a b",
    # Other characters a host never has.
    "https://169.254.169.254;x/",
    "https://api.example.com,evil.example/",
    "https://a@b@evil.example/",
    "https:///latest",
])
def test_a_host_part_that_is_not_plainly_written_is_refused(url):
    with pytest.raises(ValueError, match=NOT_PLAIN):
        validate_fetch_url(url)


@pytest.mark.parametrize("url", [
    "https://%31%36%39.254.169.254/",
    "https://%31%32%37.0.0.1/",
    "https://169.254.169.254\\@evil.example/",
])
def test_it_is_refused_whatever_the_policy(url):
    with pytest.raises(ValueError):
        validate_fetch_url(url, allow_local=True)
    with pytest.raises(ValueError):
        validate_fetch_url(url, require_https=True)


@pytest.mark.parametrize("url", [
    "https://api.example.com/v1/config",
    "https://api.example.com/a%20b?q=%31%32%37",
    _with_login("user%40example.com:pw", "api.example.com/"),
    _with_login("u;x,y+z!$&'()*=~:p", "api.example.com/"),
    "https://xn--mnchen-3ya.example/",
    "https://api.example.com:8443/",
    "https://api.example.com:/",
    "https://my_host.internal.example/",
    "https://[2001:db8::1]/x",
    "https://hooks.slack.com/services/T000/B000/xxxx",
    "https://api.example.com/path\\with\\backslash?q=a\\b",
])
def test_a_plain_host_with_escapes_elsewhere_still_passes(url):
    assert validate_fetch_url(url) == url


def test_a_redirect_to_a_host_that_is_not_plain_is_refused():
    handler = _RedirectLimitHandler(require_https=True)
    request = urllib.request.Request("https://api.example.com/config")
    for target in ("https://%31%36%39.254.169.254/latest/", "https://169.254.169.254\\@evil.example/latest/"):
        with pytest.raises(ValueError, match=NOT_PLAIN):
            handler.redirect_request(request, None, 302, "Found", {}, target)


@pytest.mark.parametrize("webhook", [
    "https://%31%36%39.254.169.254/hook",
    "https://169.254.169.254\\@hooks.slack.com/services/x",
])
def test_such_a_webhook_is_not_used(monkeypatch, webhook):
    from qwed_new.core.alerting import AlertManager

    monkeypatch.setenv("SLACK_WEBHOOK_URL", webhook)
    assert AlertManager().slack_webhook_url is None


_INTERNAL = ["169.254.169.254", "127.0.0.1", "10.0.0.1", "192.168.1.1", "[::1]", "[::ffff:a9fe:a9fe]", "metadata.example"]


@settings(max_examples=200, deadline=None)
@given(
    host=st.sampled_from(_INTERNAL),
    escaped=st.lists(st.booleans(), min_size=20, max_size=20),
    upper=st.booleans(),
    scheme=st.sampled_from(["http", "https"]),
    userinfo=st.sampled_from(["", "u@", "u:p@"]),
    port=st.sampled_from(["", ":80", ":6379"]),
)
def test_a_host_with_any_character_escaped_is_refused(host, escaped, upper, scheme, userinfo, port):
    chars = list(host)
    if not any(escaped[: len(chars)]):
        escaped = [True] + escaped[1:]
    form = "%{:02X}" if upper else "%{:02x}"
    written = "".join(form.format(ord(c)) if escaped[i % len(escaped)] else c for i, c in enumerate(chars))
    with pytest.raises(ValueError):
        validate_fetch_url(f"{scheme}://{userinfo}{written}{port}/x", allow_local=True)


def _requests_host(url):
    """The host requests connects to, or None when it refuses the URL."""
    try:
        prepared = requests.Request("POST", url).prepare().url
    except requests.exceptions.RequestException:
        return None
    return (urllib3.util.parse_url(prepared).host or "").strip("[]").lower()


# The parts an authority is made of, and the characters clients disagree on.
_PIECES = st.sampled_from([
    "169.254.169.254", "127.0.0.1", "evil.example", "api.example.com", "[::1]", "u", "p",
    "@", ":", "\\", "/", "%", "%40", "%5c", ";", ",", "+", "#", "?", " ", "\t", ".", "-", "_", "~", "[", "]",
])


@settings(max_examples=500, deadline=None)
@given(pieces=st.lists(_PIECES, min_size=1, max_size=8), scheme=st.sampled_from(["http", "https"]))
def test_a_url_it_passes_names_the_host_every_client_connects_to(pieces, scheme):
    url = f"{scheme}://{''.join(pieces)}/x"
    try:
        validate_fetch_url(url, allow_local=True)
    except ValueError:
        return
    connected = _requests_host(url)
    assert connected is None or connected == (urllib.parse.urlsplit(url).hostname or "").lower()
