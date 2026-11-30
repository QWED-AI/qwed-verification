"""validate_fetch_url refuses a host written with percent escapes or
characters outside ASCII (GHSA-5rmp-p632-6prf).

It read urlparse's hostname, which keeps %XX, so an address written with
escapes was not recognised as one, while urllib.request and requests decode
the host before they connect: http://%31%36%39.254.169.254/ passed and
fetched the cloud metadata address.
"""
import urllib.request

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.url_guard import _RedirectLimitHandler, validate_fetch_url


@pytest.mark.parametrize("url", [
    # The advisory's rows.
    "http://%31%36%39.254.169.254/latest/meta-data/",
    "http://%31%32%37.0.0.1:6379/",
    "http://%5b::ffff:a9fe:a9fe%5d/",
    # Other ways to write them.
    "http://%5B::1%5D/",
    "https://169%2e254%2e169%2e254/",
    "https://%2531%2536%2539.254.169.254/",
    "https://user:pw@%31%32%37.0.0.1/",
    "https://%31%30.0.0.1:8443/admin",
    "http://[fe80::1%25eth0]/",
    "https://evil%2eexample/",
    "https://" + "".join(chr(0xFF10 + int(d)) if d.isdigit() else d for d in "127.0.0.1") + "/",
    "https://m" + chr(0xFC) + "nchen.example/",
])
def test_an_escaped_or_non_ascii_host_is_refused(url):
    with pytest.raises(ValueError, match="percent-encoded or not ASCII"):
        validate_fetch_url(url)


@pytest.mark.parametrize("url", [
    "https://%31%36%39.254.169.254/",
    "https://%31%32%37.0.0.1/",
])
def test_it_is_refused_whatever_the_policy(url):
    with pytest.raises(ValueError):
        validate_fetch_url(url, allow_local=True)
    with pytest.raises(ValueError):
        validate_fetch_url(url, require_https=True)


@pytest.mark.parametrize("url", [
    "https://api.example.com/v1/config",
    "https://api.example.com/a%20b?q=%31%32%37",
    "https://user%40example.com:secret@api.example.com/",
    "https://xn--mnchen-3ya.example/",
    "https://api.example.com:8443/",
])
def test_a_plain_host_with_escapes_elsewhere_still_passes(url):
    assert validate_fetch_url(url) == url


def test_a_redirect_to_an_escaped_host_is_refused():
    handler = _RedirectLimitHandler(require_https=True)
    request = urllib.request.Request("https://api.example.com/config")
    with pytest.raises(ValueError, match="percent-encoded"):
        handler.redirect_request(request, None, 302, "Found", {}, "https://%31%36%39.254.169.254/latest/")


def test_an_escaped_webhook_is_not_used(monkeypatch):
    from qwed_new.core.alerting import AlertManager

    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://%31%36%39.254.169.254/hook")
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
