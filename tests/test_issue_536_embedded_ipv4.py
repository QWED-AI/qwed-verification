"""validate_fetch_url judges the IPv4 address that an IPv6 address carries,
and an IPv4 address with a dot at the end (issue #536).

Only ``::ffff:a.b.c.d`` was unwrapped, so http://[64:ff9b::a9fe:a9fe]/, which a
NAT64 gateway sends to 169.254.169.254, passed, and http://127.0.0.1./ passed
as a name.
"""
import ipaddress
import re
import urllib.request

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.url_guard import _RedirectLimitHandler, validate_fetch_url

REFUSED = "metadata address|non-public address"


def _refused(host, **policy):
    try:
        validate_fetch_url(f"https://{host}/x", **policy)
    except ValueError as error:
        assert re.search(REFUSED, error.args[0])
        return True
    return False


# How each kind of address holds an IPv4 one, as its RFC draws it. Written
# apart from the code under test: *v4* is the 32-bit number, the result the
# 128-bit one.
FORMS = {
    "compatible": lambda v4: v4,
    "mapped": lambda v4: 0xFFFF << 32 | v4,
    "translated": lambda v4: 0xFFFF << 48 | v4,
    "nat64": lambda v4: 0x0064_FF9B << 96 | v4,
    "6to4": lambda v4: 0x2002 << 112 | v4 << 80 | 1,
    "teredo client": lambda v4: 0x2001_0000 << 96 | 0x0808_0808 << 64 | v4 ^ 0xFFFF_FFFF,
    "teredo server": lambda v4: 0x2001_0000 << 96 | v4 << 64 | 0x0808_0808 ^ 0xFFFF_FFFF,
    "isatap": lambda v4: 0x2606_4700 << 96 | 0x0000_5EFE << 32 | v4,
    "isatap, global": lambda v4: 0x2606_4700 << 96 | 0x0200_5EFE << 32 | v4,
}
# RFC 6052, 2.2: the address follows a prefix of 48, 56, 64 or 96 bits, and
# bits 64 to 71 are zero.
_LOCAL = 0x0064_FF9B_0001 << 80
LOCAL_NAT64_FORMS = {
    48: lambda v4: _LOCAL | v4 >> 16 << 64 | (v4 & 0xFFFF) << 40,
    56: lambda v4: _LOCAL | 0xAB << 72 | v4 >> 24 << 64 | (v4 & 0xFF_FFFF) << 32,
    64: lambda v4: _LOCAL | 0xABCD << 64 | v4 << 24,
    96: lambda v4: _LOCAL | 0xABCD << 64 | v4,
}
WRITTEN = {
    "short": str,
    "in full": lambda address: address.exploded,
    "upper case": lambda address: str(address).upper(),
    "dotted end": lambda address: address.exploded[:30] + str(ipaddress.IPv4Address(int(address) & 0xFFFF_FFFF)),
}

METADATA = ("169.254.169.254", "100.100.100.200")
INTERNAL = ("127.0.0.1", "10.0.0.1", "172.16.9.9", "192.168.1.20", "100.64.0.1", "169.254.0.1", "0.0.0.1")
PUBLIC = ("8.8.8.8", "1.1.1.1", "172.32.0.1", "11.0.0.1", "169.253.255.255", "126.255.255.255")


def _host(form, text, written="short"):
    return f"[{WRITTEN[written](ipaddress.IPv6Address(form(int(ipaddress.IPv4Address(text)))))}]"


@pytest.mark.parametrize("host", [
    # The rows of the issue.
    "[::127.0.0.1]",
    "[::169.254.169.254]",
    "[64:ff9b::a9fe:a9fe]",
    "[64:ff9b::a00:1]",
    "[2002:a9fe:a9fe::]",
    "127.0.0.1.",
    "169.254.169.254.",
    "[::ffff:127.0.0.1]",
    "0177.0.0.1",
    # Other ways to write them.
    "[0:0:0:0:0:0:127.0.0.1]",
    "[::ffff:0:127.0.0.1]",
    "[64:FF9B::10.0.0.1]",
    "[2001:0:7f00:1::1]",
    "[2606:4700::5efe:10.0.0.1]",
    "127.1.",
    "2130706433.",
    "0x7f000001.",
    "0X7F.1.",
    "0177.0.0.1.",
    "127.0.0.1..",
    # A hexadecimal number without digits, which a WHATWG URL parser reads as 0.
    "0x",
    "0x.",
    "0X.",
    "127.0x.0x.1",
    "0x7f.0x.1.",
    "10.0x.1",
    "0x.1.1.1",
    # The range is not for the public internet, whatever follows.
    "[64:ff9b:1::]",
    "[64:ff9b:1::808:808]",
    "[64:ff9b:1:ffff:ffff:ffff:ffff:ffff]",
    # An IPv4 address that is public, in an IPv6 address that is not.
    "[fe80::5efe:8.8.8.8]",
    "[fd00::200:5efe:8.8.8.8]",
])
def test_an_internal_address_is_refused_in_each_form(host):
    assert _refused(host)
    assert _refused(f"user@{host}:8443")
    assert _refused(host, require_https=True)


@pytest.mark.parametrize("written", WRITTEN)
@pytest.mark.parametrize("form", FORMS)
def test_the_embedded_address_decides(form, written):
    for text in METADATA + INTERNAL:
        assert _refused(_host(FORMS[form], text, written)), text
    for text in PUBLIC:
        assert not _refused(_host(FORMS[form], text, written)), text


@pytest.mark.parametrize("form", FORMS)
def test_allow_local_lets_an_internal_address_through_but_not_metadata(form):
    for text in METADATA:
        assert _refused(_host(FORMS[form], text), allow_local=True), text
    for text in INTERNAL + PUBLIC:
        assert not _refused(_host(FORMS[form], text), allow_local=True), text


@pytest.mark.parametrize("prefix", LOCAL_NAT64_FORMS)
def test_metadata_behind_a_local_nat64_prefix_of_each_length(prefix):
    form = LOCAL_NAT64_FORMS[prefix]
    for text in METADATA:
        assert _refused(_host(form, text))
        assert _refused(_host(form, text), allow_local=True)
    assert _refused(_host(form, "8.8.8.8"))
    assert not _refused(_host(form, "10.0.0.1"), allow_local=True)


@pytest.mark.parametrize("text", METADATA)
def test_metadata_with_a_dot_at_the_end_is_refused_with_allow_local(text):
    assert _refused(f"{text}.", allow_local=True)
    assert _refused(f"{int(ipaddress.IPv4Address(text))}.", allow_local=True)


@pytest.mark.parametrize("host", [
    "[2001:4860:4860::8888]",
    "[2606:4700::1111]",
    "[2001:db8::1]",
    # One bit away from a form that carries an address.
    "[64:ff9b:0:0:0:1:a9fe:a9fe]",
    "[64:ff9b:2::a9fe:a9fe]",
    "[64:ff9a::a9fe:a9fe]",
    "[2003:a9fe:a9fe::]",
    "[2001:1:7f00:1::1]",
    "[::fffe:0:127.0.0.1]",
    "[::1:0:0:127.0.0.1]",
    "[2606:4700::5eff:127.0.0.1]",
    "[2606:4700::100:5efe:127.0.0.1]",
    "8.8.8.8",
    "8.8.8.8.",
    "example.com",
    "example.com.",
    "10.example.com",
    "127.0.0.1.example.com",
    "127.0.0.1.example.com.",
    # Not a number to a resolver, so a name, with or without the dot.
    "09.",
    "1.2.3.4.5.",
    "300.1.1.1.",
    "0xg.",
    "0x-1.",
    "0x.example.com",
    "8.0x.0x.8",
])
def test_a_public_address_and_a_name_still_pass(host):
    url = f"https://{host}/x"
    assert validate_fetch_url(url) == url


def test_a_redirect_to_such_an_address_is_refused():
    handler = _RedirectLimitHandler(require_https=True)
    request = urllib.request.Request("https://api.example.com/config")
    for host in ("[64:ff9b::a9fe:a9fe]", "[2002:7f00:1::1]", "127.0.0.1."):
        with pytest.raises(ValueError, match=REFUSED):
            handler.redirect_request(request, None, 302, "Found", {}, f"https://{host}/latest/")


@pytest.mark.parametrize("host", ["[64:ff9b::a9fe:a9fe]", "[::127.0.0.1]", "127.0.0.1."])
def test_a_webhook_at_such_an_address_is_not_used(monkeypatch, host):
    from qwed_new.core.alerting import AlertManager

    monkeypatch.setenv("SLACK_WEBHOOK_URL", f"https://{host}/hook")
    assert AlertManager().slack_webhook_url is None


@settings(max_examples=400, deadline=None)
@given(
    number=st.integers(0, 2**32 - 1) | st.sampled_from([int(ipaddress.IPv4Address(a)) for a in METADATA + INTERNAL + PUBLIC]),
    form=st.sampled_from(sorted(FORMS)),
    written=st.sampled_from(sorted(WRITTEN)),
    allow_local=st.booleans(),
)
def test_an_ipv6_form_is_judged_as_the_ipv4_address_it_carries(number, form, written, allow_local):
    plain = str(ipaddress.IPv4Address(number))
    expected = _refused(plain, allow_local=allow_local)
    assert _refused(f"{plain}.", allow_local=allow_local) == expected
    assert _refused(_host(FORMS[form], plain, written), allow_local=allow_local) == expected
