"""SSRF guard for operator-supplied fetch URLs (issue #423).

Both call sites are operator-controlled today (local CLI provider import,
operator-configured Slack webhook), so this is defense-in-depth: cheap
checks that stay correct if either path is ever exposed to untrusted input.

Design notes (read before weakening anything here):
- No DNS resolution, ever. Resolving hostnames would make offline and
  mocked use hang or fail, and cannot stop DNS-rebinding anyway. Only
  *literal* IP hosts are inspected; DNS names pass through (documented
  residual — see below).
- An IPv6 address that carries an IPv4 one is judged by both (issue #536).
  A network can have its own NAT64 prefix (RFC 6052), which this module
  cannot know: an address under such a prefix is judged as written.
- Redirect targets are re-validated per hop, which closes the classic
  "clean initial URL, dirty redirect" bypass for literal-IP targets.
- Residual risks, accepted for operator-only callers: DNS names are not
  resolved (rebinding possible if a path ever takes untrusted input), and
  non-IP allow decisions rely on scheme + redirect caps only.
"""

import contextlib
import ipaddress
import re
import urllib.error
import urllib.parse
import urllib.request

# The authority of a fetch URL as every client reads it alike: userinfo of
# RFC 3986 characters, a host of ASCII letters, digits, dots, hyphens and
# underscores or a bracketed IPv6 address, and a numeric port. Anything else
# there is read one way by urlparse and another by the client that connects
# (GHSA-5rmp-p632-6prf): urllib.request and requests decode a percent escape
# in the host, and requests ends the host at a backslash, so
# ``https://169.254.169.254\\@evil.example/`` names evil.example here and
# reaches 169.254.169.254 there.
_PLAIN_AUTHORITY = re.compile(
    r"(?:[A-Za-z0-9._~%!$&'()*+,;=:-]*@)?(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]*)?"
)

#: Maximum redirects followed per fetch. urllib sets no bound itself, so an
#: adversarial redirect loop would otherwise recurse until RecursionError
#: (or stall per-hop timeouts indefinitely).
MAX_REDIRECTS = 5

#: Cloud metadata endpoints: never fetchable, even with allow_local.
#: (Suppression rationale for the hardcoded-address rule below: these are
#: IETF/cloud-reserved endpoints, not deployment config.)
_ALWAYS_BLOCKED_IPS = (
    ipaddress.ip_address("169.254.169.254"),  # NOSONAR
    ipaddress.ip_address("100.100.100.200"),  # NOSONAR
    ipaddress.ip_address("fd00:ec2::254"),  # NOSONAR AWS IPv6 metadata
)

#: NAT64 for local use (RFC 8215).
_LOCAL_NAT64 = ipaddress.ip_network("64:ff9b:1::/48")  # NOSONAR

#: Ranges rejected unless allow_local=True (loopback, link-local, private,
#: unspecified). Local-dev profiles that genuinely fetch from these ranges
#: must opt in explicitly per call site.
#: (Suppression rationale as above: IETF-reserved ranges per RFC
#: 1122/3927/1918/6598; allow_local is the intentional override.)
_LOCAL_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),  # NOSONAR
    ipaddress.ip_network("10.0.0.0/8"),  # NOSONAR
    ipaddress.ip_network("172.16.0.0/12"),  # NOSONAR
    ipaddress.ip_network("192.168.0.0/16"),  # NOSONAR
    ipaddress.ip_network("100.64.0.0/10"),  # NOSONAR shared (CGNAT), not globally reachable
    ipaddress.ip_network("169.254.0.0/16"),  # NOSONAR
    ipaddress.ip_network("0.0.0.0/8"),  # NOSONAR
    ipaddress.ip_network("::1/128"),  # NOSONAR
    ipaddress.ip_network("fe80::/10"),  # NOSONAR
    ipaddress.ip_network("::/128"),  # NOSONAR
    ipaddress.ip_network("fc00::/7"),  # NOSONAR
    _LOCAL_NAT64,
)

#: IPv6 ranges whose last 32 bits are an IPv4 address.
_IPV4_IN_LAST_BITS = (
    ipaddress.ip_network("::/96"),  # NOSONAR IPv4-compatible (RFC 4291)
    ipaddress.ip_network("::ffff:0:0/96"),  # NOSONAR IPv4-mapped (RFC 4291)
    ipaddress.ip_network("::ffff:0:0:0/96"),  # NOSONAR IPv4-translated (RFC 2765)
    ipaddress.ip_network("64:ff9b::/96"),  # NOSONAR NAT64 (RFC 6052)
)


def _literal_ip(host: str):
    """Parsed IP for literal-IP hosts, else None (no DNS is performed).

    Beyond dotted quads, resolvers accept decimal ("2852039166"),
    hexadecimal ("0xa9fea9fe"), octal ("0251.0376.0251.0376"), and
    shortened ("127.1", "169.254.43518") IPv4 forms — all of which must
    be judged, or a blocked address slips through in disguise. Parsed
    manually (not via socket.inet_aton, whose accepted forms vary by
    platform) so the guard behaves identically everywhere. A dot at the end
    makes no difference: ``127.0.0.1.`` is 127.0.0.1 to a WHATWG URL parser.
    """
    host = host.rstrip(".")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _alt_ipv4_literal(host)


def _embedded_ipv4(addr) -> list:
    """The IPv4 addresses an IPv6 address can carry, for a gateway or a tunnel
    to send the packet on to: ``::ffff:169.254.169.254`` and
    ``64:ff9b::a9fe:a9fe`` both lead to 169.254.169.254."""
    if addr.version == 4:
        return []
    value = int(addr)
    last = value & 0xFFFFFFFF
    found = []
    if any(addr in net for net in _IPV4_IN_LAST_BITS):
        found.append(last)
    if addr.sixtofour is not None:  # 2002::/16 (RFC 3056)
        found.append(int(addr.sixtofour))
    if addr.teredo is not None:  # 2001::/32, a server and a client (RFC 4380)
        found.extend(int(part) for part in addr.teredo)
    # ISATAP: 0:5efe or 200:5efe before the IPv4 address, under any prefix
    # (RFC 5214).
    if (value >> 32) & 0xFDFFFFFF == 0x5EFE:
        found.append(last)
    if addr in _LOCAL_NAT64:
        # The network chooses a prefix of 48, 56, 64 or 96 bits, and the IPv4
        # address follows it, without bits 64 to 71 (RFC 6052, 2.2).
        found += [
            (value >> 64 & 0xFFFF) << 16 | value >> 40 & 0xFFFF,
            (value >> 64 & 0xFF) << 24 | value >> 32 & 0xFFFFFF,
            value >> 24 & 0xFFFFFFFF,
            last,
        ]
    return [ipaddress.IPv4Address(number) for number in found]


def _alt_ipv4_literal(host: str):
    """Resolver-style IPv4 for disguise forms, else None.

    One to four dot-separated parts; each part decimal, 0x-hex, or
    0-octal; the last part fills all remaining bytes with C-style range
    checks per part count. Anything else (including invalid octal like
    "09" or out-of-range parts) is not a numeric literal — resolvers
    send it to DNS, and so do we.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    nums = []
    for part in parts:
        low = part.lower()
        try:
            if low == "0x":  # 0 to a WHATWG URL parser: 127.0x.0x.1
                nums.append(0)
            elif low.startswith("0x"):
                nums.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                nums.append(int(part, 8))
            elif part.isdigit():
                nums.append(int(part))
            else:
                return None
        except ValueError:
            return None
    limits = {
        1: (0xFFFFFFFF,),
        2: (0xFF, 0xFFFFFF),
        3: (0xFF, 0xFF, 0xFFFF),
        4: (0xFF, 0xFF, 0xFF, 0xFF),
    }[len(nums)]
    if any(n < 0 or n > lim for n, lim in zip(nums, limits)):
        return None
    value = nums[-1]
    for i, n in enumerate(nums[:-1]):
        value |= n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def validate_fetch_url(url: str, *, allow_local: bool = False, require_https: bool = False) -> str:
    """Reject fetch URLs that must never be retrieved. Returns url unchanged.

    Raises:
        ValueError: a scheme that is not allowed (non-http(s) always; also
            http:// when require_https=True), a host part that is not
            plainly written (a percent escape, a backslash, a character
            outside ASCII; whitespace or a control character anywhere in the
            URL), or a literal-IP host in a blocked range (metadata
            endpoints always; loopback/link-local/private unless
            allow_local=True). An IPv6 address that carries an IPv4 one is
            refused when either of the two is in such a range.

    require_https rejects http:// as well. It must be threaded through every
    redirect hop, not just the initial URL: an https start URL that 3xx-redirects
    to http:// would otherwise be fetched in cleartext, re-opening the MITM the
    https requirement exists to close (#229).
    """
    parsed = urllib.parse.urlparse(url)
    if require_https:
        if parsed.scheme != "https":
            raise ValueError(
                f"Refusing non-https fetch URL (scheme '{parsed.scheme}'): https "
                "is required, including across redirects, to prevent MITM."
            )
    elif parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http/https allowed."
        )
    # The host part must be written so that every client reads the same host
    # (_PLAIN_AUTHORITY). No registered hostname needs a percent sign, a
    # backslash or a character outside ASCII (punycode is ASCII). urlparse
    # drops tabs and newlines before it parses, so whitespace and control
    # characters are refused in the whole URL.
    if any(ch <= " " or ch == "\x7f" for ch in url) or not _PLAIN_AUTHORITY.fullmatch(parsed.netloc):
        raise ValueError(
            "Refusing a fetch URL whose host part is not plainly written: a percent escape, "
            "a backslash, a space or a character outside ASCII lets a client reach another host."
        )
    host = (parsed.hostname or "").strip("[]")
    addr = _literal_ip(host) if host else None
    if addr is None:
        return url
    judged = [addr, *_embedded_ipv4(addr)]
    if any(each in _ALWAYS_BLOCKED_IPS for each in judged):
        raise ValueError(f"Refusing to fetch cloud metadata address '{host}'.")
    # Version-filtered: v4/v6 mismatches never match, and filtering states
    # the invariant explicitly instead of relying on __contains__ to do so.
    if not allow_local and any(
        each in net for each in judged for net in _LOCAL_NETWORKS if net.version == each.version
    ):
        raise ValueError(f"Refusing to fetch non-public address '{host}'.")
    return url


class _RedirectLimitHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler with a hop bound and per-hop revalidation."""

    max_redirects = MAX_REDIRECTS

    def __init__(self, allow_local: bool = False, require_https: bool = False):
        self.allow_local = allow_local
        self.require_https = require_https

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        count = getattr(req, "_qwed_redirects", 0) + 1
        if count > self.max_redirects:
            raise urllib.error.HTTPError(
                newurl, code, "Too many redirects (QWED cap)", headers, fp
            )
        # Re-validate every hop with the caller's policy: a clean start URL
        # must not launder a blocked literal-IP target — or, when
        # require_https is set, an http:// downgrade — through a redirect.
        validate_fetch_url(newurl, allow_local=self.allow_local, require_https=self.require_https)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            new_req._qwed_redirects = count
        return new_req


@contextlib.contextmanager
def limited_redirects(allow_local: bool = False, require_https: bool = False):
    """Activate the redirect-limiting opener for one fetch only.

    Installs a process-global opener around the call and restores the
    previous one afterwards, so the standard
    ``urllib.request.urlopen(...)`` call path — and the test mocks that
    patch it — keeps working unchanged. Single-threaded CLI use only.

    Pass require_https=True to reject any redirect hop that downgrades to
    http:// (see validate_fetch_url).
    """
    opener = urllib.request.build_opener(_RedirectLimitHandler(allow_local, require_https))
    previous = urllib.request._opener
    urllib.request.install_opener(opener)
    try:
        yield
    finally:
        urllib.request.install_opener(previous)
