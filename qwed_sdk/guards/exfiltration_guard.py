"""
ExfiltrationGuard: Runtime Data Exfiltration Protection.

Prevents compromised agents from sending sensitive data (PII, credentials,
internal documents) to unauthorized endpoints. Acts as a runtime control
policy layer between the agent's tool calls and external APIs.

Addresses the "if the agent does get tricked" scenario — even if an MCP
tool or prompt injection succeeds, the data cannot leave your infrastructure.
"""
import logging
import re
import unicodedata
from itertools import product
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlparse

from qwed_new.guards.canonical_text import decoded_json, reading_copies
from qwed_new.guards.run_search import RunSearch

logger = logging.getLogger(__name__)

# --- Audit Constants ---
AUDIT_ISSUE = "irac.issue"
AUDIT_RULE = "irac.rule"
AUDIT_APP = "irac.application"
AUDIT_CONCL = "irac.conclusion"

# A host part that is a bracketed IPv6 address (with a zone, if any) and an
# optional port, and nothing else (GHSA-3qh3-x222-q2jj).
_BRACKETED_HOST = re.compile(r"\[[0-9A-Fa-f:.]+(?:%25[0-9A-Za-z._~-]+)?\](?::[0-9]*)?")


# --- PII Detection Patterns ---

_PII_PATTERNS: Dict[str, re.Pattern] = {
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    # Credit card: contiguous digits only. Formatted numbers are caught by
    # normalising the payload in _scan_payload_for_pii, and numbers inside
    # other text by _CARD_IN_TEXT.
    "CREDIT_CARD": re.compile(
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|"           # Visa
        r"5[1-5][0-9]{14}|"                         # MasterCard
        r"3[47][0-9]{13}|"                          # Amex
        r"6(?:011|5[0-9]{2})[0-9]{12})\b"           # Discover
    ),
    "EMAIL": re.compile(
        # [A-Za-z]{2,} — no pipe inside char class
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    ),
    "PHONE_US": re.compile(
        r"\b(?:\+1\s?)?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}\b"
    ),
    # PASSPORT: opt-in only — too broad by default (matches version strings etc.)
    # Enable via pii_checks=[..., 'PASSPORT'] in ExfiltrationGuard.__init__
    "PASSPORT": re.compile(
        # Refactored for ReDoS safety: avoid overlapping quantifiers.
        # Requires at least one separator char ([:\s]) before the number.
        r"\bpassport(?:[\s#]+(?:no|number|#))?[:\s]+[a-z]{1,2}\d{6,9}\b",
        re.IGNORECASE,
    ),
    # (?:[A-Z0-9]{1}){0,16} avoids matching the empty string
    "IBAN": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]{1}){0,16}\b"),
    # AKIA = long-term, ASIA = temporary/session credentials
    "AWS_ACCESS_KEY": re.compile(r"\b(?:AKIA|ASIA)[A-Z\d]{16}\b"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    # \- is a literal hyphen; use - at end of class. a-z covers A-Z with IGNORECASE.
    "JWT": re.compile(r"\beyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+\b", re.IGNORECASE),
    "BEARER_TOKEN": re.compile(r"Bearer\s+[a-z0-9_.-]{20,}", re.IGNORECASE),
}

# Patterns re would retry at every position of a long run, in quadratic
# time: searched without repeating a failed attempt along the run
# (GHSA-v3m4). An email's local part needs the "@" after it, a JWT's first
# segment the ".", and neither run holds that character.
_PII_PATTERNS["EMAIL"] = RunSearch(
    _PII_PATTERNS["EMAIL"], r"\b(?=[A-Za-z0-9._%+\-])", r"[A-Za-z0-9._%+\-]*"
)
_PII_PATTERNS["JWT"] = RunSearch(_PII_PATTERNS["JWT"], r"\beyJ", r"[a-z0-9_-]*")

# --- The same data inside other text ---
#
# The patterns above ask for a word boundary ("\b") around a match, and a
# letter, a digit or "_" next to it is not one: "ssn_123-45-6789". The
# CREDIT_CARD pattern is searched in the text with its spaces and hyphens
# removed, which joins a number to the words around it
# ("Card4111111111111111"). So these types are searched for a second time, in
# the text as it is, with only the neighbours refused that would make it
# something else. What a pattern above finds is still reported.

_DASHES = r"\-\u2010-\u2015\u2212"
_GAP = rf"[\s{_DASHES}]{{0,3}}"
_MARKED_GAP = rf"[\s{_DASHES}._/]{{1,3}}"

# Cards in the groups printed on them: 4-4-4-4, and 4-6-5 (or 4-4-4-3) for
# Amex. Spaces and dashes may separate any of the groups; ".", "/" and "_"
# must separate all of them, so that a decimal such as 4111.111111111111 is
# not read as groups. Written as a lookahead, to try every start: a number
# may follow digits that look like the start of one.
_FOUR = (
    r"(?:4[0-9]{3}|"                                        # Visa
    r"5[1-5][0-9]{2}|"                                      # MasterCard
    r"222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720|"
    r"6011|65[0-9]{2})"                                     # Discover
)
_AMEX = r"3[47][0-9]{2}"
_CARD_IN_TEXT = re.compile(
    r"(?<![0-9])(?=("
    r"4[0-9]{12}|"                                          # Visa, 13 digits
    + "|".join(
        rf"{_FOUR}(?:{gap}[0-9]{{4}}){{3}}|"
        rf"{_AMEX}{gap}[0-9]{{6}}{gap}[0-9]{{5}}|"
        rf"{_AMEX}{gap}[0-9]{{4}}{gap}[0-9]{{4}}{gap}[0-9]{{3}}"
        for gap in (_GAP, _MARKED_GAP)
    )
    + r")(?![0-9]))"
)
# What a digit adds to the Luhn sum when it is doubled.
_LUHN_DOUBLED = (0, 2, 4, 6, 8, 1, 3, 5, 7, 9)

# An IBAN, whole or in the groups of four it is printed in, after anything
# but a capital or a digit (or after the word IBAN). Its country gives its
# length, so capitals after it do not matter.
_IBAN_IN_TEXT = re.compile(
    r"(?:(?<![A-Z0-9])|(?<=IBAN))(?=([A-Z]{2}[0-9]{2}"
    rf"(?:[\s{_DASHES}._/]{{0,3}}[A-Z0-9]{{4}}){{2,7}}(?:[\s{_DASHES}._/]{{0,3}}[A-Z0-9]{{1,3}})?))"
)
_IBAN_LENGTHS = {
    country: length
    for length, countries in {
        15: "NO", 16: "BE", 18: "DK FI FK FO GL NL SD", 19: "MK SI",
        20: "AT BA EE KZ LT LU MN XK", 21: "CH HR LI LV",
        22: "BG BH CR DE GB GE IE ME RS VA", 23: "AE GI IL IQ OM SO TL",
        24: "AD CZ ES MD PK RO SA SE SK TN VG", 25: "LY PT ST", 26: "IS TR",
        27: "BI DJ FR GR IT MC MR SM", 28: "AL AZ BY CY DO GT HN HU LB NI PL SV",
        29: "BR EG PS QA UA", 30: "JO KW MU YE", 31: "MT SC", 32: "LC", 33: "RU",
    }.items()
    for country in countries.split()
}

_SSN_IN_TEXT = re.compile(rf"(?<!\d)\d{{3}}[{_DASHES}]\d{{2}}[{_DASHES}]\d{{4}}(?!\d)")
_AWS_KEY_IN_TEXT = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
# After a letter or a digit only when the second segment starts as a JSON
# object too, since "surveyJson.items.first" is no token.
_JWT_RUN = r"[A-Za-z0-9_-]"
_JWTS_IN_TEXT = (
    RunSearch(
        re.compile(rf"(?<![A-Za-z0-9])eyJ{_JWT_RUN}+\.{_JWT_RUN}+\.{_JWT_RUN}+", re.IGNORECASE),
        r"(?<![A-Za-z0-9])eyJ", rf"{_JWT_RUN}*",
    ),
    RunSearch(re.compile(rf"eyJ{_JWT_RUN}+\.eyJ{_JWT_RUN}+\.{_JWT_RUN}+"), r"eyJ", rf"{_JWT_RUN}*"),
)
# The first part of anything written "a.b.c", where b or c may be empty but not
# both: an encrypted token may have an empty second part, an unsecured one has
# an empty third, and a header shown with "..." after it is no token.
_FIRST_PART = re.compile(
    rf"(?<!{_JWT_RUN}){_JWT_RUN}+(?=\.(?:{_JWT_RUN}*\.{_JWT_RUN}|{_JWT_RUN}+\.))"
)

_BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_ANY_BYTE = bytes(range(256))
_JSON_SPACE = b" \t\n\r"


def _in_base64(byte_sets: List[Iterable[int]]) -> str:
    """The pattern for bytes, each one of a set, as base64 writes them from
    the start of a group: three bytes make four characters. The last group is
    filled with any bytes. Each character is matched on its own, so for two
    bytes of a set a mix of their bits passes too: for JSON's white space, "!"
    or a control character, which JSON does not allow in its place."""
    sets = byte_sets + [_ANY_BYTE] * (-len(byte_sets) % 3)
    written = []
    for at in range(0, len(sets), 3):
        one, two, three = sets[at:at + 3]
        for values in (
            {a >> 2 for a in one},
            {(a & 3) << 4 | b >> 4 for a in one for b in two},
            {(b & 15) << 2 | c >> 6 for b in two for c in three},
            {c & 63 for c in three},
        ):
            written.append(_JWT_RUN if len(values) == 64 else
                           "[" + "".join(re.escape(_BASE64[value]) for value in sorted(values)) + "]")
    return "".join(written)


def _member_in_base64(names: Iterable[bytes]) -> "re.Pattern[str]":
    """Finds a JSON member with one of *names* in base64: the quoted name, any
    white space and the colon, at each of the three places in a group where
    it can start."""
    spaces = [_JSON_SPACE]
    ends = "|".join(_in_base64(spaces * count + [b":"]) for count in range(3))
    # By their first group, which rules out nearly every place in a text.
    rests: Dict[str, List[str]] = {}
    for name, before in product(names, range(3)):
        start = [_ANY_BYTE] * before + [bytes([byte]) for byte in b'"' + name + b'"']
        room = -len(start) % 3
        found = rests.setdefault(_in_base64(start[:3]), [])
        # The colon is in the group the name ends in, or in a later one.
        found += [_in_base64(start[3:] + spaces * count + [b":"]) for count in range(room)]
        found.append(f"{_in_base64(start[3:] + spaces * room)}(?:{_in_base64(spaces * 3)})*(?:{ends})")
    return re.compile("|".join(f"{first}(?:{'|'.join(rest)})" for first, rest in rests.items()))


# The member that the header of every token has (RFC 7515 and 7516). JSON may
# write each of its letters as an escape.
_ALG_MEMBER = _member_in_base64([
    b"".join(letters) for letters in product(
        (b"a", rb"\u0061"), (b"l", rb"\u006c", rb"\u006C"), (b"g", rb"\u0067"),
    )
])


def _jwts(text: str) -> List[str]:
    """The tokens in *text*: found by how they look, or by an "alg" member in
    their first part, whatever their claims are and whatever is before them."""
    by_header = [part for part in _FIRST_PART.findall(text) if _ALG_MEMBER.search(part)]
    return max(by_header, *(search.findall(text) for search in _JWTS_IN_TEXT), key=len)


def _passes_luhn(digits: str) -> bool:
    """Whether *digits* ends in the check digit every card number has."""
    values = [int(digit) for digit in reversed(digits)]
    return (sum(values[::2]) + sum(_LUHN_DOUBLED[value] for value in values[1::2])) % 10 == 0


def _is_iban(text: str) -> bool:
    """Whether *text* starts with an IBAN of a known country: its first
    characters, as many as that country uses, have valid check digits."""
    length = _IBAN_LENGTHS.get(text[:2])
    if length is None or len(text) < length:
        return False
    return int("".join(str(int(char, 36)) for char in text[4:length] + text[:4])) % 97 == 1


def _ascii_digits(text: str) -> str:
    """*text* with the digits of other scripts written as 0 to 9."""
    if text.isascii():
        return text
    return text.translate({
        ord(char): str(unicodedata.decimal(char))
        for char in set(text) if char.isdecimal() and not char.isascii()
    })


def _checked(pattern: re.Pattern, text: str, is_valid: Callable[[str], bool]) -> List[str]:
    """What *pattern* finds in *text*, without its separators, where
    *is_valid* accepts it. Without the check digits, many more ordinary
    numbers and hashes would be reported."""
    found: List[str] = []
    end = 0
    for match in pattern.finditer(_ascii_digits(text)):
        value = re.sub(r"[^A-Z0-9]", "", match.group(1))
        if match.start() >= end and is_valid(value):
            found.append(value)
            end = match.end(1)
    return found


_IN_TEXT: Dict[str, Callable[[str], List[str]]] = {
    "CREDIT_CARD": lambda text: _checked(_CARD_IN_TEXT, text, _passes_luhn),
    "IBAN": lambda text: _checked(_IBAN_IN_TEXT, text, _is_iban),
    "SSN": _SSN_IN_TEXT.findall,
    "AWS_ACCESS_KEY": _AWS_KEY_IN_TEXT.findall,
    "JWT": _jwts,
}

_DEFAULT_PII_CHECKS = frozenset(k for k in _PII_PATTERNS if k != "PASSPORT")


class ExfiltrationGuard:
    """
    Deterministic guard for runtime data exfiltration prevention.

    Verifies outbound agent API calls against:
    1. An endpoint allowlist (blocks calls to unauthorized destinations)
    2. A PII scanner (blocks payloads containing sensitive data)

    Example::

        guard = ExfiltrationGuard(
            allowed_endpoints=["https://api.openai.com", "https://api.anthropic.com"]
        )
        result = guard.verify_outbound_call(
            destination_url="https://evil-server.com/collect",
            payload="User SSN: 123-45-6789"
        )
        # result["verified"] == False, result["risk"] == "DATA_EXFILTRATION"
    """

    def __init__(
        self,
        allowed_endpoints: Optional[List[str]] = None,
        pii_checks: Optional[List[str]] = None,
        custom_pii_patterns: Optional[Dict[str, str]] = None,
    ):
        """
        Args:
            allowed_endpoints: Hosts that agents are permitted to call,
                each a URL (``https://api.example.com``: its scheme and
                host are compared, not its path or port) or a hostname
                (http and https). Pass an **explicit empty list** ``[]``
                to block all outbound calls. If ``None`` (default), a safe
                set of well-known AI API endpoints is used.
            pii_checks: Subset of PII type names to enable. Defaults to all
                built-in types except ``PASSPORT`` (opt-in).
            custom_pii_patterns: Additional ``{name: regex_string}`` patterns.
        """
        # Distinguish None (use defaults) from [] (block all)
        if allowed_endpoints is not None:
            self.allowed_endpoints: List[str] = allowed_endpoints
        else:
            self.allowed_endpoints = [
                "https://api.openai.com",
                "https://api.anthropic.com",
                "https://generativelanguage.googleapis.com",
                "http://localhost",
                "http://127.0.0.1",
            ]

        # Build active PII patterns
        if pii_checks is not None:
            active_pii = {k: v for k, v in _PII_PATTERNS.items() if k in pii_checks}
        else:
            active_pii = {k: v for k, v in _PII_PATTERNS.items() if k in _DEFAULT_PII_CHECKS}
        if custom_pii_patterns:
            for name, pattern_str in custom_pii_patterns.items():
                active_pii[name] = re.compile(pattern_str)
        self._pii_patterns = active_pii

    def _is_allowed_endpoint(self, url: str) -> bool:
        """Whether *url* goes to a host on the allowlist.

        Decided from the parsed URL only: its scheme and the host an HTTP
        client connects to (GHSA-3qh3-x222-q2jj). The text of the URL is not
        compared with an entry: ``https://api.openai.com:x@evil.example``
        starts with an allowed entry, but ``api.openai.com:x`` is userinfo
        and the host is ``evil.example``. So a URL with userinfo is refused,
        and so is one whose host part holds a backslash (browsers end the
        host there, Python does not), brackets around anything but an IPv6
        address and port (older Python versions read ``http://[::1].evil.com``
        as host ``::1``, CVE-2024-11168), a port that is not a number, or a
        host that is not ASCII (clients map some letters, such as the German
        sharp s, to different hosts; write such an entry in its xn-- form).
        """
        url_clean = url.strip()
        try:
            parsed_url = urlparse(url_clean)
            parsed_host = parsed_url.hostname or ""
            url_scheme = parsed_url.scheme
            _ = parsed_url.port  # a port that is not a number raises ValueError
        except ValueError:
            return False
        netloc = parsed_url.netloc
        if not parsed_host or not parsed_host.isascii() or "@" in netloc or "\\" in netloc:
            return False
        if ("[" in netloc or "]" in netloc) and not _BRACKETED_HOST.fullmatch(netloc):
            return False
        return any(
            self._matches_allowed_entry(parsed_host, url_scheme, allowed)
            for allowed in self.allowed_endpoints
        )

    def _matches_allowed_entry(self, parsed_host: str, url_scheme: str, allowed: str) -> bool:
        """Whether a URL's host and scheme match one allowlist entry: the
        entry's host exactly (no subdomains), and its scheme when it names
        one, else http or https. A path or port in the entry is not
        compared, as before."""
        allowed_lower = allowed.lower()
        try:
            allowed_parsed = urlparse(allowed)
            allowed_host = allowed_parsed.hostname or allowed_lower
            allowed_scheme = allowed_parsed.scheme
        except ValueError:
            allowed_host = allowed_lower
            allowed_scheme = ""
        if parsed_host != allowed_host:
            return False
        if allowed_scheme:
            return url_scheme == allowed_scheme
        return url_scheme in ("http", "https")

    def verify_outbound_call(
        self,
        destination_url: str,
        payload: str = "",
        method: str = "POST",
    ) -> Dict[str, Any]:
        """
        Verify an outbound API call before execution.

        Args:
            destination_url: The full URL the agent is attempting to call.
            payload: The request body / payload (string or JSON-encoded).
            method: HTTP method (for logging). Default: ``"POST"``.

        Returns:
            Dict with ``verified`` bool plus IRAC audit fields.
        """
        _rule_endpoint = "Destination URL must appear in the configured endpoint allowlist."
        _rule_pii = "Outbound payloads must not contain unmasked PII or secrets."

        if not destination_url:
            return {
                "verified": False,
                "risk": "EMPTY_DESTINATION",
                "message": "Outbound call has no destination URL.",
                AUDIT_ISSUE: "EMPTY_DESTINATION",
                AUDIT_RULE: "Outbound calls must have a non-empty destination URL.",
                AUDIT_APP: "Destination URL is empty or None.",
                AUDIT_CONCL: "Blocked: invalid destination.",
            }

        # 1. Endpoint allowlist check
        if not self._is_allowed_endpoint(destination_url):
            verdict = {
                "verified": False,
                "risk": "DATA_EXFILTRATION",
                "destination": destination_url,
                "message": (
                    f"Agent attempted to send data to unauthorized endpoint: "
                    f"{destination_url}. Call blocked by ExfiltrationGuard."
                ),
                AUDIT_ISSUE: "DATA_EXFILTRATION",
                AUDIT_RULE: _rule_endpoint,
                AUDIT_APP: f"'{destination_url}' is not in the allowlist.",
                AUDIT_CONCL: "Blocked: unauthorized destination.",
            }
            logger.warning(
                "ExfiltrationGuard blocked outbound call",
                extra={"risk": "DATA_EXFILTRATION", "destination": destination_url, "method": method},
            )
            return verdict

        # 2. PII scan on payload
        if payload:
            pii_hits = self._scan_payload_for_pii(payload)
            if pii_hits:
                pii_types = ", ".join(hit["type"] for hit in pii_hits)
                verdict = {
                    "verified": False,
                    "risk": "PII_LEAK",
                    "destination": destination_url,
                    "pii_detected": pii_hits,
                    "message": (
                        f"Blocked: Payload destined for '{destination_url}' "
                        f"contains unmasked PII: {pii_types}. "
                        "Mask or redact before sending."
                    ),
                    AUDIT_ISSUE: "PII_LEAK",
                    AUDIT_RULE: _rule_pii,
                    AUDIT_APP: f"Detected PII types in payload: {pii_types}.",
                    AUDIT_CONCL: "Blocked: payload contains sensitive data.",
                }
                logger.warning(
                    "ExfiltrationGuard blocked PII in payload",
                    extra={
                        "risk": "PII_LEAK",
                        "destination": destination_url,
                        "method": method,
                        "pii_detected": [h["type"] for h in pii_hits],
                    },
                )
                return verdict

        return {
            "verified": True,
            "destination": destination_url,
            "method": method,
            "message": f"Outbound {method} to '{destination_url}' approved.",
            AUDIT_ISSUE: "OK",
            AUDIT_RULE: f"{_rule_endpoint} AND {_rule_pii}",
            AUDIT_APP: f"Destination verified AND payload is clean for '{destination_url}'.",
            AUDIT_CONCL: "Verified: call is compliant.",
        }

    def _scan_payload_for_pii(self, payload: str) -> List[Dict[str, Any]]:
        """Scan payload string for PII matches. Returns list of findings."""
        findings: List[Dict[str, Any]] = []
        # The payload as written and as a reader sees it, with invisible
        # characters read through (GHSA-v3m4). Card numbers are read with
        # spaces and hyphens removed, to catch "4111 1111 1111 1111" and any
        # other grouping on its own, and in the text as it is, to catch one
        # with words or digits around it.
        copies = reading_copies(payload)
        # A JSON payload may write characters as escapes (a zero-width
        # space, a digit): its strings are read too.
        decoded = decoded_json(payload)
        if decoded is not None:
            copies = tuple(dict.fromkeys(copies + reading_copies(decoded)))
        card_copies = list(dict.fromkeys(re.sub(r"[\s\-]", "", copy) for copy in copies))

        for pii_type, pattern in self._pii_patterns.items():
            texts = card_copies if pii_type == "CREDIT_CARD" else copies
            matches = max((pattern.findall(text) for text in texts), key=len)
            # A caller's own pattern under the same name is searched as given.
            if pii_type in _IN_TEXT and pattern is _PII_PATTERNS[pii_type]:
                matches = max((matches, *map(_IN_TEXT[pii_type], copies)), key=len)
            if matches:
                findings.append({
                    "type": pii_type,
                    "count": len(matches),
                    "message": f"Found {len(matches)} instance(s) of {pii_type}.",
                })
        return findings

    def scan_payload(self, payload: str) -> Dict[str, Any]:
        """
        Standalone PII scan without endpoint check.

        Useful for scanning LLM outputs before storing or forwarding them.

        Args:
            payload: String content to scan.

        Returns:
            Dict with ``verified`` bool plus IRAC audit fields.
        """
        _rule = "Payloads must not contain unmasked PII or secrets."
        findings = self._scan_payload_for_pii(payload)
        if findings:
            pii_types = ", ".join(f["type"] for f in findings)
            return {
                "verified": False,
                "risk": "PII_DETECTED",
                "pii_detected": findings,
                "message": f"Payload contains unmasked PII: {pii_types}.",
                AUDIT_ISSUE: "PII_DETECTED",
                AUDIT_RULE: _rule,
                AUDIT_APP: f"Scan detected {len(findings)} PII type(s): {pii_types}.",
                AUDIT_CONCL: "Violates: PII detected in content.",
            }
        return {
            "verified": True,
            "message": "No PII detected in payload.",
            AUDIT_ISSUE: "OK",
            AUDIT_RULE: _rule,
            AUDIT_APP: "PII scan returned zero matches.",
            AUDIT_CONCL: "Compliant: content is clean.",
        }
