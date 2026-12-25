"""
ConfigGuard: Deterministic Secrets Scanner.
Detects plaintext secrets in configuration data.
"""
import re
from itertools import pairwise
from operator import itemgetter
from typing import Dict, Any, Iterable, Iterator, List, Optional, Tuple

from qwed_new.guards.canonical_text import json_readings, reading_copies
from qwed_new.guards.run_search import RunSearch
from qwed_sdk.guards._values import entries, in_report_order, is_a, item_label, key_label, texts, type_name

# A configuration deeper or larger than this is not read in full, so it is not
# passed.
MAX_DEPTH = 1_000
MAX_VALUES = 1_000_000

# Default patterns re would retry at every position of a long run, in
# quadratic time: searched without repeating a failed attempt along the run
# (GHSA-v3m4). Each starts with a run character ([MN], eyJ) and needs a
# "." after the run, which the run cannot hold.
_RUN_SEARCHES = {
    "DISCORD_TOKEN": (r"[MN]", r"[A-Za-z\d]*"),
    "JWT_TOKEN": (r"eyJ", r"[a-zA-Z0-9_-]*"),
}

# The AWS secret key pattern takes any 40 base64 characters, so it also
# matched values that are public by their shape: the commit of a pinned
# GitHub Action, a digest named by its algorithm, an integrity hash, a line
# of "=" and an alphabet written out. A match is dropped only when the whole
# run of base64 characters around it is one of these shapes, read exactly;
# every other run keeps all the matches the pattern finds. A 40-character hex
# value is kept anywhere else: some services issue tokens of that shape.
# The same characters as the pattern, with its flags, so a run holds every
# match the pattern finds.
_BASE64_RUN = re.compile(r"[a-z0-9/+=]{40,}", re.IGNORECASE)
_HEX = re.compile(r"[0-9a-fA-F]+")
_HEX_DIGEST_LENGTHS = {"sha1:": 40, "sha256:": 64, "sha384:": 96, "sha512:": 128}
# Base64 of a 32-, 48- or 64-byte digest, with the padding it has.
_SRI_DIGESTS = {
    "sha256-": re.compile(r"[A-Za-z0-9+/]{43}="),
    "sha384-": re.compile(r"[A-Za-z0-9+/]{64}"),
    "sha512-": re.compile(r"[A-Za-z0-9+/]{86}=="),
}
# An integrity value: "integrity": "sha512-..." (npm), integrity="sha384-..."
# (HTML) or integrity: sha256-... (YAML, and a JSON key with its value), the
# hash first in the value. ASCII only, so no other script's letter (a dotless
# i) reads as the key's.
_INTEGRITY_BEFORE = re.compile(r"integrity[\"']?[ \t]*[:=][ \t]*[\"']?\Z", re.IGNORECASE | re.ASCII)
# A step that pins an action or a reusable workflow to a commit, alone on its
# line apart from quotes and a comment, which YAML starts after whitespace.
_PINNED_ACTION_LINE = re.compile(
    r"[ \t]*(?:-[ \t]*)?uses[ \t]*:[ \t]*(['\"]?)"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]*)?@([0-9a-fA-F]{40})\1"
    r"(?:[ \t]+#[^\n]*)?[ \t]*\r?"
)
# The keys whose name makes a value public by its shape. In a parsed tree the
# built-in AWS secret key pattern reads a value under one of them with its
# key, as in the file.
_SHAPE_KEYS = ("uses", "integrity")

# A password in the userinfo of a URL, user, ":", password, "@" (#658),
# whatever the scheme: postgresql+psycopg2, mongodb+srv, redis, amqp, https
# and the rest, in any case, and a scheme in any script. Two readings, under
# one type, so each URL is reported once.
#
# Any scheme: the URL is read as one token after "://", so whitespace and
# the quote characters " ' and ` end it.
# - The user stops at the first ":" and holds no "/", "?" or "#", which end
#   the authority, nor "[" or "]", which only an IPv6 host holds; it may be
#   empty (redis:// with only a password) and may hold "@" (Azure's
#   user@server logins).
# - The password stops at the first "@" and may hold a raw "/", "?" or "#",
#   which SQLAlchemy reads as part of it. It never holds "://", where the
#   next URL starts, so a search reads each part of the text for at most two
#   URLs and takes time linear in its length.
# - Read out: a port before a path, query or fragment (host:4873/@scope/pkg,
#   where the "@" is in the path), and a digest of its algorithm's exact
#   length after the "@" that holds a letter a-f, which no host and port can
#   be (a Docker image pinned by digest, alpine:3.18@sha256:...). Of digits
#   alone it can be a host named sha256 and a zero-padded port to urllib
#   (sha256:000...06379 is port 6379); a real digest holds a letter all but
#   always. The digest ends at whitespace
#   or the end of the text, or at a quote or a "," "]" or "}" (which close
#   an item of a YAML flow collection) when no "@" follows before the next
#   whitespace: a quote does not prove the value ended (see below).
#
# The three schemes the pattern named before #658, postgres, mysql and
# mongodb, keep its reach, so nothing it reported is lost: the user runs to
# the first ":", and the password to the first "@" across whitespace, quotes
# and lines. The password stops where the next URL of these three schemes
# starts, so this search is linear too; that is the one form it no longer
# reports, a password that holds such a URL's scheme and "://".
#
# Both read out a placeholder of one exact shape as the whole password:
# ${NAME} or <name>, in ASCII, when no "@" follows it before the next
# whitespace. urllib reads the password to the last "@" before the path, so
# a placeholder, "@", more text and the host's "@" start a longer, literal
# password, which the pattern before #658 reported. A quote does not end the
# run, as a value can hold one (an apostrophe in a double-quoted value, any
# quote in an unquoted one), so a later "@" in compact JSON keeps it
# reported, where the parsed tree does not. Not ${NAME:-default}, whose
# default can be a literal password, nor $NAME, as a literal password can
# start with "$", nor a run of "*": a masked password has that shape, but so
# can a literal one. This scan and the digest's stop at the next "@", so no
# part of the text is scanned twice.
_URL_USER = r"[^\s\"'`:/?#\[\]]*"
_NOT_A_PORT = r"(?![0-9]{1,5}[/?#])"
_NOT_A_PLACEHOLDER = r"(?!(?a:\$\{[A-Za-z_][A-Za-z0-9_]*\}|<[A-Za-z_][A-Za-z0-9_-]*>)@[^\s@]*(?:\s|\Z))"
# What follows the user's ":", up to the "@": the password.
_URL_USERINFO_TAIL = r"(?:[^\s\"'`:@]|:(?!//))+"
_NOT_A_DIGEST = (
    "(?!(?a:"
    + "|".join(
        f"{label}(?=[0-9]{{0,{length - 1}}}[a-f])[0-9a-f]{{{length}}}" for label, length in _HEX_DIGEST_LENGTHS.items()
    )
    + r")(?:\s|\Z|[,\]}\"'`][^\s@]*(?:\s|\Z)))"
)
_URL_CREDENTIALS = (
    "://" + _URL_USER + ":" + _NOT_A_PORT + _NOT_A_PLACEHOLDER + _URL_USERINFO_TAIL + "@" + _NOT_A_DIGEST
)
_NAMED_BEFORE = r"(?:postgres|mysql|mongodb)://"
_URL_AS_BEFORE = _NAMED_BEFORE + r"[^:]+:" + _NOT_A_PLACEHOLDER + r"(?:(?!" + _NAMED_BEFORE + r")[^@])+@"
_DATABASE_URL = "(?:" + _URL_AS_BEFORE + ")|(?:" + _URL_CREDENTIALS + ")"


def _continues_name(text: str, begin: int) -> bool:
    """Whether the character before *begin* continues a name, so a label or
    key at *begin* is part of a longer name (my_sha1:, notintegrity,
    data-integrity, an accented letter before sha1:): an ASCII letter or
    digit, "_", "-", or any character outside ASCII, a letter or mark of
    another script among them."""
    if begin <= 0:
        return False
    char = text[begin - 1]
    return not char.isascii() or char.isalnum() or char in "_-"


def _labelled(text: str, start: int, labels) -> Optional[str]:
    """The label from *labels*, written in ASCII, that ends at *start* and
    does not continue a longer name, or None."""
    for label in labels:
        begin = start - len(label)
        written = text[max(0, begin):start]
        if written.isascii() and written.lower() == label and not _continues_name(text, begin):
            return label
    return None


def _hex_digest(text: str, start: int, value: str) -> bool:
    """Whether *value* is a hex digest of its algorithm's exact length, after
    that algorithm's label (sha256:...)."""
    label = _labelled(text, start, _HEX_DIGEST_LENGTHS)
    return label is not None and len(value) == _HEX_DIGEST_LENGTHS[label] and _HEX.fullmatch(value) is not None


def _integrity_hash(text: str, start: int, value: str) -> bool:
    """Whether *value* is a whole integrity hash of its exact length, the
    value of an integrity key or attribute (integrity="sha384-...")."""
    label = _labelled(text, start, _SRI_DIGESTS)
    if label is None:
        return False
    label_start = start - len(label)
    key = _INTEGRITY_BEFORE.search(text, max(0, label_start - 40), label_start)
    if key is None or _continues_name(text, key.start()):
        return False
    return _SRI_DIGESTS[label].fullmatch(value) is not None


class _PinnedCommits:
    """Which runs of *text* are the commit of a pinned step, asked for runs
    in order: one cursor walks the line ends, and each line is read once
    however many candidates it holds."""

    def __init__(self, text: str):
        self.text = text
        self.newlines: Optional[List[int]] = None
        self.cursor = 0
        self.line_read = -1
        self.commit_at = -1

    def pinned(self, start: int, value: str) -> bool:
        """Whether the run *value* at *start* is the commit of a pinned step."""
        if len(value) != 40 or self.text[start - 1:start] != "@" or not _HEX.fullmatch(value):
            return False
        line_start, line_end = self._line(start)
        if line_start != self.line_read:
            line = _PINNED_ACTION_LINE.fullmatch(self.text, line_start, line_end)
            self.line_read, self.commit_at = line_start, (line.start(2) if line else -1)
        return self.commit_at == start

    def _line(self, start: int) -> Tuple[int, int]:
        """The start and end of the line *start* is on."""
        if self.newlines is None:
            self.newlines = [found.start() for found in re.finditer("\n", self.text)]
        newlines = self.newlines
        while self.cursor < len(newlines) and newlines[self.cursor] < start:
            self.cursor += 1
        line_start = newlines[self.cursor - 1] + 1 if self.cursor else 0
        line_end = newlines[self.cursor] if self.cursor < len(newlines) else len(self.text)
        return line_start, line_end


class _PublicShapes:
    """The default AWS_SECRET_KEY *pattern*, without its matches in a run of
    base64 characters that is public by its shape. ``search``, ``finditer``
    and ``findall`` give the pattern's own matches, in order, minus those."""

    def __init__(self, pattern: "re.Pattern[str]"):
        self.pattern = pattern

    def finditer(self, text: str) -> Iterator["re.Match[str]"]:
        pinned = _PinnedCommits(text)
        for run in _BASE64_RUN.finditer(text):
            start, end = run.span()
            value = run.group(0)
            if not self._public(text, start, value, pinned):
                yield from self.pattern.finditer(text, start, end)

    @staticmethod
    def _public(text: str, start: int, value: str, pinned: _PinnedCommits) -> bool:
        if not value.isascii():
            return False
        return (
            # A rule: nothing but "=", which no key is made of.
            value.count("=") == len(value)
            # An alphabet or another listing in strictly ascending order.
            or all(a < b for a, b in pairwise(value))
            or pinned.pinned(start, value)
            or _hex_digest(text, start, value)
            or _integrity_hash(text, start, value)
        )

    def search(self, text: str) -> Optional["re.Match[str]"]:
        return next(self.finditer(text), None)

    def findall(self, text: str) -> List[str]:
        return [found.group(0) for found in self.finditer(text)]


class ConfigGuard:
    """
    Deterministic guard for configuration security.
    Scans for plaintext secrets and credentials.
    """
    
    # Regex patterns for common secret types
    DEFAULT_SECRET_PATTERNS = {
        # Project, service-account and admin keys (sk-proj-, sk-svcacct-,
        # sk-admin-) contain "-" and "_"; legacy keys are plain alphanumerics.
        # sk-ant- (Anthropic) matches neither branch.
        "OPENAI_API_KEY": r"sk-(?:(?:proj|svcacct|admin)-[a-zA-Z0-9_-]{20,}|[a-zA-Z0-9]{20,})",
        "ANTHROPIC_API_KEY": r"sk-ant-[a-zA-Z0-9-]+",
        "AWS_ACCESS_KEY": r"AKIA[0-9A-Z]{16}",
        # Any 40 base64 characters; public shapes are read out (_PublicShapes).
        "AWS_SECRET_KEY": r"[a-zA-Z0-9/+=]{40}",
        "GITHUB_TOKEN": r"gh[pousr]_[a-zA-Z0-9]{36,}",
        "PRIVATE_KEY_PEM": r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "PRIVATE_KEY_END": r"-----END (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "JWT_TOKEN": r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",
        "GOOGLE_API_KEY": r"AIza[0-9A-Za-z_-]{35}",
        "STRIPE_API_KEY": r"sk_live_[a-zA-Z0-9]{24,}",
        "STRIPE_RESTRICTED_KEY": r"rk_live_[a-zA-Z0-9]{24,}",
        "SLACK_TOKEN": r"xox[baprs]-[0-9a-zA-Z-]+",
        "DISCORD_TOKEN": r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}",
        # Any scheme's URL with a password (_DATABASE_URL), under one type,
        # so each URL is reported once.
        "DATABASE_URL": _DATABASE_URL,
        "BASIC_AUTH": r"Basic [A-Za-z0-9+/=]{10,}",
        "BEARER_TOKEN": r"Bearer [a-zA-Z0-9_.-]{20,}",
    }
    
    def __init__(
        self,
        custom_patterns: Optional[Dict[str, str]] = None,
        sensitivity: str = "high"
    ):
        """
        Args:
            custom_patterns: Additional regex patterns to check.
            sensitivity: "high" (strict) or "low" (only obvious secrets).
        """
        self.patterns = {**self.DEFAULT_SECRET_PATTERNS}
        if custom_patterns:
            self.patterns.update(custom_patterns)
        
        self.sensitivity = sensitivity
        self.compiled_patterns = {
            name: re.compile(pattern, re.IGNORECASE)
            for name, pattern in self.patterns.items()
        }
        for name, (start, run) in _RUN_SEARCHES.items():
            if self.patterns.get(name) == self.DEFAULT_SECRET_PATTERNS[name]:
                self.compiled_patterns[name] = RunSearch(self.compiled_patterns[name], start, run)
        # A pattern the caller gives, even the default one, is searched as
        # written.
        if "AWS_SECRET_KEY" not in (custom_patterns or {}):
            self.compiled_patterns["AWS_SECRET_KEY"] = _PublicShapes(self.compiled_patterns["AWS_SECRET_KEY"])
    
    def verify_config_safety(
        self, 
        config_data: Any, 
        path: str = ""
    ) -> Dict[str, Any]:
        """
        Scan configuration data for plaintext secrets.

        Reads the keys and values of mappings, the items of sequences and
        sets, strings, paths and bytes. Numbers, dates, UUIDs and None hold no
        text. A value of any other type is not read, nor are bytes that are
        not UTF-8 (or UTF-16 or UTF-32 with a byte order mark), and the answer
        is then not verified (#664).

        Args:
            config_data: The configuration to scan.
            path: Current path in the config tree (for error reporting).

        Returns:
            ``{"verified": True, "message": str}``, or ``{"verified": False,
            "risk": str, "violations": [...], "message": str}``. When a part
            was not read, ``"unread"`` lists where and what it is; the risk is
            ``NOT_READ_IN_FULL`` if no secret was found in the rest.
        """
        violations, unread = self._scan(config_data, path)
        if not violations and not unread:
            return {"verified": True, "message": "No secrets detected in configuration."}

        messages = []
        if violations:
            messages.append(f"Found {len(violations)} potential secret(s) in configuration.")
        if unread:
            messages.append(
                f"{len(unread)} part(s) of the configuration were not read. "
                "Pass them as a dict, a list or a string."
            )
        result = {
            "verified": False,
            "risk": "PLAINTEXT_SECRET" if violations else "NOT_READ_IN_FULL",
            "violations": violations,
            "message": " ".join(messages),
        }
        if unread:
            result["unread"] = unread
        return result

    def _scan(self, config_data: Any, path: str) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
        """The secrets in *config_data*, and the parts of it that were not
        read. A container used in several places is read once, at the first."""
        violations: List[Dict[str, str]] = []
        unread: List[Dict[str, str]] = []
        seen: Dict[int, Any] = {}  # kept, so that no other object gets its id
        in_keys: Dict[str, List[str]] = {}  # a key's types, so a repeated key is read once
        stack: List[Tuple[Any, str, Any, int]] = [(config_data, path, None, 0)]
        nodes = 0
        while stack:
            value, where, name, depth = stack.pop()
            nodes += 1
            read = texts(value)
            if read is not None:
                types = dict.fromkeys(kind for text in read.readings for kind in self._types_in_value(text, name))
                violations.extend(self._violations(types, where))
                if not read.whole:
                    unread.append(self._unread(value, where))
                continue
            if id(value) in seen:
                continue
            seen[id(value)] = value
            held = entries(value, MAX_VALUES - nodes - len(stack)) if depth < MAX_DEPTH else None
            if held is None:
                unread.append(self._unread(value, where))
                continue
            children, found = self._children(held, where, depth + 1, in_keys)
            violations.extend(found)
            # A key that is not a string is a value to read too.
            if nodes + len(stack) + len(children) > MAX_VALUES:
                unread.append(self._unread(value, where))
                continue
            stack.extend(reversed(children))
        path_of, type_of = itemgetter("path"), itemgetter("type")
        return in_report_order(violations, path_of, type_of), in_report_order(unread, path_of, type_of)

    def _children(
        self, held: List[Tuple[Any, Any]], where: str, depth: int, in_keys: Dict[str, List[str]]
    ) -> Tuple[List[Tuple[Any, str, Any, int]], List[Dict[str, str]]]:
        """What a container holds, as ``_scan`` stack items, and the secrets
        in a mapping's string keys."""
        children: List[Tuple[Any, str, Any, int]] = []
        violations: List[Dict[str, str]] = []
        for index, (key, item) in enumerate(held):
            place = item_label(key, index)
            if place is not None:
                children.append((item, f"{where}{place}", None, depth))
                continue
            name = key if is_a(key, str) else None
            types = self._types_in_key(name, in_keys)
            # A report names a key that holds a secret by its place, so it
            # does not repeat the secret.
            label = f"<key {index}>" if types else key_label(key, index)
            below = f"{where}.{label}" if where else label
            violations.extend(self._violations(types, below))
            if name is None:
                children.append((key, below, None, depth))
            children.append((item, below, name, depth))
        return children, violations

    def _types_in_key(self, name: Optional[str], known: Dict[str, List[str]]) -> List[str]:
        """The secret types in a string key, read once and kept in *known*."""
        if name is None:
            return []
        if name not in known:
            known[name] = self._types_in_value(name, None)
        return known[name]

    def _unread(self, value: Any, where: str) -> Dict[str, str]:
        """Where a part that was not read is, and its type, unless the type's
        name holds a secret."""
        kind = type_name(value)
        return {"path": where, "type": "object" if self._types_in_value(kind, None) else kind}

    @staticmethod
    def _violations(types: Iterable[str], where: str) -> List[Dict[str, str]]:
        """A violation at *where* for each secret type."""
        return [
            {"type": kind, "path": where, "message": f"Possible {kind} detected at '{where}'."}
            for kind in types
        ]

    def _types_in_value(self, value: str, name: Any) -> List[str]:
        """The secret types found in a string *value* under the key *name*,
        as written and as a reader sees it (GHSA-v3m4). The built-in AWS
        secret key pattern reads a value under "uses" or "integrity" with its
        key, as "uses: value", so a pinned step or an integrity hash keeps the
        name that makes it public; every other pattern, a caller's among
        them, reads the value alone, and no other key is read."""
        alone = reading_copies(value)
        keyed = reading_copies(f"{name}: {value}") if name in _SHAPE_KEYS else alone
        return [
            secret_type
            for secret_type, pattern in self.compiled_patterns.items()
            if any(pattern.search(copy) for copy in self._readings_for(pattern, alone, keyed))
        ]

    @staticmethod
    def _readings_for(pattern: Any, alone: Tuple[str, ...], keyed: Tuple[str, ...]) -> Tuple[str, ...]:
        """*keyed* for the built-in AWS secret key pattern, which reads a value
        with its key; *alone* for every other pattern."""
        return keyed if isinstance(pattern, _PublicShapes) else alone

    def scan_string(self, text: str) -> Dict[str, Any]:
        """
        Scan a raw string for secrets (e.g., log output, API response).
        
        Returns:
            {"verified": True/False, "secrets_found": [...]}
        """
        secrets_found = []
        # The text as written and as a reader sees it, and the strings of
        # JSON, which may write characters as escapes (GHSA-v3m4): one per
        # line for every pattern, and each string value on its key's line
        # for the built-in AWS secret key pattern.
        alone = keyed = reading_copies(text)
        decoded = json_readings(text)
        if decoded is not None:
            alone = tuple(dict.fromkeys(alone + reading_copies(decoded[0])))
            keyed = tuple(dict.fromkeys(keyed + reading_copies(decoded[1])))
        
        for secret_type, pattern in self.compiled_patterns.items():
            # The copy with the most matches: as written, or as a reader
            # sees it (GHSA-v3m4).
            copies = self._readings_for(pattern, alone, keyed)
            matches = max((pattern.findall(copy) for copy in copies), key=len)
            if matches:
                secrets_found.append({
                    "type": secret_type,
                    "count": len(matches),
                    "message": f"Found {len(matches)} instance(s) of {secret_type}."
                })
        
        if secrets_found:
            return {
                "verified": False,
                "risk": "SECRET_EXPOSURE",
                "secrets_found": secrets_found,
                "message": f"Detected {len(secrets_found)} secret type(s) in text."
            }
        
        return {"verified": True, "message": "No secrets detected."}
