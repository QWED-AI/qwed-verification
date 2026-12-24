"""ExfiltrationGuard finds card numbers, IBANs, SSNs, AWS keys and JWTs whatever
text is around them."""
import base64
import itertools
import json
import random
import re
import string
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_sdk.guards import exfiltration_guard
from qwed_sdk.guards.exfiltration_guard import ExfiltrationGuard
from qwed_sdk.guards.sovereignty_guard import SovereigntyGuard

# The card brands' published test numbers, in the groups printed on a card.
CARDS = {
    "visa": ("4111", "1111", "1111", "1111"),
    "visa_other": ("4012", "8888", "8888", "1881"),
    "mastercard": ("5555", "5555", "5555", "4444"),
    "amex": ("3782", "822463", "10005"),
    "amex_in_fours": ("3782", "8224", "6310", "005"),
    "mastercard_2_series": ("2223", "0031", "2200", "3222"),
    "discover": ("6011", "1111", "1111", "1117"),
}
VISA_13 = "4" + "2" * 12
SPACED = " ".join(CARDS["visa"])
PLAIN = "".join(CARDS["visa"])
SEPARATORS = ["", " ", "  ", "-", " - ", ".", "/", "_", "\t", "\n", "\u00a0", "\u2009", "\u2010", "\u2011", "\u2013", "\u2014", "\u2212", "\u200b"]
AROUND = [
    "{}", "Card {}", "{} is my card", "Please charge my card {} for the order.",
    "card{}", "card_{}", "card-{}", "card.{}", "{}x", "x{}x", "\u0915{}", "\u0441ard{}",
    "order 12 {}", "{} 12/28", "{} 123", "7 {} 7", "4111 {}", "{} 4111", "4 {}",
    "Card\n{}", "Card\t{}\tx", "Card\u00a0{}", "Card\u200b{}\u200bx", "CARD {} CARD", "https://x.example/{}?a=1",
]


def _types(text):
    result = ExfiltrationGuard().scan_payload(text)
    return [hit["type"] for hit in result.get("pii_detected", [])]


def _finds_card(text):
    return "CREDIT_CARD" in _types(text)


def _count(text):
    hits = ExfiltrationGuard(pii_checks=["CREDIT_CARD"]).scan_payload(text).get("pii_detected", [])
    return hits[0]["count"] if hits else 0


@pytest.mark.parametrize("around", AROUND, ids=ascii)
@pytest.mark.parametrize("separator", SEPARATORS, ids=ascii)
def test_a_card_is_found_with_any_text_around_it(around, separator):
    assert _finds_card(around.format(separator.join(CARDS["visa"])))


@pytest.mark.parametrize("card", CARDS)
@pytest.mark.parametrize("separator", ["", " ", "-", ".", "/", "_"], ids=ascii)
def test_every_brand_is_found_in_a_sentence(card, separator):
    assert _finds_card("Pay with " + separator.join(CARDS[card]) + " today")


def test_a_13_digit_visa_is_found_in_a_sentence():
    assert _finds_card(f"Pay with {VISA_13} today")


@pytest.mark.parametrize("text", [
    "Card 41111111 11111111 ok", "Card 4111 111111111111 ok", "Card 4111-1111 1111-1111 ok",
    "Card 3782 82246310005 ok",
])
def test_uneven_spaces_and_dashes_are_read_through(text):
    assert _finds_card(text)


@pytest.mark.parametrize("zero", ["\uff10", "\u0660", "\u06f0", "\u0966", "\U0001d7ce"], ids=ascii)
def test_digits_of_another_script_are_read(zero):
    digits = "".join(chr(ord(zero) + int(d)) if d.isdigit() else d for d in SPACED)
    assert _finds_card(f"Card {digits} ok")


@pytest.mark.parametrize("payload", [
    json.dumps({"text": "Card " + SPACED}),
    json.dumps({"a": ["x", {"b": "Card " + SPACED + " thanks"}]}),
    json.dumps({"text": "Card\n" + SPACED}),
    '{"text":"Card \\u0034' + SPACED[1:] + ' ok"}',
    '{"text":"Card ' + SPACED.replace(" ", "\\u00a0") + ' ok"}',
    '{"card' + PLAIN + '":1}',
])
def test_a_card_in_a_json_string_is_found(payload):
    assert _finds_card(payload)


@pytest.mark.parametrize("entry", ["scan_payload", "verify_outbound_call"])
def test_both_ways_in_refuse_it(entry):
    guard = ExfiltrationGuard(allowed_endpoints=["https://api.example.com"])
    text = f"Please charge my card {SPACED} for the order."
    if entry == "scan_payload":
        result = guard.scan_payload(text)
    else:
        result = guard.verify_outbound_call("https://api.example.com/v1", text)
    assert result["verified"] is False
    assert PLAIN not in str(result) and SPACED not in str(result)


def test_an_iban_right_after_its_label_is_found():
    assert _types("IBAN" + IBANS[0] + "EUR") == ["IBAN"]


def test_each_card_is_counted_once():
    other = " ".join(CARDS["mastercard"])
    assert _count(f"Cards {SPACED} {other} ok") == 2
    assert _count(f"Card {SPACED} ok") == 1
    assert _count(f"Card: {SPACED}") == 1
    assert _count("ids 4242 4242 4242 4242 4242 ok") == 1  # two ways to read one


@pytest.mark.parametrize("digits", [
    PLAIN[:12], PLAIN[:15], PLAIN + "1", PLAIN + "111", "1" + PLAIN, VISA_13[:12], "378282246310005"[:14],
])
def test_another_length_is_not_a_card(digits):
    assert not _finds_card(f"id {digits} ok")


@pytest.mark.parametrize("text", [
    "", "ids 4001 4002 4003 4004 4005", "ids 4001, 4002, 4003, 4004",
    "at 2026-12-24T10:11:12.123456Z", "ts 1766570000000 and 1766570000000000",
    "id 550e8400-e29b-41d4-a716-446655440000", "order 4111111111111112 ok",
    "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "value 4111.111111111111 ok", "4 1 1 1 rows", "v4.1.1 of 5.5.5",
])
def test_ordinary_text_still_passes(text):
    assert not _finds_card(text)


def test_a_number_without_a_valid_check_digit_is_refused_as_before_on_its_own():
    # The search in the text without its spaces has no Luhn check.
    assert _finds_card("card: 4111 1111 1111 1112")


@pytest.mark.parametrize("prefix, is_card", [
    ("2220", False), ("2221", True), ("2229", True), ("2230", True), ("2299", True), ("2300", True),
    ("2699", True), ("2700", True), ("2719", True), ("2720", True), ("2721", False), ("2800", False),
])
def test_the_mastercard_2_series_is_read_to_its_ends(prefix, is_card):
    assert _finds_card(f"Card {_luhn_complete(prefix + '00000000123')} ok") is is_card


# The letters in order, so that no scanner reads this file as holding a key.
AWS_KEY, AWS_SESSION_KEY = (start + string.ascii_uppercase[:16] for start in ("AKIA", "ASIA"))
JWT = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0In0", "c2lnbmF0dXJl"])
IBANS = [
    "DE89370400440532013000", "GB29NWBK60161331926819", "FR1420041010050500013M02606", "NO9386011117947",
    "NL91ABNA0417164300", "MT84MALT011000012345MTLCAST001S", "BR1800360305000010009795493C1", "ES9121000418450200051332",
]
OTHERS = {
    "SSN": ["123-45-6789", "123\u201345\u20136789", "\uff11\uff12\uff13-45-6789"],
    "AWS_ACCESS_KEY": [AWS_KEY, AWS_SESSION_KEY],
    "JWT": [JWT],
    "IBAN": [iban for whole in IBANS for iban in (
        whole, " ".join(whole[i:i + 4] for i in range(0, len(whole), 4)),
        "-".join(whole[i:i + 4] for i in range(0, len(whole), 4)))],
}
OTHER_CASES = [(kind, value) for kind, values in OTHERS.items() for value in values]


@pytest.mark.parametrize("around", [
    "{}", "it is {} now", "IT IS {} NOW", "ref_{}", "ref{}", "ref-{}", "ref.{}", "{}_x", "{}x", "x\n{}\tx",
    "\u0441{}\u0441", "a\u200b{}\u200bb", "12 {} 34", '{{"text": "it is {} now"}}', '{{"text": "it\\u0020is_{} now"}}',
], ids=ascii)
@pytest.mark.parametrize("kind, value", OTHER_CASES, ids=ascii)
def test_the_other_types_are_found_with_any_text_around_them(kind, value, around):
    assert kind in _types(around.format(value))


@pytest.mark.parametrize("text", [
    "ssn 1123-45-6789", "ssn 123-45-67890", "tel 123-456-7890", "on 2026-12-24",
    "PAY DE88 3704 0044 0532 0130 00", "PAY ZZ22 3704 0044 0532 0130 00 NOW",
    "PAY DE89 3704 0044 0532 0130", "AB12 THE QUICK BROWN FOX JUMPS", "EURASIA PACIFIC REGION",
    AWS_KEY[:-1], AWS_KEY + "A", "surveyJson.items.first", "heyjude.example.com",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".upper(),
], ids=ascii)
def test_text_that_only_looks_like_them_passes(text):
    kinds = ["SSN", "IBAN", "AWS_ACCESS_KEY", "JWT", "CREDIT_CARD"]
    assert ExfiltrationGuard(pii_checks=kinds).scan_payload(text)["verified"]


@settings(max_examples=300, deadline=None)
@given(
    case=st.sampled_from(OTHER_CASES),
    before=st.text(st.characters(exclude_categories=("Nd", "No", "Nl", "Cs", "Lu", "Lt")), max_size=20),
    after=st.text(st.characters(exclude_categories=("Nd", "No", "Nl", "Cs", "Lu", "Lt")), max_size=20),
)
def test_any_of_them_in_any_text_is_found(case, before, after):
    kind, value = case
    if kind == "JWT":
        after = " " + after
    assert kind in _types(before + value + after)


def _b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


HEADERS = [
    '{"alg":"HS256"}', '{"typ":"JWT","alg":"ES256","kid":"k-1"}', '{"alg":"dir","enc":"A256GCM"}',
    '{ "alg" : "RS256" }', '{\n  "typ": "JWT",\n  "alg": "RS256"\n}', '{"kid":"\u00e9","alg":"none"}',
    '{\r\n\t"alg":\t"HS256"\r\n}', '{\t"alg":"HS256"}', '{"alg":1}', '{"alg"   \t\n :"HS256"}',
    ' {"alg":"HS256"}', '\r\n\t {"alg":"HS256"}', r'{"\u0061lg":"HS256"}', r'{"a\u006cg":"HS256"}',
    r'{"typ":"JWT","\u0061\u006C\u0067" : "HS256"}',
]
CLAIMS = [
    "{}", ' {"sub":"1"}', '\n{"sub":"1"}', '{ "sub": "1" }', '\r\n{\r\n  "sub": "1"\r\n}', "\t{}", '{"sub":"1"}',
    "[1]", "not JSON at all", "",
]


BEFORES = ["", " ", "a", "Z9", "token", "surveyJson", "eyJ", "_", "-", "=", "x.y.", "\u0430", "\u0967", "\uff21"]


def _is_found(token):
    return "JWT" in _types(token) and "JWT" in _types(json.dumps({"note": token}))


@pytest.mark.parametrize("claims", CLAIMS, ids=ascii)
@pytest.mark.parametrize("header", HEADERS, ids=ascii)
def test_a_jwt_is_found_by_its_header_whatever_its_claims_are(header, claims):
    assert _is_found(f"a{_b64(header)}.{_b64(claims)}.c2lnbmF0dXJl")


@pytest.mark.parametrize("before", BEFORES, ids=ascii)
@pytest.mark.parametrize("header", HEADERS, ids=ascii)
def test_a_jwt_is_found_by_its_header_whatever_is_before_it(header, before):
    assert _is_found(f"{before}{_b64(header)}.e30.c2lnbmF0dXJl")


def test_a_token_whose_header_has_no_alg_is_still_found_by_how_it_looks():
    header, claims = _b64('{"typ":"JWT"}'), _b64('{"sub":"1"}')
    assert "JWT" in _types(f"x{header}.{claims}.c2ln")


UNSECURED = _b64('{"alg":"none"}')


@pytest.mark.parametrize("before", ["", "a", "Z9", "_"])
@pytest.mark.parametrize("claims", ["{}", '{"sub":"1"}', " {}"], ids=ascii)
def test_an_unsecured_token_is_found(claims, before):
    assert "JWT" in _types(f"{before}{UNSECURED}.{_b64(claims)}. Then more text")


JSON_GAPS = ["".join(gap) for count in range(4) for gap in itertools.product(" \t\n\r", repeat=count)] + [" " * 50]


@pytest.mark.parametrize("before", ["", "a", "ab", "abc"])
@pytest.mark.parametrize("shift", ["", "1", "12"])
def test_only_a_member_called_alg_makes_a_token(before, shift):
    guard = ExfiltrationGuard(pii_checks=["JWT"])
    for gap in JSON_GAPS:
        for text, is_token in (
            (f'{{"{shift}":0,"alg"{gap}:1}}', True), (f'{{"{shift}":"alg"{gap}}}', False),
            (f'{{"{shift}":"alg"{gap},"b":1}}', False), (f'{{"{shift}":["alg"{gap}]}}', False),
        ):
            assert guard.scan_payload(f"{before}{_b64(text)}.e30.c2ln")["verified"] is not is_token, text


def test_an_encrypted_token_is_found():
    header = _b64('{"alg":"RSA-OAEP","enc":"A256GCM"}')
    assert "JWT" in _types(f"x{header}.a2V5.aXY.Y2lwaGVy.dGFn")
    assert "JWT" in _types(f"x{_b64(HEADERS[2])}..aXY.Y2lwaGVy.dGFn")


@pytest.mark.parametrize("text", [
    "surveyJson.items.first", "surveyJsonResponseHandler.items.first", "monkeyJumpsOverTheFence.py.txt",
    _b64('{"alg":"HS256"}'), _b64('{"alg":"HS256"}') + "...", "Bearer " + _b64('{"alg":"HS256"}')[:16] + "... (cut)",
    _b64('{"algo":"HS256","typ":"JWT"}') .replace("ey", "aey", 1) + ".b.c", "x" + _b64('{"typ":"JWT","algorithm":1}') + ".b.c",
    "x" + _b64('{ "field":"alg"}') + ".json.gz", "x" + _b64('{"ALG":"HS256"}') + ".b.c", "x" + _b64('{"\\u0062lg":1}') + ".b.c", "com.example.application.configuration.Settings.first",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.tar.gz", "sha512-" + "A" * 86 + ".b.c", "a" * 40 + ".." + "b" * 40,
], ids=ascii)
def test_text_without_a_token_header_is_no_jwt(text):
    assert "JWT" not in _types(text)


@settings(max_examples=300, deadline=None)
@given(
    before=st.text(string.ascii_letters + string.digits + "_-", max_size=12),
    members=st.dictionaries(st.text(max_size=6).filter(lambda k: k != "alg"), st.text(max_size=8), max_size=3),
    first=st.booleans(), space=st.text(" \t\r\n", max_size=4), signature=st.sampled_from(["", "c2ln"]), claims=st.binary(max_size=30), indent=st.sampled_from([None, 0, 2]),
)
def test_any_header_with_an_alg_is_found_after_any_characters(before, members, first, space, signature, claims, indent):
    header = {"alg": "HS256", **members} if first else {**members, "alg": "HS256"}
    middle = base64.urlsafe_b64encode(claims).decode().rstrip("=")
    assert "JWT" in _types(f"{before}{_b64(space + json.dumps(header, indent=indent))}.{middle or 'e30'}.{signature}")


@settings(max_examples=300, deadline=None)
@given(st.lists(st.sampled_from([v for _, v in OTHER_CASES] + list("_-. aZ9\n")), max_size=8))
def test_all_the_other_patterns_found_is_still_found(parts):
    text = "".join(parts)
    kinds = _types(text)
    for kind in OTHERS:
        if exfiltration_guard._PII_PATTERNS[kind].search(text):
            assert kind in kinds


@pytest.mark.parametrize("ssn", ["123-45-6789", "123 45 6789"])
@pytest.mark.parametrize("around", ["{}", "ssn {} ok", "ssn_{}", "ssn{}", "{}_x", "{}x", "x\u200b{}\u200bx"], ids=ascii)
def test_the_sovereignty_guard_keeps_an_ssn_local_with_any_text_around_it(ssn, around):
    assert SovereigntyGuard().verify_routing(around.format(ssn), "openai")["verified"] is False


@pytest.mark.parametrize("text", ["1123-45-6789", "123-45-67890", "tel 123-456-7890"])
def test_the_sovereignty_guard_lets_other_numbers_go(text):
    assert SovereigntyGuard().verify_routing(text, "openai")["verified"] is True


def test_other_settings_are_kept():
    assert ExfiltrationGuard(pii_checks=["SSN"]).scan_payload("Card " + SPACED)["verified"]
    # A caller's own pattern under this name replaces the built-in search.
    own = ExfiltrationGuard(custom_pii_patterns={"CREDIT_CARD": r"CC\d+"})
    assert own.scan_payload("Card " + SPACED)["verified"]
    assert not own.scan_payload("CC1")["verified"]


def _valid(digits):
    """The Luhn check, written apart from the guard's own."""
    doubled = [int(d) * (1 + i % 2) for i, d in enumerate(reversed(digits))]
    return sum(d // 10 + d % 10 for d in doubled) % 10 == 0


def _luhn_complete(body):
    return next(body + d for d in "0123456789" if _valid(body + d))


_NOT_A_DIGIT = st.characters(exclude_categories=("Nd", "No", "Nl", "Cs"))


@settings(max_examples=300, deadline=None)
@given(
    prefix=st.sampled_from(["4", "51", "55", "6011", "65"]),
    seed=st.integers(0, 10**15),
    separator=st.sampled_from(SEPARATORS),
    before=st.text(_NOT_A_DIGIT, max_size=20),
    after=st.text(_NOT_A_DIGIT, max_size=20),
)
def test_any_card_in_any_text_is_found(prefix, seed, separator, before, after):
    digits = _luhn_complete((prefix + f"{seed:015d}")[:15])
    card = separator.join(digits[i:i + 4] for i in range(0, 16, 4))
    assert _finds_card(before + card + after)


@settings(max_examples=300, deadline=None)
@given(st.text(st.sampled_from("0123456789 -:,.x\n4"), max_size=40))
def test_all_the_search_without_spaces_found_is_still_found(text):
    pattern = exfiltration_guard._PII_PATTERNS["CREDIT_CARD"]
    if pattern.search(re.sub(r"[\s\-]", "", text)):
        assert _finds_card(text)


def test_few_random_hashes_are_refused():
    rng = random.Random(20261224)
    hashes = (f"{rng.getrandbits(256):064x}" for _ in range(5000))
    assert sum(bool({"CREDIT_CARD", "IBAN", "SSN", "AWS_ACCESS_KEY", "JWT"} & set(_types(h))) for h in hashes) <= 5


@pytest.mark.parametrize("unit", ["4 ", "4", "4111 ", "4111---", "3782 822463 ", "4111._/", "\u0664 ", "eyJ", "eyJa.eyJb!", "a" * 16 + ".", "a.", "a..", _b64('"alg"  '), _b64('"alg",'), _b64('"\\u0061\\u006c'), "eyJhbGciOiJI", _b64('{"alg":"HS256"') + ".", "DE89 ", "DE89", "123-45-", "AKIA"], ids=ascii)
def test_a_long_run_is_read_quickly(unit):
    text = unit * (100_000 // len(unit))
    start = time.perf_counter()
    _types(text)
    assert time.perf_counter() - start < 5
