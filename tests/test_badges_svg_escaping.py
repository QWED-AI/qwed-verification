"""Badges: a caller's values cannot inject markup into the SVG (SnykCode
python/XSS on src/qwed_new/api/badges.py).

The badge router is not mounted by the QWED server, but an application may
mount it (create_badge_router), and the functions are public. Every badge is
parsed as XML here: it must be well formed, hold no script element and no
event-handler attribute, and show the caller's text exactly as given.
"""

import pytest
from defusedxml import ElementTree
from fastapi import FastAPI
from fastapi.testclient import TestClient

from qwed_new.api.badges import (
    MAX_BADGE_TEXT,
    SVG_RESPONSE_HEADERS,
    BadgeError,
    attestation_badge,
    create_badge_router,
    custom_badge,
    generate_badge,
    status_badge,
)

SVG = "{http://www.w3.org/2000/svg}"

HOSTILE_TEXT = [
    "<script>alert(1)</script>",
    '" onload="alert(1)',
    "' onmouseover='alert(1)",
    "</text><script>alert(1)</script><text>",
    "]]><script>alert(1)</script>",
    "<!-- x -->",
    "<?xml-stylesheet href='x'?>",
    "&lt;script&gt; already escaped",
    "&amp; & &#60; &#x3c;",
    "<a href=\"javascript:alert(1)\">x</a>",
    "<foreignObject><iframe src=x></iframe></foreignObject>",
    "\uff1cscript\uff1e fullwidth look-alikes",
    "\u200b<script>alert(1)</script> after a zero-width space",
    "\ufffd replacement character",
    "<SCRIPT>alert(1)</SCRIPT>",
    "",
    "x" * MAX_BADGE_TEXT,
]


def _parse(svg: str):
    return ElementTree.fromstring(svg.encode("utf-8"))


def _assert_inert(svg: str) -> None:
    root = _parse(svg)
    for element in root.iter():
        tag = element.tag.replace(SVG, "").lower()
        assert tag not in {"script", "foreignobject", "iframe", "a"}, tag
        for attribute in element.attrib:
            assert not attribute.lower().startswith("on"), attribute


@pytest.mark.parametrize("text", HOSTILE_TEXT, ids=range(len(HOSTILE_TEXT)))
def test_hostile_text_is_shown_as_text(text):
    svg = generate_badge(label=text, message=text)

    _assert_inert(svg)
    title = _parse(svg).find(f"{SVG}title").text or ""
    assert title == f"{text}: {text}"


@pytest.mark.parametrize("text", HOSTILE_TEXT[:6], ids=range(6))
def test_every_badge_function_escapes(text):
    for svg in (custom_badge(label=text, message=text), status_badge(text), attestation_badge(engine=text[:90])):
        _assert_inert(svg)


@pytest.mark.parametrize("text", [
    "a\x00b", "a\x01b", "tab\there", "line\nbreak", "cr\rhere", "del\x7f", "c1\x85", "lone \ud800 surrogate",
    "a\ufffeb", "a\uffffb", "x" * (MAX_BADGE_TEXT + 1),
], ids=["NUL", "SOH", "tab", "newline", "CR", "DEL", "C1 NEL", "lone surrogate", "U+FFFE", "U+FFFF",
        "one over the limit"])
def test_text_a_badge_cannot_show_is_refused(text):
    with pytest.raises(BadgeError):
        generate_badge(label=text, message="m")
    with pytest.raises(BadgeError):
        generate_badge(label="l", message=text)


@pytest.mark.parametrize("value", [None, 123, b"bytes", ["list"]], ids=["None", "a number", "bytes", "a list"])
def test_text_that_is_not_a_string_is_refused(value):
    with pytest.raises(BadgeError):
        generate_badge(label=value, message="m")
    with pytest.raises(BadgeError):
        generate_badge(label="l", message=value)


@pytest.mark.parametrize("value", [None, 123, b"bytes"], ids=["None", "a number", "bytes"])
def test_a_status_that_is_not_a_string_is_refused(value):
    with pytest.raises(BadgeError):
        status_badge(value)


@pytest.mark.parametrize("value", [123, b"bytes", ["list"]], ids=["a number", "bytes", "a list"])
def test_an_engine_that_is_not_a_string_is_refused(value):
    with pytest.raises(BadgeError):
        attestation_badge(engine=value)


def test_an_engine_at_the_limit_is_shown_with_its_prefix():
    engine = "e" * MAX_BADGE_TEXT
    svg = attestation_badge(engine=engine)

    _assert_inert(svg)
    assert _parse(svg).find(f"{SVG}title").text == f"QWED {engine}: verified"


def test_a_status_that_grows_when_lowercased_is_shown():
    status = "A" * (MAX_BADGE_TEXT - 1) + "\u0130"
    svg = status_badge(status)

    _assert_inert(svg)
    assert _parse(svg).find(f"{SVG}title").text == f"QWED: {status.lower()}"


@pytest.mark.parametrize("make", [
    lambda: status_badge("x" * (MAX_BADGE_TEXT + 1)),
    lambda: attestation_badge(engine="x" * (MAX_BADGE_TEXT + 1)),
], ids=["status", "engine"])
def test_a_status_or_engine_over_the_limit_is_refused(make):
    with pytest.raises(BadgeError):
        make()


def test_no_engine_gives_the_plain_label():
    _assert_inert(attestation_badge(engine=None))
    _assert_inert(attestation_badge(engine=""))


@pytest.mark.parametrize("color", ["#fff", "#FFF", "#00C853", "#4c1", "#abcdef"])
def test_hex_colors_are_taken(color):
    _assert_inert(generate_badge(label="l", message="m", color=color))


@pytest.mark.parametrize("color", [
    "red", "#ffff", "#fffffff", "#ffffffff", "#GGG", " #fff", "#fff ", "#fff\n",
    '#fff" onload="alert(1)', "url(javascript:alert(1))", "", "\uff03fff", None, 123,
], ids=["named", "4 digits", "7 digits", "8 digits", "not hex", "leading space", "trailing space", "newline",
        "quote", "url", "empty", "fullwidth #", "None", "a number"])
def test_other_colors_are_refused(color):
    with pytest.raises(BadgeError):
        generate_badge(label="l", message="m", color=color)


def test_a_custom_badge_without_a_color_uses_the_preset():
    _assert_inert(custom_badge(label="l", message="m", color=None))


def test_an_empty_color_is_refused_not_replaced_by_the_preset():
    with pytest.raises(BadgeError):
        custom_badge(label="l", message="m", color="")


# ---------------------------------------------------------------- the router, mounted

@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(create_badge_router())
    return TestClient(app)


def test_every_route_sends_the_svg_with_a_policy_that_blocks_script(client):
    for path in ("/badge/verified", "/badge/status/VERIFIED", "/badge/attestation/att_1",
                 "/badge/custom", "/badge/engine/math"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.headers["content-type"].startswith("image/svg+xml")
        for header, value in SVG_RESPONSE_HEADERS.items():
            assert response.headers[header] == value, (path, header)
        _assert_inert(response.text)


@pytest.mark.parametrize("path, params", [
    ("/badge/custom", {"label": "<script>alert(1)</script>", "message": '" onload="alert(1)'}),
    ("/badge/status/%3Cscript%3Ealert(1)%3Cimg%20onerror%3D%22x%22%3E", {}),
    ("/badge/engine/%3Cscript%3Ealert(1)%22%20onload%3D%22x", {}),
    ("/badge/attestation/%3Cscript%3E", {}),
], ids=["custom", "status", "engine", "attestation"])
def test_hostile_values_through_the_routes_are_shown_as_text(client, path, params):
    response = client.get(path, params=params)

    assert response.status_code == 200
    _assert_inert(response.text)
    assert "<script>" not in response.text


@pytest.mark.parametrize("params", [
    {"color": "red"}, {"color": '#fff" onload="alert(1)'}, {"color": ""}, {"message": "a\x00b"},
    {"message": "a\ufffeb"},
], ids=["named color", "quote in color", "empty color", "NUL", "U+FFFE"])
def test_values_a_badge_cannot_show_get_400_with_a_fixed_message(client, params):
    response = client.get("/badge/custom", params=params)

    assert response.status_code == 400
    assert response.json()["detail"] == "badge values must be short printable text, and a color #rgb or #rrggbb"


@pytest.mark.parametrize("path", [
    "/badge/engine/" + "e" * MAX_BADGE_TEXT,
    "/badge/status/" + "A" * (MAX_BADGE_TEXT - 1) + "%C4%B0",
], ids=["engine at the limit", "status that grows when lowercased"])
def test_routes_show_text_at_the_limit(client, path):
    response = client.get(path)

    assert response.status_code == 200
    _assert_inert(response.text)


def test_text_over_the_limit_is_refused_before_the_badge_is_built(client):
    response = client.get("/badge/custom", params={"message": "x" * (MAX_BADGE_TEXT + 1)})

    assert response.status_code == 422
