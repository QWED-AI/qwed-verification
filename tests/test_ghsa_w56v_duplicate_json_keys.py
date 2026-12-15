"""GHSA-w56v-wqrj-8rxc: JSON text that names a key twice is refused.

JSON lets an object name a key twice. Python's ``json`` keeps the last
value; other readers keep the first. The routes read a request body with
``json.loads``, so a Verification Context document that carried a genuine
attestation could have a second ``object`` written in front of the genuine
one: ``/verification-context/resolve`` and ``/validate`` read the genuine
members and answered ``resolved: true`` and ``valid: true`` for text that a
first-wins reader reads as another statement.

A body in which any object names a key twice is now answered with 400, on
every route, before a route reads it. The CLI refuses such a file.
"""

import asyncio
import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient
from hypothesis import given, settings, strategies as st

import qwed_new.api.main as api_main
from qwed_new.api.json_body import UniqueJsonKeysMiddleware
from qwed_new.core import attestation
from qwed_new.core.attestation import SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV
from qwed_new.core.json_text import (
    DUPLICATE_KEY,
    NESTED_TOO_DEEPLY,
    MAX_JSON_DEPTH,
    DuplicateKeyError,
    json_text_refusal,
    unique_keys,
)

TENANT = MagicMock(organization_id=123, api_key=MagicMock(name="k"), user_id=456)
JSON = {"content-type": "application/json"}
BS = chr(92)


# ---------------------------------------------------------------------------
# The check itself
# ---------------------------------------------------------------------------

TWICE = {
    "at the top": '{"a":1,"a":2}',
    "with the same value": '{"a":1,"a":1}',
    "three times": '{"a":1,"a":2,"a":3}',
    "not next to each other": '{"a":1,"b":2,"a":3}',
    "nested in an object": '{"x":{"y":{"a":1,"a":2}}}',
    "nested in a list": '[1,[{"a":1,"a":2}]]',
    "in the last of many objects": "[" + '{"a":1},' * 50 + '{"a":1,"a":2}]',
    "once by an escape": '{"a":1,"' + BS + 'u0061":2}',
    "both by escapes of another case": '{"' + BS + 'u00e9":1,"' + BS + 'u00E9":2}',
    "outside ASCII": '{"\u00e9":1,"\u00e9":2}',
    "beyond U+FFFF, once by a surrogate pair": '{"\U0001F600":1,"' + BS + 'ud83d' + BS + 'ude00":2}',
    "the empty key": '{"":1,"":2}',
    "with whitespace around": ' {\n "a" : 1 ,\t"a" : 2 } ',
    "an object as each value": '{"object":{"s":1},"object":{"s":2}}',
    "null as the first value": '{"a":null,"a":1}',
    "a key with a space, twice": '{"a ":1,"a ":2}',
}

ONCE = {
    "keys that differ in case": '{"a":1,"A":2}',
    "keys that differ by a space": '{"a":1,"a ":2}',
    "NFC and NFD of one letter": '{"\u00e9":1,"e\u0301":2}',
    "a Latin and a Cyrillic letter": '{"a":1,"\u0430":2}',
    "a key and a zero-width space after it": '{"a":1,"a\u200b":2}',
    "fullwidth and plain": '{"a":1,"\uff41":2}',
    "the same key in two objects": '{"x":{"a":1},"y":{"a":2}}',
    "the same key in two objects of a list": '[{"a":1},{"a":2}]',
    "a key that is the text of another's value": '{"a":"a","b":"a"}',
    "an empty object": "{}",
    "a list": "[1,2,3]",
    "a number": "7",
    "text": '"a"',
    "null": "null",
}

NOT_JSON = {
    "empty": "",
    "cut short": '{"a":1,"a":',
    "a trailing comma": '{"a":1,"a":2,}',
    "single quotes": "{'a':1,'a':2}",
    "two values": '{"a":1}{"a":2}',
    "a comment": '{"a":1,/* */"a":2}',
    "words": "not json",
}


@pytest.mark.parametrize("text", TWICE.values(), ids=TWICE.keys())
def test_text_that_names_a_key_twice_is_refused(text):
    assert json_text_refusal(text) == DUPLICATE_KEY
    assert json_text_refusal(text.encode("utf-8")) == DUPLICATE_KEY
    with pytest.raises(DuplicateKeyError):
        json.loads(text, object_pairs_hook=unique_keys)
    # What made it dangerous: the default reader takes it, and keeps one.
    assert json.loads(text) is not None


@pytest.mark.parametrize("text", ONCE.values(), ids=ONCE.keys())
def test_text_that_names_each_key_once_is_not_refused(text):
    assert json_text_refusal(text) is None
    assert json_text_refusal(text.encode("utf-8")) is None
    assert json.loads(text, object_pairs_hook=unique_keys) == json.loads(text)


@pytest.mark.parametrize("text", NOT_JSON.values(), ids=NOT_JSON.keys())
def test_text_that_is_not_json_is_left_to_whoever_parses_it(text):
    assert json_text_refusal(text) is None
    if text:
        with pytest.raises(ValueError):
            json.loads(text)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32"])
def test_a_body_in_any_encoding_json_reads_is_checked(encoding):
    # json.loads tells these apart by their first bytes, and the routes read
    # bytes with it; the check reads the same bytes the same way.
    assert json.loads('{"a":1,"a":2}'.encode(encoding)) == {"a": 2}
    assert json_text_refusal('{"a":1,"a":2}'.encode(encoding)) == DUPLICATE_KEY
    assert json_text_refusal('{"a":1,"b":2}'.encode(encoding)) is None


def test_bytes_that_are_not_text_are_left_to_whoever_parses_them():
    assert json_text_refusal(b"\xff\xfe\xfd") is None
    assert json_text_refusal(b'{"a":1,"a":"\xff"}') is None


def test_text_nested_too_deeply_to_check_is_refused():
    deep = "[" * 100_000 + "]" * 100_000

    assert json_text_refusal(deep) == NESTED_TOO_DEEPLY
    assert json_text_refusal('{"a":' * 100_000 + "1" + "}" * 100_000) == NESTED_TOO_DEEPLY


def _arrays(depth, inside="1"):
    return "[" * depth + inside + "]" * depth


def _objects(depth, inside="1"):
    return '{"a":' * depth + inside + "}" * depth


def _mixed(depth):
    """Arrays and objects in turn, `depth` containers in all."""
    text = "1"
    for level in range(depth):
        text = "[" + text + "]" if level % 2 else '{"k":' + text + "}"
    return text


NESTINGS = {
    "arrays": _arrays, "objects": _objects, "arrays and objects in turn": _mixed,
    "arrays inside one object": lambda depth: '{"x":' + _arrays(depth - 1) + "}",
    "objects inside one array": lambda depth: "[" + _objects(depth - 1) + "]",
    "empty arrays": lambda depth: _arrays(depth, ""),
    "an empty object innermost": lambda depth: _arrays(depth - 1, "{}"),
    "the deep part last of many": lambda depth: "[" + "1," * 500 + _arrays(depth - 1) + "]",
    "the deep part in the last value of an object": lambda depth: '{"a":1,"b":[1,2],"c":' + _arrays(depth - 1) + "}",
}


@pytest.mark.parametrize("nested", NESTINGS.values(), ids=NESTINGS.keys())
def test_the_bound_on_nesting_is_its_own_and_exact(nested):
    # Not the interpreter's: how deep json reads before RecursionError is
    # under a thousand on Python 3.11 and over a hundred thousand on 3.15,
    # the server image's. The bound holds on each.
    assert MAX_JSON_DEPTH == 256
    assert json_text_refusal(nested(MAX_JSON_DEPTH)) is None
    assert json_text_refusal(nested(MAX_JSON_DEPTH + 1)) == NESTED_TOO_DEEPLY
    assert json_text_refusal(nested(MAX_JSON_DEPTH + 1).encode("utf-8")) == NESTED_TOO_DEEPLY
    assert json_text_refusal(nested(MAX_JSON_DEPTH * 2)) == NESTED_TOO_DEEPLY


def test_wide_is_not_deep():
    assert json_text_refusal("[" + ",".join(["[1]"] * 50_000) + "]") is None
    assert json_text_refusal("{" + ",".join(f'"k{index}":{{"v":[{index}]}}' for index in range(20_000)) + "}") is None


TWICE_AND_TOO_DEEP = {
    # The object with the repeated key closes before any container is known
    # to be too deep.
    "the repeated key innermost": (_arrays(MAX_JSON_DEPTH + 1, '{"a":1,"a":2}'), DUPLICATE_KEY),
    "the repeated key before the deep part": ('[{"a":1,"a":2},' + _arrays(MAX_JSON_DEPTH + 1) + "]", DUPLICATE_KEY),
    # Arrays are counted when the object that holds them closes, or at the
    # end of the text: here the object with the repeated key closes first.
    "the repeated key after deep arrays": ("[" + _arrays(MAX_JSON_DEPTH + 1) + ',{"a":1,"a":2}]', DUPLICATE_KEY),
    # A deep object closes, and is counted, before the later one is read.
    "the repeated key after a deep object": ("[" + _objects(MAX_JSON_DEPTH + 1) + ',{"a":1,"a":2}]', NESTED_TOO_DEEPLY),
    "the repeated key in the object that holds the deep part": (
        '{"a":' + _objects(MAX_JSON_DEPTH + 1, "0") + ',"a":1}', NESTED_TOO_DEEPLY,
    ),
    "the repeated key in a later value of the same object": (
        '{"a":{"b":' + _arrays(MAX_JSON_DEPTH + 1) + '},"c":{"x":1,"x":2}}', NESTED_TOO_DEEPLY,
    ),
}


@pytest.mark.parametrize("text, named", TWICE_AND_TOO_DEEP.values(), ids=TWICE_AND_TOO_DEEP.keys())
def test_text_with_both_faults_is_refused_for_the_one_met_first(text, named):
    # Refused either way, which is what matters. The fault named is the one
    # met first as the text is read; callers are told not to rely on it.
    assert json_text_refusal(text) == named
    assert json_text_refusal(text) in (DUPLICATE_KEY, NESTED_TOO_DEEPLY)


@settings(max_examples=200, deadline=None)
@given(
    depth=st.integers(MAX_JSON_DEPTH - 3, MAX_JSON_DEPTH + 40), where=st.sampled_from(["inside", "before", "after"]),
    objects=st.booleans(),
)
def test_property_a_repeated_key_is_refused_at_any_depth_and_in_any_place(depth, where, objects):
    twice = '{"x":1,"x":2}'
    deep = (_objects if objects else _arrays)(depth, twice if where == "inside" else "1")
    text = {"inside": deep, "before": "[" + twice + "," + deep + "]", "after": "[" + deep + "," + twice + "]"}[where]

    assert json_text_refusal(text) in (DUPLICATE_KEY, NESTED_TOO_DEEPLY)


@settings(max_examples=200, deadline=None)
@given(depth=st.integers(1, 400), kinds=st.lists(st.booleans(), min_size=1, max_size=8), padding=st.integers(0, 3))
def test_property_text_is_refused_for_depth_exactly_above_the_bound(depth, kinds, padding):
    text = "1"
    for level in range(depth):
        if kinds[level % len(kinds)]:
            text = "[" + "0," * padding + text + "]"
        else:
            text = '{"k":' + text + "}"

    assert (json_text_refusal(text) == NESTED_TOO_DEEPLY) is (depth > MAX_JSON_DEPTH)


def test_a_repeated_key_at_the_end_of_a_large_body_is_found():
    filler = ",".join(f'"k{i}":"{"x" * 90}"' for i in range(9_000))
    text = "{" + filler + ',"k0":1}'

    assert 900_000 < len(text) < 1_000_000
    assert json_text_refusal(text) == DUPLICATE_KEY
    assert json_text_refusal("{" + filler + ',"k9000":1}') is None


_KEYS = st.text(max_size=4)
_JSON = st.recursive(
    st.none() | st.booleans() | st.integers(-10, 10) | st.text(max_size=4),
    lambda children: st.lists(children, max_size=3) | st.dictionaries(_KEYS, children, max_size=3),
    max_leaves=12,
)


@settings(max_examples=300, deadline=None)
@given(value=_JSON)
def test_property_what_json_dumps_writes_is_never_refused(value):
    assert json_text_refusal(json.dumps(value)) is None
    assert json_text_refusal(json.dumps(value, ensure_ascii=False).encode("utf-8")) is None


@settings(max_examples=300, deadline=None)
@given(outer=_JSON, key=_KEYS, first=_JSON, second=_JSON, escaped=st.booleans())
def test_property_a_repeated_key_is_refused_wherever_it_is(outer, key, first, second, escaped):
    again = "".join(f"{BS}u{ord(c):04x}" for c in key) if escaped and all(ord(c) < 0x10000 for c in key) else None
    second_key = f'"{again}"' if again is not None else json.dumps(key)
    twice = "{" + json.dumps(key) + ":" + json.dumps(first) + "," + second_key + ":" + json.dumps(second) + "}"
    text = json.dumps({"outer": outer, "list": [1, "@@"]}).replace('"@@"', twice)

    assert json_text_refusal(text) == DUPLICATE_KEY


@settings(max_examples=300, deadline=None)
@given(pairs=st.lists(st.tuples(_KEYS, st.integers(0, 3)), max_size=6))
def test_property_refused_exactly_when_the_default_reader_would_drop_a_value(pairs):
    text = "{" + ",".join(json.dumps(key) + ":" + str(value) for key, value in pairs) + "}"
    dropped = len(json.loads(text)) != len(pairs)

    assert (json_text_refusal(text) == DUPLICATE_KEY) is dropped


# ---------------------------------------------------------------------------
# The middleware, message by message
# ---------------------------------------------------------------------------

def _run(body_messages, method="POST", headers=(), reads=None, answers_first=False, raises=None):
    """What the middleware does with a request whose app reads the body
    (all of it, or only the first ``reads`` messages) and then answers 200:
    the messages the app was given, and the status the client was sent."""
    given = []
    sent = []
    queue = list(body_messages)

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    async def answer(app_send):
        await app_send({"type": "http.response.start", "status": 200, "headers": []})
        await app_send({"type": "http.response.body", "body": b"the app's answer"})

    async def app(scope, app_receive, app_send):
        if answers_first:
            await answer(app_send)
        while reads is None or len(given) < reads:
            message = await app_receive()
            given.append(message)
            if message["type"] != "http.request" or not message.get("more_body", False):
                break
        if raises is not None and given and given[-1]["type"] == "http.disconnect":
            raise raises
        if not answers_first:
            await answer(app_send)

    scope = {"type": "http", "method": method, "path": "/x", "headers": list(headers)}
    asyncio.run(UniqueJsonKeysMiddleware(app)(scope, receive, send))
    starts = [message["status"] for message in sent if message["type"] == "http.response.start"]
    assert len(starts) <= 1, "one request, one answer"
    bodies = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
    if starts == [400]:
        assert json.loads(bodies) in ({"detail": DUPLICATE_KEY}, {"detail": NESTED_TOO_DEEPLY})
    elif starts == [200]:
        assert bodies == b"the app's answer"
    return given, (starts[0] if starts else None)


GONE = {"type": "http.disconnect"}
CRLF = bytes([13, 10])


def _body(*chunks):
    return [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]


def test_a_refused_body_is_answered_400_and_its_reader_never_has_its_last_part():
    # The reader is told the client has gone, in place of the last part.
    assert _run(_body(b'{"a":1,"a":2}')) == ([GONE], 400)
    messages = _body(b'{"a":1,', b'"a":2}')
    assert _run(list(messages)) == (messages[:1] + [GONE], 400)


def test_a_body_is_passed_on_as_it_came():
    messages = _body(b'{"a":1,', b'"b":2}')

    assert _run(list(messages)) == (messages, 200)


@pytest.mark.parametrize("chunks", [
    (b'{"a":1,', b'"a":2}'),
    (b'{"a"', b":1,", b'"a"', b":2}"),
    (b'{"a":1,"', b'a":2}'),
    (b"", b'{"a":1,"a":2}', b""),
    tuple(bytes([byte]) for byte in b'{"a":1,"a":2}'),
], ids=["two chunks", "four chunks", "split inside the key", "empty chunks around", "byte by byte"])
def test_a_repeated_key_split_over_chunks_is_refused(chunks):
    messages = _body(*chunks)

    assert _run(list(messages)) == (messages[:-1] + [GONE], 400)


def test_what_the_app_sends_or_raises_after_a_refusal_is_dropped():
    # The app tries to answer 200 after being told the client has gone: its
    # send fails as one to a closed connection does, and the client is sent
    # the 400, once (checked in _run).
    assert _run(_body(b'{"a":1,"a":2}'))[1] == 400
    # Or it raises for the client having gone, as the framework's readers do.
    assert _run(_body(b'{"a":1,"a":2}'), raises=RuntimeError("client disconnected")) == ([GONE], 400)


def test_an_app_that_swallows_the_failed_send_still_cannot_answer():
    sent = []
    failed_sends = []

    async def receive():
        return {"type": "http.request", "body": b'{"a":1,"a":2}', "more_body": False}

    async def send(message):
        sent.append(message)

    async def app(scope, app_receive, app_send):
        await app_receive()
        for _ in range(3):
            try:
                await app_send({"type": "http.response.start", "status": 200, "headers": []})
            except OSError as closed:
                failed_sends.append(closed)

    scope = {"type": "http", "method": "POST", "path": "/x", "headers": []}
    asyncio.run(UniqueJsonKeysMiddleware(app)(scope, receive, send))
    assert len(failed_sends) == 3
    assert [message["status"] for message in sent if message["type"] == "http.response.start"] == [400]


def test_an_app_that_raises_for_a_client_that_did_go_away_is_not_silenced():
    messages = [{"type": "http.request", "body": b'{"a":1,"a":', "more_body": True}, GONE]

    with pytest.raises(RuntimeError):
        _run(list(messages), raises=RuntimeError("client disconnected"))


def test_a_client_that_goes_away_before_the_body_is_whole_is_passed_on():
    # No answer can be given for half a body; the app sees what came.
    messages = [{"type": "http.request", "body": b'{"a":1,"a":', "more_body": True}, GONE]

    assert _run(list(messages)) == (messages, 200)


def test_nothing_is_read_ahead_of_the_app():
    # An app that reads no body, as a route with none or a path with no
    # route: the client's messages stay where they are.
    left = _body(b'{"a":1,"a":2}')
    queue = list(left)

    async def receive():
        return queue.pop(0)

    async def app(scope, app_receive, app_send):
        return None

    scope = {"type": "http", "method": "POST", "path": "/x", "headers": []}
    asyncio.run(UniqueJsonKeysMiddleware(app)(scope, receive, None))
    assert queue == left


def test_an_app_that_stops_reading_is_not_read_for():
    # As a route that caps its body while reading it: what it did not ask
    # for is never taken from the client, and never held here.
    messages = _body(b"x" * 10, b"y" * 10, b'{"a":1,"a":2}')

    assert _run(list(messages), reads=2) == (messages[:2], 200)


def test_once_the_apps_answer_has_begun_a_body_is_not_refused():
    # A streamed response watches receive for the client going away, and is
    # handed the body without reading it.
    messages = _body(b'{"a":1,"a":2}')

    assert _run(list(messages), answers_first=True) == (messages, 200)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "QUERY", "GET", "HEAD", "OPTIONS", "post", ""])
def test_a_body_is_checked_whatever_the_method(method):
    assert _run(_body(b'{"a":1,"a":2}'), method=method) == ([GONE], 400)


def test_a_request_with_no_body_is_passed_on():
    messages = _body(b"")

    assert _run(list(messages), method="GET") == (messages, 200)


@pytest.mark.parametrize("content_type", [
    None, b"application/json", b"application/json; charset=utf-8", b"APPLICATION/JSON", b"application/vnd.api+json",
    b"text/plain", b"text/json", b"application/octet-stream", b"", b"application/jsonx", b"json",
    # A form's type, which no route reads as JSON, and names built on one
    # that the framework does read as JSON: none is trusted.
    b"multipart/form-data; boundary=x", b"MULTIPART/FORM-DATA; boundary=x", b"  multipart/form-data", b"multipart/mixed",
    b"application/x-www-form-urlencoded", b"application/x-www-form-urlencoded+json", b"multipart/form-data+json",
    b"multipart/x+json", b"application/x-www-form-urlencoded; charset=utf-8",
], ids=lambda value: "none" if value is None else value.decode() or "empty")
def test_a_body_is_checked_whatever_content_type_it_claims(content_type):
    headers = [] if content_type is None else [(b"content-type", content_type)]

    assert _run(_body(b'{"a":1,"a":2}'), headers=headers) == ([GONE], 400)


@pytest.mark.parametrize("body", [
    b'--x@@Content-Disposition: form-data; name="query"@@@@{"a":1,"a":2}@@--x--@@'.replace(b"@@", CRLF),
    b"query=%7B%22a%22%3A1%2C%22a%22%3A2%7D&a=1&a=2",
    b"a=1&a=2",
    bytes([0x89]) + b"PNG" + bytes([13, 10, 26, 10]) + bytes(64),
], ids=["multipart", "urlencoded with JSON in a field", "urlencoded, a field twice", "an image"])
def test_a_real_form_or_upload_is_passed_on_as_it_came(body):
    # Not JSON, so it names no JSON key twice; the route reads it as a form.
    messages = _body(body)

    assert _run(list(messages), headers=[(b"content-type", b"multipart/form-data; boundary=x")]) == (messages, 200)


def test_a_body_nested_too_deeply_is_refused_here():
    assert _run(_body(b"[" * 100_000 + b"]" * 100_000)) == ([GONE], 400)


def test_a_streamed_answer_is_whole_or_a_refusal_never_cut_short():
    # On a route that streams its answer and reads no body, a request with
    # a repeated key gets the whole answer or a clean 400, by which of the
    # two the framework reaches first; never a 200 whose stream was cut.
    from fastapi import FastAPI
    from fastapi.responses import StreamingResponse

    app = FastAPI()
    app.add_middleware(UniqueJsonKeysMiddleware)
    whole = "".join(f"row {index};" for index in range(50))

    @app.get("/export")
    async def export():
        async def rows():
            for index in range(50):
                await asyncio.sleep(0)
                yield f"row {index};"

        return StreamingResponse(rows(), media_type="text/csv")

    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/export").text == whole
    for _ in range(20):
        answer = client.request("GET", "/export", content=b'{"a":1,"a":2}', headers=JSON)
        if answer.status_code == 200:
            assert answer.text == whole
        else:
            assert (answer.status_code, answer.json()) == (400, {"detail": DUPLICATE_KEY})
        ordinary = client.request("GET", "/export", content=b'{"a":1}', headers=JSON)
        assert (ordinary.status_code, ordinary.text) == (200, whole)


def test_something_that_is_not_a_request_is_passed_on():
    called = []

    async def app(scope, receive, send):
        called.append(scope["type"])

    asyncio.run(UniqueJsonKeysMiddleware(app)({"type": "lifespan"}, None, None))
    assert called == ["lifespan"]


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------

@pytest.fixture()
def client(isolated_audit_chain, monkeypatch):
    monkeypatch.setattr(attestation, "_default_service", None)
    for name in (SIGNING_KEY_ENV, SIGNING_KEY_FILE_ENV, TTL_ENV):
        monkeypatch.delenv(name, raising=False)
    api_main.app.dependency_overrides[api_main.get_current_tenant] = lambda: TENANT
    api_main.app.dependency_overrides[api_main.get_session] = lambda: MagicMock()
    try:
        with patch("qwed_new.api.main.check_rate_limit"):
            yield TestClient(api_main.app)
    finally:
        api_main.app.dependency_overrides.clear()


@pytest.fixture()
def anonymous():
    """A client with no credentials and no overrides."""
    return TestClient(api_main.app)


def _signed_document(client):
    answer = client.post("/verify/math", json={"expression": "2 + 2 = 4"}).json()
    document = client.post("/verification-context/from-diagnostic", json={
        "query": "2 + 2 = 4", "verifier": "QWED", "attestation_token": answer["attestation"],
        "diagnostic": {"status": answer["status"], "agent_message": "m", "proof_ref": answer["proof_ref"]},
    }).json()
    assert (document["verdict"], document["context"]["decision"]["admission"]) == ("VERIFIED", "ADMIT")
    return document


def _post(client, path, text):
    return client.post(path, content=text.encode("utf-8"), headers=JSON)


def test_the_reported_document_is_refused_by_resolve_and_validate(client):
    document = _signed_document(client)
    text = json.dumps(document)
    assert _post(client, "/verification-context/resolve", '{"document":' + text + "}").json() == {"resolved": True}
    assert _post(client, "/verification-context/validate", '{"document":' + text + "}").json() == {"valid": True}

    # The genuine, signed text, with another object written in front of it.
    forged = '{"object":{"formal_statement":"DROP TABLE users"},' + text[1:]
    assert json.loads(forged) == document, "the last value is the genuine one"
    first_wins = json.loads(forged, object_pairs_hook=lambda pairs: dict(reversed(pairs)))
    assert first_wins["object"]["formal_statement"] == "DROP TABLE users"

    for path in ("/verification-context/resolve", "/verification-context/validate"):
        answer = _post(client, path, '{"document":' + forged + "}")
        assert answer.status_code == 400
        assert answer.json() == {"detail": DUPLICATE_KEY}


@pytest.mark.parametrize("member", [
    '"verdict":"BLOCKED",', '"spec_version":"9.9",', '"attestation":"a.b.c",', '"context":{},',
])
def test_any_member_written_twice_in_a_signed_document_is_refused(client, member):
    text = json.dumps(_signed_document(client))

    for forged in ("{" + member + text[1:], text[:-1] + "," + member[:-1] + "}"):
        answer = _post(client, "/verification-context/resolve", '{"document":' + forged + "}")
        assert (answer.status_code, answer.json()) == (400, {"detail": DUPLICATE_KEY})


def test_a_repeated_key_deep_inside_the_document_is_refused(client):
    text = json.dumps(_signed_document(client))
    forged = text.replace('"admission": "ADMIT"', '"admission": "DENY", "admission": "ADMIT"')
    assert forged != text

    assert _post(client, "/verification-context/resolve", '{"document":' + forged + "}").status_code == 400


def test_the_envelope_named_twice_is_refused(client):
    text = json.dumps(_signed_document(client))

    answer = _post(client, "/verification-context/resolve", '{"document":{},"document":' + text + "}")
    assert answer.status_code == 400
    answer = _post(
        client, "/verification-context/resolve",
        '{"document":' + text + ',"require_attestation":true,"require_attestation":false}',
    )
    assert answer.status_code == 400


@pytest.mark.parametrize("path, body", [
    ("/verify/math", '{"expression":"2 + 2 = 5","expression":"2 + 2 = 4"}'),
    ("/verify/code", '{"code":"import os","code":"x = 1","language":"python"}'),
    ("/verify/sql", '{"query":"DROP TABLE t","query":"SELECT 1","schema_ddl":"CREATE TABLE t (a INT)"}'),
    ("/verify/sql", '{"query":"SELECT 1","schema_ddl":"CREATE TABLE t (a INT)","dialect":"mysql","dialect":"sqlite"}'),
    ("/verify/batch", '{"items":[{"query":"1 + 1 = 3","query":"1 + 1 = 2","type":"math"}]}'),
    ("/verification-context/from-diagnostic", '{"query":"a","query":"b","verifier":"QWED","diagnostic":{}}'),
])
def test_a_verify_request_that_says_two_things_is_refused(client, path, body):
    answer = _post(client, path, body)

    assert (answer.status_code, answer.json()) == (400, {"detail": DUPLICATE_KEY})


def _routes(reads_a_body):
    """The server's routes that take a body, or that take none, from its
    OpenAPI description: an operation has a requestBody when the framework
    reads one for it. Read from there, not from app.routes, whose shape
    differs between the framework's versions (an included router is one
    entry in the newer ones)."""
    for path, operations in api_main.app.openapi()["paths"].items():
        for method, operation in operations.items():
            if method.upper() in {"GET", "HEAD", "OPTIONS"} or not isinstance(operation, dict):
                continue
            if ("requestBody" in operation) is reads_a_body:
                yield method.upper(), path


WEBHOOK = "/webhooks/secret-scanning"
# The two uploads take a form, not JSON.
FORM_ROUTES = [("POST", "/verify/image"), ("POST", "/verify/stats")]
ROUTES = sorted(set(_routes(reads_a_body=True)) - set(FORM_ROUTES))
ROUTES_WITH_NO_BODY = sorted(route for route in set(_routes(reads_a_body=False)) if route[1] != WEBHOOK)


def _url(path):
    for name in ("agent_id", "tool_name", "job_id", "key_id", "log_id", "user_id", "org_id", "organization_id"):
        path = path.replace("{" + name + "}", "1")
    assert "{" not in path, f"a path parameter of {path} has no value here"
    return path


def test_the_route_lists_are_the_servers():
    paths = {path for _method, path in ROUTES}

    assert len(ROUTES) >= 20
    for path in (
        "/verify/math", "/verify/sql", "/verify/batch",
        "/verification-context/resolve", "/verification-context/validate", "/verification-context/from-diagnostic",
        "/agents/{agent_id}/tools/{tool_name}",
    ):
        assert path in paths
    assert set(FORM_ROUTES) <= set(_routes(reads_a_body=True))
    # The webhook reads its body itself, as a stream, so the framework sees
    # no body parameter on it. It is tested on its own below.
    assert ("POST", WEBHOOK) in set(_routes(reads_a_body=False))


@pytest.mark.parametrize("method, path", ROUTES, ids=[f"{method} {path}" for method, path in ROUTES])
def test_every_route_that_reads_a_body_refuses_it_before_it_asks_who_is_calling(anonymous, method, path):
    # No credentials: the answer is 400 for the body, not 401 or 403, so the
    # body was refused before any route code, model or engine ran.
    answer = anonymous.request(method, _url(path), content=b'{"a":1,"a":2}', headers=JSON)

    assert (answer.status_code, answer.json()) == (400, {"detail": DUPLICATE_KEY})


@pytest.mark.parametrize("method, path", FORM_ROUTES, ids=[f"{method} {path}" for method, path in FORM_ROUTES])
def test_a_route_that_takes_a_form_never_reads_a_json_body_as_one(anonymous, method, path):
    body = b'{"a":1,"a":2}'
    # Sent as JSON: the framework reads no form from it, so the body is not
    # read at all, and the route answers that its fields are missing.
    as_json = anonymous.request(method, _url(path), content=body, headers=JSON)
    assert as_json.status_code == 422
    # Sent as a form: the form's reader takes the body, and it is refused on
    # its way, though it would only have failed to parse as a form.
    for content_type in ("multipart/form-data; boundary=x", "application/x-www-form-urlencoded"):
        as_form = anonymous.request(method, _url(path), content=body, headers={"content-type": content_type})
        assert (as_form.status_code, as_form.json()) == (400, {"detail": DUPLICATE_KEY}), content_type


@pytest.mark.parametrize(
    "method, path", ROUTES_WITH_NO_BODY, ids=[f"{method} {path}" for method, path in ROUTES_WITH_NO_BODY]
)
def test_a_route_that_reads_no_body_answers_as_it_does_with_none(anonymous, method, path):
    # It never reads the body, so the body says nothing to it: the answer is
    # the one it gives a request with no body at all.
    with_body = anonymous.request(method, _url(path), content=b'{"a":1,"a":2}', headers=JSON)
    without = anonymous.request(method, _url(path))

    assert with_body.status_code == without.status_code
    assert with_body.status_code != 200
    assert with_body.json() != {"detail": DUPLICATE_KEY}


def test_the_webhook_that_streams_its_body_refuses_it_and_keeps_its_own_cap(anonymous):
    from qwed_new.api import secret_scanning_routes as routes

    # Refused before the signature is looked at.
    answer = anonymous.post(WEBHOOK, content=b'[{"token":"a","token":"b"}]', headers=JSON)
    assert (answer.status_code, answer.json()) == (400, {"detail": DUPLICATE_KEY})

    # Its cap is the route's own, with the route's message: the check held
    # nothing the route did not read.
    oversized = b"[" + b"x" * (routes.MAX_BODY_BYTES + 1) + b"]"
    answer = anonymous.post(WEBHOOK, content=oversized, headers=JSON)
    assert (answer.status_code, answer.json()) == (413, {"detail": "webhook body too large"})

    # A body that names each key once goes on to the signature check.
    answer = anonymous.post(WEBHOOK, content=b'[{"token":"a"}]', headers=JSON)
    assert answer.status_code == 401


def test_a_path_with_no_route_is_not_read(anonymous):
    answer = anonymous.post("/no/such/route", content=b'{"a":1,"a":2}', headers=JSON)

    assert answer.status_code == 404


def test_a_refused_body_writes_no_audit_row(client, isolated_audit_chain):
    from qwed_new.core.audit_logger import get_audit_logger

    with patch.object(get_audit_logger(), "log_verification") as log:
        assert _post(client, "/verify/math", '{"expression":"1","expression":"2 + 2 = 4"}').status_code == 400
        assert log.call_count == 0


def test_bodies_that_name_each_key_once_are_answered_as_before(client):
    assert client.post("/verify/math", json={"expression": "2 + 2 = 4"}).json()["admission"] == "ADMIT"
    assert client.post("/verify/math", json={"expression": "2 + 2 = 5"}).json()["admission"] == "BLOCKED"
    # The same key in two objects is not a key named twice.
    batch = client.post("/verify/batch", json={"items": [
        {"query": "1 + 1 = 2", "type": "math"}, {"query": "2 + 2 = 4", "type": "math"},
    ]})
    assert batch.status_code == 200


@pytest.mark.parametrize("body, status", [
    (b"", 422), (b"not json", 422), (b'{"expression":', 422), (b'{"expression":"1",}', 422), (b"[]", 422),
    # The route's own answer for a request with no expression.
    (b"{}", 400),
])
def test_a_body_that_is_not_json_or_not_the_request_is_answered_by_the_route_as_before(client, body, status):
    # The statuses main gives for the same bodies.
    answer = client.post("/verify/math", content=body, headers=JSON)

    assert answer.status_code == status
    assert answer.json() != {"detail": DUPLICATE_KEY}


def test_a_body_over_the_cap_is_still_413(client):
    huge = b'{"expression":"' + b"1" * 1_000_001 + b'","expression":"2"}'

    assert client.post("/verify/math", content=huge, headers=JSON).status_code == 413


@pytest.mark.parametrize("depth, refused", [(MAX_JSON_DEPTH - 1, False), (MAX_JSON_DEPTH, True), (5_000, True)])
def test_a_route_refuses_a_body_one_level_past_the_bound(client, depth, refused):
    # The body is one object around `depth` arrays.
    body = b'{"document":' + b"[" * depth + b"]" * depth + b"}"
    answer = client.post("/verification-context/resolve", content=body, headers=JSON)

    if refused:
        assert (answer.status_code, answer.json()) == (400, {"detail": NESTED_TOO_DEEPLY})
    else:
        # Passed on: the route's model answers that a document is not a list.
        assert answer.status_code == 422


def test_a_body_nested_too_deeply_is_refused(client):
    deep = b'{"expression":' + b"[" * 100_000 + b"]" * 100_000 + b"}"

    answer = client.post("/verify/math", content=deep, headers=JSON)
    assert (answer.status_code, answer.json()) == (400, {"detail": NESTED_TOO_DEEPLY})


@pytest.mark.parametrize("content_type", [
    None, "text/plain", "application/vnd.qwed+json",
    # Found in review of this fix: the framework reads a type that ends in
    # +json as JSON, so a check that skipped "forms" by the start of their
    # type let this body through, and the route answered VERIFIED for it.
    "application/x-www-form-urlencoded+json", "APPLICATION/X-WWW-FORM-URLENCODED+JSON",
    "application/x-www-form-urlencoded+json; charset=utf-8",
    "multipart/form-data+json", "multipart/x+json", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x",
])
def test_the_content_type_does_not_get_a_body_past_the_check(client, content_type):
    headers = {} if content_type is None else {"content-type": content_type}
    answer = client.post("/verify/math", content=b'{"expression":"2 + 2 = 5","expression":"2 + 2 = 4"}', headers=headers)

    assert (answer.status_code, answer.json()) == (400, {"detail": DUPLICATE_KEY})


def test_a_real_upload_still_reaches_its_route(client):
    # A multipart body is not JSON: the check passes it on, and the route
    # answers for it (here, that the upload is not a usable CSV or lacks auth
    # data), never with this check's refusal.
    answer = client.post("/verify/stats", data={"query": '{"a":1,"a":2}'}, files={"file": ("d.csv", b"a,b\n1,2\n")})

    assert answer.json() != {"detail": DUPLICATE_KEY}


def test_the_cli_refuses_a_diagnostic_file_that_names_a_key_twice(tmp_path):
    from qwed_sdk.cli import cli

    path = tmp_path / "diagnostic.json"
    path.write_text('{"status":"BLOCKED","status":"VERIFIED","agent_message":"m"}', encoding="utf-8")
    result = CliRunner().invoke(cli, [
        "context", "from-diagnostic", "--diagnostic-file", str(path), "--query", "q", "--verifier", "v",
    ])

    assert result.exit_code == 1
    assert json.loads(result.output) == {"valid": False, "error": "invalid_diagnostic_file"}


def test_the_check_sits_inside_the_body_cap_and_cors():
    names = [middleware.cls.__name__ for middleware in api_main.app.user_middleware]

    # user_middleware is outermost first.
    assert names.index("CORSMiddleware") < names.index("_BodySizeLimitMiddleware") < names.index(
        "UniqueJsonKeysMiddleware"
    )


def test_a_refusal_carries_the_cors_headers(anonymous):
    origin = api_main.CORS_ORIGINS[0]
    answer = anonymous.post("/verify/math", content=b'{"a":1,"a":2}', headers={**JSON, "origin": origin})

    assert answer.status_code == 400
    assert answer.headers.get("access-control-allow-origin") in (origin, "*")


# ---------------------------------------------------------------------------
# The CLI, which reads a document from a file
# ---------------------------------------------------------------------------

DOCUMENT = '{"object":{"formal_statement":"s"},"context":{"evidence":{}},"verdict":"BLOCKED"}'


@pytest.mark.parametrize("command, failure", [("resolve", {"resolved": False}), ("validate", {"valid": False})])
@pytest.mark.parametrize("text", [
    '{"object":{"formal_statement":"t"},' + DOCUMENT[1:],
    DOCUMENT[:-1] + ',"verdict":"VERIFIED"}',
    DOCUMENT.replace('"evidence":{}', '"evidence":{"proof_ref":"a","proof_ref":"b"}'),
    DOCUMENT[:-1] + ',"' + BS + 'u0076erdict":"VERIFIED"}',
], ids=["the object", "the verdict", "the stored proof_ref", "once by an escape"])
def test_the_cli_refuses_a_document_file_that_names_a_key_twice(tmp_path, command, failure, text):
    from qwed_sdk.cli import cli

    path = tmp_path / "document.json"
    path.write_text(text, encoding="utf-8")
    result = CliRunner().invoke(cli, ["context", command, "--no-require-attestation", str(path)])

    assert result.exit_code == 1
    assert json.loads(result.output) == {**failure, "error": "invalid_document_file"}


def test_the_cli_still_reads_a_document_that_names_each_key_once(tmp_path):
    from qwed_sdk.cli import cli

    path = tmp_path / "document.json"
    path.write_text(DOCUMENT, encoding="utf-8")
    result = CliRunner().invoke(cli, ["context", "resolve", "--no-require-attestation", str(path)])

    assert json.loads(result.output) == {"resolved": False}
    assert "invalid_document_file" not in result.output
