"""Refuse a request body that names a JSON key twice (GHSA-w56v-wqrj-8rxc).

The routes read a body with ``json.loads``, which keeps the last value of a
repeated key and drops the others without a word. See core/json_text.py for
what that allowed. This middleware answers 400 for such a body before the
route that asked for it gets its last part, and so before any model, engine
or audit row sees it.

It reads the body with the same function the routes do, so what it checks
is what they would have read. It covers every route, not only those that
take a Verification Context document: a route added later is covered too.
"""

from typing import Any, Awaitable, Callable, Dict, List

from starlette.responses import JSONResponse

from qwed_new.core.json_text import json_text_refusal

Message = Dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

_GONE: Message = {"type": "http.disconnect"}


class UniqueJsonKeysMiddleware:
    """Answer 400 for a body in which an object names a key twice.

    **Nothing is read ahead of the route.** The route's own ``receive`` is
    wrapped: each part of the body is passed on as the route asks for it,
    and the last part is checked, with all that came before, on its way
    through. So this holds only what the route itself chose to read:

    - a route that caps its body as it reads (the secret scanning webhook,
      which never buffers an unbounded unsigned body) is capped as before;
    - a route that reads no body, and a path with no route, cost nothing;
    - routes behind the transport cap have it applied first.

    **No header and no method is trusted to say a body need not be
    checked.** Which bodies a route reads as JSON is the framework's choice:
    it reads one with no content type, and one whose type ends in ``+json``,
    so a body sent as ``application/x-www-form-urlencoded+json`` is JSON to
    it. Every body a route reads to its end is checked. One that is not
    JSON, a real form or upload among them, is passed on as it is.

    **How a body is refused.** The application is told the client has gone:
    its reader gets a disconnect in place of the body's last part, and its
    sends fail as sends to a closed connection do. When it has wound down,
    the 400 is sent from here. The reader is not handed an exception,
    because not every reader is a route reading a body: a streamed response
    watches ``receive`` for the client going away, and an exception there
    would cut the stream after its status had been sent. The 400 is not
    sent from inside ``receive`` either: the task waiting there can be
    cancelled by the application, and the answer with it.

    **Once the application's answer has begun, nothing is refused.** A body
    is read for what it says before the answer begins, never after, and
    two answers cannot be sent.
    """

    def __init__(self, app: Callable[..., Awaitable[None]]):
        self.app = app

    async def __call__(self, scope: Dict[str, Any], receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        chunks: List[bytes] = []
        answer_begun = False
        refusal = None

        async def watching_send(message: Message) -> None:
            nonlocal answer_begun
            if refusal is not None:
                # What a server does for a send to a client that has gone.
                raise OSError("the request was refused")
            if message["type"] == "http.response.start":
                answer_begun = True
            await send(message)

        async def checked_receive() -> Message:
            nonlocal refusal
            if refusal is not None:
                return _GONE
            message = await receive()
            if message["type"] != "http.request":
                return message
            chunks.append(message.get("body", b""))
            if message.get("more_body", False):
                return message
            # The whole body has arrived: check it before its reader has it.
            body = b"".join(chunks)
            chunks.clear()
            if answer_begun:
                return message
            # Nothing is awaited between the check of answer_begun above
            # and this: from here the application cannot begin an answer.
            refusal = json_text_refusal(body)
            return message if refusal is None else _GONE

        try:
            await self.app(scope, checked_receive, watching_send)
        except Exception:
            # An application told that the client has gone may raise for
            # it; that is not an error to report.
            if refusal is None:
                raise
        if refusal is not None:
            await JSONResponse(status_code=400, content={"detail": refusal})(scope, receive, send)
