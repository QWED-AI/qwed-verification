"""Audit appends of async routes, off the event loop and in a thread of their own.

An append waits for a database connection and for the chain lock, so it must
not run on the event loop. Nor in the threads the API shares with
authentication and the other database routes: the logger appends one entry at
a time, so while one is slow the rest would wait in those threads, as many as
there are, and no request could be authenticated. Here they wait in a queue.
"""

import asyncio
import contextvars
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from qwed_new.core.request_caller import hold_request_latency

# One: AuditLogger appends under one lock, so more would only wait for it.
_APPENDS = ThreadPoolExecutor(max_workers=1, thread_name_prefix="qwed-audit")


async def append_off_the_loop(append: Callable[[Any], Any], log: Any) -> None:
    """``append(log)`` in the audit thread; raises what it raises."""
    # The row records the request's API key and latency from its context. The
    # latency is the route's, not the queue's (#528), so it is read now.
    context = contextvars.copy_context()
    context.run(hold_request_latency)
    await asyncio.get_running_loop().run_in_executor(_APPENDS, context.run, append, log)
