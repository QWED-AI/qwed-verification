"""Bounded regex ``pattern`` matching in a worker process.

Python's ``re`` engine backtracks and holds the GIL, so a pathological
``pattern`` can hang ``SchemaVerifier.verify()`` and stall other threads.
Running ``re.search`` in a persistent spawned worker process lets the caller
enforce a single wall-clock deadline across an entire ``verify()`` call and
terminate the worker immediately if the budget is exceeded.
"""

from __future__ import annotations

import atexit
import contextlib
import math
import multiprocessing
import os
import re
import signal
import sys
import threading
import time
from multiprocessing import spawn
from typing import Any, Dict, List, Optional

_DEFAULT_TIMEOUT_SECONDS = 1.5
_MAX_TIMEOUT_SECONDS = 3600.0
_START_SECONDS = 10.0
_DEFAULT_WORKERS = 2
_DEFAULT_MAX_WAITING = 32


class PatternTimeLimitExceeded(TimeoutError):
    """A ``verify()`` call exceeded its regex pattern matching time budget."""


class PatternWorkerError(RuntimeError):
    """The pattern worker process failed or returned an error."""


def _read_timeout_seconds() -> float:
    """Read ``QWED_SCHEMA_PATTERN_TIMEOUT_SECONDS`` with fail-closed validation."""
    raw = os.environ.get("QWED_SCHEMA_PATTERN_TIMEOUT_SECONDS")
    if raw is None or not raw.strip():
        return _DEFAULT_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(
            "QWED_SCHEMA_PATTERN_TIMEOUT_SECONDS must be a finite number"
        ) from exc
    if not math.isfinite(value) or value <= 0 or value > _MAX_TIMEOUT_SECONDS:
        raise ValueError(
            f"QWED_SCHEMA_PATTERN_TIMEOUT_SECONDS must be in (0, {_MAX_TIMEOUT_SECONDS}]"
        )
    return value


PATTERN_TIMEOUT_SECONDS: float = _read_timeout_seconds()
PATTERN_TIMEOUT_NS: int = int(PATTERN_TIMEOUT_SECONDS * 1_000_000_000)


def _worker_main(conn: Any) -> None:
    """Serve ``(pattern, text)`` regex search requests until closed."""
    conn.send("ready")
    while True:
        try:
            job = conn.recv()
        except (EOFError, OSError):
            break
        if job is None:
            break
        pattern, text = job
        try:
            matched = bool(re.search(pattern, text))
            conn.send(("ok", matched))
        except Exception as exc:  # noqa: BLE001 - report worker error to parent
            conn.send(("err", type(exc).__name__, str(exc)))


def _worker_process(conn: Any) -> None:
    """Entry point for a spawned pattern worker process."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    _worker_main(conn)


_start_lock = threading.Lock()


def _start_without_main(process: multiprocessing.process.BaseProcess) -> None:
    """Start *process* without re-importing the caller's ``__main__`` script."""
    starter = threading.get_ident()
    with _start_lock:
        original = spawn.get_preparation_data

        def without_main(name: str) -> Dict[str, Any]:
            data = original(name)
            if threading.get_ident() == starter:
                data.pop("init_main_from_name", None)
                data.pop("init_main_from_path", None)
            return data

        spawn.get_preparation_data = without_main
        try:
            process.start()
        finally:
            spawn.get_preparation_data = original


class _Worker:
    """Handle for a single spawned pattern worker process and pipe."""

    def __init__(self, process: multiprocessing.process.BaseProcess, conn: Any) -> None:
        self.process = process
        self.conn = conn

    def stop(self) -> None:
        with contextlib.suppress(OSError):
            self.conn.close()
        if self.process.pid is None:
            return
        if self.process.is_alive():
            self.process.kill()
        self.process.join(timeout=5)


class PatternWorkerPool:
    """Small pool of spawned worker processes for bounded ``re.search`` calls."""

    def __init__(
        self,
        workers: int = _DEFAULT_WORKERS,
        max_waiting: int = _DEFAULT_MAX_WAITING,
    ) -> None:
        self._context = multiprocessing.get_context("spawn")
        self._workers = workers
        self._max_admitted = workers + max_waiting
        self._slots = threading.BoundedSemaphore(workers)
        self._lock = threading.Lock()
        self._idle: List[_Worker] = []
        self._starters: List[threading.Thread] = []
        self._waiting = 0
        self._closed = False

    def search(self, pattern: str, text: str, deadline_ns: int) -> bool:
        """Run ``re.search(pattern, text)`` before *deadline_ns* (monotonic ns)."""
        remaining_ns = deadline_ns - time.monotonic_ns()
        if remaining_ns <= 0:
            raise PatternTimeLimitExceeded(
                f"pattern matching exceeded {PATTERN_TIMEOUT_SECONDS:g}s limit"
            )
        if not self._enter_queue():
            raise PatternWorkerError("pattern worker queue is full")
        try:
            wait_s = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
            if wait_s <= 0 or not self._slots.acquire(timeout=wait_s):
                raise PatternTimeLimitExceeded(
                    f"pattern matching exceeded {PATTERN_TIMEOUT_SECONDS:g}s limit"
                )
            try:
                return self._run_in_worker(pattern, text, deadline_ns)
            finally:
                self._slots.release()
        finally:
            self._leave_queue()

    def _enter_queue(self) -> bool:
        with self._lock:
            if self._closed or self._waiting >= self._max_admitted:
                return False
            self._waiting += 1
            return True

    def _leave_queue(self) -> None:
        with self._lock:
            self._waiting -= 1

    def _run_in_worker(self, pattern: str, text: str, deadline_ns: int) -> bool:
        try:
            worker = self._take_worker()
        except Exception as exc:
            raise PatternWorkerError(
                f"pattern worker could not start: {type(exc).__name__}"
            ) from exc

        remaining_ns = deadline_ns - time.monotonic_ns()
        if remaining_ns <= 0:
            self._keep_idle(worker)
            raise PatternTimeLimitExceeded(
                f"pattern matching exceeded {PATTERN_TIMEOUT_SECONDS:g}s limit"
            )

        try:
            worker.conn.send((pattern, text))
            remaining_s = max(0.0, (deadline_ns - time.monotonic_ns()) / 1_000_000_000)
            if not worker.conn.poll(remaining_s):
                worker.stop()
                self._replace_in_background()
                raise PatternTimeLimitExceeded(
                    f"pattern matching exceeded {PATTERN_TIMEOUT_SECONDS:g}s limit"
                )
            response = worker.conn.recv()
        except PatternTimeLimitExceeded:
            raise
        except (EOFError, OSError) as exc:
            worker.stop()
            raise PatternWorkerError("pattern worker exited unexpectedly") from exc
        except BaseException:
            worker.stop()
            raise

        self._keep_idle(worker)
        if not isinstance(response, tuple) or not response:
            raise PatternWorkerError("pattern worker returned malformed response")
        if response[0] == "ok":
            return bool(response[1])
        err_type = response[1] if len(response) > 1 else "RuntimeError"
        err_msg = response[2] if len(response) > 2 else ""
        raise PatternWorkerError(f"pattern search failed ({err_type}): {err_msg}")

    def _keep_idle(self, worker: _Worker) -> None:
        with self._lock:
            if (
                worker.process.is_alive()
                and not self._closed
                and len(self._idle) < self._workers
            ):
                self._idle.append(worker)
                return
        worker.stop()

    def _replace_in_background(self) -> None:
        def start() -> None:
            try:
                worker = self._start_worker()
            except Exception:  # noqa: BLE001 - next request will retry start
                return
            self._keep_idle(worker)

        starter = threading.Thread(
            target=start, name="qwed-pattern-worker-start", daemon=True
        )
        with self._lock:
            self._starters = [t for t in self._starters if t.is_alive()] + [starter]
        starter.start()

    def _take_worker(self) -> _Worker:
        with self._lock:
            while self._idle:
                worker = self._idle.pop()
                if worker.process.is_alive():
                    return worker
                worker.stop()
        return self._start_worker()

    def _start_worker(self) -> _Worker:
        if spawn.is_forking(sys.argv):
            raise RuntimeError("call multiprocessing.freeze_support() first")
        parent, child = self._context.Pipe()
        process = self._context.Process(
            target=_worker_process,
            args=(child,),
            daemon=True,
            name="qwed-pattern-worker",
        )
        worker = _Worker(process, parent)
        try:
            with contextlib.closing(child):
                _start_without_main(process)
            if not parent.poll(_START_SECONDS) or parent.recv() != "ready":
                raise RuntimeError("pattern worker did not start")
        except BaseException:
            worker.stop()
            raise
        return worker

    def close(self) -> None:
        with self._lock:
            self._closed = True
            starters = list(self._starters)
        for starter in starters:
            starter.join(timeout=_START_SECONDS)
        with self._lock:
            idle, self._idle = self._idle, []
        for worker in idle:
            with contextlib.suppress(OSError):
                worker.conn.send(None)
            worker.stop()


_pool: Optional[PatternWorkerPool] = None
_pool_lock = threading.Lock()


def get_pattern_pool() -> PatternWorkerPool:
    """Return the process-wide pattern worker pool, creating it on first use."""
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = PatternWorkerPool()
            atexit.register(_pool.close)
        return _pool


def search_pattern_bounded(
    pattern: str, text: str, deadline_ns: Optional[int] = None
) -> bool:
    """Run ``re.search(pattern, text)`` within *deadline_ns* (monotonic ns)."""
    if deadline_ns is None:
        deadline_ns = time.monotonic_ns() + PATTERN_TIMEOUT_NS
    return get_pattern_pool().search(pattern, text, deadline_ns)
