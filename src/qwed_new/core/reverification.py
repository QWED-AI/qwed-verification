"""Deciding an attested statement again (#733).

An attestation records a decision this server made; it does not take the
place of the check. Where a verdict is restated away from the engine that
reached it (``/verification-context/from-diagnostic``), the engine is run
again on the statement. The verdict stands only if the engine reproduces
it: ``VERIFIED``, with the same ``proof_ref`` the attestation binds. It is
admitted only if the admission rule also admits the fresh result. A
signature alone, however it was obtained, then vouches for nothing.

Only an engine that decides a statement from the statement and its declared
inputs, with no model in the path, can be run again: maths, code and SQL.
The inputs are those of the engine's ``/verify`` route besides the
statement, with the same defaults. They are not signed, and need not be:
what counts is whether the engine, given them, reproduces the verdict and
its ``proof_ref``. Inputs that lead it to another result do not; inputs it
reads the same way ("py" for "python", "SQLITE" for "sqlite") reproduce the
same result. Inputs the engine would not apply are refused, as on its route:
a SQL dialect that is not a dialect's name (#556), a maths context with a
key or a value the engine does not apply (#783).

Which ``proof_ref`` of the fresh result is compared follows the token
(#578): one that names ``qwed.proof_encoding`` is compared with the
``proof_ref`` computed that way; one that names none (a token issued before
#578, or one whose evidence the canonical encoding cannot hold) with the
``proof_ref`` releases before #578 computed. A token that names any other
encoding reproduces nothing.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from qwed_new.core.attestation_formats import PROOF_ENCODING
from qwed_new.core.math_context import math_context_refusal
from qwed_new.core.sql_dialects import DEFAULT_ROUTE_DIALECT, dialect_or_none
from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticResult,
    DiagnosticStatus,
    admission_decision,
)

logger = logging.getLogger(__name__)

# The outcomes of running an engine again. Only the first lets a verdict stand.
REPRODUCED = "reproduced"
# The engine ran and reached another result: not VERIFIED, or another
# proof_ref (so also: other inputs than the attested run had).
NOT_REPRODUCED = "not_reproduced"
# The engine cannot decide a statement again from the statement alone: a
# model translated the question, or the evidence is not in the request.
ENGINE_NOT_RERUNNABLE = "engine_not_rerunnable"
# An input the engine does not take, one of the wrong type, a missing one,
# or a statement and inputs larger than a /verify route takes.
INPUTS_INVALID = "inputs_invalid"
# Every slot for running this engine again is taken. Refused at once.
ENGINE_BUSY = "engine_busy"
# The engine raised or did not finish in time.
ENGINE_FAILED = "engine_failed"

# A token that has no qwed.proof_encoding claim (#578). Not None: a claim
# that is there and null names no encoding QWED writes, and reproduces nothing.
UNNAMED_ENCODING = object()

# Wall-clock bound for one code verification (#445); /verify/code uses it too.
CODE_VERIFY_TIMEOUT_SECONDS = float(os.environ.get("QWED_CODE_VERIFY_TIMEOUT", "10"))

# The statement and its inputs together, as JSON text: what the body cap of
# a /verify route allows (api.main._JSON_BODY_LIMIT_BYTES).
MAX_ENGINE_REQUEST_CHARS = 1_000_000

# Runs of one engine at a time. A run past this is refused at once, not
# queued: a queue would hold a request thread for each waiting run, and for
# code, whose runs cannot be stopped, would grow without bound.
SLOTS_PER_ENGINE = 4

_code_executor: ThreadPoolExecutor | None = None
_code_executor_lock = threading.Lock()


class _Busy(Exception):
    """Every slot of the engine is taken."""


@dataclass(frozen=True)
class Reverification:
    """What running ``engine`` again on a statement came to. ``admitted``:
    the result was reproduced and the admission rule admits it."""

    engine: str
    outcome: str
    admitted: bool = False

    @property
    def reproduced(self) -> bool:
        return self.outcome == REPRODUCED

    def to_dict(self) -> dict[str, str]:
        """For the record. With a reproduced result, ``engine_admission`` is
        what the admission rule says of the engine's fresh result, kept
        apart from the document's own admission, which also needs the
        token's."""
        recorded = {"engine": self.engine, "outcome": self.outcome}
        if self.reproduced:
            decision = AdmissionDecision.ADMIT if self.admitted else AdmissionDecision.BLOCKED
            recorded["engine_admission"] = decision.value
        return recorded


def _code_threads() -> ThreadPoolExecutor:
    """One thread for each slot of the code engine, so a run that has a slot
    starts at once and nothing waits in the executor's queue."""
    global _code_executor
    with _code_executor_lock:
        if _code_executor is None:
            _code_executor = ThreadPoolExecutor(max_workers=SLOTS_PER_ENGINE, thread_name_prefix="qwed-reverify-code")
        return _code_executor


def _run_math(query: str, inputs: Mapping[str, Any]) -> Any:
    # In the math worker, under its limits, as /verify/math runs it
    # (GHSA-qgjc). The deadline bounds the wait for a worker and the run
    # together, so the request's thread is held for one time limit, not two.
    from qwed_new.core.math_worker import (
        MATH_CAPACITY,
        MATH_OUT_OF_MEMORY,
        MATH_TIMEOUT,
        MATH_WORKER_ERROR,
        TIMEOUT_SECONDS,
        run_math,
    )

    result = run_math("request", (query, inputs.get("context", {})), deadline=time.monotonic() + TIMEOUT_SECONDS)
    # The worker pool answers with a result when it could not run the job.
    # That is not the engine reaching another verdict, and is recorded as
    # what it was: busy, or failed.
    reason = result.developer_fields.get("constraint_id") if isinstance(result, DiagnosticResult) else None
    if reason == MATH_CAPACITY:
        raise _Busy
    if reason in (MATH_TIMEOUT, MATH_WORKER_ERROR, MATH_OUT_OF_MEMORY):
        raise RuntimeError(reason)
    return result


def _run_sql(query: str, inputs: Mapping[str, Any]) -> Any:
    from qwed_new.core.sql_verifier import SQLVerifier

    return SQLVerifier().verify_sql(
        query, inputs["schema_ddl"], dialect=inputs.get("dialect", DEFAULT_ROUTE_DIALECT),
    )


def _verify_code(query: str, language: str) -> Any:
    from qwed_new.core.code_verifier import CodeVerifier

    return CodeVerifier().verify_code(query, language=language)


def _run_code(query: str, inputs: Mapping[str, Any], slot: threading.Semaphore) -> Any:
    """On a thread, under the code timeout. The run cannot be stopped, so it
    keeps its slot until it ends, however long after the timeout that is:
    runs that hang use up the slots, and later runs are refused."""

    def run() -> Any:
        try:
            return _verify_code(query, inputs.get("language", "python"))
        finally:
            slot.release()

    try:
        future = _code_threads().submit(run)
    except BaseException:
        slot.release()
        raise
    return future.result(timeout=CODE_VERIFY_TIMEOUT_SECONDS)


def _run_inline(run: Callable[[str, Mapping[str, Any]], Any]) -> Callable[[str, Mapping[str, Any], threading.Semaphore], Any]:
    """An engine that runs on the caller's thread: its slot is free when it returns."""

    def with_slot(query: str, inputs: Mapping[str, Any], slot: threading.Semaphore) -> Any:
        try:
            return run(query, inputs)
        finally:
            slot.release()

    return with_slot


@dataclass(frozen=True)
class _Engine:
    # Runs the engine and releases the slot it was given, when the run ends.
    run: Callable[[str, Mapping[str, Any], threading.Semaphore], Any]
    # The inputs it takes, as name -> (type, required), with the defaults of
    # its /verify route.
    inputs: Mapping[str, tuple[type, bool]]
    slots: threading.Semaphore


def _engine(run: Callable[..., Any], inputs: Mapping[str, tuple[type, bool]]) -> _Engine:
    return _Engine(run, inputs, threading.BoundedSemaphore(SLOTS_PER_ENGINE))


_ENGINES: dict[str, _Engine] = {
    "math": _engine(_run_inline(_run_math), {"context": (dict, False)}),
    "code": _engine(_run_code, {"language": (str, False)}),
    "sql": _engine(_run_inline(_run_sql), {"schema_ddl": (str, True), "dialect": (str, False)}),
}

RERUNNABLE_ENGINES = frozenset(_ENGINES)


def _inputs_valid(query: Any, inputs: Any, taken: Mapping[str, tuple[type, bool]]) -> bool:
    if not isinstance(query, str) or not isinstance(inputs, dict):
        return False
    for name, value in inputs.items():
        if name not in taken:
            return False
        kind = taken[name][0]
        if type(value) is not kind or (kind is str and value == ""):
            return False
    if not all(name in inputs for name, (_kind, required) in taken.items() if required):
        return False
    try:
        # Characters as they are: escaped, each one outside ASCII would
        # count as six.
        size = len(query) + len(json.dumps(inputs, ensure_ascii=False))
    except (TypeError, ValueError, RecursionError):
        return False
    return size <= MAX_ENGINE_REQUEST_CHARS


def _fresh_proof_ref(result: DiagnosticResult, proof_encoding: Any) -> str | None:
    """The fresh result's proof_ref computed as the token says its own was."""
    if proof_encoding is UNNAMED_ENCODING:
        return result.legacy_proof_ref
    if proof_encoding == PROOF_ENCODING and result.proof_encoding == PROOF_ENCODING:
        return result.proof_ref
    return None


def _reproduces(result: Any, proof_ref: Any, proof_encoding: Any = PROOF_ENCODING) -> bool:
    """Whether a fresh result is the attested one: VERIFIED, with the
    attested ``proof_ref``, computed as the token says (``proof_encoding``:
    the token's qwed.proof_encoding, or UNNAMED_ENCODING where it has none)."""
    return (
        isinstance(result, DiagnosticResult)
        and result.status is DiagnosticStatus.VERIFIED
        and isinstance(proof_ref, str)
        and proof_ref != ""
        and _fresh_proof_ref(result, proof_encoding) == proof_ref
    )


def _run(engine: _Engine, query: str, inputs: Mapping[str, Any]) -> Any:
    if not engine.slots.acquire(blocking=False):
        raise _Busy
    return engine.run(query, inputs, engine.slots)


def reverify(
    engine: Any, query: Any, inputs: Any, proof_ref: Any, proof_encoding: Any = PROOF_ENCODING,
) -> Reverification:
    """Run ``engine`` again on ``query`` with ``inputs`` (None for none) and
    say whether it reproduces the result that ``proof_ref`` names, and
    whether that result is admitted. ``proof_encoding`` is how the token
    says ``proof_ref`` was computed: its qwed.proof_encoding, or
    UNNAMED_ENCODING for a token without that claim.

    Never raises: an engine that fails is an outcome, and the verdict does
    not stand.
    """
    name = engine if isinstance(engine, str) else ""
    entry = _ENGINES.get(name)
    if entry is None:
        return Reverification(name, ENGINE_NOT_RERUNNABLE)
    inputs = {} if inputs is None else inputs
    # A maths context of null is no context, as on /verify/math (#783).
    if name == "math" and type(inputs) is dict and inputs.get("context", 0) is None:
        inputs = {key: value for key, value in inputs.items() if key != "context"}
    if not _inputs_valid(query, inputs, entry.inputs):
        return Reverification(name, INPUTS_INVALID)
    # A dialect that is named must be a dialect's name (#556), as on
    # /verify/sql: it is refused here, not run as some other dialect.
    if name == "sql" and "dialect" in inputs and dialect_or_none(inputs["dialect"]) is None:
        return Reverification(name, INPUTS_INVALID)
    # A maths context the engine would not apply (#783), as on /verify/math:
    # it is refused here, not run as if it had not been sent.
    if name == "math" and math_context_refusal(query, inputs.get("context")) is not None:
        return Reverification(name, INPUTS_INVALID)
    try:
        result = _run(entry, query, inputs)
    except _Busy:
        return Reverification(name, ENGINE_BUSY)
    # Whatever the engine raised, the statement was not decided again: that
    # is recorded as an outcome, and the verdict does not stand.
    except Exception as error:  # noqa: BLE001
        logger.warning("Re-verification by the %s engine failed: %s", name, type(error).__name__)
        return Reverification(name, ENGINE_FAILED)
    if not _reproduces(result, proof_ref, proof_encoding):
        return Reverification(name, NOT_REPRODUCED)
    return Reverification(name, REPRODUCED, admitted=admission_decision(result) is AdmissionDecision.ADMIT)
