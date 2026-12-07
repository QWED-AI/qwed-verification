"""Deciding an attested statement again (#733).

An attestation records a decision this server made; it does not take the
place of the check. Where a verdict is turned into an admission away from
the engine that reached it (``/verification-context/from-diagnostic``), the
engine is run again on the statement, and the admission is given only if it
reaches the same result: ``VERIFIED``, admitted by the admission rule, with
the same ``proof_ref`` the attestation binds. A signature alone, however it
was obtained, then admits nothing.

Only an engine that decides a statement from the statement and its declared
inputs, with no model in the path, can be run again: maths, code and SQL.
The inputs are those of the engine's ``/verify`` route besides the
statement, with the same defaults. They are not signed, and need not be:
the ``proof_ref`` covers them, so the wrong ones give another ``proof_ref``
and no admission.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from qwed_new.core.diagnostics import (
    AdmissionDecision,
    DiagnosticResult,
    DiagnosticStatus,
    admission_decision,
)

logger = logging.getLogger(__name__)

# The outcomes of running an engine again. Only the first admits.
REPRODUCED = "reproduced"
# The engine ran and reached another result: not VERIFIED, not admitted, or
# another proof_ref (so also: other inputs than the attested run had).
NOT_REPRODUCED = "not_reproduced"
# The engine cannot decide a statement again from the statement alone: a
# model translated the question, or the evidence is not in the request.
ENGINE_NOT_RERUNNABLE = "engine_not_rerunnable"
# An input the engine does not take, one of the wrong type, or a missing one.
INPUTS_INVALID = "inputs_invalid"
# The engine raised or did not finish in time.
ENGINE_FAILED = "engine_failed"

# Wall-clock bound for one code verification (#445); /verify/code uses it too.
CODE_VERIFY_TIMEOUT_SECONDS = float(os.environ.get("QWED_CODE_VERIFY_TIMEOUT", "10"))

_CODE_THREADS = 2
_code_executor: ThreadPoolExecutor | None = None
_code_executor_lock = threading.Lock()


@dataclass(frozen=True)
class Reverification:
    """What running ``engine`` again on a statement came to."""

    engine: str
    outcome: str

    @property
    def reproduced(self) -> bool:
        return self.outcome == REPRODUCED

    def to_dict(self) -> dict[str, str]:
        return {"engine": self.engine, "outcome": self.outcome}


def _code_threads() -> ThreadPoolExecutor:
    """The threads code is verified again on. A fixed, small number: a
    snippet that does not finish keeps its thread, and once they are all
    kept every later run times out, which denies and does not queue work
    without bound."""
    global _code_executor
    with _code_executor_lock:
        if _code_executor is None:
            _code_executor = ThreadPoolExecutor(max_workers=_CODE_THREADS, thread_name_prefix="qwed-reverify-code")
        return _code_executor


def _run_math(query: str, inputs: Mapping[str, Any]) -> Any:
    # In the math worker, under its limits, as /verify/math runs it (GHSA-qgjc).
    from qwed_new.core.math_worker import run_math

    return run_math("request", (query, inputs.get("context", {})))


def _run_code(query: str, inputs: Mapping[str, Any]) -> Any:
    from qwed_new.core.code_verifier import CodeVerifier

    future = _code_threads().submit(CodeVerifier().verify_code, query, language=inputs.get("language", "python"))
    try:
        return future.result(timeout=CODE_VERIFY_TIMEOUT_SECONDS)
    finally:
        future.cancel()  # a run that has not started is dropped


def _run_sql(query: str, inputs: Mapping[str, Any]) -> Any:
    from qwed_new.core.sql_verifier import SQLVerifier

    return SQLVerifier().verify_sql(query, inputs["schema_ddl"], dialect=inputs.get("dialect", "sqlite"))


# For each engine that can be run again: how, and the inputs it takes as
# name -> (type, required). The defaults are those of its /verify route.
_ENGINES: dict[str, tuple[Callable[[str, Mapping[str, Any]], Any], dict[str, tuple[type, bool]]]] = {
    "math": (_run_math, {"context": (dict, False)}),
    "code": (_run_code, {"language": (str, False)}),
    "sql": (_run_sql, {"schema_ddl": (str, True), "dialect": (str, False)}),
}

RERUNNABLE_ENGINES = frozenset(_ENGINES)


def _inputs_valid(inputs: Any, taken: Mapping[str, tuple[type, bool]]) -> bool:
    if not isinstance(inputs, dict):
        return False
    for name, value in inputs.items():
        if name not in taken:
            return False
        kind = taken[name][0]
        if type(value) is not kind or (kind is str and value == ""):
            return False
    return all(name in inputs for name, (_kind, required) in taken.items() if required)


def _reproduces(result: Any, proof_ref: Any) -> bool:
    """Whether a fresh result is the attested one, and admitted: VERIFIED,
    with the attested ``proof_ref``, and ADMIT by the admission rule."""
    return (
        isinstance(result, DiagnosticResult)
        and result.status is DiagnosticStatus.VERIFIED
        and isinstance(proof_ref, str)
        and proof_ref != ""
        and result.proof_ref == proof_ref
        and admission_decision(result) is AdmissionDecision.ADMIT
    )


def reverify(engine: Any, query: str, inputs: Any, proof_ref: Any) -> Reverification:
    """Run ``engine`` again on ``query`` with ``inputs`` (None for none) and
    say whether it reproduces the admitted result that ``proof_ref`` names.

    Never raises: an engine that fails is an outcome that does not admit.
    """
    name = engine if isinstance(engine, str) else ""
    entry = _ENGINES.get(name)
    if entry is None:
        return Reverification(name, ENGINE_NOT_RERUNNABLE)
    run, taken = entry
    inputs = {} if inputs is None else inputs
    if not isinstance(query, str) or not _inputs_valid(inputs, taken):
        return Reverification(name, INPUTS_INVALID)
    try:
        result = run(query, inputs)
    # Whatever the engine raised, the statement was not decided again: that
    # is recorded as an outcome that does not admit, not passed over.
    except Exception as error:  # noqa: BLE001
        logger.warning("Re-verification by the %s engine failed: %s", name, type(error).__name__)
        return Reverification(name, ENGINE_FAILED)
    return Reverification(name, REPRODUCED if _reproduces(result, proof_ref) else NOT_REPRODUCED)
