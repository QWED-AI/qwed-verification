"""The result an audit row stores, bounded (#339, #578).

Moved out of api/main.py so that module stays within QWED Security's scan
limit; api/main.py imports these under its earlier names.
"""

import json

from qwed_new.core.json_bounding import bound_json_value

# #339: VerificationLog.result snapshots the full DiagnosticResult dict. The
# amplifier path is capped at its source (stats_verifier caps observed_result),
# this is the audit-trail backstop so no endpoint can persist an unbounded
# serialized result row.
MAX_LOG_RESULT_CHARS = 64_000
# Strings are cut to this only when the row would not fit with them whole
# (#578): an expression, a DSL program or code is stored whole while the row
# fits. Cutting them then keeps the row's structure (its status, its
# proof_ref) readable, rather than a preview of the whole row.
MAX_LOG_RESULT_STRING_CHARS = 1_000
# Aggregate traversal budget (Greptile P1 on PR #351): stop cloning the
# structure once enough bounded content has been retained, so a request
# with very many small values cannot drive unbounded traversal on the
# event loop. The bounding traversal itself lives in
# qwed_new.core.json_bounding, shared with stats_verifier (Sonar: the two
# copies had already diverged).
LOG_BOUND_BUDGET_CHARS = 2 * MAX_LOG_RESULT_CHARS


def _bounded_log_parts(result_dict, max_string_chars: int) -> tuple[list[str], int]:
    """The result's JSON in chunks, strings cut to ``max_string_chars``,
    stopping once past the row cap, and how many characters they hold."""
    bounded = bound_json_value(
        result_dict,
        max_string_chars=max_string_chars,
        budget_chars=LOG_BOUND_BUDGET_CHARS,
        string_marker="...[truncated]",
        budget_marker="...audit truncated",
    )
    parts = []
    total = 0
    for chunk in json.JSONEncoder(default=str).iterencode(bounded):
        parts.append(chunk)
        total += len(chunk)
        if total > MAX_LOG_RESULT_CHARS:
            break
    return parts, total


def cap_log_result(result_dict) -> str:
    """Serialize a DiagnosticResult dict for VerificationLog.result, capped.

    The audit integrity verifier decodes this field with json.loads
    (audit_logger._decode_result_payload — malformed payloads raise
    SecurityError), so both paths must emit VALID JSON, not Python repr.
    Serialization is streamed and aggregate-bounded (see
    qwed_new.core.json_bounding) so an oversized dict never materializes in
    memory, and the fallback stays strictly inside the cap: the envelope
    length is reserved before slicing, the preview is sanitized of
    non-printable and JSON-escapable characters, and ensure_ascii=False keeps
    printable non-ASCII at 1 char each (CodeRabbit on PR #351).

    Strings are kept whole while the row fits (#578); only a row that does
    not is written again with each string cut to
    ``MAX_LOG_RESULT_STRING_CHARS``, and only one that still does not
    becomes the preview below.
    """
    try:
        for max_string_chars in (MAX_LOG_RESULT_CHARS, MAX_LOG_RESULT_STRING_CHARS):
            parts, total = _bounded_log_parts(result_dict, max_string_chars)
            if total <= MAX_LOG_RESULT_CHARS:
                return "".join(parts)
    except (TypeError, ValueError, RecursionError):
        return json.dumps({"truncated": True, "unserializable": True})
    envelope = json.dumps({"truncated": True, "preview": ""})
    preview = "".join(parts)[:(MAX_LOG_RESULT_CHARS - len(envelope))]
    # strip control characters AND JSON-escapable characters: with both gone,
    # ensure_ascii=False encodes the preview exactly 1 char per char, so the
    # stored payload is envelope + preview <= MAX_LOG_RESULT_CHARS
    preview = "".join(ch if ch.isprintable() else "?" for ch in preview)
    preview = preview.replace("\\", "?").replace('"', "'")
    return json.dumps({"truncated": True, "preview": preview}, ensure_ascii=False)
