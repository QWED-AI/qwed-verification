"""The ``context`` a maths verdict is for (#783).

``/verify/math`` takes an optional ``context``. The engine read one key of
it on one path and dropped the rest without a word, so a caller who sent
``{"assume": "x > 0"}`` with ``sqrt(x**2) = x`` was told the identity was
disproven: true for unrestricted ``x``, and not the problem asked.

A context is now applied or refused, never ignored:

- An identity (an expression with ``=``) is decided for unrestricted
  symbols. No context is applied to it, so any key is refused.
- An expression without ``=`` applies ``{"domain": "real"}``: a value that
  is not real is BLOCKED. Any other key, and any other value, is refused.
- No context, ``null`` and ``{}`` are the same: none.

Every entry point reads the context through ``applied_math_context``, so
they agree: ``/verify/math`` answers 400, a batch item fails, and
``/verification-context/from-diagnostic`` does not run the engine.
"""

from __future__ import annotations

import re
from typing import Any, Dict

# What an expression without "=" applies: the key, and the values it takes.
_APPLIED_WITHOUT_A_CLAIM = {"domain": ("real",)}

# A key is named in the refusal only if it is a short plain name; anything
# else a caller sends is not repeated back. re.ASCII keeps \w to ASCII
# letters, digits and "_": a letter of another script is not a plain name.
_PLAIN_KEY = re.compile(r"[A-Za-z_]\w{0,31}", re.ASCII)

CONSTRAINT_UNSUPPORTED_CONTEXT = "math.unsupported_context"


class UnsupportedMathContext(ValueError):
    """The context holds something the engine would not apply."""


def states_a_claim(expression: str) -> bool:
    """Whether the expression is an identity, as the engine decides it."""
    return isinstance(expression, str) and "=" in expression


def _named(key: Any) -> str:
    if isinstance(key, str) and _PLAIN_KEY.fullmatch(key):
        return f"context key '{key}'"
    return "a context key that is not a plain name"


def applied_math_context(expression: str, context: Any) -> Dict[str, Any]:
    """The context the engine applies to ``expression``: ``{}`` or
    ``{"domain": "real"}``. Raises UnsupportedMathContext, with a message
    for the caller, for a context that is not an object or that holds a key
    or a value the engine would not apply."""
    if context is None:
        return {}
    if type(context) is not dict:
        raise UnsupportedMathContext("Unsupported 'context': it must be an object.")
    if not context:
        return {}
    applied = {} if states_a_claim(expression) else _APPLIED_WITHOUT_A_CLAIM
    # The first in a fixed order, so the same context gets the same answer.
    for key in sorted(context, key=repr):
        if key not in applied:
            if states_a_claim(expression):
                raise UnsupportedMathContext(
                    f"Unsupported {_named(key)}: no context is applied to an identity (an expression with '='), "
                    "which is decided for unrestricted symbols."
                )
            raise UnsupportedMathContext(
                f"Unsupported {_named(key)}: an expression without '=' applies only {{\"domain\": \"real\"}}."
            )
        value = context[key]
        if type(value) is not str or value not in applied[key]:
            raise UnsupportedMathContext(
                f"Unsupported value for {_named(key)}: an expression without '=' applies only {{\"domain\": \"real\"}}."
            )
    return dict(context)


def math_context_refusal(expression: str, context: Any) -> str | None:
    """The message for a context that is refused, or None for one that is
    applied (or absent)."""
    try:
        applied_math_context(expression, context)
    except UnsupportedMathContext as refused:
        return refused.args[0]
    return None
