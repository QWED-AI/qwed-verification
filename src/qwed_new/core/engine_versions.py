"""The engine releases installed in the server process, as each audit row records them (#578).

A verdict depends on QWED's own code (``verifier_version``) and on how SymPy
parses and simplifies, how SQLGlot parses and how Z3 solves. Within the
ranges ``pyproject.toml`` allows (#583), two installs of one QWED version can
run different releases of these, so a row names the ones installed in the
process that wrote it. It is the same inventory on every row, whether or not
the row's route ran a given engine, so it does not say which engine ran. Nor
does the row's ``domain``: that is the label the writer passed, stored as
given (the audit seed writes MATH or LOGIC without running anything).

The names are the distributions' names, as in the eval report (``evals/run.py``)
and ``requirements-server.txt``; a missing one is null.
"""

import json
import platform
from functools import lru_cache
from importlib import metadata

ENGINES = ("sympy", "sqlglot", "z3-solver")


def _installed(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


@lru_cache(maxsize=1)
def engine_versions() -> str:
    """The Python and engine releases of this process, as canonical JSON.

    Read once: a running process does not change the releases it loaded.
    Sorted keys, no whitespace, so the stored text is the hashed text.
    """
    versions = {"python": platform.python_version(), **{name: _installed(name) for name in ENGINES}}
    return json.dumps(versions, sort_keys=True, separators=(",", ":"))
