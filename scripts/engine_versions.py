"""The versions of the parsers that decide verdicts: SymPy and SQLGlot (#583).

A verdict depends on how SymPy parses and simplifies and on how SQLGlot
parses, so the same QWED version can decide differently under another
release of either. ``pyproject.toml`` bounds each to a range a library
install may take; ``requirements-server.txt``, the server image's lock, pins
the one release CI tests and the image runs.

    python scripts/engine_versions.py pins     # constraints: the lock's pins
    python scripts/engine_versions.py floors   # constraints: the range's floors

Each prints pip constraints, one per line, for ``pip install -c``. With
``--root DIR`` they are read from another checkout (eval.yml reads the
commit under check with main's script).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINES = ("sympy", "sqlglot")


def ranges(pyproject: str | None = None, root: Path = ROOT) -> dict[str, tuple[str, str]]:
    """Each engine's (floor, cap) in pyproject.toml's dependencies:
    ``name>=floor,<cap``. Raises when one is not written so."""
    text = pyproject if pyproject is not None else (root / "pyproject.toml").read_text(encoding="utf-8")
    found = {}
    for name in ENGINES:
        match = re.search(rf'^\s*"{name}>=([0-9][0-9.]*),<([0-9][0-9.]*)"', text, re.MULTILINE)
        if match is None:
            raise ValueError(f"pyproject.toml must require {name} as \"{name}>=FLOOR,<CAP\"")
        found[name] = (match.group(1), match.group(2))
    return found


def pins(lock: str | None = None, root: Path = ROOT) -> dict[str, str]:
    """Each engine's pinned release in requirements-server.txt."""
    text = lock if lock is not None else (root / "requirements-server.txt").read_text(encoding="utf-8")
    found = {}
    for name in ENGINES:
        match = re.search(rf"^{name}==([0-9][0-9.]*)\s", text, re.MULTILINE)
        if match is None:
            raise ValueError(f"requirements-server.txt pins no {name}")
        found[name] = match.group(1)
    return found


def main(argv: list[str]) -> int:
    root = ROOT
    if len(argv) == 3 and argv[1] == "--root":
        root, argv = Path(argv[2]), argv[:1]
    if argv == ["pins"]:
        chosen = pins(root=root)
    elif argv == ["floors"]:
        chosen = {name: floor for name, (floor, _) in ranges(root=root).items()}
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for name, version in chosen.items():
        print(f"{name}=={version}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
