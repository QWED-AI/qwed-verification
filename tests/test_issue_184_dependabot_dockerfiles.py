"""#184: Dependabot keeps every Dockerfile's base image up to date.

The docker entry read only the root ``Dockerfile``, so
``docker/crosshair-sandbox/Dockerfile``, which uses the same base image, was
left behind. Every Dockerfile in the repository must sit in a directory a
docker entry reads.

Dependabot expands glob patterns only under ``directories``; ``directory``
is a plain path. Matching here is per path segment and case-sensitive, so a
pattern never matches across a ``/`` and a test on Windows does not ignore
case. Dependabot expands a pattern with Ruby's
``Dir.glob(dir, File::FNM_DOTMATCH)`` (``file_fetcher_command.rb`` in
dependabot-core): ``**`` followed by another segment spans any number of
directories, a ``**`` at the end matches one segment, like ``*``, and
wildcards match names that start with a dot.

The search covers the repository's own files. In a git checkout these are
the files git lists: those it tracks, and new ones it does not ignore, so a
Dockerfile anywhere in the repository counts, in build/ or dist/ as well,
while a local file that git ignores does not. Outside a checkout the tree is
walked instead, skipping caches, virtual environments, installed packages
and any directory with a ``.git`` of its own (a worktree or a nested
repository).
"""

import os
import re
import shutil
import subprocess
import sys
from fnmatch import fnmatchcase
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
GIT = shutil.which("git")
# For the walk outside a checkout: directories that are not the repository's
# own files.
SKIP_PARTS = {
    ".git", ".venv", "venv", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".hypothesis", "__pycache__", "node_modules", "site-packages",
}


# Dockerfile, Containerfile, server.Dockerfile, Dockerfile.dev: the name is
# the word itself, or the word joined to the rest by a dot.
DOCKERFILE_NAME = re.compile(r"^(?:[\w.-]+\.)?(?:docker|container)file(?:\.[\w.-]+)?$", re.IGNORECASE)


def _is_dockerfile(name):
    return bool(DOCKERFILE_NAME.match(name))


def _git_files(root):
    """The files git lists under root (tracked, and new ones it does not
    ignore), as paths relative to root, or None outside a checkout of root."""
    if GIT is None:
        return None
    top = subprocess.run(
        [GIT, "rev-parse", "--show-toplevel"], cwd=root, capture_output=True, text=True, check=False
    )
    if top.returncode != 0 or Path(top.stdout.strip()).resolve() != Path(root).resolve():
        return None
    listed = subprocess.run(
        [GIT, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root, capture_output=True, check=False,
    )
    # In a checkout, a failed listing stops the test: the walk below would
    # pass over tracked files in directories it skips.
    assert listed.returncode == 0, listed.stderr.decode("utf-8", "replace")
    # os.fsdecode keeps a name that is not UTF-8 instead of failing, and a
    # file deleted from the working tree but still in the index is left out.
    names = [Path(os.fsdecode(raw)) for raw in listed.stdout.split(b"\0") if raw]
    return [name for name in names if (Path(root) / name).is_file()]


def _walked_files(root):
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = [
            d for d in subdirectories
            if d not in SKIP_PARTS and not (Path(directory) / d / ".git").exists()
        ]
        for name in files:
            yield (Path(directory) / name).relative_to(root)


def _dockerfile_directories():
    files = _git_files(ROOT)
    found = set()
    for path in files if files is not None else _walked_files(ROOT):
        if _is_dockerfile(path.name):
            parent = path.parent.as_posix()
            found.add("/" if parent == "." else "/" + parent)
    return found


def _segments(path):
    return [part for part in path.split("/") if part]


def _glob_covers(directory, pattern):
    names, globs = _segments(directory), _segments(pattern)

    def match(i, j):
        if j == len(globs):
            return i == len(names)
        if globs[j] == "**" and j + 1 < len(globs):
            return any(match(k, j + 1) for k in range(i, len(names) + 1))
        segment = "*" if globs[j] == "**" else globs[j]
        return i < len(names) and fnmatchcase(names[i], segment) and match(i + 1, j + 1)

    return match(0, 0)


def _covered(directory, entries):
    for entry in entries:
        if "directory" in entry and _segments(entry["directory"]) == _segments(directory):
            return True
        if any(_glob_covers(directory, pattern) for pattern in entry.get("directories", [])):
            return True
    return False


def _docker_entries():
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    return [entry for entry in config["updates"] if entry["package-ecosystem"] == "docker"]


@pytest.mark.parametrize("name, dockerfile", [
    ("Dockerfile", True), ("server.Dockerfile", True), ("Dockerfile.dev", True),
    ("Containerfile", True), ("api.dockerfile", True), (".dockerignore", False),
    ("docker-compose.yml", False), ("test_issue_184_dependabot_dockerfiles.py", False),
    ("dockerfiles", False),
])
def test_dockerfile_names(name, dockerfile):
    assert _is_dockerfile(name) is dockerfile


@pytest.mark.parametrize("directory, entry, covered", [
    ("/", {"directory": "/"}, True),
    ("/docker/crosshair-sandbox", {"directories": ["/", "/docker/crosshair-sandbox"]}, True),
    ("/docker/crosshair-sandbox", {"directories": ["/docker/*"]}, True),
    ("/docker/crosshair-sandbox", {"directories": ["/**/*"]}, True),
    ("/docker", {"directories": ["/**/*"]}, True),
    ("/docker/crosshair-sandbox", {"directories": ["/**"]}, False),
    ("/docker", {"directories": ["/**"]}, True),
    ("/.devcontainer", {"directories": ["/*"]}, True),
    ("/.devcontainer", {"directories": ["/**/*"]}, True),
    ("/.devcontainer/sub", {"directories": ["/**/sub"]}, True),
    ("/.devcontainer", {"directories": ["/.devcontainer"]}, True),
    ("/.devcontainer", {"directories": ["/.*"]}, True),
    ("/docker/crosshair-sandbox", {"directory": "/docker/*"}, False),
    ("/docker/crosshair-sandbox", {"directories": ["/*"]}, False),
    ("/docker/crosshair-sandbox", {"directories": ["/docker*"]}, False),
    ("/docker/crosshair-sandbox", {"directories": ["/Docker/crosshair-sandbox"]}, False),
    ("/docker/crosshair-sandbox", {"directory": "/"}, False),
])
def test_coverage_matching(directory, entry, covered):
    assert _covered(directory, [entry]) is covered


def test_the_search_skips_another_checkout_inside_the_repository(tmp_path, monkeypatch):
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    for sub in ("worktrees/topic", "nested", ".devcontainer"):
        (tmp_path / sub).mkdir(parents=True)
        (tmp_path / sub / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "worktrees" / "topic" / ".git").write_text("gitdir: elsewhere\n")
    (tmp_path / "nested" / ".git").mkdir()
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)

    assert _dockerfile_directories() == {"/", "/.devcontainer"}


@pytest.mark.skipif(GIT is None, reason="needs git")
def test_in_a_checkout_the_search_reads_what_git_lists(tmp_path, monkeypatch):
    def git(*args):
        subprocess.run([GIT, *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", ".")
    (tmp_path / ".gitignore").write_text("build/\ndist/\n")
    for sub in ("build", "dist", "new"):
        (tmp_path / sub).mkdir()
        (tmp_path / sub / "Dockerfile").write_text("FROM scratch\n")
    # Tracked although its directory is ignored; dist/ stays a local file
    # git ignores; new/ is not tracked yet, and not ignored.
    git("add", "-f", "build/Dockerfile")
    git("add", ".gitignore")
    # Tracked, then deleted from the working tree without staging it.
    (tmp_path / "gone").mkdir()
    (tmp_path / "gone" / "Dockerfile").write_text("FROM scratch\n")
    git("add", "gone/Dockerfile")
    (tmp_path / "gone" / "Dockerfile").unlink()
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)

    assert _dockerfile_directories() == {"/build", "/new"}


def test_a_failed_git_listing_in_a_checkout_fails_the_search(tmp_path, monkeypatch):
    def fake_run(args, **kwargs):
        if "rev-parse" in args:
            return subprocess.CompletedProcess(args, 0, stdout=f"{tmp_path}\n", stderr="")
        return subprocess.CompletedProcess(args, 128, stdout=b"", stderr=b"fatal: index file corrupt")

    monkeypatch.setattr(sys.modules[__name__], "GIT", "git")
    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(AssertionError, match="index file corrupt"):
        _git_files(tmp_path)


def test_the_repository_has_both_dockerfiles():
    assert {"/", "/docker/crosshair-sandbox"} <= _dockerfile_directories()


def test_every_dockerfile_directory_has_a_docker_entry():
    entries = _docker_entries()
    missing = [d for d in sorted(_dockerfile_directories()) if not _covered(d, entries)]

    assert missing == []
