"""API_KEY_SECRET is no longer required (#670).

``qwed_new.config.Settings`` raised at import when API_KEY_SECRET was unset,
and nothing read the value: API keys and agent tokens are keyed with
QWED_API_KEY_LOOKUP_SECRET, sessions with QWED_JWT_SECRET_KEY and the audit
chain with QWED_AUDIT_SECRET_KEY. ``qwed init`` and ``qwed doctor`` import
the settings first, so on a fresh install both stopped with a traceback,
before init reached the step that generates the server's secrets.

The requirement is gone, and the variable is ignored if set. The checks run
in a fresh interpreter, in an empty folder that is also home, with none of
the server's secrets or a provider's settings in the environment.
"""

import os
import site
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Only what an interpreter needs to run; nothing a provider or the server
# reads (a list of names to drop missed GOOGLE_API_KEY, which the settings
# read as the Gemini key: CodeAnt).
KEPT = (
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "WINDIR",
    "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "VIRTUAL_ENV",
)


def _fresh_env(home: Path, **extra: str) -> dict:
    env = {name: os.environ[name] for name in KEPT if name in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT)]))
    # Home moves, but user site-packages stay where they were: CircleCI
    # installs there (pip install --user).
    env["PYTHONUSERBASE"] = site.getuserbase()
    env.update(extra)
    return env


def _run(code: str, home: Path, *args: str, **extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", code, *args], cwd=home, env=_fresh_env(home, **extra),
        capture_output=True, text=True, timeout=300, input="",
    )


def _cli(home: Path, *args: str, **extra: str) -> subprocess.CompletedProcess:
    return _run("from qwed_sdk.cli import cli; cli()", home, *args, **extra)


def test_the_settings_load_without_it(tmp_path):
    result = _run("from qwed_new.config import Settings; print(hasattr(Settings, 'API_KEY_SECRET'))", tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


@pytest.mark.parametrize("command", [["init", "--non-interactive", "--skip-tests"], ["doctor"]], ids=["init", "doctor"])
def test_a_fresh_install_runs_the_command_without_a_traceback(tmp_path, command):
    result = _cli(tmp_path, *command)
    output = result.stdout + result.stderr
    assert "Traceback" not in output, output
    assert "API_KEY_SECRET" not in output, output
    assert "QWED core misconfigured" not in output, output


def test_init_reaches_the_provider_setup(tmp_path):
    # Without a provider it stops there, asking for one: the step the
    # settings' refusal used to keep it from reaching.
    result = _cli(tmp_path, "init", "--non-interactive", "--skip-tests")
    text = result.stdout + result.stderr
    assert "engine ready" in text
    assert "LLM Provider Setup" in text


def test_doctor_reports_the_engines(tmp_path):
    result = _cli(tmp_path, "doctor")
    assert "System Health Check" in result.stdout
    assert "math engine ready" in result.stdout


@pytest.mark.parametrize("value", ["an-old-value", ""], ids=["set", "empty"])
def test_an_old_dotenv_that_still_sets_it_works_and_it_is_ignored(tmp_path, value):
    (tmp_path / ".env").write_text(f"API_KEY_SECRET={value}\n", encoding="utf-8")
    result = _run(
        "from qwed_new.config import Settings, load_dotenv_ordered\n"
        "load_dotenv_ordered()\n"
        "print(hasattr(Settings, 'API_KEY_SECRET'))",
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


@pytest.mark.parametrize("path", [
    ".env.example", ".config/.env.example", "deploy/.env.example", "deploy/docker-compose.yml",
    "deploy/kubernetes/secret.yaml.example", "Dockerfile", "README.md",
    ".github/workflows/ci.yml", ".github/workflows/docker-images.yml",
])
def test_no_setup_asks_for_it(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    assert not any(
        "API_KEY_SECRET" in line and "LOOKUP" not in line for line in text.splitlines()
    ), path
