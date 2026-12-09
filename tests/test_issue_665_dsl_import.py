"""Importing the DSL verifier loads neither the settings nor a provider (#665).

dsl_logic_verifier imported TranslationLayer at the top of the module, and
the translator loads qwed_new.config (which reads .env, and then needed
API_KEY_SECRET) and every provider module. verify_from_dsl and
prove_from_dsl need only the parser and Z3, so a provider module that could
not be imported, or a missing setting, made them fail although no model was
asked anything. The translator is now imported where a translation runs, and
a translator that cannot load there is a failed translation, returned as the
bridge's ERROR like any other, not raised.

The import checks run in a fresh interpreter, from an empty folder, without
the secrets tests/conftest.py sets, since this process has loaded both long
ago.
"""

import json
import logging
import os
import pkgutil
import site
import subprocess
import sys
from pathlib import Path

import pytest

import qwed_new.providers
from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier
from qwed_new.core.failure_cause import TRANSLATION_FAILED

SRC = Path(__file__).resolve().parents[1] / "src"
# The server's secrets, which tests/conftest.py sets.
SETTINGS = ("API_KEY_SECRET", "QWED_JWT_SECRET_KEY", "QWED_API_KEY_LOOKUP_SECRET", "QWED_AUDIT_SECRET_KEY")
# Settings that refuse to load: a stand-in for qwed_new.config. The real one
# needs no secret since #670, so the refusal is made here.
REFUSING_SETTINGS = (
    "import sys, types\n"
    "refusing = types.ModuleType('qwed_new.config')\n"
    "def _refuse(name):\n"
    "    raise RuntimeError('QWED_SETTING_UNDER_TEST must be set')\n"
    "refusing.__getattr__ = _refuse\n"
    "sys.modules['qwed_new.config'] = refusing\n"
)
# base holds ProviderConfigError, which the DSL verifier raises; it loads no
# settings and no provider. Every other module of the package is checked.
PROVIDER_MODULES = sorted(
    f"qwed_new.providers.{module.name}" for module in pkgutil.iter_modules(qwed_new.providers.__path__) if module.name != "base"
)
QUESTION = "If x is greater than 5, is x greater than 3?"
# What the bridge returns for a translation that failed (#519).
FAILED_TRANSLATION = ["ERROR", TRANSLATION_FAILED, "LLM translation failed"]
STOPPED = "the translator could not load"


def _fresh(code: str, folder: Path) -> subprocess.CompletedProcess:
    env = {name: value for name, value in os.environ.items() if name not in SETTINGS}
    env["PYTHONPATH"] = str(SRC)
    # The settings also read ~/.qwed/.env, and override the environment with
    # it: the empty folder is home too, so a developer's own file cannot
    # bring the secrets back. User site-packages stay where they were.
    env["HOME"] = env["USERPROFILE"] = str(folder)
    env["PYTHONUSERBASE"] = site.getuserbase()
    result = subprocess.run([sys.executable, "-c", code], cwd=folder, env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return result


def _outcome(result) -> list:
    return [result.status, result.constraint_id, result.error]


def test_the_provider_list_is_not_empty():
    # The parametrised test below would pass with no modules at all.
    assert len(PROVIDER_MODULES) >= 5, PROVIDER_MODULES


def test_importing_the_dsl_verifier_loads_no_settings_and_no_provider(tmp_path):
    code = (
        "import json, sys\n"
        "import qwed_new.core.dsl_logic_verifier\n"
        "print(json.dumps(sorted(name for name in sys.modules if name.startswith('qwed_new'))))\n"
    )
    loaded = json.loads(_fresh(code, tmp_path).stdout)
    assert "qwed_new.config" not in loaded
    assert "qwed_new.core.translator" not in loaded
    assert [name for name in loaded if name.startswith("qwed_new.providers.")] == ["qwed_new.providers.base"]


@pytest.mark.parametrize("module", PROVIDER_MODULES)
def test_a_provider_module_that_cannot_be_imported_leaves_proofs_working(module, tmp_path):
    code = (
        "import sys\n"
        f"sys.modules[{module!r}] = None\n"
        "from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier\n"
        "verifier = DSLLogicVerifier()\n"
        "print(verifier.prove_from_dsl('(GT x 5)', '(GT x 3)').status)\n"
        "print(verifier.verify_from_dsl('(AND (GT x 5) (LT x 10))').status)\n"
    )
    assert _fresh(code, tmp_path).stdout.split() == ["VALID", "SAT"]


def test_a_missing_setting_is_a_failed_translation_not_an_exception(tmp_path):
    # The settings refuse to load, so the translator does. No model is asked
    # anything: the caller reads the bridge's ERROR, and only the log names
    # the setting to fix.
    code = REFUSING_SETTINGS + (
        "import json\n"
        "from pathlib import Path\n"
        "from qwed_new.core.dsl_logic_verifier import DSLLogicVerifier\n"
        f"result = DSLLogicVerifier().verify_from_natural_language({QUESTION!r})\n"
        "print(json.dumps([result.status, result.constraint_id, result.error]))\n"
        "print(Path.home())\n"
    )
    result = _fresh(code, tmp_path)
    outcome, home = result.stdout.splitlines()
    # Home is the empty folder, so no ~/.qwed/.env of the developer's was read.
    assert Path(home).resolve() == tmp_path.resolve()
    assert json.loads(outcome) == FAILED_TRANSLATION
    assert STOPPED in result.stderr
    assert "QWED_SETTING_UNDER_TEST" in result.stderr
    assert "QWED_SETTING_UNDER_TEST" not in result.stdout


def test_a_translator_that_cannot_be_imported_is_a_failed_translation(monkeypatch, caplog):
    # What a provider module that cannot be imported does to the translator.
    monkeypatch.setitem(sys.modules, "qwed_new.core.translator", None)
    with caplog.at_level(logging.WARNING, logger="qwed_new.core.dsl_logic_verifier"):
        result = DSLLogicVerifier().verify_from_natural_language(QUESTION)
    assert _outcome(result) == FAILED_TRANSLATION
    assert result.translation_model is None
    assert result.raw_llm_output is None
    assert STOPPED in caplog.text


def test_a_translator_that_cannot_be_built_is_a_failed_translation(monkeypatch, caplog):
    def refuse(self):
        raise RuntimeError("the translator refused to start")

    monkeypatch.setattr("qwed_new.core.translator.TranslationLayer.__init__", refuse)
    with caplog.at_level(logging.WARNING, logger="qwed_new.core.dsl_logic_verifier"):
        result = DSLLogicVerifier().verify_from_natural_language(QUESTION)
    assert _outcome(result) == FAILED_TRANSLATION
    assert "refused to start" not in (result.error or "")
    assert STOPPED in caplog.text
    assert "refused to start" in caplog.text
