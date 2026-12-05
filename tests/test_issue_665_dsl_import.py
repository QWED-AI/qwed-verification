"""Importing the DSL verifier loads neither the settings nor a provider (#665).

dsl_logic_verifier imported TranslationLayer at the top of the module, and
the translator loads qwed_new.config (which reads .env and needs
API_KEY_SECRET) and every provider module. verify_from_dsl and
prove_from_dsl need only the parser and Z3, so a provider module that could
not be imported, or a missing setting, made them fail although no model was
asked anything. The translator is now imported where a translation runs.

Each check runs in a fresh interpreter, from an empty folder, without the
secrets tests/conftest.py sets, since this process has loaded both long ago.
"""

import json
import os
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import qwed_new.providers

SRC = Path(__file__).resolve().parents[1] / "src"
# What tests/conftest.py sets; qwed_new.config refuses to load without the first.
SETTINGS = ("API_KEY_SECRET", "QWED_JWT_SECRET_KEY", "QWED_API_KEY_LOOKUP_SECRET", "QWED_AUDIT_SECRET_KEY")
# base holds ProviderConfigError, which the DSL verifier raises; it loads no
# settings and no provider. Every other module of the package is checked.
PROVIDER_MODULES = sorted(
    f"qwed_new.providers.{module.name}" for module in pkgutil.iter_modules(qwed_new.providers.__path__) if module.name != "base"
)


def _fresh(code: str, folder: Path) -> str:
    env = {name: value for name, value in os.environ.items() if name not in SETTINGS}
    env["PYTHONPATH"] = str(SRC)
    result = subprocess.run([sys.executable, "-c", code], cwd=folder, env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_the_provider_list_is_not_empty():
    # The parametrised test below would pass with no modules at all.
    assert len(PROVIDER_MODULES) >= 5, PROVIDER_MODULES


def test_importing_the_dsl_verifier_loads_no_settings_and_no_provider(tmp_path):
    code = (
        "import json, sys\n"
        "import qwed_new.core.dsl_logic_verifier\n"
        "print(json.dumps(sorted(name for name in sys.modules if name.startswith('qwed_new'))))\n"
    )
    loaded = json.loads(_fresh(code, tmp_path))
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
    assert _fresh(code, tmp_path).split() == ["VALID", "SAT"]

