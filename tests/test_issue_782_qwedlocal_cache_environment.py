"""#782: what QWEDLocal caches is bound to the environment that computed it.

A cached answer was found by the exact query, the provider, the model and a
policy constant bumped by hand. So a release that tightened CodeVerifier
without the bump would have gone on answering SAFE from the cache, an
interpreter with other builtins read another's answers, and 16.0.0 returned
15.0.1's proof_ref, in the encoding 16.0.0 no longer computes.

The key now also holds the Python version and implementation, the installed
qwed_sdk and qwed_new, and the engine's own library (SymPy for maths, Z3 for
logic). An environment that cannot be named is not cached at all.
"""

import json
import sys
from types import SimpleNamespace

import pytest
from hypothesis import given, settings, strategies as st

import qwed_new
import qwed_sdk
import qwed_sdk.cache as cache_module
import qwed_sdk.qwed_local as qwed_local
from qwed_new.core import code_verifier
from qwed_new.core.diagnostics import PROOF_ENCODING

QWEDLocal = qwed_local.QWEDLocal

SAFE_CODE = "x = 1 + 1"
UNSAFE_CODE = "import os\nos.system('id')"
# The proof_ref 15.0.1 computed for SAFE_CODE, in its Python-specific encoding.
SUPERSEDED_PROOF_REF = "sha256:" + "9dab3e" + "0" * 58


@pytest.fixture
def local(monkeypatch, tmp_path):
    """A QWEDLocal with the cache on, in a directory of its own."""
    monkeypatch.setenv("QWED_QUIET", "1")
    client = QWEDLocal(base_url="http://localhost:11434/v1", model="llama3", cache=False)
    client._cache = cache_module.VerificationCache(cache_dir=str(tmp_path))
    client._cache_context_class = cache_module.CacheContext
    return client


@pytest.fixture
def engine_runs(monkeypatch):
    """The codes CodeVerifier was run on, in order."""
    runs = []
    verify = code_verifier.CodeVerifier.verify_code

    def counted(self, code, language="python"):
        runs.append(code)
        return verify(self, code, language=language)

    monkeypatch.setattr(code_verifier.CodeVerifier, "verify_code", counted)
    return runs


def _python(monkeypatch, version=(3, 11, 4), implementation="cpython", platform="linux"):
    """Run as another Python, as far as the cache can tell."""
    monkeypatch.setattr(
        qwed_local, "sys",
        SimpleNamespace(
            version_info=version + ("final", 0), implementation=SimpleNamespace(name=implementation),
            modules=sys.modules, platform=platform,
        ),
    )


def _scripted(client, replies):
    """Answer the model's calls from ``replies``, and keep the prompts."""
    prompts = []
    pending = iter(replies)

    def call(prompt):
        prompts.append(prompt)
        return next(pending)

    client._call_llm = call
    return prompts


# ---------------------------------------------------------------------------
# The environment
# ---------------------------------------------------------------------------

def test_the_environment_names_python_the_sdk_the_server_package_and_the_library():
    import sympy

    assert json.loads(qwed_local._cache_environment("sympy")) == {
        "python": ".".join(str(part) for part in sys.version_info[:3]),
        "implementation": sys.implementation.name,
        "platform": sys.platform,
        "qwed_sdk": qwed_sdk.__version__,
        "qwed_new": qwed_new.__version__,
        "sympy": sympy.__version__,
    }


def test_z3_is_named_by_the_version_it_reports():
    import z3

    assert json.loads(qwed_local._cache_environment("z3"))["z3"] == z3.get_version_string()


def test_a_package_that_is_not_loaded_is_part_of_the_environment():
    environment = json.loads(qwed_local._cache_environment("no_such_package_782"))
    assert environment["no_such_package_782"] is None
    assert qwed_local._cache_environment("no_such_package_782") != qwed_local._cache_environment()


@pytest.mark.parametrize("version", [None, "", " ", "\t\n", 16, 16.0, b"16.0.0", ("16", "0", "0"), True])
def test_an_environment_with_a_version_that_cannot_be_read_is_not_named(monkeypatch, version):
    monkeypatch.setattr(qwed_new, "__version__", version)
    assert qwed_local._cache_environment() is None


@settings(max_examples=200, deadline=None)
@given(first=st.tuples(st.text(min_size=1, max_size=12), st.text(min_size=1, max_size=12)),
       second=st.tuples(st.text(min_size=1, max_size=12), st.text(min_size=1, max_size=12)))
def test_property_two_pairs_of_versions_share_an_environment_only_if_they_are_equal(first, second):
    def environment(versions):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(qwed_sdk, "__version__", versions[0])
            patch.setattr(qwed_new, "__version__", versions[1])
            return qwed_local._cache_environment()

    one, other = environment(first), environment(second)
    blank = any(not part.strip() for part in first + second)
    if not blank:
        assert (one == other) is (first == second)


# ---------------------------------------------------------------------------
# verify_code
# ---------------------------------------------------------------------------

def test_the_same_code_in_the_same_environment_is_answered_from_the_cache(local, engine_runs):
    first = local.verify_code(SAFE_CODE)
    second = local.verify_code(SAFE_CODE)

    assert engine_runs == [SAFE_CODE]
    assert first.verified is True
    assert second.verified is True
    assert second.evidence == first.evidence


# What a version may differ by and still look the same.
OTHER_VERSIONS = [
    "16.0.1", "17.0.0", "15.0.1", "16.0", "16.0.0.0", "16.0.0rc1", "16.0.0RC1", "16.0.0+local", "v16.0.0",
    "16.0.0 ", " 16.0.0", "16.0.0\n", "16.0.0\u00a0", "16.0.0\u200b", "16.\uff10.0", "16\u2024 0.0", "１６.0.0",
]


@pytest.mark.parametrize("package", [qwed_new, qwed_sdk], ids=["qwed_new", "qwed_sdk"])
@pytest.mark.parametrize("version", OTHER_VERSIONS)
def test_an_answer_cached_under_one_version_is_a_miss_under_another(local, engine_runs, monkeypatch, package, version):
    monkeypatch.setattr(package, "__version__", "16.0.0")
    local.verify_code(SAFE_CODE)

    monkeypatch.setattr(package, "__version__", version)
    local.verify_code(SAFE_CODE)

    assert engine_runs == [SAFE_CODE, SAFE_CODE]


def test_an_upgrade_and_a_downgrade_each_read_only_their_own_answers(local, engine_runs, monkeypatch):
    monkeypatch.setattr(qwed_new, "__version__", "16.0.0")
    local.verify_code(SAFE_CODE)
    monkeypatch.setattr(qwed_new, "__version__", "16.1.0")
    local.verify_code(SAFE_CODE)
    assert len(engine_runs) == 2, "the upgrade must not read what 16.0.0 cached"

    monkeypatch.setattr(qwed_new, "__version__", "15.0.1")
    local.verify_code(SAFE_CODE)
    assert len(engine_runs) == 3, "the downgrade must not read what a later release cached"

    # Each release still has its own answer.
    for version in ("16.0.0", "16.1.0", "15.0.1"):
        monkeypatch.setattr(qwed_new, "__version__", version)
        local.verify_code(SAFE_CODE)
    assert len(engine_runs) == 3


@pytest.mark.parametrize("version, implementation, platform", [
    ((3, 12, 4), "cpython", "linux"), ((3, 11, 5), "cpython", "linux"), ((3, 10, 4), "cpython", "linux"),
    ((4, 11, 4), "cpython", "linux"), ((3, 11, 4), "pypy", "linux"), ((3, 11, 4), "CPython", "linux"),
    # WindowsError is a builtin on Windows only, so code that reads it is
    # admitted there and not elsewhere.
    ((3, 11, 4), "cpython", "win32"), ((3, 11, 4), "cpython", "darwin"), ((3, 11, 4), "cpython", "Linux"),
])
def test_an_answer_cached_by_one_python_is_a_miss_in_another(
    local, engine_runs, monkeypatch, version, implementation, platform,
):
    _python(monkeypatch)
    local.verify_code(SAFE_CODE)
    local.verify_code(SAFE_CODE)
    assert len(engine_runs) == 1

    _python(monkeypatch, version, implementation, platform)
    local.verify_code(SAFE_CODE)

    assert len(engine_runs) == 2


def test_a_release_level_of_python_is_not_part_of_the_environment(monkeypatch):
    _python(monkeypatch)
    assert json.loads(qwed_local._cache_environment())["python"] == "3.11.4"


def test_an_answer_cached_under_one_policy_constant_is_a_miss_under_another(local, engine_runs, monkeypatch):
    local.verify_code(SAFE_CODE)
    monkeypatch.setattr(qwed_local, "CODE_CACHE_POLICY_VERSION", "code_verifier-v5")
    local.verify_code(SAFE_CODE)

    assert len(engine_runs) == 2


@pytest.mark.parametrize("version", [None, "", " ", 16])
def test_an_answer_is_not_cached_when_the_environment_cannot_be_named(local, engine_runs, monkeypatch, version):
    monkeypatch.setattr(qwed_new, "__version__", version)

    first = local.verify_code(SAFE_CODE)
    second = local.verify_code(SAFE_CODE)

    assert engine_runs == [SAFE_CODE, SAFE_CODE]
    assert first.verified is True
    assert second.verified is True
    assert local._cache.get_stats().total_entries == 0


def _store(local, context_fields, code, proof_ref=SUPERSEDED_PROOF_REF):
    """Put a SAFE answer for ``code`` into the cache under a context, as a
    release that built its contexts that way would have."""
    fields = {"provider": local.provider or "local", "model": "code_verifier", **context_fields}
    local._cache.set(
        f"code:{code}",
        {"verified": True, "value": "SAFE", "confidence": 1.0,
         "evidence": {"status": "VERIFIED", "admission": "ADMIT", "proof_ref": proof_ref, "method": "code_verifier"}},
        cache_module.CacheContext(**fields),
    )


@pytest.mark.parametrize("context_fields", [
    # As releases before this change built it: no environment.
    {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION},
    # An environment of another shape that names the same versions.
    {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION, "env_fingerprint": "16.0.0"},
    {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION, "env_fingerprint": "{}"},
    {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION, "env_fingerprint": "null"},
    # The environment moved into another field.
    {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION, "tenant_id": "ENVIRONMENT"},
    {"policy_version": "ENVIRONMENT"},
], ids=["no environment", "a bare version", "an empty object", "null", "as the tenant", "as the policy"])
def test_a_safe_answer_cached_under_another_context_is_never_read(local, engine_runs, context_fields):
    environment = qwed_local._cache_environment()
    fields = {key: environment if value == "ENVIRONMENT" else value for key, value in context_fields.items()}
    _store(local, fields, UNSAFE_CODE)

    result = local.verify_code(UNSAFE_CODE)

    assert engine_runs == [UNSAFE_CODE]
    assert (result.verified, result.value) == (False, "UNSAFE")


def test_a_safe_answer_cached_by_another_release_does_not_admit_code_this_one_refuses(local, engine_runs, monkeypatch):
    # The case the constant was bumped by hand for: an earlier release
    # admitted this, the installed one does not.
    installed = qwed_new.__version__
    monkeypatch.setattr(qwed_new, "__version__", "15.0.1")
    _store(local, {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION,
                   "env_fingerprint": qwed_local._cache_environment()}, UNSAFE_CODE)
    assert local.verify_code(UNSAFE_CODE).verified is True, "15.0.1 reads its own entry"

    monkeypatch.setattr(qwed_new, "__version__", installed)
    result = local.verify_code(UNSAFE_CODE)

    assert (result.verified, result.value) == (False, "UNSAFE")
    assert engine_runs == [UNSAFE_CODE]


def test_a_cached_proof_ref_is_never_in_a_superseded_encoding(local, monkeypatch):
    fresh = code_verifier.CodeVerifier().verify_code(SAFE_CODE)
    monkeypatch.setattr(qwed_new, "__version__", "15.0.1")
    _store(local, {"policy_version": qwed_local.CODE_CACHE_POLICY_VERSION,
                   "env_fingerprint": qwed_local._cache_environment()}, SAFE_CODE)
    monkeypatch.setattr(qwed_new, "__version__", "16.0.0")

    for _ in range(2):  # computed, then from the cache
        evidence = local.verify_code(SAFE_CODE).evidence
        assert evidence["proof_ref"] == fresh.proof_ref
        assert evidence["proof_ref"] != SUPERSEDED_PROOF_REF
        assert evidence["proof_encoding"] == PROOF_ENCODING


def test_the_answer_says_how_its_proof_ref_was_computed(local):
    evidence = local.verify_code(SAFE_CODE).evidence
    assert evidence["proof_encoding"] == PROOF_ENCODING
    assert local.verify_code(UNSAFE_CODE).evidence["proof_encoding"] == PROOF_ENCODING


def test_exact_input_binding_is_kept(local, engine_runs):
    # GHSA-44m4-j26j-rg3w: code that differs in case or spacing is other code.
    local.verify_code("x = 1 # c open('f','w')")
    result = local.verify_code("x = 1 # c\nopen('f','w')")

    assert len(engine_runs) == 2
    assert result.verified is False


def test_with_the_cache_off_nothing_is_read_or_stored(monkeypatch, engine_runs):
    monkeypatch.setenv("QWED_QUIET", "1")
    client = QWEDLocal(base_url="http://localhost:11434/v1", model="llama3", cache=False)

    assert client._cache_context("code_verifier", qwed_local.CODE_CACHE_POLICY_VERSION) is None
    client.verify_code(SAFE_CODE)
    client.verify_code(SAFE_CODE)
    assert engine_runs == [SAFE_CODE, SAFE_CODE]


# ---------------------------------------------------------------------------
# verify_math and verify_logic
# ---------------------------------------------------------------------------

MATH_REPLIES = ["5", "sympy.Integer(2) + 3"]
LOGIC_REPLIES = ["TRUE", "Or(Bool('p'), Not(Bool('p')))"]


def _math(local):
    return local.verify_math("2 + 3")


def _logic(local):
    return local.verify_logic("Is P or not P true?")


def _other_qwed(monkeypatch):
    monkeypatch.setattr(qwed_new, "__version__", "16.0.1")


def _other_sdk(monkeypatch):
    monkeypatch.setattr(qwed_sdk, "__version__", "16.0.1")


def _other_python(monkeypatch):
    _python(monkeypatch, (3, 99, 0))


def _other_sympy(monkeypatch):
    import sympy

    monkeypatch.setattr(sympy, "__version__", "0.0.1")


def _other_z3(monkeypatch):
    import z3

    monkeypatch.setattr(z3, "get_version_string", lambda: "0.0.1")


def _other_math_policy(monkeypatch):
    monkeypatch.setattr(qwed_local, "MATH_CACHE_POLICY_VERSION", "math-v3")


def _other_logic_policy(monkeypatch):
    monkeypatch.setattr(qwed_local, "LOGIC_CACHE_POLICY_VERSION", "logic-v3")


@pytest.mark.parametrize("ask, replies", [(_math, MATH_REPLIES), (_logic, LOGIC_REPLIES)], ids=["maths", "logic"])
def test_the_same_query_in_the_same_environment_is_answered_from_the_cache(local, ask, replies):
    prompts = _scripted(local, replies * 2)

    first = ask(local)
    second = ask(local)

    assert len(prompts) == 2, "the second call must come from the cache"
    assert second.value == first.value
    assert second.evidence == first.evidence


@pytest.mark.parametrize("ask, replies, change", [
    (_math, MATH_REPLIES, _other_qwed),
    (_math, MATH_REPLIES, _other_sdk),
    (_math, MATH_REPLIES, _other_python),
    (_math, MATH_REPLIES, _other_sympy),
    (_math, MATH_REPLIES, _other_math_policy),
    (_logic, LOGIC_REPLIES, _other_qwed),
    (_logic, LOGIC_REPLIES, _other_sdk),
    (_logic, LOGIC_REPLIES, _other_python),
    (_logic, LOGIC_REPLIES, _other_z3),
    (_logic, LOGIC_REPLIES, _other_logic_policy),
], ids=[
    "maths, qwed_new", "maths, qwed_sdk", "maths, python", "maths, sympy", "maths, policy",
    "logic, qwed_new", "logic, qwed_sdk", "logic, python", "logic, z3", "logic, policy",
])
def test_a_cached_answer_is_a_miss_once_its_environment_changes(local, monkeypatch, ask, replies, change):
    prompts = _scripted(local, replies * 2)
    ask(local)

    change(monkeypatch)
    ask(local)

    assert len(prompts) == 4, "the second call must reach the model, not the first one's entry"


@pytest.mark.parametrize("ask, replies, change", [
    (_math, MATH_REPLIES, _other_z3),
    (_logic, LOGIC_REPLIES, _other_sympy),
], ids=["maths, z3", "logic, sympy"])
def test_another_engines_library_does_not_empty_the_cache(local, monkeypatch, ask, replies, change):
    prompts = _scripted(local, replies * 2)
    ask(local)

    change(monkeypatch)
    ask(local)

    assert len(prompts) == 2


@pytest.mark.parametrize("ask, replies", [(_math, MATH_REPLIES), (_logic, LOGIC_REPLIES)], ids=["maths", "logic"])
def test_a_query_is_not_cached_when_the_environment_cannot_be_named(local, monkeypatch, ask, replies):
    prompts = _scripted(local, replies * 2)
    monkeypatch.setattr(qwed_sdk, "__version__", None)

    ask(local)
    ask(local)

    assert len(prompts) == 4
    assert local._cache.get_stats().total_entries == 0
