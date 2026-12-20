"""#785: an option that changes a verdict is in the verdict's evidence.

QWED is a library as well as a server. ``CodeVerifier(trusted_modules=...,
bound_names=...)`` changes which code is admitted, and
``SchemaVerifier.verify(strict=..., currency=...)`` with the constructor's
``enable_math_delegation`` changes what a schema check refuses. None of them
was in the evidence, so two configurations gave one ``proof_ref`` for
verdicts reached under different rules.

- CodeVerifier names its configuration only when it is not the default, so
  the evidence and ``proof_ref`` of every verdict the server's routes return
  (they use the default) are as they were.
- SchemaVerifier, which no route uses, always names its three options.
"""

import json
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from qwed_new.core import code_admission
from qwed_new.core.code_verifier import CodeVerifier
from qwed_new.core.reverification import NOT_REPRODUCED, REPRODUCED, reverify
from qwed_new.core.schema_verifier import SchemaVerifier

FIXTURES = Path(__file__).resolve().parent.parent / "sdk-fixtures"

PLAIN = "x = 1 + 1"
USES_NUMPY = "import numpy\nx = numpy.zeros(3)"
READS_NP = "x = np.zeros(3)"


def _evidence(result):
    return json.loads(result.proof_evidence)


# ---------------------------------------------------------------------------
# CodeVerifier
# ---------------------------------------------------------------------------

def test_the_default_configuration_adds_nothing_to_the_evidence():
    result = CodeVerifier().verify_code(PLAIN)

    assert set(_evidence(result)) == {
        "engine", "language", "code", "is_safe", "critical_count", "warning_count", "issue_types",
    }


@pytest.mark.parametrize("name", ["code_safe", "code_unsafe"])
def test_the_default_proof_ref_is_the_one_the_route_returned_before(name):
    # sdk-fixtures holds what /verify/code answered before this change.
    stored = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    code = {"code_safe": "x = 1 + 1", "code_unsafe": "import os\nos.system('rm -rf /')"}[name]

    assert CodeVerifier().verify_code(code).proof_ref == stored["proof_ref"]


@pytest.mark.parametrize("empty", [(), [], set(), frozenset(), "", {}, iter(())],
                         ids=["tuple", "list", "set", "frozenset", "text", "dict", "iterator"])
def test_an_empty_option_is_the_default(empty):
    default = CodeVerifier().verify_code(PLAIN)

    assert CodeVerifier(trusted_modules=empty).verify_code(PLAIN).proof_ref == default.proof_ref
    if not hasattr(empty, "__next__"):
        assert CodeVerifier(bound_names=empty).verify_code(PLAIN).proof_ref == default.proof_ref
        assert CodeVerifier(trusted_modules=empty, bound_names=empty).verify_code(PLAIN).proof_ref == default.proof_ref


def test_a_configuration_is_named_in_the_evidence_as_sorted_lists():
    result = CodeVerifier(trusted_modules={"scipy", "numpy"}, bound_names=["pd", "np", "np"]).verify_code(PLAIN)

    assert _evidence(result)["configuration"] == {
        "trusted_modules": ["numpy", "scipy"], "bound_names": ["np", "pd"],
    }


def test_one_option_alone_names_the_other_as_empty():
    assert _evidence(CodeVerifier(trusted_modules=["numpy"]).verify_code(PLAIN))["configuration"] == {
        "trusted_modules": ["numpy"], "bound_names": [],
    }
    assert _evidence(CodeVerifier(bound_names=["np"]).verify_code(PLAIN))["configuration"] == {
        "trusted_modules": [], "bound_names": ["np"],
    }


CONFIGURATIONS = {
    "default": {},
    "numpy trusted": {"trusted_modules": ["numpy"]},
    "numpy and scipy trusted": {"trusted_modules": ["numpy", "scipy"]},
    "np bound": {"bound_names": ["np"]},
    "np and pd bound": {"bound_names": ["np", "pd"]},
    "numpy trusted, np bound": {"trusted_modules": ["numpy"], "bound_names": ["np"]},
    # The same name under the other option is another configuration.
    "numpy bound": {"bound_names": ["numpy"]},
    "np trusted": {"trusted_modules": ["np"]},
    # Names that only look the same.
    "Numpy trusted": {"trusted_modules": ["Numpy"]},
    "numpy with a space trusted": {"trusted_modules": ["numpy "]},
    "numpy with a zero-width space trusted": {"trusted_modules": ["num\u200bpy"]},
    "numpy in fullwidth trusted": {"trusted_modules": ["\uff4e\uff55\uff4d\uff50\uff59"]},
    "numpy with a Cyrillic y trusted": {"trusted_modules": ["nump\u0443"]},
    "a submodule trusted": {"trusted_modules": ["numpy.linalg"]},
    # Two names, and one name that reads as their join.
    "a and b trusted": {"trusted_modules": ["a", "b"]},
    "a,b trusted": {"trusted_modules": ["a,b"]},
    "ab trusted": {"trusted_modules": ["ab"]},
}


@pytest.mark.parametrize("code", [PLAIN, USES_NUMPY, READS_NP])
def test_each_configuration_gives_its_own_proof_ref(code):
    refs = {name: CodeVerifier(**options).verify_code(code).proof_ref for name, options in CONFIGURATIONS.items()}

    assert None not in refs.values()
    assert len(set(refs.values())) == len(CONFIGURATIONS), "two configurations share a proof_ref"


def test_the_proof_ref_differs_whether_or_not_the_verdict_does():
    default, trusted = CodeVerifier(), CodeVerifier(trusted_modules=["numpy"])

    # Another verdict: numpy is admitted only where it is trusted.
    assert default.verify_code(USES_NUMPY).developer_fields["is_valid"] is False
    assert trusted.verify_code(USES_NUMPY).developer_fields["is_valid"] is True
    assert default.verify_code(USES_NUMPY).proof_ref != trusted.verify_code(USES_NUMPY).proof_ref
    # The same verdict, for code that does not use it: still other rules.
    assert default.verify_code(PLAIN).developer_fields["is_valid"] is True
    assert trusted.verify_code(PLAIN).developer_fields["is_valid"] is True
    assert default.verify_code(PLAIN).proof_ref != trusted.verify_code(PLAIN).proof_ref


@pytest.mark.parametrize("first, second", [
    (["numpy", "scipy"], ["scipy", "numpy"]),
    (["numpy", "scipy"], ("numpy", "scipy", "numpy")),
    (["numpy"], {"numpy"}),
    (["numpy"], frozenset({"numpy"})),
    (["numpy"], (name for name in ["numpy"])),
])
def test_the_order_and_the_container_of_the_names_do_not_matter(first, second):
    one = CodeVerifier(trusted_modules=first, bound_names=["np"]).verify_code(USES_NUMPY)
    other = CodeVerifier(trusted_modules=second, bound_names=("np",)).verify_code(USES_NUMPY)

    assert one.proof_ref == other.proof_ref


def test_a_member_of_a_string_enum_is_named_by_its_value_as_the_checks_compare_it():
    from enum import Enum

    class Name(str, Enum):
        NP = "np"
        NUMPY = "numpy"

    by_member = CodeVerifier(trusted_modules=[Name.NUMPY], bound_names=[Name.NP])
    by_value = CodeVerifier(trusted_modules=["numpy"], bound_names=["np"])

    for code in (PLAIN, USES_NUMPY, READS_NP):
        member, value = by_member.verify_code(code), by_value.verify_code(code)
        assert member.developer_fields["is_valid"] is value.developer_fields["is_valid"]
        assert member.proof_ref == value.proof_ref
    assert _evidence(by_member.verify_code(PLAIN))["configuration"] == {
        "trusted_modules": ["numpy"], "bound_names": ["np"],
    }
    # The checks do read the member as its value: the code is admitted.
    assert by_member.verify_code(READS_NP).developer_fields["is_valid"] is True


def test_a_subclass_of_str_with_its_own_text_is_named_by_its_value():
    class Loud(str):
        def __str__(self):
            return "SOMETHING ELSE"

    assert code_admission.configuration_evidence([Loud("numpy")], [Loud("np")]) == {
        "configuration": {"trusted_modules": ["numpy"], "bound_names": ["np"]},
    }


def test_names_given_as_one_string_are_named_as_the_verifier_reads_them():
    # A string is an iterable of its characters, and that is how the
    # verifier reads it: the evidence says so, not what the caller meant.
    assert _evidence(CodeVerifier(bound_names="np").verify_code(PLAIN))["configuration"]["bound_names"] == ["n", "p"]


class _Unstable:
    """An object whose text is its address: never the same twice."""


NOT_TEXT = [
    [1, 2], [None], [("a", "b")], [b"numpy"], [1, "a"], ["numpy", 1], [True], [1.5],
    # Text of these is not the same in every process: a set's order, an address.
    [frozenset({"numpy", "scipy", "pandas", "sympy"})], [_Unstable()],
]


@pytest.mark.parametrize("names", NOT_TEXT)
@pytest.mark.parametrize("option", ["trusted_modules", "bound_names"])
def test_a_name_that_is_not_text_is_refused_when_the_verifier_is_built(option, names):
    with pytest.raises(TypeError) as refused:
        CodeVerifier(**{option: names})

    assert str(refused.value) == "CodeVerifier's trusted_modules and bound_names must be text."


def test_the_sandbox_fails_closed_for_a_context_key_that_is_not_text():
    from qwed_new.core.secure_code_executor import SecureCodeExecutor

    executor = SecureCodeExecutor.__new__(SecureCodeExecutor)
    checked = executor._is_safe_code(PLAIN, {7: "x"})

    assert checked.status.value == "UNVERIFIABLE"
    assert checked.proof_ref is None


def test_the_deep_scan_and_the_batch_name_the_configuration_too():
    default, configured = CodeVerifier(), CodeVerifier(bound_names=["np"])
    snippets = [{"code": PLAIN, "language": "python"}]

    assert "configuration" not in _evidence(default.verify_python_deep(PLAIN))
    assert "configuration" not in _evidence(default.verify_batch(snippets))
    for result in (configured.verify_python_deep(PLAIN), configured.verify_batch(snippets)):
        assert _evidence(result)["configuration"] == {"trusted_modules": [], "bound_names": ["np"]}
    assert default.verify_python_deep(PLAIN).proof_ref != configured.verify_python_deep(PLAIN).proof_ref
    assert default.verify_batch(snippets).proof_ref != configured.verify_batch(snippets).proof_ref


def test_the_configuration_is_fixed_when_the_verifier_is_built():
    names = ["np"]
    verifier = CodeVerifier(bound_names=names)
    before = verifier.verify_code(READS_NP)
    names.append("pd")

    assert verifier.verify_code(READS_NP).proof_ref == before.proof_ref
    assert _evidence(verifier.verify_code(READS_NP))["configuration"]["bound_names"] == ["np"]


@pytest.mark.parametrize("options", [
    {"trusted_modules": ["numpy"]}, {"bound_names": ["np"]}, {"trusted_modules": ["numpy"], "bound_names": ["np"]},
])
def test_running_again_with_the_default_does_not_reproduce_a_configured_verdict(options):
    # from-diagnostic runs the default CodeVerifier, as the routes do.
    for code in (PLAIN, USES_NUMPY, READS_NP):
        configured = CodeVerifier(**options).verify_code(code)
        assert reverify("code", code, {}, configured.proof_ref).outcome == NOT_REPRODUCED


def test_running_again_still_reproduces_a_default_verdict():
    assert reverify("code", PLAIN, {}, CodeVerifier().verify_code(PLAIN).proof_ref).outcome == REPRODUCED


def test_the_servers_own_configured_verifiers_name_their_configuration():
    from qwed_new.core.consensus_verifier import ConsensusVerifier
    from qwed_new.core.secure_code_executor import SANDBOX_BOUND_NAMES, SANDBOX_THIRD_PARTY_MODULES, SecureCodeExecutor
    from qwed_new.core.stats_verifier import StatsVerifier

    stats = _evidence(StatsVerifier().code_verifier.verify_code(PLAIN))["configuration"]
    assert stats == {"trusted_modules": [], "bound_names": sorted(SANDBOX_BOUND_NAMES | {"df"})}

    consensus = _evidence(ConsensusVerifier().code_verifier.verify_code(PLAIN))["configuration"]
    assert consensus == {"trusted_modules": [], "bound_names": sorted(SANDBOX_BOUND_NAMES)}

    # The executor's check needs no Docker: it only reads the code.
    executor = SecureCodeExecutor.__new__(SecureCodeExecutor)
    checked = executor._is_safe_code(PLAIN, {"rows": 1})
    assert checked.status.value == "VERIFIED"
    assert _evidence(checked)["configuration"] == {
        "trusted_modules": sorted(SANDBOX_THIRD_PARTY_MODULES),
        "bound_names": sorted(SANDBOX_BOUND_NAMES | {"rows"}),
    }
    # Another context is another configuration: its keys are bound names.
    assert executor._is_safe_code(PLAIN, {"rows": 1}).proof_ref != executor._is_safe_code(PLAIN, {"cols": 1}).proof_ref
    assert executor._is_safe_code(PLAIN, {"rows": 1}).proof_ref == executor._is_safe_code(PLAIN, {"rows": 2}).proof_ref


_NAMES = st.lists(st.text(min_size=1, max_size=6), max_size=4)


@settings(max_examples=200, deadline=None)
@given(first=st.tuples(_NAMES, _NAMES), second=st.tuples(_NAMES, _NAMES))
def test_property_two_configurations_share_evidence_only_if_they_are_the_same_sets(first, second):
    one = code_admission.configuration_evidence(*first)
    other = code_admission.configuration_evidence(*second)
    same = (set(first[0]), set(first[1])) == (set(second[0]), set(second[1]))

    assert (json.dumps(one, sort_keys=True) == json.dumps(other, sort_keys=True)) is same


# ---------------------------------------------------------------------------
# SchemaVerifier
# ---------------------------------------------------------------------------

CLOSED = {"type": "object", "properties": {"a": {"type": "integer"}}, "additionalProperties": False}
TOTALS = {
    "type": "object",
    "properties": {"subtotal": {"type": "number"}, "tax": {"type": "number"}, "total": {"type": "number"}},
}
# 10.05 x 0.5 is 5.025: 5.02 in cents (half even), and not 5.025 exactly.
ROUNDS_TO_THE_TOTAL = {"subtotal": 10.05, "tax_rate": 0.5, "tax": 5.02, "total": 15.07}
ADDS_UP = {"subtotal": 10.0, "tax": 1.0, "total": 11.0}
DOES_NOT_ADD_UP = {"subtotal": 10.0, "tax": 1.0, "total": 12.0}


def _schema(data, schema, delegation=True, **options):
    return SchemaVerifier(enable_math_delegation=delegation).verify(data, schema, **options)


def test_the_schema_evidence_names_its_three_options():
    evidence = _evidence(_schema({"a": 1}, CLOSED))

    assert (evidence["strict"], evidence["currency"], evidence["enable_math_delegation"]) == (True, None, True)

    evidence = _evidence(_schema({"a": 1}, CLOSED, delegation=False, strict=False, currency="JPY"))
    assert (evidence["strict"], evidence["currency"], evidence["enable_math_delegation"]) == (False, "JPY", False)


@pytest.mark.parametrize("data, verdicts", [
    # An extra property: refused only when strict.
    ({"a": 1, "b": 2}, (False, True)),
    # No extra property: valid either way.
    ({"a": 1}, (True, True)),
], ids=["another verdict", "the same verdict"])
def test_strict_flipped_alone_gives_another_proof_ref(data, verdicts):
    strict, lenient = _schema(data, CLOSED, strict=True), _schema(data, CLOSED, strict=False)

    assert strict.developer_fields["is_valid"] is verdicts[0]
    assert lenient.developer_fields["is_valid"] is verdicts[1]
    assert strict.proof_ref != lenient.proof_ref


@pytest.mark.parametrize("data, verdicts", [
    # The computed tax 5.025 is 5.02 in dollars, and not 5.02 exactly.
    (ROUNDS_TO_THE_TOTAL, (False, True)),
    (ADDS_UP, (True, True)),
    (DOES_NOT_ADD_UP, (False, False)),
], ids=["another verdict", "the same verdict, valid", "the same verdict, invalid"])
def test_the_currency_flipped_alone_gives_another_proof_ref(data, verdicts):
    exact, dollars = _schema(data, TOTALS), _schema(data, TOTALS, currency="USD")

    assert exact.developer_fields["is_valid"] is verdicts[0]
    assert dollars.developer_fields["is_valid"] is verdicts[1]
    assert exact.proof_ref != dollars.proof_ref


@pytest.mark.parametrize("data, verdicts", [
    # The total is checked only when delegation is on.
    (DOES_NOT_ADD_UP, (False, True)),
    (ADDS_UP, (True, True)),
], ids=["another verdict", "the same verdict"])
def test_math_delegation_flipped_alone_gives_another_proof_ref(data, verdicts):
    checked, unchecked = _schema(data, TOTALS, delegation=True), _schema(data, TOTALS, delegation=False)

    assert checked.developer_fields["is_valid"] is verdicts[0]
    assert unchecked.developer_fields["is_valid"] is verdicts[1]
    assert checked.proof_ref != unchecked.proof_ref


def test_every_combination_of_the_options_has_its_own_proof_ref():
    refs = {
        (strict, currency, delegation): _schema(ADDS_UP, TOTALS, delegation, strict=strict, currency=currency).proof_ref
        for strict in (True, False) for currency in (None, "USD", "JPY", "KWD") for delegation in (True, False)
    }
    assert None not in refs.values()
    assert len(set(refs.values())) == len(refs)


@pytest.mark.parametrize("currency", ["usd", "USD ", "XYZ", "XAU", ""])
def test_a_currency_with_no_known_minor_unit_is_unverifiable(currency):
    # Such a code was read at two decimal places (#818): it has no proof now.
    result = _schema(ADDS_UP, TOTALS, currency=currency)

    assert result.status.value == "UNVERIFIABLE"
    assert result.proof_ref is None
    assert result.developer_fields == {"constraint_id": "schema_verifier.unknown_currency", "currency": currency}


def test_the_evidence_names_how_a_computed_tax_is_rounded():
    assert _evidence(_schema(ADDS_UP, TOTALS, currency="USD"))["tax_rounding"] == "ROUND_HALF_EVEN"
    assert "tax_rounding" not in _evidence(_schema(ADDS_UP, TOTALS)), "no currency: nothing is rounded"


@pytest.mark.parametrize("value, read_as", [(1, True), ("yes", True), ([0], True), (0, False), ("", False), (None, False)])
def test_strict_is_named_by_its_truth_as_the_check_reads_it(value, read_as):
    result = _schema({"a": 1, "b": 2}, CLOSED, strict=value)

    assert _evidence(result)["strict"] is read_as
    assert result.proof_ref == _schema({"a": 1, "b": 2}, CLOSED, strict=read_as).proof_ref
    assert result.developer_fields["is_valid"] is (not read_as)


@pytest.mark.parametrize("value", [5, 0, True, ["USD"], {"code": "USD"}, b"USD"])
def test_a_currency_that_is_not_text_is_unverifiable(value):
    # It was read as no currency (#785); a caller who passes one asked for
    # its amounts to be checked in it, which cannot be done (#818 review).
    result = _schema(ROUNDS_TO_THE_TOTAL, TOTALS, currency=value)

    assert result.status.value == "UNVERIFIABLE"
    assert result.proof_ref is None
    assert result.developer_fields["constraint_id"] == "schema_verifier.unknown_currency"
    assert result.developer_fields["currency"] == f"<{type(value).__name__}>"


@pytest.mark.parametrize("value, read_as", [(1, True), ("on", True), (0, False), (None, False), ("", False)])
def test_math_delegation_is_named_by_its_truth(value, read_as):
    result = _schema(DOES_NOT_ADD_UP, TOTALS, delegation=value)

    assert _evidence(result)["enable_math_delegation"] is read_as
    assert result.proof_ref == _schema(DOES_NOT_ADD_UP, TOTALS, delegation=read_as).proof_ref


def test_the_ucp_evidence_names_the_options_its_base_check_ran_under():
    transaction = {"currency": "JPY", "subtotal": 10.0, "tax": 1.0, "total": 11.0, "items": []}
    checked = SchemaVerifier().verify_ucp_transaction(transaction)
    unchecked = SchemaVerifier(enable_math_delegation=False).verify_ucp_transaction(transaction)

    evidence = _evidence(checked)
    assert (evidence["strict"], evidence["currency"], evidence["enable_math_delegation"]) == (False, "JPY", True)
    assert _evidence(unchecked)["enable_math_delegation"] is False
    assert checked.proof_ref != unchecked.proof_ref


def test_a_changed_option_object_is_read_at_each_verdict():
    verifier = SchemaVerifier()
    before = verifier.verify(DOES_NOT_ADD_UP, TOTALS)
    verifier.enable_math_delegation = False
    after = verifier.verify(DOES_NOT_ADD_UP, TOTALS)

    assert (before.developer_fields["is_valid"], after.developer_fields["is_valid"]) == (False, True)
    assert _evidence(after)["enable_math_delegation"] is False
    assert before.proof_ref != after.proof_ref


@pytest.mark.parametrize("started_with", [True, False])
def test_an_option_changed_while_a_verdict_is_reached_does_not_split_it(started_with):
    # The attribute may be changed from another thread. The verdict and its
    # evidence both follow the one reading taken when the verdict began.
    verifier = SchemaVerifier(enable_math_delegation=started_with)
    validate = verifier._validate_node

    def flips_then_validates(*args, **kwargs):
        verifier.enable_math_delegation = not started_with
        return validate(*args, **kwargs)

    verifier._validate_node = flips_then_validates
    result = verifier.verify(DOES_NOT_ADD_UP, TOTALS)

    assert verifier.enable_math_delegation is (not started_with), "the attribute did change"
    assert _evidence(result)["enable_math_delegation"] is started_with
    assert result.developer_fields["is_valid"] is (not started_with), "checked as the evidence says"
    assert result.proof_ref == _schema(DOES_NOT_ADD_UP, TOTALS, delegation=started_with).proof_ref


def test_the_ucp_check_and_its_base_check_share_one_reading():
    transaction = {"currency": "USD", "subtotal": 10.0, "tax": 1.0, "total": 12.0, "items": []}
    verifier = SchemaVerifier(enable_math_delegation=False)
    validate = verifier._validate_node

    def flips_then_validates(*args, **kwargs):
        verifier.enable_math_delegation = True
        return validate(*args, **kwargs)

    verifier._validate_node = flips_then_validates
    result = verifier.verify_ucp_transaction(transaction)

    assert verifier.enable_math_delegation is True, "the attribute did change"
    assert result.status.value == "VERIFIED"
    assert _evidence(result)["enable_math_delegation"] is False
    # The whole verdict is the one a verifier with delegation off gives.
    assert result.proof_ref == SchemaVerifier(enable_math_delegation=False).verify_ucp_transaction(transaction).proof_ref


def test_one_verifiers_reading_is_not_anothers():
    outer, inner = SchemaVerifier(enable_math_delegation=True), SchemaVerifier(enable_math_delegation=False)
    validate = outer._validate_node
    seen = []

    def verifies_with_another(*args, **kwargs):
        if not seen:
            seen.append(inner.verify(DOES_NOT_ADD_UP, TOTALS))
        return validate(*args, **kwargs)

    outer._validate_node = verifies_with_another
    result = outer.verify(DOES_NOT_ADD_UP, TOTALS)

    assert _evidence(seen[0])["enable_math_delegation"] is False
    assert seen[0].developer_fields["is_valid"] is True
    assert _evidence(result)["enable_math_delegation"] is True
    assert result.developer_fields["is_valid"] is False


def test_no_reading_is_left_behind_after_a_verdict_or_an_error():
    from qwed_new.core import schema_verifier

    verifier = SchemaVerifier()
    verifier.verify({"a": 1}, CLOSED)
    assert schema_verifier._MATH_DELEGATION.get() is None

    def fails(*args, **kwargs):
        raise RuntimeError("boom")

    verifier._validate_node = fails
    assert verifier.verify({"a": 1}, CLOSED).status.value == "BLOCKED"
    assert schema_verifier._MATH_DELEGATION.get() is None
