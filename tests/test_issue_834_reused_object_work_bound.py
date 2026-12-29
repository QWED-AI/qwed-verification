"""#834: SchemaVerifier.verify took exponential time on an instance or schema
that reuses one container at several places."""

import time
import tracemalloc

import pytest

from qwed_new.core.diagnostics import DiagnosticStatus
from qwed_new.core.schema_verifier import (
    SchemaVerifier,
    WorkLimitExceeded,
    _check_node_budget,
    _evidence_proof_data,
)

_ONE_SECOND_NS = 1_000_000_000


def _reused_instance(depth: int) -> dict:
    node: dict = {"total": 1}
    for _ in range(depth):
        node = {"l": node, "r": node}
    return node


def _tree_instance(depth: int) -> dict:
    if depth == 0:
        return {"total": 1}
    return {"l": _tree_instance(depth - 1), "r": _tree_instance(depth - 1)}


def _reused_schema(depth: int, leaf: dict | None = None) -> dict:
    fan: dict = {"type": "object"} if leaf is None else leaf
    for _ in range(depth):
        fan = {"allOf": [fan, fan]}
    return fan


def _tree_schema(depth: int) -> dict:
    if depth == 0:
        return {"type": "object"}
    return {"allOf": [_tree_schema(depth - 1), _tree_schema(depth - 1)]}


def _reused_frozensets(depth: int) -> frozenset:
    node: frozenset = frozenset({1})
    for _ in range(depth):
        node = frozenset({(0, node), (1, node)})
    return node


def _assert_work_limit_blocked(result) -> None:
    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None
    fields = result.developer_fields
    assert fields["constraint_id"] == "schema_verifier.validation_error"
    assert fields["error_type"] == "WorkLimitExceeded"


@pytest.mark.serial
@pytest.mark.parametrize("depth", [14, 16, 18, 40])
def test_reused_instance_past_limit_is_blocked_quickly(depth):
    started = time.monotonic_ns()
    result = SchemaVerifier().verify(_reused_instance(depth), {"type": "object"})
    elapsed_ns = time.monotonic_ns() - started

    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
@pytest.mark.parametrize("depth", [12, 14, 16, 40])
def test_reused_schema_past_limit_is_blocked_quickly(depth):
    started = time.monotonic_ns()
    result = SchemaVerifier().verify({"total": 1}, _reused_schema(depth))
    elapsed_ns = time.monotonic_ns() - started

    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
@pytest.mark.parametrize("schema", [
    {"const": _reused_instance(40)},
    {"enum": [_reused_instance(40)]},
    {"anyOf": [{"type": "string"}, _reused_schema(40)]},
    {"oneOf": [{"type": "string"}, _reused_schema(40)]},
], ids=["const", "enum", "anyOf", "oneOf"])
def test_reused_object_in_other_schema_keywords_is_blocked_quickly(schema):
    started = time.monotonic_ns()
    result = SchemaVerifier().verify({"total": 1}, schema)
    elapsed_ns = time.monotonic_ns() - started

    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
def test_nested_shared_frozensets_blocked_before_normalization():
    started = time.monotonic_ns()
    result = SchemaVerifier().verify({"s": _reused_frozensets(20)}, {"type": "object"})
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS

    started = time.monotonic_ns()
    schema_res = SchemaVerifier().verify({"a": 1}, {"const": _reused_frozensets(20)})
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(schema_res)
    assert elapsed_ns < _ONE_SECOND_NS

    started = time.monotonic_ns()
    ucp_res = SchemaVerifier().verify_ucp_transaction(
        {"subtotal": 10, "total": 10, "extra": _reused_frozensets(20)}
    )
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(ucp_res)
    assert elapsed_ns < _ONE_SECOND_NS


def test_wide_container_does_not_allocate_proportional_to_width():
    wide = [{}] * 100_000
    tracemalloc.start()
    try:
        with pytest.raises(WorkLimitExceeded):
            _check_node_budget(wide, 10)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 500_000


def test_cyclic_schema_with_large_sibling_keeps_parse_error():
    cyclic: dict = {"type": "object", "properties": {}}
    cyclic["properties"]["self"] = cyclic
    cyclic["enum"] = list(range(20_000))
    result = SchemaVerifier().verify({}, cyclic)
    assert result.status is DiagnosticStatus.BLOCKED
    assert result.developer_fields["constraint_id"] == "schema_verifier.parse_error"
    assert result.proof_ref is None


def test_small_tree_without_reuse_remains_verified():
    verifier = SchemaVerifier()
    instance_result = verifier.verify(_tree_instance(5), {"type": "object"})
    assert instance_result.status is DiagnosticStatus.VERIFIED
    assert instance_result.developer_fields["is_valid"] is True
    assert instance_result.proof_ref is not None

    schema_result = verifier.verify({"total": 1}, _tree_schema(5))
    assert schema_result.status is DiagnosticStatus.VERIFIED
    assert schema_result.developer_fields["is_valid"] is True
    assert schema_result.proof_ref is not None


def test_small_reused_structure_matches_equivalent_tree():
    verifier = SchemaVerifier()
    reused_res = verifier.verify(_reused_instance(4), {"type": "object"})
    tree_res = verifier.verify(_tree_instance(4), {"type": "object"})
    assert reused_res.status is DiagnosticStatus.VERIFIED
    assert reused_res.proof_ref == tree_res.proof_ref


def test_multiplicative_schema_and_data_validation_is_blocked():
    # Each side is below the per-structure node limit on its own, but
    # validating every branch against every array element multiplies work.
    schema = _reused_schema(10, leaf={"items": {"type": "integer"}})
    data = [1] * 200
    result = SchemaVerifier().verify(data, schema)
    _assert_work_limit_blocked(result)


def test_amount_facts_walk_after_anyof_match_respects_work_limit():
    data = list(range(1000))
    schema = {"anyOf": [{}, {"allOf": [{"items": {}} for _ in range(1000)]}]}
    result = SchemaVerifier(enable_math_delegation=True).verify(data, schema)
    _assert_work_limit_blocked(result)


def test_large_required_list_over_many_items_respects_work_limit():
    data = [{}] * 200
    schema = {
        "type": "array",
        "items": {
            "type": "object",
            "required": [f"k{i}" for i in range(500)],
        },
    }
    result = SchemaVerifier().verify(data, schema)
    _assert_work_limit_blocked(result)


def test_large_enum_over_many_items_respects_work_limit_and_truncates_issue():
    schema = {
        "type": "array",
        "items": {"enum": list(range(2000))},
    }
    result = SchemaVerifier().verify([-1] * 100, schema)
    _assert_work_limit_blocked(result)

    single = SchemaVerifier().verify([-1], schema)
    assert single.status is DiagnosticStatus.VERIFIED
    assert single.developer_fields["is_valid"] is False
    msg = single.developer_fields["issues"][0]["message"]
    assert "(2000 values)" in msg
    assert len(msg) < 300


def test_ucp_transaction_with_reused_nested_object_is_blocked():
    tx = {"subtotal": 10, "total": 10, "extra": _reused_instance(16)}
    result = SchemaVerifier().verify_ucp_transaction(tx)
    _assert_work_limit_blocked(result)


def test_evidence_proof_data_rejects_reused_dag_past_limit():
    with pytest.raises(WorkLimitExceeded):
        _evidence_proof_data({"instance": _reused_instance(40)})


def test_direct_schema_shape_walk_rejects_reused_and_wide_schemas():
    verifier = SchemaVerifier()
    with pytest.raises(WorkLimitExceeded):
        verifier._validate_schema_shape(_reused_schema(40))
    with pytest.raises(WorkLimitExceeded):
        verifier._validate_schema_shape({"required": ["a"] * 20_000})
