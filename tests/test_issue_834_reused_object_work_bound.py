"""#834: SchemaVerifier.verify took exponential time on an instance or schema
that reuses one container at several places."""

import time

import pytest

from qwed_new.core.diagnostics import DiagnosticStatus
from qwed_new.core.schema_verifier import SchemaVerifier, _evidence_proof_data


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


@pytest.mark.serial
@pytest.mark.parametrize("depth", [14, 16, 18, 40])
def test_reused_instance_past_limit_is_blocked_quickly(depth):
    started = time.perf_counter()
    result = SchemaVerifier().verify(_reused_instance(depth), {"type": "object"})
    elapsed = time.perf_counter() - started

    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None
    assert elapsed < 1.0


@pytest.mark.serial
@pytest.mark.parametrize("depth", [12, 14, 16, 40])
def test_reused_schema_past_limit_is_blocked_quickly(depth):
    started = time.perf_counter()
    result = SchemaVerifier().verify({"total": 1}, _reused_schema(depth))
    elapsed = time.perf_counter() - started

    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None
    assert elapsed < 1.0


@pytest.mark.serial
@pytest.mark.parametrize("schema", [
    {"const": _reused_instance(40)},
    {"enum": [_reused_instance(40)]},
    {"anyOf": [{"type": "string"}, _reused_schema(40)]},
    {"oneOf": [{"type": "string"}, _reused_schema(40)]},
], ids=["const", "enum", "anyOf", "oneOf"])
def test_reused_object_in_other_schema_keywords_is_blocked_quickly(schema):
    started = time.perf_counter()
    result = SchemaVerifier().verify({"total": 1}, schema)
    elapsed = time.perf_counter() - started

    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None
    assert elapsed < 1.0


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
    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None


def test_ucp_transaction_with_reused_nested_object_is_blocked():
    tx = {"subtotal": 10, "total": 10, "extra": _reused_instance(16)}
    result = SchemaVerifier().verify_ucp_transaction(tx)
    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None


def test_evidence_proof_data_rejects_reused_dag_past_limit():
    with pytest.raises(ValueError):
        _evidence_proof_data({"instance": _reused_instance(40)})


def test_direct_schema_shape_walk_rejects_reused_dag():
    verifier = SchemaVerifier()
    with pytest.raises(ValueError):
        verifier._validate_schema_shape(_reused_schema(40))
