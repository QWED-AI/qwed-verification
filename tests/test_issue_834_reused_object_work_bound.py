"""#834: SchemaVerifier.verify took exponential time on an instance or schema
that reuses one container at several places."""

import time

import pytest

from qwed_new.core.diagnostics import DiagnosticStatus
from qwed_new.core.schema_verifier import (
    _MAX_REUSED_NODES,
    SchemaVerifier,
    _expanded_size,
)

_ONE_SECOND_NS = 1_000_000_000


def _reused_instance(depth: int) -> dict:
    node: dict = {"total": 1}
    for _ in range(depth):
        node = {"l": node, "r": node}
    return node


def _reused_schema(depth: int) -> dict:
    fan: dict = {"type": "object"}
    for _ in range(depth):
        fan = {"allOf": [fan, fan]}
    return fan


def _reused_properties_schema(depth: int) -> dict:
    sub: dict = {"type": "object"}
    for _ in range(depth):
        sub = {"type": "object", "properties": {"a": sub, "b": sub}}
    return sub


def _reused_list_of_exact_size(target_size: int) -> list:
    """Build a list that reuses one shared container and expands to exactly
    *target_size* nodes (1 + sum(children), scalar = 1)."""
    # Each shared dict {"v": 0} has size 2. Repeat it 200 times inside one
    # block (size 1 + 200*2 = 401), then pad with scalars to hit target_size.
    leaf = {"v": 0}
    block = [leaf] * 200  # size = 401
    blocks = (target_size - 1) // 401
    remainder = (target_size - 1) - blocks * 401
    result: list = [block] * blocks + [0] * remainder
    assert _expanded_size(result, target_size + 1) == target_size
    return result


def _reused_schema_of_exact_size(target_size: int) -> dict:
    """Build a schema with a reused subschema under allOf whose expanded size
    is exactly *target_size*."""
    # {"type": "object"} has size 2. Wrap 100 copies in allOf ->
    # 1 (dict) + 1 (list) + 100*2 = 202.
    # Outer schema: 1 (dict) + 1 (allOf list) + k*202 + 1 (enum list) + r.
    leaf = {"type": "object"}
    chunk = {"allOf": [leaf] * 100}  # size = 202
    base = 3  # outer dict + allOf list + enum list
    chunks = (target_size - base) // 202
    remainder = (target_size - base) - chunks * 202
    schema = {"allOf": [chunk] * chunks, "enum": [{}] + [0] * (remainder - 1)}
    assert _expanded_size(schema, target_size + 1) == target_size
    return schema


def _assert_work_limit_blocked(result) -> None:
    assert result.status is DiagnosticStatus.BLOCKED
    assert result.proof_ref is None
    fields = result.developer_fields
    assert fields["constraint_id"] == "schema_verifier.validation_error"
    assert fields["error_type"] == "WorkLimitExceeded"
    assert "work limit" in result.agent_message.lower()


@pytest.mark.serial
def test_reused_instance_just_under_and_just_over_bound():
    verifier = SchemaVerifier()

    # Issue #834 structure: depth 15 -> 3 * 2**15 - 1 = 98,303 <= 100,000
    under = _reused_instance(15)
    assert _expanded_size(under, _MAX_REUSED_NODES) == 98_303
    res_under = verifier.verify(under, {"type": "object"})
    assert res_under.status is DiagnosticStatus.VERIFIED
    assert res_under.developer_fields["is_valid"] is True
    assert res_under.proof_ref is not None

    # Issue #834 structure: depth 16 -> 3 * 2**16 - 1 = 196,607 > 100,000
    over = _reused_instance(16)
    started = time.monotonic_ns()
    res_over = verifier.verify(over, {"type": "object"})
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_over)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
@pytest.mark.parametrize("depth", [18, 40])
def test_reused_instance_deep_is_blocked_quickly(depth):
    started = time.monotonic_ns()
    result = SchemaVerifier().verify(_reused_instance(depth), {"type": "object"})
    elapsed_ns = time.monotonic_ns() - started

    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
def test_reused_instance_exact_boundary():
    verifier = SchemaVerifier()

    at_limit = _reused_list_of_exact_size(_MAX_REUSED_NODES)
    res_at = verifier.verify(at_limit, {"type": "array"})
    assert res_at.status is DiagnosticStatus.VERIFIED
    assert res_at.proof_ref is not None

    past_limit = _reused_list_of_exact_size(_MAX_REUSED_NODES + 1)
    started = time.monotonic_ns()
    res_past = verifier.verify(past_limit, {"type": "array"})
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_past)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
def test_reused_schema_just_under_and_just_over_bound():
    verifier = SchemaVerifier()

    # Issue #834 structure: depth 14 -> 4 * 2**14 - 2 = 65,534 <= 100,000
    under = _reused_schema(14)
    assert _expanded_size(under, _MAX_REUSED_NODES) == 65_534
    res_under = verifier.verify({"total": 1}, under)
    assert res_under.status is DiagnosticStatus.VERIFIED
    assert res_under.developer_fields["is_valid"] is True
    assert res_under.proof_ref is not None

    # Issue #834 structure: depth 15 -> 4 * 2**15 - 2 = 131,070 > 100,000
    over = _reused_schema(15)
    started = time.monotonic_ns()
    res_over = verifier.verify({"total": 1}, over)
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_over)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
@pytest.mark.parametrize("depth", [16, 40])
def test_reused_schema_deep_is_blocked_quickly(depth):
    started = time.monotonic_ns()
    result = SchemaVerifier().verify({"total": 1}, _reused_schema(depth))
    elapsed_ns = time.monotonic_ns() - started

    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
def test_reused_schema_exact_boundary():
    verifier = SchemaVerifier()

    at_limit = _reused_schema_of_exact_size(_MAX_REUSED_NODES)
    res_at = verifier.verify({}, at_limit)
    assert res_at.status is DiagnosticStatus.VERIFIED
    assert res_at.proof_ref is not None

    past_limit = _reused_schema_of_exact_size(_MAX_REUSED_NODES + 1)
    started = time.monotonic_ns()
    res_past = verifier.verify({}, past_limit)
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_past)
    assert elapsed_ns < _ONE_SECOND_NS


@pytest.mark.serial
def test_reused_subschema_under_properties():
    verifier = SchemaVerifier()

    small = _reused_properties_schema(4)
    res_small = verifier.verify({}, small)
    assert res_small.status is DiagnosticStatus.VERIFIED
    assert res_small.developer_fields["is_valid"] is True

    # depth 15 -> 5 * 2**15 - 3 = 163,837 > 100,000
    large = _reused_properties_schema(15)
    started = time.monotonic_ns()
    res_large = verifier.verify({}, large)
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_large)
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


def test_large_trees_without_reuse_stay_verified():
    verifier = SchemaVerifier()

    # 1. 4,000 records of 2 fields, no reuse
    records_2 = [{"a": i, "b": i + 1} for i in range(4_000)]
    schema_2 = {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
        },
    }
    res1 = verifier.verify(records_2, schema_2)
    assert res1.status is DiagnosticStatus.VERIFIED
    assert res1.developer_fields["is_valid"] is True

    # 2. 20,000 integers against items: integer
    res2 = verifier.verify(
        list(range(20_000)),
        {"type": "array", "items": {"type": "integer"}},
    )
    assert res2.status is DiagnosticStatus.VERIFIED
    assert res2.developer_fields["is_valid"] is True

    # 3. 3,000 records with required: [a, b, c]
    records_3 = [{"a": i, "b": i, "c": i} for i in range(3_000)]
    res3 = verifier.verify(
        records_3,
        {"type": "array", "items": {"type": "object", "required": ["a", "b", "c"]}},
    )
    assert res3.status is DiagnosticStatus.VERIFIED
    assert res3.developer_fields["is_valid"] is True

    # 4. enum of 5,000 values, 20 items
    res4 = verifier.verify(
        list(range(20)),
        {"type": "array", "items": {"enum": list(range(5_000))}},
    )
    assert res4.status is DiagnosticStatus.VERIFIED
    assert res4.developer_fields["is_valid"] is True


def test_small_reuse_stays_verified():
    verifier = SchemaVerifier()

    res_empty = verifier.verify(
        [{}] * 90,
        {"type": "array", "items": {"type": "object"}},
    )
    assert res_empty.status is DiagnosticStatus.VERIFIED
    assert res_empty.developer_fields["is_valid"] is True
    assert res_empty.proof_ref is not None

    defaults = {"role": "viewer", "active": True}
    res_defaults = verifier.verify(
        [defaults, defaults],
        {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "role": {"type": "string"},
                    "active": {"type": "boolean"},
                },
            },
        },
    )
    assert res_defaults.status is DiagnosticStatus.VERIFIED
    assert res_defaults.developer_fields["is_valid"] is True
    assert res_defaults.proof_ref is not None


def test_cyclic_instance_and_cyclic_schema_are_blocked():
    verifier = SchemaVerifier()

    cyclic_instance: dict = {"a": 1}
    cyclic_instance["self"] = cyclic_instance
    res_inst = verifier.verify(cyclic_instance, {"type": "object"})
    assert res_inst.status is DiagnosticStatus.BLOCKED
    assert res_inst.proof_ref is None
    assert res_inst.developer_fields["constraint_id"] == "schema_verifier.validation_error"
    assert res_inst.developer_fields["error_type"] == "CyclicStructure"
    assert "cyclic" in res_inst.agent_message.lower()

    cyclic_schema: dict = {"type": "object", "properties": {}}
    cyclic_schema["properties"]["self"] = cyclic_schema
    res_schema = verifier.verify({}, cyclic_schema)
    assert res_schema.status is DiagnosticStatus.BLOCKED
    assert res_schema.proof_ref is None
    assert res_schema.developer_fields["constraint_id"] == "schema_verifier.parse_error"

    # Cyclic schema alongside a huge reused DAG still reports parse_error.
    cyclic_with_dag: dict = {"type": "object", "properties": {}}
    cyclic_with_dag["properties"]["dag"] = _reused_schema(40)
    cyclic_with_dag["properties"]["self"] = cyclic_with_dag
    res_mixed = verifier.verify({}, cyclic_with_dag)
    assert res_mixed.status is DiagnosticStatus.BLOCKED
    assert res_mixed.proof_ref is None
    assert res_mixed.developer_fields["constraint_id"] == "schema_verifier.parse_error"


def _reused_tuple(depth: int) -> tuple:
    shared: tuple = (0,)
    for _ in range(depth):
        shared = (shared, shared)
    return shared


def test_a_cycle_is_reported_even_when_a_set_on_the_way_is_past_the_bound():
    verifier = SchemaVerifier()

    schema: dict = {"properties": {}, "enum": [frozenset({_reused_tuple(16)})]}
    schema["properties"]["self"] = schema
    res_schema = verifier.verify({}, schema)
    assert res_schema.status is DiagnosticStatus.BLOCKED
    assert res_schema.proof_ref is None
    assert res_schema.developer_fields["constraint_id"] == "schema_verifier.parse_error"

    instance: dict = {"s": frozenset({_reused_tuple(16)})}
    instance["self"] = instance
    for result in (verifier.verify(instance, {}), verifier.verify_ucp_transaction(instance)):
        assert result.status is DiagnosticStatus.BLOCKED
        assert result.proof_ref is None
        assert result.developer_fields["error_type"] == "CyclicStructure"

    # Without a cycle, the same set is refused for its size.
    _assert_work_limit_blocked(verifier.verify({"s": frozenset({_reused_tuple(16)})}, {}))


def test_ucp_transaction_reused_and_cyclic_inputs():
    verifier = SchemaVerifier()

    # Over-limit reused object -> blocked with work-limit message
    tx_reused = {"subtotal": 10, "total": 10, "extra": _reused_instance(16)}
    started = time.monotonic_ns()
    res_reused = verifier.verify_ucp_transaction(tx_reused)
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_reused)
    assert "unexpected" not in res_reused.agent_message.lower()
    assert elapsed_ns < _ONE_SECOND_NS

    # Cyclic transaction -> blocked with cycle message (not unexpected error)
    tx_cyclic: dict = {"subtotal": 10, "total": 10}
    tx_cyclic["self"] = tx_cyclic
    res_cyclic = verifier.verify_ucp_transaction(tx_cyclic)
    assert res_cyclic.status is DiagnosticStatus.BLOCKED
    assert res_cyclic.proof_ref is None
    assert res_cyclic.developer_fields["constraint_id"] == "schema_verifier.validation_error"
    assert res_cyclic.developer_fields["error_type"] == "CyclicStructure"
    assert "cyclic" in res_cyclic.agent_message.lower()
    assert "unexpected" not in res_cyclic.agent_message.lower()

    # Small reused object -> stays verified
    shared_meta = {"tag": "promo"}
    tx_small = {"subtotal": 10, "total": 10, "a": shared_meta, "b": shared_meta}
    res_small = verifier.verify_ucp_transaction(tx_small)
    assert res_small.status is DiagnosticStatus.VERIFIED
    assert res_small.developer_fields["is_valid"] is True


@pytest.mark.serial
def test_nested_reused_frozenset_is_blocked_quickly():
    node: frozenset = frozenset({0})
    for _ in range(16):
        node = frozenset({(0, node), (1, node)})

    started = time.monotonic_ns()
    result = SchemaVerifier().verify(node, {"type": "array"})
    elapsed_ns = time.monotonic_ns() - started

    _assert_work_limit_blocked(result)
    assert elapsed_ns < _ONE_SECOND_NS

    # Also cover Greptile's shared-frozenset pattern and cross-container sharing
    # between outer structure and set members.
    shared_set: frozenset = frozenset()
    for _ in range(20):
        shared_set = frozenset({shared_set, (shared_set,)})
    started = time.monotonic_ns()
    res_shared = SchemaVerifier().verify(shared_set, {"type": "array"})
    elapsed_ns = time.monotonic_ns() - started
    _assert_work_limit_blocked(res_shared)
    assert elapsed_ns < _ONE_SECOND_NS

    # Small reused tuple shared between outer dict and set stays VERIFIED.
    shared_tuple = (1, 2)
    res_small = SchemaVerifier().verify(
        {"a": shared_tuple, "b": {shared_tuple}},
        {"type": "object"},
    )
    assert res_small.status is DiagnosticStatus.VERIFIED
    assert res_small.developer_fields["is_valid"] is True

