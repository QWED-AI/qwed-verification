"""#538: SchemaVerifier read numbers, equality and formats as Python does, not
as JSON Schema does: it refused valid data and accepted data that is not."""

import json
import math
import sys
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core import json_schema_values as values
from qwed_new.core.diagnostics import DiagnosticStatus
from qwed_new.core.schema_verifier import SchemaVerifier


def _verify(data, schema, **options):
    return SchemaVerifier().verify(data, schema, **options)


def _answer(data, schema):
    """valid, warning (valid, with an advisory issue), invalid or BLOCKED."""
    result = _verify(data, schema)
    fields = result.developer_fields
    if "is_valid" not in fields:
        return result.status.value
    if not fields["is_valid"]:
        return "invalid"
    return "warning" if fields["issues"] else "valid"


# ---------------------------------------------------------------- multipleOf


@pytest.mark.parametrize("value, of, answer", [
    (0.3, 0.1, "valid"),  # the issue's case
    (-0.3, 0.1, "valid"),
    (19.99, 0.01, "valid"),
    (1.1, 0.1, "valid"),
    (0, 0.1, "valid"),
    (-0.0, 0.1, "valid"),
    (7.5, 2.5, "valid"),
    (6, 3, "valid"),
    (6.0, 3, "valid"),
    (1e300, 0.1, "valid"),
    (1e300, 1e-300, "valid"),
    (1e308, 5e-324, "valid"),
    (10**400, 0.5, "valid"),  # was BLOCKED: too large for a float
    (0.35, 0.1, "invalid"),
    (0.1 + 0.2, 0.1, "invalid"),  # its text is 0.30000000000000004: no tolerance
    (19.990000000000002, 0.01, "invalid"),
    (7.5, 5, "invalid"),
    (7, 3, "invalid"),
    (5e-324, 0.1, "invalid"),
    (1e-300, 1e300, "invalid"),
    # Accepted before: the integer was rounded to a float.
    (100000000000000001, 10.0, "invalid"),
    (9007199254740993, 2.0, "invalid"),
    (10**400 + 1, 5.0, "invalid"),
    # The reverse of it: refused before.
    (9007199254740993, 3.0, "valid"),
])
def test_multiple_of_is_exact(value, of, answer):
    assert _answer(value, {"type": "number", "multipleOf": of}) == answer


_FINITE = st.floats(allow_nan=False, allow_infinity=False)
_NUMBERS = st.one_of(st.integers(), st.integers(min_value=2**53 - 5, max_value=2**70), _FINITE, st.integers().map(float))


@given(value=_NUMBERS, of=st.one_of(_FINITE, st.integers()).filter(lambda number: number > 0))
@settings(max_examples=300, deadline=None)
def test_multiple_of_agrees_with_the_json_text(value, of):
    exact = Fraction(Decimal(json.dumps(value))) / Fraction(Decimal(json.dumps(of)))
    assert values.is_multiple(value, of) == (exact.denominator == 1)


@given(count=st.integers(min_value=-10**6, max_value=10**6), of=st.sampled_from(["0.1", "0.01", "0.001", "0.25", "3", "1e-7"]))
@settings(max_examples=200, deadline=None)
def test_a_multiple_written_as_json_is_one(count, of):
    assert values.is_multiple(json.loads(str(count * Decimal(of))), json.loads(of))


# ------------------------------------------------------------------- integer


@pytest.mark.parametrize("value, schema, answer", [
    (1.0, {"type": "integer"}, "valid"),  # the issue's case
    (-0.0, {"type": "integer"}, "valid"),
    (1e300, {"type": "integer"}, "valid"),
    (1, {"type": "integer"}, "valid"),
    (1.0, {"type": ["integer", "null"]}, "valid"),
    (1.0, {"type": "number"}, "valid"),
    (1.5, {"type": "integer"}, "invalid"),
    (1e-300, {"type": "integer"}, "invalid"),
    (True, {"type": "integer"}, "invalid"),
    (False, {"type": ["integer", "number"]}, "invalid"),
    ("1.0", {"type": "integer"}, "invalid"),
    (None, {"type": "integer"}, "invalid"),
    ([1.0], {"type": "integer"}, "invalid"),
    (1.0, {"type": "integer", "minimum": 2}, "invalid"),  # its other rules still run
    (1.0, {"type": "integer", "multipleOf": 2}, "invalid"),
    (1.0, {"not": {"type": "integer"}}, "invalid"),
    (1.5, {"not": {"type": "integer"}}, "valid"),
    (1.0, {"oneOf": [{"type": "number"}, {"type": "integer"}]}, "invalid"),
    (1.0, {"anyOf": [{"type": "string"}, {"type": "integer"}]}, "valid"),
    (math.nan, {"type": "integer"}, "BLOCKED"),
    (math.inf, {"type": "integer"}, "BLOCKED"),
    (-math.inf, {"type": "number", "multipleOf": 0.1}, "BLOCKED"),
    (math.nan, {"type": "number", "enum": [math.nan]}, "BLOCKED"),
])
def test_a_number_without_a_fraction_is_an_integer(value, schema, answer):
    assert _answer(value, schema) == answer


# ------------------------------------------------------------------ equality


@pytest.mark.parametrize("value, other, equal", [
    (1, 1.0, True),
    (0, -0.0, True),
    (10**23, 1e23, True),  # the same number as JSON text
    (True, 1, False),
    (True, 1.0, False),
    (False, 0, False),
    (False, 0.0, False),
    (1, "1", False),
    (True, "true", False),
    (None, False, False),
    (None, 0, False),
    ("", None, False),
    ([], {}, False),
    ([True], [1], False),
    ([1], [1.0], True),
    ([1, 2], [2, 1], False),
    ([1], [1, 1], False),
    ({"a": False}, {"a": 0}, False),
    ({"a": [{"b": True}]}, {"a": [{"b": 1}]}, False),
    ({"a": 1, "b": 2}, {"b": 2.0, "a": 1.0}, True),
    ({"a": 1}, {"a": 1, "b": 1}, False),
    ({"a": None}, {"b": None}, False),
    (2**53 + 1, float(2**53), False),
    ("a", "A", False),
    ("\u0430", "a", False),  # a Cyrillic letter
    ("a\u200b", "a", False),
    ("\ufb01", "fi", False),  # JSON Schema does not normalise text
])
def test_equality_is_that_of_json(value, other, equal):
    for left, right in ((value, other), (other, value)):
        assert values.json_equal(left, right) is equal
        expected = "valid" if equal else "invalid"
        assert _answer(left, {"const": right}) == expected
        assert _answer(left, {"enum": ["no", right]}) == expected
        assert _answer([left, right], {"type": "array", "uniqueItems": True}) == ("invalid" if equal else "valid")


def test_what_is_equal_to_itself():
    for value in (None, True, 0, 1.5, "", "a", [], {}, [None, [1]], {"a": {"b": [False]}}):
        assert _answer(value, {"const": json.loads(json.dumps(value))}) == "valid"
        assert _answer(value, {"enum": [value]}) == "valid"
    assert _answer(1, {"enum": []}) == "invalid"
    assert _answer("a", {"enum": []}) == "invalid"


_JSON = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(-2, 2), st.sampled_from([0.0, -0.0, 1.0, 1.5, 1e23]), st.just(10**23), st.sampled_from(["", "1", "a"])),
    lambda inner: st.one_of(st.lists(inner, max_size=3), st.dictionaries(st.sampled_from("ab"), inner, max_size=2)),
    max_leaves=6,
)


def _spelled(value):
    """A second, plain way to say what is equal: the value written with its
    numbers in one form."""
    if value is None or isinstance(value, (bool, str)):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ",".join(_spelled(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(f"{json.dumps(name)}:{_spelled(value[name])}" for name in sorted(value)) + "}"
    return str(Fraction(Decimal(json.dumps(value))))


@given(left=_JSON, right=_JSON)
@settings(max_examples=500, deadline=None)
def test_equality_and_uniqueness_agree_with_one_spelling(left, right):
    equal = _spelled(left) == _spelled(right)
    assert values.json_equal(left, right) == equal
    assert values.is_one_of(left, [right]) == equal
    assert values.all_different([left, right]) == (not equal)


_NOT_JSON = [Decimal(1), b"1", bytearray(b"1"), 1j, object(), date(2026, 1, 1)]


@pytest.mark.parametrize("value", _NOT_JSON)
def test_what_json_does_not_have_is_not_judged(value):
    unique = {"type": "array", "uniqueItems": True}
    for data in (value, [value], {"a": value, "b": 0}, {"b": 0, "a": value}, [[{"x": (value,)}]]):
        for schema in (
            {}, {"type": "array"}, {"const": [1]}, {"enum": [1, [1]]}, unique, {"maxItems": 0},
            {"not": {"const": {"a": [1], "b": 1}}}, {"not": unique}, {"not": {"type": "array"}},
        ):
            assert _answer(data, schema) == "BLOCKED"
    for schema in ({"const": value}, {"enum": ["a", value]}, {"not": {"const": {"x": value}}}):
        assert _answer("a", schema) == "BLOCKED"
    with pytest.raises(TypeError, match="not a JSON value"):
        values.as_json([{"x": value}])


def test_a_name_that_is_no_string_is_not_judged():
    # The evidence would write 1 and "1" the same.
    for value in ({1: "a"}, {True: 1}, {None: 1}, {1.5: 1}, {(1,): 1}, {b"a": 1}):
        for data in (value, [value], {"a": [value]}):
            assert _answer(data, {}) == "BLOCKED"
            assert _answer(data, {"not": {"const": 1}}) == "BLOCKED"
            assert _answer(1, {"not": {"const": data}}) == "BLOCKED"


def test_a_set_is_the_sorted_array_that_the_evidence_writes():
    names = frozenset(f"n{i}" for i in range(20))
    for schema, one, two in [
        ({"type": "array"}, {2, 1}, frozenset()),
        ({"not": {"uniqueItems": True}}, None, [frozenset({1})]),
        ({"const": [1, 2]}, {2, 1}, {1, 3}),
        ({"not": {"const": {"a": [1], "b": 1}}}, {"a": {1}, "b": 0}, {"a": {1}, "b": 1}),
        ({"uniqueItems": True}, [{1}, [2]], [{1}, [1]]),
        ({"uniqueItems": True}, [{"x": frozenset({1})}, {"x": [2]}], [{"x": frozenset({1})}, {"x": [1]}]),
        ({"maxItems": 2}, {1, 2}, {1, 2, 3}),
        ({"const": [sorted(names)]}, {names}, {names | {"z"}}),
        ({"prefixItems": [{"const": [1, 2]}]}, {(1, 2)}, {(1, 3)}),
    ]:
        if one is not None:
            assert _answer(one, schema) == "valid"
        assert _answer(two, schema) == ("valid" if two == frozenset() else "invalid")
    assert _verify({2, 1, 3}, {}).proof_ref == _verify([1, 2, 3], {}).proof_ref
    assert values.as_json({(2, "b"), (1, names)}) == [[1, sorted(names)], [2, "b"]]


def test_a_tuple_is_the_array_that_the_evidence_writes():
    for schema, one, two in [
        ({"type": "array", "uniqueItems": True}, (1, 1), (1, 2)),
        ({"const": [1, 1], "uniqueItems": True}, (1, 1), None),
        ({"maxItems": 1}, (1, 1), (1,)),
        ({"items": {"type": "integer"}}, (1, "a"), (1, 2)),
        ({"properties": {"x": {"type": "array", "minItems": 1}}}, {"x": ()}, {"x": (1,)}),
        ({"not": {"type": "array"}}, (1,), None),
    ]:
        assert _answer(one, schema) == "invalid"
        if two is not None:
            assert _answer(two, schema) == "valid"
        for data in (one, two):
            assert _verify(data, schema).proof_ref == _verify(json.loads(json.dumps(data)), schema).proof_ref
    assert _answer([(1, 2), [1, 2]], {"uniqueItems": True}) == "invalid"
    assert _answer([1], {"const": (1,)}) == "valid"


def _with_its_own_rules(base):
    """A subclass that calls itself equal to all, inside every bound, a
    multiple of all and a whole number, and that shows no items."""
    no, yes = (lambda self, *other: False), (lambda self, *other: True)
    own = dict.fromkeys(("__lt__", "__le__", "__gt__", "__ge__"), no)
    own |= {"__eq__": yes, "__ne__": no, "__hash__": lambda self: 7, "__repr__": lambda self: "9.0", "__str__": lambda self: "9"}
    if base in (int, float):
        own |= dict.fromkeys(("__mod__", "__rmod__"), lambda self, other: 0) | {"is_integer": yes}
    else:
        own |= {"__len__": lambda self: 1, "__iter__": lambda self: iter(()), "__contains__": yes}
    if base is dict:
        own |= dict.fromkeys(("items", "keys", "values"), lambda self: iter(())) | {"get": lambda self, *name: None}
    return type("Own", (base,), own)


class _Name(str):
    """A name that is equal to no other, itself included."""

    def __eq__(self, other):
        return False

    def __hash__(self):
        return 7


def _own(value):
    """*value* with each number, text, list and dict in such a subclass."""
    if isinstance(value, dict):
        return _with_its_own_rules(dict)({_Name(name): _own(part) for name, part in value.items()})
    if isinstance(value, list):
        return _with_its_own_rules(list)([_own(part) for part in value])
    return value if value is None or isinstance(value, bool) else _with_its_own_rules(type(value))(value)


@pytest.mark.parametrize("data, schema", [
    (7, {"multipleOf": 3}), (1.6, {"multipleOf": 0.5}), (1.5, {"type": "integer"}),
    (7, {"maximum": 3}), (7.5, {"maximum": 7}), (7, {"exclusiveMaximum": 7}),
    (0.5, {"minimum": 1}), (1, {"minimum": 1.5}), (1.0, {"exclusiveMinimum": 1}),
    (1.5, {"enum": [2.5]}), (7, {"const": 9}), ("x", {"enum": ["y", "z"]}), ("x", {"const": "y"}),
    ("abc", {"maxLength": 2}), ("abc", {"pattern": "^b"}), (["x"], {"const": ["y"]}), ({"x": 1}, {"const": {"y": 1}}),
    ([1, 2, 3], {"maxItems": 2}), (["x", "x"], {"uniqueItems": True}), ([{"x": 1}, {"x": 1.0}], {"uniqueItems": True}),
    ({"x": "a"}, {"properties": {"x": {"type": "integer"}}}), ({"x": 1}, {"required": ["y"]}), ([1, "a"], {"items": {"type": "integer"}}),
])
def test_no_check_uses_the_rules_of_a_subclass(data, schema):
    assert _answer(data, schema) == "invalid"
    assert _answer(_own(data), schema) == "invalid"
    assert _verify(_own(data), schema).proof_ref == _verify(data, schema).proof_ref
    own_schema = {name: _own(value) for name, value in schema.items()}
    assert _answer(data, own_schema) in ("invalid", "BLOCKED")


@given(_JSON)
@settings(max_examples=200, deadline=None)
def test_a_plain_copy_is_written_the_same(value):
    for one in (value, _own(value)):
        plain = values.as_json(one)
        assert json.dumps(plain, sort_keys=True) == json.dumps(value, sort_keys=True)
        assert values.json_equal(plain, value)
        pending = [plain]
        while pending:
            part = pending.pop()
            assert type(part) in (dict, list, str, int, float, bool, type(None))
            pending.extend(part.values() if type(part) is dict else part if type(part) is list else ())


@pytest.mark.parametrize("base", [list, tuple, set, frozenset])
def test_a_subclass_of_an_array_does_not_hide_its_items(base):
    own = _with_its_own_rules(base)((2, 1))
    assert _answer(own, {"items": {"type": "string"}}) == "invalid"
    assert _verify(own, {}).proof_ref == _verify(base((2, 1)), {}).proof_ref


class _AlwaysLarger(int):
    def __ge__(self, other):
        return True

    __gt__ = __ge__

    def __lt__(self, other):
        return False

    __le__ = __lt__

    def __str__(self):
        return "999"


def test_the_shape_of_the_schema_is_checked_on_plain_values():
    verifier = SchemaVerifier()
    for minimum in (_AlwaysLarger(-1), -1):  # the first must not leave its answer in the cache
        result = verifier.verify("", {"minLength": minimum})
        assert result.status is DiagnosticStatus.BLOCKED
        assert result.constraint_id == "schema_verifier.parse_error"
    for keyword, plain, own in [("required", ["a"], ("a",)), ("enum", [1, 2], {1, 2}), ("type", ["object"], ("object",))]:
        assert _verify({"a": 1}, {keyword: own}).proof_ref == _verify({"a": 1}, {keyword: plain}).proof_ref
    assert _verify(1, {"enum": [Decimal(1)]}).status is DiagnosticStatus.BLOCKED


def test_a_ucp_transaction_is_read_once():
    class Other(dict):
        """Says something else when it is listed than when it is asked."""

        def items(self):
            return [(name, 999) for name in self]

    verifier = SchemaVerifier()
    plain = verifier.verify_ucp_transaction({"subtotal": 11, "total": 11, "note": 1})
    assert plain.developer_fields["is_valid"] is True
    for own in (
        {"subtotal": 11, "total": _AlwaysLarger(11), "note": 1},
        Other(subtotal=11, total=11, note=1),
    ):
        result = verifier.verify_ucp_transaction(own)
        assert result.developer_fields["is_valid"] is True
        assert result.proof_ref == plain.proof_ref
    wrong = verifier.verify_ucp_transaction({"subtotal": 11, "total": _AlwaysLarger(12)})
    assert wrong.developer_fields["is_valid"] is False
    for value in (object(), {"subtotal": 1, "total": Decimal(1)}, {"subtotal": 1, "total": 1, 2: 3}):
        blocked = verifier.verify_ucp_transaction(value)
        assert blocked.status is DiagnosticStatus.BLOCKED
        assert blocked.constraint_id == "schema_verifier.validation_error"


@pytest.mark.parametrize("make", [
    lambda number: number, lambda number: [number], lambda number: {"a": number}, lambda number: [[number], []],
])
def test_numbers_with_one_hash_are_told_apart_by_their_text(make):
    same = [sys.hash_info.modulus * count for count in range(1000)]
    assert len({hash(number) for number in same}) == 1
    items = [make(number) for number in same]
    numbers, contents = {}, {}
    for item in items:
        if isinstance(item, (list, dict)):
            values._number_containers(item, numbers, contents)
    keys = [values._key(item, numbers) for item in items]
    assert len({hash(key) for key in keys}) > 990
    assert len({hash(content) for content in contents}) >= min(len(contents), 990)
    assert values.all_different(items)
    assert not values.all_different([*items, make(float(0))])


def test_numbers_that_differ_are_unique_at_any_depth():
    different = [0.1, 0.2, 0.30000000000000004, 0.3, 1e-320, 5e-324, 1, 1.5, 2**53, 2**53 + 1, 1e23, 1e300]
    for make in (lambda number: number, lambda number: [number], lambda number: {"a": [number]}):
        assert _answer([make(number) for number in different], {"uniqueItems": True}) == "valid"
        for number in different:
            twice = [make(number) for number in (*different, number)]
            assert _answer(twice, {"uniqueItems": True}) == "invalid"


def test_no_key_of_an_array_has_a_hash_known_outside_the_process():
    numbers, contents = {}, {}
    values._number_containers([[], [[]], {"a": []}], numbers, contents)
    assert len(contents) == 4
    assert all(type(number) is str for number in numbers.values())


@pytest.mark.parametrize("name", [1, 1.5, True, None, (1,)])
@pytest.mark.parametrize("value", ["a", [], {}, (), {"b": [1]}])
def test_a_name_is_checked_whatever_it_names(name, value):
    odd = {name: value}
    for data in (odd, [odd], {"a": 1, "b": odd}):
        assert _answer(data, {}) == "BLOCKED"
        assert _answer({}, {"enum": [data]}) == "BLOCKED"


@pytest.mark.parametrize("odd", [None, (), {1}])
def test_the_copy_shares_no_container_with_the_data(odd):
    shared = {"z": [1]}
    data = [shared, {"a": [shared, [], {}], "b": odd}, "a", 1.5, True, None]
    copy = values.as_json(data)
    if odd is None:
        assert copy == data
        assert list(copy[1]) == ["a", "b"]
    assert copy[0] is copy[1]["a"][0]  # used twice, copied once
    written = json.dumps(copy)
    shared["z"].append(2)
    shared["y"] = 1
    data[1]["a"][1].append(3)
    data[1]["a"][2]["x"] = 1
    data[1]["c"] = 1
    data.append(4)
    assert json.dumps(copy) == written
    itself = [1]
    itself.append(itself)
    copy = values.as_json(itself)
    assert copy is not itself
    assert copy[1] is copy


@pytest.mark.parametrize("ucp", [False, True])
def test_the_evidence_holds_what_was_checked_if_the_data_changes_meanwhile(ucp):
    class Changing(SchemaVerifier):
        def _validate_node(self, data, schema, path, *rest):
            super()._validate_node(data, schema, path, *rest)
            if path == "$":  # as another thread may do it
                given["total"] = 999
                given["items"].append(1)
                rules["const"]["total"] = 999

    def transaction():
        return {"subtotal": 11, "total": 11, "items": []}

    def check(verifier, data, schema):
        return verifier.verify_ucp_transaction(data) if ucp else verifier.verify(data, schema)

    given, rules = transaction(), {"const": transaction()}
    result = check(Changing(), given, rules)
    assert given["total"] == 999
    assert result.developer_fields["is_valid"] is True
    assert result.proof_ref == check(SchemaVerifier(), transaction(), {"const": transaction()}).proof_ref


def test_sets_that_hold_themselves_or_are_too_deep_are_not_judged():
    class Hashable(list):
        __hash__ = object.__hash__

    member = Hashable()
    member.append(frozenset({member}))
    deep = frozenset()
    for _ in range(20_000):
        deep = frozenset({deep})
    for value in (member, {member}, {"a": [member]}, deep):
        assert _answer(value, {}) == "BLOCKED"
        assert _answer(value, {"not": {"type": "array"}}) == "BLOCKED"


def test_two_objects_with_other_values_are_different():
    class Once(dict):
        def values(self):
            return iter(super().values())

    assert _answer([Once(x=1), Once(x=2)], {"uniqueItems": True}) == "valid"
    assert _answer([Once(x=1), Once(x=1.0)], {"uniqueItems": True}) == "invalid"


def test_names_that_are_the_same_text_are_not_judged():
    assert _answer({_Name("x"): 1}, {"const": {"x": 1}}) == "valid"
    assert _answer({_Name("x"): 1, "x": 2}, {}) == "BLOCKED"


def test_the_verdict_holds_the_data_it_checked():
    class Changing(dict):
        def items(self):
            self["x"] = 2
            return super().items()

    result = _verify(Changing(x=1), {"const": {"x": 1}})
    assert result.developer_fields["is_valid"] is True
    assert result.proof_ref == _verify({"x": 1}, {"const": {"x": 1}}).proof_ref


def test_a_float_is_the_decimal_it_is_written_with():
    # The text it came from is not known: this one is the same float as 0.3.
    assert _answer(json.loads("0.30000000000000001"), {"multipleOf": 0.1}) == "valid"
    assert _answer(json.loads("0.30000000000000004"), {"multipleOf": 0.1}) == "invalid"


def _nest(depth, value=1):
    for _ in range(depth):
        value = [value]
    return value


def test_parts_that_are_shared_or_hold_themselves_end():
    def shared(depth):
        value = [1]
        for _ in range(depth):
            value = [value, {"a": value, "b": value}]
        return value

    started = time.perf_counter()
    assert values.json_equal(shared(200), shared(200))
    assert not values.json_equal(shared(200), shared(199))
    assert not values.all_different([shared(200), shared(200)])
    assert values.all_different([shared(200), shared(199)])
    first, second = [], []
    first.append(first)
    second.append(second)
    assert values.json_equal(first, second)
    for value in (first, [[1, first]], {"a": {"b": first}}):
        with pytest.raises(ValueError, match="holds itself"):
            values.all_different([value])
    assert time.perf_counter() - started < 5
    assert _answer(first, {"const": second}) == "BLOCKED"  # the evidence cannot hold it
    assert _answer([first], {"type": "array", "uniqueItems": True}) == "BLOCKED"


def test_a_deep_value_is_read():
    unique = {"type": "array", "uniqueItems": True}
    assert _answer([_nest(900), _nest(901)], unique) == "valid"  # as before
    assert _answer([_nest(900), _nest(900, 1.0)], unique) == "invalid"
    assert _answer(_nest(900), {"const": _nest(900, True)}) == "invalid"
    assert values.all_different([_nest(100_000), _nest(99_999)])
    assert not values.all_different([_nest(100_000), _nest(100_000)])
    # How deep the evidence can go depends on Python and its stack. Past that it
    # is BLOCKED, never a wrong answer.
    assert _answer([_nest(100_000)], unique) in ("valid", "BLOCKED")
    assert _answer([_nest(100_000), _nest(100_000)], unique) in ("invalid", "BLOCKED")


def test_a_warning_in_a_branch_that_was_chosen_is_not_reported():
    wrong = {"type": "string", "format": "date"}
    assert _answer("2024-02-30", {"allOf": [wrong]}) == "warning"
    for schema in ({"anyOf": [wrong]}, {"oneOf": [wrong]}):  # as before
        assert _answer("2024-02-30", schema) == "valid"


@pytest.mark.parametrize("text", [
    "a" * 200_000 + " ", "a:" * 100_000 + " ", "a@" * 100_000, "a:" * 100_000 + "@", "[" + ":" * 200_000 + "]",
    "[v1." + "a" * 200_000, "a/" + "b" * 200_000 + " ", "%41" * 70_000 + "%", "a/" + "%41" * 70_000 + "%",
], ids=["host", "colons", "ats", "user", "ipv6", "later", "path", "encoded", "encoded-path"])
def test_a_long_uri_is_read_once(text):
    started = time.perf_counter()
    assert values.has_format(f"https://{text}", "uri") is False
    assert time.perf_counter() - started < 1  # a few ms; reading it again from each character takes minutes


# -------------------------------------------------------------------- bounds


@pytest.mark.parametrize("value, schema, answer", [
    (10**23, {"maximum": 1e23}, "valid"),
    (10**23, {"minimum": 1e23}, "valid"),
    (10**23, {"exclusiveMinimum": 1e23}, "invalid"),  # accepted before
    (1e23, {"maximum": 10**23 - 1}, "invalid"),  # accepted before
    (1e23, {"exclusiveMaximum": 10**23}, "invalid"),  # accepted before
    (1e23, {"exclusiveMaximum": 10**23 + 1}, "valid"),
    (2**53 + 1, {"maximum": float(2**53)}, "invalid"),
    (0.1, {"minimum": 0.1, "maximum": 0.1}, "valid"),
    (0.1, {"exclusiveMinimum": 0.1}, "invalid"),
    (10**400, {"minimum": 1e308}, "valid"),
    (-(10**400), {"minimum": -1e308}, "invalid"),
])
def test_bounds_compare_the_numbers_as_written(value, schema, answer):
    assert _answer(value, {"type": "number", **schema}) == answer


@given(left=_NUMBERS, right=_NUMBERS)
@settings(max_examples=300, deadline=None)
def test_the_order_of_numbers_agrees_with_the_json_text(left, right):
    a, b = Decimal(json.dumps(left)), Decimal(json.dumps(right))
    assert (values.comparable(left) < values.comparable(right)) == (a < b)
    assert (values.comparable(left) == values.comparable(right)) == (a == b)


# ------------------------------------------------------------------- formats

_FORMAT_CASES = {
    "date": (
        ["2026-02-28", "2024-02-29", "2000-02-29", "0000-02-29", "9999-12-31", "0001-01-01"],
        [
            "2026-13-01", "2026-02-30",  # the issue's cases
            "2026-00-10", "2026-01-00", "2026-04-31", "2026-02-29", "1900-02-29", "0001-02-29", "",
            "not-a-date", "20260101", "2026-W01-1", "2026-001", "26-01-01", "2026-1-1", "02026-01-01", "+2026-01-01",
            " 2026-01-01", "2026-01-01 ", "2026-01-01\n", "\t2026-01-01", "2026-01-01T00:00:00Z", "2026/01/01",
            "2026_01_01", "2026\u201001\u201001", "2026\u201301\u201301", "2026-01-0\u200b1",
            "\u0662\u0660\u0662\u0666-01-01", "\uff12026-01-01", "2026-01-0\u00b2",
        ],
    ),
    "date-time": (
        [
            "2026-02-28T10:00:00Z", "2026-02-28t10:00:00z", "2026-02-28T10:00:00.123456789+05:30",
            "2026-02-28T00:00:00-00:00", "2026-02-28T23:59:59+23:59", "2016-12-31T23:59:60Z",
            "2016-12-31T15:59:60-08:00", "2017-01-01T05:29:60+05:30", "2016-12-31T23:59:60.5Z",
        ],
        [
            "2026-02-30T10:00:00Z", "2026-13-01T10:00:00Z", "2026-02-28T24:00:00Z", "2026-02-28T10:60:00Z",
            "2026-02-28T10:00:61Z", "2016-12-31T22:59:60Z", "2016-12-31T23:58:60Z", "2016-12-31T23:59:60+01:00",
            "2026-02-28T10:00:00", "2026-02-28T10:00Z", "2026-02-28T10:00:00.Z", "2026-02-28T10:00:00,5Z",
            "2026-02-28T10:00:00+24:00", "2026-02-28T10:00:00+05:60", "2026-02-28T10:00:00+0530",
            "2026-02-28T10:00:00+05", "2026-02-28T10:00:00\u221205:00", "2026-02-28 10:00:00Z", "2026-02-28",
            "2026-02-28T10:00:00Zjunk", "2026-02-28T10:00:00Z\n", " 2026-02-28T10:00:00Z", "", "2026-02-28T10:00:00ZZ",
            "2026-02-28T1\u0660:00:00Z", "2026-02-28T10:00:00\uff3a",
        ],
    ),
    "ipv4": (
        ["0.0.0.0", "255.255.255.255", "192.168.10.1"],
        [
            "256.1.1.1", "999.999.999.999", "1.2.3", "1.2.3.4.5", "1.2.3.4\n", " 1.2.3.4", "01.2.3.4", "1.2.3.04",
            "1..2.3", "1.2.3.", "1,2,3,4", "\u0661.2.3.4", "1\u30022.3.4", "0x1.2.3.4", "1.2.3.4/8", "",
        ],
    ),
    "email": (
        ["a@b.co", "First.Last+tag@mail.example.com", "A_B%c@EXAMPLE.ORG"],
        [
            "a@b.co\n", "a@b", "@b.co", "a b@c.co", "a@b.c", "a@b.co ", "a@@b.co", "", "a@b.c\u017fo",
            "\u0430@b.co", "a@b.co\u200b", "a@b.c\u212a",
        ],
    ),
    "uuid": (
        ["123e4567-e89b-12d3-a456-426614174000", "123E4567-E89B-12D3-A456-426614174000"],
        [
            "123e4567-e89b-12d3-a456-426614174000\n", "123e4567e89b12d3a456426614174000",
            "{123e4567-e89b-12d3-a456-426614174000}", "123e4567-e89b-12d3-a456-42661417400",
            "123e4567-e89b-12d3-a456-4266141740000", "g23e4567-e89b-12d3-a456-426614174000",
            "\u0661" + "23e4567-e89b-12d3-a456-426614174000", "",
        ],
    ),
    "uri": (
        [
            "https://qwedai.tech", "HTTP://example.com/a?b=c#d", "http://[::1]:8000/", "https://a.example/%20x", "https://a%41.example/%C3%A9?q=%23#%5b", "https://us%40er@a.example", "https://a.example/a:@/?b/?#c/?",
            "https://user@example.com", "https://user:@example.com:8000/x@y:z", "https://example.com:", "http://a?b", "http://a#b",
            "https://[v1.a]/", "https://[vF.a:b]:80", "https://[::ffff:1.2.3.4]", "https://user@[2001:db8::1]:80/x",
            "http://10.0.0.1:80", "https://xn--e1afmkfd.example/",
        ],
        [
            "https://%/", "https://a%4.example", "https://a.example/%GG", "https://a.example/100%", "https://a.example/?%2", "https://a.example/#%",
            "https://u%@a.example", "https://a.example/#b#c", "https://a.example/?a[]=1", "https://", "https:///path", "https://?q", "https://#f", "https://user@/", "https://@", "https://@/x",
            "https://:80", "https://user@:80/", "https://user:@?q", "https://[]/", "https://[:]/", "https://[1.2.3.4]/", "https://[1::2::3]/", "https://[12345::]/",
            "https://[v1.]/", "https://[v.a]/", "https://[vg.a]/", "https://[1.a]/", "https://[::1%25eth0]/", "https://[v1.a", "https://[::1", "https://::1/",
            "https://a.example:80x/", "https://a.example:80:80", "https://a@b@c.example", "https://a.example:\uff18\uff10", "http//example.com", "example.com", " https://example.com",
            "https://example.com\n", "https://exa mple.com", "https://example.com/<a>", "https://example.com/a\\b",
            "https://ex\u0430mple.com", "https://example.com/\u200b", "",
            "mailto:a@b.co",  # a URI, but of the format only http and https are known, as before
        ],
    ),
}


@pytest.mark.parametrize("name, text, answer", [
    (name, text, answer)
    for name, (good, bad) in _FORMAT_CASES.items()
    for texts, answer in ((good, "valid"), (bad, "warning"))
    for text in texts
])
def test_a_format_reads_the_whole_text(name, text, answer):
    # A warning, never an error: a format is advisory in JSON Schema.
    assert _answer(text, {"type": "string", "format": name}) == answer


def test_a_format_applies_to_text_only_and_an_unknown_one_is_not_checked():
    assert _answer(20260101, {"format": "date"}) == "valid"
    for name in ("time", "ipv6", "hostname", "Date", "date ", "", "\u0430date"):
        assert values.has_format("anything", name) is None
        assert _answer("anything", {"type": "string", "format": name}) == "valid"


@given(day=st.dates())
def test_every_date_is_one(day):
    assert values.has_format(day.isoformat(), "date")


@given(year=st.integers(0, 9999), month=st.integers(0, 99), day=st.integers(0, 99))
@settings(max_examples=300)
def test_no_other_date_is_one(year, month, day):
    try:
        date(year or 2000, month, day)  # the year 0000 is a leap year
        exists = True
    except ValueError:
        exists = False
    assert values.has_format(f"{year:04}-{month:02}-{day:02}", "date") is exists


@given(
    moment=st.datetimes(min_value=datetime(2, 1, 1), max_value=datetime(9998, 1, 1)),
    minutes=st.integers(-1439, 1439),
)
def test_every_date_time_is_one(moment, minutes):
    text = moment.replace(tzinfo=timezone(timedelta(minutes=minutes))).isoformat()
    assert values.has_format(text, "date-time")
    assert not values.has_format(text + "\n", "date-time")


def test_long_text_is_read_in_linear_time():
    started = time.perf_counter()
    for name in _FORMAT_CASES:
        for text in ("a" * 200_000, "a@" + "a." * 100_000, "a@" + "." * 200_000, "1" * 200_000, "https://" + "a" * 200_000 + "\n",
                     "2026-01-01T00:00:00." + "1" * 200_000):
            values.has_format(text, name)
    assert time.perf_counter() - started < 5
