"""The stats dataset fingerprint covers the whole dataset (#737).

``dataset_sha256`` was the SHA-256 of pandas' 64-bit hash of each row. The
column labels were not in it, so two datasets with the same cells under other
or swapped names had one fingerprint, and it was only as hard to collide as a
64-bit hash that is not built to resist it. It is now the SHA-256 of the
shape, the row index, and each column's label, type and cells.
"""

import datetime
import enum
import hashlib
import zoneinfo
from decimal import Decimal

import numpy as np
import pandas as pd
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from qwed_new.core.stats_verifier import DatasetFingerprintError, _dataset_fingerprint

NBSP, ZWSP = chr(0xA0), chr(0x200B)
ASTRAL, ITS_SURROGATES = chr(0x1F600), chr(0xD83D) + chr(0xDE00)


def _base():
    return pd.DataFrame({"revenue": [100, 200], "cost": [10, 20]})


def _assert_unfingerprintable(frame):
    """The dataset has no fingerprint; returns the error."""
    with pytest.raises(DatasetFingerprintError) as raised:
        _dataset_fingerprint(frame)
    return raised.value


def test_the_issues_datasets():
    a = _base()
    swapped = pd.DataFrame({"cost": [100, 200], "revenue": [10, 20]})
    renamed = pd.DataFrame({"x": [100, 200], "y": [10, 20]})
    one_cell = pd.DataFrame({"revenue": [100, 200], "cost": [10, 21]})

    assert a["revenue"].sum() != swapped["revenue"].sum()
    assert len({_dataset_fingerprint(frame) for frame in (a, swapped, renamed, one_cell)}) == 4


OTHER_DATASETS = {
    "names swapped": lambda: pd.DataFrame({"cost": [100, 200], "revenue": [10, 20]}),
    "other names": lambda: pd.DataFrame({"x": [100, 200], "y": [10, 20]}),
    "name in upper case": lambda: _base().rename(columns={"revenue": "REVENUE"}),
    "name with a trailing space": lambda: _base().rename(columns={"revenue": "revenue "}),
    "name with U+00A0": lambda: _base().rename(columns={"revenue": "revenue" + NBSP}),
    "name with a zero-width space": lambda: _base().rename(columns={"revenue": "revenue" + ZWSP}),
    "name with a Cyrillic look-alike": lambda: _base().rename(columns={"cost": chr(0x441) + "ost"}),
    "a number for a name": lambda: _base().rename(columns={"cost": 1}),
    "the text of that number for a name": lambda: _base().rename(columns={"cost": "1"}),
    "columns in another order": lambda: _base()[["cost", "revenue"]],
    "rows in another order": lambda: _base().iloc[::-1],
    "rows in another order, index reset": lambda: _base().iloc[::-1].reset_index(drop=True),
    "another index": lambda: _base().set_axis([5, 6], axis=0),
    "a text index": lambda: _base().set_axis(["0", "1"], axis=0),
    "an index name": lambda: _base().rename_axis("id"),
    "one cell differs": lambda: pd.DataFrame({"revenue": [100, 200], "cost": [10, 21]}),
    "float cells": lambda: _base().astype(float),
    "text cells": lambda: _base().astype(str),
    "another integer width": lambda: _base().astype("int32"),
    "one column fewer": lambda: _base()[["revenue"]],
    "one column more": lambda: _base().assign(tax=[1, 2]),
    "one row fewer": lambda: _base().iloc[:1],
    "one row more": lambda: pd.concat([_base(), _base().iloc[:1]], ignore_index=True),
    "two columns with one name": lambda: pd.DataFrame([[100, 10], [200, 20]], columns=["revenue", "revenue"]),
    "transposed": lambda: _base().T,
    "empty": pd.DataFrame,
    "no rows": lambda: _base().iloc[:0],
}


@pytest.mark.parametrize("other", OTHER_DATASETS.values(), ids=OTHER_DATASETS.keys())
def test_another_dataset_has_another_fingerprint(other):
    assert _dataset_fingerprint(other()) != _dataset_fingerprint(_base())


def test_an_equal_dataset_built_again_has_the_same_fingerprint():
    again = pd.DataFrame({"revenue": pd.Series([100, 200]), "cost": pd.Series([10, 20])})
    copy = _base().copy(deep=True)

    assert _dataset_fingerprint(again) == _dataset_fingerprint(_base())
    assert _dataset_fingerprint(copy) == _dataset_fingerprint(_base())


CELLS = {
    "1": 1, "1.0": 1.0, "True": True, "the text 1": "1", "0.0": 0.0, "-0.0": -0.0,
    "None": None, "NaN": float("nan"), "the text nan": "nan", "the text None": "None",
    "empty text": "", "a space": " ", "bytes": b"1", "a decimal": Decimal(1),
    "a timestamp": pd.Timestamp("2026-01-01"), "the text of that timestamp": "2026-01-01 00:00:00",
    "a missing time": pd.NaT, "a missing value": pd.NA,
    "a character outside the BMP": ASTRAL, "the surrogates that spell it": ITS_SURROGATES,
}


def test_cells_that_look_alike_have_different_fingerprints():
    prints = {name: _dataset_fingerprint(pd.DataFrame({"v": pd.Series([cell], dtype=object)})) for name, cell in CELLS.items()}

    assert len(set(prints.values())) == len(CELLS), prints


# ---------------------------------------------------------------------------
# What the labels and types carry beyond their text (review round 1)
# ---------------------------------------------------------------------------

def _category(values, categories, ordered=False):
    return pd.DataFrame({"v": pd.Categorical(values, categories=categories, ordered=ordered)})


def test_a_categorical_columns_categories_and_order_are_covered():
    prints = {
        _dataset_fingerprint(_category(["a", "b"], ["a", "b"])),
        _dataset_fingerprint(_category(["a", "b"], ["a", "b", "c"])),
        _dataset_fingerprint(_category(["a", "b"], ["b", "a"])),
        _dataset_fingerprint(_category(["a", "b"], ["a", "b"], ordered=True)),
        _dataset_fingerprint(pd.DataFrame({"v": ["a", "b"]})),
    }

    assert len(prints) == 5


def test_the_names_of_both_axes_are_covered():
    named_columns = _base().rename_axis("metric", axis=1)
    named_rows = _base().rename_axis("metric", axis=0)

    assert len({_dataset_fingerprint(frame) for frame in (_base(), named_columns, named_rows)}) == 3


def test_the_type_of_each_level_is_covered():
    numbers = pd.MultiIndex.from_arrays([[1, 2], ["a", "b"]])
    texts = pd.MultiIndex.from_arrays([["1", "2"], ["a", "b"]])
    floats = pd.MultiIndex.from_arrays([[1.0, 2.0], ["a", "b"]])
    prints = {_dataset_fingerprint(_base().set_axis(index, axis=0)) for index in (numbers, texts, floats)}

    assert len(prints) == 3


def test_a_range_of_labels_and_a_list_of_the_same_labels_are_one_index():
    """The index's class is how the labels are held, not what they are."""
    assert _dataset_fingerprint(_base().set_axis(pd.Index([0, 1]), axis=0)) == _dataset_fingerprint(_base())


def test_a_timestamps_zone_is_covered_by_name():
    london = pd.Timestamp("2026-01-15 12:00", tz="Europe/London")
    utc = pd.Timestamp("2026-01-15 12:00", tz="UTC")
    assert str(london) == str(utc), "the two print the same in winter"

    def frame(cell):
        return pd.DataFrame({"t": pd.Series([cell], dtype=object)})

    assert _dataset_fingerprint(frame(london)) != _dataset_fingerprint(frame(utc))
    assert _dataset_fingerprint(frame(utc)) != _dataset_fingerprint(frame(pd.Timestamp("2026-01-15 12:00")))


def _one_cell(cell):
    return pd.DataFrame({"v": pd.Series([cell], dtype=object)})


class _OwnZone(datetime.tzinfo):
    """A zone of the caller's: its text holds a memory address."""

    def utcoffset(self, moment):
        return datetime.timedelta(hours=1)

    def tzname(self, moment):
        return "own"

    def dst(self, moment):
        return datetime.timedelta(0)


def test_a_zone_is_written_by_its_identity_not_its_text():
    hour = datetime.timedelta(hours=1)
    noon = datetime.datetime(2026, 1, 15, 12, 0)  # noqa: DTZ001 - a time with no zone is one of the cases
    cells = [
        noon,
        noon.replace(tzinfo=datetime.timezone.utc),
        noon.replace(tzinfo=datetime.timezone(hour)),
        noon.replace(tzinfo=datetime.timezone(hour, "X")),
        noon.replace(tzinfo=datetime.timezone(2 * hour, "X")),
        noon.replace(tzinfo=zoneinfo.ZoneInfo("Europe/London")),
        noon.replace(tzinfo=zoneinfo.ZoneInfo("Europe/Lisbon")),
    ]

    assert len({_dataset_fingerprint(_one_cell(cell)) for cell in cells}) == len(cells)
    again = noon.replace(tzinfo=zoneinfo.ZoneInfo("Europe/London"))
    assert _dataset_fingerprint(_one_cell(again)) == _dataset_fingerprint(_one_cell(cells[5]))


@pytest.mark.parametrize("make", [datetime.datetime, pd.Timestamp], ids=["datetime", "pandas timestamp"])
def test_a_zone_with_no_identity_makes_the_dataset_unfingerprintable(make):
    cell = make(2026, 1, 15, 12, 0, tzinfo=_OwnZone())
    assert "0x" in repr(cell.tzinfo), "its text would differ from one run to the next"

    _assert_unfingerprintable(_one_cell(cell))


def test_dateutil_s_utc_and_fixed_zones_have_an_identity_and_its_host_zones_do_not():
    from dateutil import tz

    noon = datetime.datetime(2026, 1, 15, 12, 0)  # noqa: DTZ001 - the zone is set below
    cells = [
        noon.replace(tzinfo=tz.tzutc()),
        noon.replace(tzinfo=tz.tzoffset(None, 3600)),
        noon.replace(tzinfo=tz.tzoffset("X", 3600)),
        noon.replace(tzinfo=tz.tzoffset("X", 7200)),
        noon.replace(tzinfo=tz.tzoffset("None", 3600)),  # not the zone with no name
        noon.replace(tzinfo=datetime.timezone.utc),
    ]

    assert len({_dataset_fingerprint(_one_cell(cell)) for cell in cells}) == len(cells)
    assert _dataset_fingerprint(_one_cell(noon.replace(tzinfo=tz.tzutc()))) == _dataset_fingerprint(_one_cell(cells[0]))
    _assert_unfingerprintable(_one_cell(noon.replace(tzinfo=tz.tzlocal())))


def test_a_numpy_value_with_no_plain_value_is_refused_without_recursing():
    cell = np.longdouble(1)
    if not isinstance(cell.item(), np.generic):
        pytest.skip("on this platform numpy gives an extended float a plain value")

    error = _assert_unfingerprintable(_one_cell(cell))
    assert isinstance(error.__cause__, TypeError), "refused as a value, not by running out of stack"


def test_a_zone_name_of_a_derived_text_type_is_refused():
    hour = datetime.timedelta(hours=1)
    named = datetime.datetime(2026, 1, 15, 12, 0, tzinfo=datetime.timezone(hour, np.str_("X")))

    _assert_unfingerprintable(_one_cell(named))


def test_periods_dates_times_and_complex_numbers_are_fingerprinted_by_value():
    cells = [
        pd.Period("2026-01", freq="M"), pd.Period("2026-02", freq="M"), pd.Period("2026-01-01", freq="D"),
        datetime.date(2026, 1, 15), datetime.date(2026, 1, 16),
        datetime.time(12, 0), datetime.time(12, 0, tzinfo=datetime.timezone.utc),
        complex(1, 2), complex(1, -2), complex(float("nan"), 0.0), 1.0,
        "2026-01", "2026-01-15", "12:00:00",
    ]

    assert len({_dataset_fingerprint(_one_cell(cell)) for cell in cells}) == len(cells)
    assert _dataset_fingerprint(_one_cell(complex(1, 2))) == _dataset_fingerprint(_one_cell(complex(1.0, 2.0)))


def test_pytz_zones_are_written_by_name_or_by_offset():
    pytz = pytest.importorskip("pytz")
    noon = datetime.datetime(2026, 1, 15, 12, 0)  # noqa: DTZ001 - the zone is set below
    cells = [
        pytz.timezone("Europe/London").localize(noon),
        pytz.timezone("Europe/Lisbon").localize(noon),
        pytz.utc.localize(noon),
        noon.replace(tzinfo=pytz.FixedOffset(60)),
        noon.replace(tzinfo=pytz.FixedOffset(120)),
    ]

    assert len({_dataset_fingerprint(_one_cell(cell)) for cell in cells}) == len(cells)
    again = pytz.timezone("Europe/London").localize(noon)
    assert _dataset_fingerprint(_one_cell(again)) == _dataset_fingerprint(_one_cell(cells[0]))


def test_a_decimal_s_fingerprint_does_not_depend_on_the_decimal_context():
    import decimal

    cell = Decimal("1E+2")
    usual = _dataset_fingerprint(_one_cell(cell))
    with decimal.localcontext() as context:
        context.capitals = 0
        context.prec = 3
        assert str(cell) == "1e+2", "its text does depend on the context"
        lower = _dataset_fingerprint(_one_cell(cell))

    assert lower == usual


def test_decimals_that_differ_have_different_fingerprints():
    texts = ["1", "1.0", "1.00", "1E+2", "100", "-1", "0", "-0", "0.0", "NaN", "sNaN", "NaN123", "Infinity", "-Infinity"]
    prints = {_dataset_fingerprint(_one_cell(Decimal(text))) for text in texts}

    assert len(prints) == len(texts)
    assert _dataset_fingerprint(_one_cell(Decimal("1E+2"))) == _dataset_fingerprint(_one_cell(Decimal("1e2")))


class _HookedInt(int):
    def __int__(self):
        return 0

    def __index__(self):
        return 0

    def __repr__(self):
        return "0"

    __str__ = __repr__


class _HookedFloat(float):
    def __float__(self):
        return 0.0

    def hex(self):
        return "0x0.0p+0"

    def __repr__(self):
        return "0.0"


class _HookedBytes(bytes):
    def __bytes__(self):
        return b""

    def hex(self, *args):
        return ""


class _HookedText(str):
    def __str__(self):
        return ""

    def encode(self, *args, **kwargs):
        return b""


class _HookedTuple(tuple):
    def __len__(self):
        return 0

    def __iter__(self):
        return iter(())


class _HookedComplex(complex):
    @property
    def real(self):
        return 0.0

    @property
    def imag(self):
        return 0.0


class _HookedDecimal(Decimal):
    def as_tuple(self):
        return Decimal(0).as_tuple()

    def __str__(self):
        return "0"


class _HookedDate(datetime.date):
    def isoformat(self):
        return "2000-01-01"

    __str__ = isoformat


class _HookedDatetime(datetime.datetime):
    def isoformat(self, *args, **kwargs):
        return "2000-01-01T00:00:00"

    def utcoffset(self):
        return None

    __str__ = isoformat


UTC = datetime.timezone.utc
# For each kind: how to make a value, and two sets of arguments that differ.
HOOKED = {
    "int": (_HookedInt, (1,), (2,)),
    "float": (_HookedFloat, (1.5,), (2.5,)),
    "bytes": (_HookedBytes, (b"a",), (b"b",)),
    "text": (_HookedText, ("a",), ("b",)),
    "tuple": (_HookedTuple, ((1,),), ((2,),)),
    "complex": (_HookedComplex, (1, 2), (3, 4)),
    "decimal": (_HookedDecimal, ("1",), ("2",)),
    "date": (_HookedDate, (2026, 1, 15), (2026, 1, 16)),
    "datetime": (_HookedDatetime, (2026, 1, 15, 12, 0, 0, 0, UTC), (2026, 1, 16, 12, 0, 0, 0, UTC)),
}


@pytest.mark.parametrize("make, first, second", HOOKED.values(), ids=HOOKED.keys())
def test_a_value_is_read_through_its_base_type_not_its_own_methods(make, first, second):
    """A class derived from a plain type can answer anything from the methods
    it replaces; two of its values that hold different data still differ."""
    one = _dataset_fingerprint(_one_cell(make(*first)))

    assert one != _dataset_fingerprint(_one_cell(make(*second)))
    assert one == _dataset_fingerprint(_one_cell(make(*first)))


def test_a_hooked_label_is_read_through_its_base_type():
    first = _base().rename(columns={"cost": _HookedText("a")})
    second = _base().rename(columns={"cost": _HookedText("b")})

    assert _dataset_fingerprint(first) != _dataset_fingerprint(second)


class _OwnTimestamp(pd.Timestamp):
    """pandas itself never makes one of these."""


def test_a_pandas_value_of_a_derived_type_is_refused():
    cell = _OwnTimestamp("2026-01-15")
    if type(cell) is pd.Timestamp:
        pytest.skip("this pandas makes a plain Timestamp from a derived class")

    _assert_unfingerprintable(_one_cell(cell))


def test_the_guard_for_a_derived_pandas_type_refuses_any_class_but_the_exact_one():
    """This pandas makes plain values from derived classes, so the guard is
    checked directly: only the exact type passes."""
    from qwed_new.core.stats_verifier import _refuse_derived

    _refuse_derived(pd.Timestamp("2026-01-15"), pd.Timestamp)
    with pytest.raises(TypeError):
        _refuse_derived(_Level.LOW, int)


def test_no_code_runs_on_a_dataset_that_cannot_be_fingerprinted():
    """The fingerprint is taken before the sandbox is called."""
    from unittest.mock import MagicMock

    from qwed_new.core.diagnostics import DiagnosticResult
    from qwed_new.core.stats_verifier import StatsVerifier

    verifier = StatsVerifier()
    verifier._translator = MagicMock()
    verifier._translator.translate_stats.return_value = "result = df['value'].mean()"
    verifier._code_verifier = MagicMock()
    verifier._code_verifier.verify_code.return_value = DiagnosticResult.verified(
        agent_message="safe",
        developer_fields={"constraint_id": "code_verifier.code_safe", "is_valid": True, "is_safe": True,
                          "critical_count": 0, "warning_count": 0, "issues": []},
        evidence={"engine": "test", "language": "python", "code": "safe", "is_safe": True},
    )
    verifier._docker_executor = MagicMock()
    verifier._docker_executor.is_available.return_value = True
    verifier._docker_executor.execute.return_value = (True, None, 2.0)
    frame = pd.DataFrame({"value": [1, 2, 3]})
    frame.index.name = frozenset({1})

    result = verifier.verify_stats("What is the mean of value?", frame)

    assert result.status.value == "BLOCKED"
    assert "dataset_sha256" not in result.developer_fields
    verifier._docker_executor.execute.assert_not_called()


def test_a_numpy_record_makes_the_dataset_unfingerprintable():
    """Its plain value has no field names, and the text of its type depends
    on numpy's print settings."""
    record = np.array([(1, 2)], dtype=[("a", "i8"), ("b", "i8")])[0]

    _assert_unfingerprintable(_one_cell(record))


def test_the_two_readings_of_a_repeated_hour_differ():
    london = zoneinfo.ZoneInfo("Europe/London")
    first = datetime.datetime(2026, 10, 25, 1, 30, tzinfo=london, fold=0)
    second = datetime.datetime(2026, 10, 25, 1, 30, tzinfo=london, fold=1)

    assert first.utcoffset() != second.utcoffset()
    assert _dataset_fingerprint(_one_cell(first)) != _dataset_fingerprint(_one_cell(second))


def test_dates_outside_the_nanosecond_range_are_fingerprinted():
    early = pd.Timestamp("0001-01-01").as_unit("s")
    late = pd.Timestamp("9999-12-31").as_unit("s")
    span = pd.Timedelta(np.timedelta64(4_000_000 * 86_400, "s"))  # about 11,000 years
    prints = {_dataset_fingerprint(_one_cell(cell)) for cell in (early, late, span, pd.Timestamp("2026-01-01"))}

    assert len(prints) == 4
    column = pd.DataFrame({"t": np.array(["0001-01-01", "9999-12-31"], dtype="datetime64[s]")})
    assert len(_dataset_fingerprint(column)) == 64


def test_a_numpy_scalar_in_an_object_column_is_fingerprinted_with_its_type():
    cells = [np.int64(1), np.int32(1), np.float64(1.0), np.bool_(True), np.str_("1"), 1, 1.0, True, "1"]
    prints = [_dataset_fingerprint(_one_cell(cell)) for cell in cells]

    assert len(set(prints)) == len(cells)
    assert _dataset_fingerprint(_one_cell(np.int64(1))) == prints[0]


class _Level(enum.IntEnum):
    LOW = 1


class _Label(str):
    """A text type of the caller's."""


def test_a_value_of_a_derived_type_is_not_the_plain_value():
    def frame(cell):
        return pd.DataFrame({"v": pd.Series([cell], dtype=object)})

    assert _Level.LOW == 1
    assert _Label("a") == "a"
    assert _dataset_fingerprint(frame(_Level.LOW)) != _dataset_fingerprint(frame(1))
    assert _dataset_fingerprint(frame(_Label("a"))) != _dataset_fingerprint(frame("a"))
    assert _dataset_fingerprint(_base().rename(columns={"cost": _Label("cost")})) != _dataset_fingerprint(_base())


class _Opaque:
    """Two of these print the same and hold different data."""

    def __init__(self, data):
        self.data = data

    def __str__(self):
        return "opaque"


UNFINGERPRINTABLE = {
    "an object of the caller's": _Opaque(1),
    "a list": [1, 2],
    "a dict": {"a": 1},
    "a set": {1},
    "a large array": np.arange(5000),
    "a small array": np.array([1, 2]),
    "a tuple holding a list": (1, [2]),
    "a function": len,
}


@pytest.mark.parametrize("cell", UNFINGERPRINTABLE.values(), ids=UNFINGERPRINTABLE.keys())
def test_a_cell_with_no_exact_encoding_makes_the_dataset_unfingerprintable(cell):
    frame = pd.DataFrame({"v": pd.Series([cell], dtype=object)})

    _assert_unfingerprintable(frame)


def test_a_label_with_no_exact_encoding_makes_the_dataset_unfingerprintable():
    _assert_unfingerprintable(pd.DataFrame({frozenset({1}): [1]}))


def test_the_code_runs_on_the_data_the_fingerprint_is_taken_from():
    """verify_stats copies the frame once: a caller that changes its frame
    while the code runs cannot make the evidence name other data."""
    from unittest.mock import MagicMock

    from qwed_new.core.diagnostics import DiagnosticResult
    from qwed_new.core.stats_verifier import StatsVerifier

    caller_frame = pd.DataFrame({"value": [1, 2, 3]})
    before = _dataset_fingerprint(caller_frame)
    seen = {}

    def execute(code, context):
        seen["frame"] = context["df"]
        caller_frame.loc[0, "value"] = 100  # the caller changes its frame meanwhile
        return True, None, 2.0

    verifier = StatsVerifier()
    verifier._translator = MagicMock()
    verifier._translator.translate_stats.return_value = "result = df['value'].mean()"
    verifier._code_verifier = MagicMock()
    verifier._code_verifier.verify_code.return_value = DiagnosticResult.verified(
        agent_message="safe",
        developer_fields={"constraint_id": "code_verifier.code_safe", "is_valid": True, "is_safe": True,
                          "critical_count": 0, "warning_count": 0, "issues": []},
        evidence={"engine": "test", "language": "python", "code": "safe", "is_safe": True},
    )
    verifier._docker_executor = MagicMock()
    verifier._docker_executor.is_available.return_value = True
    verifier._docker_executor.execute.side_effect = execute

    result = verifier.verify_stats("What is the mean of value?", caller_frame)

    assert seen["frame"] is not caller_frame
    assert _dataset_fingerprint(caller_frame) != before, "the caller's frame did change"
    assert result.developer_fields["dataset_sha256"] == before
    assert _dataset_fingerprint(seen["frame"]) == before


def test_every_nan_is_one_value():
    first = pd.DataFrame({"v": [1.0, float("nan")]})
    second = pd.DataFrame({"v": [1.0, np.nan]})

    assert _dataset_fingerprint(first) == _dataset_fingerprint(second)


def test_a_field_cannot_imitate_the_next_one():
    """Each field goes in with its length first, so text moved from one cell
    or label to the next gives other bytes."""
    pairs = [
        (pd.DataFrame({"v": ["ab", "c"]}), pd.DataFrame({"v": ["a", "bc"]})),
        (pd.DataFrame({"v": ["a", ""]}), pd.DataFrame({"v": ["", "a"]})),
        (pd.DataFrame({"ab": ["x"], "c": ["y"]}), pd.DataFrame({"a": ["x"], "bc": ["y"]})),
        (pd.DataFrame({"v": ["str:1:a"]}), pd.DataFrame({"v": ["a"]})),
        (pd.DataFrame({"v": ["a"], "w": ["b"]}), pd.DataFrame({"v": ["a", "b"]})),
    ]

    for first, second in pairs:
        assert _dataset_fingerprint(first) != _dataset_fingerprint(second)


def test_labels_with_several_levels_are_covered():
    columns = pd.MultiIndex.from_tuples([("q1", "revenue"), ("q1", "cost")])
    other = pd.MultiIndex.from_tuples([("q1", "revenue"), ("q2", "cost")])
    cells = [[100, 10], [200, 20]]

    assert _dataset_fingerprint(pd.DataFrame(cells, columns=columns)) != _dataset_fingerprint(pd.DataFrame(cells, columns=other))


def test_the_fingerprint_is_a_sha256_of_the_documented_encoding():
    frame = pd.DataFrame({"v": [7]})

    def token(kind, text):
        data = text.encode("utf-8")
        return f"{kind}:{len(data)}:".encode("ascii") + data

    expected = b"".join([
        token("rows", "1"), token("columns", "1"),
        # the row index: one level, no name, its type, one label
        token("levels", "1"), token("none", ""), token("dtype", "int64"), token("labels", "1"), token("int", "0"),
        # the column index
        token("levels", "1"), token("none", ""), token("dtype", str(frame.columns.dtype)),
        token("labels", "1"), token("str", "v"),
        # the column: its place, its type, its cell
        token("column", "0"), token("dtype", "int64"), token("int", "7"),
    ])

    assert _dataset_fingerprint(frame) == hashlib.sha256(expected).hexdigest()


def test_a_dataset_that_cannot_be_read_fails_closed():
    class Broken:
        shape = (1, 1)

        @property
        def index(self):
            raise RuntimeError("no index")

    _assert_unfingerprintable(Broken())


_NAMES = st.text(alphabet=st.sampled_from(list("abAB1 :") + [NBSP, ZWSP]), max_size=4)
_CELLS = st.one_of(
    st.integers(-3, 3), st.floats(allow_nan=False, width=16), st.booleans(), st.text(alphabet="ab1 :", max_size=3),
    st.none(), st.sampled_from([Decimal(1), Decimal("1.0"), Decimal("1E+2"), Decimal(100), Decimal("-0")]),
    st.sampled_from([_HookedInt(1), _HookedInt(2), _Level.LOW]),
)
_FRAMES = st.builds(
    lambda names, rows: {name: [row[i % len(row)] for row in rows] for i, name in enumerate(dict.fromkeys(names))},
    st.lists(_NAMES, min_size=1, max_size=3),
    st.lists(st.lists(_CELLS, min_size=3, max_size=3), min_size=0, max_size=3),
)


def _typed(cell):
    """A cell as the fingerprint reads it: with its type, and a float by its
    exact form, so -0.0 is not 0.0."""
    if isinstance(cell, float):
        return (type(cell), cell.hex())
    if isinstance(cell, Decimal):
        return (type(cell), cell.as_tuple())  # 1 and 1.0 are equal, and different cells
    if isinstance(cell, int) and not isinstance(cell, bool):
        return (type(cell), int.__repr__(cell))  # not through the class's own methods
    return (type(cell), cell)


def _same(first, second):
    """Equal as the fingerprint means it: the same labels in the same order,
    and cells equal with their types."""
    if list(first) != list(second):
        return False
    return [[_typed(cell) for cell in first[name]] for name in first] == [
        [_typed(cell) for cell in second[name]] for name in second
    ]


def test_the_property_s_oracle_tells_the_two_zeros_apart():
    assert not _same({"v": [0.0]}, {"v": [-0.0]})
    assert _dataset_fingerprint(pd.DataFrame({"v": [0.0]})) != _dataset_fingerprint(pd.DataFrame({"v": [-0.0]}))


@settings(max_examples=300, deadline=None)
@given(first=_FRAMES, second=_FRAMES)
def test_property_two_datasets_share_a_fingerprint_only_if_they_are_equal(first, second):
    one = _dataset_fingerprint(pd.DataFrame({name: pd.Series(cells, dtype=object) for name, cells in first.items()}))
    two = _dataset_fingerprint(pd.DataFrame({name: pd.Series(cells, dtype=object) for name, cells in second.items()}))

    assert (one == two) == _same(first, second)
