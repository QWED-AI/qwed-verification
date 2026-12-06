"""The stats dataset fingerprint covers the whole dataset (#737).

``dataset_sha256`` was the SHA-256 of pandas' 64-bit hash of each row. The
column labels were not in it, so two datasets with the same cells under other
or swapped names had one fingerprint, and it was only as hard to collide as a
64-bit hash that is not built to resist it. It is now the SHA-256 of the
shape, the row index, and each column's label, type and cells.
"""

import hashlib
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
    "empty": lambda: pd.DataFrame(),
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
        token("index-names", "1"), token("none", ""), token("index-dtype", "int64"), token("int", "0"),
        token("column", "0"), token("str", "v"), token("dtype", "int64"), token("int", "7"),
    ])

    assert _dataset_fingerprint(frame) == hashlib.sha256(expected).hexdigest()


def test_a_dataset_that_cannot_be_read_fails_closed():
    class Broken:
        shape = (1, 1)

        @property
        def index(self):
            raise RuntimeError("no index")

    with pytest.raises(DatasetFingerprintError):
        _dataset_fingerprint(Broken())


_NAMES = st.text(alphabet=st.sampled_from(list("abAB1 :") + [NBSP, ZWSP]), max_size=4)
_CELLS = st.one_of(st.integers(-3, 3), st.floats(allow_nan=False, width=16), st.booleans(), st.text(alphabet="ab1 :", max_size=3), st.none())
_FRAMES = st.builds(
    lambda names, rows: {name: [row[i % len(row)] for row in rows] for i, name in enumerate(dict.fromkeys(names))},
    st.lists(_NAMES, min_size=1, max_size=3),
    st.lists(st.lists(_CELLS, min_size=3, max_size=3), min_size=0, max_size=3),
)


def _same(first, second):
    """Equal as the fingerprint means it: the same labels in the same order,
    and cells equal with their types."""
    if list(first) != list(second):
        return False
    typed = lambda data: [[(type(cell), cell) for cell in data[name]] for name in data]
    return typed(first) == typed(second)


@settings(max_examples=300, deadline=None)
@given(first=_FRAMES, second=_FRAMES)
def test_property_two_datasets_share_a_fingerprint_only_if_they_are_equal(first, second):
    one = _dataset_fingerprint(pd.DataFrame({name: pd.Series(cells, dtype=object) for name, cells in first.items()}))
    two = _dataset_fingerprint(pd.DataFrame({name: pd.Series(cells, dtype=object) for name, cells in second.items()}))

    assert (one == two) == _same(first, second)
