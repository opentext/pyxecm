"""Regression tests for partitioning tabular data."""

import pandas as pd
from pandas.testing import assert_frame_equal
from pyxecm.helper.data import Data


def test_missing_partition_key_does_not_round_large_integer_ids() -> None:
    """Partitioning a numeric row must not convert integer IDs into floats."""
    large_id = 2**53 + 1
    frame = pd.DataFrame({"group": [1.0, None, 1.0], "record_id": [1, large_id, 2]})

    partitions = Data(frame).partitionate_by_column("group")

    assert len(partitions) == 2
    assert_frame_equal(partitions[0], frame.iloc[[0, 2]])
    assert int(partitions[1]["record_id"].iloc[0]) == large_id
    assert_frame_equal(partitions[1], frame.iloc[[1]])


def test_missing_keys_stay_in_separate_partitions_with_duplicate_labels() -> None:
    """Null-key rows keep their extension dtypes, labels and original order."""
    frame = pd.DataFrame(
        {
            "group": pd.array(["team", None, "team", None], dtype="string"),
            "count": pd.array([1, 2, None, 4], dtype="Int64"),
            "ready": pd.array([True, False, None, True], dtype="boolean"),
        },
        index=pd.Index([20, 10, 30, 10], name="label"),
    )

    partitions = Data(frame).partitionate_by_column("group")

    assert len(partitions) == 3
    for actual, rows in zip(partitions, ([0, 2], [1], [3]), strict=True):
        assert_frame_equal(actual, frame.iloc[rows])


def test_non_null_partitions_still_group_equal_keys() -> None:
    """Existing grouped-row behavior remains unchanged."""
    frame = pd.DataFrame({"group": ["a", "b", "a"], "value": [10, 20, 30]})

    partitions = Data(frame).partitionate_by_column("group")

    assert len(partitions) == 2
    assert_frame_equal(partitions[0], frame.iloc[[0, 2]])
    assert_frame_equal(partitions[1], frame.iloc[[1]])
