"""Whitelist values are tagged with their JSON kind, so no two kinds can ever compare equal."""

import pytest

from tool_approvals.kernel.whitelists import ArgumentSpec, Value, ValueKind, value_of


@pytest.mark.parametrize(
    ("json_value", "tagged"),
    [
        ("dry-run", Value(ValueKind.STR, "dry-run")),
        ("", Value(ValueKind.STR, "")),
        (7, Value(ValueKind.INT, 7)),
        (0, Value(ValueKind.INT, 0)),
        (True, Value(ValueKind.BOOL, True)),  # bool before int: True is an int in Python
        (False, Value(ValueKind.BOOL, False)),
        (None, None),
        (1.0, None),
        (["a"], None),
        ({"a": 1}, None),
    ],
)
def test_value_of_tags_listable_json_values(json_value: object, tagged: Value | None) -> None:
    assert value_of(json_value) == tagged


@pytest.mark.parametrize(("a", "b"), [(True, 1), (False, 0), ("1", 1), ("true", True)])
def test_values_of_different_kinds_never_compare_equal(a: object, b: object) -> None:
    assert value_of(a) != value_of(b)
    assert len({value_of(a), value_of(b)}) == 2


def test_an_argument_accepts_exactly_one_of_values_and_a_pattern() -> None:
    with pytest.raises(ValueError, match="exactly one"):
        ArgumentSpec((), None, optional=False)
    with pytest.raises(ValueError, match="exactly one"):
        ArgumentSpec((Value(ValueKind.INT, 1),), "[0-9]", optional=False)
