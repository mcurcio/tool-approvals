"""Argument whitelists: the exact argument sets an exempting policy rule lets run without approval, as pure data.

A whitelist names every argument an exempted call may carry, each with what it accepts: a list of values, or a
pattern's source text matched in full (compiled by `config.patterns`, the one module holding a regex engine). A
value is tagged with its JSON kind, so Python's `True == 1` can never make a listed `true` accept `1`. Matching a
call against a whitelist is `gate.policy.arguments.fits`.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum


class ValueKind(StrEnum):
    STR = "str"
    INT = "int"
    BOOL = "bool"


@dataclass(frozen=True, slots=True)
class Value:
    """One listable JSON value: equal only to a value of the same kind and the same value."""

    kind: ValueKind
    value: str | int | bool


def value_of(json_value: object) -> Value | None:
    """The tagged value of a parsed JSON value; None for null, a float, an array or an object.
    bool is tested before int."""
    if isinstance(json_value, bool):
        return Value(ValueKind.BOOL, json_value)
    if isinstance(json_value, int):
        return Value(ValueKind.INT, json_value)
    if isinstance(json_value, str):
        return Value(ValueKind.STR, json_value)
    return None


@dataclass(frozen=True, slots=True)
class ArgumentSpec:
    """What one named argument accepts: exactly one of `values` and `pattern`, and whether it may be left out."""

    values: tuple[Value, ...]  # non-empty, or () when `pattern` is set
    pattern: str | None  # RE2 source text, matched in full; None when `values` is set
    optional: bool

    def __post_init__(self) -> None:
        if bool(self.values) == (self.pattern is not None):
            raise ValueError("an argument accepts exactly one of values and a pattern")


@dataclass(frozen=True, slots=True)
class Whitelist:
    """Every argument an exempted call may carry, by exact name; a call naming any other is not exempted."""

    arguments: Mapping[str, ArgumentSpec]  # read-only, in file order
