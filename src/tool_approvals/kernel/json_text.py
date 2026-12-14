"""Strict JSON text, walked with the place of every value kept: the one JSON reader of params and JSON-RPC bodies.

A duplicate key (at any depth, however escaped), a number too large for a float, NaN or an infinity, and nesting
deeper than a given limit are refused. `items_at` gives each item's exact character range beside its parsed value, so
a caller can keep the bytes it read (`kernel.calls`) or cut an item out (`kernel.capabilities`) without re-encoding.
"""

import json
import math
from dataclasses import dataclass
from typing import Final

# Objects and arrays open at once, the params object itself the first. A google.protobuf.Struct survives a binary
# round trip through upb, whose recursion limit is 100, only up to 34 levels of objects (measured on protobuf
# 7.36.2; each level costs a Struct, a map entry and a Value); 32 keeps every accepted call within that with room to
# spare, so a policy or store that carries arguments as a Struct never meets a call it cannot read. It also bounds
# the decoder's recursion far below Python's limit.
MAX_JSON_DEPTH: Final = 32

_WHITESPACE: Final = frozenset(" \t\n\r")  # JSON's insignificant whitespace (RFC 8259 §2)


class Malformed(ValueError):
    """Not the one strict JSON text the reader takes."""


def _refuse_constant(name: str) -> object:
    raise Malformed(f"not JSON: {name}")


def _finite_float(text: str) -> float:
    # 1e400 is valid JSON but overflows to inf, which no other reader agrees on. Integers are kept exact, however
    # large (Python refuses more than 4300 digits): a residual, since a reader with 64-bit or float integers would
    # see a different number.
    value = float(text)
    if not math.isfinite(value):
        raise Malformed("number out of range")
    return value


def _refuse_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # Keys arrive unescaped, so "a" and "\u0061" are the same key here, as they are to every other reader.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Malformed("duplicate object key")
    return result


_DECODER: Final = json.JSONDecoder(
    object_pairs_hook=_refuse_duplicates, parse_constant=_refuse_constant, parse_float=_finite_float
)


def check_depth(text: str, limit: int = MAX_JSON_DEPTH) -> None:
    """Refuse nesting deeper than `limit` before the decoder recurses into it."""
    depth = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > limit:
                raise Malformed("nested too deep")
        elif char in "]}":
            depth -= 1


def _skip_whitespace(text: str, index: int) -> int:
    while index < len(text) and text[index] in _WHITESPACE:
        index += 1
    return index


@dataclass(frozen=True, slots=True)
class Range:
    """A character range [start, end) of the strictly decoded JSON text."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Item:
    """One member of an object, or one element of an array, inside a JSON text."""

    key: str | None  # the member's key, unescaped; None for an array element
    value: object  # the parsed value
    start: int  # where the item starts: its key's opening quote, or the element's first character
    value_start: int
    end: int  # just past the value's last character


def items_at(text: str, index: int) -> tuple[list[Item], int]:
    """The items of the object or array whose opening bracket is at `index`, in order, and the index just past its
    closing bracket. Keys and values decode strictly (escapes settled, duplicates at any depth refused);
    raises Malformed, or the decoder's ValueError."""
    opening = text[index : index + 1]
    if opening not in {"{", "["}:
        raise Malformed("not an object or an array")
    closing = "}" if opening == "{" else "]"
    items: list[Item] = []
    keys: set[str] = set()
    index = _skip_whitespace(text, index + 1)
    if text[index : index + 1] == closing:
        return items, index + 1
    while True:
        start = index
        key: str | None = None
        if opening == "{":
            if text[index : index + 1] != '"':
                raise Malformed("expected a key")
            key, index = _DECODER.raw_decode(text, index)
            if key in keys:
                raise Malformed("duplicate object key")
            keys.add(key)
            index = _skip_whitespace(text, index)
            if text[index : index + 1] != ":":
                raise Malformed("expected ':'")
            index = _skip_whitespace(text, index + 1)
        value, end = _DECODER.raw_decode(text, index)
        items.append(Item(key, value, start, index, end))
        index = _skip_whitespace(text, end)
        separator = text[index : index + 1]
        if separator == closing:
            return items, index + 1
        if separator != ",":
            raise Malformed(f"expected ',' or '{closing}'")
        index = _skip_whitespace(text, index + 1)


def members_of(text: str) -> dict[str, Item]:
    """Each top-level member of a JSON object text, by its key, in the order it stands."""
    start = _skip_whitespace(text, 0)
    if text[start : start + 1] != "{":
        raise Malformed("not an object")
    items, end = items_at(text, start)
    if _skip_whitespace(text, end) != len(text):
        raise Malformed("trailing data")
    # An object's items all carry a key.
    return {item.key: item for item in items if item.key is not None}


def member_of(text: str, container: Range, key: str) -> Item | None:
    """The member whose key is exactly `key` of the object at `container`; None when absent."""
    return next((item for item in items_at(text, container.start)[0] if item.key == key), None)
