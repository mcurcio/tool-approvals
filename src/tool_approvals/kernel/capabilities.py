"""The operator's capability filter: what one call's params say the client can do, less the names not let through.

A `tools/call` may carry the client's capabilities in `_meta` → `io.modelcontextprotocol/clientCapabilities`
(protocol revision 2026-07-28). `filter_params` cuts out of them the members, and the extension ids, the operator's
`CapabilityFilter` does not keep. Names are compared exactly, after JSON unescaping; another spelling is another name.
The cut touches only `_meta`, outside the call's identity (`kernel.calls.CallIdentity`), so an approval holds whether
or not something was cut. With no filter configured nothing here runs (docs/design/core-tasks-exemptions.md §2).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from tool_approvals.kernel.calls import CLIENT_CAPABILITIES_META_KEY
from tool_approvals.kernel.json_text import Item, Malformed, Range, items_at, member_of, members_of

_META_KEY: Final = "_meta"
_EXTENSIONS_KEY: Final = "extensions"  # the client capabilities' extensions, keyed (or listed) by extension id


@dataclass(frozen=True, slots=True)
class NameFilter:
    """Which names are let through, by exact name."""

    names: frozenset[str]
    allow: bool  # True: keep only these names; False: keep every name but these

    def keeps(self, name: str | None) -> bool:
        """Whether `name` is let through; None (an item that has no name) is in no list."""
        return (name in self.names) == self.allow


@dataclass(frozen=True, slots=True)
class CapabilityFilter:
    """What to keep of the client capabilities; None keeps everything at its level."""

    capabilities: NameFilter | None  # the capabilities object's members
    extensions: NameFilter | None  # the ids inside its `extensions`


@dataclass(frozen=True, slots=True)
class CutNames:
    """What a cut took out, or would: each name once, in the order sent."""

    capabilities: tuple[str, ...]
    extensions: tuple[str, ...]  # a list element that is not a string: its JSON text


@dataclass(frozen=True, slots=True)
class Filtered:
    params: bytes  # the params with the names cut out
    cut: CutNames


class FilterFailed(Exception):
    """The cut broke its postcondition: the gate's own fault, never the caller's."""


def filter_params(params: bytes, rule: CapabilityFilter) -> Filtered | None:
    """`params` (already accepted by `kernel.calls.parse_call`) with what `rule` does not keep cut out; None when
    nothing is cut.

    The capabilities' members go first; then, if `extensions` was kept, its items (a member's key in the object form,
    a string element in the list form), on a fresh walk of the result. Client capabilities that are not an object, and
    `extensions` that is neither an object nor a list, hold no names and stay as they are. Postcondition: the result
    reads as a params object, filtering it again cuts nothing, and every byte outside the `_meta` value is the
    received one; otherwise FilterFailed.
    """
    try:
        text = params.decode()
        filtered, cut = _filter(text, rule)
        if cut == _NOTHING:
            return None
        if _filter(filtered, rule) != (filtered, _NOTHING) or _outside_meta(filtered) != _outside_meta(text):
            raise FilterFailed("the filtered params are not the received ones less the names cut")
    except ValueError as unreadable:  # Malformed, or the decoder's own
        raise FilterFailed("the filtered params cannot be read") from unreadable
    return Filtered(filtered.encode(), cut)


_NOTHING: Final = CutNames((), ())


def _filter(text: str, rule: CapabilityFilter) -> tuple[str, CutNames]:
    """`text` less what `rule` does not keep, and what that was."""
    capabilities: tuple[str, ...] = ()
    extensions: tuple[str, ...] = ()
    if rule.capabilities is not None and (found := _capabilities(text)) is not None:
        text, capabilities = _cut(text, found, rule.capabilities)
    if rule.extensions is not None and (found := _capabilities(text)) is not None:
        declared = member_of(text, _value(found), _EXTENSIONS_KEY)
        if declared is not None and isinstance(declared.value, dict | list):
            text, extensions = _cut(text, declared, rule.extensions)
    return text, CutNames(capabilities, extensions)


def _capabilities(text: str) -> Item | None:
    """The client capabilities member of the params' `_meta`, when it is an object; None otherwise."""
    meta = members_of(text).get(_META_KEY)
    found = None if meta is None else member_of(text, _value(meta), CLIENT_CAPABILITIES_META_KEY)
    return found if found is not None and isinstance(found.value, dict) else None


def _value(item: Item) -> Range:
    return Range(item.value_start, item.end)


def _cut(text: str, container: Item, names: NameFilter) -> tuple[str, tuple[str, ...]]:
    """`text` less the items of `container`'s value that `names` does not keep, and their names, each once."""
    items, _ = items_at(text, container.value_start)
    gone = [not names.keeps(_name(item)) for item in items]
    if not any(gone):
        return text, ()
    shown = [_shown(text, item) for item, cut in zip(items, gone, strict=True) if cut]
    return _splice(text, items, gone), tuple(dict.fromkeys(shown))


def _name(item: Item) -> str | None:
    """A member's key, or a string element itself; None for any other element, which has no name."""
    if item.key is not None:
        return item.key
    return item.value if isinstance(item.value, str) else None


def _shown(text: str, item: Item) -> str:
    """How a cut item is named to the agent: its name, or the JSON text of an element that has none."""
    name = _name(item)
    return text[item.value_start : item.end] if name is None else name


def _splice(text: str, items: Sequence[Item], cut: Sequence[bool]) -> str:
    """`text` with the container's items marked in `cut` removed: the text up to the first item (the opening bracket
    and its whitespace), each kept item followed, except the last kept one, by the separator that followed it, then
    the text from the last item's end (whitespace, the closing bracket, the rest). Cutting every item leaves the
    brackets and their original whitespace. Nothing outside the container changes. `filter_params` checks the result
    (its postcondition), so a wrong splice is never forwarded."""
    kept = [index for index, gone in enumerate(cut) if not gone]
    parts = [text[: items[0].start]]
    for position, index in enumerate(kept):
        parts.append(text[items[index].start : items[index].end])
        if position < len(kept) - 1:
            parts.append(text[items[index].end : items[index + 1].start])
    parts.append(text[items[-1].end :])
    return "".join(parts)


def _outside_meta(text: str) -> tuple[str, str]:
    """The text before and after the `_meta` value, which is an object."""
    meta = members_of(text).get(_META_KEY)
    if meta is None or not isinstance(meta.value, dict):
        raise Malformed("no _meta object")
    return text[: meta.value_start], text[meta.end :]
