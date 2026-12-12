"""Which exact call an approval is about, read from a tool call's raw `tools/call` params.

`parse_call` is the one parser of params. The identity is the principal, the server, the tool name and the
exact bytes of the top-level `arguments` value, never a re-encoding. `_meta` is left out (it carries a fresh
progress token on every repeat).

The Tasks rule, the kernel's half (the gate's half is `gate.core.check.CheckCore.check`): a call that asks to run
as a task (a `task` member, the 2025-11-25 protocol's task-augmented call) is refused, because a task's later steps
would escape the one approved call. A call whose `_meta` → `io.modelcontextprotocol/clientCapabilities` is an
object is read with those capabilities rebuilt from CLIENT_CAPABILITIES (`ParsedCall.forward_params`): every member
whose key is not exactly one of the five names protocol revision 2026-07-28 defines is cut (the 2025-11-25 `tasks`
capability, `Extensions`, anything unknown), and every item of the kept `extensions` naming
`io.modelcontextprotocol/tasks` exactly is cut. So the server never sees a per-request declaration and, under
SEP-2663, can only answer that call plainly. The cut touches only `_meta`, outside the identity, so an approval
holds whether or not the call declared.

Keys are compared exactly, after JSON unescaping; nothing is folded. Signals need precise keys: a differently
spelled key is a different key, to the gate as to every reader that follows JSON's and MCP's own rules for names. A
NUL or a lone surrogate anywhere in `_meta`, in a key or a string at any depth, is refused, so no reader that ends a
string at its NUL or drops a lone surrogate reads a key the gate never saw.

Duplicate keys, at any depth and however escaped, are refused: two JSON readers could see two different calls. A
NUL or a lone surrogate in a name, an argument key or an argument string is refused: Postgres text cannot store a
NUL, and a lone surrogate has no UTF-8 bytes. Nesting deeper than MAX_JSON_DEPTH and a number too large for a float
are refused too.
"""

import hashlib
import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from tool_approvals.kernel.names import Digest, Fingerprint, Principal, RequirementName, ServerName, ToolName
from tool_approvals.kernel.words import AgentWords

TOOLS_CALL: Final = "tools/call"  # the JSON-RPC method of an MCP tool call
TASKS_PREFIX: Final = "tasks/"  # the MCP Tasks methods
MAX_PARAMS_BYTES: Final = 16_384
ALLOWED_PARAMS_KEYS: Final = frozenset({"name", "arguments", "_meta"})
CLIENT_CAPABILITIES_META_KEY: Final = "io.modelcontextprotocol/clientCapabilities"
TASKS_EXTENSION: Final = "io.modelcontextprotocol/tasks"  # cut out of _meta[clientCapabilities]["extensions"]
# The client capabilities protocol revision 2026-07-28 defines; every other member of
# _meta[clientCapabilities] is cut before the call is forwarded.
CLIENT_CAPABILITIES: Final = frozenset({"elicitation", "experimental", "extensions", "roots", "sampling"})
# Objects and arrays open at once, the params object itself the first. A google.protobuf.Struct survives a binary
# round trip through upb, whose recursion limit is 100, only up to 34 levels of objects (measured on protobuf
# 7.36.2; each level costs a Struct, a map entry and a Value); 32 keeps every accepted call within that with room to
# spare, so a policy or store that carries arguments as a Struct never meets a call it cannot read. It also bounds
# the decoder's recursion far below Python's limit.
MAX_JSON_DEPTH: Final = 32

_WHITESPACE: Final = frozenset(" \t\n\r")  # JSON's insignificant whitespace (RFC 8259 §2)
_NUL: Final = "\x00"
_TASK_PARAMS_KEY: Final = "task"  # the 2025-11-25 protocol's task-augmented tools/call
_META_KEY: Final = "_meta"
_EXTENSIONS_KEY: Final = "extensions"  # the client capabilities' extensions, keyed (or listed) by extension id
_RPC_KEYS: Final = frozenset({"jsonrpc", "id", "method", "params"})  # a JSON-RPC 2.0 request object's members
_RESPONSE_KEYS: Final = frozenset({"jsonrpc", "id", "result", "error"})  # a JSON-RPC 2.0 response object's members
_RPC_VERSION: Final = "2.0"
_ABSENT: Final = b"\x00"  # the presence byte of an optional digest field
_PRESENT: Final = b"\x01"


class RejectReason(StrEnum):
    MALFORMED = "malformed"
    TASK_REQUESTED = "task-requested"
    TOO_LARGE = "too-large"


@dataclass(frozen=True, slots=True)
class CallRejected:
    """The call will not be considered at all."""

    reason: RejectReason


@dataclass(frozen=True, slots=True)
class CallIdentity:
    principal: Principal
    server: ServerName
    tool: ToolName
    arguments_json: bytes  # the bytes of the top-level `arguments` value and nothing else; b"" when absent

    @property
    def fingerprint(self) -> Fingerprint:
        """SHA-256 over each field as an 8-byte big-endian length followed by its bytes."""
        digest = hashlib.sha256()
        _put_identity(digest.update, self)
        return Fingerprint(digest.digest())


def put_length_prefixed(update: Callable[[bytes], None], field: bytes) -> None:
    """One field of a digest: an 8-byte big-endian length, then its bytes, so no two field lists collide."""
    update(len(field).to_bytes(8, "big"))
    update(field)


def _put_identity(update: Callable[[bytes], None], identity: CallIdentity) -> None:
    for field in (identity.principal.encode(), identity.server.encode(), identity.tool.encode()):
        put_length_prefixed(update, field)
    put_length_prefixed(update, identity.arguments_json)


@dataclass(frozen=True, slots=True)
class ParsedCall:
    identity: CallIdentity
    arguments: Mapping[str, object]  # the parsed `arguments` object, read-only; empty when absent
    forward_params: bytes | None  # the params with the client capabilities rebuilt; None when nothing was cut


@dataclass(frozen=True, slots=True)
class Span:
    """The exact byte range [start, end) of one JSON value inside a larger body."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class RpcRequest:
    """One JSON-RPC request object, read without re-encoding."""

    method: str
    id_json: bytes  # the exact bytes of `id` (a string or a number); b"" for a notification
    params: Span | None  # where `params` sits in the body; None when absent


@dataclass(frozen=True, slots=True)
class RpcResponse:
    """One JSON-RPC response object: a client's answer to a server's request (sampling, elicitation, roots)."""

    id_json: bytes  # the exact bytes of `id` (a string or a number); b"" for an error answering no readable id


class _Malformed(ValueError):
    pass


def _refuse_constant(name: str) -> object:
    raise _Malformed(f"not JSON: {name}")


def _finite_float(text: str) -> float:
    # 1e400 is valid JSON but overflows to inf, which no other reader agrees on. Integers are kept exact, however
    # large (Python refuses more than 4300 digits): a residual, since a reader with 64-bit or float integers would
    # see a different number.
    value = float(text)
    if not math.isfinite(value):
        raise _Malformed("number out of range")
    return value


def _refuse_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # Keys arrive unescaped, so "a" and "a" are the same key here, as they are to every other reader.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _Malformed("duplicate object key")
    return result


_DECODER: Final = json.JSONDecoder(
    object_pairs_hook=_refuse_duplicates, parse_constant=_refuse_constant, parse_float=_finite_float
)


def _check_depth(text: str, limit: int = MAX_JSON_DEPTH) -> None:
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
                raise _Malformed("nested too deep")
        elif char in "]}":
            depth -= 1


def _skip_whitespace(text: str, index: int) -> int:
    while index < len(text) and text[index] in _WHITESPACE:
        index += 1
    return index


@dataclass(frozen=True, slots=True)
class _Range:
    """A character range [start, end) of the strictly decoded params text."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class _Item:
    """One member of an object, or one element of an array, inside a JSON text."""

    key: str | None  # the member's key, unescaped; None for an array element
    value: object  # the parsed value
    start: int  # where the item starts: its key's opening quote, or the element's first character
    value_start: int
    end: int  # just past the value's last character


def _items(text: str, index: int) -> tuple[list[_Item], int]:
    """The items of the object or array whose opening bracket is at `index`, in order, and the index just past its
    closing bracket. Keys and values decode with `_DECODER` (escapes settled, duplicates at any depth refused);
    raises _Malformed, or the decoder's ValueError."""
    opening = text[index : index + 1]
    if opening not in {"{", "["}:
        raise _Malformed("not an object or an array")
    closing = "}" if opening == "{" else "]"
    items: list[_Item] = []
    keys: set[str] = set()
    index = _skip_whitespace(text, index + 1)
    if text[index : index + 1] == closing:
        return items, index + 1
    while True:
        start = index
        key: str | None = None
        if opening == "{":
            if text[index : index + 1] != '"':
                raise _Malformed("expected a key")
            key, index = _DECODER.raw_decode(text, index)
            if key in keys:
                raise _Malformed("duplicate object key")
            keys.add(key)
            index = _skip_whitespace(text, index)
            if text[index : index + 1] != ":":
                raise _Malformed("expected ':'")
            index = _skip_whitespace(text, index + 1)
        value, end = _DECODER.raw_decode(text, index)
        items.append(_Item(key, value, start, index, end))
        index = _skip_whitespace(text, end)
        separator = text[index : index + 1]
        if separator == closing:
            return items, index + 1
        if separator != ",":
            raise _Malformed(f"expected ',' or '{closing}'")
        index = _skip_whitespace(text, index + 1)


def _members(text: str) -> dict[str, tuple[object, int, int]]:
    """Each top-level member of a JSON object text: key → parsed value and the value's span in `text`."""
    start = _skip_whitespace(text, 0)
    if text[start : start + 1] != "{":
        raise _Malformed("not an object")
    items, end = _items(text, start)
    if _skip_whitespace(text, end) != len(text):
        raise _Malformed("trailing data")
    # An object's items all carry a key.
    return {item.key: (item.value, item.value_start, item.end) for item in items if item.key is not None}


def _member(text: str, container: _Range, key: str) -> _Item | None:
    """The member whose key is exactly `key` of the object at `container`; None when absent."""
    return next((item for item in _items(text, container.start)[0] if item.key == key), None)


def _names_tasks(item: _Item) -> bool:
    """Whether an item of the extensions object or array (a member's key, a string element) names TASKS_EXTENSION
    exactly. Any other spelling is another extension id."""
    name = item.value if item.key is None else item.key
    return isinstance(name, str) and name == TASKS_EXTENSION


def _splice(text: str, items: Sequence[_Item], cut: Sequence[bool]) -> str:
    """`text` with the container's items marked in `cut` removed: the text up to the first item (the opening bracket
    and its whitespace), each kept item followed, except the last kept one, by the separator that followed it, then
    the text from the last item's end (whitespace, the closing bracket, the rest). Cutting every item leaves the
    brackets and their original whitespace. Nothing outside the container changes. `parse_call` checks the result
    (its postcondition), so a wrong splice is refused, never forwarded."""
    kept = [index for index, gone in enumerate(cut) if not gone]
    parts = [text[: items[0].start]]
    for position, index in enumerate(kept):
        parts.append(text[items[index].start : items[index].end])
        if position < len(kept) - 1:
            parts.append(text[items[index].end : items[index + 1].start])
    parts.append(text[items[-1].end :])
    return "".join(parts)


def _cut(text: str, container: int, cut: Callable[[_Item], bool]) -> str | None:
    """`text` with the items of the container opening at `container` for which `cut` holds spliced out; None when
    there are none."""
    items, _ = _items(text, container)
    marked = [cut(item) for item in items]
    return _splice(text, items, marked) if any(marked) else None


def _rebuild_capabilities(text: str, meta: _Range) -> str | None:
    """`text` with the client capabilities in the `_meta` value at `meta` rebuilt; None when nothing was cut.

    Two splices, each on a fresh walk of the text the one before produced: the items of the capabilities'
    `extensions` (an object or a list) naming TASKS_EXTENSION, then every capabilities member whose key is not in
    CLIENT_CAPABILITIES. The postcondition (`_cut_holds`) judges the final text.
    """
    capabilities = _capabilities(text, meta)
    if capabilities is None:
        return None
    rebuilt = None
    extensions = _member(text, _Range(capabilities.value_start, capabilities.end), _EXTENSIONS_KEY)
    if extensions is not None and isinstance(extensions.value, dict | list):
        rebuilt = _cut(text, extensions.value_start, _names_tasks)
    if rebuilt is not None:  # a fresh walk of the result; a wrong splice is the postcondition's to judge
        capabilities = _capabilities(rebuilt, _meta_of(rebuilt))
    if capabilities is None:
        return rebuilt
    return _cut(rebuilt or text, capabilities.value_start, _not_a_client_capability) or rebuilt


def _capabilities(text: str, meta: _Range | None) -> _Item | None:
    """The client capabilities member of the `_meta` value at `meta`, when it is an object; None otherwise."""
    found = None if meta is None else _member(text, meta, CLIENT_CAPABILITIES_META_KEY)
    return found if found is not None and isinstance(found.value, dict) else None


def _meta_of(text: str) -> _Range | None:
    """Where the `_meta` value sits in the params text `text`; None when absent."""
    found = _members(text).get(_META_KEY)
    return None if found is None else _Range(found[1], found[2])


def _not_a_client_capability(item: _Item) -> bool:
    return item.key not in CLIENT_CAPABILITIES


def declares_tasks(meta: object) -> bool:
    """Whether a request's parsed `_meta` declares the MCP Tasks extension, by exact keys: the wait server's
    reader (to offer a task). Anything but an object declares nothing. `parse_call` reads the same declaration
    on the raw text instead, since it must cut it out byte for byte."""
    if not isinstance(meta, dict):
        return False
    capabilities = meta.get(CLIENT_CAPABILITIES_META_KEY)
    if not isinstance(capabilities, dict):
        return False
    extensions = capabilities.get("extensions")
    # The extensions map is keyed by extension id; a list of ids is read the same way, so neither escapes.
    return isinstance(extensions, dict | list) and TASKS_EXTENSION in extensions


def _check_name(name: object) -> str:
    if not isinstance(name, str) or _NUL in name:
        raise _Malformed("not a string, or a NUL in it")
    name.encode()  # a lone surrogate ("\ud800") has no UTF-8 bytes to fingerprint: UnicodeEncodeError
    return name


def _check_strings(value: object) -> None:
    """Refuse a NUL or a lone surrogate in any key or string inside `value`."""
    if isinstance(value, str):
        _check_name(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_name(key)
            _check_strings(item)
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)


@dataclass(frozen=True, slots=True)
class _Reading:
    """One read of the params: the call, the text it was read from, and the text with its capabilities rebuilt."""

    identity: CallIdentity
    arguments: Mapping[str, object]
    text: str
    meta: _Range | None  # where the `_meta` value sits in `text`; None when absent
    forwarded: str | None  # `text` with the client capabilities rebuilt; None when nothing was cut


def parse_call(principal: Principal, server: ServerName, params: bytes) -> ParsedCall | CallRejected:
    """The call, or why it will not be considered.

    The params must be at most MAX_PARAMS_BYTES of UTF-8 JSON: an object whose keys are within
    ALLOWED_PARAMS_KEYS, with a non-empty string `name`, an object `arguments` if any, an object `_meta` if any,
    nesting at most MAX_JSON_DEPTH deep, and no number that overflows a float. A `task` member is TASK_REQUESTED.
    The principal and the server are non-empty; no name and no argument key or string holds a NUL or a lone
    surrogate, and neither does any key or string anywhere in `_meta`.

    When `_meta` → `io.modelcontextprotocol/clientCapabilities` is an object, `forward_params` holds the params with
    it rebuilt (`_rebuild_capabilities`, `_splice`): every member whose key is not exactly in CLIENT_CAPABILITIES is
    cut, and every member (object form) or element (list form) of the kept `extensions` naming
    `io.modelcontextprotocol/tasks` exactly, after JSON unescaping, is cut; None when nothing was cut. Keys are
    compared exactly; nothing is folded. Postcondition: `forward_params` parses to the same identity, needs no
    further cut, and keeps every byte before and after the `_meta` value; otherwise the call is TASK_REQUESTED.
    """
    reading = _read_call(principal, server, params)
    if isinstance(reading, CallRejected):
        return reading
    if reading.forwarded is None:
        return ParsedCall(reading.identity, reading.arguments, None)
    forward_params = reading.forwarded.encode()  # lossless: the text came from a strict decode
    if not _cut_holds(principal, server, reading, forward_params):
        return CallRejected(RejectReason.TASK_REQUESTED)
    return ParsedCall(reading.identity, reading.arguments, forward_params)


def _cut_holds(principal: Principal, server: ServerName, reading: _Reading, forward_params: bytes) -> bool:
    """The cut's postcondition: the forwarded params read as the same call, need no further cut, and differ from the
    received ones only inside the `_meta` value."""
    again = _read_call(principal, server, forward_params)
    if isinstance(again, CallRejected) or again.forwarded is not None or again.identity != reading.identity:
        return False
    if reading.meta is None or again.meta is None:
        return False
    before, after = reading.text[: reading.meta.start], reading.text[reading.meta.end :]
    return again.text[: again.meta.start] == before and again.text[again.meta.end :] == after


def _read_call(principal: Principal, server: ServerName, params: bytes) -> _Reading | CallRejected:
    """`parse_call` without its postcondition."""
    if len(params) > MAX_PARAMS_BYTES:
        return CallRejected(RejectReason.TOO_LARGE)
    try:
        if not principal or not server:
            raise _Malformed("empty principal or server")
        _check_name(principal)
        _check_name(server)  # the gateway's strings: a lone surrogate in them could not be fingerprinted either
        text = params.decode("utf-8")  # strict: a lossless round trip, so a span re-encodes to its bytes
        _check_depth(text)
        members = _members(text)
        if _TASK_PARAMS_KEY in members:
            return CallRejected(RejectReason.TASK_REQUESTED)
        if not members.keys() <= ALLOWED_PARAMS_KEYS:
            raise _Malformed("unknown top-level key")
        if "name" not in members:
            raise _Malformed("no name")
        tool = ToolName(_check_name(members["name"][0]))
        if not tool:
            raise _Malformed("empty tool name")
        arguments: dict[str, object] = {}
        arguments_json = b""
        if "arguments" in members:
            value, start, end = members["arguments"]
            if not isinstance(value, dict):
                raise _Malformed("arguments is not an object")
            _check_strings(value)
            arguments = value
            arguments_json = text[start:end].encode()
        meta = forwarded = None
        if _META_KEY in members:
            value, start, end = members[_META_KEY]
            if not isinstance(value, dict):
                raise _Malformed("_meta is not an object")
            _check_strings(value)
            meta = _Range(start, end)
            forwarded = _rebuild_capabilities(text, meta)
    except ValueError:  # JSONDecodeError, UnicodeError and _Malformed are ValueErrors
        return CallRejected(RejectReason.MALFORMED)
    identity = CallIdentity(principal, server, tool, arguments_json)
    return _Reading(identity, MappingProxyType(arguments), text, meta, forwarded)


def read_rpc_message(body: bytes) -> RpcRequest | RpcResponse | CallRejected:
    """The one JSON-RPC request or response object in `body`, or CallRejected(MALFORMED).

    Refuses a batch (an array), duplicate or escaped-duplicate keys at any depth, a duplicate member, extra top-level
    keys and trailing data. The span lets a mapping hand `parse_call` the exact params bytes the gateway forwards;
    the params themselves are judged there, not here. `jsonrpc` must be "2.0". An object with a `method` is a
    request: `method` a string, `id`, when present, a string or a number. An object without one is a response:
    exactly one of `result` and `error`, and `id` a string or a number, except that an error may answer a request
    whose id could not be read with an `id` of null or none (JSON-RPC 2.0 §5). Nesting is bounded as in
    `parse_call`, one level more for the envelope, so a call meets the same bound whichever mapping carried it.
    """
    try:
        text = body.decode("utf-8")  # strict: the text re-encodes to exactly the body, so spans map back to bytes
        _check_depth(text, MAX_JSON_DEPTH + 1)
        members = _members(text)
        if "jsonrpc" not in members or members["jsonrpc"][0] != _RPC_VERSION:
            raise _Malformed("not JSON-RPC 2.0")
        if "method" not in members:
            return _response(text, members)
        if not members.keys() <= _RPC_KEYS:
            raise _Malformed("unknown top-level key")
        if not isinstance(method := members["method"][0], str):
            raise _Malformed("method is not a string")
        id_json = _id_json(text, members)
        params = None
        if "params" in members:
            _, start, end = members["params"]
            byte_start = len(text[:start].encode())
            params = Span(byte_start, byte_start + len(text[start:end].encode()))
    except ValueError:  # JSONDecodeError, UnicodeError and _Malformed are ValueErrors
        return CallRejected(RejectReason.MALFORMED)
    return RpcRequest(method, id_json, params)


def _response(text: str, members: Mapping[str, tuple[object, int, int]]) -> RpcResponse:
    """A JSON-RPC response object, from its members (no `method` among them); raises _Malformed."""
    if not members.keys() <= _RESPONSE_KEYS or ("result" in members) == ("error" in members):
        raise _Malformed("no method, and not one response")
    if "error" in members and members.get("id", (None,))[0] is None:
        return RpcResponse(b"")  # an error answering a request whose id could not be read
    if "id" not in members:
        raise _Malformed("a result without an id")
    return RpcResponse(_id_json(text, members))


def _id_json(text: str, members: Mapping[str, tuple[object, int, int]]) -> bytes:
    """The exact bytes of `id` (a string or a number); b"" when absent; raises _Malformed for any other value."""
    if "id" not in members:
        return b""
    value, start, end = members["id"]
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        raise _Malformed("id is not a string or a number")
    return text[start:end].encode()


def shown_digest(identity: CallIdentity, words: AgentWords | None, requirement: RequirementName) -> Digest:
    """SHA-256 of what an approver is shown: the identity's four fields, the words (a presence byte, then each
    optional field as a presence byte and its length-prefixed UTF-8) and the requirement name, every field as an
    8-byte big-endian length and its bytes. The one home of the digest an answer binds to."""
    digest = hashlib.sha256()
    _put_identity(digest.update, identity)
    if words is None:
        digest.update(_ABSENT)
    else:
        digest.update(_PRESENT)
        for text in (words.reason, words.work_ref):
            if text is None:
                digest.update(_ABSENT)
            else:
                digest.update(_PRESENT)
                put_length_prefixed(digest.update, text.encode())
    put_length_prefixed(digest.update, requirement.encode())
    return Digest(digest.digest())
