"""Which exact call an approval is about, read from a tool call's raw `tools/call` params.

`parse_call` is the one parser of params. The identity is the principal, the server, the tool name, the exact bytes of
the top-level `arguments` value, and the other params: every other top-level member but `_meta`, as one JSON object of
their exact bytes in the order sent. Nothing is re-encoded. `_meta` is left out (it carries a fresh progress token on
every repeat).

No member is refused for being unknown: a later protocol revision's field passes, and because it is part of the
identity, the approver is shown it and a change to it is another call that needs its own yes.

Keys are compared exactly, after JSON unescaping. Signals need precise keys: a differently spelled key is a different
key, to the gate as to every reader that follows JSON's and MCP's own rules for names. One spelling is refused: a
top-level member that is `name`, `arguments` or `_meta` in another letter case (`_miscased`), because a server that
ignores letter case in field names could run it in place of the one the gate judged. Keys inside a member are never
judged by their letter case.

A NUL or a lone surrogate anywhere in the params, in a key or a string at any depth, is refused: Postgres text cannot
store a NUL, a lone surrogate has no UTF-8 bytes, and a reader that ends a string at its NUL or drops a lone surrogate
would read a key the gate never saw.

Duplicate keys, at any depth and however escaped, are refused: two JSON readers could see two different calls.
Nesting deeper than MAX_JSON_DEPTH and a number too large for a float are refused too (`kernel.json_text`).
"""

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from tool_approvals.kernel.json_text import MAX_JSON_DEPTH, Item, Malformed, check_depth, members_of
from tool_approvals.kernel.names import Digest, Fingerprint, Principal, RequirementName, ServerName, ToolName
from tool_approvals.kernel.words import AgentWords

TOOLS_CALL: Final = "tools/call"  # the JSON-RPC method of an MCP tool call
MAX_PARAMS_BYTES: Final = 16_384
CLIENT_CAPABILITIES_META_KEY: Final = "io.modelcontextprotocol/clientCapabilities"
TASKS_EXTENSION: Final = "io.modelcontextprotocol/tasks"  # the extension id that declares MCP Tasks

_NUL: Final = "\x00"
_NAME_KEY: Final = "name"
_ARGUMENTS_KEY: Final = "arguments"
_META_KEY: Final = "_meta"
_NAMED_KEYS: Final = frozenset({_NAME_KEY, _ARGUMENTS_KEY, _META_KEY})  # every other top-level member: other params
_RPC_KEYS: Final = frozenset({"jsonrpc", "id", "method", "params"})  # a JSON-RPC 2.0 request object's members
_RESPONSE_KEYS: Final = frozenset({"jsonrpc", "id", "result", "error"})  # a JSON-RPC 2.0 response object's members
_RPC_VERSION: Final = "2.0"
_ABSENT: Final = b"\x00"  # the presence byte of an optional digest field
_PRESENT: Final = b"\x01"


class RejectReason(StrEnum):
    MALFORMED = "malformed"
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
    # The other top-level members (neither `name`, `arguments` nor `_meta`) as one JSON object: `{`, each member's
    # exact bytes (its key's opening quote to its value's end) in the order sent, joined by `,`, `}`; b"" when none.
    other_params_json: bytes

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
    """The identity's five fields, always all five, so no two identities collide."""
    for field in (identity.principal.encode(), identity.server.encode(), identity.tool.encode()):
        put_length_prefixed(update, field)
    put_length_prefixed(update, identity.arguments_json)
    put_length_prefixed(update, identity.other_params_json)


@dataclass(frozen=True, slots=True)
class ParsedCall:
    identity: CallIdentity
    arguments: Mapping[str, object]  # the parsed `arguments` object, read-only; empty when absent
    other_params: Mapping[str, object]  # the parsed other top-level members, read-only; empty when none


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


def declares_tasks(meta: object) -> bool:
    """Whether a request's parsed `_meta` declares the MCP Tasks extension, by exact keys: the wait server's
    reader (to offer a task). Anything but an object declares nothing. The gate does not read it."""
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
        raise Malformed("not a string, or a NUL in it")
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


def _miscased(key: str) -> bool:
    """Whether a reader that ignores letter case takes `key` for `name`, `arguments` or `_meta`, though it is none.

    For these three names `casefold` is the relation of Go's encoding/json (`foldName`, Unicode simple folding): ASCII
    letters in either case, and U+017F (long s) for `s`. The relation's one other non-ASCII letter for an ASCII one,
    U+212A (Kelvin sign) for `k`, is in none of them, nor is a pair `casefold` alone expands a character to (`ss`)."""
    return key not in _NAMED_KEYS and key.casefold() in _NAMED_KEYS


def parse_call(principal: Principal, server: ServerName, params: bytes) -> ParsedCall | CallRejected:
    """The call, or why it will not be considered.

    The params must be at most MAX_PARAMS_BYTES of UTF-8 JSON: an object with a non-empty string `name`, an object
    `arguments` if any, an object `_meta` if any, and any other members, of any JSON type, whose keys are none of those
    three in another letter case (`_miscased`); nesting at most MAX_JSON_DEPTH deep, with no duplicate key, no number
    that overflows a float, and no NUL or lone surrogate in any key or string. The principal and the server are
    non-empty, without either. Keys are otherwise compared exactly.
    """
    if len(params) > MAX_PARAMS_BYTES:
        return CallRejected(RejectReason.TOO_LARGE)
    try:
        if not principal or not server:
            raise Malformed("empty principal or server")
        _check_name(principal)
        _check_name(server)  # the gateway's strings: a lone surrogate in them could not be fingerprinted either
        text = params.decode("utf-8")  # strict: a lossless round trip, so a span re-encodes to its bytes
        check_depth(text)
        members = members_of(text)
        _check_strings({key: item.value for key, item in members.items()})
        if any(_miscased(key) for key in members):
            raise Malformed("name, arguments or _meta in another letter case")
        if _NAME_KEY not in members:
            raise Malformed("no name")
        tool = ToolName(_check_name(members[_NAME_KEY].value))
        if not tool:
            raise Malformed("empty tool name")
        arguments: dict[str, object] = {}
        arguments_json = b""
        if (sent := members.get(_ARGUMENTS_KEY)) is not None:
            if not isinstance(sent.value, dict):
                raise Malformed("arguments is not an object")
            arguments = sent.value
            arguments_json = text[sent.value_start : sent.end].encode()
        if (meta := members.get(_META_KEY)) is not None and not isinstance(meta.value, dict):
            raise Malformed("_meta is not an object")
    except ValueError:  # JSONDecodeError, UnicodeError and Malformed are ValueErrors
        return CallRejected(RejectReason.MALFORMED)
    others = {key: item for key, item in members.items() if key not in _NAMED_KEYS}
    other_params_json = b""
    if others:
        other_params_json = f"{{{','.join(text[item.start : item.end] for item in others.values())}}}".encode()
    return ParsedCall(
        CallIdentity(principal, server, tool, arguments_json, other_params_json),
        MappingProxyType(arguments),
        MappingProxyType({key: item.value for key, item in others.items()}),
    )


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
        check_depth(text, MAX_JSON_DEPTH + 1)
        members = members_of(text)
        if "jsonrpc" not in members or members["jsonrpc"].value != _RPC_VERSION:
            raise Malformed("not JSON-RPC 2.0")
        if "method" not in members:
            return _response(text, members)
        if not members.keys() <= _RPC_KEYS:
            raise Malformed("unknown top-level key")
        if not isinstance(method := members["method"].value, str):
            raise Malformed("method is not a string")
        id_json = _id_json(text, members)
        params = None
        if "params" in members:
            sent = members["params"]
            byte_start = len(text[: sent.value_start].encode())
            params = Span(byte_start, byte_start + len(text[sent.value_start : sent.end].encode()))
    except ValueError:  # JSONDecodeError, UnicodeError and Malformed are ValueErrors
        return CallRejected(RejectReason.MALFORMED)
    return RpcRequest(method, id_json, params)


def _response(text: str, members: Mapping[str, Item]) -> RpcResponse:
    """A JSON-RPC response object, from its members (no `method` among them); raises Malformed."""
    if not members.keys() <= _RESPONSE_KEYS or ("result" in members) == ("error" in members):
        raise Malformed("no method, and not one response")
    if "error" in members and ("id" not in members or members["id"].value is None):
        return RpcResponse(b"")  # an error answering a request whose id could not be read
    if "id" not in members:
        raise Malformed("a result without an id")
    return RpcResponse(_id_json(text, members))


def _id_json(text: str, members: Mapping[str, Item]) -> bytes:
    """The exact bytes of `id` (a string or a number); b"" when absent; raises Malformed for any other value."""
    if "id" not in members:
        return b""
    sent = members["id"]
    if isinstance(sent.value, bool) or not isinstance(sent.value, str | int | float):
        raise Malformed("id is not a string or a number")
    return text[sent.value_start : sent.end].encode()


def shown_digest(identity: CallIdentity, words: AgentWords | None, requirement: RequirementName) -> Digest:
    """SHA-256 of what an approver is shown: the identity's five fields, the words (a presence byte, then each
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
