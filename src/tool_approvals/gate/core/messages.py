"""Which MCP messages the gate checks: the one rule every gateway adapter applies, whatever the gateway.

A `tools/call` is checked (`CheckCore.check`, which passes it at once on the wait route). Every other well-formed
JSON-RPC message passes unchecked, on every route: any other request method (`tasks/*` included), a notification,
and a client's response to a server's request. A body that is not one well-formed JSON-RPC message is refused.

`tasks/*` needs no check of its own: every checked `tools/call` that asks to run as a task is refused, and one
that declares the Tasks extension reaches its server with the declaration cut out, or is refused where the gateway
cannot cut it (`kernel.calls.parse_call`, `CheckCore.check`). So no server sees a per-request declaration behind a
call the gate let through, and under SEP-2663 it answers that call plainly: no task follows it. A Wait Task is read
only by the principal that opened it, at the wait server. So on the wait route every message, passed on or
checked, carries the attested principal (`CheckCore.unchecked`, `Pass.attested`). How each gateway meets the rule:
agentgateway sends its hook `tools/call` alone and forwards every other method itself, its wait target writing the
principal header on each; the Envoy adapter hands each body to `classify_message`; a Check API caller asks about the
`tools/call` it would forward, forwards the rest itself, and sets the principal header on all of the wait route's.

Method names are an open, exact namespace. Only `tools/call` exactly is checked; every other method passes on
unchecked, `TOOLS/CALL` and `tools / call` included: signals carry precise keys, and a reader that folds method
names breaks JSON-RPC's own rule (agentgateway never shows the gate another method anyway).
"""

from dataclasses import dataclass
from typing import Final

from tool_approvals.kernel.calls import TOOLS_CALL, CallRejected, RejectReason, RpcResponse, read_rpc_message
from tool_approvals.kernel.requests import Rejected

NOTIFICATIONS_PREFIX: Final = "notifications/"  # the MCP notifications, which carry no id


@dataclass(frozen=True, slots=True)
class ToCheck:
    """A tools/call: the checker decides on the params span's exact bytes."""

    params: bytes  # b"" when the call has no params (the core rejects it)
    id_json: bytes  # the exact bytes of the request's id; b"" for a notification


@dataclass(frozen=True, slots=True)
class PassOn:
    """Forwarded without a check."""


@dataclass(frozen=True, slots=True)
class Refuse:
    """Refused without a check: not one well-formed JSON-RPC message, or a message the rule refuses."""

    verdict: Rejected
    id_json: bytes  # the exact bytes of the request's id; b"" when none could be read or it is a notification
    notification: bool  # a message with a method and no id, answered as one (no id); False when none was read


type MessageVerdict = ToCheck | PassOn | Refuse


def classify_message(body: bytes) -> MessageVerdict:
    """What the gate does with one JSON-RPC message body. A body that is not one JSON-RPC request or response (a
    batch, duplicate keys, trailing data, no method and no result or error: `read_rpc_message`) is Refuse(MALFORMED)
    with no id, not as a notification; a notifications/* method carrying an id (an MCP notification has none, and
    MCP names no request so) is Refuse(MALFORMED) answering that id. A method that is exactly tools/call is
    ToCheck, with or without an id. Anything else passes on: a client's response, a notification, and a request of
    any other method, however closely its name resembles tools/call."""
    rpc = read_rpc_message(body)
    if isinstance(rpc, CallRejected):
        return Refuse(Rejected(rpc.reason), b"", notification=False)  # no message read: not a notification
    if isinstance(rpc, RpcResponse):
        return PassOn()
    if rpc.method == TOOLS_CALL:
        params = b"" if rpc.params is None else body[rpc.params.start : rpc.params.end]
        return ToCheck(params, rpc.id_json)
    if rpc.method.startswith(NOTIFICATIONS_PREFIX) and rpc.id_json:
        return Refuse(Rejected(RejectReason.MALFORMED), rpc.id_json, notification=False)
    return PassOn()
