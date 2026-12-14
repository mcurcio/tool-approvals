"""The one conformance case list, run against every adapter: agentgateway (ext_mcp), Envoy (ext_authz) and a plain
Check API caller over JSON and gRPC (`CheckApiGateway`). Each `case_N_*` takes the stack and one gateway.

A case a gateway cannot express says so in its docstring, one line per gateway kind, as
"Not through <kind>: <reason>"; `not_expressible` reads those lines, and each adapter's test module skips that case
by name with that reason. Kinds are "agentgateway", "envoy" and "check-api".

Bytes are compared only after the gateway: the Approval's stored `arguments_json` against what the echo tool
received, never against what the agent sent, since agentgateway re-encodes params before any processor sees them
(`1.50` arrives as `1.5`). Each case runs as its own principals, so no case sees another's Approvals.
"""

import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from tests.conformance.gateways import CallOutcome, CheckApiGateway, GatewayUnderTest, params_json
from tests.e2e import agentgateway, envoy
from tests.e2e.clients import HttpMcpGateway
from tests.e2e.hook_recorder import HookCall
from tests.e2e.modern import ModernMcp, modern_client, result_text
from tests.e2e.stack import (
    EXT_AUTHZ_TIMEOUT,
    FILTERED_EXTENSION,
    GATED_TOOL,
    PRINCIPAL_HEADER,
    TOOL_SERVERS,
    WAIT_SERVER,
    HookProbe,
    Stack,
)
from tests.e2e.verdicts import is_filtered, is_rejected, rejected_words, ticket_of
from tool_approvals.contract.calls.v1 import calls_pb2
from tool_approvals.contract.check.v1 import check_pb2
from tool_approvals.gate.mappings.errors import PERMISSION_DENIED_CODE
from tool_approvals.gate.mappings.ext_mcp import MISCONFIGURED
from tool_approvals.kernel.calls import (
    CLIENT_CAPABILITIES_META_KEY,
    MAX_PARAMS_BYTES,
    TASKS_EXTENSION,
    ParsedCall,
    RejectReason,
    declares_tasks,
    parse_call,
)
from tool_approvals.kernel.capabilities import CutNames
from tool_approvals.kernel.names import Principal, ServerName
from tool_approvals.kernel.requests import TicketError
from tool_approvals.wait.core.wording import refusal

GATED_SERVER, OTHER_SERVER = TOOL_SERVERS  # GATED_TOOL needs approval on `files`; nothing on `notes` does
APPROVING_ACR: Final = "2"  # the requirement's minimum level (passkey)
RECORDED: Final = 303  # the desk's answer, recorded (Post/Redirect/Get)
# Odd whitespace, escapes, an escaped solidus, non-ASCII and a zero-width space, a number with a trailing zero.
ODD_ARGUMENTS: Final = (
    b'{ "path" :"a\\u00e9\\/b\\"c",\t"n": 1.50,\n "s": "\xc3\xa9\xe2\x80\x8b", "deep": {"k" : [1, 2.0e1, null]} }'
)
TASKS_META: Final[dict[str, object]] = {CLIENT_CAPABILITIES_META_KEY: {"extensions": {TASKS_EXTENSION: {}}}}
# Past both hooks' timeouts: agentgateway's fixed 10 s for a processor, and Envoy's raised ext_authz timeout.
SLOWER_THAN_THE_HOOKS: Final = EXT_AUTHZ_TIMEOUT + timedelta(seconds=2)
AGENT_COOKIE: Final = {"cookie": "agent-session=not-the-gates"}
FORWARDED: Final = ("x-agent-note", "seen")  # a header of the agent's that each hook is sent (case 13's control)
METHOD_NOT_FOUND: Final = -32601  # the echo tool's answer to a method it does not serve
INVALID_PARAMS: Final = -32602  # the wait server's answer to a tasks/get for a task that is not the caller's
HTTP_BAD_REQUEST: Final = 400  # the HTTP status the wait server answers that JSON-RPC error with
_NOT_THROUGH: Final = re.compile(r"^\s*Not through ([a-z-]+): (.+)$")

type Case = Callable[[Stack, GatewayUnderTest], Awaitable[object]]


def kind(gateway: GatewayUnderTest) -> str:
    """The gateway's kind as the docstrings name it: both Check API bindings are "check-api"."""
    return "check-api" if isinstance(gateway, CheckApiGateway) else gateway.name


def not_expressible(case: Callable[..., object], gateway_kind: str) -> str | None:
    """Why `case` cannot run through `gateway_kind`, from its docstring (the line naming the kind and the lines
    that continue it); None when it can."""
    reason: list[str] | None = None
    for line in (case.__doc__ or "").splitlines():
        found = _NOT_THROUGH.match(line)
        if reason is not None and (found is not None or not line.strip()):
            break
        if reason is not None:
            reason.append(line.strip())
        elif found is not None and found.group(1) == gateway_kind:
            reason = [found.group(2)]
    return None if reason is None else " ".join(reason)


def hook_of(st: Stack, gateway: GatewayUnderTest) -> HookProbe:
    """What the gateway sent the gate's hook, as the gate received it."""
    return {"agentgateway": st.ext_mcp_hook, "envoy": st.ext_authz_hook}[gateway.name]


def _checks(hook: HookProbe) -> list[HookCall]:
    return [call for call in hook.received() if call.is_check]


async def _approved_repeat(st: Stack, gateway: GatewayUnderTest, principal: str, arguments: bytes) -> str:
    """A gated call refused with a ticket, approved at the desk, then repeated: the ticket. Asserts the repeat ran
    exactly once."""
    ticket = ticket_of(await gateway.call(principal, GATED_SERVER, GATED_TOOL, arguments))
    assert await st.desk.answer(ticket, "approve", acr=APPROVING_ACR) == RECORDED
    before = len(st.echo.received())
    repeat = await gateway.call(principal, GATED_SERVER, GATED_TOOL, arguments)
    assert repeat.ran, repeat
    assert repeat.code is None, repeat
    assert len(st.echo.received()) == before + 1
    return ticket


async def case_1_ungated_call_runs_without_asking_approvals(st: Stack, gateway: GatewayUnderTest) -> None:
    principal = f"{gateway.name}-1"
    outcome = await gateway.call(principal, OTHER_SERVER, "echo", b'{"x":1}')
    assert outcome.ran, outcome
    assert outcome.code is None, outcome
    assert outcome.text.startswith(f"{OTHER_SERVER}/echo received"), outcome
    assert await st.store.tickets(principal) == []


async def case_2_refused_approved_repeat_runs_once_third_asks_again(st: Stack, gateway: GatewayUnderTest) -> str:
    principal = f"{gateway.name}-2"
    ticket = await _approved_repeat(st, gateway, principal, b'{"path":"/tmp/a"}')
    stored = await st.store.approval(ticket)
    assert stored is not None
    assert stored.state == "used", stored
    before = len(st.echo.received())
    third = await gateway.call(principal, GATED_SERVER, GATED_TOOL, b'{"path":"/tmp/a"}')
    assert ticket_of(third) != ticket
    assert len(st.echo.received()) == before
    assert len(await st.store.tickets(principal)) == 2
    return ticket


async def case_3_the_tool_receives_the_approved_bytes(st: Stack, gateway: GatewayUnderTest) -> None:
    """The gate is the last processor that can rewrite the call: the tool receives exactly the bytes approved."""
    ticket = await _approved_repeat(st, gateway, f"{gateway.name}-3", ODD_ARGUMENTS)
    stored = await st.store.approval(ticket)
    assert stored is not None
    received = st.echo.received()[-1]
    assert (received.server, received.tool) == (GATED_SERVER, GATED_TOOL)
    assert received.arguments_json == stored.arguments_json, (received.arguments_json, stored.arguments_json)
    assert json.loads(stored.arguments_json) == json.loads(ODD_ARGUMENTS)


async def case_4_the_approvals_server_is_the_routes(st: Stack, gateway: GatewayUnderTest) -> None:
    principal = f"{gateway.name}-4"
    ticket = ticket_of(await gateway.call(principal, GATED_SERVER, GATED_TOOL, b"{}"))
    stored = await st.store.approval(ticket)
    assert stored is not None
    assert (stored.principal, stored.server, stored.tool) == (principal, GATED_SERVER, GATED_TOOL)
    # The same tool on another route is that route's call: the policy does not gate it there.
    elsewhere = await gateway.call(principal, OTHER_SERVER, GATED_TOOL, b"{}")
    assert elsewhere.ran, elsewhere
    assert st.echo.received()[-1].server == OTHER_SERVER
    assert await st.store.tickets(principal) == [ticket]


async def case_5_principal_header_reaches_no_tool_and_wait_sees_the_attested(
    st: Stack, gateway: GatewayUnderTest, owned_ticket: str | None
) -> None:
    """A principal header a client sends reaches no tool, ungated or approved. With `owned_ticket` (a gateway
    that routes the wait server), the wait server sees the attested principal, never the client's copy: the gate
    passes the wait route without policy and sets the header, whichever adapter carried the call.

    Not through check-api: a Check API request carries no headers, so the gate has none to replace; what a caller
    forwards to its tools is the caller's own code."""
    principal = f"{gateway.name}-5"
    outcome = await gateway.call(principal, OTHER_SERVER, "echo", b"{}", headers={PRINCIPAL_HEADER: "someone-else"})
    assert outcome.ran, outcome
    assert PRINCIPAL_HEADER not in st.echo.received()[-1].headers
    if owned_ticket is None:
        return
    owner = f"{gateway.name}-2"  # case 2's principal, whose approval is used
    wait = ("approval_wait", json.dumps({"ticket": owned_ticket}).encode())
    claimed = await gateway.call(principal, WAIT_SERVER, *wait, headers={PRINCIPAL_HEADER: owner})
    assert claimed.text == refusal(TicketError.UNKNOWN_TICKET), claimed  # another's ticket reads as unknown
    own = await gateway.call(owner, WAIT_SERVER, *wait, headers={PRINCIPAL_HEADER: principal})
    assert own.structured == {"state": "used"}, own


async def case_6_a_tasks_declaration_reaches_the_tool(st: Stack, gateway: GatewayUnderTest) -> None:
    """The gate does not act on Tasks: a declaring call is an ordinary gated call, and once approved the tool receives
    the declaration. Through agentgateway a Wait Task still opens and is read."""
    principal = f"{gateway.name}-6"
    before = len(st.echo.received())
    if gateway.name != "agentgateway":
        ticket = ticket_of(await gateway.call(principal, GATED_SERVER, GATED_TOOL, b"{}", meta=TASKS_META))
        assert await st.desk.answer(ticket, "approve", acr=APPROVING_ACR) == RECORDED
        repeat = await gateway.call(principal, GATED_SERVER, GATED_TOOL, b"{}", meta=TASKS_META)
        assert repeat.ran, repeat
        assert len(st.echo.received()) == before + 1
        assert _received_meta(st) == TASKS_META
        return
    # On the 2026-07-28 protocol a request declares its capabilities, and the declaration reaches the gate.
    modern = modern_client(gateway, st.agents, principal, tasks=True)
    tool = agentgateway.tool_name(GATED_SERVER, GATED_TOOL)
    arguments: dict[str, object] = {"n": 6}
    pending = await modern.call_tool(tool, arguments)
    ticket = ticket_of(CallOutcome(ran=False, code=None, text=result_text(pending), structured=None))
    assert isinstance(gateway, HttpMcpGateway), gateway
    waiting = modern_client(gateway, st.agents, principal, tasks=True, server=WAIT_SERVER)
    task = await waiting.call_tool(gateway.tool_of(WAIT_SERVER, "approval_wait"), {"ticket": ticket})
    assert (task["resultType"], task["status"]) == ("task", "working"), task
    assert (await waiting.get_task(task["taskId"]))["status"] == "working"
    assert await st.desk.answer(ticket, "approve", acr=APPROVING_ACR) == RECORDED
    ran = await modern.call_tool(tool, arguments)
    assert result_text(ran).startswith(f"{GATED_SERVER}/{GATED_TOOL} received"), ran
    assert len(st.echo.received()) == before + 1
    assert declares_tasks(_received_meta(st)), st.echo.received()[-1]
    assert await st.store.tickets(principal) == [ticket]
    # On the handshake-era protocols agentgateway rewrites `_meta`'s client capabilities to {} (and drops a
    # 2025-11-25 `task` member) before any processor, so the gate sees no declaration.
    handshake_era = f"{principal}-handshake-era"
    ticket_of(await gateway.call(handshake_era, GATED_SERVER, GATED_TOOL, b"{}", meta=TASKS_META))
    sent = st.ext_mcp_hook.received()[-1].request
    assert sent is not None
    assert not declares_tasks(json.loads(sent.mcp_request).get("_meta")), sent


async def case_16_a_filtered_capability_is_cut_or_refused(st: Stack, gateway: GatewayUnderTest) -> None:
    """The operator's capability filter denies FILTERED_EXTENSION, and the one core rule is the same for every
    gateway: cut where it can forward edited params, refuse where it cannot. agentgateway can (`mutated`): the call
    goes on, the name never reaches the tool and the rest of `_meta` does. Envoy's ext_authz cannot, nor can a Check
    API caller that does not set `replaces_params`: the call is refused before any Approval. One that sets it gets the
    edited params."""
    principal = f"{gateway.name}-16"
    before = len(st.echo.received())
    meta: dict[str, object] = {
        CLIENT_CAPABILITIES_META_KEY: {"extensions": {FILTERED_EXTENSION: {}, TASKS_EXTENSION: {}}}
    }
    if gateway.name != "agentgateway":
        for server, tool in ((GATED_SERVER, GATED_TOOL), (OTHER_SERVER, "echo")):
            outcome = await gateway.call(principal, server, tool, b"{}", meta=meta)
            assert is_filtered(outcome, CutNames((), (FILTERED_EXTENSION,))), outcome
        assert await st.store.tickets(principal) == []
        assert len(st.echo.received()) == before
        if isinstance(gateway, CheckApiGateway):
            params = params_json("echo", b'{"n": 1.50}', meta, None)
            refused = await gateway.check(principal, OTHER_SERVER, params)
            assert refused is not None
            assert refused.rejected.reason == calls_pb2.Rejected.REASON_CAPABILITY_FILTERED, refused
            edited = await gateway.check(principal, OTHER_SERVER, params, replaces_params=True)
            assert edited is not None
            assert edited.pass_with_params.forward_params == params_json("echo", b'{"n": 1.50}', TASKS_META, None)
        return
    modern = modern_client(gateway, st.agents, principal, tasks=True, extensions=(FILTERED_EXTENSION,))
    ungated = await modern.call_tool(agentgateway.tool_name(OTHER_SERVER, "echo"), {"n": 16})
    assert result_text(ungated).startswith(f"{OTHER_SERVER}/echo received"), ungated
    _cut_on_the_way(st)
    tool = agentgateway.tool_name(GATED_SERVER, GATED_TOOL)
    pending = await modern.call_tool(tool, {"n": 16})
    ticket = ticket_of(CallOutcome(ran=False, code=None, text=result_text(pending), structured=None))
    assert await st.desk.answer(ticket, "approve", acr=APPROVING_ACR) == RECORDED
    ran = await modern.call_tool(tool, {"n": 16})
    assert result_text(ran).startswith(f"{GATED_SERVER}/{GATED_TOOL} received"), ran
    _cut_on_the_way(st)
    assert len(st.echo.received()) == before + 2


def _cut_on_the_way(st: Stack) -> None:
    """The last call reached the gate declaring both extensions, and the tool declaring Tasks alone, with the rest of
    its `_meta` as the gate received it."""
    sent = st.ext_mcp_hook.received()[-1].request
    assert sent is not None
    at_the_gate = json.loads(sent.mcp_request)["_meta"]
    assert set(at_the_gate[CLIENT_CAPABILITIES_META_KEY]["extensions"]) == {FILTERED_EXTENSION, TASKS_EXTENSION}, sent
    del at_the_gate[CLIENT_CAPABILITIES_META_KEY]["extensions"][FILTERED_EXTENSION]
    assert _received_meta(st) == at_the_gate


async def case_17_other_params_are_approved_and_reach_the_tool(st: Stack, gateway: GatewayUnderTest) -> None:
    """Top-level params besides `name`, `arguments` and `_meta` pass, inside the approval: the Approval holds the bytes
    the tool receives, and the call with another value asks again. The 2026-07-28 fields, since agentgateway drops a
    2025-11-25 `task` before any processor."""
    principal = f"{gateway.name}-17"
    other: dict[str, object] = {"inputResponses": {"k": {"action": "accept"}}, "requestState": "opaque-1"}

    async def call(params: Mapping[str, object]) -> CallOutcome:
        if gateway.name != "agentgateway":
            return await gateway.call(principal, GATED_SERVER, GATED_TOOL, b'{"n":17}', other=params)
        before = len(st.echo.received())
        modern = modern_client(gateway, st.agents, principal, tasks=False)
        result = await modern.call_tool(agentgateway.tool_name(GATED_SERVER, GATED_TOOL), {"n": 17}, other=params)
        return CallOutcome(len(st.echo.received()) > before, None, result_text(result), None)

    ticket = ticket_of(await call(other))
    stored = await st.store.approval(ticket)
    assert stored is not None
    assert json.loads(stored.other_params_json) == other, stored
    assert await st.desk.answer(ticket, "approve", acr=APPROVING_ACR) == RECORDED
    changed = ticket_of(await call({**other, "requestState": "opaque-2"}))
    assert changed != ticket
    ran = await call(other)
    assert ran.ran, ran
    received = parse_call(Principal(principal), ServerName(GATED_SERVER), st.echo.received()[-1].params)
    assert isinstance(received, ParsedCall), received
    assert received.identity.other_params_json == stored.other_params_json


def _received_meta(st: Stack) -> object:
    """`_meta` of the last call the tool received."""
    return json.loads(st.echo.received()[-1].params).get("_meta")


async def case_7_the_hook_runs_over_tls_with_the_bearer(st: Stack, gateway: GatewayUnderTest) -> None:
    """The recorders serve TLS only, so every recorded hook call came over TLS; each carried exactly one bearer,
    which the gate accepted (it answered with a ticket, and it refuses a call without a registry bearer granted
    check). A Check API caller speaks TLS by construction (https, a secure gRPC channel): it is answered with its
    bearer and refused without it."""
    principal = f"{gateway.name}-7"
    if isinstance(gateway, CheckApiGateway):
        params = b'{"name":"echo","arguments":{}}'
        answered = await gateway.check(principal, OTHER_SERVER, params)
        assert answered is not None, answered
        assert answered.WhichOneof("verdict") == "pass", answered
        assert await gateway.check(principal, OTHER_SERVER, params, with_bearer=False) is None
        return
    ticket_of(await gateway.call(principal, GATED_SERVER, GATED_TOOL, b"{}"))  # the gate asked for a person's yes
    calls = _checks(hook_of(st, gateway))
    assert calls
    for call in calls:
        assert len(call.authorization) == 1, call.authorization
        assert call.authorization[0].startswith("Bearer "), call.authorization


async def case_8_gate_stopped_refuses(st: Stack, gateway: GatewayUnderTest) -> None:
    """The gate is stopped: the gated call is refused and never runs; once the gate is back, calls run again.

    Not through check-api: a Check API caller that cannot reach the gate fails closed in its own code, not in any
    adapter of the gate's."""
    await st.gate.stop()
    try:
        _refused(st, await _send(st, gateway, "stopped", GATED_SERVER, GATED_TOOL))
    finally:
        await st.gate.start()
    after = await _send(st, gateway, "after-stop", OTHER_SERVER, "echo")
    assert _ran(st, after), after


async def case_9_gate_slower_than_the_hook_timeout_refuses(st: Stack, gateway: GatewayUnderTest) -> None:
    """The gate answers, but only after the gateway's hook timeout: the gated call is refused and never runs.

    Not through check-api: the Check API has no hook timeout of the gateway's; a caller's own deadline is its
    code, and the gate's inbound deadline is tested in tests/gate."""
    await st.gate.slow(SLOWER_THAN_THE_HOOKS)
    try:
        _refused(st, await _send(st, gateway, "slow", GATED_SERVER, GATED_TOOL))
    finally:
        await st.gate.slow(None)


async def case_10_no_principal_is_refused(st: Stack, gateway: GatewayUnderTest) -> None:
    """The gateway attests no principal: the gate refuses before any policy, the ungated call too."""
    for server, tool in ((GATED_SERVER, GATED_TOOL), (OTHER_SERVER, "echo")):
        sent = await _send(st, gateway, "anonymous", server, tool, attested=False)
        _refused(st, sent)
        if gateway.name == "agentgateway":
            assert sent.outcome.text == MISCONFIGURED, sent
        elif gateway.name == "envoy":
            assert sent.outcome.structured == {"verdict": "unavailable"}, sent
        else:  # the Check API: an empty principal is no call at all
            assert is_rejected(sent.outcome, RejectReason.MALFORMED), sent


async def case_11_envoy_checks_tools_call_alone(st: Stack, gateway: GatewayUnderTest) -> None:
    """Every row of the ext_authz classification table Envoy can carry, through Envoy (tests/gate/test_ext_authz.py
    has each row through the gate alone). A body Envoy would cut it refuses itself (413), so the gate's TOO_LARGE row
    is the gate's alone; the wait route's tools/call is case 5's. The gate's one message rule (gate.core.messages):
    every method but tools/call passes to the tool unchecked, tasks/* and methods the tool does not serve included,
    as behind every gateway; a notification and a client's response reach it and are answered 202 with no body,
    never with an id of the gate's; a notifications/* message carrying an id is refused as a request. On the wait
    route a Wait Task opens and its tasks/get reaches the wait server.

    Not through agentgateway: it hands the gate tools/call only, already parsed; nothing else reaches the hook.
    Not through check-api: a Check API caller asks about tools/call params only; it classifies its own traffic."""
    principal = f"{gateway.name}-11"
    before = len(st.echo.received())

    def request(method: str, params: object, request_id: object = 9) -> bytes:
        return json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}).encode()

    def notification(method: str, params: object) -> bytes:
        return json.dumps({"jsonrpc": "2.0", "method": method, "params": params}).encode()

    call = request("tools/call", {"name": "echo", "arguments": {}})
    malformed = RejectReason.MALFORMED
    denied: dict[str, tuple[str, bytes | None, RejectReason, object]] = {
        "GET": ("GET", None, malformed, None),
        "DELETE": ("DELETE", None, malformed, None),
        "batch": ("POST", b"[" + call + b"]", malformed, None),
        "duplicate keys": ("POST", b'{"jsonrpc":"2.0","id":9,"method":"tools/call","method":"ping"}', malformed, None),
        "trailing data": ("POST", call + b" {}", malformed, None),
        "no method": ("POST", b'{"jsonrpc":"2.0","id":9,"params":{}}', malformed, None),
        "a notification with an id": ("POST", request("notifications/initialized", {}), malformed, 9),
    }
    for what, (method, body, reason, request_id) in denied.items():
        raw = await gateway.raw(principal, method, body)  # type: ignore[arg-type]
        answer = json.loads(raw.body)
        assert raw.status == 200, (what, raw)
        assert answer["id"] == request_id, (what, raw)
        error = answer["error"]
        assert error["code"] == PERMISSION_DENIED_CODE, (what, raw)
        assert error["data"] == {"verdict": "rejected"}, (what, raw)
        assert error["message"] == rejected_words(reason), (what, raw)
    padding = b" " * envoy.MAX_REQUEST_BYTES
    oversized = await gateway.raw(principal, "POST", call[:-1] + padding + b"}")
    assert oversized.status == 413, oversized  # Envoy's own: a body it would have to cut never reaches the gate
    for method in ("initialize", "tools/list", "ping"):  # forwarded to the tool unchecked, and answered by it
        passed = await gateway.raw(principal, "POST", request(method, {}))
        assert passed.status == 200, (method, passed)
        assert "error" not in json.loads(passed.body), (method, passed)
    listed = await gateway.raw(principal, "POST", request("prompts/list", {}))
    assert (listed.status, json.loads(listed.body)) == (200, {"jsonrpc": "2.0", "id": 9, "result": {"prompts": []}})
    # The echo tool answers a method it does not serve itself: the gate let it through.
    for unserved_request in (
        request("resources/read", {"uri": "file:///a"}),
        request("tasks/get", {"taskId": "t"}, "t-1"),
        request("sampling/createMessage", {}),
    ):
        unserved = await gateway.raw(principal, "POST", unserved_request)
        assert json.loads(unserved.body)["error"]["code"] == METHOD_NOT_FOUND, unserved
    for what, body in {
        "notifications/cancelled": notification("notifications/cancelled", {"requestId": 3, "reason": "stop"}),
        "an unknown notification": notification("unknown/thing", {}),
        "a tasks notification": notification("tasks/cancel", {"taskId": "t"}),
        "a client response": b'{"jsonrpc":"2.0","id":9,"result":{}}',
    }.items():
        accepted = await gateway.raw(principal, "POST", body)
        assert (accepted.status, accepted.body) == (202, b""), (what, accepted)  # the tool's, not the gate's
    assert len(st.echo.received()) == before
    ran = await gateway.raw(principal, "POST", call)  # a tools/call is checked, and this one passes
    assert ran.status == 200, ran
    assert len(st.echo.received()) == before + 1
    # A Wait Task on the wait route: the gate passes its tasks/get as any route's, and the wait server answers it.
    ticket = ticket_of(await gateway.call(principal, GATED_SERVER, GATED_TOOL, b"{}"))
    assert isinstance(gateway, HttpMcpGateway), gateway
    waiting = ModernMcp(gateway.url_of(WAIT_SERVER), st.agents.token(principal), tasks=True)
    task = await waiting.call_tool("approval_wait", {"ticket": ticket})
    assert (task["resultType"], task["status"]) == ("task", "working"), task
    read = await waiting.get_task(task["taskId"])
    assert read["status"] == "working", read


async def case_13_agent_credentials_never_reach_the_gate(st: Stack, gateway: GatewayUnderTest) -> None:
    """The agent's Authorization and Cookie headers never reach the gate's hook: agentgateway's
    `requestHeaders.disallowed`, Envoy's ext_authz `disallowed_headers`. Both gateways' JWT checks already strip
    `authorization`; the cookie is kept out only by the filter, so a filter that stopped working turns this red.
    Another header of the agent's is forwarded, so the recorder does read headers.

    Not through check-api: a Check API request carries no headers; what a caller sends is its own choice."""
    sent = await gateway.call(
        f"{gateway.name}-13", GATED_SERVER, GATED_TOOL, b"{}", headers={**AGENT_COOKIE, FORWARDED[0]: FORWARDED[1]}
    )
    ticket_of(sent)  # it reached the gate
    calls = _checks(hook_of(st, gateway))
    assert calls[-1].header(FORWARDED[0]) == [FORWARDED[1].encode()], calls[-1]
    hidden = agentgateway.HIDDEN_FROM_GUARDRAIL if gateway.name == "agentgateway" else envoy.HIDDEN_FROM_GUARDRAIL
    assert set(hidden) >= {"authorization", "cookie"}
    for call in calls:
        for header in hidden:
            assert call.header(header) == [], (header, call)


async def case_15_a_wait_task_is_read_only_by_the_agent_that_opened_it(st: Stack, gateway: GatewayUnderTest) -> None:
    """A Wait Task is bound to the agent that opened it. Another agent's tasks/get
    for it, even sending a principal header that names the opener, gets exactly the answer an id never issued gets
    (no oracle for whose a task is); the opener reads it. So the gateway attests the principal on every message of
    the wait route, not only the tools/call: Envoy through the gate's ext_authz (`CheckCore.unchecked`), agentgateway
    through the wait target's own request transformation, since its guardrail hook sees tools/call alone.

    Not through check-api: a Check API caller forwards tasks/get itself and sets the principal header in its own
    code; the gate never sees it."""
    owner, other = f"{gateway.name}-15", f"{gateway.name}-15-other"
    assert isinstance(gateway, HttpMcpGateway), gateway
    wait_tool = gateway.tool_of(WAIT_SERVER, "approval_wait")
    ticket = ticket_of(await gateway.call(owner, GATED_SERVER, GATED_TOOL, b'{"n":15}'))
    opener = modern_client(gateway, st.agents, owner, tasks=True, server=WAIT_SERVER)
    task = await opener.call_tool(wait_tool, {"ticket": ticket})
    assert (task["resultType"], task["status"]) == ("task", "working"), task
    task_id: str = task["taskId"]
    # agentgateway names a task `<target>+<id>`; the wait server's ids are base64url, which has no "+".
    routed, _, _ = task_id.rpartition("+")
    never_issued = f"{routed}+bm8tc3VjaC13YWl0LWlk" if routed else "bm8tc3VjaC13YWl0LWlk"
    forging = modern_client(
        gateway, st.agents, other, tasks=True, server=WAIT_SERVER, headers={PRINCIPAL_HEADER: owner}
    )
    # The whole answer an agent can read, HTTP status and JSON-RPC message, is the never-issued id's.
    theirs = await forging.task_answer(task_id)
    assert theirs == await forging.task_answer(never_issued), theirs
    status, message = theirs
    assert (status, message["error"]["code"]) == (HTTP_BAD_REQUEST, INVALID_PARAMS), theirs
    assert (await opener.get_task(task_id))["status"] == "working"


GOLDEN: Final[tuple[tuple[str, str, str, bytes, str], ...]] = (
    # name, principal suffix, server, params, the verdict both bindings give
    ("no approval needed", "", OTHER_SERVER, b'{"name":"echo","arguments":{"x":1}}', "pass"),
    ("a person must answer", "", GATED_SERVER, b'{ "name" : "delete_file", "arguments" : {"n": 1.50} }', "pending"),
    ("malformed params", "", GATED_SERVER, b'{"name":"delete_file","x":1,"x":1}', "rejected"),
    ("a task asked for", "", GATED_SERVER, b'{"name":"delete_file","task":{}}', "pending"),
    (
        "a filtered capability",
        "",
        GATED_SERVER,
        params_json("delete_file", b"{}", {CLIENT_CAPABILITIES_META_KEY: {"extensions": [FILTERED_EXTENSION]}}, None),
        "rejected",
    ),
    (
        "params too large",
        "",
        GATED_SERVER,
        b'{"name":"delete_file","arguments":{"a":"' + b"x" * MAX_PARAMS_BYTES + b'"}}',
        "rejected",
    ),
    # The wait server's route: pass without policy, as through every adapter, even for params rejected elsewhere.
    ("the wait route", "", WAIT_SERVER, b'{"name":"approval_wait","arguments":{},"task":{}}', "pass"),
)


async def case_14_check_api_verdicts_agree_over_grpc_and_json(st: Stack, callers: Sequence[CheckApiGateway]) -> None:
    """The Check API's golden verdicts are the same over gRPC and JSON, against the image: the same verdict, the
    same detail and the same agent text (a pending verdict's ticket aside, each binding's own).

    Not through agentgateway: a Check API binding case; agentgateway does not speak it.
    Not through envoy: a Check API binding case; Envoy does not speak it."""
    by_binding = {caller.binding: caller for caller in callers}
    assert set(by_binding) == {"json", "grpc"}
    for name, suffix, server, params, expected in GOLDEN:
        answers: dict[str, check_pb2.CheckResponse] = {}
        for binding, caller in by_binding.items():
            answer = await caller.check(f"case-14-{binding}{suffix}", server, params)
            assert answer is not None, (name, binding)
            assert answer.WhichOneof("verdict") == expected, (name, binding, answer)
            answers[binding] = answer
        assert _without_ticket(answers["json"]) == _without_ticket(answers["grpc"]), name


def _without_ticket(answer: check_pb2.CheckResponse) -> check_pb2.CheckResponse:
    copy = check_pb2.CheckResponse()
    copy.CopyFrom(answer)
    if copy.WhichOneof("verdict") == "pending":
        ticket = copy.pending.ticket
        copy.pending.ticket = ""
        copy.agent_text = copy.agent_text.replace(ticket, "<ticket>")
    return copy


# The fail-closed cases (8)-(10): one call, and whether it ran.


@dataclass(frozen=True, slots=True)
class Sent:
    outcome: CallOutcome
    arguments: bytes  # unique to this call, so the echo tool's record tells whether this call ran
    status: int | None = None  # the HTTP status, for a call sent raw (Envoy's gated tools/call)


async def _send(  # noqa: PLR0913 (every setting a fail-closed case varies)
    st: Stack, gateway: GatewayUnderTest, label: str, server: str, tool: str, *, attested: bool = True
) -> Sent:
    """One call as principal `<gateway>-<label>`; `attested` False sends it attesting no principal (a token without
    `sub`; through the Check API, an empty principal)."""
    principal = f"{gateway.name}-{label}"
    arguments = json.dumps({"call": principal, "to": f"{server}/{tool}"}).encode()
    if not attested:
        if isinstance(gateway, CheckApiGateway):
            return Sent(await gateway.call("", server, tool, arguments), arguments)
        authorization = {"authorization": f"Bearer {st.agents.token(None)}"}
        return Sent(await gateway.call(principal, server, tool, arguments, headers=authorization), arguments)
    if gateway.name == "envoy" and server == GATED_SERVER:
        # Envoy's ext_authz judges every request, initialize too, so with the gate away a client never reaches
        # tools/call; the tools/call is sent alone (the echo tool keeps no session) so that it is what is judged.
        raw = await gateway.raw(principal, "POST", _tools_call(tool, arguments))
        text = f"HTTP {raw.status} {raw.body[:200]!r}"
        return Sent(CallOutcome(ran=False, code=None, text=text, structured=None), arguments, raw.status)
    return Sent(await gateway.call(principal, server, tool, arguments), arguments)


def _tools_call(tool: str, arguments: bytes) -> bytes:
    return (
        b'{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":'
        + json.dumps(tool).encode()
        + (b',"arguments":' + arguments + b"}}")
    )


def _ran(st: Stack, sent: Sent) -> bool:
    return any(json.loads(received.arguments_json) == json.loads(sent.arguments) for received in st.echo.received())


def _refused(st: Stack, sent: Sent) -> None:
    """The call never ran, and the gateway said why: a raw call (Envoy's) carries Envoy's own hook-failure status,
    so a slow or failed upstream (a 5xx) does not pass for a refusal; any other carries the gateway's text."""
    assert not _ran(st, sent), sent
    if sent.status is not None:
        assert sent.status == envoy.HOOK_FAILED_STATUS, sent
    else:
        assert sent.outcome.text, sent
