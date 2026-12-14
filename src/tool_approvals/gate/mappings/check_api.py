"""The Check API: `CheckService/Check` over gRPC, and the same messages as proto3 JSON at POST /v1/check."""

from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Final, assert_never

import grpc.aio
from starlette.applications import Starlette
from starlette.middleware import Middleware

from tool_approvals.auth.asgi import BearerGuard
from tool_approvals.auth.registry import Registry
from tool_approvals.contract.calls.v1 import calls_pb2
from tool_approvals.contract.check.v1 import check_pb2, check_pb2_grpc
from tool_approvals.contract_mapping.requests import refused_message, rejected_message
from tool_approvals.gate.core.check import CapabilitiesRefused, Checker, CheckVerdict, Pass, Pending, Unavailable
from tool_approvals.gate.core.ports import GatewayContext
from tool_approvals.gate.core.wording import agent_text
from tool_approvals.gate.mappings.grants import check_grants
from tool_approvals.kernel.methods import Method
from tool_approvals.kernel.names import Principal, ServerName
from tool_approvals.kernel.requests import QueueFull, Refused, Rejected
from tool_approvals.serving.grpc_server import inbound_deadline
from tool_approvals.serving.http import proto_json_route

CHECK_PATH: Final = "/v1/check"

CHECK_METHODS: Final = check_grants(check_pb2.DESCRIPTOR, "CheckService")


class CheckServicer(check_pb2_grpc.CheckServiceServicer):
    """Behind GrpcAuth with the CHECK grant. principal, server and replaces_params become the GatewayContext, with the
    RPC's own deadline over gRPC (none over JSON); params go to the checker as sent. A pass naming params
    (`Pass.params`) is `pass_with_params`, whose forward_params the caller forwards in place of the params span; it
    never reaches a caller that did not set replaces_params (the core refuses first), and if one did it would be
    `unavailable`, since that caller would forward its original body. The verdict and agent_text come back: a call to
    the wait server's route is `pass`, without policy, as through every adapter (`CheckCore.check`). A caller asks only
    about the tools/call it would forward, and forwards every other well-formed message unasked: the gate's one message
    rule (`gate.core.messages`), which it applies in its own code. The principal header is the caller's to write too, as
    every adapter writes it: on the wait route, set to the principal it attested on every message it forwards there
    (tools/call, tasks/get and the rest), replacing any client copy; on every other route, removed."""

    def __init__(self, checker: Checker, exposed_wait_tool: str) -> None:
        self._checker: Final = checker
        self._exposed_wait_tool: Final = exposed_wait_tool

    async def Check(
        self,
        request: check_pb2.CheckRequest,
        context: grpc.aio.ServicerContext[check_pb2.CheckRequest, check_pb2.CheckResponse],
    ) -> check_pb2.CheckResponse:
        return await self.answer(request, inbound_deadline(context))

    async def answer(self, request: check_pb2.CheckRequest, deadline: timedelta | None) -> check_pb2.CheckResponse:
        """The verdict on one CheckRequest, for both bindings; `deadline`: how long the caller still waits."""
        context = GatewayContext(
            Principal(request.principal),
            ServerName(request.server),
            deadline,
            replaces_params=request.replaces_params,
        )
        verdict = await self._checker.check(context, request.params)
        if isinstance(verdict, Pass) and verdict.params is not None and not request.replaces_params:
            verdict = Unavailable()  # this caller would forward its original body: fail closed
        return check_response(verdict, agent_text(verdict, self._exposed_wait_tool))


def check_response(verdict: CheckVerdict, text: str) -> check_pb2.CheckResponse:
    """`verdict` on the wire, with the agent's text: a pass naming params is pass_with_params, and a call the
    capability filter refuses is rejected with a reason of its own."""
    response = check_pb2.CheckResponse(agent_text=text)
    match verdict:
        case Pass(params=bytes() as params):
            response.pass_with_params.forward_params = params
        case Pass():
            getattr(response, "pass").SetInParent()  # `pass` is a Python keyword
        case Pending(ticket):
            response.pending.ticket = ticket
        case Refused():
            response.refused.CopyFrom(refused_message(verdict))
        case Rejected():
            response.rejected.CopyFrom(rejected_message(verdict))
        case CapabilitiesRefused():
            response.rejected.reason = calls_pb2.Rejected.REASON_CAPABILITY_FILTERED
        case QueueFull():
            response.queue_full.SetInParent()
        case Unavailable():
            response.unavailable.SetInParent()
        case _:
            assert_never(verdict)
    return response


def check_json_app(checker: Checker, exposed_wait_tool: str, registry: Registry) -> Starlette:
    """POST /v1/check (proto3 JSON, `serving.http.proto_json_route`) behind BearerGuard with the CHECK grant. No
    deadline header is read yet, so a JSON check runs within check_budget alone."""
    servicer = CheckServicer(checker, exposed_wait_tool)
    return Starlette(
        routes=[proto_json_route(CHECK_PATH, check_pb2.CheckRequest, _without_deadline(servicer))],
        middleware=[Middleware(BearerGuard, registry=registry, method=Method.CHECK)],
    )


def _without_deadline(
    servicer: CheckServicer,
) -> Callable[[check_pb2.CheckRequest], Awaitable[check_pb2.CheckResponse]]:
    """The JSON binding's handler: no deadline header is read yet, so the check runs within check_budget."""

    async def answer(request: check_pb2.CheckRequest) -> check_pb2.CheckResponse:
        return await servicer.answer(request, None)

    return answer
