"""What the held tool and the Tasks extension share about one call: who may call, who is calling, the words, and
the tool results the agent reads."""

from dataclasses import dataclass
from typing import Any, Final

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_REQUEST, CallToolResult, TextContent
from starlette.requests import Request

from tool_approvals.auth.asgi import authenticate
from tool_approvals.auth.registry import Registry
from tool_approvals.kernel.calls import TOOLS_CALL
from tool_approvals.kernel.methods import Method
from tool_approvals.kernel.names import Principal, Ticket, is_principal
from tool_approvals.kernel.requests import WaitReport
from tool_approvals.kernel.words import AgentWords
from tool_approvals.wait.core.wording import NO_PRINCIPAL, next_step, refusal

_TASKS_PREFIX: Final = "tasks/"  # the MCP Tasks methods


@dataclass(frozen=True, slots=True)
class WaitCall:
    principal: Principal
    ticket: Ticket
    words: AgentWords | None


def require_wait_call(ctx: ServerRequestContext[Any, Any], registry: Registry) -> None:
    """Refuse (a JSON-RPC error) a request without one registry credential granted WAIT_CALL: its one bearer, or
    the client certificate its listener verified (the ASGI TLS extension), or both. Discovery never comes here;
    every call and every task read does."""
    request = ctx.request
    caller = authenticate(registry, request.scope) if isinstance(request, Request) else None
    if caller is None or Method.WAIT_CALL not in caller.grants:
        raise MCPError(INVALID_REQUEST, f"a registry credential granted {Method.WAIT_CALL.value} is required")


class WaitCallGuard:
    """Satisfies the MCP SDK's `ServerMiddleware`: every tools/call and every tasks/* request needs one registry
    credential granted WAIT_CALL (`require_wait_call`), whether or not Wait Tasks are served; discovery stays open."""

    def __init__(self, registry: Registry) -> None:
        self._registry: Final = registry

    async def __call__(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        if ctx.method == TOOLS_CALL or ctx.method.startswith(_TASKS_PREFIX):
            require_wait_call(ctx, self._registry)
        return await call_next(ctx)


def principal_of(ctx: ServerRequestContext[Any, Any], header: str) -> Principal | None:
    """The attested principal from the request's `header` (set by the gateway on the wait route, never by the
    client): a single value, UTF-8 (as every adapter writes it), that is a principal by the gate's own rule
    (`kernel.names.is_principal`); else None, and the call is refused as having no principal."""
    request = ctx.request
    if not isinstance(request, Request):
        return None
    values = request.headers.getlist(header)
    if len(values) != 1:
        return None
    try:
        # Starlette reads header bytes as Latin-1; the gateway wrote the principal's UTF-8 bytes.
        text = values[0].encode("latin-1").decode("utf-8")
    except UnicodeError:
        return None
    return Principal(text) if is_principal(text) else None


def wait_call(
    ctx: ServerRequestContext[Any, Any], header: str, ticket: str, reason: str | None, work_ref: str | None
) -> WaitCall | CallToolResult:
    """The call's principal, ticket and words, or the tool result refusing it (no attested principal, or words
    that cannot be kept)."""
    principal = principal_of(ctx, header)
    if principal is None:
        return refused_result(NO_PRINCIPAL)
    if reason is None and work_ref is None:
        return WaitCall(principal, Ticket(ticket), None)
    words = AgentWords.of(reason, work_ref)
    if not isinstance(words, AgentWords):
        return refused_result(refusal(words))
    return WaitCall(principal, Ticket(ticket), words)


def report_result(report: WaitReport) -> CallToolResult:
    """A wait's report as the tool's result: next_step's words, and the state (with a still-waiting report's cause)
    as structured content."""
    structured = {"state": report.state.value}
    if report.cause is not None:
        structured["cause"] = report.cause.value
    return CallToolResult(content=[TextContent(type="text", text=next_step(report))], structured_content=structured)


def refused_result(text: str) -> CallToolResult:
    """No wait was opened or read: the reason as a tool error."""
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
