"""The waiter: one ticket in, one outcome out, through the waiter route. Harness-neutral: it knows nothing of any
agent harness, so a second harness reuses it unchanged and supplies only its own wake.

It holds the wait tool's ordinary held call (the wait server's `still-waiting` ends it at `max_hold`) and opens it
again on the cause `hold-ended`, so the outcome itself is what ends it: there is no timer or poll of its own. A
`replaced` wait is not opened again, since another wait on the ticket took over and two waits would only end each
other. Every failure is an outcome (`CannotWait`), never an exception.

Standard library only, and Python 3.9 or later, so it runs wherever the harness runs, with nothing to install.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Union

if TYPE_CHECKING:
    from collections.abc import Mapping

# The wait server's protocol revision: each request stands alone, so one POST is one held call.
PROTOCOL = "2026-07-28"
CLIENT_NAME = "tool-approvals-waiter"
# The ticket shape, the same rule as tool-approvals' `kernel.names.is_ticket` (a test keeps the two identical).
TICKET_PATTERN = r"[A-Za-z0-9_-]{1,64}"
_TICKET_SHAPE = re.compile(TICKET_PATTERN)
_REQUEST_ID = 1
_LOOPBACK_NAMES = frozenset({"localhost"})
_MAX_REASON = 500  # how much of a server's or a transport's own words a CannotWait keeps
MAX_BODY_BYTES = 1 << 20  # the most of one answer the waiter reads: a wait tool's answer is a few hundred bytes


def is_ticket(text: str) -> bool:
    """Whether `text` could be a ticket at all (URL-safe base64, 1 to 64 characters)."""
    return _TICKET_SHAPE.fullmatch(text) is not None


@dataclass(frozen=True)
class Route:
    """Where and how the waiter reaches the wait tool: installation configuration, never in code."""

    url: str  # the waiter route's MCP endpoint: https, or http to a loopback address only
    tool: str  # the wait tool's name on that route
    token: str  # the waiter token, sent as a bearer: the agent's principal, the waiter audience only
    ca_file: str | None = None  # a CA bundle for the route's certificate; None trusts the system's
    headers: Mapping[str, str] = field(default_factory=dict)  # more headers on every request, if a route needs any


@dataclass(frozen=True)
class Words:
    """The agent's own words for the person answering (the wait tool's `reason` and `work_ref`)."""

    reason: str | None = None
    work_ref: str | None = None


@dataclass(frozen=True)
class Approved:
    """The yes is waiting to be spent by the identical call."""


@dataclass(frozen=True)
class Refused:
    """A person said no."""

    comment: str | None = None


@dataclass(frozen=True)
class Expired:
    """No answer in time, or the yes was not used in time."""


@dataclass(frozen=True)
class Used:
    """The yes was already spent."""


@dataclass(frozen=True)
class Replaced:
    """A newer wait on the ticket, not this waiter's, took over."""


@dataclass(frozen=True)
class CannotWait:
    """No outcome can come from here: an unknown ticket, too many waits, Approvals or the route unreachable."""

    reason: str


Outcome = Union[Approved, Refused, Expired, Used, Replaced, CannotWait]  # a runtime alias: `X | Y` needs 3.10

_TERMINAL: Mapping[str, Outcome] = {
    "approved": Approved(),
    "expired": Expired(),
    "used": Used(),
}


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect is refused, never followed: following one could carry the waiter token to another host."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def wait(ticket: str, route: Route, words: Words | None = None) -> Outcome:
    """Hold the wait on `ticket` through `route` until an outcome, opening it again after each `hold-ended`."""
    if not is_ticket(ticket):
        return CannotWait("the ticket does not have a ticket's shape")
    refused = _refuse_route(route)
    if refused is not None:
        return refused
    while True:
        report = _hold(ticket, route, words)
        outcome = report if isinstance(report, CannotWait) else _outcome(report)
        if outcome is not None:
            return outcome
        # The server ended the hold with no outcome yet: wait again.


def _outcome(report: Mapping[str, Any]) -> Outcome | None:
    """The outcome a held call's structured content reports; None for a hold the server ended (`hold-ended`)."""
    state = report.get("state")
    if state == "still-waiting":
        cause = report.get("cause")
        if cause == "hold-ended":
            return None
        if cause == "replaced":
            return Replaced()
        return CannotWait("the wait server did not say why the wait ended, so it is not opened again")
    if state == "refused":
        comment = report.get("comment")
        return Refused(comment if isinstance(comment, str) else None)
    terminal = _TERMINAL.get(state) if isinstance(state, str) else None
    if terminal is not None:
        return terminal
    return CannotWait(f"the wait ended in a state the waiter does not know: {_capped(repr(state))}")


def _refuse_route(route: Route) -> CannotWait | None:
    """The route's address is https, or http to a loopback address (the token never crosses a network in clear)."""
    parts = urllib.parse.urlsplit(route.url)
    if parts.scheme == "https" and parts.hostname:
        return None
    if parts.scheme == "http" and parts.hostname and _is_loopback(parts.hostname):
        return None
    return CannotWait("the waiter route's address must be https (or http to a loopback address)")


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _hold(ticket: str, route: Route, words: Words | None) -> dict[str, Any] | CannotWait:
    """One held call of the wait tool: its structured content, or why there is none."""
    arguments: dict[str, str] = {"ticket": ticket}
    if words is not None and words.reason is not None:
        arguments["reason"] = words.reason
    if words is not None and words.work_ref is not None:
        arguments["work_ref"] = words.work_ref
    meta = {
        "io.modelcontextprotocol/protocolVersion": PROTOCOL,
        "io.modelcontextprotocol/clientInfo": {"name": CLIENT_NAME, "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {"extensions": {}},  # no Tasks: the call is held
    }
    body = {
        "jsonrpc": "2.0",
        "id": _REQUEST_ID,
        "method": "tools/call",
        "params": {"name": route.tool, "arguments": arguments, "_meta": meta},
    }
    headers = {
        **route.headers,
        "authorization": f"Bearer {route.token}",
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
        "mcp-protocol-version": PROTOCOL,
        "mcp-method": "tools/call",
        "mcp-name": route.tool,
    }
    request = urllib.request.Request(  # noqa: S310 (the scheme is checked by _refuse_route)
        route.url, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    try:
        opener = _opener(route)
        with opener.open(request) as response:
            status = response.status
            content_type = response.headers.get("content-type", "")
            raw = response.read(MAX_BODY_BYTES + 1)
    except urllib.error.HTTPError as error:
        status, content_type, raw = error.code, error.headers.get("content-type", ""), error.read(MAX_BODY_BYTES + 1)
    except (OSError, ValueError) as error:  # URLError, TLS, socket and CA-file errors are OSErrors
        return CannotWait(f"the waiter route cannot be reached: {_capped(str(error))}")
    if len(raw) > MAX_BODY_BYTES:
        return CannotWait(f"the waiter route answered more than {MAX_BODY_BYTES} bytes")
    message = _jsonrpc_message(raw, content_type)
    if message is None:
        return CannotWait(f"the waiter route answered HTTP {status} without a JSON-RPC response")
    return _structured(message)


def _opener(route: Route) -> urllib.request.OpenerDirector:
    """No redirects; the route's CA bundle, if any; and for http (loopback only) no proxy, which would carry the
    token in clear. An https route may go through a proxy: its CONNECT tunnel keeps the token inside TLS."""
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=route.ca_file)),
        _NoRedirects(),
    ]
    if urllib.parse.urlsplit(route.url).scheme == "http":
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _jsonrpc_message(raw: bytes, content_type: str) -> dict[str, Any] | None:
    """The JSON-RPC response to the waiter's request in a JSON or an SSE body."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    candidates = _sse_data(text) if content_type.startswith("text/event-stream") else [text]
    for candidate in reversed(candidates):
        try:
            message = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("id") == _REQUEST_ID:
            return message
    return None


def _sse_data(text: str) -> list[str]:
    """Each event's data, its `data:` lines joined (the SSE format)."""
    events: list[str] = []
    lines: list[str] = []
    for line in [*text.splitlines(), ""]:
        if not line:
            if lines:
                events.append("\n".join(lines))
                lines = []
        elif line.startswith("data:"):
            lines.append(line[5:].removeprefix(" "))
    return events


def _structured(message: dict[str, Any]) -> dict[str, Any] | CannotWait:
    error = message.get("error")
    if isinstance(error, dict):
        return CannotWait(f"the wait tool's call failed: {_capped(str(error.get('message', '')))}")
    result = message.get("result")
    if not isinstance(result, dict):
        return CannotWait("the wait tool answered without a result")
    if result.get("isError"):
        return CannotWait(_capped(_text(result)) or "the wait tool refused the wait")
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        return CannotWait("the wait tool answered without a state")
    return structured


def _text(result: Mapping[str, Any]) -> str:
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    return "".join(str(item.get("text", "")) for item in content if isinstance(item, dict))


def _capped(text: str) -> str:
    return text if len(text) <= _MAX_REASON else text[:_MAX_REASON] + "..."
