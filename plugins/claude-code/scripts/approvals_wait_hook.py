"""Claude Code's harness adapter: a `PostToolUseFailure` hook, run with `asyncRewake`, that waits on the agent's
own refused call and wakes the agent when it is answered.

On a failed call of the configured gateway's MCP server (its `mcp_server.name`, defined in a source the
installation trusts) whose error is the gate's pending refusal, it holds the wait on that ticket through the waiter
route (`approvals_waiter`) and, when a person approved the call, exits 2 with the wake on stderr: Claude Code shows
it to the agent as a system reminder, waking an idle session. The agent makes the call again itself; this hook never
makes, repeats or changes a tool call, and never answers one. Any other input, and every other outcome, exits 0
and says nothing.

Configuration comes from the plugin's options, which Claude Code exports to hooks as `CLAUDE_PLUGIN_OPTION_<KEY>`.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from typing import IO, TYPE_CHECKING, Any

import approvals_waiter as waiter

if TYPE_CHECKING:
    from collections.abc import Mapping

WAKE = 2  # asyncRewake: exit 2 wakes the agent, with stderr as a system reminder
QUIET = 0
MISCONFIGURED = 1  # a non-blocking error: stderr reaches the debug log, not the agent

OPTION = "CLAUDE_PLUGIN_OPTION_"
# Claude Code's MCP server sources a gateway may be defined in by default: the configuration scopes a person or an
# administrator writes. Not `project` (a repository's .mcp.json), `plugin`, `dynamic`, `agent` or `sdk`.
DEFAULT_SOURCES = ("user", "local", "managed", "enterprise", "claudeai")
DEFAULT_WAIT_TOOL = "approvals-wait_approval_wait"
MAX_TOOL_CHARS = 200  # how much of a tool name a wake quotes

# The gate's pending refusal (tool-approvals' `gate.core.wording.agent_text`), whole: the wait tool and the ticket,
# each a JSON string literal, then one sentence per form of the call that runs without approval, if the rule has any,
# and one fixed sentence when the gate left some out to keep the text short enough for Claude Code not to cut it.
# Tests keep these patterns and that wording in step. It must be the entire error, not found inside one: a tool behind
# the gateway can write the gate's words into its own error, the gate writes only these. Whether Claude Code's `error`
# is exactly the result's text is the live tracer's to show.
_STRING = r'"(?:[^"\\\x00-\x1f]|\\(?:["\\bfnrt]|u[0-9a-f]{4}))*"'  # as json.dumps writes one
_VALUE = rf"(?:{_STRING}|true|false|-?[0-9]+)"
_ARGUMENT = rf"(?:optionally )?{_STRING} (?:matching {_STRING}|one of {_VALUE}(?:, {_VALUE})*)"
_EXEMPT_FORM = (
    rf" This tool runs without approval when called with (?:no arguments|only: {_ARGUMENT}(?:; {_ARGUMENT})*)\."
)
_MORE_FORMS = r" This tool has more forms that run without approval, too long to list here\."
_PENDING = re.compile(
    rf"This call needs a person's approval before it can run\. Call the tool {_STRING} with the ticket "
    rf'"({waiter.TICKET_PATTERN})" to wait for their answer; once it reports the call approved, make this '
    rf"exact call again, with the same parameters\.(?:{_EXEMPT_FORM})*(?:{_MORE_FORMS})?"
)


@dataclass(frozen=True)
class Gateway:
    server: str  # the name the gateway's MCP server is registered under in Claude Code
    sources: frozenset[str]  # where that server's definition may come from


def ticket_of(error: str) -> str | None:
    """The ticket a pending refusal names, or None for any other text."""
    found = _PENDING.fullmatch(error.strip())
    if found is None or not waiter.is_ticket(found.group(1)):
        return None
    return found.group(1)


def _option(env: Mapping[str, str], key: str, default: str = "") -> str:
    return env.get(OPTION + key, "").strip() or default


def _not_configured(env: Mapping[str, str], keys: tuple[str, ...]) -> str | None:
    missing = [key for key in keys if not _option(env, key)]
    return "the plugin is not configured: " + ", ".join(key.lower() for key in missing) if missing else None


def gateway_from(env: Mapping[str, str]) -> Gateway | None:
    """Which server is the gateway and where it may be defined; None when that is not configured."""
    server = _option(env, "GATEWAY_SERVER")
    if not server:
        return None
    named = _option(env, "GATEWAY_SOURCES", ",".join(DEFAULT_SOURCES)).split(",")
    return Gateway(server, frozenset(s.strip() for s in named if s.strip()))


def route_from(env: Mapping[str, str]) -> waiter.Route | None:
    """The waiter route; None when it is not configured."""
    if not (_option(env, "WAITER_URL") and _option(env, "WAITER_TOKEN")):
        return None
    return waiter.Route(
        url=_option(env, "WAITER_URL"),
        tool=_option(env, "WAIT_TOOL", DEFAULT_WAIT_TOOL),
        token=_option(env, "WAITER_TOKEN"),
        ca_file=_option(env, "WAITER_CA_FILE") or None,
    )


def from_gateway(event: Mapping[str, Any], gateway: Gateway) -> bool:
    """Whether `event` is a failed call of the configured gateway's server, defined where the installation trusts.
    Trust rests on `mcp_server.source` and its name, never on the tool name's prefix."""
    server = event.get("mcp_server")
    return (
        event.get("hook_event_name") == "PostToolUseFailure"
        and event.get("is_interrupt") is not True
        and isinstance(server, dict)
        and server.get("name") == gateway.server
        and server.get("source") in gateway.sources
    )


def quoted(text: str, cap: int) -> str:
    """`text` as one JSON string literal, ASCII only, cut to `cap` characters: data from a tool server or a person
    can never read as the plugin's own words."""
    return json.dumps(text if len(text) <= cap else text[:cap] + "...", ensure_ascii=True)


def wake_text(tool: str, ticket: str, outcome: waiter.Outcome) -> str | None:
    """The wake for `outcome`, or None for an outcome this plugin does not wake on."""
    if isinstance(outcome, waiter.Approved):
        return (
            f"A person approved your call to {quoted(tool, MAX_TOOL_CHARS)} (ticket {quoted(ticket, 64)}). Make the "
            "same call again now, with exactly the same parameters; it runs once."
        )
    return None


def run(stdin: IO[bytes], stderr: IO[str], env: Mapping[str, str]) -> int:  # noqa: PLR0911 (one return per filter)
    """The hook: read the event, wait if it is the gateway's pending refusal, and return the exit code. The event is
    UTF-8 whatever the locale, so it is decoded here, never by a text stream."""
    try:
        event = json.loads(stdin.read().decode("utf-8"))
    except ValueError:
        return QUIET
    if not isinstance(event, dict):
        return QUIET
    error, tool = event.get("error"), event.get("tool_name")
    ticket = ticket_of(error) if isinstance(error, str) else None
    if ticket is None or not isinstance(tool, str):
        return QUIET
    gateway = gateway_from(env)
    if gateway is None:
        # Which server is the gateway is not known, so neither is whether this failure is the gateway's: say so,
        # off the agent's path (with no route either, all three keys are named).
        return _misconfigured(stderr, env, ("GATEWAY_SERVER", "WAITER_URL", "WAITER_TOKEN"))
    if not from_gateway(event, gateway):
        return QUIET
    route = route_from(env)
    if route is None:
        return _misconfigured(stderr, env, ("WAITER_URL", "WAITER_TOKEN"))
    wake = wake_text(tool, ticket, waiter.wait(ticket, route))
    if wake is None:
        return QUIET
    stderr.write(wake + "\n")
    return WAKE


def _misconfigured(stderr: IO[str], env: Mapping[str, str], keys: tuple[str, ...]) -> int:
    stderr.write(f"tool-approvals: {_not_configured(env, keys)}\n")
    return MISCONFIGURED


if __name__ == "__main__":
    sys.exit(run(sys.stdin.buffer, sys.stderr, os.environ))
