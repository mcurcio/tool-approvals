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

# The gate's pending refusal (tool-approvals' `gate.core.wording.agent_text`): the wait tool and the ticket, each
# a JSON string literal. A test keeps this pattern and that wording in step.
_PENDING = re.compile(
    r"This call needs a person's approval before it can run\. Call the tool \"(?:[^\"\\]|\\.)*\" with the ticket "
    r"\"([A-Za-z0-9_-]{1,64})\""
)


@dataclass(frozen=True)
class Settings:
    gateway_server: str  # the name the gateway's MCP server is registered under in Claude Code
    sources: frozenset[str]  # where that server's definition may come from
    route: waiter.Route


def ticket_of(error: str) -> str | None:
    """The ticket a pending refusal names, or None for any other text."""
    found = _PENDING.search(error)
    if found is None or not waiter.is_ticket(found.group(1)):
        return None
    return found.group(1)


def settings_from(env: Mapping[str, str]) -> Settings | str:
    """The plugin's options, or what is missing."""

    def option(key: str, default: str = "") -> str:
        return env.get(OPTION + key, "").strip() or default

    missing = [key for key in ("GATEWAY_SERVER", "WAITER_URL", "WAITER_TOKEN") if not option(key)]
    if missing:
        return "the plugin is not configured: " + ", ".join(key.lower() for key in missing)
    sources = frozenset(s.strip() for s in option("GATEWAY_SOURCES", ",".join(DEFAULT_SOURCES)).split(",") if s.strip())
    route = waiter.Route(
        url=option("WAITER_URL"),
        tool=option("WAIT_TOOL", DEFAULT_WAIT_TOOL),
        token=option("WAITER_TOKEN"),
        ca_file=option("WAITER_CA_FILE") or None,
    )
    return Settings(option("GATEWAY_SERVER"), sources, route)


def from_gateway(event: Mapping[str, Any], settings: Settings) -> bool:
    """Whether `event` is a failed call of the configured gateway's server, defined where the installation trusts.
    Trust rests on `mcp_server.source` and its name, never on the tool name's prefix."""
    server = event.get("mcp_server")
    return (
        event.get("hook_event_name") == "PostToolUseFailure"
        and event.get("is_interrupt") is not True
        and isinstance(server, dict)
        and server.get("name") == settings.gateway_server
        and server.get("source") in settings.sources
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
            "same call again now, with exactly the same arguments; it runs once."
        )
    return None


def run(stdin: IO[str], stderr: IO[str], env: Mapping[str, str]) -> int:  # noqa: PLR0911 (one return per filter)
    """The hook: read the event, wait if it is the gateway's pending refusal, and return the exit code."""
    try:
        event = json.load(stdin)
    except ValueError:
        return QUIET
    if not isinstance(event, dict):
        return QUIET
    error, tool = event.get("error"), event.get("tool_name")
    ticket = ticket_of(error) if isinstance(error, str) else None
    if ticket is None or not isinstance(tool, str):
        return QUIET
    settings = settings_from(env)
    if isinstance(settings, str):
        stderr.write(f"tool-approvals: {settings}\n")
        return MISCONFIGURED
    if not from_gateway(event, settings):
        return QUIET
    wake = wake_text(tool, ticket, waiter.wait(ticket, settings.route))
    if wake is None:
        return QUIET
    stderr.write(wake + "\n")
    return WAKE


if __name__ == "__main__":
    sys.exit(run(sys.stdin, sys.stderr, os.environ))
