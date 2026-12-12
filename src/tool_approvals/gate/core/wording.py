"""What the agent is told about a verdict: the one home of agent wording, for every mapping."""

import json
from typing import Final, assert_never

from tool_approvals.gate.core.check import CheckVerdict, Pass, Pending, Unavailable
from tool_approvals.kernel.calls import MAX_PARAMS_BYTES, RejectReason
from tool_approvals.kernel.requests import QueueFull, Refused, Rejected
from tool_approvals.kernel.whitelists import ArgumentSpec, Whitelist
from tool_approvals.kernel.wording import comment_sentence, quoted

_REJECTED: Final = {
    RejectReason.MALFORMED: "its parameters are malformed or not a single tools/call the gate can read",
    RejectReason.TASK_REQUESTED: (
        "it asks to run as a task, or carries client capabilities this gateway cannot remove (the Tasks extension, "
        "or a capability the protocol does not define)"
    ),
    RejectReason.TOO_LARGE: f"its parameters are over {MAX_PARAMS_BYTES} bytes",
}
_REJECTED_NEXT: Final = {
    RejectReason.MALFORMED: "Calling again unchanged is refused the same way.",
    RejectReason.TASK_REQUESTED: (
        "Make the call again without a `task` member, without declaring the Tasks extension, and with only the "
        "client capabilities the protocol defines."
    ),
    RejectReason.TOO_LARGE: "Calling again unchanged is refused the same way.",
}


def agent_text(verdict: CheckVerdict, exposed_wait_tool: str) -> str:
    """Plain words for the agent: "" for Pass; for Pending, to call `exposed_wait_tool` with the ticket, then one
    sentence per exemption of the deciding rule naming the exempt form (`_exempt_form`); for
    Refused, the approver's comment as quoted text; for Rejected, QueueFull and Unavailable, what happened and
    whether calling again can help."""
    match verdict:
        case Pass():
            return ""
        case Pending(ticket, exemptions):
            return " ".join(
                (
                    "This call needs a person's approval before it can run. Call the tool "
                    f"{quoted(exposed_wait_tool)} with the ticket {quoted(ticket)} to wait for their answer; once it "
                    "reports the call approved, make this exact call again, with the same arguments.",
                    *(_exempt_form(whitelist) for whitelist in exemptions),
                )
            )
        case Refused(comment):
            return (
                f"A person refused this call. {comment_sentence(comment)} Calling again with the same arguments is "
                "refused while their answer stands."
            )
        case Rejected(reason):
            return f"The gate will not consider this call: {_REJECTED[reason]}. {_REJECTED_NEXT[reason]}"
        case QueueFull():
            return (
                "This call needs a person's approval, but you already have as many calls waiting for an answer as "
                f"allowed. Wait for an answer on one of them with the tool {quoted(exposed_wait_tool)}, then make "
                "this call again."
            )
        case Unavailable():
            return "The gate cannot decide on this call right now, so it is refused. Calling again later may succeed."
        case _:
            assert_never(verdict)


def _exempt_form(whitelist: Whitelist) -> str:
    """The sentence telling the agent one form of this tool's call that runs without approval: each argument in
    file order, its name and any pattern as one JSON string literal each (`quoted`), so nothing the operator wrote
    inside one can end the quoting; values as JSON; `optionally ` before each optional one; joined by `; `."""
    if not whitelist.arguments:
        return "This tool runs without approval when called with no arguments."
    accepts = "; ".join(_accepts(name, spec) for name, spec in whitelist.arguments.items())
    return f"This tool runs without approval when called with only: {accepts}."


def _accepts(name: str, spec: ArgumentSpec) -> str:
    what = (
        f"matching {quoted(spec.pattern)}"
        if spec.pattern is not None
        else "one of " + ", ".join(json.dumps(value.value, ensure_ascii=False) for value in spec.values)
    )
    return f"{'optionally ' if spec.optional else ''}{quoted(name)} {what}"
