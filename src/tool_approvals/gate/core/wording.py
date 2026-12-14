"""What the agent is told about a verdict: the one home of agent wording, for every mapping."""

import json
from typing import Final, assert_never

from tool_approvals.gate.core.check import CapabilitiesRefused, CheckVerdict, Pass, Pending, Unavailable
from tool_approvals.kernel.calls import MAX_PARAMS_BYTES, RejectReason
from tool_approvals.kernel.capabilities import CutNames
from tool_approvals.kernel.requests import QueueFull, Refused, Rejected
from tool_approvals.kernel.whitelists import ArgumentSpec, Whitelist
from tool_approvals.kernel.wording import comment_sentence, quoted

_REJECTED: Final = {
    RejectReason.MALFORMED: (
        "its parameters are malformed, are not a single tools/call the gate can read, or hold a field that is name, "
        "arguments or _meta in another letter case"
    ),
    RejectReason.TOO_LARGE: f"its parameters are over {MAX_PARAMS_BYTES} bytes",
}

# The longest Pending text, in UTF-16 code units (`_length`). An agent harness may cut a long tool error in the middle
# (Claude Code does above about 11,000), and a cut refusal is one its wait hook cannot recognise, so the agent is never
# woken: exempt forms that do not fit are left out whole, and _MORE_FORMS says so.
MAX_PENDING_LENGTH: Final = 10_000
_MORE_FORMS: Final = "This tool has more forms that run without approval, too long to list here."


def agent_text(verdict: CheckVerdict, exposed_wait_tool: str) -> str:  # noqa: PLR0911 (one return per verdict)
    """Plain words for the agent: "" for Pass; for Pending, to call `exposed_wait_tool` with the ticket, then one
    sentence per exemption of the deciding rule naming the exempt form, as many as fit (`_pending`); for Refused,
    the approver's comment as quoted text; for CapabilitiesRefused, the names to stop declaring; for Rejected,
    QueueFull and Unavailable, what happened and whether calling again can help."""
    match verdict:
        case Pass():
            return ""
        case Pending(ticket, exemptions):
            return _pending(
                "This call needs a person's approval before it can run. Call the tool "
                f"{quoted(exposed_wait_tool)} with the ticket {quoted(ticket)} to wait for their answer; once it "
                "reports the call approved, make this exact call again, with the same parameters.",
                [_exempt_form(whitelist) for whitelist in exemptions],
            )
        case Refused(comment):
            return (
                f"A person refused this call. {comment_sentence(comment)} Calling again with the same parameters "
                "is refused while their answer stands."
            )
        case Rejected(reason):
            return (
                f"The gate will not consider this call: {_REJECTED[reason]}. "
                "Calling again unchanged is refused the same way."
            )
        case CapabilitiesRefused(cut):
            return (
                "The gate will not consider this call: it declares client capabilities the operator does not let "
                f"through, and this gateway cannot remove them: {_cut_names(cut)}. Make the call again without "
                "declaring them."
            )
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


def _pending(asks: str, forms: list[str]) -> str:
    """`asks` (always whole), then every exempt form when all fit within MAX_PENDING_LENGTH; else those that fit
    beside _MORE_FORMS, in order and each whole, then _MORE_FORMS."""
    whole = " ".join((asks, *forms))
    if _length(whole) <= MAX_PENDING_LENGTH:
        return whole
    room = MAX_PENDING_LENGTH - _length(f"{asks} {_MORE_FORMS}")
    listed: list[str] = []
    for form in forms:
        needs = _length(form) + 1  # the space before it
        if needs <= room:
            listed.append(form)
            room -= needs
    return " ".join((asks, *listed, _MORE_FORMS))


def _length(text: str) -> int:
    """UTF-16 code units, as a JavaScript harness counts: a character past U+FFFF is two."""
    return len(text) + sum(char > "\uffff" for char in text)


def _cut_names(cut: CutNames) -> str:
    """Each name the filter would cut, as what it is and one JSON string literal (`quoted`), in the order sent."""
    return ", ".join(
        [f"capability {quoted(name)}" for name in cut.capabilities]
        + [f"extension {quoted(name)}" for name in cut.extensions]
    )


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
