"""What each committed event is called on the outside, and who receives it.

Stored kind → CloudEvents `type`:

| Stored kind | Web Push | `notices` webhooks | `audit` webhooks, the audit report |
|---|---|---|---|
| opened | approval.waiting | approval.waiting | approval.waiting |
| worded | (not sent) | (not sent) | approval.worded |
| approved, refused | (not sent) | approval.resolved | approval.answered |
| used | (not sent) | (not sent) | approval.used |
| expired | (not sent) | approval.resolved | approval.expired |

Web Push only asks: a browser must show a notification for every push it receives, so an outcome sent there would
interrupt an approver with nothing to do.
"""

from enum import StrEnum
from typing import Final

from tool_approvals.approvals.domain.approval import EventKind


class Audience(StrEnum):
    """What a channel receives."""

    PUSH = "push"  # ApprovalNotice data: approval.waiting alone
    NOTICES = "notices"  # ApprovalNotice data: approval.waiting and approval.resolved
    AUDIT = "audit"  # AuditEvent data: every event


class EventType(StrEnum):
    WAITING = "approval.waiting"
    WORDED = "approval.worded"
    ANSWERED = "approval.answered"
    RESOLVED = "approval.resolved"
    USED = "approval.used"
    EXPIRED = "approval.expired"


_PUSH: Final = {EventKind.OPENED: EventType.WAITING}
_NOTICES: Final = {
    EventKind.OPENED: EventType.WAITING,
    EventKind.APPROVED: EventType.RESOLVED,
    EventKind.REFUSED: EventType.RESOLVED,
    EventKind.EXPIRED: EventType.RESOLVED,
}
_AUDIT: Final = {
    EventKind.OPENED: EventType.WAITING,
    EventKind.WORDED: EventType.WORDED,
    EventKind.APPROVED: EventType.ANSWERED,
    EventKind.REFUSED: EventType.ANSWERED,
    EventKind.USED: EventType.USED,
    EventKind.EXPIRED: EventType.EXPIRED,
}
_TYPES: Final = {Audience.PUSH: _PUSH, Audience.NOTICES: _NOTICES, Audience.AUDIT: _AUDIT}


def event_type(audience: Audience, kind: EventKind) -> EventType | None:
    """The CloudEvents type of an event of `kind` for `audience`, or None when that audience is not sent it."""
    return _TYPES[audience].get(kind)
