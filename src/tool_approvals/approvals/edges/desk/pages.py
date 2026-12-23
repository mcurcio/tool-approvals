"""The desk's pages: Jinja2 templates with autoescaping on, so whatever an agent wrote (its words, the call's
names and arguments) reaches the page only as escaped text, and only in element content, never in an attribute,
a URL or a script. Control, format and separator characters are shown as visible escapes (a right-to-left override
or a zero-width space would otherwise change what a person reads without showing up), and so is a combining mark
that starts a line or follows whitespace (it would otherwise sit on the character before it, unseen).

The arguments are shown twice: first each one by name in a readable form (`Part`), so escapes and layout in the
bytes cannot hide what the value is, and below them the exact bytes the approval covers, which are what counts. The
call's other params, when it has any, are shown the same two ways: the approval covers them too.

The review answers without a script, so the times on it and on the list are as of the moment the page was made."""

import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Final

from jinja2 import Environment, PackageLoader

from tool_approvals.approvals.app.answers import ApprovalDetail
from tool_approvals.approvals.app.waiting import WaitingSummary
from tool_approvals.approvals.domain.approval import State
from tool_approvals.config.views import WebAppIconView, WebAppView

_PACKAGE: Final = "tool_approvals.approvals.edges.desk"

STYLESHEET: Final = files(_PACKAGE).joinpath("desk.css").read_bytes()
SCRIPT: Final = files(_PACKAGE).joinpath("desk.js").read_bytes()  # the notices section's registration
SERVICE_WORKER: Final = files(_PACKAGE).joinpath("desk-sw.js").read_bytes()  # shows the push notices
_PNG: Final = "image/png"
APPLE_TOUCH_ICON_SIDE: Final = 180  # the side iOS asks of a Home Screen icon (px); a larger one is scaled down
# The web app manifest's icons when none are configured: the package's own.
DEFAULT_ICONS: Final = tuple(
    WebAppIconView(files(_PACKAGE).joinpath("icons", f"icon-{size}.png").read_bytes(), f"{size}x{size}", _PNG)
    for size in (192, 512)
)
_HIDDEN_CATEGORIES: Final = frozenset({"Cc", "Cf", "Zl", "Zp"})
_COMBINING: Final = "Mn"  # a nonspacing mark: hidden only where nothing visible carries it
_KEPT: Final = frozenset("\n")
_TITLE: Final = "Review a tool call"
_LIST_TITLE: Final = "Waiting for your answer"
# What the review says in place of the form once the Approval can no longer be answered.
_OUTCOMES: Final[Mapping[State, str]] = {
    State.WAITING: "This call is waiting for an answer.",
    State.APPROVED: "This call was approved. The agent can run it once.",
    State.REFUSED: "This call was refused. It will not run.",
    State.USED: "This call was approved, and the approval has been used.",
    State.EXPIRED: "This approval has expired. The call will not run on it.",
}
_ONE_LINE: Final = 80  # the characters of a name and its value that still make one row
_LONG_NAME: Final = 100  # a tool and server longer than this may scroll in the heading, so it takes keyboard focus
_BLANK_LINES: Final = re.compile(r"\n(?:[^\S\n]*\n){3,}")  # three or more: shown as a count, so nothing hides below
_WAITING: Final = "waiting"  # the page `here` names when the list is shown: its nav link is the current page


def visible(text: str) -> str:
    """`text` with every control, format and line or paragraph separator character but the line feed written as
    a visible escape (`\\u202e`), and every combining mark at the start of a line or after whitespace too."""
    return "".join(_shown(char, before) for char, before in zip(text, ["\n", *text], strict=False))


def _shown(char: str, before: str) -> str:
    category = unicodedata.category(char)
    unsupported = category == _COMBINING and before.isspace()  # the text's start counts as a line's
    if char in _KEPT or (category not in _HIDDEN_CATEGORIES and not unsupported):
        return char
    point = ord(char)
    return f"\\u{point:04x}" if point <= 0xFFFF else f"\\U{point:08x}"


_ENVIRONMENT: Final = Environment(loader=PackageLoader(_PACKAGE), autoescape=True, auto_reload=False)
_ENVIRONMENT.filters["visible"] = visible
_REVIEW: Final = _ENVIRONMENT.get_template("review.html")
_MESSAGE: Final = _ENVIRONMENT.get_template("message.html")
_LIST: Final = _ENVIRONMENT.get_template("list.html")


@dataclass(frozen=True, slots=True)
class Nav:
    """The desk's navigation, at the top of every page: the list (`waiting`), and its notices section (`notices`)
    when the desk offers push."""

    waiting: str  # the URL of the list
    notices: str | None  # the URL of the list's notices section, or None without push


@dataclass(frozen=True, slots=True)
class PushOffer:
    """What the list's notices section and its script need to register this browser for push notices: none of it
    agent-supplied."""

    script: str  # the URL of desk.js
    service_worker: str  # the URL of desk-sw.js
    service_worker_scope: str  # its scope: the script's own directory, which holds no page of the desk
    subscriptions: str  # the URL of /push/subscriptions
    application_server_key: str  # the VAPID public key, base64url
    token: str  # the push token of this session


def review_page(  # noqa: PLR0913 (each a keyword)
    detail: ApprovalDetail,
    *,
    now: datetime,
    stylesheet: str,
    action: str,
    digest: str,
    form_token: str | None,
    nav: Nav | None,
) -> str:
    """The review of one Approval at `now`; with the answer form when `form_token` is given, else its outcome, and
    `nav` when given."""
    return _REVIEW.render(
        title=_TITLE,
        stylesheet=stylesheet,
        nav=nav,
        detail=detail,
        time_left=time_left(detail.answer_deadline, now),
        deadline=detail.answer_deadline.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        extent=extent(detail),
        long_name=len(detail.call.tool) + len(detail.call.server) > _LONG_NAME,
        outcome=_OUTCOMES[detail.state],
        arguments=parts(detail.call.arguments_json),
        arguments_sent=detail.call.arguments_json.decode(errors="replace"),
        other_params=parts(detail.call.other_params_json),
        other_params_sent=detail.call.other_params_json.decode(errors="replace"),
        action=action,
        digest=digest,
        form_token=form_token,
    )


@dataclass(frozen=True, slots=True)
class Part:
    """One argument (or other param) in its readable form. A string shows as its own text, so its line breaks are
    line breaks; anything else shows as indented JSON with sorted keys and says its `kind`, so the string "5" and
    the number 5 never look alike."""

    name: str
    kind: str  # for a string, only what the eye would miss (`_spacing`); else ""
    text: str

    @property
    def one_line(self) -> bool:
        """Whether it is short enough to sit on one row, and so comes before every longer one."""
        return "\n" not in self.text and self._size <= _ONE_LINE

    @property
    def order(self) -> tuple[int, str]:
        """Sorts the one-line parts first, by name, then the longer ones, shortest first."""
        return (0 if self.one_line else self._size, self.name)

    @property
    def _size(self) -> int:
        return len(self.name) + len(self.text)


def parts(sent: bytes) -> list[Part]:
    """The members of the sent JSON object, by name, the one-line ones first and the longest last: a long value
    never pushes a short one out of sight. Empty when the call has none."""
    members: dict[str, object] = json.loads(sent) if sent else {}
    return sorted((_part(name, value) for name, value in members.items()), key=lambda part: part.order)


def _part(name: str, value: object) -> Part:
    if isinstance(value, str):
        return Part(name, _spacing(value), _BLANK_LINES.sub(_blank_lines_counted, value))
    return Part(name, _kind(value), json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))


def _spacing(text: str) -> str:
    """What the eye would miss about a string: that it is empty or blank, or has blanks at an end (but for the one
    line break that ends a text file)."""
    if not text:
        return "empty text"
    if not text.strip():
        return "only spaces"
    ended = text.removesuffix("\n")
    return "" if ended == ended.strip() else "starts or ends with spaces"


def _blank_lines_counted(run: re.Match[str]) -> str:
    return f"\n[{run[0].count(chr(10)) - 1} blank lines]\n"


def extent(detail: ApprovalDetail) -> str:
    """How much there is to read below the buttons: "2 arguments below, 31 characters"."""
    call = detail.call
    counts = [(len(parts(call.arguments_json)), "argument"), (len(parts(call.other_params_json)), "other parameter")]
    named = [f"{count} {noun}{'' if count == 1 else 's'}" for count, noun in counts if count]
    if not named:
        return "No arguments."
    characters = len((call.arguments_json + call.other_params_json).decode(errors="replace"))
    return f"{' and '.join(named)} below, {characters:,} characters"


def _kind(value: object) -> str:
    match value:
        case None:
            return "null"
        case bool():  # before the numbers: a bool is an int
            return "boolean"
        case list():
            return "list"
        case dict():
            return "object"
        case _:
            return "number"


def time_left(deadline: datetime, now: datetime) -> str:
    """The time from `now` to `deadline` in its two largest units, rounded down: "1 d 3 h", "2 h 5 min", "45 min"."""
    minutes = max(deadline - now, timedelta()) // timedelta(minutes=1)
    if minutes == 0:
        return "less than a minute"
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    units = [(days, "d"), (hours, "h"), (minutes, "min")]
    first = next(index for index, (count, _) in enumerate(units) if count)
    return " ".join(f"{count} {unit}" for count, unit in units[first : first + 2] if count)


@dataclass(frozen=True, slots=True)
class _Row:
    summary: WaitingSummary
    time_left: str


@dataclass(frozen=True, slots=True)
class WebApp:
    """What the list links when the desk offers push, so it can be installed: the manifest, and the icon iOS puts
    on the Home Screen (None without a PNG icon)."""

    manifest: str
    touch_icon: str | None


def list_page(  # noqa: PLR0913 (each a keyword)
    rows: Sequence[WaitingSummary],
    *,
    now: datetime,
    stylesheet: str,
    review_base: str,
    nav: Nav,
    push: PushOffer | None,
    web_app: WebApp | None,
) -> str:
    """The Waiting Approvals the viewer may answer at `now`, each linking to `review_base`/<ticket>. With `push`, also
    the notices section, the one script on any desk page (`push.script`), and the web app's links (`web_app`); without
    it, no script."""
    return _LIST.render(
        title=_LIST_TITLE,
        stylesheet=stylesheet,
        rows=[_Row(row, time_left(row.answer_deadline, now)) for row in rows],
        review_base=review_base,
        nav=nav,
        here=_WAITING,
        push=push,
        manifest=None if web_app is None else web_app.manifest,
        touch_icon=None if web_app is None else web_app.touch_icon,
    )


def web_app_icons(web_app: WebAppView) -> tuple[WebAppIconView, ...]:
    """The web app manifest's icons: the configured ones, else the desk's own."""
    return web_app.icons or DEFAULT_ICONS


def touch_icon(icons: Sequence[WebAppIconView]) -> int | None:
    """The index of the icon for <link rel="apple-touch-icon">: the PNG closest to APPLE_TOUCH_ICON_SIDE at or
    above it, else the largest PNG (a PNG sized `any` counts as smallest); None without a PNG."""
    pngs = [(side, index) for index, icon in enumerate(icons) if icon.media_type == _PNG for side in _sides(icon.sizes)]
    if not pngs:
        return None
    big_enough = [png for png in pngs if png[0] >= APPLE_TOUCH_ICON_SIDE]
    return min(big_enough)[1] if big_enough else max(pngs)[1]


def _sides(sizes: str) -> list[int]:
    """Each width in a manifest icon's `sizes` (WIDTHxHEIGHT, space-separated); `any` is 0."""
    return [0 if size == "any" else int(size.split("x")[0]) for size in sizes.split()]


def message_page(title: str, message: str, *, stylesheet: str, nav: Nav | None) -> str:
    return _MESSAGE.render(title=title, message=message, stylesheet=stylesheet, nav=nav)
