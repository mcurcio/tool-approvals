"""The desk's pages: Jinja2 templates with autoescaping on, so whatever an agent wrote (its words, the call's
names and arguments) reaches the page only as escaped text, and only in element content, never in an attribute,
a URL or a script. Control, format and separator characters are shown as visible escapes (a right-to-left override
or a zero-width space would otherwise change what a person reads without showing up), and so is a combining mark
that starts a line or follows whitespace (it would otherwise sit on the character before it, unseen).

The arguments are shown twice: the exact bytes the approval covers, which are what counts, and beside them the
same value re-rendered as indented JSON with sorted keys, so escapes and layout in the bytes cannot hide what the
value is. The call's other params, when it has any, are shown the same two ways: the approval covers them too."""

import json
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from importlib.resources import files
from typing import Final

from jinja2 import Environment, PackageLoader

from tool_approvals.approvals.app.answers import ApprovalDetail
from tool_approvals.approvals.app.waiting import WaitingSummary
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
    detail: ApprovalDetail, *, stylesheet: str, action: str, digest: str, form_token: str | None, nav: Nav | None
) -> str:
    """The review of one Approval; with the answer form when `form_token` is given, and `nav` when given."""
    return _REVIEW.render(
        title=_TITLE,
        stylesheet=stylesheet,
        nav=nav,
        detail=detail,
        arguments=detail.call.arguments_json.decode(errors="replace"),
        rerendered=_rerendered(detail.call.arguments_json),
        other_params=detail.call.other_params_json.decode(errors="replace"),
        other_params_rerendered=_rerendered(detail.call.other_params_json),
        action=action,
        digest=digest,
        form_token=form_token,
    )


def _rerendered(sent: bytes) -> str:
    """The sent JSON (the arguments, or the other params) indented with sorted keys; empty when the call has none."""
    if not sent:
        return ""
    return json.dumps(json.loads(sent), indent=2, sort_keys=True, ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class WebApp:
    """What the list links when the desk offers push, so it can be installed: the manifest, and the icon iOS puts
    on the Home Screen (None without a PNG icon)."""

    manifest: str
    touch_icon: str | None


def list_page(  # noqa: PLR0913 (each a keyword)
    rows: Sequence[WaitingSummary],
    *,
    stylesheet: str,
    review_base: str,
    nav: Nav,
    push: PushOffer | None,
    web_app: WebApp | None,
) -> str:
    """The Waiting Approvals the viewer may answer, each linking to `review_base`/<ticket>. With `push`, also the
    notices section, the one script on any desk page (`push.script`), and the web app's links (`web_app`); without
    it, no script."""
    return _LIST.render(
        title=_LIST_TITLE,
        stylesheet=stylesheet,
        rows=rows,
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
