"""The desk's navigation and its verdict colours, over the in-memory store: every page links to the list (and, with
push, its notices section) from the same <nav>, each page says what it is for, and the review's Approve button is
green and its Refuse button red in light and in dark."""

import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Final

import pytest

from tests.approvals.desk.conftest import DESK_URL
from tests.approvals.desk.memory_desk import memory_desk
from tool_approvals.approvals.edges.desk import pages

LIST: Final = f"{DESK_URL}/approvals"
NOTICES: Final = f"{LIST}#notices"


class _Page(HTMLParser):
    """The page's <nav> links, its headings, and the classes of each verdict button."""

    def __init__(self) -> None:
        super().__init__()
        self.nav: list[str] = []
        self.current: list[str] = []  # the nav links marked aria-current="page"
        self.headings: dict[str, list[str]] = {}
        self.verdicts: dict[str, str] = {}
        self._in_nav = 0
        self._heading: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        self._in_nav += tag == "nav"
        if tag == "a" and self._in_nav:
            self.nav.append(str(fields["href"]))
            if fields.get("aria-current") == "page":
                self.current.append(str(fields["href"]))
        if tag in {"h1", "h2"}:
            self._heading = tag
        if tag == "button" and fields.get("name") == "verdict":
            self.verdicts[str(fields["value"])] = str(fields.get("class", ""))

    def handle_endtag(self, tag: str) -> None:
        self._in_nav -= tag == "nav"
        if tag == self._heading:
            self._heading = None

    def handle_data(self, data: str) -> None:
        if self._heading is not None and data.strip():
            self.headings.setdefault(self._heading, []).append(data.strip())


def _parsed(text: str) -> _Page:
    page = _Page()
    page.feed(text)
    return page


@pytest.mark.parametrize(("push", "nav"), [(True, [LIST, NOTICES]), (False, [LIST])])
async def test_every_desk_page_links_to_the_list_and_its_notices(push: bool, nav: list[str]) -> None:
    async with memory_desk(push=push) as desk:
        desk.world.store.clock = datetime.now(UTC)  # the store's clock judges the sign-in's age
        ticket = await desk.ticket()
        person = desk.person()
        listing = await person.browser.visit(LIST)
        review = await person.open(ticket)
        assert await person.answer(ticket, "approve") == 303
        answered = await person.browser.visit(person.review_url(ticket))
        missing = await person.browser.send("GET", f"{DESK_URL}/nowhere")
        for page in (listing, review, answered, missing):
            assert _parsed(page.text).nav == nav, (page.url, page.status_code)
        assert _parsed(listing.text).current == [LIST]  # the list marks itself the current page
        assert _parsed(review.text).current == []


async def test_without_the_list_no_page_has_a_nav() -> None:
    async with memory_desk(listed=False, push=False) as desk:
        ticket = await desk.ticket()
        review = await desk.person().open(ticket)
        assert review.status_code == 200
        assert _parsed(review.text).nav == []
        assert "<nav" not in review.text


async def test_each_page_says_what_it_is_for() -> None:
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person = desk.person()
        listing = await person.browser.visit(LIST)
        assert _parsed(listing.text).headings == {"h1": ["Waiting for your answer"], "h2": ["Notices on this device"]}
        assert "waiting for you to approve or refuse" in listing.text
        assert "Get a notification here when a tool call starts waiting for you." in listing.text
        review = await person.open(ticket)
        assert " ".join(_parsed(review.text).headings["h1"]) == "Run delete on files ?"
        assert "Approve lets exactly this call run, once; refuse stops it." in review.text


async def test_the_review_marks_approve_and_refuse_with_their_colour_classes() -> None:
    async with memory_desk() as desk:
        review = await desk.person().open(await desk.ticket())
        assert _parsed(review.text).verdicts == {"approve": "approve", "refuse": "refuse"}


def _rgb(hex_colour: str) -> tuple[int, int, int]:
    value = hex_colour.lstrip("#")
    red, green, blue = (int(value[index : index + 2], 16) for index in (0, 2, 4))
    return red, green, blue


def _luminance(rgb: tuple[int, int, int]) -> float:
    def linear(channel: int) -> float:
        c = channel / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    red, green, blue = (linear(channel) for channel in rgb)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(one: tuple[int, int, int], other: tuple[int, int, int]) -> float:
    high, low = sorted((_luminance(one), _luminance(other)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def _tokens(block: str) -> dict[str, str]:
    return dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})", block))


def test_approve_is_green_and_refuse_red_in_light_and_dark() -> None:
    css = pages.STYLESHEET.decode()
    light_block = css.split("@media (prefers-color-scheme: dark)", 1)[0]
    dark_block = css.split("@media (prefers-color-scheme: dark)", 1)[1].split("}\n}", 1)[0]
    light = _tokens(light_block)
    dark = {**light, **_tokens(dark_block)}
    assert "approve" in _tokens(dark_block)
    assert "refuse" in _tokens(dark_block)
    for scheme in (light, dark):
        on = _rgb(scheme["on-verdict"])
        for token in ("approve", "approve-hover"):
            red, green, blue = _rgb(scheme[token])
            assert green > max(red, blue), (token, scheme[token])  # green
            assert _contrast(on, (red, green, blue)) >= 4.5, token
        for token in ("refuse", "refuse-hover"):
            red, green, blue = _rgb(scheme[token])
            assert red > max(green, blue), (token, scheme[token])  # red
            assert _contrast(on, (red, green, blue)) >= 4.5, token
    assert "button.approve { background: var(--approve); }" in css
    assert "button.refuse { background: var(--refuse); }" in css
