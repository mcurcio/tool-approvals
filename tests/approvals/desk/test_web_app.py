"""The desk as an installable web app, over the in-memory store: with push, the push page links a web app manifest
whose start_url is the push page and whose scope is the desk's base path, with the configured name and icons (the
desk's own by default), all served by the desk to a browser without a sign-in; no other page links it."""

import json
import struct
from html.parser import HTMLParser
from typing import Final

import pytest

from tests.approvals.desk.conftest import DESK_URL
from tests.approvals.desk.memory_desk import memory_desk
from tool_approvals.approvals.edges.desk import pages
from tool_approvals.config.views import WebAppIconView, WebAppView

MANIFEST: Final = f"{DESK_URL}/manifest.webmanifest"
PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"


class _Links(HTMLParser):
    """Every <link> href on a page by its rel, and the install hint's attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.links: dict[str, list[str]] = {}
        self.install_hint: dict[str, str | None] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "link" and fields.get("rel") and fields.get("href"):
            self.links.setdefault(str(fields["rel"]), []).append(str(fields["href"]))
        if fields.get("id") == "push-install":
            self.install_hint = fields


def _parsed(page: str) -> _Links:
    links = _Links()
    links.feed(page)
    return links


def _manifest_links(page: str) -> list[str]:
    return _parsed(page).links.get("manifest", [])


def _touch_icons(page: str) -> list[str]:
    return _parsed(page).links.get("apple-touch-icon", [])


def _icon(sizes: str, media_type: str = "image/png") -> WebAppIconView:
    return WebAppIconView(PNG_SIGNATURE, sizes, media_type)


def _png_size(content: bytes) -> tuple[int, int]:
    assert content.startswith(PNG_SIGNATURE)
    width, height = struct.unpack(">II", content[16:24])  # IHDR's width and height
    return width, height


async def test_the_manifest_is_served_without_a_sign_in_as_application_manifest_json() -> None:
    async with memory_desk() as desk:
        response = await desk.person().browser.send("GET", MANIFEST)
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/manifest+json"
        assert "set-cookie" not in response.headers
        manifest = response.json()
        assert manifest == {
            "id": f"{DESK_URL}/",
            "name": "Approvals",
            "short_name": "Approvals",
            "start_url": f"{DESK_URL}/push",
            "scope": f"{DESK_URL}/",
            "display": "standalone",
            "icons": [
                {"src": f"{DESK_URL}/icons/0", "sizes": "192x192", "type": "image/png"},
                {"src": f"{DESK_URL}/icons/1", "sizes": "512x512", "type": "image/png"},
            ],
        }


async def test_the_default_icons_are_pngs_of_the_sizes_the_manifest_names() -> None:
    async with memory_desk() as desk:
        browser = desk.person().browser
        manifest = (await browser.send("GET", MANIFEST)).json()
        for icon in manifest["icons"]:
            response = await browser.send("GET", icon["src"])
            assert response.status_code == 200, icon
            assert response.headers["content-type"] == icon["type"]
            width, height = _png_size(response.content)
            assert f"{width}x{height}" == icon["sizes"]
        assert (await browser.send("GET", f"{DESK_URL}/icons/{len(manifest['icons'])}")).status_code == 404


async def test_the_name_and_icons_are_the_configured_ones() -> None:
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>'
    png = PNG_SIGNATURE + b"an operator's icon"
    configured = WebAppView(
        name="Example Approvals",
        icons=(WebAppIconView(svg, "any", "image/svg+xml"), WebAppIconView(png, "180x180 192x192", "image/png")),
    )
    async with memory_desk(web_app=configured) as desk:
        browser = desk.person().browser
        manifest = (await browser.send("GET", MANIFEST)).json()
        assert (manifest["name"], manifest["short_name"]) == ("Example Approvals", "Example Approvals")
        assert manifest["icons"] == [
            {"src": f"{DESK_URL}/icons/0", "sizes": "any", "type": "image/svg+xml"},
            {"src": f"{DESK_URL}/icons/1", "sizes": "180x180 192x192", "type": "image/png"},
        ]
        for index, (content, media_type) in enumerate(((svg, "image/svg+xml"), (png, "image/png"))):
            response = await browser.send("GET", f"{DESK_URL}/icons/{index}")
            assert (response.status_code, response.content) == (200, content)
            assert response.headers["content-type"].split(";")[0] == media_type
        assert (await browser.send("GET", f"{DESK_URL}/icons/2")).status_code == 404


async def test_only_the_push_page_links_the_manifest() -> None:
    async with memory_desk() as desk:
        person = desk.person()
        push = await person.browser.visit(f"{DESK_URL}/push")
        assert push.status_code == 200
        assert _manifest_links(push.text) == [MANIFEST]
        listing = await person.browser.visit(f"{DESK_URL}/approvals")
        assert listing.status_code == 200
        assert _manifest_links(listing.text) == []
        ticket = await desk.ticket()
        review = await person.browser.visit(f"{DESK_URL}/approvals/{ticket}")
        assert _manifest_links(review.text) == []


async def test_the_manifest_start_url_is_a_page_the_desk_serves_and_inside_the_scope() -> None:
    async with memory_desk() as desk:
        person = desk.person()
        manifest = json.loads((await person.browser.send("GET", MANIFEST)).content)
        assert manifest["start_url"].startswith(manifest["scope"])
        page = await person.browser.visit(manifest["start_url"])  # signs in plainly, then the push page
        assert page.status_code == 200
        assert 'id="push"' in page.text


async def test_without_push_there_is_no_manifest_and_no_icons() -> None:
    async with memory_desk(push=False) as desk:
        browser = desk.person().browser
        for path in ("/manifest.webmanifest", "/icons/0"):
            assert (await browser.send("GET", f"{DESK_URL}{path}")).status_code == 404, path


async def test_the_push_page_names_the_default_192_px_png_its_apple_touch_icon() -> None:
    async with memory_desk() as desk:
        person = desk.person()
        push = await person.browser.visit(f"{DESK_URL}/push")
        assert _touch_icons(push.text) == [f"{DESK_URL}/icons/0"]
        icon = await person.browser.send("GET", f"{DESK_URL}/icons/0")
        assert _png_size(icon.content) == (192, 192)
        listing = await person.browser.visit(f"{DESK_URL}/approvals")
        assert _touch_icons(listing.text) == []


async def test_the_apple_touch_icon_is_the_configured_png_closest_to_180_px() -> None:
    configured = WebAppView(
        icons=(_icon("any", "image/svg+xml"), _icon("512x512"), _icon("152x152"), _icon("192x192 256x256"))
    )
    async with memory_desk(web_app=configured) as desk:
        push = await desk.person().browser.visit(f"{DESK_URL}/push")
        assert _touch_icons(push.text) == [f"{DESK_URL}/icons/3"]


async def test_without_a_png_icon_the_push_page_names_no_apple_touch_icon() -> None:
    configured = WebAppView(icons=(_icon("any", "image/svg+xml"),))
    async with memory_desk(web_app=configured) as desk:
        push = await desk.person().browser.visit(f"{DESK_URL}/push")
        assert push.status_code == 200
        assert _touch_icons(push.text) == []
        assert _manifest_links(push.text) == [MANIFEST]


@pytest.mark.parametrize(
    ("icons", "chosen"),
    [
        ((_icon("192x192"), _icon("512x512")), 0),
        ((_icon("512x512"), _icon("180x180")), 1),  # exactly 180 is closest
        ((_icon("120x120"), _icon("152x152"), _icon("any")), 1),  # none big enough: the largest
        ((_icon("120x120 1024x1024"), _icon("256x256")), 1),  # each listed size counts
        ((_icon("any"),), 0),  # a PNG of unknown size is still a PNG
        ((_icon("512x512", "image/webp"), _icon("100x100")), 1),  # only a PNG
        ((_icon("any", "image/svg+xml"),), None),
        ((), None),
    ],
)
def test_the_touch_icon_choice(icons: tuple[WebAppIconView, ...], chosen: int | None) -> None:
    assert pages.touch_icon(icons) == chosen


async def test_the_push_page_carries_a_hidden_install_hint_for_a_browser_without_push() -> None:
    # desk.js reveals it where the browser has no PushManager or Notification (tests/desk_push.test.mjs); in the
    # page it starts hidden, as plain text, so a browser that can push never shows it.
    async with memory_desk() as desk:
        push = await desk.person().browser.visit(f"{DESK_URL}/push")
        hint = _parsed(push.text).install_hint
        assert hint is not None
        assert "hidden" in hint
        assert "add the desk to the Home Screen and open it from there to turn on notices" in push.text
        assert "<script>" not in push.text
