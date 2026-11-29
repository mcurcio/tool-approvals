"""The desk as an installable web app, over the in-memory store: with push, the push page links a web app manifest
whose start_url is the push page and whose scope is the desk's base path, with the configured name and icons (the
desk's own by default), all served by the desk to a browser without a sign-in; no other page links it."""

import json
import struct
from html.parser import HTMLParser
from typing import Final

from tests.approvals.desk.conftest import DESK_URL
from tests.approvals.desk.memory_desk import memory_desk
from tool_approvals.config.views import WebAppIconView, WebAppView

MANIFEST: Final = f"{DESK_URL}/manifest.webmanifest"
PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"


class _Links(HTMLParser):
    """Every <link rel=manifest> href on a page."""

    def __init__(self) -> None:
        super().__init__()
        self.manifests: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "link" and fields.get("rel") == "manifest" and fields.get("href"):
            self.manifests.append(str(fields["href"]))


def _manifest_links(page: str) -> list[str]:
    links = _Links()
    links.feed(page)
    return links.manifests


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
