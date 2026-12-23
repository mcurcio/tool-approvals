"""The review's layout, over the in-memory store: the call and its Approve and Refuse buttons come before anything
the agent can make long, each argument shows by name in a readable form, and an answered Approval says its outcome."""

import json
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest

from tests.approvals.desk.conftest import DESK_URL
from tests.approvals.desk.memory_desk import memory_desk
from tests.approvals.domain.examples import AGENT, SERVER
from tool_approvals.approvals.edges.desk import pages
from tool_approvals.approvals.edges.desk.pages import Part, parts, time_left
from tool_approvals.kernel.requests import CallRef

NOW: Final = datetime(2026, 1, 1, 12, tzinfo=UTC)


async def test_the_call_and_its_buttons_come_first_in_one_block_that_stays_in_view() -> None:
    params = json.dumps({"name": "write", "arguments": {"body": "line\n" * 500, "path": "/srv/a"}}).encode()
    async with memory_desk() as desk:
        text = (await desk.person().open(await desk.ticket(CallRef(AGENT, SERVER, params)))).text
    block = text[text.index('<form method="post"') : text.index("</form>")]
    order = [block.index(part) for part in ("<code>write</code> on <code>files</code>", 'value="approve"', "<details>")]
    assert order == sorted(order)
    assert 'value="refuse"' in block
    assert 'name="comment"' in block  # folded away, and still sent with the answer
    assert text.index("</form>") < text.index("<h2>Arguments</h2>")
    assert 'class="decision"' in block
    assert ".decision { position: sticky; top: 0;" in pages.STYLESHEET.decode()


@pytest.mark.parametrize(
    ("verdict", "outcome"),
    [
        ("approve", "This call was approved. The agent can run it once."),
        ("refuse", "This call was refused. It will not run."),
    ],
)
async def test_an_answered_review_says_its_outcome_and_leads_back_to_the_list(verdict: str, outcome: str) -> None:
    async with memory_desk() as desk:
        desk.world.store.clock = datetime.now(UTC)  # the store's clock judges the sign-in's age
        ticket = await desk.ticket()
        person = desk.person()
        assert await person.answer(ticket, verdict) == 303  # type: ignore[arg-type]
        text = (await person.browser.visit(person.review_url(ticket))).text
    assert outcome in text
    assert f'<a href="{DESK_URL}/approvals">See what else is waiting</a>' in text
    assert "<form" not in text
    assert "Answer within" not in text


def test_each_argument_shows_by_name_the_one_line_ones_first() -> None:
    sent = {
        "body": "a: 1\nb: 2",
        "count": 5,
        "count_text": "5",
        "dry_run": False,
        "note": "",
        "to": None,
        "z": {"b": 1},
    }
    assert parts(json.dumps(sent).encode()) == [
        Part("count", "number", "5"),
        Part("count_text", "", "5"),
        Part("dry_run", "boolean", "false"),
        Part("note", "empty text", ""),
        Part("to", "null", "null"),
        Part("body", "", "a: 1\nb: 2"),
        Part("z", "object", '{\n  "b": 1\n}'),
    ]
    assert parts(b"{}") == parts(b"") == []


def test_a_long_value_without_a_line_break_comes_after_every_short_one() -> None:
    sent = {"a": "x" * 12_000, "b": "y" * 150, "n" * 200: 1, "force": True, "path": "/etc/passwd"}
    assert [part.name for part in parts(json.dumps(sent).encode())] == ["force", "path", "b", "n" * 200, "a"]


@pytest.mark.parametrize(
    ("value", "kind", "shown"),
    [
        ("ls\n" + " \n" * 150 + "rm -rf /srv", "", "ls\n[150 blank lines]\nrm -rf /srv"),
        ("a\n\n\nb\n", "", "a\n\n\nb\n"),  # two blank lines are only layout
        (" ", "only spaces", " "),
        ("/srv ", "starts or ends with spaces", "/srv "),
    ],
)
def test_blanks_the_eye_would_miss_are_said(value: str, kind: str, shown: str) -> None:
    assert parts(json.dumps({"v": value}).encode()) == [Part("v", kind, shown)]


async def test_the_block_says_how_much_there_is_to_read_below_it() -> None:
    params = b'{"name":"write","arguments":{"path":"/a","mode":1},"task":{"ttl":1}}'
    async with memory_desk() as desk:
        person = desk.person()
        text = (await person.open(await desk.ticket(CallRef(AGENT, SERVER, params)))).text
        bare = (await person.open(await desk.ticket(CallRef(AGENT, SERVER, b'{"name":"write","arguments":{}}')))).text
    block = text[: text.index("</form>")]
    assert "2 arguments and 1 other parameter below, 40 characters" in block
    assert "No arguments." in bare


async def test_a_long_tool_name_leaves_the_server_in_the_facts_and_scrolls_by_keyboard() -> None:
    params = json.dumps({"name": "t" * 600, "arguments": {}}).encode()
    async with memory_desk() as desk:
        text = (await desk.person().open(await desk.ticket(CallRef(AGENT, SERVER, params)))).text
    assert "<dt>Server</dt><dd><code>files</code></dd>" in text
    assert '<h1 tabindex="0">' in text


@pytest.mark.parametrize(
    ("left", "shown"),
    [
        (timedelta(days=1, hours=3, minutes=59), "1 d 3 h"),
        (timedelta(hours=2, minutes=5), "2 h 5 min"),
        (timedelta(hours=1), "1 h"),
        (timedelta(minutes=44, seconds=59), "44 min"),
        (timedelta(seconds=59), "less than a minute"),
        (timedelta(seconds=-1), "less than a minute"),
    ],
)
def test_the_time_left_shows_in_its_two_largest_units_rounded_down(left: timedelta, shown: str) -> None:
    assert time_left(NOW + left, NOW) == shown
