"""The waiter (the plugin's `approvals_waiter`): one ticket in, one outcome out, against a scripted waiter route and
against the wait server as it runs."""

import asyncio
import string
from datetime import timedelta
from pathlib import Path
from typing import Final

import approvals_waiter as waiter
import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from tests.fixtures.certs import TlsFiles, tls_files
from tests.fixtures.scripted_requests import Script
from tests.plugin.fake_route import Answer, fake_route, held
from tests.wait.harness import GATEWAY_BEARER, PRINCIPAL_HEADER, TOOL, WAIT, report, wait_server
from tool_approvals.kernel import names
from tool_approvals.kernel.names import Principal, Ticket, WaitId, is_ticket
from tool_approvals.kernel.requests import WaitState
from tool_approvals.kernel.words import AgentWords

TICKET: Final = "dGlja2V0LTAxMjM0NTY3ODk"
TOKEN: Final = "the-waiter-token"  # noqa: S105 (a test value)
WAIT_TOOL: Final = "approvals-wait_approval_wait"


def _route(url: str) -> waiter.Route:
    return waiter.Route(url=url, tool=WAIT_TOOL, token=TOKEN)


# Acceptance: an outcome ends the wait; hold-ended opens it again, and nothing else does.


def test_a_hold_that_ends_is_opened_again_until_the_outcome() -> None:
    answers = [held("still-waiting", "hold-ended"), held("still-waiting", "hold-ended"), held("approved")]
    with fake_route(answers) as route:
        outcome = waiter.wait(TICKET, _route(route.url), waiter.Words("to tidy up", None))
    assert outcome == waiter.Approved()
    assert len(route.received) == 3
    for received in route.received:
        assert received.headers["authorization"] == f"Bearer {TOKEN}"
        assert received.headers["mcp-method"] == "tools/call"
        assert received.headers["mcp-name"] == WAIT_TOOL
        assert received.body["method"] == "tools/call"
        assert received.body["params"]["name"] == WAIT_TOOL
        assert received.body["params"]["arguments"] == {"ticket": TICKET, "reason": "to tidy up"}
        # No Tasks declared: the call is held, never a task to poll.
        assert received.body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] == {"extensions": {}}


def test_a_replaced_wait_is_not_opened_again() -> None:
    with fake_route([held("still-waiting", "replaced"), held("approved")]) as route:
        outcome = waiter.wait(TICKET, _route(route.url))
    assert outcome == waiter.Replaced()
    assert len(route.received) == 1


def test_a_still_waiting_without_a_cause_is_not_opened_again() -> None:
    with fake_route([held("still-waiting"), held("approved")]) as route:
        outcome = waiter.wait(TICKET, _route(route.url))
    assert isinstance(outcome, waiter.CannotWait)
    assert len(route.received) == 1


@pytest.mark.parametrize(
    ("state", "outcome"),
    [
        ("approved", waiter.Approved()),
        ("refused", waiter.Refused(None)),
        ("expired", waiter.Expired()),
        ("used", waiter.Used()),
    ],
)
def test_each_terminal_state_is_its_outcome(state: str, outcome: waiter.Outcome) -> None:
    with fake_route([held(state)]) as route:
        assert waiter.wait(TICKET, _route(route.url)) == outcome


@pytest.mark.parametrize("state", ["cancelled", "unknown-wait", "waiting", "something-new"])
def test_any_other_state_cannot_wait(state: str) -> None:
    with fake_route([held(state)]) as route:
        assert isinstance(waiter.wait(TICKET, _route(route.url)), waiter.CannotWait)


def test_an_sse_answer_is_read() -> None:
    with fake_route([held("still-waiting", "hold-ended", sse=True), held("approved", sse=True)]) as route:
        assert waiter.wait(TICKET, _route(route.url)) == waiter.Approved()


def test_a_refusal_from_the_wait_tool_cannot_wait_with_its_words() -> None:
    text = "No wait was opened. The ticket is not known. Use the ticket the refused call gave you."
    refusal = Answer(result={"content": [{"type": "text", "text": text}], "isError": True})
    with fake_route([refusal]) as route:
        assert waiter.wait(TICKET, _route(route.url)) == waiter.CannotWait(text)


def test_a_json_rpc_error_or_an_http_error_cannot_wait() -> None:
    answers = [Answer(error={"code": -32600, "message": "a registry credential is required"}), Answer(status=502)]
    with fake_route(answers) as route:
        first = waiter.wait(TICKET, _route(route.url))
        second = waiter.wait(TICKET, _route(route.url))
    assert first == waiter.CannotWait("the wait tool's call failed: a registry credential is required")
    assert isinstance(second, waiter.CannotWait)
    assert "HTTP 502" in second.reason


def test_a_redirect_is_never_followed() -> None:
    with fake_route([held("approved")]) as elsewhere, fake_route([]) as route:
        route.answers.append(Answer(status=307, headers=(("location", elsewhere.url),)))
        outcome = waiter.wait(TICKET, _route(route.url))
    assert isinstance(outcome, waiter.CannotWait)
    assert elsewhere.received == []  # the token went nowhere else


def test_an_unreachable_route_cannot_wait() -> None:
    with fake_route([]) as route:
        url = route.url
    assert isinstance(waiter.wait(TICKET, _route(url)), waiter.CannotWait)


@pytest.mark.parametrize(
    "url", ["http://wait.example.com/mcp", "ftp://127.0.0.1/mcp", "https:///mcp", "file:///etc/passwd"]
)
def test_a_route_that_would_send_the_token_in_clear_is_refused(url: str) -> None:
    assert isinstance(waiter.wait(TICKET, _route(url)), waiter.CannotWait)


def test_text_that_cannot_be_a_ticket_is_never_sent() -> None:
    with fake_route([held("approved")]) as route:
        assert isinstance(waiter.wait("not a ticket", _route(route.url)), waiter.CannotWait)
    assert route.received == []


def test_the_ticket_shape_is_the_kernels_rule() -> None:
    assert names._TICKET_SHAPE.pattern == waiter.TICKET_PATTERN


@given(st.text(max_size=80) | st.text(alphabet=string.ascii_letters + string.digits + "_-", max_size=80))
@example("")
@example("a" * 64)
@example("a" * 65)
def test_the_ticket_shape_is_the_kernels(text: str) -> None:
    assert waiter.is_ticket(text) == is_ticket(text)


# Every failure is an outcome, never an exception, and the token is never sent where it could be read.


def test_a_ca_file_that_is_missing_or_not_a_bundle_cannot_wait(tmp_path: Path) -> None:
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    with fake_route([held("approved")]) as route:
        for ca_file in (str(tmp_path / "missing.pem"), str(junk)):
            outcome = waiter.wait(TICKET, waiter.Route(url=route.url, tool=WAIT_TOOL, token=TOKEN, ca_file=ca_file))
            assert isinstance(outcome, waiter.CannotWait)


def test_a_loopback_route_is_never_sent_through_a_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    with fake_route([held("approved")]) as proxy, fake_route([held("approved")]) as route:
        for name in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
        for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
            monkeypatch.setenv(name, proxy.url)
        outcome = waiter.wait(TICKET, _route(route.url))
    assert outcome == waiter.Approved()
    assert proxy.received == []  # the bearer never went to the proxy in clear
    assert len(route.received) == 1


def test_an_answer_over_the_size_cap_cannot_wait() -> None:
    huge = held("approved")
    assert huge.result is not None
    padded = Answer(result={**huge.result, "content": [{"type": "text", "text": "x" * (waiter.MAX_BODY_BYTES + 1)}]})
    with fake_route([padded]) as route:
        assert isinstance(waiter.wait(TICKET, _route(route.url)), waiter.CannotWait)


# Through the wait server as it runs (a scripted Approvals behind it): the waiter's held call is the wait server's
# ordinary held call, and a hold the server ends at max_hold is opened again.


@pytest.fixture
def tls(tmp_path: Path) -> TlsFiles:
    return tls_files(tmp_path, ["localhost"])


async def test_through_the_wait_server_a_hold_end_reopens_and_the_yes_arrives(tls: TlsFiles) -> None:
    second = WaitId("d2FpdC1pZC0yMjIyMjIyMg")
    waiting = [report(WaitState.WAITING, minutes=minute) for minute in range(50)]
    script = Script(
        open_wait=[WAIT, second],
        delay=timedelta(milliseconds=100),
        reports={WAIT: waiting, second: [report(WaitState.APPROVED)]},
    )
    async with wait_server(script, tls, max_hold=timedelta(milliseconds=500)) as running:
        route = waiter.Route(
            url=running.url,
            tool=TOOL,
            token=GATEWAY_BEARER,  # here the route is the wait server itself, so the gateway's bearer
            ca_file=str(tls.ca),
            headers={PRINCIPAL_HEADER: "agent-1"},  # the principal a gateway attests on the waiter route
        )
        outcome = await asyncio.to_thread(waiter.wait, TICKET, route, waiter.Words(None, "job 42"))
    assert outcome == waiter.Approved()
    opened = [args for method, args in script.calls if method == "open_wait"]
    assert opened == [(Principal("agent-1"), Ticket(TICKET), AgentWords(None, "job 42"))] * 2
