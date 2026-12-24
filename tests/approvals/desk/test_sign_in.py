"""Signing in at the desk, end to end through the scripted provider and the SQL store: what is asked of the
provider, which sign-ins may answer, and every ID token the desk must refuse."""

import base64
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta

import httpx
import itsdangerous
import pytest

from tests.approvals.desk.conftest import CLIENT_ID, DESK_URL, SESSION_MAX_AGE, Desk, sql_desk
from tests.approvals.desk.driver import DeskPerson
from tests.approvals.desk.memory_desk import memory_desk
from tests.approvals.domain.examples import HUMAN, OTP, PASSKEY, PASSWORD, call_ref
from tests.fixtures.oidc_provider import SignInScript
from tool_approvals.approvals.edges.desk.app import SESSION_COOKIE
from tool_approvals.approvals.edges.desk.under_way import SIGN_IN_COOKIE
from tool_approvals.kernel.names import Ticket
from tool_approvals.kernel.requirements import AssuranceLevel, AssuranceScale, ProvedAt

PASSWORD_ACR, OTP_ACR, PASSKEY_ACR = "1", "2", "3"  # the example scale; HUMAN asks for otp within 2 minutes
WEAK = SignInScript(acr=PASSWORD_ACR)
OLD = SignInScript(auth_age=HUMAN.max_sign_in_age + timedelta(seconds=30))


def _session(set_cookie: str) -> dict[str, object]:
    """The JSON a Starlette session cookie carries (signed, not encrypted)."""
    value = set_cookie.split(";", 1)[0].split("=", 1)[1]
    payload = value.split(".", 1)[0]
    decoded: dict[str, object] = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))
    return decoded


async def _state(desk: Desk, ticket: Ticket) -> str:
    return str((await desk.world.row(ticket))["state"])


async def test_a_qualifying_sign_in_answers_and_its_moment_is_auth_time(desk: Desk) -> None:
    ticket = await desk.world.ticket()
    person = desk.person()
    started = datetime.now(UTC)
    status = await person.answer(ticket, "approve", SignInScript(auth_age=timedelta(seconds=30)))
    assert status == 303
    row = await desk.world.row(ticket)
    assert (str(row["state"]), row["answer_approver"], row["answer_assurance"]) == ("approved", "approver-1", "otp")
    assert (row["answer_group_claim"], row["answer_group_value"], row["answer_surface"]) == (
        "groups",
        "approvers",
        "desk",
    )
    # min(auth_time, receipt): the provider's auth_time, in whole seconds, earlier than the desk's receipt
    moment = row["answer_sign_in_moment"]
    assert moment.microsecond == 0
    assert started - timedelta(seconds=32) <= moment <= started - timedelta(seconds=28)
    # The first sign-in, with no session yet, asks for nothing; it already qualified, so there is no second.
    (asked,) = desk.idp.authorizations
    assert asked["code_challenge_method"] == "S256"
    assert asked["code_challenge"]
    assert asked["nonce"]
    assert asked["state"]
    assert asked["redirect_uri"] == f"{DESK_URL}/callback"
    assert "acr_values" not in asked
    assert "max_age" not in asked


async def test_a_weak_sign_in_is_asked_for_the_requirement_and_can_then_answer(desk: Desk) -> None:
    ticket = await desk.world.ticket()
    status = await desk.person().answer(ticket, "approve", WEAK, SignInScript(acr=PASSKEY_ACR))
    assert status == 303
    assert await _state(desk, ticket) == "approved"
    first, step_up = desk.idp.authorizations
    assert "acr_values" not in first
    # The level alone: max_age too would make a provider ask for every weaker level again first.
    assert step_up["acr_values"] == OTP_ACR
    assert "max_age" not in step_up
    assert step_up["nonce"] != first["nonce"]
    assert step_up["state"] != first["state"]


async def test_a_stale_session_steps_up_by_the_level_alone(desk: Desk) -> None:
    """The provider's sign-in is older than the requirement allows: one request for the level is enough where the
    provider proves that level afresh, so the desk does not also force a whole new sign-in."""
    ticket = await desk.world.ticket()
    assert await desk.person().answer(ticket, "approve", OLD, SignInScript(acr=PASSKEY_ACR)) == 303
    assert await _state(desk, ticket) == "approved"
    _, step_up = desk.idp.authorizations
    assert step_up["acr_values"] == OTP_ACR
    assert "max_age" not in step_up


async def test_a_provider_that_reuses_an_old_sign_in_for_the_level_is_then_asked_for_the_age(desk: Desk) -> None:
    ticket = await desk.world.ticket()
    assert await desk.person().answer(ticket, "approve", OLD, OLD, SignInScript()) == 303
    assert await _state(desk, ticket) == "approved"
    _, level, both = desk.idp.authorizations
    assert "max_age" not in level
    assert (both["acr_values"], both["max_age"]) == (OTP_ACR, str(int(HUMAN.max_sign_in_age.total_seconds())))


@pytest.mark.parametrize(
    ("sign_in", "refusal"),
    [
        pytest.param(WEAK, "assurance-too-low", id="too-weak"),
        pytest.param(OLD, "sign-in-too-old", id="too-old"),
    ],
)
async def test_a_sign_in_that_still_falls_short_when_asked_is_refused(
    desk: Desk, sign_in: SignInScript, refusal: str
) -> None:
    ticket = await desk.world.ticket()
    person = desk.person()
    status = await person.answer(ticket, "approve", sign_in)
    assert status == 403
    assert refusal in person.browser.visited[-1].text
    # Plainly, for the level, then for the level and the age: each once, never in a loop.
    assert ["max_age" in asked for asked in desk.idp.authorizations] == [False, False, True]
    assert await _state(desk, ticket) == "waiting"
    # The session it left cannot open the review: the browser is sent to sign in again, asking the requirement.
    again = await person.browser.send("GET", person.review_url(ticket))
    assert again.status_code == 303
    assert again.headers["location"] == f"{DESK_URL}/login?ticket={ticket}"


async def test_a_qualifying_session_reviews_another_approval_without_signing_in_again(desk: Desk) -> None:
    ticket, other = await desk.world.ticket(), await desk.world.ticket(call_ref("/b"))
    person = desk.person()
    assert (await person.open(ticket)).status_code == 200
    assert (await person.open(other)).status_code == 200
    assert len(desk.idp.authorizations) == 1


@pytest.mark.parametrize(
    ("sign_in", "refusal"),
    [
        pytest.param(SignInScript(auth_age=timedelta(minutes=-1)), "future-auth-time", id="future-auth-time"),
        pytest.param(SignInScript(auth_age=None), "no-auth-time", id="no-auth-time"),
        # Authlib refuses another audience without an azp naming this client; the desk refuses it with one.
        pytest.param(SignInScript(claims={"aud": "another-client"}), "", id="wrong-aud"),
        pytest.param(
            SignInScript(claims={"aud": "another-client", "azp": CLIENT_ID}), "wrong-audience", id="wrong-aud-azp"
        ),
        pytest.param(
            SignInScript(claims={"aud": [CLIENT_ID, "another"], "azp": CLIENT_ID}), "wrong-audience", id="extra-aud"
        ),
        pytest.param(SignInScript(claims={"azp": "another-client"}), "", id="wrong-azp"),
        pytest.param(SignInScript(claims={"nonce": "a-stale-nonce"}), "", id="wrong-nonce"),
        pytest.param(SignInScript(drop=frozenset({"nonce"})), "", id="no-nonce"),
        pytest.param(SignInScript(claims={"iss": "https://another.invalid"}), "wrong-issuer", id="wrong-iss"),
        pytest.param(SignInScript(acr="9"), "acr-not-on-scale", id="acr-off-scale"),
        pytest.param(SignInScript(acr=None), "acr-not-on-scale", id="no-acr"),
        pytest.param(SignInScript(groups=("operators-of-something-else",)), "not-an-approver", id="not-approver"),
    ],
)
async def test_the_desk_refuses_a_sign_in(desk: Desk, sign_in: SignInScript, refusal: str) -> None:
    ticket = await desk.world.ticket()
    person = desk.person()
    status = await person.answer(ticket, "approve", sign_in)
    assert status == 403
    page = person.browser.visited[-1]
    assert page.url.path == "/callback"
    assert refusal in page.text
    assert await _state(desk, ticket) == "waiting"


async def test_the_session_cookie_is_signed_secure_http_only_and_lax(desk: Desk) -> None:
    ticket = await desk.world.ticket()
    person = desk.person()
    assert (await person.open(ticket)).status_code == 200
    *_, last = (header for header in person.browser.set_cookies if header.startswith(f"{SESSION_COOKIE}="))
    attributes = {part.strip().lower() for part in last.split(";")[1:]}
    assert {"secure", "httponly", "samesite=lax", f"max-age={int(SESSION_MAX_AGE.total_seconds())}"} <= attributes
    # HMAC-SHA-256 over the session key, not itsdangerous's SHA-1 default.
    signed = person.browser.cookies[SESSION_COOKIE].encode()
    key = desk.view.session_key.hex()
    itsdangerous.TimestampSigner(key, digest_method=hashlib.sha256).unsign(signed)
    with pytest.raises(itsdangerous.BadSignature):
        itsdangerous.TimestampSigner(key).unsign(signed)
    session = _session(last)
    assert session["sign_in"] == {
        "sid": session["sign_in"]["sid"],  # type: ignore[index]
        "sub": "approver-1",
        "groups": ["approvers"],
        "level": "otp",
        "moment": session["sign_in"]["moment"],  # type: ignore[index]
    }
    # The payload altered without the key: the desk sees no session and sends the browser to sign in.
    value = person.browser.cookies[SESSION_COOKIE]
    payload, signature = value.split(".", 1)
    forged = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))
    forged["sign_in"]["groups"] = ["approvers", "operators"]
    person.browser.cookies[SESSION_COOKIE] = (
        base64.b64encode(json.dumps(forged).encode()).decode().rstrip("=") + "." + signature
    )
    refused = await person.browser.send("GET", person.review_url(ticket))
    assert refused.status_code == 303
    assert refused.headers["location"].startswith(f"{DESK_URL}/login?")


async def test_a_callback_without_a_sign_in_under_way_is_refused(desk: Desk) -> None:
    person = desk.person()
    response = await person.browser.send("GET", f"{DESK_URL}/callback?code=x&state=y")
    assert response.status_code == 400


# Sign-ins under way never disturb each other: an installed web app opened from a notice may load its start page and
# the notice's link at once, and each starts a sign-in.


async def _to_provider(person: DeskPerson, url: str) -> str:
    """Follow `url` until the desk sends the browser to the provider: the provider's address, not yet opened."""
    response = await person.browser.send("GET", url)
    while (location := str(response.url.join(response.headers["location"]))).startswith(DESK_URL):
        response = await person.browser.send("GET", location)
    return location


@pytest.mark.parametrize("notice_first", [True, False])
async def test_a_notices_link_signs_in_while_the_list_is_signing_in_too(notice_first: bool) -> None:
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person = desk.person()
        urls = [person.review_url(ticket), f"{DESK_URL}/approvals"]
        started = [await _to_provider(person, url) for url in (urls if notice_first else urls[::-1])]
        pages = [await person.browser.visit(provider) for provider in started]
        assert [page.status_code for page in pages] == [200, 200], [page.text for page in pages]
        assert {str(page.url) for page in pages} == set(urls)


async def test_a_sign_in_slower_than_the_session_still_completes(monkeypatch: pytest.MonkeyPatch) -> None:
    """The person may take longer at the provider than a finished sign-in stays fresh."""
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person = desk.person()
        provider = await _to_provider(person, person.review_url(ticket))
        now = time.time()
        with monkeypatch.context() as later:
            aged = int(now + SESSION_MAX_AGE.total_seconds() + 60)
            later.setattr(itsdangerous.TimestampSigner, "get_timestamp", lambda _self: aged)
            page = await person.browser.visit(provider)
        assert (page.status_code, str(page.url)) == (200, person.review_url(ticket)), page.text


async def test_a_sign_in_under_way_is_one_callbacks_and_bound_to_its_browser() -> None:
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person, other = desk.person(), desk.person()
        sent = await person.browser.send("GET", await _to_provider(person, person.review_url(ticket)))
        callback = sent.headers["location"]
        # Another browser, holding a sign-in of its own under way, cannot finish this one.
        await _to_provider(other, other.review_url(ticket))
        assert (await other.browser.send("GET", callback)).status_code == 400
        assert (await person.browser.send("GET", callback)).status_code == 303
        assert (await person.browser.send("GET", callback)).status_code == 400  # once


async def test_a_sign_in_under_way_does_not_finish_another() -> None:
    """The cookie of one sign-in under another's name: the state inside it is what counts."""
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person = desk.person()
        sent = await person.browser.send("GET", await _to_provider(person, person.review_url(ticket)))
        (name,) = [cookie for cookie in person.browser.cookies if cookie.startswith(SIGN_IN_COOKIE)]
        person.browser.cookies[f"{SIGN_IN_COOKIE}.forged"] = person.browser.cookies.pop(name)
        code = httpx.URL(sent.headers["location"]).params["code"]
        refused = await person.browser.send("GET", f"{DESK_URL}/callback?code={code}&state=forged")
        assert refused.status_code == 403


# A sign-in already held is never weakened by a sign-in the browser did not need (login CSRF): over the in-memory
# store.


def _level(person: DeskPerson) -> object:
    session = _session(f"{SESSION_COOKIE}={person.browser.cookies[SESSION_COOKIE]}")
    sign_in = session["sign_in"]
    assert isinstance(sign_in, dict)
    return sign_in["level"]


async def test_a_signed_in_browser_sent_to_sign_in_for_the_list_goes_straight_to_it() -> None:
    page, path = "list", "/approvals"
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person = desk.person()
        assert (await person.open(ticket, SignInScript(acr=PASSKEY_ACR))).status_code == 200
        asked = len(desk.idp.authorizations)
        response = await person.browser.send("GET", f"{DESK_URL}/login?next={page}")
        assert (response.status_code, response.headers["location"]) == (303, f"{DESK_URL}{path}")
        assert len(desk.idp.authorizations) == asked  # no new sign-in started
        assert _level(person) == "passkey"


async def test_a_weaker_sign_in_never_replaces_a_fresh_stronger_one() -> None:
    async with memory_desk() as desk:
        ticket = await desk.ticket()
        person = desk.person()
        assert (await person.open(ticket, SignInScript(acr=PASSKEY_ACR))).status_code == 200
        # Sent to sign in again, the provider vouches a weaker sign-in (its own session, say): the stronger is kept.
        desk.idp.script(SignInScript(acr=PASSWORD_ACR))
        page = await person.browser.visit(f"{DESK_URL}/login?ticket={ticket}")
        assert (page.status_code, str(page.url)) == (200, person.review_url(ticket))
        assert _level(person) == "passkey"


async def test_a_weaker_sign_in_replaces_a_stronger_one_no_longer_fresh() -> None:
    async with memory_desk() as desk:
        person = desk.person()
        desk.idp.script(SignInScript(acr=PASSKEY_ACR, auth_age=SESSION_MAX_AGE + timedelta(seconds=30)))
        assert (await person.browser.visit(f"{DESK_URL}/push")).status_code == 200
        assert _level(person) == "passkey"
        ticket = await desk.ticket()
        page = await person.open(ticket, SignInScript(acr=OTP_ACR))
        assert (page.status_code, str(page.url)) == (200, person.review_url(ticket))
        assert _level(person) == "otp"


# A provider that finishes a sign-in later than it proved the level (a page shown after the passkey, a password typed
# again later): with proved_at the proof's own time decides.

PROVED_AT = ProvedAt("proofs", frozenset({"key"}))
OTP_TIMED = AssuranceScale(
    (
        AssuranceLevel(PASSWORD, frozenset({PASSWORD_ACR})),
        AssuranceLevel(OTP, frozenset({OTP_ACR}), PROVED_AT),
        AssuranceLevel(PASSKEY, frozenset({PASSKEY_ACR}), PROVED_AT),
    )
)
PASSKEY_TIMED = AssuranceScale(
    (
        AssuranceLevel(PASSWORD, frozenset({PASSWORD_ACR})),
        AssuranceLevel(OTP, frozenset({OTP_ACR})),
        AssuranceLevel(PASSKEY, frozenset({PASSKEY_ACR}), PROVED_AT),
    )
)


def _proved(ago: timedelta, acr: str = OTP_ACR) -> SignInScript:
    """A sign-in that finished a second ago, its level proved `ago`."""
    return SignInScript(acr=acr, claims={"proofs": {"key": int(time.time() - ago.total_seconds()), "password": 1}})


FRESH_PROOF = timedelta(seconds=5)
OLD_PROOF = HUMAN.max_sign_in_age + timedelta(seconds=30)


async def test_an_old_proof_behind_a_new_auth_time_cannot_answer() -> None:
    async with sql_desk(OTP_TIMED) as desk:
        ticket = await desk.world.ticket()
        person = desk.person()
        assert await person.answer(ticket, "approve", _proved(OLD_PROOF)) == 403
        assert "sign-in-too-old" in person.browser.visited[-1].text
        # Plainly, for the level, then anew: each once. max_age would be met by the new auth_time.
        plain, level, anew = desk.idp.authorizations
        assert ("acr_values" in plain, "prompt" in plain, "prompt" in level) == (False, False, False)
        assert (anew["acr_values"], anew["prompt"]) == (OTP_ACR, "login")
        assert not any("max_age" in asked for asked in desk.idp.authorizations)


async def test_a_proof_made_anew_answers() -> None:
    async with sql_desk(OTP_TIMED) as desk:
        ticket = await desk.world.ticket()
        old, new = _proved(OLD_PROOF), _proved(FRESH_PROOF)
        assert await desk.person().answer(ticket, "approve", old, old, new) == 303


async def test_a_stronger_level_with_an_old_proof_is_asked_for_anew_by_prompt() -> None:
    """The requirement's own level names no proof time, but the provider reports a stronger one that does."""
    async with sql_desk(PASSKEY_TIMED) as desk:
        ticket = await desk.world.ticket()
        old, new = _proved(OLD_PROOF, PASSKEY_ACR), _proved(FRESH_PROOF, PASSKEY_ACR)
        assert await desk.person().answer(ticket, "approve", old, old, new) == 303
        assert desk.idp.authorizations[-1]["prompt"] == "login"


@pytest.mark.parametrize(
    ("claims", "refusal"),
    [
        pytest.param({}, "no-proof-time", id="no-claim"),
        pytest.param({"proofs": {"key": int(time.time()) + 3600}}, "future-proof-time", id="in-the-future"),
    ],
)
async def test_a_refused_proof_time_signs_nobody_in(claims: dict[str, object], refusal: str) -> None:
    async with sql_desk(OTP_TIMED) as desk:
        person = desk.person()
        page = await person.open(await desk.world.ticket(), SignInScript(claims=claims))
        assert page.status_code == 403
        assert refusal in page.text
        assert SESSION_COOKIE not in person.browser.cookies
