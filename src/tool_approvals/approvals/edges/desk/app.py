"""The minimal desk: a person signs in with the IdP at the level the requirement asks, reviews one Approval and
answers it, as the configured native surface.

GET /login?ticket=: authorization code + PKCE S256, nonce, acr_values = the effective minimum level's acr values (and
only once a sign-in asked for the level alone fell short, a whole new sign-in: max_age = its max_sign_in_age, or
prompt=login where a level that meets it has proved_at); the verifier, nonce, state and ticket wait in a signed cookie
of that sign-in's own until the callback (under_way). Only an approver may read a requirement (AnswerService.review),
so a browser without a sign-in first signs in plainly, to learn who it is; a sign-in that then falls short of the
requirement is sent back asking for the level, then once more for the level anew. GET /login?next=list with a sign-in
already held: a 303 straight to the list, starting no sign-in.
GET /callback: iss; aud and azp (if present) = client_id; nonce; acr on the scale; auth_time present and not in the
future; at a level with proved_at, a proof time present and not in the future; sign-in moment = the earliest of
auth_time, that proof time and the receipt. Session (HMAC-SHA-256 signed, Secure, HttpOnly, SameSite=Lax,
Max-Age the longest sign-in age a requirement may allow): sid, sub, groups, level, moment, and the
proved_at that moment was measured under: once the setting differs, the sign-in no longer counts. A new sign-in never
replaces a still-fresh one (younger than that Max-Age) of a higher level: a sign-in a third party started (login CSRF)
cannot weaken a stepped-up one. A sign-in that asked for the level anew and still falls short of the requirement is
refused here.
GET /approvals/{ticket}: the review when the session qualifies, else /login; words and arguments as escaped text.
POST /approvals/{ticket}: verdict, comment, digest, form_token → AnswerService.answer.
Both answer with Cache-Control: no-store, so no cache keeps a review or an answer.
GET /approvals (with a WaitingList): the list, the desk's one home page: the Waiting Approvals the signed-in
approver may answer here, each linking to its review; without a sign-in, a plain sign-in first (/login?next=list).
GET / is a 303 to it. Neither needs a step-up: they answer nothing. Every page's nav links to the list (and, with
push, its notices section).
With push (a Web Push channel configured; the desk then needs the list), the list also holds the notices section:
it loads /desk.js, which registers the service worker /push/desk-sw.js under its default scope /push/ (so it
controls no page of the desk) and POSTs the browser's subscription to /push/subscriptions (DELETE removes it), again
on each visit while subscribed, which renews it. Both requests are JSON (Content-Type application/json) and carry
the push token (an HMAC over the session); without push these routes are 404. GET /push, where the notices used to
be a page of their own, is a 303 to the list's notices section, so an app installed from it opens the list.
With push, the list also links the web app manifest, GET /manifest.webmanifest, so the desk can be installed as a
web app (on iOS and iPadOS, Web Push reaches only an installed one): id and scope the desk's own base path,
start_url the list, display standalone, and the configured icons (else the desk's own), each served at
/icons/{index}; the list names one PNG of them its apple-touch-icon. iOS opens an app added to the Home Screen at
the page it was added from, whatever start_url says: /, /approvals and /push all end on the list, so the installed
app opens there whichever of them it was added from. Neither the manifest nor the icons need a sign-in: a browser
fetches the manifest without credentials, and they hold nothing of anyone's. Where the browser offers no push
(Safari in a tab on iOS), desk.js reveals the notices section's hint to add the desk to the Home Screen instead.
Every response carries a Content-Security-Policy from CONTENT_SECURITY_POLICY: PageKind.PUSH (first-party script,
a worker, same-origin requests, the desk's own manifest and its icons) for the list and the service worker's
script when push is offered and they are served (200), PageKind.PLAIN (no script at all) for every other response,
the review and the answer above all. The list is the only page that loads a script or links the manifest.
"""

import base64
import binascii
import functools
import hashlib
import json
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from http import HTTPStatus
from typing import Any, Final, cast
from urllib.parse import urlencode, urlsplit

import httpx
import itsdangerous
from authlib.integrations.starlette_client import OAuth, OAuthError  # type: ignore[import-untyped]
from joserfc.errors import JoseError
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import BaseRoute, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from tool_approvals.approvals.app.answers import AnswerService, ApprovalDetail
from tool_approvals.approvals.app.ports import StoreUnavailable
from tool_approvals.approvals.app.push import PushDesk, PushRefusal, SubscriptionKeys
from tool_approvals.approvals.app.waiting import WaitingList
from tool_approvals.approvals.domain.answer import Verdict
from tool_approvals.approvals.domain.approval import State
from tool_approvals.approvals.edges.desk import pages
from tool_approvals.approvals.edges.desk.sign_in import Client, SignIn, from_session, sign_in_of, to_session
from tool_approvals.approvals.edges.desk.tokens import form_token, form_token_ok, push_token, push_token_ok
from tool_approvals.approvals.edges.desk.under_way import SignInsUnderWay
from tool_approvals.config.views import DeskView, IdpView
from tool_approvals.kernel.names import Digest, Ticket, is_ticket
from tool_approvals.kernel.requirements import AnswerError, AnswerFacts, AssuranceScale, Requirement, qualify


class PageKind(StrEnum):
    """Which Content-Security-Policy a desk response carries."""

    PLAIN = "plain"  # every response but the two below: no script at all
    # The list (with push) and the service worker's script: first-party script, a worker, same-origin requests, and
    # the desk's own manifest and icons.
    PUSH = "push"


class _Asked(StrEnum):
    """What a sign-in asked of the provider, weakest first: each step up asks for the next, and the last is refused."""

    NOTHING = "nothing"  # a plain sign-in: who is it?
    # The level (acr_values). First, because max_age makes a provider discard its whole session once it is older: it
    # then asks for every weaker level again before this one (a password, then the passkey). Nothing rests on what
    # was asked: every sign-in's acr and times are checked against the requirement when it comes back.
    LEVEL = "level"
    LEVEL_ANEW = "level-anew"  # the level by a whole new sign-in, for a provider that reused an earlier one for it


_POLICY_START: Final = ("default-src 'none'",)
_SCRIPTS: Final = ("script-src 'self'", "worker-src 'self'", "connect-src 'self'")
# The list links the manifest (with push); the browser fetches its icons under the page's img-src.
_WEB_APP: Final = ("manifest-src 'self'", "img-src 'self'")
_POLICY_REST: Final = ("style-src 'self'", "form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'")
# The desk's one home for its policies. Never 'unsafe-inline' or another origin: the notices section's values travel as
# data attributes, and its scripts are the package's own. With push, the list is the one scripted page that also shows
# what an agent wrote (principal, server, tool), so there its escaping carries the weight: Jinja autoescape and the
# `visible` filter, never `|safe` or a filter that returns Markup. Every response also carries NOSNIFF, so no desk
# response that is not served as JavaScript can be loaded as a script.
CONTENT_SECURITY_POLICY: Final[Mapping[PageKind, str]] = {
    PageKind.PLAIN: "; ".join((*_POLICY_START, *_POLICY_REST)),
    PageKind.PUSH: "; ".join((*_POLICY_START, *_SCRIPTS, *_WEB_APP, *_POLICY_REST)),
}
NOSNIFF: Final = ("x-content-type-options", "nosniff")
SESSION_COOKIE: Final = "desk_session"
STYLESHEET_PATH: Final = "/desk.css"
SCRIPT_PATH: Final = "/desk.js"
LIST_PATH: Final = "/approvals"
_CALLBACK_PATH: Final = "/callback"
PUSH_PATH: Final = "/push"  # a 303 to NOTICES: the notices were once a page of their own here
NOTICES: Final = f"{LIST_PATH}#notices"  # the list's notices section
# The worker's default scope is its script's directory, SERVICE_WORKER_SCOPE: no page of the desk lies under it,
# so the worker controls none of them (and no Service-Worker-Allowed header widens it).
SERVICE_WORKER_SCOPE: Final = f"{PUSH_PATH}/"
SERVICE_WORKER_PATH: Final = f"{SERVICE_WORKER_SCOPE}desk-sw.js"
SUBSCRIPTIONS_PATH: Final = "/push/subscriptions"
MANIFEST_PATH: Final = "/manifest.webmanifest"
ICONS_PATH: Final = "/icons"
MANIFEST_MEDIA_TYPE: Final = "application/manifest+json"
# The paths whose served (200) responses carry PageKind.PUSH with push: the list and the service worker's script.
_SCRIPTED: Final = frozenset({LIST_PATH, SERVICE_WORKER_PATH})
JAVASCRIPT: Final = "text/javascript"  # RFC 9239
_IDP: Final = "idp"  # the one Authlib client's name (its state keys in the session carry it)
# In a sign-in under way (SignInsUnderWay): what it is for (a ticket's review, or the list, which answers nothing:
# "next" = "list"), and what it asked the provider for ("asked", an _Asked).
_LOGIN: Final = "login"
_NEXT_LIST: Final = "list"
_SIGN_IN: Final = "sign_in"  # the session key of the sign-in
_DIGEST_BYTES: Final = 32
_NO_STORE: Final = {"cache-control": "no-store"}
# A sign-in that falls short of these may be sent to sign in again, asking for the requirement.
_STEP_UP: Final = frozenset({AnswerError.ASSURANCE_TOO_LOW, AnswerError.SIGN_IN_TOO_OLD})
_STATUS: Final[Mapping[AnswerError, int]] = {
    AnswerError.UNKNOWN_TICKET: 404,
    AnswerError.DIGEST_MISMATCH: 409,
    AnswerError.ALREADY_ANSWERED: 409,
    AnswerError.PAST_DEADLINE: 409,
}  # every other refusal: 403
_PUSH_STATUS: Final[Mapping[PushRefusal, int]] = {
    PushRefusal.MALFORMED: 400,
    PushRefusal.UNKNOWN_SUBSCRIPTION: 404,
}  # every other refusal: 403
_TITLES: Final[Mapping[int, str]] = {
    400: "Not understood",
    403: "Not allowed",
    404: "Not found",
    409: "Not answered",
    415: "Not understood",
    502: "Sign-in unavailable",
    503: "Try again",
}


def desk_app(  # noqa: PLR0913, PLR0917 (milestone 3 adds the list and push)
    answers: AnswerService,
    desk: DeskView,
    idp: IdpView,
    scale: AssuranceScale,
    waiting: WaitingList | None = None,
    push: PushDesk | None = None,
) -> Starlette:
    """The desk on the approvers' listener, answering as `desk.surface`. `waiting` serves the list of Approvals the
    signed-in approver may answer; `push` (with a Web Push channel configured) lets them register for notices, and
    needs `waiting`: the list holds the notices section, and a notice without a link of the desk's opens it.
    Raises ValueError for `push` without `waiting`."""
    if push is not None and waiting is None:
        raise ValueError("a desk offering push must serve the list (pass waiting)")
    routes = _Desk(answers, desk, idp, scale, listed=waiting is not None, pushed=push is not None)
    served: list[BaseRoute] = [
        Route("/login", routes.login, methods=["GET"]),
        Route(_CALLBACK_PATH, routes.callback, methods=["GET"]),
        Route("/approvals/{ticket}", routes.review, methods=["GET"]),
        Route("/approvals/{ticket}", routes.answer, methods=["POST"]),
        Route(STYLESHEET_PATH, _stylesheet, methods=["GET"]),
    ]
    if waiting is not None:
        served += [
            Route("/", routes.home, methods=["GET"]),
            Route(LIST_PATH, functools.partial(routes.waiting, waiting, push), methods=["GET"]),
        ]
    if push is not None:
        served += [
            Route(PUSH_PATH, routes.notices, methods=["GET"]),
            Route(SCRIPT_PATH, _script, methods=["GET"]),
            Route(SERVICE_WORKER_PATH, _service_worker, methods=["GET"]),
            Route(SUBSCRIPTIONS_PATH, functools.partial(routes.subscribe, push), methods=["POST"]),
            Route(SUBSCRIPTIONS_PATH, functools.partial(routes.unsubscribe, push), methods=["DELETE"]),
            *_web_app_routes(desk),
        ]
    return Starlette(
        routes=served,
        middleware=[
            Middleware(_ContentSecurityPolicy, scripted=frozenset() if push is None else _SCRIPTED),
            # No sign-in older than session_max_age can answer anything, so no cookie needs to live longer.
            Middleware(_Sessions, secret_key=desk.session_key.hex(), max_age=desk.session_max_age),
        ],
        exception_handlers={HTTPException: routes.stopped, 500: routes.failed},
    )


class _Sessions(SessionMiddleware):
    """Starlette's signed-cookie sessions in SESSION_COOKIE (Secure, HttpOnly, SameSite=Lax), signed with
    HMAC-SHA-256 instead of itsdangerous's SHA-1 default."""

    def __init__(self, app: ASGIApp, *, secret_key: str, max_age: timedelta) -> None:
        super().__init__(
            app,
            secret_key,
            session_cookie=SESSION_COOKIE,
            max_age=int(max_age.total_seconds()),
            same_site="lax",
            https_only=True,  # the Secure attribute; HttpOnly is always set
        )
        self.signer = itsdangerous.TimestampSigner(secret_key, digest_method=hashlib.sha256)


class _ContentSecurityPolicy:
    """Sets the desk's Content-Security-Policy on every HTTP response: PageKind.PUSH on a 200 for a path in
    `scripted`, PageKind.PLAIN on every other, replacing any policy a route set; and NOSNIFF on every one."""

    def __init__(self, app: ASGIApp, *, scripted: frozenset[str]) -> None:
        self._app = app
        self._scripted = scripted

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        async def with_policy(message: Message) -> None:
            if message["type"] == "http.response.start":
                scripted = message["status"] == HTTPStatus.OK and scope["path"] in self._scripted
                policy = CONTENT_SECURITY_POLICY[PageKind.PUSH if scripted else PageKind.PLAIN]
                replaced = {b"content-security-policy", NOSNIFF[0].encode()}
                headers = [(name, value) for name, value in message.get("headers", []) if name not in replaced]
                headers.append((b"content-security-policy", policy.encode()))
                headers.append((NOSNIFF[0].encode(), NOSNIFF[1].encode()))
                message = {**message, "headers": headers}
            await send(message)

        await self._app(scope, receive, with_policy)


def _web_app_routes(desk: DeskView) -> list[BaseRoute]:
    """The web app manifest and its icons (the configured ones, else the desk's own), each at /icons/{index}."""
    base = desk.public_url.rstrip("/")
    icons = pages.web_app_icons(desk.web_app)
    manifest = json.dumps(
        {
            # The installed app's identity: the desk's base path, so it stays one app if start_url ever moves.
            "id": f"{base}/",
            "name": desk.web_app.name,
            "short_name": desk.web_app.name,
            # The list, which holds the notices section: the installed app opens where it can register for push.
            # The scope is the desk's base path, so a notice's review opens inside the app too.
            "start_url": f"{base}{LIST_PATH}",
            "scope": f"{base}/",
            "display": "standalone",
            "icons": [
                {"src": _icon_url(base, index), "sizes": icon.sizes, "type": icon.media_type}
                for index, icon in enumerate(icons)
            ],
        }
    ).encode()

    async def manifest_route(_request: Request) -> Response:
        return Response(manifest, media_type=MANIFEST_MEDIA_TYPE)

    async def icon_route(request: Request) -> Response:
        index: int = request.path_params["index"]
        if index >= len(icons):
            raise HTTPException(404, "No such icon.")
        return Response(icons[index].content, media_type=icons[index].media_type)

    return [
        Route(MANIFEST_PATH, manifest_route, methods=["GET"]),
        Route(f"{ICONS_PATH}/{{index:int}}", icon_route, methods=["GET"]),
    ]


def _with_session(request: Request, session: dict[str, object]) -> Request:
    """`request` with `session` in place of the browser's session: Authlib keeps a sign-in's state there."""
    return Request({**request.scope, "session": session}, request.receive)


def _icon_url(base: str, index: int) -> str:
    return f"{base}{ICONS_PATH}/{index}"


async def _stylesheet(_request: Request) -> Response:
    return Response(pages.STYLESHEET, media_type="text/css")


async def _script(_request: Request) -> Response:
    return Response(pages.SCRIPT, media_type=JAVASCRIPT)


async def _service_worker(_request: Request) -> Response:
    return Response(pages.SERVICE_WORKER, media_type=JAVASCRIPT)


class _Desk:
    def __init__(  # noqa: PLR0913 (the desk app's own arguments)
        self,
        answers: AnswerService,
        desk: DeskView,
        idp: IdpView,
        scale: AssuranceScale,
        *,
        listed: bool,
        pushed: bool,
    ) -> None:
        """`listed`: the desk serves the list, which a plain sign-in may then be for; `pushed`: the list holds the
        notices section."""
        self._answers = answers
        self._desk = desk
        self._scale = scale
        # The pages a plain sign-in may be for ("next"), and where it comes back to.
        self._next: dict[str, str] = {_NEXT_LIST: LIST_PATH} if listed else {}
        self._client = Client(idp.issuer, idp.client_id, idp.groups_claim)
        self._base = desk.public_url.rstrip("/")
        self._under_way = SignInsUnderWay(desk.session_key, f"{urlsplit(self._base).path}{_CALLBACK_PATH}")
        # Every page's navigation: the list, and its notices section with push (None without the list).
        notices = f"{self._base}{NOTICES}" if pushed else None
        self._nav = pages.Nav(f"{self._base}{LIST_PATH}", notices) if listed else None
        oauth = OAuth()
        self._idp: Any = oauth.register(
            name=_IDP,
            client_id=idp.client_id,
            client_secret=idp.client_secret,
            server_metadata_url=f"{idp.issuer.rstrip('/')}/.well-known/openid-configuration",
            client_kwargs={"scope": "openid", "code_challenge_method": "S256"},
        )

    # GET /login?ticket= or /login?next=list
    async def login(self, request: Request) -> Response:
        page = request.query_params.get("next", "")
        if page in self._next:
            if self._signed_in(request) is not None:
                # Already signed in: never a new sign-in that could replace this one (login CSRF).
                return self._see(self._next[page])
            # The list answers nothing: a plain sign-in, to learn who it is.
            return await self._authorize(request, {"next": page, "asked": _Asked.NOTHING}, {})
        ticket = _ticket(request.query_params.get("ticket", ""))
        sign_in = self._signed_in(request)
        detail = None if sign_in is None else await self._review(sign_in, ticket)
        if detail is AnswerError.UNKNOWN_TICKET:
            raise _refusal(detail)
        # Without a sign-in (or as one no approver of it), the requirement cannot be read: sign in plainly first.
        if isinstance(detail, ApprovalDetail):
            return await self._step_up(request, detail, _Asked.LEVEL)
        return await self._authorize(request, {"ticket": ticket, "asked": _Asked.NOTHING}, {})

    async def _step_up(self, request: Request, detail: ApprovalDetail, asked: _Asked) -> Response:
        """Start a sign-in for `detail`'s review, asking the provider for `asked`."""
        asks = self._asks(detail.effective, asked)
        return await self._authorize(request, {"ticket": detail.ticket, "asked": asked}, asks)

    async def _authorize(self, request: Request, login: Mapping[str, str], asks: Mapping[str, str]) -> Response:
        state = secrets.token_urlsafe(24)
        attempt: dict[str, object] = {_LOGIN: dict(login)}
        try:
            sent = cast(
                "Response",
                await self._idp.authorize_redirect(
                    _with_session(request, attempt), f"{self._base}{_CALLBACK_PATH}", state=state, **asks
                ),
            )
        except httpx.HTTPError as failed:
            raise HTTPException(502, "The identity provider did not answer.") from failed
        self._under_way.keep(sent, state, attempt)
        return sent

    def _asks(self, requirement: Requirement, asked: _Asked) -> dict[str, str]:
        """acr_values for `requirement`'s minimum level, and with LEVEL_ANEW what makes the provider sign the person
        in anew: max_age for the requirement's sign-in age, or prompt=login where a level that meets it has proved_at
        (a provider measures max_age from auth_time, so one that is newer than the proof would reuse the old proof)."""
        rank = self._scale.rank(requirement.min_assurance)
        if rank is None:  # a snapshot naming a level since removed: no sign-in can qualify
            raise HTTPException(403, "Its assurance level is not configured.")
        sufficient = self._scale.levels[rank:]
        asks = {"acr_values": " ".join(sorted(sufficient[0].acr))}
        if asked is _Asked.LEVEL_ANEW and any(level.proved_at is not None for level in sufficient):
            asks["prompt"] = "login"
        elif asked is _Asked.LEVEL_ANEW:
            asks["max_age"] = str(int(requirement.max_sign_in_age.total_seconds()))
        return asks

    # GET /callback
    async def callback(self, request: Request) -> Response:
        state = request.query_params.get("state", "")
        attempt = self._under_way.find(request, state)
        login = None if attempt is None else attempt.get(_LOGIN)
        if attempt is None or not isinstance(login, dict):
            raise HTTPException(400, "No sign-in is under way: open the approval's link again.")
        try:
            finished = await self._finish(request, attempt, login)
        except HTTPException as stop:
            finished = await self.stopped(request, stop)
        self._under_way.drop(finished, state)
        return finished

    async def _finish(self, request: Request, attempt: dict[str, object], login: Mapping[str, object]) -> Response:
        """The sign-in `attempt` started, back from the provider: where it leads, or the refusal it raises."""
        page = self._next.get(str(login.get("next", "")))
        ticket = None if page is not None else _ticket(str(login.get("ticket", "")))
        claims = await self._verified_claims(_with_session(request, attempt))
        received = datetime.now(UTC)
        sign_in = sign_in_of(claims, self._client, self._scale, received, secrets.token_urlsafe(18))
        if not isinstance(sign_in, SignIn):
            raise HTTPException(403, f"The sign-in was refused ({sign_in}).")
        held = self._signed_in(request)
        if held is not None and self._outranks(held, sign_in, received):
            sign_in = held  # a weaker sign-in never replaces a fresh, stronger one (login CSRF)
        else:
            request.session[_SIGN_IN] = to_session(sign_in)  # a new sign-in, a new sid
        if ticket is None:  # a sign-in for the list
            return self._see(cast("str", page))
        detail = await self._detail(sign_in, ticket)
        refused = self._qualify(sign_in, detail)
        if refused is None:
            return self._see(f"/approvals/{ticket}")
        asked = login.get("asked")
        if refused in _STEP_UP and asked == _Asked.NOTHING:
            return await self._step_up(request, detail, _Asked.LEVEL)
        if refused in _STEP_UP and asked == _Asked.LEVEL:
            return await self._step_up(request, detail, _Asked.LEVEL_ANEW)
        raise _refusal(refused)  # it asked for the level anew and still fell short: never ask in a loop

    def _outranks(self, held: SignIn, new: SignIn, at: datetime) -> bool:
        """Whether `held` is still fresh at `at` (younger than the session's max age, the longest sign-in age a
        requirement may allow) and of a higher level than `new`."""
        held_rank, new_rank = self._scale.rank(held.level), self._scale.rank(new.level)
        fresh = at - held.moment < self._desk.session_max_age
        return fresh and held_rank is not None and (new_rank is None or held_rank > new_rank)

    async def _verified_claims(self, request: Request) -> dict[str, object]:
        """The ID token's claims once Authlib has checked the state, exchanged the code with the PKCE verifier,
        and verified the token's signature (the IdP's keys), expiry and nonce. claims_options={} leaves iss, aud
        and azp to sign_in_of, which checks them against the configuration, not the discovery document."""
        try:
            token = await self._idp.authorize_access_token(request, claims_options={})
        except (OAuthError, JoseError) as refused:
            raise HTTPException(403, "The identity provider's answer did not check out.") from refused
        except httpx.HTTPError as failed:
            raise HTTPException(502, "The identity provider did not answer.") from failed
        claims = token.get("userinfo") if isinstance(token, dict) else None
        if not isinstance(claims, dict):
            raise HTTPException(403, "The identity provider sent no ID token.")
        return claims

    # GET /approvals/{ticket}
    async def review(self, request: Request) -> Response:
        ticket = _ticket(request.path_params["ticket"])
        sign_in = self._signed_in(request)
        if sign_in is None:
            return self._see(f"/login?{urlencode({'ticket': ticket})}")
        detail = await self._detail(sign_in, ticket)
        refused = self._qualify(sign_in, detail)
        if refused in _STEP_UP:
            return self._see(f"/login?{urlencode({'ticket': ticket})}")
        if refused is not None:
            raise _refusal(refused)
        token = form_token(self._desk.form_key, sign_in.sid, detail.ticket, detail.digest)
        return HTMLResponse(
            pages.review_page(
                detail,
                now=datetime.now(UTC),
                stylesheet=f"{self._base}{STYLESHEET_PATH}",
                action=f"{self._base}/approvals/{ticket}",
                digest=base64.urlsafe_b64encode(detail.digest).decode(),
                form_token=token if detail.state is State.WAITING else None,
                nav=self._nav,
            ),
            headers=_NO_STORE,
        )

    # POST /approvals/{ticket}
    async def answer(self, request: Request) -> Response:
        ticket = _ticket(request.path_params["ticket"])
        sign_in = self._signed_in(request)
        if sign_in is None:
            raise HTTPException(403, "Not signed in: open the approval's link again.")
        async with request.form() as form:
            fields = [form.get(name) for name in ("verdict", "comment", "digest", "form_token")]
        verdict, comment, shown, token = (value if isinstance(value, str) else None for value in fields)
        digest = _digest(shown)
        if digest is None or token is None:
            raise HTTPException(400, "The form was incomplete.")
        if not form_token_ok(self._desk.form_key, sign_in.sid, ticket, digest, token):
            raise HTTPException(403, "The form did not come from this sign-in's page.")
        if verdict not in {Verdict.APPROVE, Verdict.REFUSE}:
            raise HTTPException(400, "Approve or refuse.")
        if comment is not None and "\x00" in comment:  # Postgres text cannot hold a NUL
            raise HTTPException(400, "The comment holds a character that cannot be kept.")
        try:
            refused = await self._answers.answer(
                ticket, self._facts(sign_in), Verdict(verdict), comment or None, digest
            )
        except StoreUnavailable as failed:
            raise HTTPException(503, "The answer could not be recorded just now.") from failed
        if refused is not None:
            raise _refusal(refused)
        seen = self._see(f"/approvals/{ticket}")
        seen.headers.update(_NO_STORE)
        return seen

    # GET /
    async def home(self, _request: Request) -> Response:
        return self._see(LIST_PATH)

    # GET /approvals
    async def waiting(self, waiting: WaitingList, push: PushDesk | None, request: Request) -> Response:
        sign_in = self._signed_in(request)
        if sign_in is None:
            return self._see(f"/login?{urlencode({'next': _NEXT_LIST})}")
        try:
            rows = await waiting.for_viewer(sign_in.groups)
        except StoreUnavailable as failed:
            raise HTTPException(503, "The list could not be read just now.") from failed
        page = pages.list_page(
            rows,
            now=datetime.now(UTC),
            stylesheet=f"{self._base}{STYLESHEET_PATH}",
            review_base=f"{self._base}{LIST_PATH}",
            nav=cast("pages.Nav", self._nav),  # the list is served only with a nav to it
            push=None if push is None else self._push_offer(push, sign_in),
            web_app=None if push is None else self._web_app(),
        )
        return HTMLResponse(page, headers=_NO_STORE)

    def _push_offer(self, push: PushDesk, sign_in: SignIn) -> pages.PushOffer:
        return pages.PushOffer(
            script=f"{self._base}{SCRIPT_PATH}",
            service_worker=f"{self._base}{SERVICE_WORKER_PATH}",
            service_worker_scope=f"{self._base}{SERVICE_WORKER_SCOPE}",
            subscriptions=f"{self._base}{SUBSCRIPTIONS_PATH}",
            application_server_key=push.application_server_key,
            token=push_token(self._desk.form_key, sign_in.sid),
        )

    def _web_app(self) -> pages.WebApp:
        touch_icon = pages.touch_icon(pages.web_app_icons(self._desk.web_app))
        return pages.WebApp(
            manifest=f"{self._base}{MANIFEST_PATH}",
            touch_icon=None if touch_icon is None else _icon_url(self._base, touch_icon),
        )

    # GET /push
    async def notices(self, _request: Request) -> Response:
        return self._see(NOTICES)

    # POST /push/subscriptions
    async def subscribe(self, push: PushDesk, request: Request) -> Response:
        sign_in, body = await self._push_request(request)
        keys = _subscription_keys(body)
        if keys is None:
            raise _push_refusal(PushRefusal.MALFORMED)
        try:
            refused = await push.registrations.register(sign_in.sub, sign_in.groups, keys)
        except StoreUnavailable as failed:
            raise HTTPException(503, "The subscription could not be kept just now.") from failed
        return _pushed(refused)

    # DELETE /push/subscriptions
    async def unsubscribe(self, push: PushDesk, request: Request) -> Response:
        sign_in, body = await self._push_request(request)
        endpoint = body.get("endpoint")
        if not isinstance(endpoint, str):
            raise _push_refusal(PushRefusal.MALFORMED)
        try:
            refused = await push.registrations.unregister(sign_in.sub, endpoint)
        except StoreUnavailable as failed:
            raise HTTPException(503, "The subscription could not be removed just now.") from failed
        return _pushed(refused)

    async def _push_request(self, request: Request) -> tuple[SignIn, dict[str, object]]:
        """The sign-in and the JSON body of a push request whose token checks out; else the
        refusal: 403 without a sign-in or with a token not of this session, 415 for a body that is not JSON by its
        Content-Type, 400 for one that does not parse as a JSON object."""
        sign_in = self._signed_in(request)
        if sign_in is None:
            raise HTTPException(403, "Not signed in: open the list again.")
        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            raise HTTPException(415, "Send the subscription as application/json.")
        try:
            body = json.loads(await request.body())
        except (ValueError, UnicodeDecodeError) as unreadable:
            raise HTTPException(400, "The request was not JSON.") from unreadable
        if not isinstance(body, dict):
            raise HTTPException(400, "The request was not a JSON object.")
        token = body.get("form_token")
        if not isinstance(token, str) or not push_token_ok(self._desk.form_key, sign_in.sid, token):
            raise HTTPException(403, "The request did not come from this sign-in's page.")
        return sign_in, body

    def _signed_in(self, request: Request) -> SignIn | None:
        return from_session(request.session.get(_SIGN_IN), self._client, self._scale)

    def _facts(self, sign_in: SignIn) -> AnswerFacts:
        return AnswerFacts(
            surface=self._desk.surface.name,
            approver=sign_in.sub,
            approver_groups=sign_in.groups,
            assurance=sign_in.level,
            sign_in_moment=sign_in.moment,
        )

    async def _review(self, sign_in: SignIn, ticket: Ticket) -> ApprovalDetail | AnswerError:
        """AnswerService.review, with the store's failure as the 503 page."""
        try:
            return await self._answers.review(sign_in.groups, ticket)
        except StoreUnavailable as failed:
            raise HTTPException(503, "The approval could not be read just now.") from failed

    async def _detail(self, sign_in: SignIn, ticket: Ticket) -> ApprovalDetail:
        detail = await self._review(sign_in, ticket)
        if not isinstance(detail, ApprovalDetail):
            raise _refusal(detail)
        return detail

    def _qualify(self, sign_in: SignIn, detail: ApprovalDetail) -> AnswerError | None:
        """Why `sign_in` may not answer `detail` now, or None when it may."""
        at = datetime.now(UTC)
        refused = qualify(self._facts(sign_in), detail.effective, self._desk.surface, self._scale, at)
        return refused if isinstance(refused, AnswerError) else None

    def _see(self, path: str) -> Response:
        return RedirectResponse(f"{self._base}{path}", 303)

    async def stopped(self, _request: Request, stop: Exception) -> Response:
        """The page for an HTTPException a route (or Starlette's routing) raised."""
        if not isinstance(stop, HTTPException):  # pragma: no cover - Starlette routes only HTTPException here
            raise stop
        return self._page(stop.status_code, stop.detail, stop.headers)

    async def failed(self, _request: Request, _error: Exception) -> Response:
        """The page for a failure no route handled. Starlette answers it outside every middleware, so the page
        carries the policy itself."""
        return self._page(
            500,
            "The desk could not finish this request.",
            {"content-security-policy": CONTENT_SECURITY_POLICY[PageKind.PLAIN], NOSNIFF[0]: NOSNIFF[1]},
        )

    def _page(self, status: int, message: str, headers: Mapping[str, str] | None = None) -> Response:
        title = _TITLES.get(status, "Something went wrong")
        page = pages.message_page(title, message, stylesheet=f"{self._base}{STYLESHEET_PATH}", nav=self._nav)
        return HTMLResponse(page, status, headers=headers)


def _ticket(text: str) -> Ticket:
    if not is_ticket(text):
        raise HTTPException(404, "No such approval.")
    return Ticket(text)


def _refusal(refused: AnswerError) -> HTTPException:
    return HTTPException(_STATUS.get(refused, 403), f"This approval cannot be answered here ({refused}).")


def _push_refusal(refused: PushRefusal) -> HTTPException:
    return HTTPException(_PUSH_STATUS.get(refused, 403), f"Not kept ({refused}).")


def _pushed(refused: PushRefusal | None) -> Response:
    if refused is not None:
        raise _push_refusal(refused)
    return Response(status_code=204, headers=_NO_STORE)


def _subscription_keys(body: Mapping[str, object]) -> SubscriptionKeys | None:
    """The browser's PushSubscription as a request carried it: {"endpoint", "keys": {"p256dh", "auth"}}, the keys
    base64url (padded or not); None for any other shape. The lengths are PushRegistrations' to check."""
    endpoint, keys = body.get("endpoint"), body.get("keys")
    if not isinstance(endpoint, str) or not isinstance(keys, dict):
        return None
    p256dh, auth = _base64url(keys.get("p256dh")), _base64url(keys.get("auth"))
    if p256dh is None or auth is None:
        return None
    return SubscriptionKeys(endpoint, p256dh, auth)


def _base64url(value: object) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.urlsafe_b64decode(value.encode("ascii") + b"=" * (-len(value) % 4))
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None


def _digest(text: str | None) -> Digest | None:
    """The digest a form carried (base64url of 32 bytes), or None."""
    if text is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(text.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    return Digest(raw) if len(raw) == _DIGEST_BYTES else None
