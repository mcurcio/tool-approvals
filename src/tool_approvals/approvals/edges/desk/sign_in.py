"""What the desk takes from an ID token whose signature, expiry and nonce Authlib has checked: the sign-in it
vouches, or why the desk refuses it. And the sign-in as the session cookie holds it."""

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from tool_approvals.kernel.names import ApproverId, AssuranceName
from tool_approvals.kernel.requirements import AssuranceScale, GroupRef, ProvedAt


class ClaimRefusal(StrEnum):
    WRONG_ISSUER = "wrong-issuer"
    WRONG_AUDIENCE = "wrong-audience"
    WRONG_AUTHORIZED_PARTY = "wrong-authorized-party"
    NO_SUBJECT = "no-subject"
    ACR_NOT_ON_SCALE = "acr-not-on-scale"
    NO_AUTH_TIME = "no-auth-time"
    FUTURE_AUTH_TIME = "future-auth-time"
    NO_PROOF_TIME = "no-proof-time"
    FUTURE_PROOF_TIME = "future-proof-time"


@dataclass(frozen=True, slots=True)
class SignIn:
    """One sign-in at the IdP, as the desk vouches it."""

    sid: str  # this sign-in's session id: a form token is bound to it
    sub: ApproverId
    groups: frozenset[GroupRef]
    level: AssuranceName
    moment: datetime  # the sign-in moment: the earliest of auth_time, the level's proof time and the desk's receipt
    proved_at: ProvedAt | None = None  # where that proof time was read; None: the level names none


@dataclass(frozen=True, slots=True)
class Client:
    """Who the desk is at the IdP."""

    issuer: str
    client_id: str
    groups_claim: str


def sign_in_of(  # noqa: PLR0911 (one refusal per checked claim, in the frozen page's order)
    claims: Mapping[str, object], client: Client, scale: AssuranceScale, receipt: datetime, sid: str
) -> SignIn | ClaimRefusal:
    """The sign-in `claims` vouch, received at `receipt`, or the first refusal, in order: iss is the configured
    issuer; aud is client_id (alone); azp, if present, is client_id; sub present; acr a value of a level on the
    scale; auth_time present and not after `receipt`; at a level with proved_at, a proof time present and not after
    `receipt`. Groups are the values of the configured groups claim (none
    when it is not a list of strings)."""
    if claims.get("iss") != client.issuer:
        return ClaimRefusal.WRONG_ISSUER
    if claims.get("aud") not in (client.client_id, [client.client_id]):
        return ClaimRefusal.WRONG_AUDIENCE
    if "azp" in claims and claims["azp"] != client.client_id:
        return ClaimRefusal.WRONG_AUTHORIZED_PARTY
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        return ClaimRefusal.NO_SUBJECT
    acr = claims.get("acr")
    level = scale.level_of_acr(acr) if isinstance(acr, str) else None
    if level is None:
        return ClaimRefusal.ACR_NOT_ON_SCALE
    auth_time = _instant(claims.get("auth_time"))
    if auth_time is None:
        return ClaimRefusal.NO_AUTH_TIME
    if auth_time > receipt:
        return ClaimRefusal.FUTURE_AUTH_TIME
    moment = min(auth_time, receipt)
    proved_at = scale.proved_at(level)
    if proved_at is not None:
        proof_time = _proof_time(claims.get(proved_at.claim), proved_at.keys)
        if proof_time is None:
            return ClaimRefusal.NO_PROOF_TIME
        if proof_time > receipt:
            return ClaimRefusal.FUTURE_PROOF_TIME
        moment = min(moment, proof_time)
    groups = _groups(claims.get(client.groups_claim), client)
    return SignIn(sid, ApproverId(sub), groups, level, moment, proved_at)


def _proof_time(value: object, keys: frozenset[str]) -> datetime | None:
    """The latest moment `value` holds under `keys`, or None when it holds none or any of them is not a moment."""
    if not isinstance(value, dict):
        return None
    moments = [_instant(value[key]) for key in keys if key in value]
    known = [moment for moment in moments if moment is not None]
    return max(known) if known and len(known) == len(moments) else None


def _instant(value: object) -> datetime | None:
    """A NumericDate as an aware datetime, or None when it is absent or not one."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        if not math.isfinite(value):  # an int too large for a float overflows here
            return None
        return datetime.fromtimestamp(value, UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _groups(value: object, client: Client) -> frozenset[GroupRef]:
    if not isinstance(value, list) or not all(isinstance(group, str) for group in value):
        return frozenset()
    return frozenset(GroupRef(client.groups_claim, group) for group in value)


def to_session(sign_in: SignIn) -> dict[str, object]:
    """The sign-in as JSON for the signed session cookie (the groups claim's name is configuration, not stored).
    proved_at is stored only when the moment was measured under one, so its absence says that it was not."""
    session: dict[str, object] = {
        "sid": sign_in.sid,
        "sub": sign_in.sub,
        "groups": sorted(group.value for group in sign_in.groups),
        "level": sign_in.level,
        "moment": sign_in.moment.isoformat(),
    }
    if sign_in.proved_at is not None:
        session["proved_at"] = _stored(sign_in.proved_at)
    return session


def _stored(proved_at: ProvedAt) -> dict[str, object]:
    return {"claim": proved_at.claim, "keys": sorted(proved_at.keys)}


def from_session(value: object, client: Client, scale: AssuranceScale) -> SignIn | None:
    """The sign-in a session holds, or None for none: no session, a shape this code never wrote, or a moment
    measured under another proved_at than the level has now (the setting was added, changed or removed since)."""
    if not isinstance(value, dict):
        return None
    sid, sub, groups, level, moment = (value.get(key) for key in ("sid", "sub", "groups", "level", "moment"))
    if not (isinstance(sid, str) and isinstance(sub, str) and isinstance(level, str) and isinstance(moment, str)):
        return None
    try:
        at = datetime.fromisoformat(moment)
    except ValueError:
        return None
    if at.tzinfo is None:
        return None
    proved_at = scale.proved_at(AssuranceName(level))
    if value.get("proved_at") != (None if proved_at is None else _stored(proved_at)):
        return None
    return SignIn(sid, ApproverId(sub), _groups(groups, client), AssuranceName(level), at, proved_at)
