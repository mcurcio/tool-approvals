"""sign_in_of on its own: each claim the desk checks itself refuses alone (Authlib checks some of them too, so
the end-to-end cases cannot tell which check refused)."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from tests.approvals.domain.examples import OTP, PASSWORD, SCALE
from tool_approvals.approvals.edges.desk.sign_in import (
    ClaimRefusal,
    Client,
    SignIn,
    from_session,
    sign_in_of,
    to_session,
)
from tool_approvals.kernel.names import ApproverId
from tool_approvals.kernel.requirements import AssuranceLevel, AssuranceScale, GroupRef, ProvedAt

CLIENT = Client("https://idp.example", "desk-client", "groups")
RECEIPT = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
AUTH_TIME = int((RECEIPT - timedelta(seconds=30)).timestamp())
GOOD: dict[str, object] = {
    "iss": CLIENT.issuer,
    "aud": CLIENT.client_id,
    "sub": "approver-1",
    "acr": "2",
    "auth_time": AUTH_TIME,
    "groups": ["approvers", "others"],
}


def test_good_claims_give_the_sign_in_at_auth_time() -> None:
    signed = sign_in_of(GOOD, CLIENT, SCALE, RECEIPT, "sid-1")
    assert signed == SignIn(
        "sid-1",
        ApproverId("approver-1"),
        frozenset({GroupRef("groups", "approvers"), GroupRef("groups", "others")}),
        OTP,
        RECEIPT - timedelta(seconds=30),
    )
    assert sign_in_of({**GOOD, "aud": [CLIENT.client_id], "azp": CLIENT.client_id}, CLIENT, SCALE, RECEIPT, "s")
    # auth_time at the receipt's own second is not in the future; the moment is the earlier of the two.
    at_receipt = sign_in_of({**GOOD, "auth_time": RECEIPT.timestamp()}, CLIENT, SCALE, RECEIPT, "s")
    assert isinstance(at_receipt, SignIn)
    assert at_receipt.moment == RECEIPT


@pytest.mark.parametrize(
    ("changes", "refusal"),
    [
        ({"iss": "https://another.example"}, ClaimRefusal.WRONG_ISSUER),
        ({"iss": None}, ClaimRefusal.WRONG_ISSUER),
        ({"aud": "another"}, ClaimRefusal.WRONG_AUDIENCE),
        ({"aud": [CLIENT.client_id, "another"]}, ClaimRefusal.WRONG_AUDIENCE),
        ({"aud": None}, ClaimRefusal.WRONG_AUDIENCE),
        ({"azp": "another"}, ClaimRefusal.WRONG_AUTHORIZED_PARTY),
        ({"sub": ""}, ClaimRefusal.NO_SUBJECT),
        ({"sub": 7}, ClaimRefusal.NO_SUBJECT),
        ({"acr": "9"}, ClaimRefusal.ACR_NOT_ON_SCALE),
        ({"acr": None}, ClaimRefusal.ACR_NOT_ON_SCALE),
        ({"acr": 2}, ClaimRefusal.ACR_NOT_ON_SCALE),
        ({"auth_time": None}, ClaimRefusal.NO_AUTH_TIME),
        ({"auth_time": "1700000000"}, ClaimRefusal.NO_AUTH_TIME),
        ({"auth_time": True}, ClaimRefusal.NO_AUTH_TIME),
        ({"auth_time": float("nan")}, ClaimRefusal.NO_AUTH_TIME),
        ({"auth_time": 10**20}, ClaimRefusal.NO_AUTH_TIME),
        ({"auth_time": 10**400}, ClaimRefusal.NO_AUTH_TIME),
        ({"auth_time": RECEIPT.timestamp() + 1}, ClaimRefusal.FUTURE_AUTH_TIME),
    ],
)
def test_each_claim_refuses_alone(changes: dict[str, object], refusal: ClaimRefusal) -> None:
    claims = {name: value for name, value in {**GOOD, **changes}.items() if value is not None}
    assert sign_in_of(claims, CLIENT, SCALE, RECEIPT, "s") == refusal


def test_groups_that_are_not_a_list_of_strings_are_no_groups() -> None:
    for groups in ("approvers", ["approvers", 1], {"approvers": True}):
        signed = sign_in_of({**GOOD, "groups": groups}, CLIENT, SCALE, RECEIPT, "s")
        assert isinstance(signed, SignIn)
        assert signed.groups == frozenset()


def test_the_session_form_round_trips_and_refuses_other_shapes() -> None:
    signed = sign_in_of(GOOD, CLIENT, SCALE, RECEIPT, "sid-1")
    assert isinstance(signed, SignIn)
    assert from_session(to_session(signed), CLIENT, SCALE) == signed
    for wrong in (None, "x", {**to_session(signed), "moment": "yesterday"}, {**to_session(signed), "sid": 1}):
        assert from_session(wrong, CLIENT, SCALE) is None
    naive = {**to_session(signed), "moment": "2026-01-01T12:00:00"}
    assert from_session(naive, CLIENT, SCALE) is None


# A level with proved_at: the provider names when it proved the level, apart from when the sign-in finished.

PROVED_AT = ProvedAt("proofs", frozenset({"key", "remembered-key"}))


def _scale(proved_at: ProvedAt | None) -> AssuranceScale:
    return AssuranceScale(
        (AssuranceLevel(PASSWORD, frozenset({"1"})), AssuranceLevel(OTP, frozenset({"2"}), proved_at)),
    )


TIMED = _scale(PROVED_AT)


def _ago(seconds: float) -> float:
    return RECEIPT.timestamp() - seconds


@pytest.mark.parametrize(
    ("proofs", "age"),
    [
        pytest.param({"key": _ago(90)}, 90, id="earlier-than-auth-time"),
        pytest.param({"key": _ago(10)}, 30, id="auth-time-is-earlier"),
        pytest.param({"key": _ago(90), "remembered-key": _ago(60)}, 60, id="the-latest-named-counts"),
        pytest.param({"key": _ago(90), "password": _ago(1)}, 90, id="other-names-are-ignored"),
        pytest.param({"key": _ago(90), "password": "soon"}, 90, id="other-names-may-hold-anything"),
        pytest.param({"key": 0}, RECEIPT.timestamp(), id="zero"),
        pytest.param({"key": -60}, RECEIPT.timestamp() + 60, id="negative"),
    ],
)
def test_the_moment_is_the_earliest_of_proof_auth_time_and_receipt(proofs: dict[str, object], age: float) -> None:
    signed = sign_in_of({**GOOD, "proofs": proofs}, CLIENT, TIMED, RECEIPT, "s")
    assert isinstance(signed, SignIn)
    assert signed.moment == RECEIPT - timedelta(seconds=age)
    assert signed.proved_at == PROVED_AT


def test_a_proof_at_the_receipt_counts_and_the_receipt_still_bounds_the_moment() -> None:
    claims = {**GOOD, "auth_time": RECEIPT.timestamp(), "proofs": {"key": RECEIPT.timestamp()}}
    signed = sign_in_of(claims, CLIENT, TIMED, RECEIPT, "s")
    assert isinstance(signed, SignIn)
    assert signed.moment == RECEIPT


@pytest.mark.parametrize(
    "proofs",
    [
        pytest.param(None, id="missing"),
        pytest.param({}, id="empty"),
        pytest.param({"password": _ago(5)}, id="none-of-the-names"),
        pytest.param([_ago(5)], id="a-list"),
        pytest.param(_ago(5), id="a-number"),
        pytest.param('{"key": 1767268770}', id="json-as-text"),
        *(
            pytest.param({"key": bad, **good}, id=f"{name}{'-beside-a-good-one' if good else ''}")
            for name, bad in {
                "text": str(int(_ago(5))),
                "null": None,
                "true": True,
                "an-object": {"at": _ago(5)},
                "milliseconds": _ago(5) * 1000,
                "not-a-number": float("nan"),
                "too-large-for-a-date": 10**20,
                "too-large-for-a-float": 10**400,
            }.items()
            for good in ({}, {"remembered-key": _ago(5)})
        ),
    ],
)
def test_no_usable_proof_time_is_refused(proofs: object) -> None:
    claims = GOOD if proofs is None else {**GOOD, "proofs": proofs}
    assert sign_in_of(claims, CLIENT, TIMED, RECEIPT, "s") == ClaimRefusal.NO_PROOF_TIME


def test_a_proof_time_after_the_receipt_is_refused() -> None:
    for proofs in ({"key": _ago(-1)}, {"key": _ago(-1), "remembered-key": _ago(5)}):
        assert sign_in_of({**GOOD, "proofs": proofs}, CLIENT, TIMED, RECEIPT, "s") == ClaimRefusal.FUTURE_PROOF_TIME


def test_a_level_without_proved_at_ignores_the_claim() -> None:
    for scale, acr in ((SCALE, "2"), (TIMED, "1")):
        signed = sign_in_of({**GOOD, "acr": acr, "proofs": "nonsense"}, CLIENT, scale, RECEIPT, "s")
        assert isinstance(signed, SignIn)
        assert (signed.moment, signed.proved_at) == (RECEIPT - timedelta(seconds=30), None)


def test_a_session_counts_only_under_the_proved_at_its_moment_was_measured_under() -> None:
    settings = (
        None,
        PROVED_AT,
        ProvedAt("others", PROVED_AT.keys),
        ProvedAt(PROVED_AT.claim, frozenset({"key"})),
        ProvedAt(PROVED_AT.claim, PROVED_AT.keys | {"another"}),
    )
    for then in settings:
        proofs = {"key": _ago(5)}
        signed = sign_in_of({**GOOD, "proofs": proofs, "others": proofs}, CLIENT, _scale(then), RECEIPT, "s")
        assert isinstance(signed, SignIn)
        session = json.loads(json.dumps(to_session(signed)))
        for now in settings:
            assert from_session(session, CLIENT, _scale(now)) == (signed if now == then else None), (then, now)


def test_a_session_measured_without_proved_at_has_the_form_it_had_before_the_setting() -> None:
    signed = sign_in_of(GOOD, CLIENT, SCALE, RECEIPT, "s")
    assert isinstance(signed, SignIn)
    assert set(to_session(signed)) == {"sid", "sub", "groups", "level", "moment"}
