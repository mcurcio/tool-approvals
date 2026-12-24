"""The sign-ins under way at the provider, each in a cookie of its own, named by its OAuth state and sent only to the
callback. So sign-ins started side by side (an installed web app loads its start page and a notice's link at once)
never overwrite each other, and one may take longer than a finished sign-in stays fresh. A cookie is signed (its salt
keeps it apart from the session cookie's) and holds what Authlib keeps for the state (nonce, PKCE verifier) and what
the sign-in is for; the first callback for its state removes it. Finished sign-ins stay in the session cookie."""

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Final

import itsdangerous
from starlette.requests import Request
from starlette.responses import Response

SIGN_IN_COOKIE: Final = "desk_sign_in"
# How long a person may take at the provider. The sign-in's own times decide its age, and with a provider
# whose auth_time can be later than its proof of the level, that takes the level's proved_at.
MAX_AGE: Final = timedelta(minutes=10)
_SALT: Final = "desk-sign-in-under-way"


class SignInsUnderWay:
    def __init__(self, key: bytes, callback_path: str) -> None:
        self._signer = itsdangerous.TimestampSigner(key.hex(), salt=_SALT, digest_method=hashlib.sha256)
        self._path = callback_path

    def keep(self, response: Response, state: str, data: Mapping[str, object]) -> None:
        """Remember `data` in this browser until the callback for `state`."""
        value = self._signer.sign(base64.urlsafe_b64encode(json.dumps(data).encode())).decode()
        response.set_cookie(
            _name(state),
            value,
            max_age=int(MAX_AGE.total_seconds()),
            path=self._path,
            secure=True,
            httponly=True,
            samesite="lax",
        )

    def find(self, request: Request, state: str) -> dict[str, object] | None:
        """What this browser keeps for `state`; None when nothing, or it is older than MAX_AGE or altered."""
        value = request.cookies.get(_name(state))
        if value is None:
            return None
        try:
            signed = self._signer.unsign(value.encode(), max_age=int(MAX_AGE.total_seconds()))
            data = json.loads(base64.urlsafe_b64decode(signed))
        except (itsdangerous.BadSignature, binascii.Error, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def drop(self, response: Response, state: str) -> None:
        """Forget the sign-in `state` names. Only for a `state` that `find` found: it names a response header."""
        response.delete_cookie(_name(state), path=self._path, secure=True, httponly=True, samesite="lax")


def _name(state: str) -> str:
    return f"{SIGN_IN_COOKIE}.{state}"
