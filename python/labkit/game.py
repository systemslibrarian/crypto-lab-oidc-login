"""Native mirror of the OIDC Login Challenge: redeem a stolen authorization code.

For this classroom game only. The login below re-derives, in plain Python,
what the page's client and provider do (src/oidc/ and
src/challenge/code-game.ts): the same request, the same use of the random
bytes, and the token endpoint's code and PKCE checks (RFC 7636 §4.6), so a
game built from given bytes is the same game in both places. The provider's
ID token signature is not mirrored: winning means the token endpoint accepts.
"""

import base64
import hashlib
import re
import secrets

CLIENT_ID = "photos-app"
REDIRECT_URI = "https://photos.example/callback"
GAME_BYTES = 128

EXERCISES = {
    "no-pkce": ("none", "responses"),
    "plain-responses": ("plain", "responses"),
    "plain-requests": ("plain", "requests"),
    "s256-requests": ("S256", "requests"),
}

# The same refusal texts as the page (src/challenge/code-game.ts).
RETURN_MESSAGE = 'Return {"code": <the code>, "code_verifier": <a string or None>}.'
ONCE_MESSAGE = "This game lets the malicious app observe one login."
ARGS_MESSAGE = "observe takes no arguments."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def b64url(data):
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def challenge_for(verifier, method):
    """RFC 7636 §4.2."""
    if method == "plain":
        return verifier
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def pkce_matches(method, verifier, challenge):
    """RFC 7636 §4.6, with §4.1's shape rule for the verifier."""
    if not isinstance(verifier, str) or re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier) is None:
        return False
    return challenge_for(verifier, method) == challenge


def draw_login(exercise, random_bytes):
    """The authorization request and response, drawn from random_bytes as the page does."""
    if exercise not in EXERCISES:
        raise GameError("Unknown construction.")
    pkce, _ = EXERCISES[exercise]
    data = random_bytes(GAME_BYTES)
    if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
        raise GameError("Random source returned an invalid byte string.")
    at = [0]

    def token(n):
        out = b64url(data[at[0]:at[0] + n])
        at[0] += n
        return out

    state = token(16)
    nonce = token(16)
    verifier = None if pkce == "none" else token(32)
    request = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": state,
        "nonce": nonce,
    }
    if verifier is not None:
        request["code_challenge"] = challenge_for(verifier, pkce)
        request["code_challenge_method"] = pkce
    code = token(32)
    return request, {"code": code, "state": state}, verifier


class CodeGame:
    """One game with a one-call, sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method observe and nothing else, as the page does.
    """

    def __init__(self, exercise="no-pkce", random_bytes=None):
        self._exercise = exercise
        self._request, self._response, self._verifier = draw_login(exercise, random_bytes or secrets.token_bytes)
        self._pkce, self._sees = EXERCISES[exercise]
        self._used = False
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def observe(self, argument=None):
        """observe() -> dict: what the malicious app sees. Once per game."""
        self._check_open()
        try:
            # oracle.observe() reaches the game as an empty list, as on the page.
            if argument is not None and argument != []:
                raise GameError(ARGS_MESSAGE)
            if self._used:
                raise GameError(ONCE_MESSAGE)
            self._used = True
        except Exception as error:
            return self._fail(error)
        return {
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "request": dict(self._request) if self._sees == "requests" else None,
            "response": dict(self._response),
        }

    def finish(self, answer):
        """Score once: True when the token endpoint would issue tokens for Alice."""
        self._check_open()
        if (type(answer) is not dict or not set(answer) <= {"code", "code_verifier"}
                or type(answer.get("code")) is not str
                or not (answer.get("code_verifier") is None or type(answer.get("code_verifier")) is str)):
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        if answer["code"] != self._response["code"]:
            return False
        if self._pkce == "none":  # no challenge on record: the code alone redeems, and a verifier
            return answer.get("code_verifier") is None  # sent anyway is a downgrade, refused (RFC 9700 §4.8.2)
        return pkce_matches(self._pkce, answer.get("code_verifier"), self._request["code_challenge"])


def fixture_result(case):
    """Run one shared deterministic fixture: the login drawn from the given bytes."""
    data = bytes.fromhex(case["bytes"])
    request, response, _ = draw_login(case["exercise"], lambda n: data if len(data) == n else b"")
    return {"request": request, "response": response}
