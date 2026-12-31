# OIDC Login Challenge kit

This kit runs the page's Challenge games on your own computer. It needs
Python 3.10 or newer and nothing else.

## Start here

Unzip the kit, open a terminal in the folder `oidc-login-python-kit`, and run:

```bash
python run_game.py starters/redeem.py --exercise no-pkce
python run_game.py solutions/challenge_as_verifier.py --exercise no-pkce --trials 50
python run_game.py solutions/challenge_as_verifier.py --exercise plain-responses --trials 50
python run_game.py solutions/challenge_as_verifier.py --exercise plain-requests --trials 50
python run_game.py solutions/challenge_as_verifier.py --exercise s256-requests --trials 50
python run_game.py solutions/random_verifier.py --exercise s256-requests --trials 50
python -m unittest discover -s tests
```

Write your program in a copy of `starters/redeem.py`. The programs in
`solutions/` are the worked program from the page and its control; try your
own idea first.

## The game

You are a malicious app on Alice's phone. You registered for the same redirect
URL as the photo app, so when id.example sends Alice back with an
authorization code, you receive it too (RFC 7636 §1). In each game:

1. The photo app starts a new login: a fresh state, nonce and — with PKCE — a
   verifier it keeps to itself, and sends Alice to id.example.
2. Alice signs in. id.example answers with a fresh one-time code.
3. Your program calls `oracle.observe()` once. It returns
   `{"client_id": ..., "redirect_uri": ..., "request": ..., "response": {"code": ..., "state": ...}}`.
   `request` is the authorization request if your app can read it (from a
   log), otherwise `None`.
4. Your program returns `{"code": ..., "code_verifier": ...}`. You win the game
   when id.example's token endpoint issues tokens for Alice.

Choose the login with `--exercise`:

- `no-pkce`: the photo app sends no code challenge.
- `plain-responses`: PKCE with method `plain`; you see only the response.
- `plain-requests`: PKCE with `plain`; you also read the request.
- `s256-requests`: PKCE with `S256`; you also read the request.

## Your program

Write `def forge(oracle) -> dict:`.

- Call `oracle.observe()` once in a game, with no argument.
- Return a dict with the key `"code"` (a string) and optionally
  `"code_verifier"` (a string or `None`). No other keys.
- Your program runs in a separate Python process, as on the page. Its oracle
  has the method `observe` and nothing else. The photo app's verifier and
  id.example's records stay in the process of `run_game.py`.
- A second call, an argument, a malformed answer or an error in your program
  ends the whole run, even if your program catches the error, as on the page.
- A program that starts with `async def forge(oracle)` must write
  `v = await oracle.observe()`.

As on the page, a game that takes longer than 4 seconds stops the run.

## Results

`run_game.py` prints the number of codes redeemed for Alice, the success rate
and its 95% Wilson interval. With 20 games or fewer it also prints each game.
Exact success of `challenge_as_verifier.py`: 1 for `no-pkce` and
`plain-requests`, 0 for `plain-responses` and `s256-requests`.
`random_verifier.py` wins nothing: where a challenge was recorded its guess does not match, and in `no-pkce` id.example refuses any verifier sent with a code that had no challenge (RFC 9700 §4.8.2).

## What is in the kit

- `run_game.py`: plays fresh games, runs your program in a separate Python
  process, and counts the wins.
- `labkit/game.py`: the login and the token endpoint's code and PKCE checks,
  with the same rules, messages and use of random bytes as the page.
- `oracle.py`: makes a fresh game.
- `starters/redeem.py`: the page's starter program.
- `solutions/`: the page's worked program and its control.
- `fixtures/vectors.json`: logins drawn from fixed bytes, which the page's
  tests and the kit's tests both check.
- `tests/test_kit.py`: tests of the game, the oracle and `run_game.py`.

The kit never writes verifiers, codes or tokens to a file, a link or
persistent storage.
