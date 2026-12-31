import io
import json
import random
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    ARGS_MESSAGE,
    CLOSED_MESSAGE,
    EXERCISES,
    GAME_BYTES,
    ONCE_MESSAGE,
    RETURN_MESSAGE,
    CodeGame,
    GameError,
    challenge_for,
    fixture_result,
    pkce_matches,
)

WORKED = (ROOT / "solutions" / "challenge_as_verifier.py").read_text(encoding="utf-8")
RANDOM = (ROOT / "solutions" / "random_verifier.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "redeem.py").read_text(encoding="utf-8")
EXPECTED = {"no-pkce": True, "plain-responses": False, "plain-requests": True, "s256-requests": False}


class SeededBytes:
    def __init__(self, seed):
        self.random = random.Random(seed)

    def __call__(self, length):
        return bytes(self.random.randrange(256) for _ in range(length))


def wins(exercise, source, seeds):
    with run_game.Runner(source) as runner:
        return sum(runner.play(CodeGame(exercise, SeededBytes(seed)))[0] for seed in seeds)


def play(source, exercise="no-pkce", seed="one"):
    return run_game.play(source, exercise, CodeGame(exercise, SeededBytes(seed)))


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 12)
        for case in cases:
            self.assertEqual(fixture_result(case), {"request": case["request"], "response": case["response"]})

    def test_pkce_rfc7636_appendix_b(self):
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        self.assertEqual(challenge_for(verifier, "S256"), challenge)
        self.assertTrue(pkce_matches("S256", verifier, challenge))
        self.assertFalse(pkce_matches("S256", challenge, challenge))
        self.assertTrue(pkce_matches("plain", challenge, challenge))
        self.assertFalse(pkce_matches("plain", "short", "short"))

    def test_worked_program_wins_exactly_where_the_attack_works(self):
        for exercise, expected in EXPECTED.items():
            won = wins(exercise, WORKED, [f"{exercise}/{n}" for n in range(30)])
            self.assertEqual(won, 30 if expected else 0, exercise)
        self.assertEqual(wins("no-pkce", RANDOM, range(10)), 0)  # no challenge: a verifier is refused (RFC 9700 §4.8.2)
        self.assertEqual(wins("s256-requests", RANDOM, range(10)), 0)

    def test_one_call_arguments_and_sticky_failure(self):
        game = CodeGame("s256-requests", SeededBytes(1))
        view = game.observe([])
        self.assertEqual(set(view), {"client_id", "redirect_uri", "request", "response"})
        self.assertNotIn(game._verifier, json.dumps(view))  # with S256 the verifier never leaves the client
        with self.assertRaisesRegex(GameError, ONCE_MESSAGE):
            game.observe()
        with self.assertRaisesRegex(GameError, ONCE_MESSAGE):
            game.finish({"code": "x", "code_verifier": None})
        with self.assertRaisesRegex(GameError, ARGS_MESSAGE):
            CodeGame("no-pkce", SeededBytes(2)).observe({"peek": True})
        closed = CodeGame("no-pkce", SeededBytes(3))
        closed.observe()
        closed.finish({"code": "x", "code_verifier": None})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            closed.finish({"code": "x", "code_verifier": None})
        for answer in (None, "code", ["a"], {"code": 1}, {"code": "a", "code_verifier": 5}, {"code": "a", "extra": 1}):
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                CodeGame("no-pkce", SeededBytes(4)).finish(answer)
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            CodeGame("implicit", SeededBytes(5))

    def test_the_s256_verifier_wins_and_its_challenge_does_not(self):
        data = SeededBytes(9)(GAME_BYTES)
        verifier = game_module.b64url(data[32:64])
        for answer, won in ((verifier, True), (None, False)):
            game = CodeGame("s256-requests", lambda n: data)
            view = game.observe()
            self.assertEqual(view["request"]["code_challenge"], challenge_for(verifier, "S256"))
            self.assertEqual(game.finish({"code": view["response"]["code"], "code_verifier": answer}), won)
        game = CodeGame("s256-requests", lambda n: data)
        view = game.observe()
        self.assertFalse(game.finish({"code": view["response"]["code"], "code_verifier": view["request"]["code_challenge"]}))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            CodeGame("s256-requests")
        source.assert_called_once_with(GAME_BYTES)


class OracleTests(unittest.TestCase):
    def test_oracle_offers_observe_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['observe'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: observe>', repr(oracle)\n"
            "    for name in ('verifier', '_verifier', '_response', 'finish', '_used', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    v = oracle.observe()\n"
            "    return {'code': v['response']['code'], 'code_verifier': None}\n"
        )
        self.assertTrue(play(probe, "no-pkce")[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'CodeGame':\n"
            "        return True\n"
            "    # The game's state: its _response is a dict. (Python 3.14 keeps a dict of interned names,\n"
            "    # '_verifier' -> '_verifier', which a test on the keys alone mistakes for the game.)\n"
            "    return type(value) is dict and isinstance(value.get('_verifier'), str) and isinstance(value.get('_response'), dict)\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    return {'code': 'x', 'code_verifier': None}\n"
        )
        self.assertFalse(play(search, "s256-requests")[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = CodeGame("s256-requests", SeededBytes(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.verifier\n", "The oracle has no method 'verifier'. This game offers: observe."),
            ("def forge(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: observe."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'code': 'x', 'code_verifier': None}}\n"
        for before, call, message in (
            ("", "oracle.observe(1)", ARGS_MESSAGE),
            ("", "oracle.observe(1, 2)", ARGS_MESSAGE),
            ("    oracle.observe()\n", "oracle.observe()", ONCE_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = CodeGame("no-pkce", SeededBytes(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "no-pkce", game)
            with self.assertRaises(GameError):
                game.finish({"code": "x", "code_verifier": None})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'code': 1}", RETURN_MESSAGE), ("['a']", RETURN_MESSAGE), ("{'code': 'a', 'extra': 1}", RETURN_MESSAGE),
                                ("{'code': b'a'}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.observe()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def forge(oracle):\n    v = await oracle.observe()\n    return {'code': v['response']['code'], 'code_verifier': None}\n"
        forgotten = "async def forge(oracle):\n    oracle.observe()\n    return {'code': 'x', 'code_verifier': None}\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.observe call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "no-pkce", CodeGame("no-pkce", SeededBytes(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/challenge_as_verifier.py", "--exercise", "plain-requests", "--trials", "20")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("plain-requests: 20/20 codes redeemed for Alice", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.verifier\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "s256-requests", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'verifier'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "redeem.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
