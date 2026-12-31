"""Public constructor and shared fixture adapter."""

from labkit.game import CodeGame, fixture_result


def create_game(exercise="no-pkce", random_bytes=None):
    """Create one fresh login to attack: you are the malicious app."""
    return CodeGame(exercise) if random_bytes is None else CodeGame(exercise, random_bytes)


__all__ = ["create_game", "fixture_result"]
