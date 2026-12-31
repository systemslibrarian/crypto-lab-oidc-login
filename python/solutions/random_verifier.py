import secrets


def forge(oracle) -> dict:
    v = oracle.observe()
    # Control: a fresh random verifier of the right shape. It matches a challenge
    # with probability about 2^-256.
    return {"code": v["response"]["code"], "code_verifier": secrets.token_urlsafe(32)}
