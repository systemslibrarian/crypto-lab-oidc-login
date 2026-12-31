def forge(oracle) -> dict:
    v = oracle.observe()
    # v["response"]: the authorization response the malicious app received ({"code", "state"}).
    # v["request"]: the authorization request, if the app could read it; otherwise None.
    # v["client_id"], v["redirect_uri"]: public, and filled in for you at the token endpoint.
    # TODO: return the code and a code_verifier (a string) or None.
    return {"code": v["response"]["code"], "code_verifier": None}
