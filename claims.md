# Claims and their evidence — OIDC Login

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| The S256 challenge of RFC 7636's example verifier is E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM; every challenge is SHA-256 of its verifier | computed (WebCrypto) | unit `RFC 7636 Appendix B…`; claims `the honest login: the challenge is SHA-256 of the verifier…` | RFC 7636 Appendix B, §4.2 | — |
| ID tokens are ES256 compact JWS; RFC 7515 A.3 verifies; the lab's tokens verify under node:crypto | computed (WebCrypto) | unit `RFC 7515 Appendix A.3…`, `tokens this lab signs verify under node:crypto…` | RFC 7515 | Keys generated in the browser per page |
| The honest login passes eight checks and signs Alice in; the ID token's claims match the request | computed | unit `the honest login…`; claims `the honest login: the ID token is ES256…` | RFC 6749 §4.1; OIDC Core §3.1.3.7 | Simulated parties, real checks |
| Codes are single use and bound to client, redirect URI and PKCE challenge; a refused attempt leaves the code usable | computed | unit `the token endpoint: single use…` | RFC 6749 §4.1.3; RFC 7636 §4.6 | This provider's policy on refused attempts |
| Stolen code: taken with no PKCE, or with plain when requests leak; kept with plain and responses only, and with S256 | computed | unit `a stolen code…`; claims `PKCE: the stolen-code matrix…` | RFC 7636 §1, §7.2 | — |
| Login CSRF succeeds only with state, PKCE and nonce all off | computed | unit `login CSRF…`; claims `login CSRF: Alice is signed in as Mallory only with…` | RFC 6749 §10.12; RFC 9700 §2.1 | PKCE protects only at a provider that enforces it |
| Each ID token check stops its own attack tokens | computed | unit `ID token checks…`; claims `ID token checks: each switched-off check…` | OIDC Core §3.1.3.7 | Backend receiving tokens from an app |
| Only exact redirect matching keeps the code from attacker.example; the browser's URL parser decides where the code goes | computed | unit `redirect URI matching…`; claims `redirect URI matching: exact accepts one URI…` | RFC 9700 §4.1.3 | Five representative URIs |
| Mix-up: every enforced check passes and attacker.example redeems Alice's code with the client's own verifier; RFC 9207 refuses it | computed | unit `mix-up…`; claims `the negative claim…`, `mix-up with the RFC 9207 check…` | Fett et al. 2016 §3.2; RFC 9207; RFC 9700 §4.4.2 | Web-attacker variant |
| Challenge: the worked program wins 1, 0, 1, 0 across the four exercises | computed | unit `the worked program wins exactly where RFC 7636 says…`; Python `test_worked_program_wins_exactly…`; claims `the worked Python program wins exactly…` | RFC 7636 §1, §4.6 | — |
| Negative claim | computed | claims `the negative claim: every check passes, and attacker.example holds Alice’s token…` | Fett et al. 2016; RFC 9207 | See below |

## Negative claim

> Every check this client runs can pass — state, PKCE, and the ID token's signature, issuer, audience, expiry and nonce — while an attacker holds Alice's access token. PKCE binds a code to whoever holds the verifier, and in a mix-up the client hands the verifier to the attacker itself. Only the response's iss parameter (RFC 9207), or a separate redirect URI for each provider, tells the client which provider really answered.

Fixture: exhibit 06 with the RFC 9207 check off. All seven enforced client checks ✓; id.example's PKCE check on the attacker's redemption ✓; attacker.example holds Alice's access token — **EVERY CHECK PASSED — AND ATTACKER.EXAMPLE HOLDS ALICE'S ACCESS TOKEN AT ID.EXAMPLE**.

## Mutations

`scripts/mutate.mjs`: 12 of 12 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 11 of 11 killed (`docs/evidence/student-challenge-mutations.json`).
