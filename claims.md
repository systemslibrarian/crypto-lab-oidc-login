# Claims and their evidence — OIDC Login

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| The S256 challenge of RFC 7636's example verifier is E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM; every challenge is SHA-256 of its verifier | computed (WebCrypto) | unit `RFC 7636 Appendix B…`; claims `the honest login: the challenge is SHA-256 of the verifier…` | RFC 7636 Appendix B, §4.2 | — |
| ID tokens are ES256 compact JWS; RFC 7515 A.3 verifies; the lab's tokens verify under node:crypto | computed (WebCrypto) | unit `RFC 7515 Appendix A.3…`, `tokens this lab signs verify under node:crypto…` | RFC 7515 | Keys generated in the browser per page |
| The honest login passes nine checks (eight switchable, plus the always-on ID token profile) and signs Alice in to the account keyed by (iss, sub); the ID token's claims match the request | computed | unit `the honest login…`; claims `the honest login: the ID token is ES256…` | RFC 6749 §4.1; OIDC Core §3.1.3.7 | Simulated parties, real checks |
| Codes are single use and bound to client, redirect URI and PKCE challenge; a refused attempt leaves the code usable | computed | unit `the token endpoint: single use…` | RFC 6749 §4.1.3; RFC 7636 §4.6 | This provider's policy on refused attempts |
| Single use holds under concurrency: of three redemptions in flight together, exactly one gets tokens | computed | unit `two redemptions of one code in flight together…` | RFC 6749 §4.1.2 | One JavaScript event loop |
| A code lives 60 seconds: valid at 59, expired at 60. Access tokens expire after 300 seconds; scopes are not modelled, so resource access is identity only | computed | unit `a code lives 60 seconds…`, `the token endpoint: single use…` | RFC 6749 §4.1.2 | Logical clock |
| PKCE downgrade: the strict provider refuses a verifier for a code that had no challenge; the labelled legacy rule signs the attacker in as Alice, his own state and nonce matching | computed | unit `PKCE downgrade (RFC 9700 §4.8.2)…`; claims `PKCE downgrade: the modern provider refuses…` | RFC 9700 §4.8.2 | Legacy behaviour exists only as a labelled comparison |
| The callback refuses a response when this browser started no login, whatever the switches | computed | unit `the callback refuses a response when this browser started no login…` | RFC 6749 §10.12 | — |
| Stolen code: taken with no PKCE, or with plain when requests leak; kept with plain and responses only, and with S256 | computed | unit `a stolen code…`; claims `PKCE: the stolen-code matrix…` | RFC 7636 §1, §7.2 | — |
| Login CSRF succeeds only with state, PKCE and nonce all off, in this fixture | computed | unit `login CSRF…`; claims `login CSRF: Alice is signed in as Mallory only with…` | RFC 6749 §10.12; RFC 9700 §2.1 | Not interchangeable in general: PKCE only at a provider that enforces it, nonce only where an ID token is returned |
| Each ID token check stops its own attack tokens; a profile check (required claims and types) always runs and refuses a numeric sub with every switch off | computed | unit `ID token checks…`, `ID token profile…`; claims `ID token checks: each switched-off check…` | OIDC Core §2, §3.1.3.7 | A deliberately limited profile, not complete OIDC compliance: azp, auth_time and max_age are not modelled |
| An extra, untrusted audience is refused | computed | unit `ID token profile…`; claims `ID token checks: an extra, untrusted audience is refused…` | OIDC Core §3.1.3.7 item 3 | This client trusts no other audience |
| Accounts keyed by (iss, sub): another provider's token for the same sub opens a different account; keyed by sub alone it opens Alice's | computed | unit `accounts: keyed by (iss, sub)…`; claims `ID token checks: each switched-off check…` | OIDC Core §5.7 | — |
| Only exact redirect matching keeps the code from attacker.example; the browser's URL parser decides where the code goes and which components differ | computed | unit `redirect URI matching…`, `redirect URI differences…`; claims `redirect URI matching: exact accepts one URI…` | RFC 9700 §4.1.3 | Five representative URIs; HTTPS web redirect (the native-app loopback port exception of RFC 8252 §7.3 is described, not modelled) |
| Mix-up: every enforced check passes and attacker.example redeems Alice's code with the client's own verifier; RFC 9207 refuses it | computed | unit `mix-up…`; claims `the negative claim…`, `mix-up with the RFC 9207 check…` | Fett et al. 2016 §3.2; RFC 9207; RFC 9700 §4.4.2 | Web-attacker variant |
| Sequence view: each step is the scenario's own message, redirects dashed, the token request direct | computed | claims `the sequence view draws the scenario’s own messages…` | RFC 6749 §4.1 | Simulated: no network |
| Challenge: the worked program wins 1, 0, 1, 0 across the four exercises; the random-verifier control wins nothing (in no-pkce a verifier is refused as a downgrade) | computed | unit `the worked program wins exactly where RFC 7636 says…`; Python `test_worked_program_wins_exactly…`; claims `the worked Python program wins exactly…` | RFC 7636 §1, §4.6 | — |
| Negative claim | computed | claims `the negative claim: every check passes, and attacker.example holds Alice’s token…` | Fett et al. 2016; RFC 9207; RFC 9700 §4.4.2 | See below |

## Negative claim

> Every check this client enforces in this fixture passes — state, PKCE, and the ID token's signature, issuer, audience, expiry and nonce — while an attacker holds Alice's access token. PKCE is not broken: it binds the code to whoever holds the verifier, and in a mix-up the client hands the verifier to the attacker itself. What is missing is a binding between the authorization response and the provider that sent it. Of the defences modelled or discussed here, the response's iss parameter (RFC 9207) or a separate redirect URI for each provider supplies it.

Fixture: exhibit 06, which opens defended, with the RFC 9207 check switched off as a deliberate unsafe experiment. All eight enforced client checks ✓ (state, token, the always-on ID token profile, signature, iss, aud, exp, nonce); id.example's PKCE check on the attacker's redemption ✓; attacker.example holds Alice's access token — **EVERY ENFORCED CHECK PASSED — AND ATTACKER.EXAMPLE HOLDS ALICE'S ACCESS TOKEN AT ID.EXAMPLE**. With the check on, the client refuses before any token request.

## Mutations

`scripts/mutate.mjs`: 17 of 17 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 11 of 11 killed (`docs/evidence/student-challenge-mutations.json`).
