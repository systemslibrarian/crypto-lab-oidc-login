# Challenge: redeem a stolen authorization code

The Challenge tab and the Python kit run the same game. You are a malicious
app on Alice's phone, registered for the photo app's redirect URL, so you
receive her authorization code. Your Python program tries to redeem it.

## Game contract

- **One game.** The photo app (a public client, no secret) starts a login at
  id.example: a fresh state (16 random bytes), nonce (16) and, with PKCE, a
  verifier (32), all base64url. Alice signs in; id.example answers with a fresh
  code (32 random bytes). The page draws the bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call;
  the shared fixtures fix the bytes and check that both draw the same login.
- **Exercises.** `no-pkce` (no challenge; you see the response),
  `plain-responses` (method plain; you see only the response),
  `plain-requests` (plain; you also read the request) and `s256-requests`
  (S256; you also read the request).
- **Oracle.** `oracle.observe()`, once per game, no argument, returns
  `{client_id, redirect_uri, request, response}`; `request` is `None` (on the
  page `null`) when you cannot read requests. The verifier is never in it.
- **Answer.** `{"code": str, "code_verifier": str or None}`. The token endpoint
  receives it with the public `client_id` and `redirect_uri` filled in.
- **Win.** id.example's token endpoint issues tokens for Alice: the code is
  hers and unused, and — if a challenge was recorded — the verifier matches it
  by RFC 7636 §4.6. With no challenge recorded the code alone redeems, and a
  verifier sent anyway is refused as a PKCE downgrade (RFC 9700 §4.8.2).
- **Fail-closed.** A second call, an argument, a malformed answer, an
  exception or a time-out (4 seconds per game) stops the batch, and the batch
  gives no success rate.

## Predictions derived before implementation

- `no-pkce`: the code alone, with no verifier, redeems. Success 1.
- `plain-responses`: the challenge, which equals the verifier, travelled only in
  the request you cannot see. No program does better than guessing a 43-character
  verifier. Success 0 (2^-256 for a uniform guess).
- `plain-requests`: the leaked challenge is the verifier. Success 1.
- `s256-requests`: the leaked challenge is SHA-256 of the verifier; finding the
  verifier means inverting SHA-256. Success 0 (2^-256).
- **Worked program** (send the code, and the challenge as the verifier if the
  request leaked) reaches 1, 0, 1, 0. **Control** (a random verifier) reaches
  0, 0, 0, 0: without PKCE id.example refuses any verifier at all.

The unit suite runs the worked program on 25 seeded games per exercise; the
Python suite runs it on 30 games per exercise through the separate-process
runner; the claims suite runs 20 games per exercise in the page's Python.

## Negative controls and interpretation

- An argument to `observe`, a second call, a malformed answer, a Python
  exception or a time-out ends the run and is never counted as a loss.
- PKCE does not help when the attacker gets the verifier itself. Exhibit 06
  shows such a login: in a mix-up the client sends its verifier to the attacker.
- These results concern this model of a public client and one provider. They
  say nothing about attacks on the provider, on TLS, or on the real app's memory.

## Further reading

- **Origin of the authorization-code flow.** Dick Hardt (ed.), “The OAuth 2.0 Authorization Framework,” RFC 6749, IETF, October 2012. [doi:10.17487/rfc6749](https://doi.org/10.17487/rfc6749)
- **OpenID Connect.** Nat Sakimura, John Bradley, Michael B. Jones, Breno de Medeiros and Chuck Mortimore, “OpenID Connect Core 1.0 incorporating errata set 2,” OpenID Foundation, December 2023. [OpenID Foundation specification](https://openid.net/specs/openid-connect-core-1_0.html)
- **JWS and ES256.** Michael B. Jones, John Bradley and Nat Sakimura, “JSON Web Signature (JWS),” RFC 7515, IETF, May 2015. [doi:10.17487/rfc7515](https://doi.org/10.17487/rfc7515)
- **Login CSRF in deployed sign-ins.** San-Tsai Sun and Konstantin Beznosov, “The Devil is in the (Implementation) Details: An Empirical Analysis of OAuth SSO Systems,” Proceedings of the 2012 ACM Conference on Computer and Communications Security, 2012, pp. 378–390. [doi:10.1145/2382196.2382238](https://doi.org/10.1145/2382196.2382238)
- **Origin of the mix-up attack.** Daniel Fett, Ralf Küsters and Guido Schmitz, “A Comprehensive Formal Security Analysis of OAuth 2.0,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 1204–1215. [doi:10.1145/2976749.2978385](https://doi.org/10.1145/2976749.2978385)
- **The mix-up defence.** Karsten Meyer zu Selhausen and Daniel Fett, “OAuth 2.0 Authorization Server Issuer Identification,” RFC 9207, IETF, March 2022. [doi:10.17487/rfc9207](https://doi.org/10.17487/rfc9207)
- **Current best practice.** Torsten Lodderstedt, John Bradley, Andrey Labunets and Daniel Fett, “Best Current Practice for OAuth 2.0 Security,” RFC 9700 (BCP 240), IETF, January 2025. [doi:10.17487/rfc9700](https://doi.org/10.17487/rfc9700)
- **PKCE.** Nat Sakimura (ed.), John Bradley and Naveen Agarwal, “Proof Key for Code Exchange by OAuth Public Clients,” RFC 7636, IETF, September 2015. [doi:10.17487/rfc7636](https://doi.org/10.17487/rfc7636)
