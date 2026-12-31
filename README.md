# OIDC Login

**OAuth 2.0 · OpenID Connect · PKCE · authorization-code flow**

Browser-based OAuth 2.0 and OpenID Connect sign-in — PKCE, state, nonce, ID token checks and redirect matching side by side, each attacked and repaired with real SHA-256 and ES256, and a mix-up attack that gets past every check the client enforces.

## What It Is

“Sign in with …” buttons run OAuth 2.0's authorization-code flow with OpenID Connect on top: the app sends the browser to an identity provider, the provider sends it back with a one-time code, and the app trades the code for an ID token, a signed statement of who the user is. The cryptography is ordinary — random values, SHA-256, an ECDSA signature. What goes wrong in practice is a comparison the client or provider skipped.

This lab runs that flow in the page between a provider (id.example), a photo-sharing app (photos.example), a second provider the app also supports (attacker.example) and two users. What is real: every hash, signature and check. What is simulated: the network, TLS, browser sessions and the providers' configuration. In detail: PKCE challenges are computed with WebCrypto's SHA-256, ID tokens are ES256 JWS signed with P-256 keys generated in the browser, and the provider and client make the checks RFC 6749, RFC 7636 and OpenID Connect Core require — each one switchable, so the page can show what its absence lets through.

The **Challenge** puts the student in the place of a malicious app that receives Alice's code and asks them to redeem it in Python, across four logins that differ in how PKCE is used and what the app can see. **Not production software — a teaching demo.**

## Exhibits

1. **The login, step by step** — the RFC 7636 Appendix B check, then the login as a sequence you step through (Back, Next, Show all; redirects dashed, the direct token request solid), who holds which value, the decoded ID token and the client's checks.
2. **PKCE: a stolen code** — a malicious app with the same redirect URL redeems Alice's code without PKCE or with leaked plain PKCE, and fails against S256 (recommended). Then the downgrade: the attacker strips code_challenge, and only a provider that refuses a verifier for a challenge-less code (RFC 9700 §4.8.2) stops him.
3. **Login CSRF** — Mallory's own code delivered to Alice's browser; in this fixture state, PKCE and nonce each stop it, though RFC 9700 §2.1 says when each may be relied on.
4. **ID token checks** — nine tokens, eight of them attacks, against an always-on profile check and switchable signature, iss, aud (including extra audiences), exp and nonce checks; accounts found by (iss, sub) or, as a mistake, by sub alone.
5. **Redirect URI matching** — exact, prefix and same-origin rules against an open redirector, a forum page and a look-alike host, with the differing URL components listed.
6. **Mix-up** — opens defended; switch off RFC 9207's iss check and every enforced check passes while attacker.example redeems Alice's code with the client's own verifier. Client checks and system outcome are shown side by side.
7. **Challenge** — `def forge(oracle) -> dict:` in Python: redeem the stolen code.

## When to Use It

- To see what each OAuth/OIDC parameter binds — state to the browser, the verifier to the code, the nonce to the login, iss and aud to the provider and client.
- To see why PKCE with S256 replaced plain, and why exact redirect matching is required.
- To see an attack that no single-provider check can catch.
- **Do NOT** read the switches as a menu of optional checks, or the five ID token checks as full OIDC compliance: they are a deliberately limited teaching profile. Which checks a client may rely on depends on its profile (RFC 9700 §2.1).

## Live Demo

https://systemslibrarian.github.io/crypto-lab-oidc-login/

## What Can Go Wrong

A public client without PKCE loses its code to any app on the same redirect URL. A client that skips state, PKCE and nonce can be signed in to the attacker's account. A backend that skips one ID token check accepts tokens made for someone else, by someone else, or long ago. A provider that matches redirect URIs loosely sends codes to the attacker. A client that supports two providers and cannot tell which one answered sends the code — and its PKCE verifier — to the wrong one.

## Real-World Usage

- Fett, Küsters and Schmitz found the IdP mix-up attack while formally analysing OAuth 2.0 and verified it against real implementations; RFC 9207 standardised the fix.
- Sun and Beznosov's study of OAuth sign-in on real sites found relying parties without state, open to session swapping.
- RFC 9700 (BCP 240, January 2025) collects the current requirements: PKCE, exact redirect matching, and mix-up defences.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-oidc-login/
npm test             # unit tests and KATs (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 46 tests in 5 files**, including:
  - KATs: RFC 7636 Appendix B (S256), RFC 7515 Appendix A.3 (ES256 verification), the RFC 7515 header encoding; base64url against node:crypto at every length; the lab's own ES256 tokens verified by node:crypto.
  - The provider's token endpoint: single use (also under concurrent redemption), client and redirect URI binding, PKCE, the PKCE downgrade, the exact 60-second boundary, access-token expiry, a refused attempt that leaves the code usable.
  - The client: the always-on ID token profile, extra audiences, accounts keyed by (iss, sub), a callback with no login under way.
  - Each exhibit's outcome table, written out from the specifications: the stolen-code matrix, the eight login-CSRF cases, the ID token matrix, the redirect rules, the mix-up with and without RFC 9207.
  - The Challenge game: the worked program at 1, 0, 1, 0 over 25 seeded games per exercise and the random control at 0, 0, 0, 0; the S256 verifier wins and its challenge does not; fail-closed rules; scoring once; one `crypto.getRandomValues` call per game; 12 shared fixtures that the Python kit also checks.
- **Native Python kit: 15 tests** — the same login and token-endpoint checks, shared fixtures, RFC 7636 Appendix B, the worked program and control, an oracle that offers `observe` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command.
- **Claims suite (Playwright): 27 tests** — twelve displayed-claim tests that re-derive the page's numbers independently (challenges with node:crypto's SHA-256, ID token claims decoded and compared with the messages, the CSRF and token matrices against the rules written out in the test, redirect outcomes and component differences with a URL parser, the sequence view against the message list, the PKCE downgrade, the binding map and hero buttons), the reading section, and the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 28 of 28 killed** — 17 in `scripts/mutate.mjs` (S256 as plain, PKCE bypass, code reuse, state, aud, alg none, the exact redirect rule, the RFC 9207 check, nonce, concurrent redemption, the PKCE downgrade, extra audiences, the sub type check, sub-only accounts, both §4.1d bites and an accessibility bite) and 11 in `mutations/check-student-challenge.mjs` (scorer, client id, leaked request, leaked verifier, one call, arguments, sticky failure, answer shape, scoring once, randomness source, byte order). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests**, plus the Challenge state tests — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light. Zero violations.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Every check this client enforces in this fixture passes — state, PKCE, and the ID token's signature, issuer, audience, expiry and nonce — while an attacker holds Alice's access token. PKCE is not broken: it binds the code to whoever holds the verifier, and in a mix-up the client hands the verifier to the attacker itself. What is missing is a binding between the authorization response and the provider that sent it. Of the defences modelled or discussed here, the response's iss parameter (RFC 9207) or a separate redirect URI for each provider supplies it.

Evidence fixture (exhibit 06, which opens defended; RFC 9207 check switched off as the deliberate unsafe experiment): all eight enforced client checks ✓, id.example's PKCE check on the attacker's redemption ✓, and attacker.example holds Alice's access token — **EVERY ENFORCED CHECK PASSED — AND ATTACKER.EXAMPLE HOLDS ALICE'S ACCESS TOKEN AT ID.EXAMPLE**.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md). Section-level notes were checked against the catalog's copies of RFC 6749, RFC 7636, RFC 7515, Fett et al. and Sun and Beznosov, and against the published texts of OpenID Connect Core, RFC 9207 and RFC 9700; the DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread; a login, with three key pairs generated once per page, takes a few milliseconds.

## Non-goals

Real network flows; confidential clients; refresh tokens; DPoP and mTLS; logout; discovery and dynamic registration; algorithm-confusion attacks (see JWT Forge).

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Origin of the authorization-code flow.** Dick Hardt (ed.), “The OAuth 2.0 Authorization Framework,” RFC 6749, IETF, October 2012. [doi:10.17487/rfc6749](https://doi.org/10.17487/rfc6749). The login, step by step: Section 4.1 defines the authorization-code grant this exhibit runs: an authorization request and response through the browser, then the code exchanged at the token endpoint. Login CSRF: Section 10.12: CSRF against the redirect URI injects the attacker’s own code, so that the client works with the attacker’s resources instead of the victim’s. The client must bind the request to the browser’s session, and should carry that value in state.
- **OpenID Connect.** Nat Sakimura, John Bradley, Michael B. Jones, Breno de Medeiros and Chuck Mortimore, “OpenID Connect Core 1.0 incorporating errata set 2,” OpenID Foundation, December 2023. [OpenID Foundation specification](https://openid.net/specs/openid-connect-core-1_0.html). The login, step by step: Section 3.1 adds the ID token to that flow, and Section 3.1.3.7 lists the checks a client makes on it, among them the signature, issuer, audience, expiry and nonce. ID token checks: Section 3.1.3.7, ID token validation: the issuer must match exactly (item 2), the audience must contain the client’s id (item 3), the signature must verify (item 6), the time must be before exp (item 9) and the nonce must match the one sent (item 11). Item 6 lets a client that got the token straight from the token endpoint over TLS rely on TLS instead; a backend handed the token by an app cannot.
- **PKCE.** Nat Sakimura (ed.), John Bradley and Naveen Agarwal, “Proof Key for Code Exchange by OAuth Public Clients,” RFC 7636, IETF, September 2015. [doi:10.17487/rfc7636](https://doi.org/10.17487/rfc7636). The login, step by step: Appendix B gives the S256 example the exhibit recomputes first: the challenge is BASE64URL(SHA-256(verifier)). PKCE: a stolen code: Section 1 describes the interception of the code through a shared custom URI scheme, and two attackers: one who sees only responses, which the plain method stops, and one who also sees requests, which only S256 stops. Section 7.2 says plain SHOULD NOT be used. Challenge: Its server-side verification step: with a challenge on record, the token endpoint recomputes it from the verifier and compares. Section 1 gives the attacker the game plays, a malicious app that receives the code.
- **JWS and ES256.** Michael B. Jones, John Bradley and Nat Sakimura, “JSON Web Signature (JWS),” RFC 7515, IETF, May 2015. [doi:10.17487/rfc7515](https://doi.org/10.17487/rfc7515). The login, step by step: Appendix A.3 is an ES256 example, which the unit tests verify; the exhibit’s ID tokens use the same compact serialization and the same R || S signature format. ID token checks: The signature format checked here; an unsigned token with alg “none” is what a verifier that skips the signature check accepts.
- **Login CSRF in deployed sign-ins.** San-Tsai Sun and Konstantin Beznosov, “The Devil is in the (Implementation) Details: An Empirical Analysis of OAuth SSO Systems,” Proceedings of the 2012 ACM Conference on Computer and Communications Security, 2012, pp. 378–390. [doi:10.1145/2382196.2382238](https://doi.org/10.1145/2382196.2382238). Login CSRF: An empirical study of OAuth sign-in on real sites: relying parties that sent no state were open to session swapping, in which the victim is signed in under the attacker’s account.
- **Origin of the mix-up attack.** Daniel Fett, Ralf Küsters and Guido Schmitz, “A Comprehensive Formal Security Analysis of OAuth 2.0,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 1204–1215. [doi:10.1145/2976749.2978385](https://doi.org/10.1145/2976749.2978385). Mix-up: Section 3.2, the IdP mix-up attack, found during their formal analysis of OAuth 2.0, including the variant that needs only a web attacker; their fix is to put the provider’s identity in the authorization response.
- **The mix-up defence.** Karsten Meyer zu Selhausen and Daniel Fett, “OAuth 2.0 Authorization Server Issuer Identification,” RFC 9207, IETF, March 2022. [doi:10.17487/rfc9207](https://doi.org/10.17487/rfc9207). Mix-up: Standardizes that fix: the provider adds an iss parameter to every authorization response, and the client compares it with the issuer it started the login with.
- **Current best practice.** Torsten Lodderstedt, John Bradley, Andrey Labunets and Daniel Fett, “Best Current Practice for OAuth 2.0 Security,” RFC 9700 (BCP 240), IETF, January 2025. [doi:10.17487/rfc9700](https://doi.org/10.17487/rfc9700). Login CSRF: Section 2.1 lets PKCE, at a provider known to support it, or OpenID Connect’s nonce provide the CSRF protection that state provides — the three checks this exhibit switches. Redirect URI matching: Section 4.1.3: the provider must compare the requested redirect URI with the registered one by exact string matching, with one exception for the port of a localhost URI used by native apps. Mix-up: Section 4.4.2 gives the two mix-up defences: issuer identification, or a distinct redirect URI for each provider.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [JWT Forge](https://systemslibrarian.github.io/crypto-lab-jwt-forge/)
- [WebAuthn](https://systemslibrarian.github.io/crypto-lab-webauthn/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are a malicious app that receives Alice's authorization code; your Python `forge(oracle)` calls `oracle.observe()` once and returns `{"code": ..., "code_verifier": ...}`. You win when id.example issues tokens for Alice.

- **No PKCE:** the code alone redeems — success 1.
- **plain, responses only:** the verifier never reached you — success 0.
- **plain, requests too:** the leaked challenge is the verifier — success 1.
- **S256, requests too:** the leaked challenge is its SHA-256 — success 0.

Download `oidc-login-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
