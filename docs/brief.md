# NEW DEMO BRIEF — OIDC Login Under Attack

Written 31 Dec 2026 from the roadmap "Crypto Lab — labs still to build" (item 2) and built in
the same session against `audits/_MASTER-TEMPLATE.md`.

| Field | Value |
|---|---|
| Repo | `crypto-lab-oidc-login` |
| Short name (H1) | OIDC Login |
| Subtitle | OAuth 2.0 · OpenID Connect · PKCE · authorization-code flow |
| One-liner | A real authorization-code sign-in, attacked and repaired: PKCE, state, nonce, issuer and audience checks, redirect matching and mix-up. |
| Concept to teach | The cryptography in “Sign in with …” rarely fails; skipped comparisons do. Each check binds a response or token to one login, one client or one provider, and each attack exploits one missing binding. PKCE binds a code to whoever holds the verifier — which is not always the right party. |
| Primitives / spec | RFC 6749 §4.1; RFC 7636 (S256 and plain); OpenID Connect Core §3.1.3.7; ES256 compact JWS (RFC 7515) on WebCrypto P-256; RFC 9207; RFC 9700 §2.1, §4.1.3, §4.4. |
| `--accent` | `#f5a76e` (dark); `#a44f12` (light) |
| Favicon | 🔑 |
| In scope | One provider (id.example), one attacker provider (attacker.example), a public client (photos.example) and two users, all simulated in the page with real hashes and signatures. |
| Non-goals | Real network flows; confidential clients and client secrets; refresh tokens; DPoP and mTLS; logout; discovery and dynamic registration; algorithm-confusion attacks (JWT Forge covers them). |

Papers: Master Catalog CL30828 (RFC 6749), CL30823 (RFC 7636), CL27403 (RFC 7515), CL10450
(Sun and Beznosov 2012), CL10425 (Fett, Küsters and Schmitz 2016); not in the catalog: OpenID
Connect Core 1.0, RFC 9207, RFC 9700.

## 1. Scope

1. **The login, step by step** — the RFC 7636 Appendix B check, then a full login with every message,
   the PKCE values, the decoded ID token and the client's checks, stepped through as a sequence.
2. **PKCE: a stolen code** — a malicious app with the same redirect URL; no PKCE, plain, S256; an
   attacker who sees responses only or requests too.
3. **Login CSRF** — Mallory's code injected into Alice's browser; state, PKCE and nonce switchable.
4. **ID token checks** — nine tokens against an always-on profile check and a backend's five switchable checks, with accounts keyed by (iss, sub).
5. **Redirect URI matching** — exact, prefix and same-origin rules against five requested URIs.
6. **Mix-up** — the web-attacker variant of Fett et al.'s attack; the negative-claim fixture; RFC 9207.
7. **Challenge** — Forge, Tier A: redeem a stolen code in four logins.

## 2. Security / correctness invariants

- PKCE S256 equals BASE64URL(SHA-256(verifier)) (RFC 7636 Appendix B vector).
- ES256 verification accepts RFC 7515 Appendix A.3 and tokens verify under node:crypto.
- Codes are single use (only a successful redemption spends one), bound to client, redirect URI and
  challenge, and expire after 60 seconds.
- An ID token is accepted only if every enforced check passes; a switched-off check is shown as not made.
- The Challenge oracle never reveals the verifier; one call; sticky failure; scored once.

## 3. Architecture

`src/oidc/` (base64url, PKCE, JWS, provider, client, the cast, the scenarios) · `src/challenge/` ·
`src/ui/` (one panel per exhibit, lazy) · `python/` (native mirror of the game).

## 4–7. UI, visual semantics, edge cases, extension seams

Messages are numbered cards, attacker messages marked with ⚠ and a different edge colour, never colour
alone. Results retire when an input changes. Edge cases: a refused redemption leaves the code usable;
a callback with no session falls back to the first provider and fails state. Extension seams: DPoP,
confidential clients, the network-attacker mix-up, PAR.

## Acceptance checks (written from the specifications)

- RFC 7636 §1: stolen code wins with no PKCE and with plain when requests leak; loses with plain and
  responses only, and with S256.
- RFC 9700 §2.1: any one of state, PKCE (provider supports it) and nonce stops login CSRF.
- OIDC Core §3.1.3.7: each check stops its own attack tokens; exp alone stops nothing here because
  the stale token also carries an old nonce.
- RFC 9700 §4.1.3: only exact matching keeps the code from attacker.example.
- Negative claim (§4.1d): in the mix-up every enforced client check and id.example's PKCE check pass,
  and attacker.example holds Alice's token; with RFC 9207 the login is refused before any token request.
