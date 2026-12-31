/**
 * An OpenID Provider (authorization server) for the authorization-code flow:
 * RFC 6749 §4.1, RFC 7636 (PKCE), OpenID Connect Core §3.1, RFC 9207 (iss).
 * It runs in the page; there is no network. Its own rules are fixed unless an
 * exhibit says otherwise: codes are single use, bound to the client, the
 * redirect URI and the PKCE challenge, and live 60 seconds (valid while
 * now < issued + 60). Access tokens name a user and expire; scopes are not
 * modelled, so a resource check here is about identity only.
 */
import { randomToken, type RandomBytes } from './b64url';
import { signJws, type SigningKey } from './jws';
import { pkceMatches, type PkceMethod } from './pkce';

export type RedirectMatch = 'exact' | 'prefix' | 'origin';

export interface IdpOptions {
  readonly issuer: string;
  /** How a requested redirect_uri is compared with the registered one (RFC 9700 §4.1.3 requires exact). */
  readonly redirectMatch: RedirectMatch;
  /** RFC 9207: add iss to every authorization response. */
  readonly issParam: boolean;
  /** Refuse an authorization request without a code_challenge (RFC 7636 §4.4.1). */
  readonly requirePkce: boolean;
  /**
   * LEGACY, for the downgrade exhibit only: ignore a code_verifier when the authorization
   * request carried no code_challenge, as RFC 7636 §4.6 servers did. RFC 9700 §4.8.2
   * requires rejecting it; the default (false) does.
   */
  readonly legacyIgnoreVerifier?: boolean;
}

export interface AuthRequest {
  readonly response_type: 'code';
  readonly client_id: string;
  readonly redirect_uri: string;
  readonly scope: string;
  readonly state?: string;
  readonly nonce?: string;
  readonly code_challenge?: string;
  readonly code_challenge_method?: PkceMethod;
}

/** The redirect the provider sends the browser to, carrying the authorization response. */
export interface AuthResponse {
  readonly redirect_uri: string;
  readonly params: { readonly code: string; readonly state?: string; readonly iss?: string };
}

export interface TokenRequest {
  readonly grant_type: 'authorization_code';
  readonly code: string;
  readonly client_id: string;
  readonly redirect_uri: string;
  readonly code_verifier?: string | null;
}

export interface TokenResponse {
  readonly access_token: string;
  readonly id_token: string;
  readonly token_type: 'Bearer';
  readonly expires_in: number;
}

export class OAuthError extends Error {
  constructor(readonly error: string, description: string) {
    super(`${error}: ${description}`);
  }
}

interface Grant {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly sub: string;
  readonly nonce?: string;
  readonly challenge?: string;
  readonly method?: PkceMethod;
  readonly expires: number;
  used: boolean;
}

/** RFC 9700 §4.1.3: exact string comparison. The other two rules exist to be attacked. */
export function redirectAllowed(mode: RedirectMatch, registered: string, requested: string): boolean {
  if (mode === 'exact') return requested === registered;
  if (mode === 'prefix') return requested.startsWith(registered);
  try {
    return new URL(requested).origin === new URL(registered).origin;
  } catch {
    return false;
  }
}

export class OpenIdProvider {
  private readonly clients = new Map<string, string>();
  private readonly users = new Map<string, string>();
  private readonly grants = new Map<string, Grant>();
  /** Every token request received, as the provider saw it. */
  readonly tokenRequests: TokenRequest[] = [];
  /** Tokens issued, by access token, so a resource check can name the user. Identity and expiry only: no scopes. */
  readonly accessTokens = new Map<string, { readonly sub: string; readonly expires: number }>();

  constructor(
    readonly options: IdpOptions,
    readonly key: SigningKey,
    private readonly random: RandomBytes,
  ) {}

  get issuer(): string {
    return this.options.issuer;
  }

  registerClient(clientId: string, redirectUri: string): void {
    this.clients.set(clientId, redirectUri);
  }

  addUser(username: string, sub: string): void {
    this.users.set(username, sub);
  }

  /** The user has signed in and consented; the provider answers the authorization request. */
  authorize(req: AuthRequest, username: string, now: number): AuthResponse {
    const registered = this.clients.get(req.client_id);
    if (!registered) throw new OAuthError('unauthorized_client', `unknown client_id ${req.client_id}`);
    if (!redirectAllowed(this.options.redirectMatch, registered, req.redirect_uri)) throw new OAuthError('invalid_request', 'redirect_uri does not match the registered URI');
    if (req.response_type !== 'code') throw new OAuthError('unsupported_response_type', 'only code is supported');
    if (this.options.requirePkce && !req.code_challenge) throw new OAuthError('invalid_request', 'code challenge required');
    const method = req.code_challenge ? (req.code_challenge_method ?? 'plain') : undefined;
    const sub = this.users.get(username);
    if (!sub) throw new OAuthError('access_denied', `no user ${username}`);
    const code = randomToken(this.random);
    this.grants.set(code, { clientId: req.client_id, redirectUri: req.redirect_uri, sub, nonce: req.nonce, challenge: req.code_challenge, method, expires: now + 60, used: false });
    return {
      redirect_uri: req.redirect_uri,
      params: { code, ...(req.state !== undefined ? { state: req.state } : {}), ...(this.options.issParam ? { iss: this.issuer } : {}) },
    };
  }

  /** The token endpoint (RFC 6749 §4.1.3, RFC 7636 §4.6). Public clients: no client secret. */
  async token(req: TokenRequest, now: number): Promise<TokenResponse> {
    this.tokenRequests.push({ ...req });
    const grant = this.grants.get(req.code);
    if (!grant) throw new OAuthError('invalid_grant', 'unknown code');
    if (grant.used) throw new OAuthError('invalid_grant', 'code already used');
    if (now >= grant.expires) throw new OAuthError('invalid_grant', 'code expired');
    if (grant.clientId !== req.client_id) throw new OAuthError('invalid_grant', 'code was issued to another client');
    if (grant.redirectUri !== req.redirect_uri) throw new OAuthError('invalid_grant', 'redirect_uri differs from the authorization request');
    // RFC 9700 §4.8.2: a verifier with no challenge on record is a PKCE downgrade, refused.
    // The legacy rule (ignore it) exists only for the downgrade exhibit.
    if (grant.challenge === undefined && req.code_verifier != null && !this.options.legacyIgnoreVerifier) {
      throw new OAuthError('invalid_grant', 'code_verifier sent, but the authorization request had no code_challenge');
    }
    if (grant.challenge !== undefined && !(await pkceMatches(grant.method!, req.code_verifier, grant.challenge))) {
      throw new OAuthError('invalid_grant', 'code_verifier does not match the code_challenge');
    }
    // Claimed only by a successful redemption, so a refused attempt does not lock the real client out.
    // Checked again after the await: two redemptions in flight together must not both pass.
    if (grant.used) throw new OAuthError('invalid_grant', 'code already used');
    grant.used = true;
    return this.issue(grant.sub, grant.clientId, grant.nonce, now);
  }

  /** Mint tokens for a user, as after any successful login (also used to give an attacker's app its own tokens). */
  async issue(sub: string, audience: string, nonce: string | undefined, now: number, lifetime = 300): Promise<TokenResponse> {
    const accessToken = randomToken(this.random);
    this.accessTokens.set(accessToken, { sub, expires: now + lifetime });
    const idToken = await signJws({ iss: this.issuer, sub, aud: audience, iat: now, exp: now + lifetime, ...(nonce !== undefined ? { nonce } : {}) }, this.key);
    return { access_token: accessToken, id_token: idToken, token_type: 'Bearer', expires_in: lifetime };
  }

  /** A protected resource at this provider: whose data does this access token open at time now? */
  whoseToken(accessToken: string, now: number): string | undefined {
    const t = this.accessTokens.get(accessToken);
    return t && now < t.expires ? t.sub : undefined;
  }
}
