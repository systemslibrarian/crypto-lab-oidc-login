/**
 * A relying party (OIDC client) for the authorization-code flow, with every
 * check it makes switchable so each exhibit can show what one missing check
 * lets through. A public client: no client secret, as for a mobile or
 * single-page app.
 */
import { randomToken, type RandomBytes } from './b64url';
import { decodeJws, verifyEs256, type Claims } from './jws';
import { OAuthError, type AuthRequest, type TokenRequest, type TokenResponse } from './idp';
import { challengeFor, type PkceMethod } from './pkce';

export interface IdTokenChecks {
  readonly signature: boolean;
  readonly iss: boolean;
  readonly aud: boolean;
  readonly exp: boolean;
  readonly nonce: boolean;
}
export const ALL_ID_TOKEN_CHECKS: IdTokenChecks = { signature: true, iss: true, aud: true, exp: true, nonce: true };

export interface CheckResult {
  readonly key: string;
  readonly ok: boolean;
  readonly text: string;
  /** false when the check is switched off: it is shown, not enforced. */
  readonly enforced: boolean;
}

export interface Expected {
  readonly issuer: string;
  readonly clientId: string;
  readonly nonce?: string;
  /** Public keys the client trusts, by issuer (from each provider's JWKS). */
  readonly keys: ReadonlyMap<string, CryptoKey>;
}

export interface IdTokenResult {
  readonly accepted: boolean;
  readonly claims?: Claims;
  readonly checks: readonly CheckResult[];
  readonly reason?: string;
}

/**
 * OpenID Connect Core §2: the claims every ID token must carry, with their types. This check
 * is always enforced — the five switches below are a teaching profile, and none of them turns
 * structural validation off. Returns the first problem, or undefined.
 */
export function profileProblem(c: Claims): string | undefined {
  const isStr = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
  if (!isStr(c.iss)) return 'iss is missing or not a string';
  if (!isStr(c.sub)) return 'sub is missing or not a string';
  if ((c.sub as string).length > 255 || !/^[\x20-\x7e]+$/.test(c.sub as string)) return 'sub is not 1 to 255 ASCII characters';
  const aud = c.aud;
  if (!(isStr(aud) || (Array.isArray(aud) && aud.length > 0 && aud.every(isStr)))) return 'aud is missing, or not a string or list of strings';
  if (typeof c.exp !== 'number' || !Number.isFinite(c.exp)) return 'exp is missing or not a number';
  if (typeof c.iat !== 'number' || !Number.isFinite(c.iat)) return 'iat is missing or not a number';
  if (c.nonce !== undefined && typeof c.nonce !== 'string') return 'nonce is not a string';
  return undefined;
}

/** OpenID Connect Core §3.1.3.7, the checks that matter here, each switchable, after the always-on profile check. */
export async function validateIdToken(token: string, expected: Expected, checks: IdTokenChecks, now: number): Promise<IdTokenResult> {
  let decoded;
  try {
    decoded = decodeJws(token);
  } catch (error) {
    return { accepted: false, checks: [], reason: `malformed ID token: ${(error as Error).message}` };
  }
  const c = decoded.payload;
  const out: CheckResult[] = [];
  const problem = profileProblem(c);
  out.push({ key: 'profile', ok: problem === undefined, enforced: true, text: problem === undefined ? 'required claims present, with the right types (always checked)' : `not a valid ID token: ${problem}` });
  // The key is chosen by the token's own iss among trusted providers; checking iss is a separate step.
  const key = typeof c.iss === 'string' ? expected.keys.get(c.iss) : undefined;
  const sigOk = decoded.header.alg === 'ES256' && key !== undefined && (await verifyEs256(decoded, key));
  out.push({ key: 'signature', ok: sigOk, enforced: checks.signature, text: sigOk ? `ES256 signature valid under ${String(c.iss)}’s published key` : decoded.header.alg === 'none' ? 'alg is "none": the token is not signed' : 'signature does not verify under any trusted key' });
  const issOk = c.iss === expected.issuer;
  out.push({ key: 'iss', ok: issOk, enforced: checks.iss, text: issOk ? `iss is ${expected.issuer}` : `iss is ${String(c.iss)}, not ${expected.issuer}` });
  // §3.1.3.7 item 3: this client must be an audience, and every other audience must be one it trusts.
  // This client trusts no other audience.
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  const extra = aud.filter((a) => a !== expected.clientId);
  const audOk = aud.includes(expected.clientId) && extra.length === 0;
  out.push({ key: 'aud', ok: audOk, enforced: checks.aud, text: audOk ? `aud is this client, ${expected.clientId}, and no one else` : aud.includes(expected.clientId) ? `aud also names ${extra.map(String).join(', ')}, an audience this client does not trust` : `aud is ${aud.map(String).join(', ')}, not ${expected.clientId}` });
  const expOk = typeof c.exp === 'number' && now < c.exp;
  out.push({ key: 'exp', ok: expOk, enforced: checks.exp, text: expOk ? `not expired (exp ${String(c.exp)} > now ${now})` : `expired (exp ${String(c.exp)} ≤ now ${now})` });
  const nonceOk = expected.nonce !== undefined && c.nonce === expected.nonce;
  out.push({ key: 'nonce', ok: nonceOk, enforced: checks.nonce, text: nonceOk ? 'nonce matches this login' : `nonce ${c.nonce === undefined ? 'missing' : String(c.nonce)} does not match this login` });
  const failed = out.find((r) => r.enforced && !r.ok);
  return { accepted: !failed, claims: c, checks: out, reason: failed?.text };
}

export interface ProviderConfig {
  readonly name: string;
  readonly issuer: string;
  /** This client's id at that provider. */
  readonly clientId: string;
  /** Where the client sends token requests for this provider. */
  readonly tokenEndpoint: (req: TokenRequest, now: number) => Promise<TokenResponse>;
}

export interface ClientChecks {
  /** RFC 6749 §10.12: compare the returned state with the one in this browser's session. */
  readonly state: boolean;
  /** RFC 7636: none, plain or S256. */
  readonly pkce: 'none' | PkceMethod;
  /** RFC 9207: compare the response's iss with the provider this login started with. */
  readonly issParam: boolean;
  readonly idToken: IdTokenChecks;
}

export const STRICT: ClientChecks = { state: true, pkce: 'S256', issParam: true, idToken: ALL_ID_TOKEN_CHECKS };

/** What the client keeps in the browser's session cookie while a login is under way. */
export interface LoginSession {
  readonly provider: string;
  readonly state: string;
  readonly nonce: string;
  readonly verifier?: string;
}

export interface LoginResult {
  readonly ok: boolean;
  readonly sub?: string;
  readonly iss?: string;
  readonly checks: readonly CheckResult[];
  readonly reason?: string;
  /** The token request, if the client made one, and the provider it went to. */
  readonly tokenRequest?: { readonly to: string; readonly body: TokenRequest };
}

export class RelyingParty {
  constructor(
    readonly redirectUri: string,
    readonly providers: ReadonlyMap<string, ProviderConfig>,
    readonly keys: ReadonlyMap<string, CryptoKey>,
    readonly checks: ClientChecks,
    private readonly random: RandomBytes,
  ) {}

  /** Start a login: the session to store and the authorization request to send the browser with. */
  async begin(providerName: string): Promise<{ session: LoginSession; request: AuthRequest }> {
    const p = this.providers.get(providerName);
    if (!p) throw new Error(`unknown provider ${providerName}`);
    const state = randomToken(this.random, 16);
    const nonce = randomToken(this.random, 16);
    const verifier = this.checks.pkce === 'none' ? undefined : randomToken(this.random);
    const request: AuthRequest = {
      response_type: 'code',
      client_id: p.clientId,
      redirect_uri: this.redirectUri,
      scope: 'openid',
      state,
      nonce,
      ...(verifier ? { code_challenge: await challengeFor(verifier, this.checks.pkce as PkceMethod), code_challenge_method: this.checks.pkce as PkceMethod } : {}),
    };
    return { session: { provider: providerName, state, nonce, ...(verifier ? { verifier } : {}) }, request };
  }

  /** The redirect URI's handler: the browser arrives with the authorization response and its session cookie. */
  async callback(session: LoginSession | undefined, params: { code?: string; state?: string; iss?: string }, now: number): Promise<LoginResult> {
    const rows: CheckResult[] = [];
    const stop = (reason: string): LoginResult => ({ ok: false, checks: rows, reason });
    // With no login under way in this browser there is no provider, nonce or verifier to check
    // against. Always refused, whatever the switches: no check is skipped by guessing.
    if (session === undefined) {
      rows.push({ key: 'session', ok: false, enforced: true, text: 'this browser started no login' });
      return stop(rows[rows.length - 1].text);
    }
    const stateOk = params.state === session.state;
    rows.push({ key: 'state', ok: stateOk, enforced: this.checks.state, text: stateOk ? 'state matches this browser’s login' : 'state does not match this browser’s login' });
    if (this.checks.state && !stateOk) return stop(rows[rows.length - 1].text);
    const providerName = session.provider;
    const p = this.providers.get(providerName)!;
    const issOk = params.iss === p.issuer;
    rows.push({ key: 'iss-param', ok: issOk, enforced: this.checks.issParam, text: issOk ? `response iss is ${p.issuer}, the provider this login started with` : `response iss is ${params.iss ?? 'absent'}, but this login started with ${p.issuer}` });
    if (this.checks.issParam && !issOk) return stop(rows[rows.length - 1].text);
    if (typeof params.code !== 'string') return stop('no code in the response');
    const body: TokenRequest = {
      grant_type: 'authorization_code',
      code: params.code,
      client_id: p.clientId,
      redirect_uri: this.redirectUri,
      ...(session.verifier ? { code_verifier: session.verifier } : {}),
    };
    let tokens: TokenResponse;
    try {
      tokens = await p.tokenEndpoint(body, now);
    } catch (error) {
      const message = error instanceof OAuthError ? error.message : `token request failed: ${(error as Error).message}`;
      rows.push({ key: 'token', ok: false, enforced: true, text: `${p.name}’s token endpoint refused: ${message}` });
      return { ok: false, checks: rows, reason: rows[rows.length - 1].text, tokenRequest: { to: p.name, body } };
    }
    rows.push({ key: 'token', ok: true, enforced: true, text: `${p.name}’s token endpoint returned tokens` });
    const v = await validateIdToken(tokens.id_token, { issuer: p.issuer, clientId: p.clientId, nonce: session.nonce, keys: this.keys }, this.checks.idToken, now);
    rows.push(...v.checks);
    if (!v.accepted) return { ok: false, checks: rows, reason: v.reason, tokenRequest: { to: p.name, body } };
    // The profile check guarantees both are strings. The account is the pair (OIDC Core §5.7).
    return { ok: true, sub: v.claims!.sub as string, iss: v.claims!.iss as string, checks: rows, tokenRequest: { to: p.name, body } };
  }
}
