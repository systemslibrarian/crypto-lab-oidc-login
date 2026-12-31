/**
 * The exhibits' runs. Each returns the messages exchanged (for the page to
 * show) and an outcome computed from what the provider and client actually did.
 */
import { randomToken, type RandomBytes, cryptoBytes } from './b64url';
import { signJws, unsignedJws } from './jws';
import { OAuthError, redirectAllowed, type AuthRequest, type AuthResponse, type RedirectMatch, type TokenRequest, type TokenResponse } from './idp';
import { STRICT, validateIdToken, type IdTokenChecks, type IdTokenResult, type LoginResult, type LoginSession } from './rp';
import type { PkceMethod } from './pkce';
import { ALICE, ATTACKER, CLIENT_AT_ATTACKER, CLIENT_AT_HONEST, HONEST, MALLORY, NOW, REDIRECT, makeWorld } from './world';

export type Lane = 'app' | 'browser' | 'idp';
export interface Message {
  readonly from: string;
  readonly to: string;
  readonly label: string;
  readonly fields: readonly (readonly [string, string])[];
  readonly attacker?: boolean;
  /**
   * For the sequence view: the lanes the message passes through, in order. Two hops through
   * 'browser' is a redirect (front channel); one hop not involving the browser is a direct request.
   */
  readonly path?: readonly Lane[];
}

const requestFields = (r: AuthRequest): [string, string][] =>
  Object.entries(r).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]);
const tokenFields = (t: TokenRequest): [string, string][] =>
  Object.entries(t).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]);
const responseFields = (r: AuthResponse): [string, string][] => [['redirect_uri', r.redirect_uri], ...Object.entries(r.params).map(([k, v]) => [k, String(v)] as [string, string])];

// ── 01 The honest login ──────────────────────────────────────────────────────

export interface HonestRun {
  readonly messages: readonly Message[];
  readonly session: LoginSession;
  readonly request: AuthRequest;
  readonly response: AuthResponse;
  readonly result: LoginResult;
  readonly idToken: string;
}

export async function honestLogin(random: RandomBytes = cryptoBytes): Promise<HonestRun> {
  let idToken = '';
  const w = await makeWorld({ checks: STRICT, random });
  // Wrap the token endpoint only to show the response on the page.
  const real = w.client.providers.get('id.example')!;
  (w.client.providers as Map<string, typeof real>).set('id.example', { ...real, tokenEndpoint: async (req, now) => { const t = await w.honest.token(req, now); idToken = t.id_token; return t; } });
  const { session, request } = await w.client.begin('id.example');
  const response = w.honest.authorize(request, ALICE.username, NOW);
  const result = await w.client.callback(session, response.params, NOW + 2);
  const messages: Message[] = [
    { from: 'photos.example', to: 'browser → id.example', label: 'Authorization request — a redirect through Alice’s browser (front channel)', fields: requestFields(request), path: ['app', 'browser', 'idp'] },
    { from: 'alice', to: 'id.example', label: 'Alice signs in and consents, at id.example only', fields: [['user', ALICE.username]], path: ['browser', 'idp'] },
    { from: 'id.example', to: 'browser → photos.example', label: 'Authorization response — a redirect back through the browser (front channel)', fields: responseFields(response), path: ['idp', 'browser', 'app'] },
    { from: 'photos.example', to: 'id.example', label: 'Token request — sent directly, not through a redirect', fields: tokenFields(result.tokenRequest!.body), path: ['app', 'idp'] },
    { from: 'id.example', to: 'photos.example', label: 'Token response', fields: [['id_token', idToken], ['access_token', '(an opaque string, kept by the app)'], ['token_type', 'Bearer']], path: ['idp', 'app'] },
  ];
  return { messages, session, request, response, result, idToken };
}

// ── 02 A stolen code and PKCE ────────────────────────────────────────────────

export type Observer = 'responses' | 'requests';
export interface StolenCodeRun {
  readonly messages: readonly Message[];
  readonly attackerTokens: boolean;
  readonly attackerSub?: string;
  readonly attackerError?: string;
  readonly appResult: LoginResult;
  readonly verifierTried?: string;
}

/**
 * RFC 7636 §1: a malicious app registered for the same custom-scheme redirect receives the
 * authorization response. If it can also read the authorization request (a logged URL), it
 * sees the code_challenge too. It redeems the code first; the real app's redemption comes second.
 */
export async function stolenCode(pkce: 'none' | PkceMethod, observer: Observer, random: RandomBytes = cryptoBytes): Promise<StolenCodeRun> {
  const w = await makeWorld({ checks: { ...STRICT, pkce }, random });
  const { session, request } = await w.client.begin('id.example');
  const response = w.honest.authorize(request, ALICE.username, NOW);
  const sawChallenge = observer === 'requests' ? request.code_challenge : undefined;
  // The attacker's best guess: the challenge itself (right only for plain), else nothing to go on.
  const verifierTried = pkce === 'none' ? undefined : sawChallenge ?? randomToken(random);
  const steal: TokenRequest = { grant_type: 'authorization_code', code: response.params.code, client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, ...(verifierTried ? { code_verifier: verifierTried } : {}) };
  let attackerTokens = false;
  let attackerSub: string | undefined;
  let attackerError: string | undefined;
  try {
    const t = await w.honest.token(steal, NOW + 1);
    attackerTokens = true;
    attackerSub = w.honest.whoseToken(t.access_token, NOW + 1);
  } catch (error) {
    attackerError = (error as Error).message;
  }
  const appResult = await w.client.callback(session, response.params, NOW + 2);
  const messages: Message[] = [
    { from: 'photos app', to: 'browser → id.example', label: observer === 'requests' ? 'Authorization request — the malicious app reads it from a log' : 'Authorization request (the malicious app cannot see it)', fields: requestFields(request), attacker: observer === 'requests' },
    { from: 'id.example', to: 'photos:// redirect', label: 'Authorization response — delivered to the malicious app as well', fields: responseFields(response), attacker: true },
    { from: 'malicious app', to: 'id.example', label: 'The malicious app redeems the code first', fields: tokenFields(steal), attacker: true },
    { from: 'photos app', to: 'id.example', label: 'The real app redeems the same code second', fields: tokenFields(appResult.tokenRequest?.body ?? steal) },
  ];
  return { messages, attackerTokens, attackerSub, attackerError, appResult, verifierTried };
}

export interface DowngradeRun {
  readonly messages: readonly Message[];
  readonly result: LoginResult;
  /** Whose account the attacker's browser is signed in to at the photo app, if any. */
  readonly attackerSignedInAs?: string;
}

/**
 * RFC 9700 §4.8.2, the PKCE downgrade. The attacker starts a login of his own at the photo app,
 * which uses S256, and keeps its authorization request — with his state and nonce — but removes
 * code_challenge. He sends Alice that link. She signs in at id.example, so the code is hers and
 * bound to no challenge; it reaches him (as in the stolen-code case), and he finishes HIS login
 * with it. The app redeems it with his session's verifier. A modern provider refuses a verifier
 * when no challenge was sent; a legacy one ignores it, and the attacker is signed in as Alice.
 * state and nonce are no help: they are his own, from his own session.
 */
export async function pkceDowngrade(legacyProvider: boolean, random: RandomBytes = cryptoBytes): Promise<DowngradeRun> {
  const w = await makeWorld({ checks: STRICT, random, honest: { legacyIgnoreVerifier: legacyProvider } });
  const attackers = await w.client.begin('id.example');
  const { code_challenge: _c, code_challenge_method: _m, ...stripped } = attackers.request;
  void _c;
  void _m;
  const response = w.honest.authorize(stripped, ALICE.username, NOW);
  const result = await w.client.callback(attackers.session, response.params, NOW + 3);
  const messages: Message[] = [
    { from: 'attacker', to: 'photos.example', label: 'The attacker starts a login of his own; the app keeps his state, nonce and verifier', fields: [['state', attackers.session.state], ['nonce', attackers.session.nonce], ['code_challenge', attackers.request.code_challenge ?? '']], attacker: true },
    { from: 'attacker’s link', to: 'Alice’s browser → id.example', label: 'He sends Alice his authorization request with code_challenge removed', fields: requestFields(stripped), attacker: true },
    { from: 'id.example', to: 'photos:// redirect', label: 'Alice signs in; her code, bound to no challenge, reaches the attacker', fields: responseFields(response), attacker: true },
    { from: 'attacker’s browser', to: 'photos.example', label: 'He finishes his own login with Alice’s code', fields: Object.entries(response.params).map(([k, v]) => [k, String(v)] as [string, string]), attacker: true },
    ...(result.tokenRequest ? [{ from: 'photos.example', to: 'id.example', label: 'The app redeems it with the verifier from the attacker’s session', fields: tokenFields(result.tokenRequest.body) }] : []),
  ];
  return { messages, result, attackerSignedInAs: result.ok ? result.sub : undefined };
}

// ── 03 Login CSRF and state ──────────────────────────────────────────────────

export interface CsrfRun {
  readonly messages: readonly Message[];
  readonly result: LoginResult;
  readonly victimLoggedInAs?: string;
}

/**
 * RFC 6749 §10.12. Mallory runs a login of his own and stops before the redirect, keeping its
 * code and state. Three checks each bind the response to Alice's own login attempt: state, the
 * PKCE verifier (the code is bound to Mallory's challenge) and the ID token's nonce. His page sends Alice's browser to the client's login (so it holds a session of
 * its own) and then straight to the callback with Mallory's code.
 */
export async function loginCsrf(checkState: boolean, pkce: 'none' | PkceMethod, checkNonce: boolean, random: RandomBytes = cryptoBytes): Promise<CsrfRun> {
  const w = await makeWorld({ checks: { ...STRICT, state: checkState, pkce, idToken: { ...STRICT.idToken, nonce: checkNonce } }, random });
  const mallorys = await w.client.begin('id.example');
  const forged = w.honest.authorize(mallorys.request, MALLORY.username, NOW);
  const alices = await w.client.begin('id.example');
  const result = await w.client.callback(alices.session, forged.params, NOW + 5);
  const messages: Message[] = [
    { from: 'mallory', to: 'id.example', label: 'Mallory logs in as himself and stops before the redirect', fields: responseFields(forged), attacker: true },
    { from: 'mallory’s page', to: 'Alice’s browser', label: 'Alice’s browser is sent to the client’s login, then to the callback with Mallory’s code', fields: [['state in Alice’s session', alices.session.state], ['state in the forged callback', forged.params.state ?? '']], attacker: true },
    { from: 'Alice’s browser', to: 'photos.example', label: 'Callback with Mallory’s code and state, and Alice’s session cookie', fields: Object.entries(forged.params).map(([k, v]) => [k, String(v)] as [string, string]) },
  ];
  return { messages, result, victimLoggedInAs: result.ok ? result.sub : undefined };
}

// ── 04 ID token checks ───────────────────────────────────────────────────────

export const ID_TOKEN_ATTACKS = ['genuine', 'forged-signature', 'alg-none', 'other-issuer', 'other-app', 'extra-audience', 'replayed', 'replayed-expired', 'numeric-sub'] as const;
export type IdTokenAttack = (typeof ID_TOKEN_ATTACKS)[number];
export const ATTACK_LABELS: Readonly<Record<IdTokenAttack, string>> = {
  genuine: 'Alice’s own token for this login (control)',
  'forged-signature': 'Claims to be from id.example, signed with the attacker’s key',
  'alg-none': 'Header says alg "none", no signature',
  'other-issuer': 'Signed by attacker.example, a provider the backend also accepts, with Alice’s sub',
  'other-app': 'A genuine id.example token for Alice, issued to the attacker’s quiz app',
  'extra-audience': 'A genuine id.example token for Alice, issued to this app AND the quiz app',
  replayed: 'Alice’s genuine token from an earlier login, still unexpired',
  'replayed-expired': 'Alice’s genuine token from yesterday’s login, found in a log',
  'numeric-sub': 'Signed by id.example, but sub is a number, not a string',
};

/** How the backend finds the local account for a token: OIDC Core §5.7 says by the pair (iss, sub). */
export type AccountKey = 'iss-sub' | 'sub';

export interface IdTokenRow {
  readonly attack: IdTokenAttack;
  readonly token: string;
  readonly result: IdTokenResult;
  /** The local account the sender is signed in to, as `iss sub`, or undefined when refused. */
  readonly account?: string;
  readonly acceptedAsAlice: boolean;
}

/** Alice's account at the photo backend. */
export const ALICE_ACCOUNT = `${HONEST} ${ALICE.sub}`;

/**
 * A backend that signs users in from an ID token its app sends it. This login's nonce is fixed;
 * the attacker learns it by starting a login himself and relays it into the quiz app's request.
 */
export async function idTokenAttacks(checks: IdTokenChecks, accountKey: AccountKey = 'iss-sub'): Promise<IdTokenRow[]> {
  const w = await makeWorld({ checks: STRICT });
  const nonce = 'n-3c41b9e0';
  const good = { iss: HONEST, sub: ALICE.sub, aud: CLIENT_AT_HONEST, iat: NOW, exp: NOW + 300, nonce };
  const tokens: Record<IdTokenAttack, string> = {
    genuine: await signJws(good, w.keys.honest),
    'forged-signature': await signJws(good, w.keys.rogue, { kid: w.keys.honest.kid }),
    'alg-none': unsignedJws(good),
    'other-issuer': await signJws({ ...good, iss: ATTACKER }, w.keys.attacker),
    'other-app': await signJws({ ...good, aud: 'quiz-app' }, w.keys.honest),
    'extra-audience': await signJws({ ...good, aud: [CLIENT_AT_HONEST, 'quiz-app'] }, w.keys.honest),
    replayed: await signJws({ ...good, iat: NOW - 120, exp: NOW + 180, nonce: 'n-older-login' }, w.keys.honest),
    'replayed-expired': await signJws({ ...good, iat: NOW - 86_400, exp: NOW - 86_100, nonce: 'n-yesterday' }, w.keys.honest),
    'numeric-sub': await signJws({ ...good, sub: Number(ALICE.sub) }, w.keys.honest),
  };
  const keys = new Map<string, CryptoKey>([[HONEST, w.keys.honest.publicKey], [ATTACKER, w.keys.attacker.publicKey]]);
  const rows: IdTokenRow[] = [];
  for (const attack of ID_TOKEN_ATTACKS) {
    const result = await validateIdToken(tokens[attack], { issuer: HONEST, clientId: CLIENT_AT_HONEST, nonce, keys }, checks, NOW + 10);
    // A sub-only backend files every provider's users in one namespace; (iss, sub) keeps them apart.
    const account = result.accepted ? (accountKey === 'sub' ? `${HONEST} ${result.claims?.sub as string}` : `${result.claims?.iss as string} ${result.claims?.sub as string}`) : undefined;
    rows.push({ attack, token: tokens[attack], result, account, acceptedAsAlice: account === ALICE_ACCOUNT });
  }
  return rows;
}

// ── 05 Redirect URI matching ─────────────────────────────────────────────────

export const REDIRECT_CANDIDATES = [
  { uri: REDIRECT, why: 'the registered URI' },
  { uri: 'https://photos.example/callback/../redirect?to=https://attacker.example/collect', why: 'starts with the registered URI; resolves to the site’s open redirector' },
  { uri: 'https://photos.example/forum/topic?id=7', why: 'same origin; a forum page that loads an image from attacker.example' },
  { uri: 'https://photos.example@attacker.example/callback', why: 'looks like photos.example; the host is attacker.example' },
  { uri: 'https://attacker.example/callback', why: 'another site' },
] as const;

export interface RedirectRow { readonly uri: string; readonly why: string; readonly accepted: boolean; readonly resolved: string; readonly codeReaches: 'photos app' | 'attacker' | 'nobody' }

/** Where the browser really goes, from the URL as a browser parses it, and who can read the code there. */
export function codeDestination(uri: string): { resolved: string; reaches: 'photos app' | 'attacker' } {
  const u = new URL(uri);
  const resolved = `${u.origin}${u.pathname}`;
  if (u.origin !== 'https://photos.example') return { resolved, reaches: 'attacker' };
  if (u.pathname === '/callback') return { resolved, reaches: 'photos app' };
  // The open redirector forwards the browser with its query string; the forum page leaks it in Referer.
  return { resolved, reaches: 'attacker' };
}

/** The URL components, as a browser parses them, in which a requested URI differs from the registered one. */
export function uriDifferences(registered: string, requested: string): string[] {
  const a = new URL(registered);
  const b = new URL(requested);
  const out: string[] = [];
  if (a.protocol !== b.protocol) out.push(`scheme: ${b.protocol.replace(':', '')}`);
  if (b.username || b.password) out.push(`user info before @: ${b.username}`);
  if (a.hostname !== b.hostname) out.push(`host: ${b.hostname}`);
  if (a.port !== b.port) out.push(`port: ${b.port || '(default)'}`);
  if (a.pathname !== b.pathname) out.push(`path: ${b.pathname}${/\/\.\.?\//.test(requested) ? ' (after resolving ../)' : ''}`);
  if (a.search !== b.search) out.push(`query: ${b.search}`);
  return out;
}

export function redirectMatrix(mode: RedirectMatch): RedirectRow[] {
  return REDIRECT_CANDIDATES.map(({ uri, why }) => {
    const accepted = redirectAllowed(mode, REDIRECT, uri);
    const d = codeDestination(uri);
    return { uri, why, accepted, resolved: d.resolved, codeReaches: accepted ? d.reaches : 'nobody' };
  });
}

// ── 06 Mix-up ────────────────────────────────────────────────────────────────

export interface MixUpRun {
  readonly messages: readonly Message[];
  readonly result: LoginResult;
  /** Alice's access token at id.example, if the attacker obtained one. */
  readonly attackerHoldsAlice: boolean;
  /** The honest provider checked the PKCE verifier when the attacker redeemed, and it matched. */
  readonly honestPkceOk: boolean;
  readonly stolenRequest?: TokenRequest;
  /** The issuer this login started with, and the iss the authorization response carried. */
  readonly startedWith: string;
  readonly responseIss?: string;
}

/**
 * Fett, Küsters and Schmitz (CCS 2016) §3.2, the web-attacker variant: Alice chooses to log in with
 * attacker.example, whose authorization endpoint sends her browser on to id.example with the
 * client's id there, keeping state, nonce and code_challenge. The client believes the response
 * comes from attacker.example and sends the code — and its PKCE verifier — to attacker.example.
 */
export async function mixUp(checkIssParam: boolean, random: RandomBytes = cryptoBytes): Promise<MixUpRun> {
  const captured: { req?: TokenRequest } = {};
  let attackerHoldsAlice = false;
  let honestPkceOk = false;
  // attacker.example's token endpoint: keep the request, redeem it at id.example, and answer the
  // client with an ID token of its own so that the login looks normal.
  const w = await makeWorld({
    checks: { ...STRICT, issParam: checkIssParam },
    random,
    attackerTokenEndpoint: async (req: TokenRequest, now: number): Promise<TokenResponse> => {
      captured.req = req;
      try {
        const stolen = await w.honest.token({ ...req, client_id: CLIENT_AT_HONEST }, now);
        honestPkceOk = true;
        attackerHoldsAlice = w.honest.whoseToken(stolen.access_token, now) === ALICE.sub;
      } catch (error) {
        if (!(error instanceof OAuthError)) throw error;
      }
      const nonce = pending?.nonce;
      return w.attacker.issue('attacker-alice', CLIENT_AT_ATTACKER, nonce, now);
    },
  });
  let pending: LoginSession | undefined;
  const { session, request } = await w.client.begin('attacker.example');
  pending = session;
  const forwarded: AuthRequest = { ...request, client_id: CLIENT_AT_HONEST };
  const response = w.honest.authorize(forwarded, ALICE.username, NOW);
  const result = await w.client.callback(session, response.params, NOW + 2);
  const messages: Message[] = [
    { from: 'photos.example', to: 'browser → attacker.example', label: 'Alice chose “Sign in with attacker.example”', fields: requestFields(request) },
    { from: 'attacker.example', to: 'browser → id.example', label: 'attacker.example forwards her to id.example with the client’s id there', fields: requestFields(forwarded), attacker: true },
    { from: 'id.example', to: 'browser → photos.example', label: 'Alice signs in at id.example; the response returns to the client', fields: responseFields(response) },
    ...(result.tokenRequest ? [{ from: 'photos.example', to: result.tokenRequest.to, label: `The client redeems the code at ${result.tokenRequest.to}`, fields: tokenFields(result.tokenRequest.body), attacker: result.tokenRequest.to === 'attacker.example' }] : []),
    ...(captured.req ? [{ from: 'attacker.example', to: 'id.example', label: 'attacker.example redeems the same code and verifier at id.example', fields: tokenFields({ ...captured.req, client_id: CLIENT_AT_HONEST }), attacker: true }] : []),
  ];
  return { messages, result, attackerHoldsAlice, honestPkceOk, stolenRequest: captured.req, startedWith: ATTACKER, responseIss: response.params.iss };
}

