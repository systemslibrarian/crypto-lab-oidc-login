/**
 * The Challenge: you are a malicious app on Alice's phone, registered for the
 * photo app's redirect URI (RFC 7636 §1). Redeem her authorization code.
 *
 * Each game runs a real login with this lab's client and provider: the client
 * starts it (state, nonce and, with PKCE, a verifier), Alice signs in, and the
 * provider answers with a code. oracle.observe() returns what the malicious app
 * sees — always the authorization response, and in the "requests" exercises
 * the authorization request too. Return {"code": ..., "code_verifier": ... or
 * None}; you win when id.example's token endpoint issues tokens for Alice.
 *
 * Exact success: no PKCE 1; plain with responses only 0; plain with requests 1;
 * S256 with requests 0 (a verifier guess succeeds with probability 2^-256).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import type { RandomBytes } from '../oidc/b64url';
import { ALICE, CLIENT_AT_HONEST, NOW, REDIRECT, makeWorld } from '../oidc/world';
import { STRICT } from '../oidc/rp';
import type { PkceMethod } from '../oidc/pkce';

export const EXERCISES = {
  'no-pkce': { pkce: 'none', sees: 'responses', label: 'No PKCE; the app sees the response' },
  'plain-responses': { pkce: 'plain', sees: 'responses', label: 'PKCE plain; the app sees only the response' },
  'plain-requests': { pkce: 'plain', sees: 'requests', label: 'PKCE plain; the app also reads the request from a log' },
  's256-requests': { pkce: 'S256', sees: 'requests', label: 'PKCE S256; the app also reads the request from a log' },
} as const satisfies Record<string, { pkce: 'none' | PkceMethod; sees: 'responses' | 'requests'; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;
/** Bytes one game draws: state 16, nonce 16, verifier 32, code 32, access token 32. */
export const GAME_BYTES = 128;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const RETURN_MESSAGE = 'Return {"code": <the code>, "code_verifier": <a string or None>}.';
export const ONCE_MESSAGE = 'This game lets the malicious app observe one login.';
export const ARGS_MESSAGE = 'observe takes no arguments.';
export const CLOSED_MESSAGE = 'This game is already closed.';

/** Hand out one game's bytes in order, as the Python kit does. */
export function byteReader(bytes: Uint8Array): RandomBytes {
  let at = 0;
  return (n) => {
    if (at + n > bytes.length) throw new Error('The game ran out of random bytes.');
    const out = bytes.slice(at, at + n);
    at += n;
    return out;
  };
}

export interface CodeAnswer { readonly code: string; readonly code_verifier: string | null }

export async function createCodeGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<CodeAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const w = await makeWorld({ checks: { ...STRICT, pkce: ex.pkce }, random: byteReader(bytes) });
  const { request } = await w.client.begin('id.example');
  const response = w.honest.authorize(request, ALICE.username, NOW);
  const transcript: StudentQuery[] = [];
  let used = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): CodeAnswer => {
    checkOpen();
    const ok = typeof raw === 'object' && raw !== null && !Array.isArray(raw)
      && Object.keys(raw).every((k) => k === 'code' || k === 'code_verifier')
      && typeof (raw as CodeAnswer).code === 'string'
      && ((raw as CodeAnswer).code_verifier === undefined || (raw as CodeAnswer).code_verifier === null || typeof (raw as CodeAnswer).code_verifier === 'string');
    if (!ok) return fail(new TypeError(RETURN_MESSAGE));
    const r = raw as CodeAnswer;
    return { code: r.code, code_verifier: r.code_verifier ?? null };
  };
  return {
    oracles: Object.freeze({
      observe: async (argument: unknown) => {
        checkOpen();
        try {
          // Python's oracle.observe() arrives as [] (the runner sends a call's arguments as a list).
          const noArguments = argument === undefined || argument === null || (Array.isArray(argument) && argument.length === 0);
          if (!noArguments) throw new TypeError(ARGS_MESSAGE);
          if (used >= 1) throw new RangeError(ONCE_MESSAGE);
          used += 1;
        } catch (error) {
          return fail(error);
        }
        await Promise.resolve();
        checkOpen();
        transcript.push({ method: 'observe', input: '', output: `code ${response.params.code.slice(0, 8)}…${ex.sees === 'requests' ? ` challenge ${request.code_challenge ? `${request.code_challenge.slice(0, 8)}…` : 'none'}` : ''}` });
        const view: WireValue = {
          client_id: CLIENT_AT_HONEST,
          redirect_uri: REDIRECT,
          request: ex.sees === 'requests' ? (JSON.parse(JSON.stringify(request)) as WireValue) : null,
          response: { code: response.params.code, state: response.params.state ?? null },
        };
        return view;
      },
    }),
    parseResult,
    finish: async (answer: CodeAnswer) => {
      const a = parseResult(answer);
      closed = true;
      let won = false;
      let detail: string;
      try {
        const t = await w.honest.token({ grant_type: 'authorization_code', code: a.code, client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, ...(a.code_verifier !== null ? { code_verifier: a.code_verifier } : {}) }, NOW + 1);
        won = w.honest.whoseToken(t.access_token, NOW + 1) === ALICE.sub;
        detail = 'id.example issued tokens for Alice to the malicious app.';
      } catch (error) {
        detail = `id.example refused: ${(error as Error).message}.`;
      }
      return {
        won,
        title: won ? 'Alice’s tokens obtained' : 'Refused',
        detail,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
