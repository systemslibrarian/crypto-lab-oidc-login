/** Proof Key for Code Exchange (RFC 7636). */
import { b64urlEncode, utf8 } from './b64url';

export type PkceMethod = 'S256' | 'plain';

/** RFC 7636 §4.1: 43 to 128 characters from the unreserved set. */
export const validVerifier = (verifier: unknown): verifier is string =>
  typeof verifier === 'string' && /^[A-Za-z0-9._~-]{43,128}$/.test(verifier);

/** RFC 7636 §4.2: S256 is BASE64URL(SHA256(ASCII(verifier))); plain is the verifier itself. */
export async function challengeFor(verifier: string, method: PkceMethod): Promise<string> {
  if (method === 'plain') return verifier;
  const digest = await crypto.subtle.digest('SHA-256', utf8(verifier));
  return b64urlEncode(new Uint8Array(digest));
}

/** RFC 7636 §4.6: the server recomputes the challenge from the verifier and compares. */
export async function pkceMatches(method: PkceMethod, verifier: unknown, challenge: string): Promise<boolean> {
  if (!validVerifier(verifier)) return false;
  return (await challengeFor(verifier, method)) === challenge;
}
