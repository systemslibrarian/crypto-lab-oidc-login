/** Compact JWS with ES256 (RFC 7515, RFC 7518 §3.4), on WebCrypto ECDSA P-256 / SHA-256. */
import { b64urlDecode, b64urlEncode, fromUtf8, utf8 } from './b64url';

export type Claims = Record<string, unknown>;
export interface Header { readonly alg: string; readonly kid?: string; readonly typ?: string }

export interface SigningKey {
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  readonly publicJwk: JsonWebKey;
}

const ES256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;

export async function generateSigningKey(kid: string): Promise<SigningKey> {
  const pair = (await crypto.subtle.generateKey(ES256, true, ['sign', 'verify'])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { kid, privateKey: pair.privateKey, publicKey: pair.publicKey, publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } };
}

export const importPublicJwk = (jwk: JsonWebKey): Promise<CryptoKey> => crypto.subtle.importKey('jwk', jwk, ES256, true, ['verify']);

const encodePart = (value: unknown): string => b64urlEncode(utf8(JSON.stringify(value)));

/** Sign: BASE64URL(header) . BASE64URL(payload) . BASE64URL(R || S). WebCrypto returns R || S. */
export async function signJws(payload: Claims, key: SigningKey, header: Partial<Header> = {}): Promise<string> {
  const input = `${encodePart({ alg: 'ES256', kid: key.kid, typ: 'JWT', ...header })}.${encodePart(payload)}`;
  const signature = await crypto.subtle.sign(SIGN, key.privateKey, utf8(input));
  return `${input}.${b64urlEncode(new Uint8Array(signature))}`;
}

/** An unsigned token, "alg": "none" (RFC 7519 §6): what an attacker sends when a verifier skips the signature. */
export const unsignedJws = (payload: Claims): string => `${encodePart({ alg: 'none', typ: 'JWT' })}.${encodePart(payload)}.`;

export interface Decoded { readonly header: Header; readonly payload: Claims; readonly signingInput: string; readonly signature: Uint8Array<ArrayBuffer> }

/** Split and parse without verifying anything. Throws on a malformed token. */
export function decodeJws(token: string): Decoded {
  const parts = token.split('.');
  if (parts.length !== 3) throw new TypeError('A compact JWS has three parts.');
  const header = JSON.parse(fromUtf8(b64urlDecode(parts[0]))) as Header;
  const payload = JSON.parse(fromUtf8(b64urlDecode(parts[1]))) as Claims;
  if (typeof header !== 'object' || header === null || typeof header.alg !== 'string') throw new TypeError('The header has no alg.');
  if (typeof payload !== 'object' || payload === null) throw new TypeError('The payload is not a JSON object.');
  return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature: b64urlDecode(parts[2]) };
}

/** Verify an ES256 signature with the given public key. Any other alg, "none" included, is refused. */
export async function verifyEs256(decoded: Decoded, publicKey: CryptoKey): Promise<boolean> {
  if (decoded.header.alg !== 'ES256' || decoded.signature.length !== 64) return false;
  return crypto.subtle.verify(SIGN, publicKey, decoded.signature, utf8(decoded.signingInput));
}
