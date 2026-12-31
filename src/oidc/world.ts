/**
 * The cast every exhibit uses: an honest provider (id.example), an attacker's
 * provider (attacker.example), a photo-sharing client registered at both with
 * one redirect URI, and two users. Times are seconds on a logical clock.
 */
import { cryptoBytes, type RandomBytes } from './b64url';
import { generateSigningKey, type SigningKey } from './jws';
import { OpenIdProvider, type IdpOptions } from './idp';
import { RelyingParty, type ClientChecks, type ProviderConfig } from './rp';

export const HONEST = 'https://id.example';
export const ATTACKER = 'https://attacker.example';
export const REDIRECT = 'https://photos.example/callback';
export const CLIENT_AT_HONEST = 'photos-app';
export const CLIENT_AT_ATTACKER = 'photos-app-at-attacker';
export const ALICE = { username: 'alice', sub: '248289761001' } as const;
export const MALLORY = { username: 'mallory', sub: '918273645500' } as const;
export const NOW = 1_767_200_000;

let keys: Promise<{ honest: SigningKey; attacker: SigningKey; rogue: SigningKey }> | undefined;
/** Generated once per page: three P-256 key pairs (honest provider, attacker's provider, an untrusted rogue key). */
export function worldKeys(): Promise<{ honest: SigningKey; attacker: SigningKey; rogue: SigningKey }> {
  keys ??= Promise.all([generateSigningKey('id-2026'), generateSigningKey('atk-1'), generateSigningKey('rogue')]).then(([honest, attacker, rogue]) => ({ honest, attacker, rogue }));
  return keys;
}

export interface World {
  readonly honest: OpenIdProvider;
  readonly attacker: OpenIdProvider;
  readonly client: RelyingParty;
  readonly keys: { honest: SigningKey; attacker: SigningKey; rogue: SigningKey };
}

export interface WorldOptions {
  readonly checks: ClientChecks;
  readonly honest?: Partial<IdpOptions>;
  /** The attacker's provider's token endpoint, if the exhibit replaces it (mix-up). */
  readonly attackerTokenEndpoint?: ProviderConfig['tokenEndpoint'];
  readonly random?: RandomBytes;
}

export async function makeWorld(opts: WorldOptions): Promise<World> {
  const random = opts.random ?? cryptoBytes;
  const k = await worldKeys();
  const honest = new OpenIdProvider({ issuer: HONEST, redirectMatch: 'exact', issParam: true, requirePkce: false, ...opts.honest }, k.honest, random);
  honest.registerClient(CLIENT_AT_HONEST, REDIRECT);
  honest.registerClient('quiz-app', 'https://quiz.example/callback');
  honest.addUser(ALICE.username, ALICE.sub);
  honest.addUser(MALLORY.username, MALLORY.sub);
  const attacker = new OpenIdProvider({ issuer: ATTACKER, redirectMatch: 'exact', issParam: true, requirePkce: false }, k.attacker, random);
  attacker.registerClient(CLIENT_AT_ATTACKER, REDIRECT);
  attacker.addUser(ALICE.username, 'attacker-alice');
  const providers = new Map<string, ProviderConfig>([
    ['id.example', { name: 'id.example', issuer: HONEST, clientId: CLIENT_AT_HONEST, tokenEndpoint: (req, now) => honest.token(req, now) }],
    ['attacker.example', { name: 'attacker.example', issuer: ATTACKER, clientId: CLIENT_AT_ATTACKER, tokenEndpoint: opts.attackerTokenEndpoint ?? ((req, now) => attacker.token(req, now)) }],
  ]);
  const trusted = new Map<string, CryptoKey>([[HONEST, k.honest.publicKey], [ATTACKER, k.attacker.publicKey]]);
  const client = new RelyingParty(REDIRECT, providers, trusted, opts.checks, random);
  return { honest, attacker, client, keys: k };
}
