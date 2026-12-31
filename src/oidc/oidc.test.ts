import { createHash, createPublicKey, createVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { b64urlDecode, b64urlEncode, fromUtf8, utf8 } from './b64url';
import { challengeFor, pkceMatches, validVerifier } from './pkce';
import { decodeJws, generateSigningKey, importPublicJwk, signJws, verifyEs256 } from './jws';
import { OpenIdProvider, redirectAllowed } from './idp';
import { ALL_ID_TOKEN_CHECKS, STRICT, profileProblem } from './rp';
import { ALICE, ATTACKER, CLIENT_AT_HONEST, HONEST, MALLORY, NOW, REDIRECT, makeWorld } from './world';
import { ALICE_ACCOUNT, honestLogin, idTokenAttacks, loginCsrf, mixUp, pkceDowngrade, redirectMatrix, uriDifferences, stolenCode, type IdTokenAttack } from './scenarios';
import { seededBytes } from '../testing/seeded';

/** Independent SHA-256 and base64url (node:crypto), for the PKCE cross-check. */
const nodeS256 = (v: string): string => createHash('sha256').update(v, 'ascii').digest('base64url');

describe('Encodings and PKCE (RFC 7636)', () => {
  it('base64url round-trips every length and matches node:crypto, with no padding', () => {
    const bytes = seededBytes(1);
    for (let n = 0; n < 70; n++) {
      const b = bytes(n);
      const e = b64urlEncode(b);
      expect(e).toBe(Buffer.from(b).toString('base64url'));
      expect([...b64urlDecode(e)]).toEqual([...b]);
    }
    expect(b64urlEncode(utf8('{"alg":"ES256"}'))).toBe('eyJhbGciOiJFUzI1NiJ9'); // RFC 7515 A.3.1
    expect(() => b64urlDecode('ab+c')).toThrow(TypeError);
    expect(() => b64urlDecode('abcde')).toThrow(TypeError);
  });

  it('RFC 7636 Appendix B: the S256 challenge of the example verifier', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    expect(await challengeFor(verifier, 'S256')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    expect(await challengeFor(verifier, 'plain')).toBe(verifier);
    const bytes = seededBytes(2);
    for (let i = 0; i < 20; i++) {
      const v = b64urlEncode(bytes(32));
      expect(await challengeFor(v, 'S256')).toBe(nodeS256(v));
    }
  });

  it('verifiers: 43 to 128 unreserved characters (RFC 7636 §4.1), and a wrong verifier never matches', async () => {
    expect(validVerifier('a'.repeat(42))).toBe(false);
    expect(validVerifier('a'.repeat(43))).toBe(true);
    expect(validVerifier('a'.repeat(128))).toBe(true);
    expect(validVerifier('a'.repeat(129))).toBe(false);
    expect(validVerifier(`${'a'.repeat(42)}+`)).toBe(false);
    expect(validVerifier(null)).toBe(false);
    const v = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const c = await challengeFor(v, 'S256');
    expect(await pkceMatches('S256', v, c)).toBe(true);
    expect(await pkceMatches('S256', c, c)).toBe(false); // the challenge is not the verifier
    expect(await pkceMatches('plain', c, c)).toBe(true); // ... unless the method is plain
    expect(await pkceMatches('S256', `${v.slice(0, -1)}j`, c)).toBe(false); // one character changed
  });
});

describe('ES256 JWS (RFC 7515)', () => {
  it('RFC 7515 Appendix A.3: the example ES256 JWS verifies under the example key, and a changed payload does not', async () => {
    const key = await importPublicJwk({ kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' });
    const jws = 'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';
    const d = decodeJws(jws);
    expect(d.payload).toEqual({ iss: 'joe', exp: 1300819380, 'http://example.com/is_root': true });
    expect([...d.signature.slice(0, 4)]).toEqual([14, 209, 33, 83]); // R begins 14, 209, 33, 83
    expect(await verifyEs256(d, key)).toBe(true);
    const parts = jws.split('.');
    const changed = decodeJws(`${parts[0]}.${b64urlEncode(utf8('{"iss":"joe","exp":9999999999}'))}.${parts[2]}`);
    expect(await verifyEs256(changed, key)).toBe(false);
  });

  it('tokens this lab signs verify under node:crypto, an independent ECDSA implementation', async () => {
    const k = await generateSigningKey('test');
    const token = await signJws({ iss: HONEST, sub: ALICE.sub }, k);
    const [h, p, s] = token.split('.');
    expect(JSON.parse(fromUtf8(b64urlDecode(h)))).toEqual({ alg: 'ES256', kid: 'test', typ: 'JWT' });
    const verifier = createVerify('SHA256').update(`${h}.${p}`);
    expect(verifier.verify({ key: createPublicKey({ key: k.publicJwk as never, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'))).toBe(true);
    expect(await verifyEs256(decodeJws(token), (await generateSigningKey('other')).publicKey)).toBe(false);
  });
});

describe('The provider and the client', () => {
  it('the honest login: S256 PKCE, state and nonce, a verified ID token, Alice signed in', async () => {
    const run = await honestLogin(seededBytes(3));
    expect(run.result.ok).toBe(true);
    expect(run.result.sub).toBe(ALICE.sub);
    expect(run.result.checks.every((c) => c.ok && c.enforced)).toBe(true);
    expect(run.request.code_challenge_method).toBe('S256');
    expect(run.request.code_challenge).toBe(nodeS256(run.session.verifier!));
    expect(run.result.tokenRequest!.body.code_verifier).toBe(run.session.verifier);
    expect(run.response.params.iss).toBe(HONEST);
    expect(decodeJws(run.idToken).payload).toMatchObject({ iss: HONEST, sub: ALICE.sub, aud: CLIENT_AT_HONEST, nonce: run.session.nonce });
  });

  it('the token endpoint: single use, bound to client and redirect URI, PKCE verified; a refused attempt leaves the code usable', async () => {
    const k = await generateSigningKey('t');
    const idp = new OpenIdProvider({ issuer: HONEST, redirectMatch: 'exact', issParam: true, requirePkce: false }, k, seededBytes(4));
    idp.registerClient(CLIENT_AT_HONEST, REDIRECT);
    idp.addUser(ALICE.username, ALICE.sub);
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const { params } = idp.authorize({ response_type: 'code', client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, scope: 'openid', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' }, ALICE.username, NOW);
    const req = { grant_type: 'authorization_code' as const, code: params.code, client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, code_verifier: verifier };
    await expect(idp.token({ ...req, code_verifier: 'x'.repeat(43) }, NOW)).rejects.toThrow('code_verifier does not match');
    await expect(idp.token({ ...req, client_id: 'quiz-app' }, NOW)).rejects.toThrow('another client');
    await expect(idp.token({ ...req, redirect_uri: `${REDIRECT}/x` }, NOW)).rejects.toThrow('redirect_uri differs');
    await expect(idp.token(req, NOW + 61)).rejects.toThrow('expired');
    const t = await idp.token(req, NOW + 1);
    expect(idp.whoseToken(t.access_token, NOW + 1)).toBe(ALICE.sub);
    expect(idp.whoseToken(t.access_token, NOW + 1 + 300)).toBeUndefined();
    await expect(idp.token(req, NOW + 2)).rejects.toThrow('already used');
    expect(() => idp.authorize({ response_type: 'code', client_id: CLIENT_AT_HONEST, redirect_uri: 'https://attacker.example/cb', scope: 'openid' }, ALICE.username, NOW)).toThrow('redirect_uri does not match');
  });

  it('a stolen code: redeemed without PKCE, or with plain when the request leaks; refused for plain with responses only and for S256', async () => {
    const expectations: [Parameters<typeof stolenCode>[0], Parameters<typeof stolenCode>[1], boolean][] = [
      ['none', 'responses', true],
      ['none', 'requests', true],
      ['plain', 'responses', false],
      ['plain', 'requests', true],
      ['S256', 'responses', false],
      ['S256', 'requests', false],
    ];
    for (const [pkce, observer, stolen] of expectations) {
      const run = await stolenCode(pkce, observer, seededBytes(5));
      expect(run.attackerTokens, `${pkce}/${observer}`).toBe(stolen);
      if (stolen) {
        expect(run.attackerSub).toBe(ALICE.sub);
        expect(run.appResult.ok).toBe(false);
        expect(run.appResult.reason).toContain('already used');
      } else {
        expect(run.attackerError).toContain('code_verifier does not match');
        expect(run.appResult.ok).toBe(true);
      }
    }
  });

  it('login CSRF: Alice is signed in as Mallory only when the client checks none of state, PKCE and nonce', async () => {
    const cases = [
      [true, 'S256', true, 'state does not match'],
      [true, 'none', false, 'state does not match'],
      [false, 'S256', false, 'code_verifier does not match'],
      [false, 'plain', false, 'code_verifier does not match'],
      [false, 'none', true, 'does not match this login'],
      [false, 'none', false, null],
    ] as const;
    for (const [state, pkce, nonce, reason] of cases) {
      const run = await loginCsrf(state, pkce, nonce, seededBytes(6));
      expect(run.victimLoggedInAs, `state ${state}, pkce ${pkce}, nonce ${nonce}`).toBe(reason === null ? MALLORY.sub : undefined);
      if (reason) expect(run.result.reason).toContain(reason);
    }
  });

  it('ID token checks: with every check on only the genuine token is accepted; each check stops its own attacks', async () => {
    const accepted = async (off: (keyof typeof ALL_ID_TOKEN_CHECKS)[]): Promise<IdTokenAttack[]> => {
      const checks = { ...ALL_ID_TOKEN_CHECKS, ...Object.fromEntries(off.map((k) => [k, false])) };
      return (await idTokenAttacks(checks)).filter((r) => r.acceptedAsAlice).map((r) => r.attack);
    };
    expect(await accepted([])).toEqual(['genuine']);
    expect(await accepted(['signature'])).toEqual(['genuine', 'forged-signature', 'alg-none']);
    // Accounts keyed by (iss, sub): attacker.example's token opens ITS user's account, not Alice's.
    expect(await accepted(['iss'])).toEqual(['genuine']);
    expect(await accepted(['aud'])).toEqual(['genuine', 'other-app', 'extra-audience']);
    expect(await accepted(['nonce'])).toEqual(['genuine', 'replayed']);
    expect(await accepted(['exp'])).toEqual(['genuine']);
    expect(await accepted(['exp', 'nonce'])).toEqual(['genuine', 'replayed', 'replayed-expired']);
    // The profile check is not a switch: a numeric sub is refused with every switch off.
    expect(await accepted(['signature', 'iss', 'aud', 'exp', 'nonce'])).not.toContain('numeric-sub');
  });

  it('accounts: keyed by (iss, sub) a token from another provider opens a different account; keyed by sub alone it opens Alice’s', async () => {
    const noIss = { ...ALL_ID_TOKEN_CHECKS, iss: false };
    const pair = (await idTokenAttacks(noIss, 'iss-sub')).find((r) => r.attack === 'other-issuer')!;
    expect(pair.result.accepted).toBe(true);
    expect(pair.account).toBe(`${ATTACKER} ${ALICE.sub}`);
    expect(pair.acceptedAsAlice).toBe(false);
    const subOnly = (await idTokenAttacks(noIss, 'sub')).find((r) => r.attack === 'other-issuer')!;
    expect(subOnly.account).toBe(ALICE_ACCOUNT);
    expect(subOnly.acceptedAsAlice).toBe(true);
  });

  it('ID token profile: required claims and types are checked before anything else, and extra audiences are refused', async () => {
    expect(profileProblem({ iss: HONEST, sub: ALICE.sub, aud: CLIENT_AT_HONEST, exp: NOW + 1, iat: NOW })).toBeUndefined();
    expect(profileProblem({ iss: HONEST, sub: Number(ALICE.sub), aud: CLIENT_AT_HONEST, exp: NOW + 1, iat: NOW })).toContain('sub');
    expect(profileProblem({ iss: HONEST, aud: CLIENT_AT_HONEST, exp: NOW + 1, iat: NOW })).toContain('sub');
    expect(profileProblem({ iss: HONEST, sub: 'x'.repeat(256), aud: CLIENT_AT_HONEST, exp: NOW + 1, iat: NOW })).toContain('255');
    expect(profileProblem({ iss: HONEST, sub: ALICE.sub, aud: [], exp: NOW + 1, iat: NOW })).toContain('aud');
    expect(profileProblem({ iss: HONEST, sub: ALICE.sub, aud: CLIENT_AT_HONEST, exp: NOW + 1 })).toContain('iat');
    expect(profileProblem({ iss: HONEST, sub: ALICE.sub, aud: CLIENT_AT_HONEST, exp: '9999999999', iat: NOW })).toContain('exp');
    const rows = await idTokenAttacks(ALL_ID_TOKEN_CHECKS);
    const numeric = rows.find((r) => r.attack === 'numeric-sub')!;
    expect(numeric.result.reason).toContain('sub is missing or not a string');
    expect(numeric.result.checks[0]).toMatchObject({ key: 'profile', enforced: true, ok: false });
    expect(rows.find((r) => r.attack === 'extra-audience')!.result.reason).toContain('quiz-app, an audience this client does not trust');
  });

  it('the token endpoint: two redemptions of one code in flight together — exactly one gets tokens', async () => {
    const k = await generateSigningKey('t');
    const idp = new OpenIdProvider({ issuer: HONEST, redirectMatch: 'exact', issParam: true, requirePkce: false }, k, seededBytes(9));
    idp.registerClient(CLIENT_AT_HONEST, REDIRECT);
    idp.addUser(ALICE.username, ALICE.sub);
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const { params } = idp.authorize({ response_type: 'code', client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, scope: 'openid', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' }, ALICE.username, NOW);
    const req = { grant_type: 'authorization_code' as const, code: params.code, client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, code_verifier: verifier };
    const results = await Promise.allSettled([idp.token(req, NOW + 1), idp.token(req, NOW + 1), idp.token(req, NOW + 1)]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    for (const r of results) if (r.status === 'rejected') expect(String(r.reason)).toContain('code already used');
  });

  it('the token endpoint: a code lives 60 seconds — valid at 59, expired at 60', async () => {
    const k = await generateSigningKey('t');
    const idp = new OpenIdProvider({ issuer: HONEST, redirectMatch: 'exact', issParam: true, requirePkce: false }, k, seededBytes(10));
    idp.registerClient(CLIENT_AT_HONEST, REDIRECT);
    idp.addUser(ALICE.username, ALICE.sub);
    const code = (at: number) => idp.authorize({ response_type: 'code', client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT, scope: 'openid' }, ALICE.username, at).params.code;
    const req = (c: string) => ({ grant_type: 'authorization_code' as const, code: c, client_id: CLIENT_AT_HONEST, redirect_uri: REDIRECT });
    await expect(idp.token(req(code(NOW)), NOW + 59)).resolves.toBeTruthy();
    await expect(idp.token(req(code(NOW)), NOW + 60)).rejects.toThrow('code expired');
  });

  it('PKCE downgrade (RFC 9700 §4.8.2): a modern provider refuses a verifier when no challenge was sent; a legacy one lets the attacker in', async () => {
    const modern = await pkceDowngrade(false, seededBytes(11));
    expect(modern.attackerSignedInAs).toBeUndefined();
    expect(modern.result.reason).toContain('code_verifier sent, but the authorization request had no code_challenge');
    expect(modern.result.tokenRequest!.body.code_verifier).toBeTruthy();
    const legacy = await pkceDowngrade(true, seededBytes(11));
    expect(legacy.attackerSignedInAs).toBe(ALICE.sub);
  });

  it('the callback refuses a response when this browser started no login, whatever the switches', async () => {
    const w = await makeWorld({ checks: { ...STRICT, state: false, issParam: false, pkce: 'none', idToken: { signature: false, iss: false, aud: false, exp: false, nonce: false } }, random: seededBytes(12) });
    const r = await w.client.callback(undefined, { code: 'anything', state: 'x', iss: HONEST }, NOW);
    expect(r.ok).toBe(false);
    expect(r.checks).toEqual([{ key: 'session', ok: false, enforced: true, text: 'this browser started no login' }]);
    expect(r.tokenRequest).toBeUndefined();
  });

  it('redirect URI matching: exact accepts only the registered URI; prefix and origin rules deliver the code to the attacker', () => {
    const accepted = (mode: Parameters<typeof redirectMatrix>[0]) => redirectMatrix(mode).filter((r) => r.accepted).map((r) => [r.uri, r.codeReaches]);
    expect(accepted('exact')).toEqual([[REDIRECT, 'photos app']]);
    expect(accepted('prefix')).toEqual([[REDIRECT, 'photos app'], ['https://photos.example/callback/../redirect?to=https://attacker.example/collect', 'attacker']]);
    expect(accepted('origin').map(([, to]) => to)).toEqual(['photos app', 'attacker', 'attacker']);
    // A browser's parser, not string inspection, decides where the browser goes.
    expect(new URL('https://photos.example/callback/../redirect').pathname).toBe('/redirect');
    expect(new URL('https://photos.example@attacker.example/callback').host).toBe('attacker.example');
    for (const mode of ['exact', 'prefix', 'origin'] as const) expect(redirectAllowed(mode, REDIRECT, 'https://photos.example@attacker.example/callback')).toBe(false);
  });

  it('redirect URI differences are reported by URL component, as a browser parses them', () => {
    expect(uriDifferences(REDIRECT, REDIRECT)).toEqual([]);
    expect(uriDifferences(REDIRECT, 'https://photos.example/callback/../redirect?to=https://attacker.example/collect')).toEqual(['path: /redirect (after resolving ../)', 'query: ?to=https://attacker.example/collect']);
    expect(uriDifferences(REDIRECT, 'https://photos.example@attacker.example/callback')).toEqual(['user info before @: photos.example', 'host: attacker.example']);
    expect(uriDifferences(REDIRECT, 'https://attacker.example/callback')).toEqual(['host: attacker.example']);
    expect(uriDifferences(REDIRECT, 'http://photos.example:8080/callback')).toEqual(['scheme: http', 'port: 8080']);
  });

  it('mix-up: without the iss check every client check passes and attacker.example redeems Alice’s code with the client’s own verifier', async () => {
    const run = await mixUp(false, seededBytes(7));
    expect(run.result.ok).toBe(true);
    expect(run.result.checks.filter((c) => c.enforced).every((c) => c.ok)).toBe(true);
    expect(run.result.tokenRequest!.to).toBe('attacker.example');
    expect(run.stolenRequest!.code_verifier).toBe(run.result.tokenRequest!.body.code_verifier);
    expect(run.honestPkceOk).toBe(true);
    expect(run.attackerHoldsAlice).toBe(true);
    const fixed = await mixUp(true, seededBytes(7));
    expect(fixed.result.ok).toBe(false);
    expect(fixed.result.reason).toContain('response iss is https://id.example, but this login started with https://attacker.example');
    expect(fixed.result.tokenRequest).toBeUndefined();
    expect(fixed.attackerHoldsAlice).toBe(false);
  });
});
