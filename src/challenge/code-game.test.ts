import { describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { ARGS_MESSAGE, CLOSED_MESSAGE, createCodeGame, EXERCISES, GAME_BYTES, ONCE_MESSAGE, RETURN_MESSAGE, type ExerciseId } from './code-game';
import { seededBytes } from '../testing/seeded';

type View = { client_id: string; redirect_uri: string; request: Record<string, string> | null; response: { code: string; state: string | null } };
const s256 = (v: string): string => createHash('sha256').update(v, 'ascii').digest('base64url');

/** The worked attack: the code, and the challenge as the verifier when there is one. */
const worked = (v: View) => ({ code: v.response.code, code_verifier: v.request?.code_challenge ?? null });

describe('Challenge game: redeem a stolen authorization code', () => {
  it('the worked program wins exactly where RFC 7636 says the attack works: no PKCE, and plain with a leaked request', async () => {
    const expected: Record<ExerciseId, boolean> = { 'no-pkce': true, 'plain-responses': false, 'plain-requests': true, 's256-requests': false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      for (let seed = 0; seed < 25; seed++) {
        const game = await createCodeGame(id, { randomBytes: seededBytes(1000 + seed) });
        const view = (await game.oracles.observe([])) as unknown as View;
        expect((await game.finish(game.parseResult(worked(view)))).won, `${id} seed ${seed}`).toBe(expected[id]);
      }
    }
  });

  it('the view: the response always, the request only when the app can read requests, and never the verifier', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      const game = await createCodeGame(id, { randomBytes: seededBytes(7) });
      const view = (await game.oracles.observe([])) as unknown as View;
      expect(Object.keys(view).sort()).toEqual(['client_id', 'redirect_uri', 'request', 'response']);
      expect(view.request === null).toBe(EXERCISES[id].sees === 'responses');
      if (view.request) {
        expect(view.request.code_challenge_method).toBe(EXERCISES[id].pkce);
        expect(Object.keys(view.request)).not.toContain('code_verifier');
      }
      expect(view.response.code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    }
  });

  it('with S256 the verifier behind a leaked challenge wins, and the challenge itself does not', async () => {
    // The bytes are known to the test, so the test can compute the verifier the client drew.
    const draw = seededBytes(42);
    const bytes = draw(GAME_BYTES);
    const verifier = Buffer.from(bytes.slice(32, 64)).toString('base64url');
    const make = () => createCodeGame('s256-requests', { randomBytes: () => bytes.slice() });
    const g1 = await make();
    const v1 = (await g1.oracles.observe([])) as unknown as View;
    expect(v1.request!.code_challenge).toBe(s256(verifier));
    expect((await g1.finish({ code: v1.response.code, code_verifier: verifier })).won).toBe(true);
    const g2 = await make();
    const v2 = (await g2.oracles.observe([])) as unknown as View;
    expect((await g2.finish({ code: v2.response.code, code_verifier: v2.request!.code_challenge })).won).toBe(false);
    const g3 = await make();
    const v3 = (await g3.oracles.observe([])) as unknown as View;
    expect((await g3.finish({ code: `${v3.response.code.slice(0, -1)}A`, code_verifier: verifier })).won).toBe(false);
  });

  it('fails closed: a second observation, an argument, or a malformed answer', async () => {
    const g1 = await createCodeGame('no-pkce', { randomBytes: seededBytes(2) });
    await g1.oracles.observe([]);
    await expect(g1.oracles.observe([])).rejects.toThrow(ONCE_MESSAGE);
    await expect(g1.finish({ code: 'x', code_verifier: null })).rejects.toThrow(ONCE_MESSAGE);
    const g2 = await createCodeGame('no-pkce', { randomBytes: seededBytes(3) });
    await expect(g2.oracles.observe({ peek: true })).rejects.toThrow(ARGS_MESSAGE);
    await expect((await createCodeGame('no-pkce', { randomBytes: seededBytes(4) })).oracles.observe([1])).rejects.toThrow(ARGS_MESSAGE);
    for (const bad of [null, 'code', ['a', 'b'], { code: 1 }, { code: 'a', code_verifier: 5 }, { code: 'a', extra: 1 }]) {
      const g = await createCodeGame('no-pkce', { randomBytes: seededBytes(5) });
      expect(() => g.parseResult(bad), JSON.stringify(bad)).toThrow(RETURN_MESSAGE);
    }
  });

  it('scores a game once and closes it', async () => {
    const g = await createCodeGame('no-pkce', { randomBytes: seededBytes(11) });
    const v = (await g.oracles.observe([])) as unknown as View;
    await g.finish(worked(v));
    await expect(g.finish(worked(v))).rejects.toThrow(CLOSED_MESSAGE);
    await expect(g.oracles.observe([])).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws every secret of a game with one crypto.getRandomValues call', async () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    try {
      await createCodeGame('s256-requests');
      expect(spy).toHaveBeenCalledTimes(1);
      expect((spy.mock.calls[0][0] as Uint8Array).length).toBe(GAME_BYTES);
    } finally {
      spy.mockRestore();
    }
  });
});
