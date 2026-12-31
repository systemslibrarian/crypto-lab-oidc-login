import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createCodeGame, type ExerciseId } from './code-game';

interface Case { exercise: ExerciseId; bytes: string; request: Record<string, string>; response: { code: string; state: string } }
const { cases } = JSON.parse(readFileSync(resolve('python/fixtures/vectors.json'), 'utf8')) as { cases: Case[] };
const bytesOf = (hex: string) => () => Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)));

describe('shared browser/Python fixtures', () => {
  it('has three cases for each Challenge exercise', () => {
    expect(cases.map((c) => c.exercise)).toEqual(['no-pkce', 'plain-responses', 'plain-requests', 's256-requests'].flatMap((id) => [id, id, id]));
  });

  it.each(cases.map((c, i) => [i, c] as const))('case %i: the page draws the same login from the same bytes', async (_, c) => {
    const game = await createCodeGame(c.exercise, { randomBytes: bytesOf(c.bytes) });
    const v = (await game.oracles.observe([])) as unknown as { request: Record<string, string> | null; response: { code: string; state: string } };
    expect(v.response).toEqual(c.response);
    if (v.request) expect(v.request).toEqual(c.request);
    else expect(c.exercise.endsWith('responses') || c.exercise === 'no-pkce').toBe(true);
  });
});
