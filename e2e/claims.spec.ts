import { createHash } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * PKCE challenges are recomputed with node:crypto's SHA-256, ID tokens are decoded
 * and their claims compared with the messages shown, and the browser-side verdicts
 * are checked against the RFC rules written out here, not against the lab's code.
 */
const s256 = (v: string): string => createHash('sha256').update(v, 'ascii').digest('base64url');
const b64json = (part: string): Record<string, unknown> => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}
const param = (page: Page, scope: string, msg: number, name: string) => page.locator(`${scope} .msg`).nth(msg).locator(`[data-param="${name}"]`);

test.describe('displayed claims', () => {
  test('the honest login: the challenge is SHA-256 of the verifier, recomputed here, and the RFC 7636 Appendix B example matches', async ({ page }) => {
    await boot(page, 'dark');
    expect(s256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    await expect(page.locator('[data-field="kat-challenge"]')).toHaveText('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    await page.locator('#fl-run').click();
    await expect(page.locator('#fl-out .verdict[data-verdict="signed-in"]')).toBeVisible();
    const verifier = await page.locator('[data-field="verifier"]').innerText();
    const challenge = await page.locator('[data-field="challenge"]').innerText();
    expect(challenge).toBe(s256(verifier));
    // The request carried the challenge; the token request carried the verifier; state round-tripped.
    await expect(param(page, '#fl-out', 0, 'code_challenge')).toHaveText(challenge);
    await expect(param(page, '#fl-out', 3, 'code_verifier')).toHaveText(verifier);
    await expect(param(page, '#fl-out', 2, 'state')).toHaveText(await param(page, '#fl-out', 0, 'state').innerText());
    await expect(param(page, '#fl-out', 3, 'code')).toHaveText(await param(page, '#fl-out', 2, 'code').innerText());
    await expect(param(page, '#fl-out', 2, 'iss')).toHaveText('https://id.example');
  });

  test('the honest login: the ID token is ES256 and its claims match the request — iss, aud, nonce, a five-minute lifetime', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('#fl-run').click();
    await expect(page.locator('#fl-out .verdict[data-verdict="signed-in"]')).toBeVisible();
    const token = await param(page, '#fl-out', 4, 'id_token').innerText();
    const [h, p] = token.split('.');
    expect(b64json(h)).toMatchObject({ alg: 'ES256', typ: 'JWT' });
    const claims = b64json(p);
    expect(claims).toMatchObject({ iss: 'https://id.example', aud: 'photos-app', sub: '248289761001', nonce: await param(page, '#fl-out', 0, 'nonce').innerText() });
    expect(Number(claims.exp) - Number(claims.iat)).toBe(300);
    expect(JSON.parse(await page.locator('[data-field="id-payload"]').innerText())).toEqual(claims);
    // Every enforced check passed.
    const checks = page.locator('#fl-checks [data-check]');
    expect(await checks.count()).toBe(8);
    for (const ok of await checks.evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.ok))) expect(ok).toBe('true');
  });

  test('PKCE: the stolen-code matrix follows RFC 7636 §1 — none and leaked plain lose the code; plain with responses only and S256 keep it', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /PKCE: a stolen code/);
    const cases: [string, string, boolean][] = [['none', 'responses', true], ['plain', 'responses', false], ['plain', 'requests', true], ['S256', 'requests', false]];
    for (const [mode, observer, stolen] of cases) {
      await page.locator('#pk-mode').selectOption(mode);
      await page.locator('#pk-observer').selectOption(observer);
      await page.locator('#pk-run').click();
      await expect(page.locator(`#pk-out .verdict[data-verdict="${stolen ? 'stolen' : 'refused'}"]`), `${mode}/${observer}`).toBeVisible();
      const tried = await page.locator('[data-field="tried"]').innerText();
      if (mode === 'plain' && observer === 'requests') expect(tried).toBe(await param(page, '#pk-out', 0, 'code_challenge').innerText());
      if (mode === 'S256') expect(s256(tried)).not.toBe(await param(page, '#pk-out', 0, 'code_challenge').innerText());
      await expect(page.locator('[data-field="app"]')).toContainText(stolen ? 'already used' : 'Alice signed in');
    }
  });

  test('login CSRF: Alice is signed in as Mallory only with state, PKCE and nonce all switched off', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Login CSRF/);
    const ids = ['#cs-state', '#cs-pkce', '#cs-nonce'];
    for (let mask = 0; mask < 8; mask++) {
      for (let i = 0; i < 3; i++) await page.locator(ids[i]).setChecked(Boolean((mask >> i) & 1));
      await page.locator('#cs-run').click();
      await expect(page.locator(`#cs-out .verdict[data-verdict="${mask === 0 ? 'swapped' : 'refused'}"]`), `mask ${mask}`).toBeVisible();
    }
    // The forged callback carries Mallory's state, not the one in Alice's session.
    const fields = page.locator('#cs-out .msg').nth(1).locator('dd');
    expect(await fields.nth(0).innerText()).not.toBe(await fields.nth(1).innerText());
  });

  test('ID token checks: each switched-off check lets in exactly the attacks it alone stops', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /ID token checks/);
    const accepted = async () => page.locator('#tk-table tbody tr[data-accepted="true"]').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.attack));
    await expect(page.locator('#tk-out .verdict[data-verdict="only-genuine"]')).toBeVisible();
    expect(await accepted()).toEqual(['genuine']);
    const expected: Record<string, string[]> = {
      signature: ['genuine', 'forged-signature', 'alg-none'],
      iss: ['genuine', 'other-issuer'],
      aud: ['genuine', 'other-app'],
      nonce: ['genuine', 'replayed'],
      exp: ['genuine'],
    };
    for (const [check, list] of Object.entries(expected)) {
      await page.locator(`#tk-${check}`).uncheck();
      await expect.poll(accepted, { message: check }).toEqual(list);
      await page.locator(`#tk-${check}`).check();
    }
    await page.locator('#tk-exp').uncheck();
    await page.locator('#tk-nonce').uncheck();
    await expect.poll(accepted).toEqual(['genuine', 'replayed', 'replayed-expired']);
  });

  test('redirect URI matching: exact accepts one URI; prefix and origin rules send the code where a URL parser says the browser goes', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Redirect URI matching/);
    const reg = 'https://photos.example/callback';
    const rule: Record<string, (u: string) => boolean> = {
      exact: (u) => u === reg,
      prefix: (u) => u.startsWith(reg),
      origin: (u) => new URL(u).origin === new URL(reg).origin,
    };
    for (const mode of ['exact', 'prefix', 'origin']) {
      await page.locator('#rd-mode').selectOption(mode);
      const rows = page.locator('#rd-table tbody tr');
      await expect(rows).toHaveCount(5);
      for (let i = 0; i < 5; i++) {
        const uri = await rows.nth(i).locator('th code').innerText();
        const ok = rule[mode](uri);
        await expect(rows.nth(i)).toHaveAttribute('data-accepted', String(ok));
        const u = new URL(uri);
        await expect(rows.nth(i).locator('td').nth(0)).toHaveText(`${u.origin}${u.pathname}`);
        const reaches = !ok ? 'nobody' : u.origin === 'https://photos.example' && u.pathname === '/callback' ? 'photos app' : 'attacker';
        await expect(rows.nth(i)).toHaveAttribute('data-reaches', reaches);
      }
    }
  });

  test('the negative claim: every check passes, and attacker.example holds Alice’s token, redeemed with the client’s own verifier', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Mix-up/);
    await page.locator('#mx-run').click();
    const out = page.locator('#mx-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-token-stolen"]')).toBeVisible();
    // 2. Every check the client enforces, and id.example's PKCE check, is green.
    const enforced = out.locator('#mx-checks [data-check]:not([data-enforced="false"])');
    expect(await enforced.count()).toBe(7);
    for (const ok of await enforced.evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.ok))) expect(ok).toBe('true');
    await expect(out.locator('[data-check="honest-pkce"]')).toHaveAttribute('data-ok', 'true');
    // The verifier the client sent to attacker.example is the one behind the challenge Alice's browser carried to id.example.
    const verifier = await param(page, '#mx-out', 3, 'code_verifier').innerText();
    expect(s256(verifier)).toBe(await param(page, '#mx-out', 1, 'code_challenge').innerText());
    await expect(param(page, '#mx-out', 4, 'code_verifier')).toHaveText(verifier);
    await expect(param(page, '#mx-out', 2, 'iss')).toHaveText('https://id.example');
    await expect(out.locator('[data-field="holder"]')).toHaveText('attacker.example');
    // 3. The limitation is stated, visibly.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Every check this client runs can pass');
  });

  test('mix-up with the RFC 9207 check: refused before any token request', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Mix-up/);
    await page.locator('#mx-iss').check();
    await page.locator('#mx-run').click();
    await expect(page.locator('#mx-out .verdict[data-verdict="refused"]')).toBeVisible();
    await expect(page.locator('[data-field="sent-to"]')).toHaveText('nobody');
    await expect(page.locator('[data-field="holder"]')).toHaveText('nobody but Alice');
    await expect(page.locator('#mx-out .msg')).toHaveCount(3);
  });
});
