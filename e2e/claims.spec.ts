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
    // Every enforced check passed: state, iss parameter, token, the always-on profile, signature, iss, aud, exp, nonce.
    const checks = page.locator('#fl-checks [data-check]');
    expect(await checks.evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.check))).toEqual(['state', 'iss-param', 'token', 'profile', 'signature', 'iss', 'aud', 'exp', 'nonce']);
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
      // Accounts are keyed by (iss, sub), so attacker.example's token opens its own user's account.
      iss: ['genuine'],
      aud: ['genuine', 'other-app', 'extra-audience'],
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
    await page.locator('#tk-exp').check();
    await page.locator('#tk-nonce').check();
    // Keyed by sub alone, the other provider's token for "the same" sub opens Alice's account.
    await page.locator('#tk-iss').uncheck();
    await expect(page.locator('#tk-table tr[data-attack="other-issuer"]')).toHaveAttribute('data-account', 'https://attacker.example 248289761001');
    await page.locator('#tk-account').selectOption('sub');
    await expect.poll(accepted).toEqual(['genuine', 'other-issuer']);
    // With every switch off, the profile check still refuses a numeric sub (it is not a switch).
    for (const c of ['signature', 'aud', 'exp', 'nonce']) await page.locator(`#tk-${c}`).uncheck();
    await expect(page.locator('#tk-table tr[data-attack="numeric-sub"]')).toHaveAttribute('data-accepted', 'false');
    await expect(page.locator('#tk-table tr[data-attack="numeric-sub"] td').last()).toHaveText('not a valid ID token: sub is missing or not a string');
  });

  test('ID token checks: an extra, untrusted audience is refused, as OIDC Core §3.1.3.7 item 3 requires', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /ID token checks/);
    const row = page.locator('#tk-table tr[data-attack="extra-audience"]');
    await expect(row).toHaveAttribute('data-accepted', 'false');
    await expect(row.locator('td').last()).toHaveText('aud also names quiz-app, an audience this client does not trust');
    // The token really is id.example's, signed, and names this app among its audiences.
    await expect(page.locator('#tk-pipeline li')).toHaveCount(5);
    await expect(page.locator('#tk-pipeline')).toContainText('No switch turns it off');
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
        await expect(rows.nth(i).locator('td').nth(1)).toHaveText(`${u.origin}${u.pathname}`);
        // The differences column, recomputed from a parse of both URLs.
        const r = new URL(reg);
        const diffs: string[] = [];
        if (u.username) diffs.push(`user info before @: ${u.username}`);
        if (u.hostname !== r.hostname) diffs.push(`host: ${u.hostname}`);
        if (u.pathname !== r.pathname) diffs.push(`path: ${u.pathname}${uri.includes('/../') ? ' (after resolving ../)' : ''}`);
        if (u.search !== r.search) diffs.push(`query: ${u.search}`);
        const shown = rows.nth(i).locator('[data-field="diff"] li');
        if (diffs.length === 0) await expect(rows.nth(i).locator('[data-field="diff"]')).toHaveText('nothing — identical');
        else expect(await shown.allInnerTexts()).toEqual(diffs);
        const reaches = !ok ? 'nobody' : u.origin === 'https://photos.example' && u.pathname === '/callback' ? 'photos app' : 'attacker';
        await expect(rows.nth(i)).toHaveAttribute('data-reaches', reaches);
      }
    }
  });

  test('the negative claim: every check passes, and attacker.example holds Alice’s token, redeemed with the client’s own verifier', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Mix-up/);
    // The page opens defended; the fixture is the deliberate unsafe experiment.
    await expect(page.locator('#mx-iss')).toBeChecked();
    await page.locator('#mx-iss').uncheck();
    await page.locator('#mx-run').click();
    const out = page.locator('#mx-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-token-stolen"]')).toBeVisible();
    // 2. Every check the client enforces, and id.example's PKCE check, is green.
    const enforced = out.locator('#mx-checks [data-check]:not([data-enforced="false"])');
    expect(await enforced.count()).toBe(8);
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
    await expect(claim).toContainText('Every check this client enforces in this fixture passes');
    await expect(claim).toContainText('PKCE is not broken');
    await expect(out.locator('[data-card="client"]')).toContainText('8 of 8 enforced checks passed');
    await expect(out.locator('[data-card="system"]')).toContainText('attacker.example holds an access token for Alice');
    await expect(out.locator('[data-field="started"]')).toHaveText('https://attacker.example');
    await expect(out.locator('[data-field="response-iss"]')).toHaveText('https://id.example');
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
    await expect(page.locator('#mx-out [data-card="client"]')).toContainText('the client stopped before any token request');
  });

  test('the sequence view draws the scenario’s own messages, one step at a time, redirects dashed', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('#fl-run').click();
    await expect(page.locator('#fl-out .verdict[data-verdict="signed-in"]')).toContainText('(https://id.example, 248289761001)');
    const status = page.locator('#fl-seq-status');
    await expect(status).toHaveAttribute('data-step', '1');
    await expect(status).toHaveAttribute('data-channel', 'redirect');
    await expect(page.locator('#fl-seq .seq-msg')).toHaveCount(1);
    const labels = await page.locator('#fl-messages .msg-label').allInnerTexts();
    const channels = ['redirect', 'direct', 'redirect', 'direct', 'direct'];
    for (let i = 0; i < labels.length; i++) {
      await expect(status).toContainText(labels[i]);
      await expect(status).toHaveAttribute('data-channel', channels[i]);
      await expect(page.locator('#fl-seq .seq-msg')).toHaveCount(i + 1);
      await expect(page.locator('#fl-seq .seq-redirect')).toHaveCount(channels.slice(0, i + 1).filter((c) => c === 'redirect').length);
      if (i < labels.length - 1) await page.locator('#fl-seq-next').click();
    }
    await expect(page.locator('#fl-seq-next')).toBeDisabled();
    await page.locator('#fl-seq-back').click();
    await expect(status).toHaveAttribute('data-step', '4');
    await page.locator('#fl-seq-replay').click();
    await expect(status).toHaveAttribute('data-step', '1');
    await page.locator('#fl-seq-all').click();
    await expect(page.locator('#fl-seq .seq-msg')).toHaveCount(5);
    // The token request is direct from the app, not described as a confidential back channel.
    await expect(page.locator('#fl-messages .msg-label').nth(3)).toHaveText('Token request — sent directly, not through a redirect');
  });

  test('PKCE downgrade: the modern provider refuses a verifier for a code that had no challenge; the legacy rule signs the attacker in as Alice', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /PKCE/);
    await expect(page.locator('#pk-mode option[value="S256"]')).toHaveText('PKCE, method S256 (recommended)');
    await page.locator('#pk-dg-run').click();
    const out = page.locator('#pk-dg-out');
    await expect(out.locator('.verdict[data-verdict="refused"]')).toContainText('code_verifier sent, but the authorization request had no code_challenge');
    // The request Alice's browser carried has no challenge; the app still sent the attacker's verifier.
    await expect(out.locator('.msg').nth(1).locator('[data-param="code_challenge"]')).toHaveCount(0);
    await expect(out.locator('.msg').nth(4).locator('[data-param="code_verifier"]')).not.toHaveText('');
    await page.locator('#pk-provider').selectOption('legacy');
    await expect(out.locator('.evidence-retired')).toBeVisible();
    await page.locator('#pk-dg-run').click();
    await expect(out.locator('.verdict[data-verdict="downgraded"]')).toBeVisible();
    // The attacker's own state matched his own session: state does not help here.
    await expect(out.locator('[data-check="state"]')).toHaveAttribute('data-ok', 'true');
  });

  test('the binding map marks this exhibit’s controls, and the hero buttons open their exhibits with focus', async ({ page }) => {
    await boot(page, 'dark');
    await page.getByRole('button', { name: /Featured: the mix-up/ }).click();
    await expect(page.getByRole('tab', { name: /Mix-up/ })).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#mx-iss')).toBeFocused();
    const mine = await page.locator('#mx-bindings tr.row-mine').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.binding));
    expect(mine).toEqual(['iss-param', 'pkce']);
    await openTab(page, /Login CSRF/);
    expect(await page.locator('#cs-bindings tr.row-mine').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.binding))).toEqual(['state', 'pkce', 'nonce']);
    await expect(page.locator('#panel-csrf')).toContainText('RFC 9700 §2.1');
    await page.getByRole('button', { name: /Start here: log Alice in/ }).click();
    await expect(page.locator('#fl-run')).toBeFocused();
  });
});
