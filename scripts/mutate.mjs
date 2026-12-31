#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'S256 computed as plain: the challenge is the verifier itself',
    file: 'src/oidc/pkce.ts',
    anchor: "  if (method === 'plain') return verifier;",
    replace: "  if (method === 'plain' || method === 'S256') return verifier;",
    owner: UNIT('RFC 7636 Appendix B: the S256 challenge of the example verifier'),
  },
  {
    id: 'M02', what: 'the token endpoint accepts any verifier that is present',
    file: 'src/oidc/idp.ts',
    anchor: '    if (grant.challenge !== undefined && !(await pkceMatches(',
    replace: '    if (grant.challenge !== undefined && req.code_verifier == null && !(await pkceMatches(',
    owner: UNIT('a stolen code: redeemed without PKCE'),
  },
  {
    id: 'M03', what: 'an authorization code can be redeemed twice',
    file: 'src/oidc/idp.ts',
    anchor: '    grant.used = true;',
    replace: '    void grant;',
    owner: UNIT('the token endpoint: single use'),
  },
  {
    id: 'M04', what: 'the client never refuses a mismatched state',
    file: 'src/oidc/rp.ts',
    anchor: '    if (this.checks.state && !stateOk) return stop(rows[rows.length - 1].text);',
    replace: '    if (false && this.checks.state && !stateOk) return stop(rows[rows.length - 1].text);',
    owner: UNIT('login CSRF: Alice is signed in as Mallory only when'),
  },
  {
    id: 'M05', what: 'the audience check accepts any audience',
    file: 'src/oidc/rp.ts',
    anchor: '  const audOk = aud.includes(expected.clientId) && extra.length === 0;',
    replace: '  const audOk = aud.length > 0;',
    owner: UNIT('ID token checks: with every check on only the genuine token is accepted'),
  },
  {
    id: 'M06', what: 'the client treats an alg "none" token as signed',
    file: 'src/oidc/rp.ts',
    anchor: "  const sigOk = decoded.header.alg === 'ES256' && key !== undefined && (await verifyEs256(decoded, key));",
    replace: "  const sigOk = decoded.header.alg === 'none' || (key !== undefined && (await verifyEs256(decoded, key)));",
    owner: UNIT('ID token checks: with every check on only the genuine token is accepted'),
  },
  {
    id: 'M07', what: 'the "exact" redirect rule compares prefixes (shown on the page)',
    file: 'src/oidc/idp.ts',
    anchor: "  if (mode === 'exact') return requested === registered;",
    replace: "  if (mode === 'exact') return requested.startsWith(registered);",
    owner: CLAIM('redirect URI matching: exact accepts one URI'),
  },
  {
    id: 'M08', what: 'the RFC 9207 check accepts any iss value',
    file: 'src/oidc/rp.ts',
    anchor: '    const issOk = params.iss === p.issuer;',
    replace: '    const issOk = params.iss !== undefined;',
    owner: UNIT('mix-up: without the iss check'),
  },
  {
    id: 'M09', what: 'the nonce check accepts any nonce (shown on the page)',
    file: 'src/oidc/rp.ts',
    anchor: '  const nonceOk = expected.nonce !== undefined && c.nonce === expected.nonce;',
    replace: '  const nonceOk = c.nonce !== undefined;',
    owner: CLAIM('login CSRF: Alice is signed in as Mallory only with state, PKCE and nonce all switched off'),
  },
  {
    id: 'M13', what: 'single use checked only before the await: concurrent redemptions both get tokens',
    file: 'src/oidc/idp.ts',
    anchor: "    // Checked again after the await: two redemptions in flight together must not both pass.\n    if (grant.used) throw new OAuthError('invalid_grant', 'code already used');\n",
    replace: '',
    owner: UNIT('two redemptions of one code in flight together'),
  },
  {
    id: 'M14', what: 'PKCE downgrade allowed: a verifier for a code without a challenge is ignored',
    file: 'src/oidc/idp.ts',
    anchor: '    if (grant.challenge === undefined && req.code_verifier != null && !this.options.legacyIgnoreVerifier) {',
    replace: '    if (grant.challenge === undefined && req.code_verifier != null && false) {',
    owner: CLAIM('PKCE downgrade: the modern provider refuses'),
  },
  {
    id: 'M15', what: 'an extra, untrusted audience is accepted',
    file: 'src/oidc/rp.ts',
    anchor: '  const audOk = aud.includes(expected.clientId) && extra.length === 0;',
    replace: '  const audOk = aud.includes(expected.clientId);',
    owner: CLAIM('ID token checks: an extra, untrusted audience is refused'),
  },
  {
    id: 'M16', what: 'the profile check stops checking sub’s type: a numeric sub gets through',
    file: 'src/oidc/rp.ts',
    anchor: "  if (!isStr(c.sub)) return 'sub is missing or not a string';",
    replace: "  if (c.sub === undefined) return 'sub is missing or not a string';",
    owner: UNIT('ID token profile: required claims and types'),
  },
  {
    id: 'M17', what: 'accounts keyed by sub alone, whatever the setting (shown on the page)',
    file: 'src/oidc/scenarios.ts',
    anchor: "    const account = result.accepted ? (accountKey === 'sub' ?",
    replace: "    const account = result.accepted ? (accountKey === 'sub' || true ?",
    owner: CLAIM('ID token checks: each switched-off check lets in exactly the attacks it alone stops'),
  },
  {
    id: 'M10', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/mixupPanel.ts',
    anchor: "        fixture ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What these checks do NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: every check passes'),
  },
  {
    id: 'M11', what: 'a check inside the fixture broken: the expiry check inverted (§4.1d bite, assertion 2)',
    file: 'src/oidc/rp.ts',
    anchor: "  const expOk = typeof c.exp === 'number' && now < c.exp;",
    replace: "  const expOk = typeof c.exp === 'number' && now > c.exp;",
    owner: CLAIM('the negative claim: every check passes'),
  },
  {
    id: 'M12', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
