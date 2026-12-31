import { ATTACK_LABELS, idTokenAttacks } from '../oidc/scenarios';
import type { IdTokenChecks } from '../oidc/rp';
import { h, panelIntro, threatModel, toneChip, verdict } from './dom';

const CHECKS: [keyof IdTokenChecks, string][] = [
  ['signature', 'Signature (ES256, under the issuer’s published key)'],
  ['iss', 'iss is id.example'],
  ['aud', 'aud is this app'],
  ['exp', 'exp is in the future'],
  ['nonce', 'nonce is this login’s'],
];

export function renderTokenPanel(root: HTMLElement): void {
  const boxes = CHECKS.map(([key, label]) => {
    const input = h('input', { type: 'checkbox', id: `tk-${key}`, checked: true }) as HTMLInputElement;
    return { key, input, wrap: h('div', { class: 'check-control' }, input, h('label', { for: `tk-${key}` }, label)) };
  });
  const out = h('div', { id: 'tk-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    const checks = Object.fromEntries(boxes.map((b) => [b.key, b.input.checked])) as unknown as IdTokenChecks;
    const rows = await idTokenAttacks(checks);
    if (mine !== generation) return;
    const forged = rows.filter((r) => r.attack !== 'genuine' && r.acceptedAsAlice).length;
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Each token and the backend’s answer', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'tk-table' },
          h('caption', { class: 'sr-caption' }, 'Each token the backend receives, and whether it signs the sender in as Alice'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Token sent to the backend'), h('th', { scope: 'col' }, 'Signed in as Alice?'), h('th', { scope: 'col' }, 'First enforced check that failed'))),
          h(
            'tbody',
            {},
            ...rows.map((r) =>
              h(
                'tr',
                { 'data-attack': r.attack, 'data-accepted': String(r.acceptedAsAlice) },
                h('th', { scope: 'row' }, ATTACK_LABELS[r.attack]),
                h('td', {}, r.acceptedAsAlice ? toneChip(r.attack === 'genuine' ? 'optimal' : 'alarm', r.attack === 'genuine' ? 'yes — Alice' : 'yes — forged', r.attack === 'genuine' ? 'genuine' : 'accepted') : toneChip('ok', 'refused', 'refused')),
                h('td', {}, r.result.reason ?? '—'),
              ),
            ),
          ),
        ),
      ),
      forged === 0
        ? verdict('pass', 'ONLY ALICE’S OWN TOKEN SIGNS IN AS ALICE — every attack token fails an enforced check.')
        : verdict('alarm', `${forged} ATTACK TOKEN${forged === 1 ? '' : 'S'} ACCEPTED AS ALICE — the backend gives her account to whoever sent ${forged === 1 ? 'it' : 'them'}.`),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', forged === 0 ? 'only-genuine' : 'forged-accepted');
  }
  for (const b of boxes) b.input.addEventListener('change', () => void render());
  root.replaceChildren(
    panelIntro(
      'ID token checks',
      'Many mobile apps sign in on the phone and then send the ID token to their own backend, which decides who the user is from it. The backend must check the token as OpenID Connect Core §3.1.3.7 says. Below, seven tokens arrive at the photo backend: Alice’s own, and six an attacker can get or make. Each one claims Alice’s user id.',
      'Every signature is real ES256, made in this browser with three key pairs: id.example’s, attacker.example’s (a provider this backend also accepts) and an untrusted one. Switch checks off and watch which tokens get in.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The backend’s checks'), ...boxes.map((b) => b.wrap)),
    out,
    threatModel({
      attacker: 'Anyone who can send the backend a token: a quiz app Alice also signed in to, a provider the backend federates with, someone who found old tokens in a log.',
      access: 'Tokens issued to other apps or earlier logins, their own signing keys, and this login’s nonce (relayed by starting a login themselves).',
      trusted: 'id.example’s published key and the backend’s list of providers it accepts.',
      success: 'The backend signs the sender in as Alice.',
      notShown: 'Key confusion between algorithms (JWT Forge covers it) and stolen signing keys.',
    }),
  );
  void render();
}
