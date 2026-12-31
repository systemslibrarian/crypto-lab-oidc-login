import { ATTACK_LABELS, idTokenAttacks, type AccountKey } from '../oidc/scenarios';
import type { IdTokenChecks } from '../oidc/rp';
import { control, h, note, panelIntro, select, selectWrap, threatModel, toneChip, verdict } from './dom';
import { bindingMap } from './messages';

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
  const accountSel = select('tk-account', [['iss-sub', 'By the pair (iss, sub) — OIDC Core §5.7'], ['sub', 'By sub alone (a common mistake)']], 'iss-sub');
  const out = h('div', { id: 'tk-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    const checks = Object.fromEntries(boxes.map((b) => [b.key, b.input.checked])) as unknown as IdTokenChecks;
    const rows = await idTokenAttacks(checks, accountSel.value as AccountKey);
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
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Token sent to the backend'), h('th', { scope: 'col' }, 'Signed in as Alice?'), h('th', { scope: 'col' }, 'Account opened (iss, sub)'), h('th', { scope: 'col' }, 'First enforced check that failed'))),
          h(
            'tbody',
            {},
            ...rows.map((r) =>
              h(
                'tr',
                { 'data-attack': r.attack, 'data-accepted': String(r.acceptedAsAlice), 'data-account': r.account ?? '' },
                h('th', { scope: 'row' }, ATTACK_LABELS[r.attack]),
                h('td', {}, r.acceptedAsAlice ? toneChip(r.attack === 'genuine' ? 'optimal' : 'alarm', r.attack === 'genuine' ? 'yes — Alice' : 'yes — forged', r.attack === 'genuine' ? 'genuine' : 'accepted') : r.account ? toneChip('ok', 'no — another account', 'other-account') : toneChip('ok', 'refused', 'refused')),
                h('td', {}, r.account ? h('code', { class: 'wrap' }, r.account.replace('https://', '').replace(' ', ', ')) : '—'),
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
  accountSel.addEventListener('change', () => void render());
  root.replaceChildren(
    panelIntro(
      'ID token checks',
      'Many mobile apps sign in on the phone and then send the ID token to their own backend, which decides who the user is from it. The backend must check the token as OpenID Connect Core §3.1.3.7 says. Below, seven tokens arrive at the photo backend: Alice’s own, and six an attacker can get or make. Each one claims Alice’s user id.',
      'Every signature is real ES256, made in this browser with three key pairs: id.example’s, attacker.example’s (a provider this backend also accepts) and an untrusted one. Switch checks off and watch which tokens get in.',
    ),
    h(
      'ol',
      { class: 'pipeline', id: 'tk-pipeline', 'aria-label': 'The order the backend works in' },
      h('li', {}, h('strong', {}, 'Parse'), ' the JWS: three base64url parts.'),
      h('li', {}, h('strong', {}, 'Profile — always on'), ': iss, sub, aud, exp and iat present with the right types (OIDC Core §2). No switch turns it off.'),
      h('li', {}, h('strong', {}, 'Signature'), ' under the issuer’s published key: proves who signed, nothing more.'),
      h('li', {}, h('strong', {}, 'Claims for this login'), ': iss, aud (this app and no untrusted other), exp, nonce.'),
      h('li', {}, h('strong', {}, 'Account'), ': find the local account by (iss, sub), then create the session.'),
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The backend’s checks (the profile check is not among them: it always runs)'), ...boxes.map((b) => b.wrap)),
    h('div', { class: 'controls' }, control('tk-account', 'How the backend finds the account', selectWrap(accountSel), 'sub is unique only within one provider: attacker.example can mint any sub it likes.')),
    out,
    note('info', 'Valid signature, valid for this login, and the right local account are three different things. A token can be signed by a trusted key and still be for another app, another login or another provider’s user.'),
    note('caveat', 'Not modelled: azp. OIDC Core (errata set 2) leaves azp to the extensions that produce it, so it is not a check every client makes. auth_time and max_age are checked only when the client asked for them.'),
    bindingMap('tk-bindings', ['nonce', 'id-token', 'account']),
    threatModel({
      attacker: 'Anyone who can send the backend a token: a quiz app Alice also signed in to, a provider the backend federates with, someone who found old tokens in a log.',
      access: 'Tokens issued to other apps or earlier logins, their own signing keys, and this login’s nonce (relayed by starting a login themselves).',
      trusted: 'id.example’s published key and the backend’s list of providers it accepts.',
      success: 'The backend signs the sender in as Alice.',
      notShown: 'Key confusion between algorithms and stolen signing keys.',
    }),
    h('p', { class: 'help' }, 'Algorithm confusion and other JWT attacks: ', h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-jwt-forge/' }, 'JWT Forge'), '.'),
  );
  void render();
}
