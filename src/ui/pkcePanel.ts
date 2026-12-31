import { pkceDowngrade, stolenCode, type Observer } from '../oidc/scenarios';
import type { PkceMethod } from '../oidc/pkce';
import { ALICE } from '../oidc/world';
import { control, evidenceRetired, h, note, panelIntro, select, selectWrap, threatModel, verdict } from './dom';
import { bindingMap, checkList, messageList } from './messages';

export function renderPkcePanel(root: HTMLElement): void {
  const mode = select('pk-mode', [['none', 'No PKCE (insecure, for comparison)'], ['plain', 'PKCE, method plain (not recommended)'], ['S256', 'PKCE, method S256 (recommended)']], 'none');
  const observer = select('pk-observer', [['responses', 'Authorization responses only'], ['requests', 'Requests too (a log leaks them)']], 'responses');
  const out = h('div', { id: 'pk-out', 'aria-live': 'polite' });
  let shown = false;
  const retire = (): void => {
    if (!shown) return;
    shown = false;
    out.replaceChildren(evidenceRetired('The settings changed, so the run above no longer matches them. Press “Steal the code” again.'));
  };
  mode.addEventListener('change', retire);
  observer.addEventListener('change', retire);
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'pk-run' }, 'Steal the code');
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await stolenCode(mode.value as 'none' | PkceMethod, observer.value as Observer);
      shown = true;
      const stolen = r.attackerTokens && r.attackerSub === ALICE.sub;
      out.replaceChildren(
        messageList('pk-messages', r.messages),
        h(
          'dl',
          { class: 'readout' },
          h('dt', {}, 'Challenge — public: it travels in the authorization request'), h('dd', {}, h('code', { 'data-field': 'challenge', class: 'wrap' }, r.messages[0].fields.find(([k]) => k === 'code_challenge')?.[1] ?? '(none sent)')),
          h('dt', {}, 'Verifier the malicious app sent'), h('dd', {}, h('code', { 'data-field': 'tried', class: 'wrap' }, r.verifierTried ?? '(none)')),
          h('dt', {}, 'id.example’s answer to the malicious app'), h('dd', {}, h('code', { 'data-field': 'attacker', class: 'wrap' }, stolen ? `tokens for Alice (sub ${r.attackerSub})` : r.attackerError ?? '')),
          h('dt', {}, 'id.example’s answer to the real app'), h('dd', {}, h('code', { 'data-field': 'app', class: 'wrap' }, r.appResult.ok ? `Alice signed in (sub ${r.appResult.sub})` : r.appResult.reason ?? '')),
        ),
        stolen
          ? verdict('alarm', 'CODE STOLEN — the malicious app redeemed Alice’s code and holds her tokens; the real app’s own redemption is refused.')
          : verdict('pass', 'REFUSED — the malicious app could not produce the verifier, and the real app signs Alice in.'),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', stolen ? 'stolen' : 'refused');
    } finally {
      run.disabled = false;
    }
  });
  // ── the PKCE downgrade (RFC 9700 §4.8.2) ──
  const provider = select('pk-provider', [['modern', 'Refuses a verifier when no challenge was sent (RFC 9700 §4.8.2)'], ['legacy', 'Ignores it (legacy behaviour, for comparison)']], 'modern');
  const dgOut = h('div', { id: 'pk-dg-out', 'aria-live': 'polite' });
  let dgShown = false;
  provider.addEventListener('change', () => {
    if (!dgShown) return;
    dgShown = false;
    dgOut.replaceChildren(evidenceRetired('The provider’s rule changed, so the run above no longer matches it. Press “Strip the challenge” again.'));
  });
  const dgRun = h('button', { class: 'btn btn-primary', type: 'button', id: 'pk-dg-run' }, 'Strip the challenge');
  dgRun.addEventListener('click', async () => {
    dgRun.disabled = true;
    try {
      const r = await pkceDowngrade(provider.value === 'legacy');
      dgShown = true;
      const inAsAlice = r.attackerSignedInAs === ALICE.sub;
      dgOut.replaceChildren(
        messageList('pk-dg-messages', r.messages),
        checkList('pk-dg-checks', r.result.checks),
        inAsAlice
          ? verdict('alarm', 'THE ATTACKER IS SIGNED IN AS ALICE — the code carried no challenge, so the legacy provider ignored his verifier; his own state and nonce matched his own session.')
          : verdict('pass', `REFUSED — ${r.result.reason ?? 'the downgrade was caught'}.`),
      );
      dgOut.querySelector('.verdict')?.setAttribute('data-verdict', inAsAlice ? 'downgraded' : 'refused');
    } finally {
      dgRun.disabled = false;
    }
  });

  root.replaceChildren(
    panelIntro(
      'PKCE: a stolen code',
      'On a phone, the identity provider returns the code to the app by opening a URL such as photos://callback. Any app can register for the same URL, so a malicious one may receive the code too (RFC 7636 §1). The app is a public client: it has no secret, so the code is all the token endpoint asks for.',
      'PKCE fixes this. The app keeps a random verifier and sends only its challenge; to redeem the code, the verifier itself must be shown. RFC 7636 names two attackers: one who sees only the responses, which even the plain method stops, and one who also reads the requests, from a log for example, which only S256 stops.',
    ),
    h('div', { class: 'controls' }, control('pk-mode', 'What the real app sends', selectWrap(mode)), control('pk-observer', 'What the malicious app can read', selectWrap(observer))),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'A malicious app on Alice’s phone, registered for the photo app’s redirect URL; optionally able to read logged authorization requests.',
      access: 'The authorization response (code and state); with “requests too”, the authorization request, including any code_challenge.',
      trusted: 'id.example, TLS to its token endpoint, and the real app’s memory, where the verifier stays.',
      success: 'id.example issues tokens for Alice to the malicious app.',
      notShown: 'Attacks on the provider or on TLS; a malicious app that can read the real app’s memory defeats any client-side secret.',
    }),
    note('info', 'RFC 6749 §4.1.2: a provider must refuse a code used twice and should revoke the tokens already issued from it. id.example here refuses the real app’s second use but does not revoke, so the malicious app keeps Alice’s tokens. A provider that revokes would cut them off when the real app’s redemption arrives — after the malicious app may already have used them.'),
    h('h3', { id: 'pk-dg-title' }, 'Downgrade: remove the challenge'),
    h('p', {}, 'PKCE only binds a code that has a challenge. An attacker who builds the link Alice follows can start a login of his own, copy its request and delete code_challenge. Alice’s code then carries no challenge, and he finishes his own login with it — the app redeems it with his verifier, and his own state and nonce match his own session. Only the provider can notice: a verifier arrived for a code that never had a challenge.'),
    h('div', { class: 'controls' }, control('pk-provider', 'id.example’s rule', selectWrap(provider))),
    h('div', { class: 'action-row' }, dgRun),
    dgOut,
    bindingMap('pk-bindings', ['pkce']),
    note('caveat', 'Simulated: there are no apps or phones here, only the messages each party would see and the provider’s real checks on them.'),
  );
}
