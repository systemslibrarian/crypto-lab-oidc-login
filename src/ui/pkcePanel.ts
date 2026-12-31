import { stolenCode, type Observer } from '../oidc/scenarios';
import type { PkceMethod } from '../oidc/pkce';
import { ALICE } from '../oidc/world';
import { control, evidenceRetired, h, note, panelIntro, select, selectWrap, threatModel, verdict } from './dom';
import { messageList } from './messages';

export function renderPkcePanel(root: HTMLElement): void {
  const mode = select('pk-mode', [['none', 'No PKCE'], ['plain', 'PKCE, method plain'], ['S256', 'PKCE, method S256']], 'none');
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
    note('caveat', 'Simulated: there are no apps or phones here, only the messages each party would see and the provider’s real checks on them.'),
  );
}
