import { challengeFor } from '../oidc/pkce';
import { decodeJws } from '../oidc/jws';
import { honestLogin } from '../oidc/scenarios';
import { ALICE } from '../oidc/world';
import { h, panelIntro, verdict } from './dom';
import { checkList, messageList } from './messages';

const KAT_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

export function renderFlowPanel(root: HTMLElement): void {
  const kat = h('code', { 'data-field': 'kat-challenge', class: 'wrap' }, 'computing…');
  void challengeFor(KAT_VERIFIER, 'S256').then((c) => {
    kat.textContent = c;
  });
  const out = h('div', { id: 'fl-out', 'aria-live': 'polite' });
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'fl-run' }, 'Log Alice in');
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await honestLogin();
      const d = decodeJws(r.idToken);
      out.replaceChildren(
        messageList('fl-messages', r.messages),
        h('h3', {}, 'PKCE, as the client computed it'),
        h(
          'dl',
          { class: 'readout' },
          h('dt', {}, 'code_verifier (kept in the session)'), h('dd', {}, h('code', { 'data-field': 'verifier', class: 'wrap' }, r.session.verifier ?? '')),
          h('dt', {}, 'code_challenge = BASE64URL(SHA-256(verifier))'), h('dd', {}, h('code', { 'data-field': 'challenge', class: 'wrap' }, r.request.code_challenge ?? '')),
        ),
        h('h3', {}, 'The ID token, decoded'),
        h('pre', { class: 'json', 'data-field': 'id-header' }, JSON.stringify(d.header, null, 2)),
        h('pre', { class: 'json', 'data-field': 'id-payload' }, JSON.stringify(d.payload, null, 2)),
        h('h3', {}, 'What the client checked'),
        checkList('fl-checks', r.result.checks),
        r.result.ok && r.result.sub === ALICE.sub
          ? verdict('pass', `SIGNED IN — Alice (sub ${r.result.sub}), after every check above passed.`)
          : verdict('fail', `NOT SIGNED IN — ${r.result.reason ?? 'unexpected result'}`),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', r.result.ok ? 'signed-in' : 'failed');
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'The login, step by step',
      'OpenID Connect lets a photo-sharing app sign Alice in with her account at an identity provider, id.example, without ever seeing her password. The app sends her browser to id.example with a request; id.example sends her back with a one-time code; the app trades the code for an ID token, a signed statement of who she is.',
      'Every random value below is fresh, the SHA-256 is real, and the ID token is signed with ECDSA P-256 (ES256) by a key pair generated in this browser. Nothing leaves the page: the provider, the app and Alice are all simulated here.',
    ),
    h(
      'div',
      { class: 'kat' },
      h('p', {}, 'Check the hash first. RFC 7636 Appendix B gives a verifier and its S256 challenge; this page computes the challenge from the verifier:'),
      h('dl', { class: 'readout' }, h('dt', {}, 'verifier'), h('dd', {}, h('code', { class: 'wrap' }, KAT_VERIFIER)), h('dt', {}, 'challenge (computed here)'), h('dd', {}, kat), h('dt', {}, 'challenge (RFC 7636)'), h('dd', {}, h('code', { class: 'wrap' }, 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'))),
    ),
    h('div', { class: 'action-row' }, run),
    out,
  );
}
