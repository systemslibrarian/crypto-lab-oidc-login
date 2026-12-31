import { challengeFor } from '../oidc/pkce';
import { decodeJws } from '../oidc/jws';
import { honestLogin } from '../oidc/scenarios';
import { ALICE } from '../oidc/world';
import { h, note, panelIntro, verdict } from './dom';
import { checkList, messageList } from './messages';
import { sequenceView } from './sequence';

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
        sequenceView('fl-seq', r.messages),
        h('h3', {}, 'Every message, as text'),
        messageList('fl-messages', r.messages),
        h('h3', {}, 'Who holds what'),
        h(
          'dl',
          { class: 'readout', id: 'fl-holds' },
          h('dt', {}, 'code_verifier — secret, kept in the app’s session until the token request'), h('dd', {}, h('code', { 'data-field': 'verifier', class: 'wrap' }, r.session.verifier ?? '')),
          h('dt', {}, 'code_challenge = BASE64URL(SHA-256(verifier)) — public, travels in the request'), h('dd', {}, h('code', { 'data-field': 'challenge', class: 'wrap' }, r.request.code_challenge ?? '')),
          h('dt', {}, 'state and nonce — in the request, and remembered in the app’s session'), h('dd', {}, h('code', { class: 'wrap' }, `${r.session.state} · ${r.session.nonce}`)),
          h('dt', {}, 'code — a credential: one use, 60 seconds, useless without the verifier'), h('dd', {}, h('code', { class: 'wrap' }, r.response.params.code)),
        ),
        h('h3', {}, 'The ID token, decoded'),
        h('pre', { class: 'json', 'data-field': 'id-header' }, JSON.stringify(d.header, null, 2)),
        h('pre', { class: 'json', 'data-field': 'id-payload' }, JSON.stringify(d.payload, null, 2)),
        h('h3', {}, 'What the client checked'),
        checkList('fl-checks', r.result.checks),
        r.result.ok && r.result.sub === ALICE.sub
          ? verdict('pass', `SIGNED IN — Alice’s account, keyed by (iss, sub) = (${r.result.iss}, ${r.result.sub}), after every check above passed.`)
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
      'OpenID Connect lets a photo-sharing app sign Alice in with her account at an identity provider, id.example, without ever seeing her password. The app sends her browser to id.example with a request; id.example sends her back with a one-time code; the app trades the code for an ID token, a signed statement of who she is, and an access token for id.example’s API.',
      'The app here is a public client — a phone or browser app with no secret — so its token request comes from the app itself, not necessarily from a server back end.',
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
    note('info', 'After the callback, a real client deletes this login’s state, nonce and verifier from the browser’s session, finished or failed, so the same response cannot be replayed into it. Each run here starts from a fresh session instead, so that clean-up is not shown.'),
    note('info', 'Identity is not authorization. The access token here names only a user; a real one also carries scopes, and the API must check that they cover each request. Neither scopes nor provider discovery and key rotation (JWKS) are modelled.'),
  );
}
