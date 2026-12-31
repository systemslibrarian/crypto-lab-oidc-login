import { mixUp } from '../oidc/scenarios';
import { checkRow, evidenceRetired, h, note, panelIntro, threatModel, verdict } from './dom';
import { bindingMap, checkList, messageList } from './messages';

export const NEGATIVE_CLAIM = 'Every check this client enforces in this fixture passes — state, PKCE, and the ID token’s signature, issuer, audience, expiry and nonce — while an attacker holds Alice’s access token. PKCE is not broken: it binds the code to whoever holds the verifier, and in a mix-up the client hands the verifier to the attacker itself. What is missing is a binding between the authorization response and the provider that sent it. Of the defences modelled or discussed here, the response’s iss parameter (RFC 9207) or a separate redirect URI for each provider supplies it.';

export function renderMixupPanel(root: HTMLElement): void {
  // Defended by default; unchecking it is the deliberate unsafe experiment.
  const iss = h('input', { type: 'checkbox', id: 'mx-iss', checked: true }) as HTMLInputElement;
  const out = h('div', { id: 'mx-out', 'aria-live': 'polite' });
  let shown = false;
  iss.addEventListener('change', () => {
    if (!shown) return;
    shown = false;
    out.replaceChildren(evidenceRetired('The client’s checks changed, so the run above no longer matches them. Press “Sign in with attacker.example” again.'));
  });
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'mx-run' }, 'Sign in with attacker.example');
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await mixUp(iss.checked);
      shown = true;
      const enforced = r.result.checks.filter((c) => c.enforced);
      const allGreen = r.result.ok && enforced.every((c) => c.ok);
      const fixture = allGreen && r.attackerHoldsAlice;
      const card = (title: string, body: string, key: string, bad: boolean): HTMLElement => h('div', { class: `outcome-card${bad ? ' outcome-bad' : ''}`, 'data-card': key }, h('p', { class: 'outcome-title' }, title), h('p', {}, body));
      out.replaceChildren(
        h(
          'dl',
          { class: 'readout' },
          h('dt', {}, 'This login started with'), h('dd', {}, h('code', { 'data-field': 'started' }, r.startedWith)),
          h('dt', {}, 'The authorization response says it came from (iss)'), h('dd', {}, h('code', { 'data-field': 'response-iss' }, r.responseIss ?? '(absent)')),
        ),
        h(
          'div',
          { class: 'outcome-cards' },
          card('Client checks', `${enforced.filter((c) => c.ok).length} of ${enforced.length} enforced checks passed${r.result.tokenRequest ? '' : '; the client stopped before any token request'}.`, 'client', false),
          card('System outcome', r.attackerHoldsAlice ? 'attacker.example holds an access token for Alice at id.example.' : 'No token for Alice left the honest provider.', 'system', r.attackerHoldsAlice),
        ),
        messageList('mx-messages', r.messages),
        h('h3', {}, 'The client’s checks'),
        checkList('mx-checks', r.result.checks),
        r.stolenRequest ? h('ul', { class: 'check-list', role: 'list', 'aria-label': 'id.example’s check' }, checkRow(r.honestPkceOk, r.honestPkceOk ? 'id.example verified the PKCE verifier sent with the code — it matched' : 'id.example refused the verifier', 'honest-pkce')) : '',
        h(
          'dl',
          { class: 'readout' },
          h('dt', {}, 'The client sent its code and verifier to'), h('dd', {}, h('code', { 'data-field': 'sent-to' }, r.result.tokenRequest?.to ?? 'nobody')),
          h('dt', {}, 'Alice’s access token at id.example is held by'), h('dd', {}, h('code', { 'data-field': 'holder' }, r.attackerHoldsAlice ? 'attacker.example' : 'nobody but Alice')),
        ),
        fixture
          ? verdict('alarm', 'EVERY ENFORCED CHECK PASSED — AND ATTACKER.EXAMPLE HOLDS ALICE’S ACCESS TOKEN AT ID.EXAMPLE. Alice sees an ordinary sign-in.')
          : r.result.ok
            ? verdict('pass', 'SIGNED IN — and no token leaked.')
            : verdict('pass', `REFUSED BEFORE THE TOKEN REQUEST — ${r.result.reason ?? ''}. The code and verifier never left the client.`),
        fixture ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What these checks do NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', fixture ? 'all-checks-passed-token-stolen' : r.result.ok ? 'signed-in' : 'refused');
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'Mix-up: the right checks, the wrong server',
      'The photo app lets users sign in with id.example or with a second provider, attacker.example, and uses one redirect URI for both. Alice picks attacker.example. Its authorization endpoint does not sign her in; it sends her browser on to id.example with the photo app’s client id there, keeping state, nonce and code challenge (Fett, Küsters and Schmitz, CCS 2016, §3.2).',
      'Alice signs in at id.example, which returns a code to the photo app. The app still believes this login is with attacker.example, so it sends the code — and its PKCE verifier — to attacker.example’s token endpoint. attacker.example redeems both at id.example, then answers the app with an ID token of its own.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The client’s defence'), h('div', { class: 'check-control' }, iss, h('label', { for: 'mx-iss' }, 'Check the response’s iss against the provider this login started with (RFC 9207). Uncheck it to run the attack.'))),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'A provider the photo app supports, attacker.example, which Alice chooses (a web attacker; no network access needed).',
      access: 'The authorization request the app sends to it, and every token request the app sends to it.',
      trusted: 'id.example, TLS (see TLS Handshake), and every check the client runs.',
      success: 'attacker.example holds an access token for Alice at id.example.',
      notShown: 'The network-attacker variant, and the authentication attack in which the attacker injects the code into his own session at the app.',
    }),
    bindingMap('mx-bindings', ['iss-param', 'pkce']),
    h('h3', {}, 'Where this lesson stops'),
    h(
      'ul',
      { class: 'plain-list' },
      h('li', {}, 'Everything here is one page: providers, app and users are simulated, though every hash, signature and check is real.'),
      h('li', {}, 'Confidential clients with client secrets, refresh tokens, sender-constrained tokens (DPoP, mTLS) and logout are not modelled.'),
      h('li', {}, 'The provider here refuses a redirect URI that does not match by the rule you choose; real providers have their own rules, which are not shown.'),
    ),
    note('info', 'RFC 9700 (the OAuth 2.0 Security Best Current Practice) collects these defences: exact redirect matching, PKCE with S256, and mix-up defence (§4.4.2) by issuer identification — the RFC 9207 iss parameter, or an issuer carried in the authorization response itself, such as an ID token returned there — or, failing that, a distinct redirect URI per provider.'),
  );
}
