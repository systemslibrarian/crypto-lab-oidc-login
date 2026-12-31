import { loginCsrf } from '../oidc/scenarios';
import { MALLORY } from '../oidc/world';
import { evidenceRetired, h, panelIntro, threatModel, verdict } from './dom';
import { bindingMap, checkList, messageList } from './messages';

function checkbox(id: string, label: string, checked: boolean): { wrap: HTMLElement; input: HTMLInputElement } {
  const input = h('input', { type: 'checkbox', id, checked }) as HTMLInputElement;
  return { wrap: h('div', { class: 'check-control' }, input, h('label', { for: id }, label)), input };
}

export function renderCsrfPanel(root: HTMLElement): void {
  const state = checkbox('cs-state', 'Compare state with this browser’s session (RFC 6749 §10.12)', true);
  const pkce = checkbox('cs-pkce', 'Use PKCE (S256)', true);
  const nonce = checkbox('cs-nonce', 'Compare the ID token’s nonce with this login', true);
  const out = h('div', { id: 'cs-out', 'aria-live': 'polite' });
  let shown = false;
  for (const c of [state, pkce, nonce]) {
    c.input.addEventListener('change', () => {
      if (!shown) return;
      shown = false;
      out.replaceChildren(evidenceRetired('The client’s checks changed, so the run above no longer matches them. Press “Send Alice to the forged callback” again.'));
    });
  }
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'cs-run' }, 'Send Alice to the forged callback');
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await loginCsrf(state.input.checked, pkce.input.checked ? 'S256' : 'none', nonce.input.checked);
      shown = true;
      const swapped = r.victimLoggedInAs === MALLORY.sub;
      out.replaceChildren(
        messageList('cs-messages', r.messages),
        checkList('cs-checks', r.result.checks),
        swapped
          ? verdict('alarm', 'ALICE IS SIGNED IN AS MALLORY — what she uploads now goes to his account, and he can see it.')
          : verdict('pass', `REFUSED — ${r.result.reason ?? 'the response does not belong to Alice’s login'}.`),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', swapped ? 'swapped' : 'refused');
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'state, PKCE and nonce: login CSRF',
      'Mallory starts a login of his own and stops at the last step, keeping the code id.example gave him. His web page then sends Alice’s browser to the photo app’s callback with that code. If the app accepts it, Alice is signed in to Mallory’s account without noticing, and her uploads land where he can see them.',
      'Three checks each tie the response to the login this browser started: state, the PKCE verifier (Mallory’s code is bound to his own challenge) and the ID token’s nonce. Switch them off: in this fixture any one of them stops the attack.',
      'That does not make them interchangeable. RFC 9700 §2.1 lets a client rely on PKCE for this only if its provider enforces PKCE, and on nonce only in OpenID Connect flows that return an ID token; otherwise a one-time state, bound to the browser’s session, is required.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The client’s checks'), state.wrap, pkce.wrap, nonce.wrap),
    h('div', { class: 'action-row' }, run),
    out,
    bindingMap('cs-bindings', ['state', 'pkce', 'nonce']),
    threatModel({
      attacker: 'Mallory: an account at id.example and a web page Alice visits.',
      access: 'His own authorization responses; the ability to navigate Alice’s browser to any URL.',
      trusted: 'id.example and the photo app’s session cookie in Alice’s browser.',
      success: 'The photo app signs Alice’s browser in as Mallory.',
      notShown: 'Other CSRF on the app itself, and a state value that leaks (Fett, Küsters and Schmitz’s state leak attack).',
    }),
  );
}
