import { redirectMatrix, uriDifferences } from '../oidc/scenarios';
import type { RedirectMatch } from '../oidc/idp';
import { REDIRECT } from '../oidc/world';
import { control, h, note, panelIntro, select, selectWrap, toneChip, verdict } from './dom';
import { bindingMap } from './messages';

export function renderRedirectPanel(root: HTMLElement): void {
  const mode = select('rd-mode', [['exact', 'Exact string match (RFC 9700 §4.1.3)'], ['prefix', 'Starts with the registered URI'], ['origin', 'Same origin (scheme, host, port)']], 'exact');
  const out = h('div', { id: 'rd-out', 'aria-live': 'polite' });
  function render(): void {
    const rows = redirectMatrix(mode.value as RedirectMatch);
    const leaks = rows.filter((r) => r.codeReaches === 'attacker').length;
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Redirect URIs an attacker might ask for', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'rd-table' },
          h('caption', { class: 'sr-caption' }, 'Each requested redirect_uri, where a browser really goes, and whether id.example sends the code there'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'redirect_uri in the request'), h('th', { scope: 'col' }, `Differs from ${REDIRECT} in`), h('th', { scope: 'col' }, 'Where the browser goes'), h('th', { scope: 'col' }, 'id.example sends the code?'), h('th', { scope: 'col' }, 'Who can read the code'))),
          h(
            'tbody',
            {},
            ...rows.map((r) =>
              h(
                'tr',
                { 'data-accepted': String(r.accepted), 'data-reaches': r.codeReaches },
                h('th', { scope: 'row' }, h('code', { class: 'wrap' }, r.uri), h('span', { class: 'row-note' }, r.why)),
                h('td', { 'data-field': 'diff' }, ...(() => {
                  const d = uriDifferences(REDIRECT, r.uri);
                  return d.length === 0 ? ['nothing — identical'] : [h('ul', { class: 'diff-list', role: 'list' }, ...d.map((x) => h('li', {}, h('code', { class: 'wrap' }, x))))];
                })()),
                h('td', {}, h('code', { class: 'wrap' }, r.resolved)),
                h('td', {}, r.accepted ? 'yes' : 'no — refused'),
                h('td', {}, r.codeReaches === 'attacker' ? toneChip('alarm', 'the attacker', 'attacker') : r.codeReaches === 'photos app' ? toneChip('optimal', 'the photo app', 'app') : toneChip('ok', 'nobody', 'nobody')),
              ),
            ),
          ),
        ),
      ),
      leaks === 0
        ? verdict('pass', 'NO LEAK — id.example sends the code only to the registered URI.')
        : verdict('alarm', `CODE LEAKS — ${leaks} attacker-chosen URI${leaks === 1 ? '' : 's'} pass this rule, and the code reaches attacker.example.`),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', leaks === 0 ? 'no-leak' : 'leaks');
  }
  mode.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'Redirect URI matching',
      `The photo app registered one redirect URI, ${REDIRECT}. An attacker sends Alice a link to id.example’s login with a redirect_uri of his choosing. Alice signs in as usual; where her code goes depends only on how id.example compares the requested URI with the registered one.`,
      'Where the browser actually goes is computed by the browser’s own URL parser: dot segments are resolved, and a name before @ is a user name, not a host. The open redirector and the forum page that loads an outside image are ordinary features of a large site.',
    ),
    h('div', { class: 'controls' }, control('rd-mode', 'How id.example compares redirect URIs', selectWrap(mode))),
    out,
    note('info', 'One exception to exact matching is not modelled here: a native app that receives the code on a loopback address (http://127.0.0.1:{port}/…) may use any port, because the port is chosen at run time (RFC 8252 §7.3, kept by RFC 9700 §4.1.3). This exhibit is an HTTPS web redirect, where the whole string must match.'),
    bindingMap('rd-bindings', ['redirect']),
  );
  render();
}
