/** Shared renderers: a numbered message sequence and a check list. */
import type { Message } from '../oidc/scenarios';
import type { CheckResult } from '../oidc/rp';
import { checkRow, h } from './dom';

export function messageList(id: string, messages: readonly Message[]): HTMLElement {
  return h(
    'ol',
    { class: 'msg-list', id, 'aria-label': 'Messages, in order' },
    ...messages.map((m) =>
      h(
        'li',
        { class: m.attacker ? 'msg msg-attacker' : 'msg', 'data-attacker': String(Boolean(m.attacker)) },
        h('p', { class: 'msg-head' }, h('span', { class: 'msg-route' }, `${m.from} → ${m.to}`), m.attacker ? h('span', { class: 'msg-flag' }, h('span', { 'aria-hidden': 'true' }, '⚠ '), 'attacker') : null),
        h('p', { class: 'msg-label' }, m.label),
        h('dl', { class: 'msg-fields' }, ...m.fields.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, h('code', { class: 'wrap', 'data-param': k }, v))])),
      ),
    ),
  );
}

/** The client's checks: enforced ones as pass/fail; switched-off ones marked as not made. */
export function checkList(id: string, checks: readonly CheckResult[]): HTMLElement {
  return h(
    'ul',
    { class: 'check-list', id, role: 'list', 'aria-label': 'The client’s checks' },
    ...checks.map((c) =>
      c.enforced
        ? checkRow(c.ok, c.text, c.key)
        : // A switched-off check is neither a pass nor a failure: it was not made.
          h(
            'li',
            { class: 'check check-off', 'data-check': c.key, 'data-ok': String(c.ok), 'data-enforced': 'false' },
            h('span', { class: 'check-icon', 'aria-hidden': 'true' }, '–'),
            h('span', {}, `Not checked (switched off): ${c.text}`),
          ),
    ),
  );
}

export type Binding = 'redirect' | 'state' | 'pkce' | 'iss-param' | 'nonce' | 'id-token' | 'account';

/** Each control, what it ties to what, who enforces it and when — the same map on every exhibit. */
const BINDINGS: readonly [Binding, string, string, string, string][] = [
  ['redirect', 'redirect_uri, exact match', 'where the code is delivered ↔ the URI the app registered', 'id.example', 'at the authorization request'],
  ['state', 'state', 'the authorization response ↔ the login this browser started', 'the app', 'at the callback'],
  ['iss-param', 'response iss (RFC 9207)', 'the authorization response ↔ the provider this login started with', 'the app', 'at the callback, before the token request'],
  ['pkce', 'PKCE, S256', 'the code ↔ the app instance holding the verifier', 'id.example (only if it enforces PKCE)', 'at the token request'],
  ['nonce', 'nonce', 'the ID token ↔ the login this browser started', 'the app', 'after the token response'],
  ['id-token', 'ID token signature, iss, aud, exp', 'the ID token ↔ a trusted issuer, this app, and now', 'the app', 'after the token response'],
  ['account', 'account key (iss, sub)', 'the local account ↔ one person at one provider', 'the app', 'when the session is created'],
];

export function bindingMap(id: string, highlight: readonly Binding[]): HTMLElement {
  return h(
    'details',
    { class: 'disclosure binding-map', id },
    h('summary', {}, 'What each control binds — the controls this exhibit tests are marked'),
    h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'What each control binds', tabindex: '0' },
      h(
        'table',
        { class: 'compare-table' },
        h('caption', { class: 'sr-caption' }, 'Each control in the sign-in, what it ties together, who enforces it and when'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Control'), h('th', { scope: 'col' }, 'Binds'), h('th', { scope: 'col' }, 'Enforced by'), h('th', { scope: 'col' }, 'When'))),
        h(
          'tbody',
          {},
          ...BINDINGS.map(([key, name, binds, who, when]) => {
            const mine = highlight.includes(key);
            return h('tr', { 'data-binding': key, class: mine ? 'row-mine' : undefined }, h('th', { scope: 'row' }, mine ? h('span', { class: 'here-tag' }, 'this exhibit') : '', name), h('td', {}, binds), h('td', {}, who), h('td', {}, when));
          }),
        ),
      ),
    ),
  );
}
