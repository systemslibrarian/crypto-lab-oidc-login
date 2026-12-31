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
