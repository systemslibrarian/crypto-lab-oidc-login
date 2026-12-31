/**
 * The honest login as a sequence diagram you step through: three lanes (the app, Alice's
 * browser, id.example), one arrow per message. It draws the scenario's own message list —
 * nothing here restates the protocol — and the numbered message list under it is the text
 * alternative. No animation: each step is a redraw.
 */
import type { Lane, Message } from '../oidc/scenarios';
import { h } from './dom';

const SVG = 'http://www.w3.org/2000/svg';
const s = (tag: string, attrs: Record<string, string | number>): SVGElement => {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
};

const LANES: Record<Lane, { x: number; name: string }> = {
  app: { x: 60, name: 'photos app' },
  browser: { x: 180, name: 'Alice’s browser' },
  idp: { x: 300, name: 'id.example' },
};

/** A message through the browser (three lanes) is a redirect; anything else is sent directly. */
export const channelOf = (m: Message): 'redirect' | 'direct' => (m.path && m.path.length === 3 && m.path[1] === 'browser' ? 'redirect' : 'direct');

function diagram(messages: readonly Message[], current: number): SVGElement {
  const rowH = 46;
  const top = 44;
  const H = top + rowH * messages.length + 10;
  const svg = s('svg', { viewBox: `0 0 360 ${H}`, class: 'seq', 'aria-hidden': 'true' });
  const defs = s('defs', {});
  const marker = s('marker', { id: 'seq-arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 8, markerHeight: 8, markerUnits: 'userSpaceOnUse', orient: 'auto-start-reverse' });
  marker.append(s('path', { d: 'M0,0 L10,5 L0,10 z', class: 'seq-head' }));
  defs.append(marker);
  svg.append(defs);
  for (const lane of Object.values(LANES)) {
    svg.append(s('line', { x1: lane.x, y1: 28, x2: lane.x, y2: H - 4, class: 'seq-lane' }));
    const t = s('text', { x: lane.x, y: 16, 'text-anchor': 'middle', class: 'seq-lane-name' });
    t.textContent = lane.name;
    svg.append(t);
  }
  messages.forEach((m, i) => {
    if (i > current || !m.path) return;
    const y = top + rowH * i + 14;
    const cls = `seq-msg${i === current ? ' seq-current' : ''}${channelOf(m) === 'redirect' ? ' seq-redirect' : ''}`;
    const g = s('g', { class: cls, 'data-step': i + 1 });
    for (let k = 0; k + 1 < m.path.length; k++) {
      const x1 = LANES[m.path[k]].x;
      const x2 = LANES[m.path[k + 1]].x;
      const dir = Math.sign(x2 - x1);
      g.append(s('line', { x1: x1 + dir * 4, y1: y + k * 8, x2: x2 - dir * 4, y2: y + k * 8, 'marker-end': 'url(#seq-arrow)' }));
    }
    const label = s('text', { x: 6, y: y + 4, class: 'seq-num' });
    label.textContent = String(i + 1);
    g.append(label);
    svg.append(g);
  });
  return svg;
}

export function sequenceView(id: string, messages: readonly Message[]): HTMLElement {
  let current = 0;
  const pic = h('div', { class: 'seq-pic' });
  const status = h('p', { class: 'seq-status', id: `${id}-status`, 'aria-live': 'polite' });
  const fields = h('div', { class: 'seq-fields' });
  const back = h('button', { class: 'btn', type: 'button', id: `${id}-back` }, '← Back') as HTMLButtonElement;
  const next = h('button', { class: 'btn btn-primary', type: 'button', id: `${id}-next` }, 'Next →') as HTMLButtonElement;
  const all = h('button', { class: 'btn', type: 'button', id: `${id}-all` }, 'Show all') as HTMLButtonElement;
  const replay = h('button', { class: 'btn', type: 'button', id: `${id}-replay` }, 'Replay') as HTMLButtonElement;
  function draw(): void {
    const m = messages[current];
    pic.replaceChildren(diagram(messages, current));
    const ch = channelOf(m);
    status.replaceChildren(
      h('strong', {}, `Step ${current + 1} of ${messages.length}: `),
      m.label,
      ` (${m.from} → ${m.to}).`,
    );
    status.dataset.step = String(current + 1);
    status.dataset.channel = ch;
    fields.replaceChildren(h('dl', { class: 'msg-fields' }, ...m.fields.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, h('code', { class: 'wrap' }, v))])));
    back.disabled = current === 0;
    next.disabled = current === messages.length - 1;
    all.disabled = current === messages.length - 1;
  }
  back.addEventListener('click', () => {
    current = Math.max(0, current - 1);
    draw();
  });
  next.addEventListener('click', () => {
    current = Math.min(messages.length - 1, current + 1);
    draw();
  });
  all.addEventListener('click', () => {
    current = messages.length - 1;
    draw();
  });
  replay.addEventListener('click', () => {
    current = 0;
    draw();
  });
  draw();
  return h(
    'figure',
    { class: 'seq-view', id },
    h('figcaption', {}, 'The sign-in, one message at a time. Dashed arrows pass through Alice’s browser as redirects; solid ones are sent directly. Simulated: no network is used.'),
    pic,
    h('div', { class: 'action-row seq-controls' }, back, next, all, replay),
    status,
    fields,
  );
}
