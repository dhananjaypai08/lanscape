import { h } from './dom.js';
import { icon } from './icons.js';
import { rate, latency, clock } from './words.js';

const niceTop = (v) => { const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 5, 10].map((m) => m * p).find((x) => x >= v); };

/** Download and upload speed over the last two minutes. */
export function speed({ rates, width, hover, onHover }) {
  const H = 220, L = 58, R = 14, T = 12, B = 26, W = Math.max(320, width), span = 120_000;
  const now = rates.at(-1)?.[0] ?? Date.now(), pts = rates.filter((r) => r[0] >= now - span);
  const peak = Math.max(...pts.map((r) => Math.max(r[1], r[2])), 0) * 8, top = niceTop(Math.max(peak, 100_000));
  const x = (t) => L + (1 - (now - t) / span) * (W - L - R), y = (v) => T + (1 - (v * 8) / top) * (H - T - B);
  const path = (i) => pts.map((p, n) => `${n ? 'L' : 'M'}${x(p[0]).toFixed(1)} ${y(p[i]).toFixed(1)}`).join('');
  const series = [['down', 1, 'Download'], ['up', 2, 'Upload']];
  const move = (e) => {
    const b = e.currentTarget.getBoundingClientRect(), t = now - (1 - (e.clientX - b.left - L) / (W - L - R)) * span;
    let best = null;
    for (const p of pts) if (!best || Math.abs(p[0] - t) < Math.abs(best - t)) best = p[0];
    onHover(best);
  };
  const at = hover && pts.find((p) => p[0] === hover);
  return h('div', { class: 'plot' },
    h('svg', { width: W, height: H, role: 'img', 'aria-label': pts.length ? `Now downloading at ${rate(pts.at(-1)[1])} and uploading at ${rate(pts.at(-1)[2])}` : 'Measuring speed', onpointermove: move, onpointerleave: () => onHover(null) },
      h('rect', { x: L, y: T, width: W - L - R, height: H - T - B, fill: 'transparent' }),
      [0, 0.5, 1].map((f) => h('g', { key: 'g' + f }, h('line', { class: f ? 'gl' : 'base', x1: L, x2: W - R, y1: y((top * f) / 8), y2: y((top * f) / 8) }), h('text', { class: 'tick', x: L - 8, y: y((top * f) / 8) + 4, 'text-anchor': 'end' }, f ? rate((top * f) / 8) : '0'))),
      [[120, '2 min ago'], [60, '1 min ago'], [0, 'Now']].map(([s, l]) => h('text', { key: 't' + s, class: 'tick', x: x(now - s * 1000), y: H - 6, 'text-anchor': s === 120 ? 'start' : s ? 'middle' : 'end' }, l)),
      pts.length > 1 && series.map(([k, i]) => h('path', { key: 'a' + k, class: `area ${k}`, d: `${path(i)}L${x(pts.at(-1)[0])} ${y(0)}L${x(pts[0][0])} ${y(0)}Z` })),
      pts.length > 1 && series.map(([k, i]) => h('path', { key: 'l' + k, class: `line ${k}`, d: path(i) })),
      at && h('line', { key: 'cross', class: 'cross', x1: x(at[0]), x2: x(at[0]), y1: T, y2: H - B }),
      pts.length > 0 && series.map(([k, i]) => { const p = at ?? pts.at(-1); return h('circle', { key: 'd' + k, class: `dot ${k}`, cx: x(p[0]), cy: y(p[i]), r: 4.5 }); })),
    at && h('div', { class: 'tip', style: { left: `${Math.min(Math.max(x(at[0]), 90), W - 90)}px` } }, h('span', null, clock(at[0] / 1000, false)), series.map(([k, i, l]) => h('div', null, h('i', { class: `key ${k}` }), l, h('b', null, rate(at[i]))))));
}

const hash = (s) => { let x = 2166136261; for (const c of s) x = Math.imul(x ^ c.charCodeAt(0), 16777619); return (x >>> 0) / 4294967296; };
const RINGS = [[3, '3 ms'], [10, '10 ms'], [30, '30 ms'], [100, '100 ms']];

const SIZE = 520, MID = SIZE / 2, FAR = 236;
const radius = (ms) => (ms == null ? FAR : 62 + (Math.min(Math.max(Math.log10(Math.max(ms, 1)), 0), 2.2) / 2.2) * 142);
const RING_LABELS = RINGS.map(([ms]) => ({ x: MID + radius(ms) * Math.SQRT1_2 + 20, y: MID + radius(ms) * Math.SQRT1_2 + 7 }));
const short = (t) => (t.length > 16 ? t.slice(0, 15).trimEnd() + '…' : t);

/**
 * Distance shows response time, so only the angle is free. Circles never overlap
 * if any angle allows it; a label that would cover something is left off.
 */
export function place(devices) {
  const shown = devices.filter((d) => d.online && !d.self), n = shown.length > 40 ? 10 : shown.length > 20 ? 13 : shown.length > 8 ? 17 : 21;
  const placed = [];
  const order = [...shown].sort((a, b) => Number(!!b.gateway) - Number(!!a.gateway) || a.first - b.first || (a.mac < b.mac ? -1 : 1));
  for (const d of order) {
    const r = Math.min(radius(d.latency), MID - n - 18), base = d.gateway ? -Math.PI / 2 : hash(d.mac) * Math.PI * 2, text = short(d.label), half = text.length * 3.6 + 4;
    let best = null;
    for (let i = 0; i < 120; i++) {
      const a = base + (i % 2 ? 1 : -1) * Math.ceil(i / 2) * (Math.PI / 60), x = MID + Math.cos(a) * r, y = MID + Math.sin(a) * r;
      const top = y + n + 3, low = y + n + 20;
      let disc = Math.min(99, r - 27 - n - 2), room = Math.min(99, x - half, SIZE - x - half, SIZE - low, Math.max(Math.abs(x - MID) - half - 27, top - MID - 27, MID - 27 - low));
      for (const p of placed) {
        disc = Math.min(disc, Math.hypot(p.x - x, p.y - y) - n * 2 - 4);
        room = Math.min(room, Math.max(Math.abs(p.x - x) - half - n, top - p.y - n, p.y - n - low));
        if (p.text) room = Math.min(room, Math.max(Math.abs(p.x - x) - half - p.half, Math.abs(p.y - y) - 17), Math.max(Math.abs(p.x - x) - p.half - n, p.y + n + 3 - y - n, y - n - p.y - n - 20));
      }
      const clear = Math.min(...RING_LABELS.map((l) => Math.max(Math.abs(l.x - x) - Math.max(n, half) - 18, l.y - low - 8, y - n - l.y - 8)));
      const score = Math.min(disc, 0) * 1000 + Math.min(room, 0) + Math.min(clear, 0) * 0.5;
      if (!best || score > best.score) best = { score, x, y, room };
      if (score === 0) break;
    }
    placed.push({ d, x: best.x, y: best.y, half, text: best.room >= 0 ? text : null });
  }
  return { n, placed };
}

/** Devices placed by how long they take to answer this Mac. */
export function orbit({ devices, selected, onSelect, scanning }) {
  const S = SIZE, C = MID, { n, placed } = place(devices);
  return h('svg', { class: 'orbit', viewBox: `0 0 ${S} ${S}`, role: 'group', 'aria-label': 'Map of devices, nearer means a faster answer' },
    RINGS.map(([ms, l]) => h('g', { key: l }, h('circle', { class: 'ring', cx: C, cy: C, r: radius(ms) }), h('text', { class: 'ringlabel', x: C + radius(ms) * Math.SQRT1_2 + 3, y: C + radius(ms) * Math.SQRT1_2 + 11 }, l))),
    h('circle', { class: 'ring far', cx: C, cy: C, r: FAR }),
    scanning && h('circle', { key: 'wave', class: 'wave', cx: C, cy: C, r: FAR }),
    placed.filter((p) => p.d.gateway || p.d.mac === selected).map((p) => h('line', { key: 'link' + p.d.mac, class: p.d.mac === selected ? 'link on' : 'link', x1: C, y1: C, x2: p.x, y2: p.y })),
    h('g', { class: 'me' }, h('circle', { cx: C, cy: C, r: 27 }), h('g', { transform: `translate(${C - 13} ${C - 13})` }, icon('laptop', 26))),
    placed.map(({ d, x, y, text }) => h('g', { key: d.mac, class: `node${d.mac === selected ? ' on' : ''}${d.trusted ? '' : ' new'}`, style: { transform: `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)` }, tabindex: 0, role: 'button', 'aria-label': `${d.label}, ${latency(d.latency)}`, onclick: () => onSelect(d.mac), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(d.mac); } } },
      h('title', null, `${d.label}, ${latency(d.latency)}`), h('circle', { class: 'hit', r: n + 8 }), h('circle', { class: 'disc', r: n }), h('g', { transform: `translate(${-n * 0.55} ${-n * 0.55})` }, icon(d.type, n * 1.1)),
      text && h('text', { y: n + 16, 'text-anchor': 'middle' }, text))));
}
