import { h, render } from './dom.js';
import { icon, TYPES } from './icons.js';
import { compile, FIELDS } from './filter.js';
import { speed, orbit } from './charts.js';
import { bytes, rate, count, some, clock, ago, latency, signalWord, KINDS, kindOf, groupName, explain } from './words.js';

const ROW = 28, HEAD = 30, KEEP = 50_000;
const S = {
  ready: false, lost: false, view: location.hash.slice(1) || 'overview', net: null, ifaces: [], remotes: [], devices: [], scan: {}, capture: { state: 'off' }, apps: [], rates: [], total: {}, protos: [], names: new Map(), flows: new Map(), insights: [], file: null, local: new Set(),
  rows: [], hits: null, filter: '', test: null, error: null, hints: false, follow: true, scroll: 0, listH: 400, sel: 0, packet: null, raw: false, pin: null, allBytes: false,
  device: null, checking: null, find: '', opened: new Set(), allFlows: new Set(), talk: null, chartW: 640, hover: null, wipe: false, toast: null, busy: null,
  addRemote: null, remoteBusy: false,
};
const VIEWS = [['overview', 'Overview'], ['devices', 'Devices'], ['packets', 'Packets'], ['apps', 'Connections'], ['insights', 'Insights']];

let queued = false;
const draw = () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; render(document.getElementById('app'), page()); after(); }); } };
const go = (view) => { S.view = view; history.replaceState(null, '', '#' + view); if (view === 'packets') S.follow = !S.sel; draw(); };
let toastTimer;
const toast = (text, bad = false) => { S.toast = { text, bad }; clearTimeout(toastTimer); toastTimer = setTimeout(() => { S.toast = null; draw(); }, bad ? 7000 : 3000); draw(); };

async function api(path, body, raw) {
  const r = await fetch('/api/' + path, body === undefined ? {} : { method: 'POST', headers: { 'x-lanscape': '1' }, body: raw ? body : JSON.stringify(body) });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error ?? 'Lanscape did not answer.');
  return (r.headers.get('content-type') ?? '').includes('json') ? r.json() : r.blob();
}
const act = (name, body = {}) => api(name, body).catch((e) => toast(e.message, true));

// ---------- data coming in ----------

let loading = 0;
async function reload() {
  const mine = ++loading;
  S.pending = [];
  const [st, rows] = await Promise.all([api('state'), api('packets')]);
  if (mine !== loading) return;
  if (st.file?.name !== S.file?.name || !S.ready) { S.follow = !st.file; S.scroll = 0; if (listEl) listEl.scrollTop = 0; }
  Object.assign(S, { net: st.network, ifaces: st.interfaces, remotes: st.remotes ?? [], devices: st.devices, scan: st.scan, capture: st.capture, apps: st.apps, rates: st.rates, total: st.total, protos: st.protos, insights: st.insights, file: st.file, names: new Map(st.names), flows: new Map(st.flows.map((f) => [f.id, f])), local: new Set(st.local), rows, sel: 0, packet: null, ready: true, lost: false });
  indexDevices(); refilter();
  const last = rows.at(-1)?.[0] ?? 0, late = S.pending.filter((r) => r[0] > last);
  S.pending = null;
  addRows(late); draw();
}

function addRows(list) {
  if (!list.length) return;
  for (const r of list) S.rows.push(r);
  if (S.test) for (const r of list) if (S.test(r, ctx)) S.hits.push(r);
  if (S.rows.length > KEEP * 1.05) {
    const gone = S.rows.length - KEEP, first = S.rows[gone][0];
    S.rows.splice(0, gone);
    let shift = gone;
    if (S.test) { shift = S.hits.findIndex((r) => r[0] >= first); if (shift < 0) shift = S.hits.length; S.hits.splice(0, shift); }
    if (!S.follow) S.scroll = Math.max(0, S.scroll - shift * ROW);
  }
}

const byIp = new Map();
function indexDevices() {
  byIp.clear();
  for (const d of S.devices) { d.label = d.name ?? (d.gateway ? 'Router' : d.vendor ? `${d.vendor} device` : 'Unnamed device'); 
    // A saved capture may come from another network that uses the same addresses.
    if (!S.file && d.ip && (d.online || !byIp.has(d.ip))) byIp.set(d.ip, d);
  }
}

const events = new EventSource('/events');
const on = (name, fn) => events.addEventListener(name, (e) => { fn(JSON.parse(e.data)); draw(); });
on('reload', () => { reload().catch((e) => toast(e.message, true)); });
on('packets', (list) => { if (S.pending) S.pending.push(...list); else addRows(list); });
on('tick', (t) => {
  if (t.rate && t.rate[0] !== S.rates.at(-1)?.[0]) { S.rates.push(t.rate); if (S.rates.length > 300) S.rates.shift(); }
  S.total = t.total; S.protos = t.protos;
  for (const [ip, n] of t.names) S.names.set(ip, n);
  for (const f of t.flows) S.flows.set(f.id, f);
  if (S.flows.size > 7000) for (const k of [...S.flows.keys()].slice(0, 1000)) S.flows.delete(k);
});
on('devices', (d) => { S.devices = d; indexDevices(); });
on('network', (n) => { S.net = n; });
on('remotes', (r) => { S.remotes = r; });
on('scan', (s) => { S.scan = s; });
on('capture', (c) => { S.capture = c; });
on('apps', (a) => { S.apps = a; });
on('insight', (i) => { S.insights.push(i); if (i.level === 'critical' || i.key.startsWith('new:')) toast(i.title); });
events.onerror = () => { S.lost = true; draw(); };

// ---------- names ----------

const who = (ip) => (S.local.has(ip) || ip === S.net?.mac ? 'This Mac' : groupName(ip) ?? byIp.get(ip)?.label ?? S.names.get(ip) ?? ip);
const flowOf = (r) => S.flows.get(r[9]);
const isLan = (ip) => /^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|255\.)/.test(ip) || /^f[cdef]/i.test(ip);
const ctx = {
  get local() { return S.local; }, isLan,
  host: (r) => { const f = flowOf(r); return `${f?.host ?? ''} ${S.names.get(r[2]) ?? ''} ${S.names.get(r[3]) ?? ''} ${byIp.get(r[2])?.label ?? ''} ${byIp.get(r[3])?.label ?? ''}${kindOf(r[6]) === 'names' ? ' ' + r[8] : ''}`; },
  app: (r) => flowOf(r)?.app ?? '',
};
function endpoint(r, i) {
  const ip = r[i], f = flowOf(r), port = r[i + 2];
  if (S.raw) return [ip + (port ? (ip.includes(':') ? ` port ${port}` : ':' + port) : ''), null];
  if (S.local.has(ip) || ip === S.net?.mac) return f?.app && (ip === f.a || ip === f.b) ? [f.app, 'this Mac'] : ['This Mac', null];
  if (f?.host && ip === f.b) return [f.host, null];
  return [who(ip), null];
}

// ---------- packets ----------

function refilter() {
  try { S.test = compile(S.filter); S.error = null; } catch (e) { S.error = e.message; return; }
  S.hits = S.test ? S.rows.filter((r) => S.test(r, ctx)) : null;
}
function setFilter(text, view = true) { S.filter = text; refilter(); S.scroll = 0; S.follow = !S.file; if (S.file && listEl) listEl.scrollTop = 0; if (view) go('packets'); else draw(); }
const list = () => S.hits ?? S.rows;

let wanted = 0;
async function select(id) {
  S.sel = wanted = id; S.follow = false; S.pin = null; S.allBytes = false; draw();
  try { const p = await api('packet/' + id); if (wanted === id) { S.packet = p; draw(); } } catch (e) { if (wanted === id) { S.packet = null; toast(e.message, true); } }
}
function closePacket() { S.sel = wanted = 0; S.packet = null; draw(); }
function step(d) {
  const l = list(); if (!l.length) return;
  let i = l.findIndex((r) => r[0] === S.sel);
  i = i < 0 ? l.length - 1 : Math.min(Math.max(i + d, 0), l.length - 1);
  select(l[i][0]);
  if (!listEl) return;
  // The sticky header covers the first HEAD pixels of the list.
  const top = i * ROW, room = listEl.clientHeight - HEAD;
  if (top < listEl.scrollTop) listEl.scrollTop = top; else if (top + ROW > listEl.scrollTop + room) listEl.scrollTop = top + ROW - room;
}

let listEl = null, chartEl = null;
const sizes = new ResizeObserver(() => { if (listEl) S.listH = listEl.clientHeight; if (chartEl) S.chartW = chartEl.clientWidth; draw(); });
function after() {
  if (listEl && !listEl.isConnected) listEl = null;
  if (chartEl && !chartEl.isConnected) chartEl = null;
  if (listEl && S.follow) listEl.scrollTop = listEl.scrollHeight;
  const dlg = document.querySelector('dialog.talk');
  if (dlg && !dlg.open) dlg.showModal();
  const rdlg = document.querySelector('dialog.remote-form');
  if (rdlg && !rdlg.open) rdlg.showModal();
}

const QUICK = [['', 'Everything'], ['web', 'Web'], ['names', 'Name lookups'], ['is:local', 'Local network'], ['is:problem', 'Problems']];

function packetsView() {
  const l = list(), start = Math.max(0, Math.floor(S.scroll / ROW) - 8), end = Math.min(l.length, start + Math.ceil(S.listH / ROW) + 16);
  const last = S.filter.match(/[^\s()]*$/)[0].toLowerCase(), hints = FIELDS.filter(([k]) => !last || (k.startsWith(last) && k !== last));
  return h('section', { class: 'packets', key: 'packets' },
    h('div', { class: 'filterbar' },
      h('div', { class: `field${S.error ? ' bad' : ''}` }, icon('search', 16),
        h('input', { id: 'filter', type: 'text', value: S.filter, placeholder: 'Filter by site, app, address or kind. Try  host:github  or  size>1000', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Filter packets', oninput: (e) => { S.filter = e.target.value; S.hints = true; refilter(); S.scroll = 0; draw(); }, onfocus: () => { S.hints = true; draw(); }, onblur: () => { S.hints = false; draw(); }, onkeydown: (e) => { if (e.key === 'Escape') { if (S.hints) { S.hints = false; draw(); } else e.target.blur(); e.stopPropagation(); } if (e.key === 'Enter') { S.hints = false; draw(); } } }),
        S.filter && h('button', { key: 'x', class: 'bare', 'aria-label': 'Clear the filter', onclick: () => setFilter('') }, icon('close', 15)),
        S.hints && hints.length > 0 && h('div', { key: 'hints', class: 'hints' }, hints.map(([k, what, ex]) => h('button', { key: k, onpointerdown: (e) => { e.preventDefault(); S.filter = S.filter.slice(0, S.filter.length - last.length) + (k === 'is:' ? 'is:problem' : k); refilter(); draw(); } }, h('code', null, k), h('span', null, what), h('code', { class: 'ex' }, ex))))),
      h('div', { class: 'seg', role: 'group', 'aria-label': 'Quick filters' }, QUICK.map(([f, name]) => h('button', { key: name, 'aria-pressed': String(S.filter.trim() === f), onclick: () => setFilter(f, false) }, name)))),
    S.error && h('p', { key: 'err', class: 'filtererror', role: 'alert' }, S.error),
    h('div', { class: 'tools' },
      h('span', { class: 'muted' }, S.test ? `${count(l.length)} of ${some(S.rows.length, 'packet')}` : some(l.length, 'packet'), S.total.packets > S.rows.length && !S.file ? `, latest of ${count(S.total.packets)}` : ''),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: S.raw, onchange: (e) => { S.raw = e.target.checked; draw(); } }), 'Show addresses'),
      h('button', { class: 'quiet', onclick: () => document.getElementById('file').click() }, icon('open', 16), 'Open capture'),
      h('button', { class: 'quiet', disabled: !l.length, onclick: save }, icon('save', 16), S.test ? 'Save these' : 'Save'),
      !S.file && h('button', { key: 'wipe', class: `quiet${S.wipe ? ' danger' : ''}`, disabled: !S.rows.length, onclick: wipe }, icon('trash', 16), S.wipe ? `Clear ${some(S.rows.length, 'packet')}?` : 'Clear')),
    h('div', { class: 'list', tabindex: 0, 'aria-label': 'Packets. Use the arrow keys to move.', ref: (el) => { listEl = el; sizes.observe(el); }, onscroll: (e) => { const el = e.currentTarget; S.scroll = el.scrollTop; const bottom = el.scrollHeight - el.scrollTop - el.clientHeight < 4; if (bottom !== S.follow && (!S.sel || !bottom)) S.follow = bottom && !S.file; draw(); } },
      h('div', { class: 'thead row', 'aria-hidden': 'true' }, ['Time', '', 'From', 'To', 'Kind', 'Size', 'What happened'].map((t) => h('span', null, t))),
      h('div', { class: 'spacer', style: { height: l.length * ROW + 'px' } }, l.slice(start, end).map((r, i) => packetRow(r, start + i))),
      !l.length && h('div', { key: 'none', class: 'empty' }, S.test ? [h('b', null, 'No packets match this filter'), h('p', null, 'New ones will show up here as they arrive.'), h('button', { onclick: () => setFilter('', false) }, 'Clear the filter')] : S.capture.state === 'on' ? [h('b', null, 'Listening'), h('p', null, 'Packets appear here as soon as something uses the network.')] : captureProblem())),
    !S.follow && !S.file && l.length > 0 && S.capture.state === 'on' && h('button', { key: 'jump', class: 'jump', onclick: () => { closePacket(); S.follow = true; draw(); } }, icon('down', 15), 'Back to newest'),
    S.sel > 0 && S.packet?.id === S.sel && packetDetail(S.packet));
}

function packetRow(r, i) {
  const [a, aNote] = endpoint(r, 2), [b, bNote] = endpoint(r, 3), dir = S.local.has(r[2]) ? 'up' : S.local.has(r[3]) ? 'down' : null;
  return h('div', { key: r[0], class: `row${r[0] === S.sel ? ' on' : ''}`, style: { top: i * ROW + 'px' }, onclick: () => (r[0] === S.sel ? closePacket() : select(r[0])) },
    h('span', { class: 'num' }, clock(r[1])), h('span', { class: `dir ${dir ?? ''}`, title: dir === 'up' ? 'Sent by this Mac' : dir === 'down' ? 'Received by this Mac' : 'Between other devices' }, dir && icon(dir, 13)),
    h('span', { class: S.raw ? 'mono' : '', title: r[2] }, a, aNote && h('em', null, aNote)), h('span', { class: S.raw ? 'mono' : '', title: r[3] }, b, bNote && h('em', null, bNote)),
    h('span', null, h('i', { class: `swatch k-${kindOf(r[6])}` }), r[6]), h('span', { class: 'num' }, count(r[7])), h('span', { class: 'what', title: r[8] }, r[8]));
}

function light(range, from) {
  const box = document.querySelector('.hex'); if (!box) return;
  for (const e of box.querySelectorAll('.lit')) e.classList.remove('lit');
  for (const e of document.querySelectorAll('.fields .lit')) e.classList.remove('lit');
  if (!range) return;
  for (const e of box.querySelectorAll('b')) { const n = +e.dataset.n; if (n >= range[0] && n < range[1]) e.classList.add('lit'); }
  if (from !== 'hex') box.querySelector('b.lit')?.scrollIntoView({ block: 'nearest' });
}
function rangeAt(n) {
  let best = null;
  for (const el of document.querySelectorAll('.fields [data-r]')) { const [a, z] = el.dataset.r.split('-').map(Number); if (n >= a && n < z && (!best || z - a <= best.z - best.a)) best = { el, a, z }; }
  return best;
}
function buildHex(el, data, max) {
  const n = Math.min(data.length, max), out = document.createDocumentFragment();
  for (let o = 0; o < n; o += 16) {
    const line = document.createElement('div'), off = document.createElement('span'), hex = document.createElement('span'), txt = document.createElement('span');
    off.textContent = o.toString(16).padStart(4, '0');
    for (let i = o; i < Math.min(o + 16, n); i++) for (const [p, t] of [[hex, data[i].toString(16).padStart(2, '0')], [txt, data[i] > 31 && data[i] < 127 ? String.fromCharCode(data[i]) : '·']]) { const b = document.createElement('b'); b.dataset.n = i; b.textContent = t; p.append(b); }
    line.append(off, hex, txt); out.append(line);
  }
  el.replaceChildren(out);
  el.onpointerover = (e) => { const i = e.target.dataset?.n; if (i === undefined) return; const f = rangeAt(+i); light(f ? [f.a, f.z] : [+i, +i + 1], 'hex'); f?.el.classList.add('lit'); };
  el.onpointerleave = () => light(S.pin);
}

function packetDetail(p) {
  const data = Uint8Array.from(atob(p.data), (c) => c.charCodeAt(0)), max = S.allBytes ? Infinity : 2048, r = p.row, f = flowOf(r);
  const over = (a, z) => ({ onpointerenter: () => light([a, z]), onpointerleave: () => light(S.pin), onclick: (e) => { e.stopPropagation(); S.pin = S.pin?.[0] === a && S.pin?.[1] === z ? null : [a, z]; light(S.pin ?? [a, z]); } });
  return h('div', { class: 'detail', key: 'detail' },
    h('header', null, h('p', { class: 'say' }, explain(r, (ip) => (ip === f?.b && f?.host) || who(ip))),
      h('div', { class: 'acts' }, r[9] > 0 && h('button', { key: 'talk', class: 'quiet', onclick: () => openTalk(r[9]) }, icon('stream', 16), 'Read conversation'), r[9] > 0 && h('button', { key: 'only', class: 'quiet', onclick: () => setFilter(`conn:${r[9]}`) }, icon('search', 16), 'Only this connection'), h('button', { class: 'bare', 'aria-label': 'Close packet', onclick: closePacket }, icon('close', 17)))),
    h('div', { class: 'split' },
      h('div', { class: 'fields' }, p.layers.map((l, i) => h('details', { key: p.id + l.name + i, open: i >= p.layers.length - 2 || p.layers.length < 3, ref: null }, h('summary', { 'data-r': `${l.start}-${l.end}`, onpointerenter: () => light([l.start, l.end]), onpointerleave: () => light(S.pin) }, icon('chevron', 14), h('b', null, l.name), h('span', null, l.summary)),
        h('dl', null, l.fields.map((x, n) => h('div', { key: n, 'data-r': `${x.start}-${x.end}`, ...over(x.start, x.end) }, h('dt', null, x.label), h('dd', null, x.value, x.note && h('small', null, x.note)))))))),
      h('div', { class: 'hexwrap' }, h('div', { class: 'hex', key: `${p.id}-${max}`, ref: (el) => buildHex(el, data, max) }), data.length > max && h('button', { key: 'more', class: 'quiet', onclick: () => { S.allBytes = true; draw(); } }, `Show all ${count(data.length)} bytes`))));
}

async function openTalk(id) { try { S.talk = await api('stream/' + id); draw(); } catch (e) { toast(e.message, true); } }
function talkView() {
  const { flow: f, turns, cut } = S.talk, close = () => { S.talk = null; draw(); };
  const decode = (b64) => { const u = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)); let odd = 0; const n = Math.min(u.length, 2000); for (let i = 0; i < n; i++) if ((u[i] < 32 && ![9, 10, 13].includes(u[i])) || u[i] === 127) odd++; let text = new TextDecoder().decode(u); if ((text.match(/\ufffd/g)?.length ?? 0) > n * 0.02 || odd > n * 0.05) text = null; return { size: u.length, text }; };
  const sealed = f.proto === 'TLS' || f.proto === 'QUIC' || f.proto === 'SSH';
  return h('dialog', { class: 'talk', key: 'talk', onclose: close, onclick: (e) => { if (e.target === e.currentTarget) close(); } },
    h('header', null, h('div', null, h('h2', null, `${S.local.has(f.a) ? f.app ?? 'This Mac' : who(f.a)} and ${f.host ?? who(f.b)}`), h('p', { class: 'muted' }, `${f.proto}, ${bytes(f.up)} sent, ${bytes(f.down)} received`)), h('button', { class: 'bare', 'aria-label': 'Close conversation', onclick: close }, icon('close', 18))),
    sealed && h('p', { class: 'note', key: 'sealed' }, icon('lock', 16), 'This conversation is encrypted. You can see its size and timing, not what was said.'),
    h('div', { class: 'turns' }, !turns.length && h('p', { class: 'muted' }, 'No data has passed on this connection yet, only the greeting.'), turns.slice(0, 400).map((t, i) => { const d = decode(t.data); return h('div', { key: i, class: `turn ${t.up ? 'mine' : 'theirs'}` }, h('span', { class: 'muted' }, `${t.up ? 'Sent' : 'Received'} ${clock(t.ts)}`), d.text !== null ? h('pre', null, d.text) : h('p', { class: 'blob' }, `${count(d.size)} bytes of ${sealed ? 'encrypted' : 'binary'} data`)); }), (cut || turns.length > 400) && h('p', { key: 'cut', class: 'muted' }, 'Only the first part is shown. Save the packets to keep the rest.')));
}

async function save() {
  try {
    const blob = await api('export', S.test ? { ids: S.hits.map((r) => r[0]) } : {}), a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = `lanscape-${new Date().toISOString().slice(0, 16).replace(/[T:]/g, '-')}.pcap`; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000); toast(`Saved ${some(list().length, 'packet')}. Wireshark can open this file too.`);
  } catch (e) { toast(e.message, true); }
}
let wipeTimer;
function wipe() { clearTimeout(wipeTimer); if (!S.wipe) { S.wipe = true; wipeTimer = setTimeout(() => { S.wipe = false; draw(); }, 3500); } else { S.wipe = false; act('capture', { action: 'clear' }); } draw(); }
async function openFile(f) {
  if (!f) return;
  S.busy = `Reading ${f.name}`; draw();
  try { const r = await api('open?name=' + encodeURIComponent(f.name), await f.arrayBuffer(), true); S.filter = ''; S.scroll = 0; S.follow = false; go('packets'); toast(`Opened ${some(r.packets, 'packet')}${r.packets > KEEP ? `. The last ${count(KEEP)} are listed` : ''}.`); } catch (e) { toast(e.message, true); }
  S.busy = null; draw();
}

// ---------- overview ----------

const captureProblem = () => [h('b', null, S.capture.problem?.title ?? 'Capture is paused'), h('p', null, S.capture.problem?.detail ?? 'Start it to see what this Mac is sending and receiving.'), h('button', { onclick: () => act('capture', { action: 'start' }) }, 'Start capture')];
const place = () => S.net?.kind === 'remote' ? (S.net.label ?? 'this network') : S.net?.name ?? (S.net?.wifi ? 'this Wi-Fi' : 'this network');

function bars(items, empty) {
  const top = Math.max(...items.map((i) => i.value), 1);
  return items.length ? h('ul', { class: 'bars' }, items.map((i) => h('li', { key: i.key }, h('button', { onclick: i.onclick, title: i.title }, h('span', { class: 'name' }, i.name), h('span', { class: 'track' }, h('i', { style: { width: Math.max(1, (i.value / top) * 100) + '%' } })), h('span', { class: 'num' }, i.text))))) : h('p', { class: 'muted pad' }, empty);
}

function overview() {
  const remote = S.net?.kind === 'remote';
  const on = S.devices.filter((d) => d.online), strangers = on.filter((d) => !d.trusted).length, r = S.rates.at(-1), busy = r && (r[1] + r[2]) * 8 > 200_000, lead = S.apps[0], w = S.net?.wifi, gw = S.devices.find((d) => d.gateway);
  const hosts = new Map();
  for (const f of S.flows.values()) { if (groupName(f.b) || S.local.has(f.b)) continue; const k = f.host ?? who(f.b), e = hosts.get(k) ?? { n: 0, app: null }; e.n += f.up + f.down; if (k === f.b) e.app ??= f.app; hosts.set(k, e); }
  const kinds = KINDS.map(([id, label]) => ({ id, label, bytes: S.protos.filter(([p]) => kindOf(p) === id).reduce((a, p) => a + p[2], 0) })), sum = kinds.reduce((a, k) => a + k.bytes, 0);
  const length = S.total.last - S.total.first;
  return h('section', { class: 'overview', key: 'overview' },
    S.file ? h('h1', { key: 'fh' }, `${some(S.total.packets, 'packet')} in this file. `, h('span', null, `${bytes(S.total.bytes)} over ${length < 90 ? some(Math.max(1, Math.round(length)), 'second') : length < 5400 ? some(Math.round(length / 60), 'minute') : some(Math.round(length / 3600), 'hour')}.`)) : h('h1', { key: 'lh' }, S.scan.running && on.length < 2 ? 'Looking around your network.' : `${some(on.length, 'device')} on ${place()}.`, ' ', h('span', null, strangers ? `${strangers === 1 ? 'One is' : strangers + ' are'} new here.` : busy && lead ? `${lead.app} is using the most right now.` : 'The line is quiet.')),
    h('div', { class: 'grid' },
      !S.file && h('div', { class: 'card wide', key: 'speed' }, h('header', null, h('h2', null, 'Speed'), h('div', { class: 'legend' }, h('span', null, h('i', { class: 'key down' }), 'Download ', h('b', null, r ? rate(r[1]) : '…')), h('span', null, h('i', { class: 'key up' }), 'Upload ', h('b', null, r ? rate(r[2]) : '…')))), h('div', { ref: (el) => { chartEl = el; sizes.observe(el); } }, speed({ rates: S.rates, width: S.chartW, hover: S.hover, onHover: (t) => { if (t !== S.hover) { S.hover = t; draw(); } } }))),
      !S.file && h('div', { class: 'card', key: 'wifi' }, h('header', null, h('h2', null, remote ? 'This capture' : w ? 'Wi-Fi' : 'Connection')),
        remote ? h('dl', { class: 'facts' }, fact('Connected as', `${S.net.user}@${S.net.host}`), fact('Interface', S.net.iface), fact('Status', S.capture.state === 'on' ? 'Capturing' : S.capture.state === 'starting' ? 'Connecting' : S.capture.state === 'failed' ? S.capture.problem?.title ?? 'Stopped' : 'Paused'))
        : w ? [h('div', { class: 'signal' }, h('b', null, signalWord(w.signal)), h('span', { class: 'muted' }, `signal, ${w.signal} dBm`)), h('div', { class: 'meter', role: 'img', 'aria-label': `Signal ${signalWord(w.signal)}` }, h('i', { style: { width: Math.min(100, Math.max(4, ((w.signal + 90) / 60) * 100)) + '%' } })),
          h('dl', { class: 'facts' }, fact('Channel', `${w.channel ?? '?'}, ${w.band ?? ''}${w.width ? `, ${w.width} MHz wide` : ''}`), fact('Sharing it', w.sameChannel ? some(w.sameChannel, 'other network') : 'Nobody nearby'), fact('Link speed', w.rate ? `${w.rate} Mb/s, ${w.standard}` : w.standard), fact('Security', w.security.label), fact('Router answers in', gw ? latency(gw.latency) : 'Not measured'))]
          : h('dl', { class: 'facts' }, fact('Connected through', S.ifaces.find((i) => i.id === S.net?.iface)?.label ?? 'Nothing'), fact('Address', S.net?.ip ?? 'None'), fact('Router', S.net?.gateway ?? 'None'), fact('Name server', S.net?.dns?.[0] ?? 'None'))),
      !S.file && !remote && h('div', { class: 'card', key: 'appsnow' }, h('header', null, h('h2', null, 'Apps right now')), bars(S.apps.slice(0, 6).map((a) => ({ key: a.app, name: a.app, value: a.down + a.up, text: rate(a.down + a.up), title: `Down ${rate(a.down)}, up ${rate(a.up)}`, onclick: () => { S.opened.add(a.app); go('apps'); } })), 'No app is using the network at this moment.')),
      h('div', { class: S.file ? 'card wide' : 'card', key: 'most' }, h('header', null, h('h2', null, 'Most data')), bars([...hosts].sort((a, b) => b[1].n - a[1].n).slice(0, 6).map(([k, v]) => ({ key: k, name: [k, v.app && h('small', null, ` ${v.app}`)], value: v.n, text: bytes(v.n), title: k, onclick: () => setFilter(/^[\w.-]+$/.test(k) ? `host:${k}` : `host:"${k}"`) })), 'Sites show up here once packets are captured.')),
      h('div', { class: 'card', key: 'kinds' }, h('header', null, h('h2', null, 'Kinds of traffic')), sum ? [h('div', { class: 'stack' }, kinds.filter((k) => k.bytes).map((k) => h('i', { key: k.id, class: `k-${k.id}`, style: { 'flex-grow': k.bytes / sum }, title: `${k.label}: ${bytes(k.bytes)}, ${((k.bytes / sum) * 100).toFixed(1)}%` }, k.bytes / sum > 0.14 && `${Math.round((k.bytes / sum) * 100)}%`))), h('ul', { class: 'kinds' }, kinds.filter((k) => k.bytes).map((k) => h('li', { key: k.id }, h('i', { class: `swatch k-${k.id}` }), k.label, h('span', { class: 'num' }, bytes(k.bytes)))))] : h('p', { class: 'muted pad' }, 'Nothing captured yet.'))),
    S.insights.length > 0 && h('div', { class: 'card', key: 'ins' }, h('header', null, h('h2', null, 'Worth a look'), h('button', { class: 'quiet', onclick: () => go('insights') }, 'See all')), h('ul', { class: 'notes' }, ranked().slice(0, 3).map(note))));
}
const fact = (k, v) => h('div', { key: k }, h('dt', null, k), h('dd', null, v ?? 'Unknown'));

// ---------- devices ----------

function devicesView() {
  const pick = S.devices.find((d) => d.mac === S.device), q = S.find.toLowerCase(), num = (ip) => (ip ?? '').split('.').reduce((a, x) => a * 256 + +x, 0);
  const l = S.devices.filter((d) => !q || [d.label, d.ip, d.mac, d.vendor, d.model, TYPES[d.type]].some((x) => x?.toLowerCase().includes(q))).sort((a, b) => b.online - a.online || a.trusted - b.trusted || b.self - a.self || b.gateway - a.gateway || num(a.ip) - num(b.ip));
  const on = S.devices.filter((d) => d.online).length;
  return h('section', { class: 'devices', key: 'devices' },
    h('div', { class: 'headline' }, h('div', null, h('h1', null, some(on, 'device') + ' online'), h('p', { class: 'muted' }, S.scan.running ? S.scan.note : S.scan.last ? `Last full look ${ago(S.scan.last)}${S.scan.partial ? '. This network is very large, so only the 254 addresses around this Mac were checked' : ''}` : 'Not scanned yet')),
      h('button', { class: 'main', disabled: S.scan.running || !S.net?.canScan, title: S.net?.kind === 'remote' ? 'A remote capture only sees devices as they talk — there’s nothing to actively scan.' : undefined, onclick: () => act('scan') }, icon('refresh', 16), S.scan.running ? `Scanning ${Math.round(S.scan.progress * 100)}%` : 'Scan again')),
    S.scan.blocked && h('p', { key: 'blk', class: 'note' }, icon('insights', 16), 'macOS is blocking access to your local network. Turn it on in System Settings, Privacy & Security, Local Network, for the app you started Lanscape from.'),
    h('div', { class: 'two' },
      h('div', { class: 'card map' }, orbit({ devices: S.devices, selected: S.device, onSelect: pickDevice, scanning: S.scan.running }), h('p', { class: 'muted' }, S.net?.kind === 'remote' ? 'Devices appear here as their traffic passes through this capture — there’s no ping, so distance isn’t shown.' : 'Closer to the center answers faster. The dashed ring is online but ignores pings.')),
      h('div', { class: 'card people' }, h('div', { class: 'field' }, icon('search', 16), h('input', { type: 'text', value: S.find, placeholder: 'Find a device', 'aria-label': 'Find a device', oninput: (e) => { S.find = e.target.value; draw(); } })),
        h('ul', null, l.map((d) => h('li', { key: d.mac }, h('button', { class: `person${d.mac === S.device ? ' on' : ''}${d.online ? '' : ' away'}`, onclick: () => pickDevice(d.mac) }, h('span', { class: 'glyph' }, icon(d.type, 20)), h('span', { class: 'id' }, h('b', null, d.label, !d.trusted && h('mark', null, 'New')), h('small', null, [d.self ? 'This Mac' : d.gateway ? 'Router' : TYPES[d.type], d.name || d.gateway ? d.vendor : null].filter(Boolean).join(', '))), h('span', { class: 'side' }, h('span', { class: 'mono' }, d.ip), h('small', null, d.self ? 'Here' : d.online ? latency(d.latency) : `Seen ${ago(d.last)}`))))), !l.length && h('li', { key: 'none', class: 'muted pad' }, q ? 'No device matches.' : 'Nothing found yet.')))),
    pick && deviceSheet(pick));
}
const pickDevice = (mac) => { S.device = S.device === mac ? null : mac; draw(); };

function deviceSheet(d) {
  const set = (body) => act('device', { mac: d.mac, ...body }), check = async () => { S.checking = d.mac; draw(); await act('ports', { mac: d.mac }); S.checking = null; draw(); };
  return h('aside', { class: 'sheet', key: 'sheet' + d.mac, 'aria-label': d.label },
    h('header', null, h('span', { class: 'glyph big' }, icon(d.type, 28)), h('button', { class: 'bare', 'aria-label': 'Close', onclick: () => pickDevice(d.mac) }, icon('close', 18))),
    h('label', { class: 'rename' }, h('span', { class: 'sr' }, 'Name'), h('input', { type: 'text', value: d.named ? d.name : undefined, placeholder: d.label, maxlength: 60, onchange: (e) => set({ name: e.target.value }) }), icon('edit', 15)),
    h('label', { class: 'pick' }, h('select', { 'aria-label': 'Kind of device', onchange: (e) => set({ type: e.target.value }) }, h('option', { value: '', selected: !d.typed }, d.typed ? 'Guess for me' : TYPES[d.type]), Object.entries(TYPES).filter(([k]) => d.typed || k !== d.type).map(([k, l]) => h('option', { key: k, value: k, selected: d.typed && k === d.type }, l)))),
    !d.typed && h('p', { class: 'muted', key: 'why' }, d.why + '.'),
    !d.self && h('label', { class: 'check', key: 'known' }, h('input', { type: 'checkbox', checked: d.trusted, onchange: (e) => set({ trusted: e.target.checked }) }), 'I know this device'),
    h('dl', { class: 'facts' }, fact('Address', d.ip), fact('Hardware address', d.mac), fact('Maker', d.vendor ?? (d.random ? 'Hidden by the device' : 'Not in the list')), d.model && fact('Model', d.model), !d.self && fact('Answers in', d.online ? latency(d.latency) : 'Offline'), fact('First seen', ago(d.first)), !d.self && fact('Last seen', d.online ? 'Online now' : ago(d.last)), d.services.length > 0 && fact('Offers', d.services.join(', '))),
    d.online && S.net?.kind !== 'remote' && h('div', { class: 'block', key: 'ports' }, h('h3', null, 'Open doors'), S.checking === d.mac ? h('p', { class: 'muted' }, 'Trying 26 common ports…') : d.ports ? (d.ports.open.length ? h('ul', { class: 'ports' }, d.ports.open.map((p) => h('li', { key: p.port }, h('b', { class: 'mono' }, p.port), h('span', null, p.name, p.risk && h('small', { class: 'warn' }, icon('insights', 14), p.risk))))) : h('p', { class: 'muted' }, `None of ${d.ports.checked} common ports answered.`)) : h('p', { class: 'muted' }, 'See which services this device lets others connect to.'), S.checking !== d.mac && h('button', { onclick: check }, d.ports ? 'Check again' : 'Check common ports')),
    h('div', { class: 'block', key: 'traffic' }, h('h3', null, 'Traffic'), h('p', { class: 'muted' }, d.self ? 'Everything this Mac sends and receives is captured.' : d.gateway ? 'All of this Mac’s internet traffic passes through it. This shows only what is meant for the router itself.' : S.net?.kind === 'remote' ? `Captured passively as it passed through this connection${d.seen ? `: ${some(d.seen.packets, 'packet')} so far` : ''}.` : `Wi-Fi keeps devices apart, so this Mac sees only what this device sends to it or to everyone${d.seen ? `: ${some(d.seen.packets, 'packet')} so far` : ''}.`), h('button', { onclick: () => setFilter(d.self ? 'is:outgoing or is:incoming' : d.gateway ? `ip:${d.ip}` : `ip:${d.ip} or mac:${d.mac}`) }, 'Show its packets')),
    !d.online && h('button', { key: 'forget', class: 'quiet danger', onclick: () => { S.device = null; act('forget', { mac: d.mac }); } }, icon('trash', 16), 'Forget this device'));
}

// ---------- connections ----------

function appsView() {
  const remote = S.net?.kind === 'remote';
  const groups = new Map();
  for (const f of S.flows.values()) {
    const mine = S.local.has(f.a) || S.local.has(f.b);
    const k = S.file ? who(f.a) : remote ? (mine ? `${S.net.label}’s own traffic` : 'Other devices on the network') : mine ? f.app ?? (groupName(f.b) ? 'macOS housekeeping' : 'Closed before it was identified') : 'Other devices on the network';
    const g = groups.get(k) ?? { name: k, up: 0, down: 0, flows: [] };
    g.up += f.up; g.down += f.down; g.flows.push(f); groups.set(k, g);
  }
  const l = [...groups.values()].sort((a, b) => b.up + b.down - a.up - a.down), now = Date.now() / 1000, rates = new Map(S.apps.map((a) => [a.app, a]));
  // First visit: show what a group looks like inside, using the busiest one.
  if (!S.touched && l.length) { S.touched = true; if (!S.opened.size) S.opened.add(l[0].name); }
  return h('section', { class: 'conns', key: 'apps' },
    h('div', { class: 'headline' }, h('div', null, h('h1', null, S.file ? 'Who talked to whom' : 'Which app is talking to whom'), h('p', { class: 'muted' }, `${some(S.flows.size, 'connection')} ${S.file ? 'in this file' : 'since capture began'}. Open one to see its packets.`))),
    !l.length && h('div', { class: 'card empty' }, S.capture.state === 'on' ? [h('b', null, 'No connections yet'), h('p', null, 'Open a web page and it will appear here.')] : captureProblem()),
    l.map((g) => {
      const open = S.opened.has(g.name) || l.length === 1, all = S.allFlows.has(g.name), rows = open ? g.flows.sort((a, b) => b.last - a.last).slice(0, all ? 1000 : 12) : [], live = rates.get(g.name);
      return h('div', { key: g.name, class: `card app${open ? ' open' : ''}` },
        h('button', { class: 'apphead', 'aria-expanded': String(open), onclick: () => { S.opened.has(g.name) ? S.opened.delete(g.name) : S.opened.add(g.name); draw(); } }, icon('chevron', 16), h('b', null, g.name), h('span', { class: 'muted' }, some(g.flows.length, 'connection')), h('span', { class: 'live' }, live ? rate(live.down + live.up) : ''), h('span', { class: 'num' }, icon('down', 13), bytes(g.down)), h('span', { class: 'num' }, icon('up', 13), bytes(g.up))),
        open && h('div', { class: 'scroller', key: 'tbl' }, h('table', null, h('thead', null, h('tr', null, ['Talking to', 'Kind', 'Received', 'Sent', 'Setup', 'Resent', 'Last active', ''].map((t, i) => h('th', { class: i > 1 && i < 6 ? 'r' : '' }, t)))),
          h('tbody', null, rows.map((f) => { const lost = f.dataSegs ? (f.retrans / f.dataSegs) * 100 : 0; return h('tr', { key: f.id, onclick: () => setFilter(`conn:${f.id}`) },
            h('td', { class: 'to', title: `${f.b} port ${f.bp}` }, h('b', null, f.host ?? who(f.b)), h('small', { class: 'mono' }, `${f.b.includes(':') ? `${f.b} port ${f.bp}` : `${f.b}:${f.bp}`}`)), h('td', null, h('i', { class: `swatch k-${kindOf(f.proto)}` }), f.tls ?? f.proto),
            h('td', { class: 'r num' }, bytes(f.down)), h('td', { class: 'r num' }, bytes(f.up)), h('td', { class: 'r num' }, f.rtt ? latency(f.rtt) : '–'), h('td', { class: 'r num' }, f.l4 === 'tcp' && f.dataSegs ? (lost ? `${lost < 0.1 ? '<0.1' : lost.toFixed(1)}%` : '0%') : '–'),
            h('td', null, f.state === 'Reset' ? 'Cut off' : f.state === 'Closed' ? 'Closed' : S.file ? clock(f.last, false) : now - f.last < 10 ? 'Now' : ago(f.last * 1000)), h('td', null, h('button', { class: 'quiet', onclick: (e) => { e.stopPropagation(); openTalk(f.id); } }, 'Read'))); }))),
          g.flows.length > rows.length && h('button', { key: 'more', class: 'quiet more', onclick: () => { S.allFlows.add(g.name); draw(); } }, `Show ${g.flows.length > 1000 ? 'the latest 1,000' : 'all ' + g.flows.length}`)));
    }));
}

// ---------- insights ----------

const LEVEL = { critical: [0, 'Act on this'], warning: [1, 'Check this'], notice: [2, 'Good to know'], info: [3, 'For context'] };
const ranked = () => [...S.insights].sort((a, b) => LEVEL[a.level][0] - LEVEL[b.level][0] || b.last - a.last);
const note = (i) => h('li', { key: i.key, class: `insight ${i.level}` }, h('span', { class: 'badge' }, icon(i.level === 'info' || i.level === 'notice' ? 'unknown' : 'insights', 15), LEVEL[i.level][1]), h('div', null, h('b', null, i.title), h('p', null, i.detail)),
  i.filter ? h('button', { class: 'quiet', key: 'go', onclick: () => setFilter(i.filter) }, 'Show packets') : i.mac ? h('button', { class: 'quiet', key: 'dev', onclick: () => { S.device = i.mac; go('devices'); } }, 'Show device') : null);
function insightsView() {
  const l = ranked();
  return h('section', { class: 'insights', key: 'insights' }, h('div', { class: 'headline' }, h('div', null, h('h1', null, l.some((i) => LEVEL[i.level][0] < 2) ? 'A few things need a look' : l.length ? 'Nothing urgent' : 'All clear so far'), h('p', { class: 'muted' }, 'Lanscape watches for new devices, unencrypted traffic, old encryption, address conflicts and port scans aimed at this Mac.'))), l.length > 0 && h('ul', { class: 'card notes' }, l.map(note)));
}

// ---------- other networks ----------

function whereBlock() {
  if (S.net?.kind === 'remote') {
    return [h('label', null, h('span', { class: 'muted' }, 'Network'), h('input', { type: 'text', value: S.net.label ?? '', placeholder: 'Name this network', maxlength: 60, onchange: (e) => act('rename', { name: e.target.value }) })),
      h('p', { class: 'muted small' }, `${S.net.user}@${S.net.host}, ${S.net.iface}`)];
  }
  return S.net ? [h('label', null, h('span', { class: 'muted' }, 'Network'), h('input', { type: 'text', value: S.net.name ?? '', placeholder: 'Name this network', maxlength: 60, title: 'macOS hides the Wi-Fi name from apps like this one, so you can write it here', onchange: (e) => act('rename', { name: e.target.value }) })), h('select', { 'aria-label': 'Network connection to watch', onchange: (e) => act('interface', { id: e.target.value }) }, S.ifaces.map((i) => h('option', { key: i.id, value: i.id, selected: i.id === S.net.iface }, `${i.label} (${i.id})`))), h('span', { class: 'mono' }, S.net.ip)] : h('p', { class: 'muted' }, 'Not connected to a network');
}

function remotesNav() {
  return h('div', { class: 'remotes' },
    h('div', { class: 'remotes-head' }, h('span', { class: 'muted' }, 'Other networks'), h('button', { class: 'bare', 'aria-label': 'Add a network you administer', title: 'Add a network you administer', onclick: () => { S.addRemote = { user: '', host: '', iface: 'any', label: '' }; draw(); } }, icon('add', 16))),
    S.remotes.length
      ? h('ul', null, S.remotes.map((r) => h('li', { key: r.id, class: 'remote-row' },
          h('button', { class: `remote${r.active ? ' on' : ''}`, title: r.problem?.title ?? '', onclick: () => act('connectRemote', { id: r.id }) },
            h('i', { class: `rdot ${r.state}` }),
            h('span', { class: 'id' }, h('b', null, r.label), h('small', null, `${r.user}@${r.host}`))),
          h('button', { class: 'bare', 'aria-label': `Remove ${r.label}`, title: 'Remove this network', onclick: () => act('removeRemote', { id: r.id }) }, icon('close', 14)))))
      : h('p', { class: 'muted small' }, 'Capture on a router or box you administer, over SSH.'));
}

function remoteForm() {
  const v = S.addRemote;
  const set = (k) => (e) => { v[k] = e.target.value; draw(); };
  const close = () => { S.addRemote = null; draw(); };
  const submit = async (e) => {
    e.preventDefault();
    if (!v.user.trim() || !v.host.trim() || S.remoteBusy) return;
    S.remoteBusy = true; draw();
    try {
      const { id } = await api('addRemote', { user: v.user, host: v.host, iface: v.iface || 'any', label: v.label });
      await api('connectRemote', { id });
      S.addRemote = null; go('devices');
    } catch (err) { toast(err.message, true); }
    S.remoteBusy = false; draw();
  };
  return h('dialog', { class: 'remote-form', key: 'remote-form', onclose: close, onclick: (e) => { if (e.target === e.currentTarget) close(); } },
    h('form', { onsubmit: submit },
      h('header', null, h('h2', null, 'Add a network you administer'), h('button', { type: 'button', class: 'bare', 'aria-label': 'Close', onclick: close }, icon('close', 18))),
      h('p', { class: 'muted' }, 'Captures on a router or box you already have passwordless SSH access to. Lanscape never asks for or stores a password.'),
      h('label', null, h('span', null, 'Username'), h('input', { type: 'text', value: v.user, placeholder: 'root', required: true, oninput: set('user') })),
      h('label', null, h('span', null, 'Address'), h('input', { type: 'text', value: v.host, placeholder: '192.168.1.1 or router.lan', required: true, oninput: set('host') })),
      h('label', null, h('span', null, 'Interface'), h('input', { type: 'text', value: v.iface, placeholder: 'any', oninput: set('iface') })),
      h('label', null, h('span', null, 'Name (optional)'), h('input', { type: 'text', value: v.label, placeholder: v.host || 'This network', maxlength: 60, oninput: set('label') })),
      h('footer', null, h('button', { type: 'button', class: 'quiet', onclick: close }, 'Cancel'),
        h('button', { type: 'submit', disabled: S.remoteBusy }, S.remoteBusy ? 'Connecting…' : 'Add and connect'))));
}

// ---------- frame ----------

function page() {
  if (!S.ready) return h('div', { class: 'boot' }, S.lost ? 'Lanscape is not running. Start it with npm start, and this page will reconnect.' : 'Opening…');
  const c = S.capture, on = c.state === 'on' || c.state === 'starting', strangers = S.devices.filter((d) => d.online && !d.trusted).length, urgent = S.insights.filter((i) => LEVEL[i.level][0] < 2).length;
  const badge = { devices: strangers ? [`${strangers} new`, true] : [S.devices.filter((d) => d.online).length], insights: urgent ? [urgent, true] : null };
  return h('div', { class: 'shell' },
    h('nav', { 'aria-label': 'Main' },
      h('div', { class: 'brand' }, h('img', { src: '/icon.svg', width: 26, height: 26, alt: '' }), 'Lanscape'),
      VIEWS.map(([id, label], i) => h('button', { key: id, class: 'tab', 'aria-current': S.view === id ? 'page' : null, title: `${label} (${i + 1})`, onclick: () => go(id) }, icon(id, 19), h('span', null, label), badge[id] && h('em', { class: badge[id][1] ? 'hot' : '' }, badge[id][0]))),
      h('div', { class: 'where' }, whereBlock(), remotesNav())),
    h('main', null,
      h('div', { class: 'bar' }, S.file ? [h('span', { class: 'filetag', key: 'file' }, icon('open', 16), h('b', null, S.file.name), h('span', { class: 'muted' }, some(S.total.packets, 'packet'))), h('button', { key: 'back', onclick: () => { S.filter = ''; act('live'); } }, 'Back to live')]
        : S.net?.kind === 'remote' ? [h('span', { class: 'filetag', key: 'remote' }, icon('remote', 16), h('b', null, S.net.label), h('span', { class: 'muted' }, `${S.net.user}@${S.net.host}`)),
          h('span', { class: `state ${on ? 'rec' : ''}`, key: 'state' }, h('i'), c.state === 'on' ? `Capturing, ${some(S.total.packets ?? 0, 'packet')}` : c.state === 'starting' ? 'Connecting' : c.state === 'failed' ? c.problem?.title ?? 'Stopped' : 'Paused'),
          h('button', { key: 'cap', onclick: () => act('capture', { action: on ? 'stop' : 'start' }) }, icon(on ? 'pause' : 'play', 15), on ? 'Pause' : 'Start'),
          h('button', { key: 'back', class: 'quiet', onclick: () => { S.filter = ''; act('live'); } }, 'Back to this Mac')]
        : [h('span', { class: `state ${on ? 'rec' : ''}`, key: 'state' }, h('i'), c.state === 'on' ? `Capturing, ${some(S.total.packets ?? 0, 'packet')}` : c.state === 'starting' ? 'Starting' : c.state === 'failed' ? c.problem?.title ?? 'Capture stopped' : 'Paused'), h('button', { key: 'cap', onclick: () => act('capture', { action: on ? 'stop' : 'start' }) }, icon(on ? 'pause' : 'play', 15), on ? 'Pause' : 'Start')],
        h('span', { class: 'grow' }), h('button', { class: 'bare', title: 'Switch between light and dark', 'aria-label': 'Switch between light and dark', onclick: flip }, icon('theme', 18))),
      S.lost && h('p', { key: 'lost', class: 'note' }, icon('insights', 16), 'Lost touch with Lanscape. Start it again with npm start, and this page will reconnect.'),
      ({ overview, devices: devicesView, packets: packetsView, apps: appsView, insights: insightsView }[S.view] ?? overview)()),
    h('input', { id: 'file', type: 'file', accept: '.pcap,.pcapng,.cap', class: 'sr', tabindex: -1, 'aria-label': 'Open a capture file', onchange: (e) => { openFile(e.target.files[0]); e.target.value = ''; } }),
    S.talk && talkView(),
    S.addRemote && remoteForm(),
    h('div', { class: 'toasts', role: 'status' }, (S.busy || S.toast) && h('div', { class: S.toast?.bad && !S.busy ? 'bad' : '' }, S.busy ?? S.toast.text)));
}

function flip() {
  const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches, t = dark ? 'light' : 'dark';
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('lanscape-theme', t); } catch { /* Storage is off: lasts until reload. */ }
}

addEventListener('keydown', (e) => {
  if (e.metaKey || e.ctrlKey || e.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName) || S.talk) return;
  const n = +e.key;
  if (n >= 1 && n <= VIEWS.length) go(VIEWS[n - 1][0]);
  else if (e.key === '/') { e.preventDefault(); go('packets'); requestAnimationFrame(() => requestAnimationFrame(() => document.getElementById('filter')?.focus())); }
  else if (e.key === 'Escape') { if (S.view === 'packets' && S.sel) closePacket(); else if (S.device) { S.device = null; draw(); } }
  else if (S.view === 'packets' && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { e.preventDefault(); step(e.key === 'ArrowDown' ? 1 : -1); }
});
addEventListener('hashchange', () => { const v = location.hash.slice(1); if (VIEWS.some(([id]) => id === v) && v !== S.view) go(v); });
addEventListener('dragover', (e) => e.preventDefault());
addEventListener('drop', (e) => { e.preventDefault(); openFile(e.dataTransfer.files[0]); });
setInterval(() => { if (!document.hidden) draw(); }, 5000);
draw();
