// Lanscape: a local page that shows this network. Listens on this computer only.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import dgram from 'node:dgram';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Session } from './lib/session.mjs';
import { Capture } from './lib/capture.mjs';
import { RemoteCapture, probeIps, USER_OK, HOST_OK, IFACE_OK } from './lib/remote.mjs';
import { Registry } from './lib/registry.mjs';
import { decode } from './lib/decode.mjs';
import { readCapture, writeCapture } from './lib/pcap.mjs';
import * as sys from './lib/system.mjs';
import * as find from './lib/discover.mjs';
import * as oui from './lib/oui.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PORT = +(process.env.PORT || 4177);
const QUIET = process.env.LANSCAPE_QUIET === '1'; // Touch nothing until asked: used by tests.
const registry = new Registry(process.env.LANSCAPE_DATA ? path.join(process.env.LANSCAPE_DATA, 'devices.json') : path.join(ROOT, 'data', 'devices.json'));

const clients = new Set();
const send = (event, data) => { const m = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`; for (const c of clients) { if (c.writableLength > 64e6) { clients.delete(c); c.destroy(); } else c.write(m); } };
const bad = (msg, code = 400) => Object.assign(new Error(msg), { code });

let net = null, ifaces = [], wifi = null, apps = [], rates = [], lastCount = null, owners = new Map(), systemOwners = new Map();
let file = null; // {name, session} while a saved capture is open.
let batch = [];
let scan = { running: false, progress: 0, note: '', last: 0, blocked: false, partial: false };
const localDevices = new Map();

// A second device you administer (a router, a box on another network) can be
// captured over SSH. At most one of these is "active" — shown in the UI — at
// a time; the rest, once started, keep quietly recording in the background.
const remotes = new Map(); // id -> {id, user, host, iface, label, session, capture, ips, rates, downBytes, upBytes, batch}
let activeRemote = null;

const live = new Session({ onInsight: (i) => { if (!file && !activeRemote) send('insight', i); } });
const current = () => (activeRemote ? remotes.get(activeRemote)?.session : null) ?? file?.session ?? live;
const capture = new Capture({ ownPort: PORT, onPacket: (p) => { const row = live.add(p); if (!file && !activeRemote && clients.size) batch.push(row); }, onState: () => { if (!activeRemote) send('capture', captureView()); } });
const captureView = () => { const r = activeRemote && remotes.get(activeRemote); const c = r ? r.capture : capture; return { state: c.state, problem: c.problem }; };

function remoteRuntime(entry) {
  const r = { id: entry.id, user: entry.user, host: entry.host, iface: entry.iface, label: entry.label, session: new Session(), ips: new Set(), rates: [], downBytes: 0, upBytes: 0, batch: [] };
  r.capture = new RemoteCapture({
    onPacket: (p) => {
      const row = r.session.add(p);
      if (r.id === activeRemote && clients.size) r.batch.push(row);
      const dst = row[3], src = row[2];
      if (r.ips.size ? r.ips.has(dst) : true) r.downBytes += p.orig;
      else if (r.ips.has(src)) r.upBytes += p.orig;
    },
    onState: () => { send('remotes', remoteList()); if (r.id === activeRemote) send('capture', captureView()); },
  });
  remotes.set(r.id, r);
  return r;
}

async function probeRemote(r) {
  const ips = await probeIps({ user: r.user, host: r.host, iface: r.iface }).catch(() => []);
  if (remotes.get(r.id) !== r) return; // removed while we were asking
  r.ips = new Set(ips);
  r.session.setLocal(ips, null);
}

const remoteList = () => [...remotes.values()].map((r) => ({ id: r.id, label: registry.network('remote:' + r.id).name ?? r.label, user: r.user, host: r.host, iface: r.iface, state: r.capture.state, problem: r.capture.problem, active: r.id === activeRemote }));

// ---------- devices ----------

// The router's hardware address tells two networks with the same numbering apart.
const networkKey = () => net?.gatewayMac || net?.cidr || 'none';
const gatewayMac = () => [...localDevices.values()].find((d) => d.ip === net?.gateway)?.mac;
const known = () => (activeRemote ? registry.network('remote:' + activeRemote) : registry.network(networkKey()));

function upsert(mac, facts) {
  const now = Date.now();
  let d = localDevices.get(mac);
  if (!d) localDevices.set(mac, d = { mac, firstSeen: now, lastSeen: 0, latency: null });
  for (const [k, v] of Object.entries(facts)) if (v !== undefined && v !== null) d[k] = v;
  return d;
}

function remember() {
  if (!net) return;
  const book = known(), now = Date.now();
  for (const d of localDevices.values()) {
    let r = book.devices[d.mac];
    if (!r) {
      r = book.devices[d.mac] = { first: now, last: now, name: null, type: null, trusted: !book.baseline, ip: d.ip };
      if (book.baseline) {
        const v = view(d);
        live.insight('new:' + d.mac, 'notice', 'A new device joined your network', `${v.name ?? v.vendor ?? 'An unnamed device'} at ${d.ip}. Mark it as known if you recognize it.`, now / 1000, null, d.mac);
      }
    }
    r.last = Math.max(r.last, d.lastSeen); r.ip = d.ip;
    const found = find.identify(d, net);
    r.found = { name: found.name, type: found.type, vendor: found.vendor, model: found.model };
  }
  registry.save();
}

function view(d) {
  const r = known().devices[d.mac] ?? {}, i = find.identify(d, net), m = live.macs.get(d.mac);
  const self = d.mac === net.mac;
  return {
    mac: d.mac, ip: d.ip, self, gateway: d.ip === net.gateway,
    name: r.name ?? (self ? net.computer : i.name), named: !!r.name, foundName: i.name, model: i.model, vendor: i.vendor, random: i.random,
    type: r.type ?? (self && i.type === 'personal' ? 'laptop' : i.type), typed: !!r.type, why: self ? 'The computer running Lanscape' : i.why, services: i.services,
    latency: self ? 0 : d.latency, online: self || Date.now() - d.lastSeen < 150_000,
    first: r.first ?? d.firstSeen, last: self ? Date.now() : Math.max(d.lastSeen, r.last ?? 0), trusted: r.trusted ?? true, ports: d.ports ?? null,
    seen: m ? { packets: m.packets, bytes: m.bytes } : null,
  };
}

function localDeviceList() {
  if (!net) return [];
  const list = [...localDevices.values()].map(view);
  // Devices met on earlier visits that are away right now.
  for (const [mac, r] of Object.entries(known().devices)) {
    if (localDevices.has(mac)) continue;
    list.push({ mac, ip: r.ip, self: false, gateway: false, name: r.name ?? r.found?.name ?? null, named: !!r.name, foundName: r.found?.name ?? null, model: r.found?.model ?? null, vendor: r.found?.vendor ?? null, random: !!(parseInt(mac.slice(0, 2), 16) & 2), type: r.type ?? r.found?.type ?? 'unknown', typed: !!r.type, why: 'Remembered from an earlier visit', services: [], latency: null, online: false, first: r.first, last: r.last, trusted: r.trusted, ports: null, seen: null });
  }
  return list;
}

/** Devices for a remote source: whoever has been seen talking, read straight
 * off the session's own passive MAC table — there is no active scan here. */
function remoteDeviceList(r) {
  if (!r) return [];
  const book = registry.network('remote:' + r.id), nowS = Date.now() / 1000;
  const list = [];
  for (const [mac, m] of r.session.macs) {
    const rec = book.devices[mac] ?? {}, vend = oui.vendor(mac);
    list.push({
      mac, ip: [...m.ips].at(-1) ?? rec.ip ?? null, self: false, gateway: false,
      name: rec.name ?? vend ?? null, named: !!rec.name, foundName: vend, model: null, vendor: vend, random: oui.isRandom(mac),
      type: rec.type ?? 'unknown', typed: !!rec.type, why: 'Seen talking on this capture', services: [],
      latency: null, online: nowS - m.last < 150,
      first: rec.first ?? Date.now(), last: m.last * 1000, trusted: rec.trusted ?? true, ports: null,
      seen: { packets: m.packets, bytes: m.bytes },
    });
  }
  const seen = new Set(list.map((d) => d.mac));
  for (const [mac, rec] of Object.entries(book.devices)) {
    if (seen.has(mac)) continue;
    list.push({ mac, ip: rec.ip ?? null, self: false, gateway: false, name: rec.name ?? null, named: !!rec.name, foundName: null, model: null, vendor: null, random: oui.isRandom(mac), type: rec.type ?? 'unknown', typed: !!rec.type, why: 'Remembered from an earlier visit', services: [], latency: null, online: false, first: rec.first, last: rec.last, trusted: rec.trusted, ports: null, seen: null });
  }
  return list;
}

/** Gives a brand-new passively-seen remote device a memory record, so it has
 * a first-seen date and can be named — without an active per-mac Map to keep. */
function rememberRemote(r) {
  const book = registry.network('remote:' + r.id), now = Date.now();
  let changed = false;
  for (const mac of r.session.macs.keys()) if (!book.devices[mac]) { book.devices[mac] = { first: now, last: now, name: null, type: null, trusted: true, ip: null }; changed = true; }
  if (changed) registry.save();
}

function deviceList() { return activeRemote ? remoteDeviceList(remotes.get(activeRemote)) : localDeviceList(); }
const pushDevices = () => send('devices', deviceList());

const canScan = () => !activeRemote && !!net?.ip && net.iface !== 'lo0' && net.first !== undefined && net.last - net.first > 2;

async function runScan() {
  if (activeRemote || scan.running || !canScan()) return;
  const n = net;
  scan = { ...scan, running: true, progress: 0, note: 'Starting' };
  send('scan', scan);
  let result = null;
  try {
    result = await find.scan(n, (progress, note) => { if (progress - scan.progress > 0.02 || note !== scan.note) { scan = { ...scan, progress, note }; send('scan', scan); } });
  } catch (e) { console.error('Scan failed:', e.message); }
  if (n === net && result) {
    const now = Date.now();
    if (n.mac) upsert(n.mac, { ip: n.ip, lastSeen: now, bonjour: result.self });
    for (const d of result.list) upsert(d.mac, { ...d, lastSeen: d.fresh || d.latency != null || d.bonjour ? now : undefined });
    n.gatewayMac ??= gatewayMac();
    remember();
    known().baseline = true;
    registry.save();
    scan = { ...scan, blocked: result.blocked, partial: result.partial, last: now };
  }
  scan = { ...scan, running: false, progress: 1, note: '' };
  send('scan', scan); send('network', networkView()); pushDevices();
}

/** Light check on devices already found. Never probes unused addresses. */
async function refresh() {
  if (activeRemote || scan.running || !canScan() || !localDevices.size) return;
  const n = net, ips = [...localDevices.values()].map((d) => d.ip).filter((ip) => ip !== n.ip);
  const sock = dgram.createSocket('udp4').on('error', () => {});
  for (const ip of ips) sock.send(Buffer.alloc(1), 9, ip, () => {});
  await find.each(ips, 12, async (ip) => {
    const ms = await find.ping(ip);
    const d = [...localDevices.values()].find((x) => x.ip === ip);
    if (ms != null && d) { d.latency = ms; d.lastSeen = Date.now(); }
  });
  sock.close();
  if (n !== net) return;
  for (const x of await find.neighbors(n)) if (x.fresh) upsert(x.mac, { ip: x.ip, lastSeen: Date.now() });
  remember(); pushDevices();
}

/** Devices that spoke up by themselves since the last look. */
function noticeFromTraffic() {
  if (!canScan() || !scan.last) return;
  let changed = false;
  for (const [mac, m] of live.macs) {
    const ip = [...m.ips].reverse().find((x) => sys.inSubnet(net, x));
    if (!ip || mac === net.mac) continue;
    const old = localDevices.get(mac);
    const d = upsert(mac, { ip: old?.ip ?? ip, hostname: m.hostname, dhcpVendor: m.dhcpVendor });
    d.lastSeen = Math.max(d.lastSeen, m.last * 1000);
    if (!old) changed = true;
  }
  if (changed) { remember(); pushDevices(); }
}

// ---------- network ----------

const localNetworkView = () => net && { kind: 'local', iface: net.iface, ip: net.ip, mac: net.mac, gateway: net.gateway, cidr: net.cidr, dns: net.dns, computer: net.computer, name: known().name ?? wifi?.name ?? null, named: !!known().name, wifi, canScan: canScan(), size: net.last ? net.last - net.first - 1 : 0 };
const remoteNetworkView = (r) => r && { kind: 'remote', id: r.id, label: known().name ?? r.label, user: r.user, host: r.host, iface: r.iface, named: !!known().name, canScan: false };
const networkView = () => (activeRemote ? remoteNetworkView(remotes.get(activeRemote)) : localNetworkView());

async function useInterface(id) {
  ifaces = await sys.interfaces();
  const pick = ifaces.find((i) => i.id === id) ?? ifaces[0];
  net = pick ? await sys.describe(pick.id) : null;
  localDevices.clear(); rates = []; lastCount = null; wifi = null; batch = [];
  live.clear(); live.setLocal(net?.ips ?? [], net?.gateway);
  scan = { running: false, progress: 0, note: '', last: 0, blocked: false, partial: false };
  if (net) for (const x of canScan() ? await find.neighbors(net) : []) if (x.ip === net.gateway) net.gatewayMac = x.mac;
  if (net?.mac && canScan()) upsert(net.mac, { ip: net.ip, lastSeen: Date.now() });
  if (!activeRemote) send('reload', {});
  if (!net || QUIET) return;
  capture.start(net.iface);
  readWifi(); runScan();
}

function wifiAdvice() {
  const s = wifi?.security;
  if (!s) return;
  const now = Date.now() / 1000;
  if (s.weak) live.insight('wifi', 'critical', `This Wi-Fi uses ${s.label}`, 'People nearby can read or join it. Switch the router to WPA2 or WPA3.', now, null);
  else if (s.mixed) live.insight('wifi', 'notice', 'Your Wi-Fi still accepts the old WPA standard', 'The router allows WPA next to WPA2 for old devices. If everything you own is from the last ten years, set it to WPA2 only, or WPA2 and WPA3.', now, null);
}

async function readWifi() {
  if (!net) return;
  const n = net, w = await sys.wifi(n.iface);
  if (n !== net) return;
  wifi = w; wifiAdvice(); if (!activeRemote) send('network', networkView());
}

const every = (ms, fn) => { let busy = false; setInterval(async () => { if (busy) return; busy = true; try { await fn(); } catch (e) { console.error(e); } busy = false; }, ms).unref?.(); };

function remoteTick(r) {
  const s = r.session, names = [...s.newNames];
  s.newNames.clear();
  const flows = [];
  for (const f of s.flows.values()) if (f.dirty) { f.dirty = false; flows.push(s.flowView(f)); }
  send('tick', { rate: r.rates.at(-1) ?? null, total: s.total, protos: [...s.protos].map(([k, v]) => [k, v.packets, v.bytes]), names, flows: flows.slice(-800), held: s.packets.length });
}

function startTimers() {
  every(1000, async () => {
    if (net) {
      const n = net, c = await sys.counters(n.iface);
      if (c && n === net) {
        if (lastCount) {
          const dt = (c.at - lastCount.at) / 1000;
          // Counters restart at zero when an interface does, and jump after sleep.
          if (c.down >= lastCount.down && c.up >= lastCount.up && dt < 5) { rates.push([Date.now(), (c.down - lastCount.down) / dt, (c.up - lastCount.up) / dt]); if (rates.length > 300) rates.shift(); }
        }
        lastCount = c;
      }
    }
    for (const r of remotes.values()) {
      if (r.capture.state !== 'on') continue;
      r.rates.push([Date.now(), r.downBytes, r.upBytes]); if (r.rates.length > 300) r.rates.shift();
      r.downBytes = 0; r.upBytes = 0;
    }
    if (!clients.size) return;
    if (activeRemote) { const r = remotes.get(activeRemote); if (r) remoteTick(r); } else tick();
  });
  every(250, () => {
    if (activeRemote) { const r = remotes.get(activeRemote); if (r?.batch.length) { send('packets', r.batch); r.batch = []; } }
    else if (batch.length) { send('packets', batch); batch = []; }
  });
  every(1500, async () => {
    if (activeRemote || !clients.size || capture.state !== 'on') return;
    owners = await sys.socketOwners();
    const now = Date.now() / 1000;
    for (const f of live.flows.values()) {
      if (f.app || now - f.last > 10) continue;
      const mine = live.local.has(f.a) ? f.ap : live.local.has(f.b) ? f.bp : 0;
      const app = owners.get(`${f.l4} ${mine}`) ?? systemOwners.get(`${f.l4} ${mine}`);
      if (app) { f.app = app; f.dirty = true; }
    }
  });
  every(5000, () => { noticeFromTraffic(); for (const r of remotes.values()) rememberRemote(r); if (activeRemote) pushDevices(); });
  every(30_000, refresh);
  every(30_000, readWifi);
  every(10_000, async () => {
    // Follow the computer to another network.
    const list = await sys.interfaces(), now = list.find((i) => i.id === net?.iface);
    if (!net ? list.length : now?.ip !== net.ip) await useInterface(net?.iface);
  });
}

function tick() {
  const s = current(), names = [...s.newNames];
  s.newNames.clear();
  const flows = [];
  if (!file) for (const f of s.flows.values()) if (f.dirty) { f.dirty = false; flows.push(s.flowView(f)); }
  send('tick', { rate: rates.at(-1) ?? null, total: s.total, protos: [...s.protos].map(([k, v]) => [k, v.packets, v.bytes]), names, flows: flows.slice(-800), held: s.packets.length });
}

function snapshot() {
  const s = current();
  s.newNames.clear();
  return { network: networkView(), interfaces: ifaces, remotes: remoteList(), devices: deviceList(), scan, capture: captureView(), apps, rates: activeRemote ? (remotes.get(activeRemote)?.rates ?? []) : rates, total: s.total, protos: [...s.protos].map(([k, v]) => [k, v.packets, v.bytes]), names: [...s.names].map(([ip, n]) => [ip, n.name]), flows: [...s.flows.values()].slice(-3000).map((f) => s.flowView(f)), insights: [...s.insights.values()], file: file && { name: file.name }, local: [...s.local] };
}

// ---------- web ----------

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
const HEADERS = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cross-origin-resource-policy': 'same-origin', 'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" };

function reply(res, code, body, type = 'application/json') {
  res.writeHead(code, { ...HEADERS, 'content-type': type });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
}

function readBody(req, limit) {
  return new Promise((ok, fail) => {
    const parts = []; let n = 0;
    req.on('data', (d) => { n += d.length; if (n > limit) { fail(Object.assign(new Error('That file is larger than 300 MB.'), { code: 413 })); req.destroy(); } else parts.push(d); });
    req.on('end', () => ok(Buffer.concat(parts))).on('error', fail);
  });
}

const actions = {
  async capture({ action }) {
    const r = activeRemote && remotes.get(activeRemote), c = r ? r.capture : capture;
    if (action === 'start') { if (r) c.start({ user: r.user, host: r.host, iface: r.iface }); else if (net) c.start(net.iface); }
    else if (action === 'stop') c.stop();
    else if (action === 'clear') { current().clear(); if (r) { r.batch = []; } else { batch = []; wifiAdvice(); } send('reload', {}); }
  },
  async interface({ id }) { file = null; activeRemote = null; await useInterface(String(id)); },
  async scan() { runScan(); },
  async device({ mac, name, type, trusted }) {
    const r = known().devices[mac];
    if (!r) throw bad('That device is not on this network.', 404);
    if (name !== undefined) r.name = String(name).trim().slice(0, 60) || null;
    if (type !== undefined) r.type = type ? String(type).slice(0, 20) : null;
    if (trusted !== undefined) r.trusted = !!trusted;
    registry.save(); pushDevices();
  },
  async forget({ mac }) { delete known().devices[mac]; if (!activeRemote) localDevices.delete(mac); registry.save(); pushDevices(); },
  async rename({ name }) { known().name = String(name ?? '').trim().slice(0, 60) || null; registry.save(); send('network', networkView()); },
  async ports({ mac }) {
    if (activeRemote) throw bad('Port checks run from this Mac over the local network. Not available for a remote capture.');
    const d = localDevices.get(mac);
    if (!d || !net || !(sys.inSubnet(net, d.ip) || d.ip === net.ip)) throw bad('That device is not on this network right now.', 404);
    d.ports = { ...(await find.checkPorts(d.ip)), at: Date.now() };
    pushDevices();
    return d.ports;
  },
  async live() { file = null; activeRemote = null; send('reload', {}); },
  async addRemote({ user, host, iface, label }) {
    user = String(user ?? '').trim();
    host = String(host ?? '').trim();
    iface = String(iface ?? 'any').trim() || 'any';
    label = String(label ?? '').trim().slice(0, 60);
    if (!USER_OK.test(user)) throw bad('That doesn’t look like a valid username.');
    if (!HOST_OK.test(host)) throw bad('That doesn’t look like a valid address or hostname.');
    if (!IFACE_OK.test(iface)) throw bad('That doesn’t look like a valid interface name.');
    const id = crypto.randomUUID();
    const entry = { id, user, host, iface, label: label || host };
    registry.data.remotes.push(entry);
    registry.save();
    remoteRuntime(entry);
    send('remotes', remoteList());
    return { id };
  },
  async removeRemote({ id }) {
    const r = remotes.get(String(id));
    if (r) { r.capture.stop(); remotes.delete(r.id); }
    registry.data.remotes = registry.data.remotes.filter((x) => x.id !== id);
    registry.save();
    if (activeRemote === id) { activeRemote = null; send('reload', {}); }
    send('remotes', remoteList());
  },
  async connectRemote({ id }) {
    const r = remotes.get(String(id));
    if (!r) throw bad('That network is no longer saved.', 404);
    file = null; activeRemote = r.id;
    if (r.capture.state === 'off' || r.capture.state === 'failed') { r.capture.start({ user: r.user, host: r.host, iface: r.iface }); probeRemote(r); }
    send('reload', {});
  },
  async disconnectRemote({ id }) {
    const r = remotes.get(String(id));
    if (r) r.capture.stop();
    send('remotes', remoteList());
  },
};

async function route(req, res) {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`), p = url.pathname;
  // Only this page may talk to this server: blocks other sites and DNS tricks.
  if (!new Set([`127.0.0.1:${PORT}`, `localhost:${PORT}`]).has(req.headers.host)) return reply(res, 403, { error: 'Open Lanscape at http://127.0.0.1:' + PORT });
  if (req.method === 'POST') {
    if (req.headers['x-lanscape'] !== '1' || (req.headers.origin && req.headers.origin !== `http://${req.headers.host}`)) return reply(res, 403, { error: 'Not allowed from here.' });
    if (p === '/api/open') {
      const name = (url.searchParams.get('name') || 'capture').slice(0, 120);
      const packets = readCapture(await readBody(req, 300 * 1024 * 1024));
      if (!packets.length) return reply(res, 400, { error: 'This capture has no packets in it.' });
      const session = new Session();
      for (const x of packets) session.add(x);
      activeRemote = null; file = { name, session }; batch = [];
      send('reload', {});
      return reply(res, 200, { packets: packets.length });
    }
    const body = JSON.parse((await readBody(req, 4 * 1024 * 1024)).toString() || '{}');
    if (p === '/api/export') {
      const s = current(), want = body.ids ? new Set(body.ids) : null;
      const list = s.packets.filter((x) => !want || want.has(x.id));
      const link = list[0]?.link ?? 1;
      return reply(res, 200, writeCapture(list.filter((x) => x.link === link), link), 'application/vnd.tcpdump.pcap');
    }
    const act = p.startsWith('/api/') && Object.hasOwn(actions, p.slice(5)) ? actions[p.slice(5)] : null;
    if (!act) return reply(res, 404, { error: 'Not found' });
    return reply(res, 200, (await act(body)) ?? { ok: true });
  }
  if (req.method !== 'GET') return reply(res, 405, { error: 'Not supported' });
  if (p === '/events') {
    res.writeHead(200, { ...HEADERS, 'content-type': 'text/event-stream', connection: 'keep-alive' });
    res.write('retry: 1500\n\nevent: reload\ndata: {}\n\n');
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }
  if (p === '/api/state') return reply(res, 200, snapshot());
  if (p === '/api/packets') return reply(res, 200, current().packets.map((x) => x.row));
  let m;
  if ((m = p.match(/^\/api\/packet\/(\d+)$/))) {
    const x = current().packet(+m[1]);
    if (!x) return reply(res, 404, { error: 'This packet is no longer kept. Only the latest 50,000 are.' });
    return reply(res, 200, { id: x.id, ts: x.ts, orig: x.orig, row: x.row, layers: decode(x.data, x.link, x.orig, true).layers, data: x.data.toString('base64') });
  }
  if ((m = p.match(/^\/api\/stream\/(\d+)$/))) {
    const r = current().stream(+m[1]);
    return r ? reply(res, 200, r) : reply(res, 404, { error: 'This connection is no longer kept.' });
  }
  const f = path.join(ROOT, 'public', path.normalize(p === '/' ? '/index.html' : p));
  if (!f.startsWith(path.join(ROOT, 'public') + path.sep) || !TYPES[path.extname(f)] || !fs.existsSync(f)) return reply(res, 404, { error: 'Not found' });
  reply(res, 200, fs.readFileSync(f), TYPES[path.extname(f)]);
}

const server = http.createServer((req, res) => route(req, res).catch((e) => {
  if (!e.code) console.error(e);
  if (!res.headersSent) reply(res, typeof e.code === 'number' ? e.code : 400, { error: e.message });
}));
server.on('error', (e) => {
  console.error(e.code === 'EADDRINUSE' ? `Port ${PORT} is in use. Lanscape may already be running at http://127.0.0.1:${PORT}. To use another: PORT=4178 npm start` : e.message);
  process.exit(1);
});

let stopApps = () => {};
function quit() { capture.stop(); for (const r of remotes.values()) r.capture.stop(); stopApps(); registry.flush(); process.exit(0); }
process.on('SIGINT', quit); process.on('SIGTERM', quit);

server.listen(PORT, '127.0.0.1', async () => {
  console.log(`Lanscape is running at http://127.0.0.1:${PORT}`);
  for (const entry of registry.data.remotes) remoteRuntime(entry);
  await useInterface();
  startTimers();
  if (!QUIET) stopApps = sys.watchApps((list, secs) => { apps = list.map((a) => ({ app: a.app, down: a.down / secs, up: a.up / secs })).sort((a, b) => b.down + b.up - a.down - a.up).slice(0, 30); send('apps', apps); }, (m) => { systemOwners = m; });
});
