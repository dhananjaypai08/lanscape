// Keeps what has been captured, live or from a file: recent packets, the
// connections they belong to, names learned on the way, and things worth a look.
import { decode } from './decode.mjs';
import { joinPieces, parseHello, TLS_VERSIONS } from './tls.mjs';

const MAX_PACKETS = 50_000, MAX_BYTES = 192 * 1024 * 1024, MAX_FLOWS = 6000;
const OWN_PROTO = new Set(['TLS', 'QUIC', 'HTTP', 'SSH', 'FTP', 'Telnet']);
// Certificate checks and network sign-in checks use plain HTTP on purpose.
const PLAIN_BY_DESIGN = /(^|\.)(ocsp|crl|captive|connectivitycheck|msftconnecttest|detectportal)\b|captive\.apple\.com|(^|[./])(o|r|c)\.(lencr|pki)\./i;

export const isPrivate = (ip) => /^(10\.|192\.168\.|169\.254\.|127\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) || /^(f[cd]|fe[89ab]|::1$)/i.test(ip);
export const isGroup = (ip) => /^(22[4-9]|23\d)\.|^255\.|\.255$|^ff/i.test(ip);

export class Session {
  constructor({ localIps = [], gateway = null, onInsight = () => {} } = {}) {
    this.local = new Set(localIps);
    this.gateway = gateway;
    this.onInsight = onInsight;
    this.clear();
  }

  clear() {
    this.packets = []; this.firstId = 1; this.nextId = 1; this.bytesHeld = 0;
    this.flows = new Map(); this.flowById = new Map(); this.nextFlow = 1;
    this.names = new Map(); this.newNames = new Map();
    this.protos = new Map(); this.macs = new Map(); this.arp = new Map();
    this.insights = new Map(); this.probes = new Map();
    this.total = { packets: 0, bytes: 0, first: 0, last: 0 };
  }

  setLocal(ips, gateway) { this.local = new Set(ips); this.gateway = gateway; }
  packet(id) { return this.packets[id - this.firstId]; }

  add({ ts, orig, link, data }) {
    const { s } = decode(data, link, orig);
    const id = this.nextId++;
    const t = this.total;
    t.packets++; t.bytes += orig; t.first ||= ts; t.last = ts;
    const flow = s.sport || s.dport ? this.trackFlow(s, ts, orig, data) : null;
    if (flow?.proto && s.proto === 'TCP' && s.tcp.len) { s.proto = flow.proto; if (flow.proto === 'TLS') s.info = `Encrypted data, continued, ${s.tcp.len.toLocaleString('en-US')} bytes`; }
    const p = this.protos.get(s.proto) ?? { packets: 0, bytes: 0 };
    p.packets++; p.bytes += orig; this.protos.set(s.proto, p);
    this.learn(s, ts, orig, flow);
    const row = [id, ts, s.src, s.dst, s.sport, s.dport, s.proto, orig, s.info, flow?.id ?? 0, s.smac, s.dmac];
    this.packets.push({ id, ts, orig, link, data, row, flow: flow?.id ?? 0 });
    this.bytesHeld += data.length;
    if (this.packets.length > MAX_PACKETS * 1.1 || this.bytesHeld > MAX_BYTES) this.trim();
    return row;
  }

  trim() {
    let n = Math.max(0, this.packets.length - MAX_PACKETS), freed = 0;
    for (let i = 0; i < n; i++) freed += this.packets[i].data.length;
    while (this.bytesHeld - freed > MAX_BYTES * 0.9 && n < this.packets.length) freed += this.packets[n++].data.length;
    this.packets.splice(0, n); this.firstId += n; this.bytesHeld -= freed;
  }

  trackFlow(s, ts, orig, data) {
    const l4 = s.tcp ? 'tcp' : 'udp';
    const a = `${s.src} ${s.sport}`, z = `${s.dst} ${s.dport}`;
    const key = a < z ? `${l4} ${a} ${z}` : `${l4} ${z} ${a}`;
    let f = this.flows.get(key);
    // The same port pair can be reused later for a brand new connection.
    if (f && s.tcp && (s.tcp.flags & 18) === 2 && f.closed) { this.flows.delete(key); f = null; }
    if (!f) {
      // Whoever sends first opened it, unless we joined midway and the ports say otherwise.
      const flip = s.tcp ? (s.tcp.flags & 18) === 18 || (!(s.tcp.flags & 2) && s.sport < 1024 && s.dport >= 1024) : s.sport < 1024 && s.dport >= 1024;
      f = { id: this.nextFlow++, key, l4, a: flip ? s.dst : s.src, ap: flip ? s.dport : s.sport, b: flip ? s.src : s.dst, bp: flip ? s.sport : s.dport, first: ts, last: ts, up: 0, down: 0, packets: 0, retrans: 0, dataSegs: 0, proto: null, host: null, app: null, state: s.tcp ? 'Open' : 'Active', seq: {}, syn: 0, rtt: 0 };
      this.flows.set(key, f); this.flowById.set(f.id, f);
      if (this.flows.size > MAX_FLOWS) for (const [k, old] of [...this.flows].slice(0, 500)) { this.flows.delete(k); this.flowById.delete(old.id); }
    }
    const up = s.src === f.a && s.sport === f.ap;
    f.last = ts; f.packets++; f[up ? 'up' : 'down'] += orig; f.dirty = true;
    if (OWN_PROTO.has(s.proto) && !f.proto) f.proto = s.proto;
    else if (!s.tcp && s.proto !== 'UDP') f.proto = s.proto;
    if (s.tcp) this.trackTcp(f, s, ts, up, data);
    if (s.quic?.crypto && up && !f.host) { (f.hello ??= []).push(...s.quic.crypto); this.tryHello(f, s); }
    if (s.http?.host) f.host = s.http.host.replace(/:\d+$/, '');
    return f;
  }

  trackTcp(f, s, ts, up, data) {
    const t = s.tcp, side = up ? 'up' : 'down';
    if (t.flags & 4) { f.state = 'Reset'; f.closed = true; }
    else if (t.flags & 1) { f.state = 'Closed'; f.closed = true; }
    if ((t.flags & 18) === 2) f.syn = ts;
    else if ((t.flags & 18) === 18 && f.syn) { f.rtt = (ts - f.syn) * 1000; f.syn = 0; }
    if (t.len) {
      const next = (t.seq + t.len) >>> 0, seen = f.seq[side];
      f.dataSegs++;
      // One-byte segments at the edge are keep-alives, not lost data.
      if (seen !== undefined && t.len > 1 && ((next - seen) | 0) <= 0) f.retrans++;
      if (seen === undefined || ((next - seen) | 0) > 0) f.seq[side] = next;
      // A large hello can be split over several packets: collect until the name appears.
      if (up && !f.host && !f.helloDone) {
        if (s.hello?.client) { f.helloBase = t.seq; f.hello = []; }
        if (f.hello) { f.hello.push({ off: (t.seq - f.helloBase) >>> 0, data: Buffer.from(data.subarray(t.at, t.end)) }); this.tryHello(f, s, 5); }
      }
    }
    if (s.hello && !s.hello.client) f.tls = TLS_VERSIONS[s.hello.version];
  }

  tryHello(f, s, skip = 0) {
    const h = parseHello(joinPieces(f.hello), skip);
    if (h?.sni) { f.host = h.sni; if (!s.hello?.sni) s.info = `Hello, I want ${h.sni}`; }
    if (h?.sni || h?.complete || f.hello.length > 12) { f.hello = null; f.helloDone = true; }
  }

  name(ip, name, source) {
    const rank = { dns: 1, hello: 2, mdns: 3, dhcp: 3 };
    const old = this.names.get(ip);
    if (!name || name === ip || (old && (old.name === name || rank[old.source] > rank[source]))) return;
    if (!old && this.names.size > 20_000) this.names.delete(this.names.keys().next().value);
    this.names.set(ip, { name, source }); this.newNames.set(ip, name);
  }

  learn(s, ts, orig, flow) {
    if (s.smac && !(parseInt(s.smac.slice(0, 2), 16) & 1)) {
      let m = this.macs.get(s.smac);
      if (!m) {
        if (this.macs.size > 4000) this.macs.delete(this.macs.keys().next().value);
        this.macs.set(s.smac, m = { ips: new Set(), packets: 0, bytes: 0, last: 0 });
      }
      m.packets++; m.bytes += orig; m.last = ts;
      // Internet addresses arrive with the router's hardware address: skip those.
      const ip = s.arp?.sip ?? s.src;
      if (ip !== '0.0.0.0' && ip.includes('.') && isPrivate(ip) && m.ips.size < 16 && (s.arp || s.ttl === undefined || s.ttl === 64 || s.ttl === 128 || s.ttl === 255)) m.ips.add(ip);
      if (s.dhcp && (s.dhcp.kind === 'Request' || s.dhcp.kind === 'Discover')) { if (s.dhcp.hostname) m.hostname = s.dhcp.hostname; if (s.dhcp.vendor) m.dhcpVendor = s.dhcp.vendor; }
    }
    if (s.dns?.response && s.proto !== 'LLMNR') {
      const asked = s.dns.questions[0]?.name;
      for (const r of s.dns.answers) if (r.type === 'A' || r.type === 'AAAA') this.name(r.data, s.proto === 'mDNS' ? r.name.replace(/\.local$/, '') : asked ?? r.name, s.proto === 'mDNS' ? 'mdns' : 'dns');
    }
    if (flow?.host && !flow.named) { flow.named = true; this.name(flow.b, flow.host, 'hello'); }

    if (s.arp && s.arp.sip !== '0.0.0.0') this.checkArp(s.arp, ts);
    if (s.tcp && (s.tcp.flags & 18) === 2 && this.local.has(s.dst) && !this.local.has(s.src)) this.checkProbe(s, ts);
    if (s.http?.method) {
      const host = s.http.host ?? s.dst;
      if (s.http.basic) this.insight('basic:' + host, 'critical', 'A password was sent without encryption', `The sign-in to ${host} can be read by anyone on the same network. Use an https:// address, or change that password.`, ts, `proto:http host:${host}`);
      if (!isPrivate(s.dst) && !isGroup(s.dst) && !PLAIN_BY_DESIGN.test(host)) this.insight('http:' + host, 'notice', `${host} is not encrypted`, 'Pages and data exchanged with this site can be read by anyone on the path.', ts, `proto:http host:${host}`);
    }
    if (s.secret) this.insight(`${s.secret}:${s.dst}`, 'critical', `${s.secret} sends everything in the clear`, `The session with ${s.dst}, passwords included, can be read by anyone on the path. Use SSH or SFTP instead.`, ts, `proto:${s.secret.toLowerCase()}`);
    if (s.hello && !s.hello.client && s.hello.version < 0x303) this.insight('oldtls:' + s.src, 'warning', 'A server uses outdated encryption', `${flow?.host ?? s.src} chose ${TLS_VERSIONS[s.hello.version] ?? 'an old version'}, which browsers have stopped trusting.`, ts, `ip:${s.src}`);
    if (s.proto === 'DNS' && !s.dns.response && this.local.has(s.src)) this.insight('dns', 'info', 'Your site lookups are readable', 'The names of sites this Mac looks up are sent without encryption, so your internet provider can see them. Encrypted DNS hides them.', ts, 'proto:dns');
  }

  checkArp(a, ts) {
    const old = this.arp.get(a.sip);
    this.arp.set(a.sip, { mac: a.smac, ts });
    if (!old || old.mac === a.smac) return;
    if (a.sip === this.gateway) this.insight('gw:' + a.sip, 'critical', 'The router address is being answered by two devices', `${a.sip} moved from ${old.mac} to ${a.smac}. That happens when a router is replaced, and also when a device pretends to be the router to read traffic.`, ts, `proto:arp ip:${a.sip}`);
    else if (ts - old.ts < 120) this.insight('arp:' + a.sip, 'warning', 'Two devices are claiming the same address', `${a.sip} is claimed by both ${old.mac} and ${a.smac}. Both may lose their connection now and then.`, ts, `proto:arp ip:${a.sip}`);
  }

  checkProbe(s, ts) {
    let p = this.probes.get(s.src);
    if (!p || ts - p.since > 10) this.probes.set(s.src, p = { since: ts, ports: new Set() });
    p.ports.add(s.dport);
    if (p.ports.size === 15) this.insight('probe:' + s.src, 'warning', 'A device is checking this Mac for open ports', `${s.src} tried 15 or more ports within ten seconds. Network scanners do this, and so do some security tools.`, ts, `from:${s.src} proto:tcp`);
    if (this.probes.size > 500) this.probes.clear();
  }

  insight(key, level, title, detail, ts, filter = null, mac = null) {
    const old = this.insights.get(key);
    if (old) { old.count++; old.last = ts; return; }
    if (this.insights.size >= 300) return;
    const it = { key, level, title, detail, filter, mac, first: ts, last: ts, count: 1 };
    this.insights.set(key, it); this.onInsight(it);
  }

  flowView(f) {
    const { id, l4, a, ap, b, bp, first, last, up, down, packets, retrans, dataSegs, proto, host, app, state, tls, rtt } = f;
    return { id, l4, a, ap, b, bp, first, last, up, down, packets, retrans, dataSegs, proto: proto ?? l4.toUpperCase(), host: host ?? this.names.get(b)?.name ?? null, app, state, tls, rtt };
  }

  /** The conversation inside one connection, repeats removed, in the order it was sent. */
  stream(id, limit = 256 * 1024) {
    const f = this.flowById.get(id);
    if (!f) return null;
    const out = [], next = {};
    let size = 0, cut = false;
    for (const p of this.packets) {
      if (p.flow !== id) continue;
      const { s } = decode(p.data, p.link, p.orig);
      const t = s.tcp ?? s.udp;
      if (!t?.len) continue;
      const up = s.src === f.a && s.sport === f.ap;
      let from = t.at;
      if (s.tcp) {
        const k = up ? 'up' : 'down', behind = next[k] === undefined ? 0 : (next[k] - t.seq) | 0;
        if (behind >= t.len) continue;
        if (behind > 0) from += behind;
        next[k] = (t.seq + t.len) >>> 0;
      }
      const d = p.data.subarray(from, t.end);
      if (size + d.length > limit) { cut = true; break; }
      size += d.length;
      const tail = out.at(-1);
      if (s.tcp && tail?.up === up) tail.parts.push(d); else out.push({ up, ts: p.ts, parts: [d] });
    }
    return { flow: this.flowView(f), cut, turns: out.map(({ up, ts, parts }) => ({ up, ts, data: Buffer.concat(parts).toString('base64') })) };
  }
}
