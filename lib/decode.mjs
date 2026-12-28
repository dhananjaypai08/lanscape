// Turns raw bytes into a one-line summary, and on request into a full tree of
// fields that each remember which bytes they came from.
import { ip4, ip6, parseDNS, RCODES } from './dns.mjs';
import { parseHello, parseQuic, TLS_VERSIONS } from './tls.mjs';

export function macStr(b, o) {
  if (o + 6 > b.length) throw new RangeError('hardware address cut short');
  return b.toString('hex', o, o + 6).match(/../g).join(':');
}
const hex = (n, w = 4) => '0x' + n.toString(16).padStart(w, '0');
const plural = (n, w) => `${n.toLocaleString('en-US')} ${w}${n === 1 ? '' : 's'}`;
const printable = (s) => s.replace(/[^\x20-\x7e\u00a0-\uffff]/g, '·');

const ETHER = { 0x0800: 'IPv4', 0x0806: 'ARP', 0x86dd: 'IPv6', 0x8100: 'VLAN', 0x888e: 'EAPOL', 0x88cc: 'LLDP' };
const IPPROTO = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6 tunnel', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 132: 'SCTP' };
const ICMP4 = { 0: 'Ping reply', 3: 'Destination unreachable', 5: 'Redirect', 8: 'Ping request', 9: 'Router advertisement', 11: 'Time exceeded', 12: 'Bad parameter' };
const ICMP6 = { 1: 'Destination unreachable', 2: 'Packet too big', 3: 'Time exceeded', 4: 'Bad parameter', 128: 'Ping request', 129: 'Ping reply', 130: 'Multicast query', 131: 'Multicast report', 133: 'Router solicitation', 134: 'Router advertisement', 135: 'Neighbor solicitation', 136: 'Neighbor advertisement', 137: 'Redirect', 143: 'Multicast report v2' };
const UNREACH = { 0: 'network', 1: 'host', 2: 'protocol', 3: 'port', 4: 'needs fragmentation', 9: 'blocked by policy', 10: 'blocked by policy', 13: 'blocked by policy' };
const DHCP = { 1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline', 5: 'Acknowledge', 6: 'Refuse', 7: 'Release', 8: 'Inform' };
const HTTP_START = /^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) \S+ HTTP\/1\.[01]|^HTTP\/1\.[01] \d{3}/;

/**
 * detail=false keeps only what the packet list needs, which is the hot path.
 * The result's `s` holds the summary; `layers` is filled only with detail=true.
 */
export function decode(b, link = 1, orig = b.length, detail = false) {
  const s = { src: '', dst: '', sport: 0, dport: 0, smac: '', dmac: '', proto: 'Unknown', info: '' };
  const x = { b, s, detail, end: b.length, layers: [] };
  try {
    if (link === 1) ethernet(x, 0);
    else if (link === 0 || link === 108) loopback(x, link);
    else if (link === 113) { s.proto = 'Linux'; network(x, b.readUInt16BE(14), 16); }
    // DLT_LINUX_SLL2: what `tcpdump -i any` captures on a modern Linux box.
    else if (link === 276) { s.proto = 'Linux'; network(x, b.readUInt16BE(0), 20); }
    else if (link === 12 || link === 101 || link === 228 || link === 229) byVersion(x, 0);
    else s.info = `Link type ${link} is not supported yet`;
  } catch (e) {
    if (!(e instanceof RangeError) && e.code !== 'ERR_OUT_OF_RANGE') throw e;
    s.short = true;
    if (!s.info) s.info = 'Packet cut short';
  }
  if (detail && b.length < orig) x.layers.push({ name: 'Not captured', summary: `${plural(orig - b.length, 'byte')} were not kept`, start: b.length, end: b.length, fields: [] });
  return { s, layers: x.layers };
}

function layer(x, name, start, end, summary) {
  if (!x.detail) return null;
  const l = { name, start, end: Math.min(end, x.b.length), summary, fields: [] };
  x.layers.push(l);
  return (label, value, at, len, note) => l.fields.push({ label, value: String(value), start: at, end: at + len, ...(note && { note }) });
}

function ethernet(x, o) {
  const { b, s } = x;
  s.dmac = macStr(b, o); s.smac = macStr(b, o + 6);
  let type = b.readUInt16BE(o + 12), p = o + 14;
  const f = layer(x, 'Ethernet', o, p, `${s.smac} to ${s.dmac}`);
  s.proto = 'Ethernet';
  if (f) {
    f('To', s.dmac, o, 6, s.dmac === 'ff:ff:ff:ff:ff:ff' ? 'Everyone on the network' : b[o] & 1 ? 'A group of devices' : '');
    f('From', s.smac, o + 6, 6);
    f('Carries', type < 1536 ? `${type} bytes (802.3)` : ETHER[type] ?? hex(type), o + 12, 2);
  }
  while (type === 0x8100 || type === 0x88a8) {
    const v = layer(x, 'VLAN', p, p + 4, `ID ${b.readUInt16BE(p) & 0xfff}`);
    v?.('VLAN ID', b.readUInt16BE(p) & 0xfff, p, 2);
    type = b.readUInt16BE(p + 2); p += 4;
  }
  s.src = s.smac; s.dst = s.dmac;
  if (type < 1536) { s.info = 'Network housekeeping (802.3)'; return; }
  network(x, type, p);
}

function loopback(x, link) {
  const { b } = x;
  let fam = link === 108 ? b.readUInt32BE(0) : b.readUInt32LE(0);
  if (fam > 0xffff) fam = b.readUInt32BE(0);
  layer(x, 'Loopback', 0, 4, 'Stays inside this computer or a VPN')?.('Family', fam, 0, 4);
  byVersion(x, 4);
}

function byVersion(x, o) { network(x, x.b.readUInt8(o) >> 4 === 6 ? 0x86dd : 0x0800, o); }

function network(x, type, o) {
  const { s } = x;
  if (type === 0x0800) return ipv4(x, o);
  if (type === 0x86dd) return ipv6(x, o);
  if (type === 0x0806) return arp(x, o);
  s.proto = ETHER[type] ?? 'Ethernet';
  s.info = type === 0x888e ? 'Wi-Fi sign-in exchange' : type === 0x88cc ? 'Switch or router introducing itself' : `Type ${hex(type)}`;
  layer(x, s.proto, o, x.end, s.info);
}

function arp(x, o) {
  const { b, s } = x;
  const op = b.readUInt16BE(o + 6);
  b.readUInt16BE(o + 26); // Throws when cut short, before anything is reported.
  const a = s.arp = { op, smac: macStr(b, o + 8), sip: ip4(b, o + 14), tmac: macStr(b, o + 18), tip: ip4(b, o + 24) };
  s.proto = 'ARP'; s.src = a.sip; s.dst = a.tip;
  s.info = op === 1 ? (a.sip === a.tip ? `${a.sip} is announcing itself` : a.sip === '0.0.0.0' ? `Is anyone using ${a.tip}?` : `Who has ${a.tip}? Tell ${a.sip}`) : `${a.sip} is at ${a.smac}`;
  const f = layer(x, 'ARP', o, o + 28, s.info);
  if (!f) return;
  f('Kind', op === 1 ? 'Question' : op === 2 ? 'Answer' : op, o + 6, 2);
  f('Sender hardware address', a.smac, o + 8, 6);
  f('Sender IP address', a.sip, o + 14, 4);
  f('Target hardware address', a.tmac, o + 18, 6);
  f('Target IP address', a.tip, o + 24, 4);
}

function ipv4(x, o) {
  const { b, s } = x;
  const hl = (b.readUInt8(o) & 15) * 4, total = b.readUInt16BE(o + 2), proto = b.readUInt8(o + 9);
  const frag = b.readUInt16BE(o + 6), off = (frag & 0x1fff) * 8;
  b.readUInt32BE(o + 16);
  s.src = ip4(b, o + 12); s.dst = ip4(b, o + 16); s.proto = 'IPv4'; s.ttl = b[o + 8];
  // Length 0 means the network card will split it later. Otherwise trim Ethernet padding.
  if (total >= hl) x.end = Math.min(x.end, o + total);
  const f = layer(x, 'IPv4', o, o + hl, `${s.src} to ${s.dst}`);
  if (f) {
    f('Header length', `${hl} bytes`, o, 1);
    f('Total length', total ? `${total} bytes` : 'Left to the network card', o + 2, 2);
    f('Identification', hex(b.readUInt16BE(o + 4)), o + 4, 2);
    f('Fragment', off ? `Part starting at byte ${off}` : frag & 0x2000 ? 'First of several parts' : frag & 0x4000 ? 'Do not split' : 'Whole', o + 6, 2);
    f('Hops left (TTL)', b[o + 8], o + 8, 1);
    f('Carries', IPPROTO[proto] ?? proto, o + 9, 1);
    f('Header checksum', hex(b.readUInt16BE(o + 10)), o + 10, 2);
    f('From', s.src, o + 12, 4); f('To', s.dst, o + 16, 4);
    if (hl > 20) f('Options', `${hl - 20} bytes`, o + 20, hl - 20);
  }
  if (off) { s.info = `Continues a split ${IPPROTO[proto] ?? ''} packet, from byte ${off}`; return; }
  transport(x, proto, o + hl);
}

function ipv6(x, o) {
  const { b, s } = x;
  b.readUInt8(o + 39);
  const plen = b.readUInt16BE(o + 4);
  let next = b[o + 6], p = o + 40;
  s.src = ip6(b, o + 8); s.dst = ip6(b, o + 24); s.proto = 'IPv6'; s.ttl = b[o + 7];
  if (plen) x.end = Math.min(x.end, p + plen);
  const f = layer(x, 'IPv6', o, p, `${s.src} to ${s.dst}`);
  if (f) {
    f('Flow label', hex(b.readUInt32BE(o) & 0xfffff, 5), o, 4);
    f('Payload length', `${plen} bytes`, o + 4, 2);
    f('Carries', IPPROTO[next] ?? next, o + 6, 1);
    f('Hops left', b[o + 7], o + 7, 1);
    f('From', s.src, o + 8, 16); f('To', s.dst, o + 24, 16);
  }
  while (next === 0 || next === 43 || next === 44 || next === 60) {
    const len = next === 44 ? 8 : (b.readUInt8(p + 1) + 1) * 8;
    layer(x, { 0: 'Hop-by-hop options', 43: 'Routing', 44: 'Fragment', 60: 'Destination options' }[next], p, p + len, `${len} bytes`);
    const cont = next === 44 && b.readUInt16BE(p + 2) & 0xfff8;
    next = b[p]; p += len;
    if (cont) { s.info = 'Continues a split packet'; return; }
  }
  transport(x, next, p);
}

function transport(x, proto, o) {
  const { s } = x;
  if (proto === 6) return tcp(x, o);
  if (proto === 17) return udp(x, o);
  if (proto === 1 || proto === 58) return icmp(x, o, proto === 58);
  if (proto === 2) {
    const t = x.b.readUInt8(o);
    s.proto = 'IGMP'; s.info = { 0x11: 'Which groups are you listening to?', 0x16: 'Joining a multicast group', 0x17: 'Leaving a multicast group', 0x22: 'Listening to multicast groups' }[t] ?? `Type ${hex(t, 2)}`;
    layer(x, 'IGMP', o, x.end, s.info)?.('Type', hex(t, 2), o, 1);
    return;
  }
  s.info = `${IPPROTO[proto] ?? 'Protocol ' + proto}, ${plural(Math.max(0, x.end - o), 'byte')}`;
  if (IPPROTO[proto]) s.proto = IPPROTO[proto];
  layer(x, IPPROTO[proto] ?? `Protocol ${proto}`, o, x.end, s.info);
}

function icmp(x, o, six) {
  const { b, s } = x;
  const type = b.readUInt8(o), code = b.readUInt8(o + 1);
  s.proto = six ? 'ICMPv6' : 'ICMP';
  s.icmp = { type, code };
  s.info = (six ? ICMP6 : ICMP4)[type] ?? `Type ${type}`;
  if (!six && type === 3) s.info += ` (${UNREACH[code] ?? 'code ' + code})`;
  const echo = six ? type === 128 || type === 129 : type === 0 || type === 8;
  if (echo) { s.icmp.id = b.readUInt16BE(o + 4); s.icmp.seq = b.readUInt16BE(o + 6); s.info += ` #${s.icmp.seq}`; }
  let target;
  if (six && (type === 135 || type === 136) && x.end - o >= 24) {
    target = ip6(b, o + 8);
    s.info = type === 135 ? `Who has ${target}?` : `${target} is here`;
  }
  const f = layer(x, s.proto, o, x.end, s.info);
  if (!f) return;
  f('Type', `${type}, ${(six ? ICMP6 : ICMP4)[type] ?? 'unknown'}`, o, 1);
  f('Code', code, o + 1, 1);
  f('Checksum', hex(b.readUInt16BE(o + 2)), o + 2, 2);
  if (echo) { f('Ping session', s.icmp.id, o + 4, 2); f('Ping number', s.icmp.seq, o + 6, 2); }
  if (target) f('Target', target, o + 8, 16);
}

const FLAG_NAMES = [[2, 'SYN'], [16, 'ACK'], [1, 'FIN'], [4, 'RST'], [8, 'PSH'], [32, 'URG'], [64, 'ECE'], [128, 'CWR']];

function tcp(x, o) {
  const { b, s } = x;
  const flags = b.readUInt8(o + 13), hl = (b[o + 12] >> 4) * 4, p = o + hl;
  s.sport = b.readUInt16BE(o); s.dport = b.readUInt16BE(o + 2); s.proto = 'TCP';
  const len = Math.max(0, x.end - p);
  const t = s.tcp = { flags, seq: b.readUInt32BE(o + 4), ack: b.readUInt32BE(o + 8), win: b.readUInt16BE(o + 14), len, at: p, end: x.end };
  const names = FLAG_NAMES.filter(([m]) => flags & m).map(([, n]) => n);
  s.info = flags & 4 ? 'Connection reset' : (flags & 18) === 18 ? 'Connection accepted' : flags & 2 ? 'Asking to connect'
    : len ? plural(len, 'byte') + ' of data' : flags & 1 ? 'Closing the connection' : 'Received, thanks';
  const f = layer(x, 'TCP', o, p, `Port ${s.sport} to ${s.dport}, ${names.join(' ') || 'no flags'}`);
  if (f) {
    f('From port', s.sport, o, 2, PORTS[s.sport]); f('To port', s.dport, o + 2, 2, PORTS[s.dport]);
    f('Sequence number', t.seq, o + 4, 4); f('Acknowledges up to', t.ack, o + 8, 4);
    f('Flags', names.join(', ') || 'None', o + 13, 1);
    f('Window', t.win, o + 14, 2, 'How much the sender can still receive, before scaling');
    f('Checksum', hex(b.readUInt16BE(o + 16)), o + 16, 2);
    for (let q = o + 20; q < p;) {
      const k = b[q];
      if (k === 0) break;
      if (k === 1) { q++; continue; }
      const l = b.readUInt8(q + 1);
      if (l < 2 || q + l > p) break;
      if (k === 2 && l === 4) f('Largest segment', `${b.readUInt16BE(q + 2)} bytes`, q, l);
      else if (k === 3 && l === 3) f('Window scale', `x${2 ** b[q + 2]}`, q, l);
      else if (k === 4) f('Selective acknowledgment', 'Allowed', q, l);
      else if (k === 5) f('Selective acknowledgment', `${(l - 2) / 8} received blocks`, q, l);
      else if (k === 8 && l === 10) f('Timestamps', `${b.readUInt32BE(q + 2)}, echo ${b.readUInt32BE(q + 6)}`, q, l);
      else f(`Option ${k}`, `${l} bytes`, q, l);
      q += l;
    }
  }
  if (len) tcpPayload(x, p);
}

function tcpPayload(x, p) {
  const { b, s, end } = x;
  const len = end - p, port = (n) => s.sport === n || s.dport === n;
  if (len >= 5 && b[p] >= 20 && b[p] <= 23 && b[p + 1] === 3 && b[p + 2] <= 4) return tls(x, p);
  const head = b.toString('latin1', p, Math.min(end, p + 256));
  if (HTTP_START.test(head)) return http(x, p);
  if (head.startsWith('SSH-')) {
    s.proto = 'SSH'; s.info = 'Introduces itself as ' + printable(head.split(/\r?\n/)[0]).slice(0, 80);
    layer(x, 'SSH', p, end, s.info)?.('Version', printable(head.split(/\r?\n/)[0]), p, head.split(/\r?\n/)[0].length);
    return;
  }
  if (port(53) && len > 14) {
    const d = parseDNS(b, p + 2, end);
    if (d.questions.length) return dns(x, p + 2, 'DNS');
  }
  if (port(22)) { s.proto = 'SSH'; s.info = `Encrypted session, ${plural(len, 'byte')}`; }
  else if (port(443) || port(8443) || port(853) || port(993) || port(5223)) { s.proto = 'TLS'; s.info = `Encrypted data, continued, ${plural(len, 'byte')}`; }
  else if (port(21)) { s.proto = 'FTP'; s.info = /^PASS /i.test(head) ? 'PASS (hidden)' : printable(head.split(/\r?\n/)[0]).slice(0, 100); s.secret = /^PASS /i.test(head) && 'FTP'; }
  else if (port(23)) { s.proto = 'Telnet'; s.info = `Unencrypted remote session, ${plural(len, 'byte')}`; s.secret = 'Telnet'; }
  layer(x, s.proto === 'TCP' ? 'Data' : s.proto, p, end, plural(len, 'byte'));
}

const RECORD = { 20: 'Switch to encryption', 21: 'Alert', 22: 'Handshake', 23: 'Encrypted data' };

function tls(x, p) {
  const { b, s, end } = x;
  s.proto = 'TLS';
  let first = '';
  for (let o = p, i = 0; o + 5 <= end && i < 40; i++) {
    const type = b[o], len = b.readUInt16BE(o + 3), d = o + 5, stop = Math.min(end, d + len);
    if (!RECORD[type] || b[o + 1] !== 3) break;
    let text = type === 23 ? `Encrypted data, ${plural(len, 'byte')}` : RECORD[type];
    const h = type === 22 ? parseHello(b, d, stop) : null;
    if (h) {
      s.hello = h;
      text = h.client ? `Hello${h.sni ? `, I want ${h.sni}` : ''}` : `Hello back, using ${TLS_VERSIONS[h.version] ?? hex(h.version)}`;
    } else if (type === 22) text = 'Handshake, encrypted';
    first ||= text;
    const f = layer(x, 'TLS', o, stop, text);
    if (f) {
      f('Record', RECORD[type], o, 1);
      f('Length', `${len} bytes`, o + 3, 2, d + len > end ? 'Continues in the next packet' : '');
      if (h) {
        f(h.client ? 'Newest version offered' : 'Version chosen', TLS_VERSIONS[h.version] ?? hex(h.version), d + 4, 2);
        if (h.sni) f('Site name', h.sni, ...find(b, h.sni, d, stop), 'Sent before encryption starts, so anyone on the path can read it');
        if (h.alpn) f('App protocols', h.alpn.join(', '), ...find(b, h.alpn[0] ?? '', d, stop));
        if (h.cipher) f('Cipher', h.cipher, d + 39 + b[d + 38], 2);
      }
    }
    o = d + len;
  }
  s.info = first || `Encrypted data, continued, ${plural(end - p, 'byte')}`;
}

function find(b, text, from, to) {
  const i = b.subarray(from, to).indexOf(text, 0, 'latin1');
  return i < 0 ? [from, 0] : [from + i, text.length];
}

function http(x, p) {
  const { b, s, end } = x;
  s.proto = 'HTTP';
  const stop = Math.min(end, p + 16384);
  let headEnd = b.indexOf('\r\n\r\n', p, 'latin1');
  if (headEnd < 0 || headEnd > stop) headEnd = stop;
  const lines = b.toString('latin1', p, headEnd).split('\r\n');
  const h = {};
  for (const l of lines.slice(1)) { const i = l.indexOf(':'); if (i > 0) h[l.slice(0, i).toLowerCase()] = l.slice(i + 1).trim(); }
  const [a, c, ...r] = lines[0].split(' ');
  s.http = a.startsWith('HTTP') ? { status: +c, type: h['content-type'] } : { method: a, path: c, host: h.host, agent: h['user-agent'], basic: /^basic /i.test(h.authorization ?? '') };
  s.info = printable(s.http.method ? `${a} ${h.host && !c.startsWith('http') ? h.host : ''}${c}` : `${c} ${r.join(' ')}${h['content-type'] ? `, ${h['content-type'].split(';')[0]}` : ''}`).slice(0, 300);
  const f = layer(x, 'HTTP', p, headEnd, s.info);
  if (!f) return;
  let at = p;
  lines.forEach((l, i) => {
    const k = l.indexOf(':');
    if (i === 0) f(s.http.method ? 'Request' : 'Response', printable(l), at, l.length);
    else if (k > 0) f(l.slice(0, k), printable(l.slice(k + 1).trim()), at, l.length);
    at += l.length + 2;
  });
  if (headEnd + 4 < end) layer(x, 'Body', headEnd + 4, end, plural(end - headEnd - 4, 'byte'));
}

function udp(x, o) {
  const { b, s } = x;
  s.sport = b.readUInt16BE(o); s.dport = b.readUInt16BE(o + 2); s.proto = 'UDP';
  const ulen = b.readUInt16BE(o + 4), p = o + 8;
  b.readUInt16BE(o + 6);
  if (ulen >= 8) x.end = Math.min(x.end, o + ulen);
  const { end } = x, len = Math.max(0, end - p);
  s.udp = { len, at: p, end };
  s.info = plural(len, 'byte') + ' of data';
  const f = layer(x, 'UDP', o, p, `Port ${s.sport} to ${s.dport}`);
  if (f) {
    f('From port', s.sport, o, 2, PORTS[s.sport]); f('To port', s.dport, o + 2, 2, PORTS[s.dport]);
    f('Length', `${ulen} bytes`, o + 4, 2); f('Checksum', hex(b.readUInt16BE(o + 6)), o + 6, 2);
  }
  if (!len) return;
  const port = (n) => s.sport === n || s.dport === n;
  if (port(5353)) return dns(x, p, 'mDNS');
  if (port(53)) return dns(x, p, 'DNS');
  if (port(5355)) return dns(x, p, 'LLMNR');
  if (port(67) || port(68)) return dhcp(x, p);
  if (port(546) || port(547)) { s.proto = 'DHCPv6'; s.info = { 1: 'Looking for an IPv6 address', 2: 'Offering an IPv6 address', 3: 'Requesting an IPv6 address', 7: 'Reply', 11: 'Asking for settings' }[b[p]] ?? `Message ${b[p]}`; layer(x, 'DHCPv6', p, end, s.info); return; }
  if (port(1900)) return ssdp(x, p);
  if (port(137)) return nbns(x, p);
  if (port(123) && len >= 48) {
    const mode = b[p] & 7;
    s.proto = 'NTP'; s.info = mode === 3 ? 'What time is it?' : mode === 4 ? 'Here is the time' : 'Clock sync';
    layer(x, 'NTP', p, end, s.info)?.('Clock distance (stratum)', b[p + 1], p + 1, 1);
    return;
  }
  if (len >= 20 && b.readUInt32BE(p + 4) === 0x2112a442 && b[p] < 2) {
    s.proto = 'STUN'; s.info = { 0x0001: 'What is my public address?', 0x0101: 'Here is your public address' }[b.readUInt16BE(p)] ?? 'Call setup';
    layer(x, 'STUN', p, end, s.info);
    return;
  }
  const q = b[p] & 0x80 ? parseQuic(b, p, end, s.dport === 443 || s.dport === 8443) : null;
  if (q) {
    s.proto = 'QUIC'; s.quic = q; s.info = q.kind;
    const chunk = q.crypto?.find((c) => c.off === 0);
    if (chunk) { const h = parseHello(chunk.data); if (h) { s.hello = h; s.info = `Hello${h.sni ? `, I want ${h.sni}` : ''}`; } }
    const g = layer(x, 'QUIC', p, end, s.info);
    if (g) {
      g('Kind', q.kind, p, 1); g('Version', q.version === 1 ? '1' : hex(q.version, 8), p + 1, 4);
      g('Connection ID', q.dcid.toString('hex') || 'None', p + 6, q.dcid.length);
      if (s.hello?.sni) g('Site name', s.hello.sni, p, end - p, 'Unwrapped with the public key every QUIC client uses for its first message');
    }
    return;
  }
  if (port(443)) { s.proto = 'QUIC'; s.info = `Encrypted data, ${plural(len, 'byte')}`; layer(x, 'QUIC', p, end, s.info); return; }
  layer(x, 'Data', p, end, plural(len, 'byte'));
}

function dns(x, p, proto) {
  const { b, s, end } = x;
  const d = parseDNS(b, p, end);
  s.proto = proto; s.dns = d;
  const q = d.questions[0];
  if (!d.response) s.info = q ? `Where is ${q.name}?${q.type === 'A' ? '' : ` (${q.type})`}` : 'Empty question';
  else if (d.rcode) s.info = `${q?.name ?? 'Answer'}: ${RCODES[d.rcode] ?? 'error ' + d.rcode}`;
  else {
    const a = d.answers.filter((r) => r.section === 'answer');
    const useful = a.find((r) => r.type === 'A' || r.type === 'AAAA') ?? a.find((r) => r.type !== 'CNAME') ?? a[0];
    s.info = useful ? `${q?.name ?? useful.name} is ${useful.data}${a.length > 1 ? `, and ${a.length - 1} more` : ''}` : `${q?.name ?? 'Answer'}: no records`;
    if (proto === 'mDNS' && useful) s.info = `${useful.name}: ${useful.data}`;
  }
  s.info = printable(s.info).slice(0, 300);
  const f = layer(x, proto, p, end, s.info);
  if (!f) return;
  f('Transaction', hex(d.id), p, 2);
  f('Kind', d.response ? 'Answer' : 'Question', p + 2, 2, d.response ? RCODES[d.rcode] : '');
  for (const r of d.questions) f('Asks for', printable(`${r.name} (${r.type})`), r.start, r.end - r.start);
  for (const r of d.answers) f(r.section === 'answer' ? 'Answer' : r.section === 'authority' ? 'Authority' : 'Extra', printable(`${r.name} ${r.type} ${r.data}`), r.start, r.end - r.start, `Valid for ${r.ttl} s`);
}

function dhcp(x, p) {
  const { b, s, end } = x;
  s.proto = 'DHCP';
  b.readUInt8(p + 239);
  const d = s.dhcp = { mac: macStr(b, p + 28), ip: ip4(b, p + 16) };
  const f = layer(x, 'DHCP', p, end, '');
  f?.('Device', d.mac, p + 28, 6);
  if (d.ip !== '0.0.0.0') f?.('Assigned address', d.ip, p + 16, 4);
  for (let o = p + 240; o + 1 < end && b[o] !== 255;) {
    if (b[o] === 0) { o++; continue; }
    const k = b[o], l = b[o + 1], v = o + 2;
    if (v + l > end) break;
    const text = printable(b.toString('utf8', v, v + l));
    if (k === 53) { d.kind = DHCP[b[v]]; f?.('Message', d.kind ?? b[v], o, l + 2); }
    else if (k === 12) { d.hostname = text; f?.('Device name', text, o, l + 2); }
    else if (k === 60) { d.vendor = text; f?.('Device kind', text, o, l + 2); }
    else if (k === 50 && l === 4) { d.wants = ip4(b, v); f?.('Requested address', d.wants, o, 6); }
    else if (k === 1 && l === 4) f?.('Subnet mask', ip4(b, v), o, 6);
    else if (k === 3 && l >= 4) f?.('Router', ip4(b, v), o, l + 2);
    else if (k === 6 && l >= 4) f?.('DNS servers', Array.from({ length: l >> 2 }, (_, i) => ip4(b, v + i * 4)).join(', '), o, l + 2);
    else if (k === 51 && l === 4) f?.('Lease', `${b.readUInt32BE(v)} seconds`, o, 6);
    else f?.(`Option ${k}`, `${l} bytes`, o, l + 2);
    o = v + l;
  }
  const who = d.hostname ?? d.mac;
  s.info = { Discover: `${who} is looking for an address`, Request: `${who} asks for ${d.wants ?? 'an address'}`, Offer: `Offers ${d.ip} to ${d.mac}`, Acknowledge: `${d.mac} may use ${d.ip}`, Release: `${who} is leaving` }[d.kind] ?? d.kind ?? 'Address assignment';
  if (f) x.layers.at(-1).summary = s.info;
}

function ssdp(x, p) {
  const { b, s, end } = x;
  const text = b.toString('latin1', p, end), h = {};
  const lines = text.split('\r\n');
  for (const l of lines.slice(1)) { const i = l.indexOf(':'); if (i > 0) h[l.slice(0, i).toLowerCase()] = printable(l.slice(i + 1).trim()); }
  s.proto = 'SSDP'; s.ssdp = h;
  s.info = (text.startsWith('M-SEARCH') ? `Looking for ${h.st ?? 'devices'}` : `Here I am: ${h.server ?? h.nt ?? h.st ?? 'device'}`).slice(0, 200);
  const f = layer(x, 'SSDP', p, end, s.info);
  let at = p;
  for (const l of lines) { const i = l.indexOf(':'); if (l) f?.(i > 0 ? l.slice(0, i) : 'Message', printable(i > 0 ? l.slice(i + 1).trim() : l), at, l.length); at += l.length + 2; }
}

function nbns(x, p) {
  const { b, s, end } = x;
  s.proto = 'NBNS';
  let name = '';
  if (end - p >= 45 && b[p + 12] === 32) for (let i = 0; i < 15; i++) name += String.fromCharCode(((b[p + 13 + i * 2] - 65) << 4) | (b[p + 14 + i * 2] - 65));
  name = printable(name.replace(/[\0 ]+$/, ''));
  s.info = b.readUInt8(p + 2) & 0x80 ? `Windows name answer: ${name}` : `Is there a Windows device named ${name}?`;
  layer(x, 'NBNS', p, end, s.info)?.('Name', name, p + 12, Math.min(33, end - p - 12));
}

export const PORTS = { 20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'Mail (SMTP)', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 123: 'Time (NTP)', 137: 'Windows names', 139: 'Windows sharing', 143: 'Mail (IMAP)', 443: 'HTTPS', 445: 'Windows sharing (SMB)', 548: 'Apple file sharing', 554: 'Video stream (RTSP)', 587: 'Mail (SMTP)', 631: 'Printing (IPP)', 853: 'Encrypted DNS', 993: 'Mail (IMAPS)', 1883: 'Smart home (MQTT)', 1900: 'Device discovery (SSDP)', 3306: 'MySQL', 3389: 'Windows remote desktop', 5000: 'AirPlay or web app', 5223: 'Apple push', 5353: 'Local names (mDNS)', 5432: 'PostgreSQL', 5900: 'Screen sharing (VNC)', 6379: 'Redis', 7000: 'AirPlay', 8008: 'Google Cast', 8009: 'Google Cast', 8080: 'Web (alternate)', 8443: 'HTTPS (alternate)', 9100: 'Printing (raw)', 32400: 'Plex', 62078: 'iPhone or iPad sync' };
