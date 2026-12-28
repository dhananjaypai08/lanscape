// The packet filter. Accepts plain words, short forms like  host:github size>500
// and the Wireshark spellings people already know, like  ip.addr == 10.0.0.1
const PROTOS = new Set(['arp', 'dhcp', 'dhcpv6', 'dns', 'eapol', 'ethernet', 'ftp', 'http', 'icmp', 'icmpv6', 'igmp', 'ipv4', 'ipv6', 'lldp', 'llmnr', 'mdns', 'nbns', 'ntp', 'quic', 'ssdp', 'ssh', 'stun', 'tcp', 'telnet', 'tls', 'udp']);
const GROUPS = { web: ['http', 'tls', 'quic'], https: ['tls', 'quic'], names: ['dns', 'mdns', 'llmnr', 'nbns'], ping: ['icmp', 'icmpv6'] };
const ALIAS = { protocol: 'proto', 'ip.addr': 'ip', addr: 'ip', address: 'ip', 'ipv6.addr': 'ip', src: 'from', 'ip.src': 'from', dst: 'to', 'ip.dst': 'to', 'tcp.port': 'port', 'udp.port': 'port', srcport: 'sport', 'tcp.srcport': 'sport', dstport: 'dport', 'tcp.dstport': 'dport', site: 'host', name: 'host', 'dns.qry.name': 'host', len: 'size', length: 'size', 'frame.len': 'size', text: 'info', 'eth.addr': 'mac', connection: 'conn', 'tcp.stream': 'conn', process: 'app' };
export const FIELDS = [
  ['host:', 'Site or device name', 'host:github'], ['app:', 'App on this Mac', 'app:chrome'], ['proto:', 'Kind of traffic', 'proto:dns'], ['ip:', 'Address, either end', 'ip:192.168.1.1'],
  ['from:', 'Sender', 'from:192.168.1.1'], ['to:', 'Receiver', 'to:8.8.8.8'], ['port:', 'Port, either end', 'port:443'], ['size>', 'Bytes', 'size>1000'], ['info:', 'Words in the description', 'info:reset'], ['is:', 'incoming, outgoing, local or problem', 'is:problem'],
];
const NUMERIC = new Set(['size', 'port', 'sport', 'dport', 'conn']);
const KNOWN = new Set(['proto', 'ip', 'from', 'to', 'port', 'sport', 'dport', 'host', 'app', 'mac', 'size', 'info', 'conn', 'is']);
const TOKEN = /\s*(\(|\)|&&|\|\||!(?!=)|-(?=[a-z(])|[a-z][\w.]*\s*(?:==|!=|>=|<=|>|<|:)\s*(?:"[^"]*"|[^\s()"]+)|[a-z][\w.]*\s+contains\s+(?:"[^"]*"|[^\s()"]+)|"[^"]*"|[^\s()"]+)/iy;
export const isProblem = (r) => r[8] === 'Connection reset' || (r[6].startsWith('ICMP') && /unreachable|exceeded|Bad/.test(r[8])) || /: (No such name|Server failed|Refused)$/.test(r[8]) || r[8] === 'Packet cut short';

const num4 = (ip) => ip.split('.').reduce((a, x) => a * 256 + +x, 0);
function address(v) {
  const c = v.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/);
  if (c && +c[2] <= 32) { const size = 2 ** (32 - c[2]), base = Math.floor(num4(c[1]) / size); return (ip) => ip.includes('.') && Math.floor(num4(ip) / size) === base; }
  if (/[.:*]$/.test(v) && !/::$/.test(v)) { const p = v.replace(/\*$/, ''); return (ip) => ip.startsWith(p); }
  return (ip) => ip === v;
}

function term(text) {
  const m = text.match(/^([a-z][\w.]*)\s*(==|!=|>=|<=|>|<|:|\scontains\s)\s*(.+)$/is);
  const clean = (s) => s.replace(/^"|"$/g, '').toLowerCase();
  if (!m || (m[2] === ':' && /^[0-9a-f]{1,4}$/i.test(m[1]) && !KNOWN.has(m[1].toLowerCase()))) {
    const w = clean(text);
    if (!text.startsWith('"')) {
      if (GROUPS[w]) return (r) => GROUPS[w].includes(r[6].toLowerCase());
      if (PROTOS.has(w)) return (r) => r[6].toLowerCase() === w;
      if (/^[\d.]+$|^[0-9a-f:]*::?[0-9a-f:]*$/i.test(w) && /[.:]/.test(w)) { const a = address(w); return (r) => a(r[2]) || a(r[3]); }
    }
    return (r, c) => r[8].toLowerCase().includes(w) || r[2].includes(w) || r[3].includes(w) || c.host(r).toLowerCase().includes(w) || c.app(r).toLowerCase().includes(w);
  }
  const typed = m[1].toLowerCase(), f = ALIAS[typed] ?? typed, op = m[2].trim().toLowerCase(), v = clean(m[3]);
  if (!KNOWN.has(f)) throw new Error(`There is no field called “${m[1]}”. Try host, app, proto, ip, port or size.`);
  if (NUMERIC.has(f)) {
    const n = Number(v);
    if (!Number.isFinite(n)) throw new Error(`${m[1]} needs a number, not “${m[3]}”.`);
    const cmp = { ':': (a) => a === n, '==': (a) => a === n, '!=': (a) => a !== n, '>': (a) => a > n, '<': (a) => a < n, '>=': (a) => a >= n, '<=': (a) => a <= n }[op];
    if (!cmp) throw new Error(`“${op}” does not work with ${m[1]}.`);
    if (f === 'port') return op === '!=' ? (r) => r[4] !== n && r[5] !== n : (r) => (r[4] !== 0 && cmp(r[4])) || (r[5] !== 0 && cmp(r[5]));
    const i = { size: 7, sport: 4, dport: 5, conn: 9 }[f];
    return (r) => cmp(r[i]);
  }
  if (/[<>]/.test(op)) throw new Error(`“${op}” works only with size and ports.`);
  let t;
  if (f === 'proto') { const g = GROUPS[v] ?? [v]; if (!GROUPS[v] && !PROTOS.has(v)) throw new Error(`“${m[3]}” is not a kind of traffic this app knows.`); t = (r) => g.includes(r[6].toLowerCase()); }
  else if (f === 'ip') { const a = address(v); t = (r) => a(r[2]) || a(r[3]); }
  else if (f === 'from') { const a = address(v); t = (r) => a(r[2]); }
  else if (f === 'to') { const a = address(v); t = (r) => a(r[3]); }
  else if (f === 'mac') t = (r) => r[10] === v || r[11] === v;
  else if (f === 'host') t = (r, c) => c.host(r).toLowerCase().includes(v);
  else if (f === 'app') t = (r, c) => c.app(r).toLowerCase().includes(v);
  else if (f === 'info') t = (r) => r[8].toLowerCase().includes(v);
  else {
    t = { incoming: (r, c) => c.local.has(r[3]), outgoing: (r, c) => c.local.has(r[2]), local: (r, c) => c.isLan(r[2]) && c.isLan(r[3]), problem: isProblem }[v];
    if (!t) throw new Error('is: takes incoming, outgoing, local or problem.');
  }
  return op === '!=' ? (r, c) => !t(r, c) : t;
}

/** Returns a test (row, context) => boolean, or null for an empty filter. Throws with a readable message. */
export function compile(text) {
  const toks = [];
  TOKEN.lastIndex = 0;
  const src = text.trim();
  while (TOKEN.lastIndex < src.length) { const m = TOKEN.exec(src); if (!m) throw new Error('Close the quotation mark to finish this filter.'); toks.push(m[1]); }
  if (!toks.length) return null;
  let i = 0;
  const is = (...w) => toks[i] !== undefined && w.includes(toks[i].toLowerCase());
  const or = () => { let a = and(); while (is('or', '||')) { i++; const l = a, r = and(); a = (x, c) => l(x, c) || r(x, c); } return a; };
  const and = () => { let a = not(); while (i < toks.length && !is('or', '||', ')')) { if (is('and', '&&')) i++; const l = a, r = not(); a = (x, c) => l(x, c) && r(x, c); } return a; };
  const not = () => { if (is('not', '!', '-')) { i++; const t = not(); return (x, c) => !t(x, c); } return one(); };
  const one = () => {
    if (i >= toks.length) throw new Error('This filter stops halfway. Add what comes next.');
    if (is('(')) { i++; const t = or(); if (!is(')')) throw new Error('Close the bracket to finish this filter.'); i++; return t; }
    if (is(')', 'and', 'or', '&&', '||')) throw new Error(`Something is missing before “${toks[i]}”.`);
    return term(toks[i++]);
  };
  const t = or();
  if (i < toks.length) throw new Error(`“${toks[i]}” does not fit here.`);
  return t;
}
