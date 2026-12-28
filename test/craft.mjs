// Builds packets by hand, so tests know exactly what is inside them.
import crypto from 'node:crypto';
import { quicClientKeys } from '../lib/tls.mjs';

const u16 = (n) => Buffer.from([(n >> 8) & 255, n & 255]);
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const ip = (s) => Buffer.from(s.split('.').map(Number));
const mac = (s) => Buffer.from(s.replace(/:/g, ''), 'hex');
const cat = (...x) => Buffer.concat(x.flat().map((y) => (typeof y === 'string' ? Buffer.from(y, 'latin1') : y)));

export const eth = (from, to, type, body) => cat(mac(to), mac(from), u16(type), body);
export const ipv4 = (from, to, proto, body, { ttl = 64 } = {}) => cat(Buffer.from([0x45, 0]), u16(20 + body.length), u16(1), u16(0x4000), Buffer.from([ttl, proto]), u16(0), ip(from), ip(to), body);
export const udp = (sp, dp, body) => cat(u16(sp), u16(dp), u16(8 + body.length), u16(0), body);
export const tcp = (sp, dp, { seq = 1, ack = 0, flags = 0x18 } = {}, body = Buffer.alloc(0)) => cat(u16(sp), u16(dp), u32(seq), u32(ack), Buffer.from([0x50, flags]), u16(65535), u16(0), u16(0), body);
export const arp = (op, smac, sip, tmac, tip) => cat(u16(1), u16(0x0800), Buffer.from([6, 4]), u16(op), mac(smac), ip(sip), mac(tmac), ip(tip));
export const name = (n) => cat(n.split('.').map((l) => cat(Buffer.from([l.length]), l)), Buffer.from([0]));
export const dnsAsk = (id, n, type = 1) => cat(u16(id), u16(0x0100), u16(1), u16(0), u16(0), u16(0), name(n), u16(type), u16(1));
export const dnsAnswer = (id, n, records, rcode = 0) => cat(u16(id), u16(0x8180 | rcode), u16(1), u16(records.length), u16(0), u16(0), name(n), u16(1), u16(1), records.map((r) => (r.cname ? cat(u16(0xc00c), u16(5), u16(1), u32(60), u16(name(r.cname).length), name(r.cname)) : cat(u16(0xc00c), u16(1), u16(1), u32(60), u16(4), ip(r.a)))));

const ext = (t, body) => cat(u16(t), u16(body.length), body);
export function clientHello(sni, { pad = 0 } = {}) {
  const host = cat(u16(sni.length + 3), Buffer.from([0]), u16(sni.length), sni);
  // Padding goes first, so the name lands late, as with today's large key shares.
  const exts = cat(pad ? ext(21, Buffer.alloc(pad)) : Buffer.alloc(0), ext(0, host), ext(16, cat(u16(3), Buffer.from([2]), 'h2')), ext(43, Buffer.from([4, 3, 4, 3, 3])));
  const body = cat(u16(0x0303), Buffer.alloc(32, 7), Buffer.from([0]), u16(4), u16(0x1301), u16(0x1302), Buffer.from([1, 0]), u16(exts.length), exts);
  return cat(Buffer.from([1, 0]), u16(body.length), body);
}
export function serverHello(version = 0x0304) {
  const exts = version === 0x0304 ? ext(43, u16(0x0304)) : Buffer.alloc(0);
  const body = cat(u16(Math.min(version, 0x0303)), Buffer.alloc(32, 9), Buffer.from([0]), u16(version === 0x0304 ? 0x1301 : 0x002f), Buffer.from([0]), u16(exts.length), exts);
  return cat(Buffer.from([2, 0]), u16(body.length), body);
}
export const record = (type, body) => cat(Buffer.from([type, 3, 3]), u16(body.length), body);

/** Encrypts a client's first QUIC packet the way a browser does. */
export function quicInitial(dcid, pieces, pn = 0) {
  const v = (n) => u16(0x4000 | n), frames = cat(pieces.map(({ off, data }) => cat(Buffer.from([6]), v(off), v(data.length), data)));
  const plain = cat(frames, Buffer.alloc(Math.max(0, 1150 - frames.length)));
  const head = cat(Buffer.from([0xc1]), u32(1), Buffer.from([dcid.length]), dcid, Buffer.from([0, 0]), v(2 + plain.length + 16), u16(pn));
  const k = quicClientKeys(dcid), nonce = Buffer.from(k.iv);
  nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ pn) >>> 0, 8);
  const c = crypto.createCipheriv('aes-128-gcm', k.key, nonce);
  c.setAAD(head);
  const out = cat(head, c.update(plain), c.final(), c.getAuthTag()), at = head.length - 2;
  const mask = crypto.createCipheriv('aes-128-ecb', k.hp, null).update(out.subarray(at + 4, at + 20));
  out[0] ^= mask[0] & 0x0f; out[at] ^= mask[1]; out[at + 1] ^= mask[2];
  return out;
}

const ME = '192.168.1.20', MY = '02:00:00:00:00:20', GW = '192.168.1.1', GM = '00:11:22:33:44:55';
/** A made-up minute at home: browsing, a printer, a phone joining, one plain web page. */
export function sample() {
  const out = [];
  let t = 1_760_000_000.123456;
  const add = (data, gap = 0.004) => { t += gap; out.push({ ts: t, orig: data.length, link: 1, data }); };
  const mine = (to, proto, body) => add(eth(MY, GM, 0x0800, ipv4(ME, to, proto, body)));
  const theirs = (from, proto, body, gap = 0.012) => add(eth(GM, MY, 0x0800, ipv4(from, ME, proto, body, { ttl: 57 })), gap);
  const lookup = (n, a) => { const id = (n.length * 991) & 0xffff; mine(GW, 17, udp(50000 + n.length, 53, dnsAsk(id, n))); theirs(GW, 17, udp(53, 50000 + n.length, dnsAnswer(id, n, a ? [{ cname: 'edge.' + n }, { a }] : [], a ? 0 : 3))); };
  const open = (port, to, dp) => { mine(to, 6, tcp(port, dp, { seq: 100, flags: 2 })); theirs(to, 6, tcp(dp, port, { seq: 900, ack: 101, flags: 0x12 }), 0.021); mine(to, 6, tcp(port, dp, { seq: 101, ack: 901, flags: 0x10 })); };
  add(eth(GM, 'ff:ff:ff:ff:ff:ff', 0x0806, arp(1, GM, GW, '00:00:00:00:00:00', ME)));
  add(eth(MY, GM, 0x0806, arp(2, MY, ME, GM, GW)));
  for (const [i, [n, a, size]] of [['www.example.com', '93.184.216.34', 24], ['static.example.net', '198.51.100.7', 60], ['mail.example.org', '203.0.113.9', 8]].entries()) {
    lookup(n, a); open(51000 + i, a, 443);
    const hello = record(22, clientHello(n)); mine(a, 6, tcp(51000 + i, 443, { seq: 101, ack: 901 }, hello));
    theirs(a, 6, tcp(443, 51000 + i, { seq: 901, ack: 101 + hello.length }, record(22, serverHello())));
    let seq = 901 + record(22, serverHello()).length;
    for (let k = 0; k < size; k++) { const d = record(23, crypto.createHash('sha512').update(n + k).digest()); const big = record(23, Buffer.alloc(1200, d)); theirs(a, 6, tcp(443, 51000 + i, { seq, ack: 101 + hello.length }, big), 0.002); if (k === 5) theirs(a, 6, tcp(443, 51000 + i, { seq, ack: 101 + hello.length }, big)); seq += big.length; if (k % 4 === 3) mine(a, 6, tcp(51000 + i, 443, { seq: 101 + hello.length, ack: seq, flags: 0x10 })); }
    mine(a, 6, tcp(51000 + i, 443, { seq: 101 + hello.length, ack: seq, flags: 0x11 }));
  }
  const h = clientHello('video.example.com', { pad: 1500 }), dcid = Buffer.from('8394c8f03e515708', 'hex');
  mine('203.0.113.80', 17, udp(55555, 443, quicInitial(dcid, [{ off: 0, data: h.subarray(0, 1100) }])));
  mine('203.0.113.80', 17, udp(55555, 443, quicInitial(dcid, [{ off: 1100, data: h.subarray(1100) }], 1)));
  for (let k = 0; k < 30; k++) theirs('203.0.113.80', 17, udp(443, 55555, Buffer.alloc(1200, 0x41 + (k % 20))), 0.002);
  lookup('plain.example.com', '198.51.100.99'); open(52000, '198.51.100.99', 80);
  mine('198.51.100.99', 6, tcp(52000, 80, { seq: 101, ack: 901 }, cat('GET /news HTTP/1.1\r\nHost: plain.example.com\r\nUser-Agent: Sample/1.0\r\nAccept: text/html\r\n\r\n')));
  theirs('198.51.100.99', 6, tcp(80, 52000, { seq: 901, ack: 200 }, cat('HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 58\r\n\r\n<h1>Anyone on this network can read this sentence too</h1>')));
  theirs('198.51.100.99', 6, tcp(80, 52000, { seq: 1100, flags: 4 }));
  lookup('missing.example.com', null);
  const phone = '9a:bb:cc:dd:ee:01', opt = (k, v) => cat(Buffer.from([k, v.length]), v);
  add(eth(phone, 'ff:ff:ff:ff:ff:ff', 0x0800, ipv4('0.0.0.0', '255.255.255.255', 17, udp(68, 67, cat(Buffer.from([1, 1, 6, 0]), Buffer.alloc(24), mac(phone), Buffer.alloc(202), Buffer.from('63825363', 'hex'), opt(53, Buffer.from([3])), opt(50, ip('192.168.1.31')), opt(12, Buffer.from('Pixel-9')), opt(60, Buffer.from('android-dhcp-15')), Buffer.from([255]))))), 0.4);
  add(eth('00:1b:a9:00:00:30', '01:00:5e:7f:ff:fa', 0x0800, ipv4('192.168.1.30', '239.255.255.250', 17, udp(1900, 1900, cat('NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nSERVER: Sample/1.0 UPnP/1.0 Printer/2.1\r\n\r\n')))), 0.3);
  mine(GW, 1, cat(Buffer.from([8, 0, 0, 0]), u16(7), u16(1), 'abcdefgh')); theirs(GW, 1, cat(Buffer.from([0, 0, 0, 0]), u16(7), u16(1), 'abcdefgh'));
  return out;
}
export const addresses = { ME, MY, GW, GM };
