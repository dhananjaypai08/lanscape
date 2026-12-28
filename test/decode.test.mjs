import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { decode } from '../lib/decode.mjs';
import { PcapStream, readCapture, writeCapture } from '../lib/pcap.mjs';
import { quicClientKeys, joinPieces } from '../lib/tls.mjs';
import { ip6, parseDNS, buildQuery } from '../lib/dns.mjs';
import * as c from './craft.mjs';

const A = '02:00:00:00:00:01', B = '02:00:00:00:00:02';
const v4 = (proto, body) => c.eth(A, B, 0x0800, c.ipv4('10.0.0.1', '10.0.0.2', proto, body));

test('QUIC keys match the published RFC 9001 example', () => {
  const k = quicClientKeys(Buffer.from('8394c8f03e515708', 'hex'));
  assert.equal(k.key.toString('hex'), '1f369613dd76d5467730efcbe3b1a22d');
  assert.equal(k.iv.toString('hex'), 'fa044b2f42a3fd3b46fb255c');
  assert.equal(k.hp.toString('hex'), '9f50449e04a0e810283a1e9933adedd2');
});
test('reads the site name from TLS and QUIC', () => {
  const hello = c.clientHello('github.com');
  assert.equal(decode(v4(6, c.tcp(5000, 443, {}, c.record(22, hello)))).s.hello.sni, 'github.com');
  const q = decode(v4(17, c.udp(5000, 443, c.quicInitial(Buffer.from('0102030405060708', 'hex'), [{ off: 0, data: hello }])))).s;
  assert.equal(q.proto, 'QUIC'); assert.equal(q.hello.sni, 'github.com');
});
test('TLS version comes from the extension, not the legacy field', () => {
  assert.equal(decode(v4(6, c.tcp(443, 5000, {}, c.record(22, c.serverHello(0x0304))))).s.info, 'Hello back, using TLS 1.3');
  assert.equal(decode(v4(6, c.tcp(443, 5000, {}, c.record(22, c.serverHello(0x0301))))).s.info, 'Hello back, using TLS 1.0');
});
test('DNS: compressed names, CNAME chains and failures', () => {
  const ok = decode(v4(17, c.udp(53, 5000, c.dnsAnswer(7, 'www.example.com', [{ cname: 'edge.example.net' }, { a: '1.2.3.4' }])))).s;
  assert.equal(ok.info, 'www.example.com is 1.2.3.4, and 1 more');
  assert.equal(ok.dns.answers[1].name, 'www.example.com');
  assert.equal(decode(v4(17, c.udp(53, 5000, c.dnsAnswer(7, 'nope.example', [], 3)))).s.info, 'nope.example: No such name');
});
test('a DNS name that points at itself does not hang', () => {
  const evil = Buffer.concat([Buffer.from([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), Buffer.from([0xc0, 12, 0, 1, 0, 1])]);
  assert.equal(parseDNS(evil).truncated, true);
});
test('queries we send can be read back', () => {
  const d = parseDNS(buildQuery([{ name: '_airplay._tcp.local' }, { name: 'a.local', type: 1 }], { unicast: true }));
  assert.deepEqual(d.questions.map((q) => [q.name, q.type]), [['_airplay._tcp.local', 'PTR'], ['a.local', 'A']]);
});
test('IPv6 addresses are shortened the standard way', () => {
  const f = (h) => ip6(Buffer.from(h, 'hex'), 0);
  assert.equal(f('20010db8000000000000000000000001'), '2001:db8::1');
  assert.equal(f('00000000000000000000000000000000'), '::');
  assert.equal(f('20010db8000000010001000100010001'), '2001:db8:0:1:1:1:1:1');
  assert.equal(f('20010000000000010000000000000001'), '2001:0:0:1::1');
});
test('ethernet padding is not counted as data', () => {
  const p = Buffer.concat([v4(6, c.tcp(1, 2, { flags: 0x10 })), Buffer.alloc(6)]);
  assert.equal(decode(p).s.tcp.len, 0);
});
test('Linux cooked capture v2 (what "tcpdump -i any" writes on a modern Linux box)', () => {
  // DLT_LINUX_SLL2: ethertype at 0, then reserved/ifindex/arphrd/pkttype/addrlen/addr, 20 bytes total.
  const header = Buffer.alloc(20);
  header.writeUInt16BE(0x0800, 0); // IPv4 follows
  const inner = c.ipv4('192.168.1.5', '192.168.1.1', 6, c.tcp(5000, 443, { flags: 0x02 }));
  const p = Buffer.concat([header, inner]);
  const { s } = decode(p, 276);
  assert.equal(s.proto, 'TCP');
  assert.equal(s.src, '192.168.1.5');
  assert.equal(s.dst, '192.168.1.1');
  assert.equal(s.dport, 443);
});
test('every field points at bytes inside the packet', () => {
  for (const p of c.sample()) {
    const { layers } = decode(p.data, 1, p.orig, true);
    assert.ok(layers.length > 1);
    for (const l of layers) for (const f of l.fields) assert.ok(f.start >= 0 && f.end >= f.start && f.end <= p.data.length, `${l.name} / ${f.label}`);
  }
});
test('detailed and quick decoding agree', () => {
  for (const p of c.sample()) assert.deepEqual(decode(p.data, 1, p.orig, true).s, decode(p.data, 1, p.orig, false).s);
});
test('damaged packets never crash the decoder', () => {
  const all = c.sample();
  let n = 0;
  for (const p of all.filter((_, i) => i % 3 === 0)) for (let cut = 0; cut < Math.min(p.data.length, 400); cut += 3) { decode(p.data.subarray(0, cut), 1, p.orig, true); n++; }
  for (let i = 0; i < 20000; i++) { const p = Buffer.from(all[i % all.length].data); for (let k = 0; k < 4; k++) p[crypto.randomInt(p.length)] = crypto.randomInt(256); decode(p, [1, 0, 101, 113][i % 4], p.length, i % 2 === 0); n++; }
  assert.ok(n > 20000);
});
test('capture files survive a round trip, in any chunk size', () => {
  const src = c.sample(), file = writeCapture(src);
  for (const size of [1, 7, 1000, file.length]) {
    if (size === 1 && file.length > 400_000) continue;
    const got = []; const s = new PcapStream((p) => got.push(p));
    for (let o = 0; o < file.length; o += size) s.push(file.subarray(o, o + size));
    assert.equal(got.length, src.length);
    assert.ok(got.every((p, i) => p.data.equals(src[i].data) && Math.abs(p.ts - src[i].ts) < 1e-5));
  }
});
test('files that are not captures are refused with a clear message', () => {
  assert.throws(() => readCapture(Buffer.from('hello there, this is a text file, not packets')), /not a packet capture/);
  assert.throws(() => readCapture(Buffer.alloc(3)), /not a packet capture/);
});
test('pcapng files are read', () => {
  const pkt = v4(17, c.udp(1, 2, Buffer.from('hi'))), pad = (4 - (pkt.length % 4)) % 4;
  const block = (type, body) => { const len = 12 + body.length, h = Buffer.alloc(8), t = Buffer.alloc(4); h.writeUInt32LE(type, 0); h.writeUInt32LE(len, 4); t.writeUInt32LE(len); return Buffer.concat([h, body, t]); };
  const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.fill(0xff, 8);
  const idb = Buffer.alloc(8); idb.writeUInt16LE(1, 0);
  const us = BigInt(1_760_000_000_500_000), epb = Buffer.alloc(20);
  epb.writeUInt32LE(Number(us >> 32n), 4); epb.writeUInt32LE(Number(us & 0xffffffffn), 8); epb.writeUInt32LE(pkt.length, 12); epb.writeUInt32LE(pkt.length, 16);
  const got = readCapture(Buffer.concat([block(0x0a0d0d0a, shb), block(1, idb), block(6, Buffer.concat([epb, pkt, Buffer.alloc(pad)]))]));
  assert.equal(got.length, 1); assert.equal(got[0].ts, 1_760_000_000.5); assert.ok(got[0].data.equals(pkt));
});
test('pieces join in order and stop at the first gap', () => {
  const p = (off, s) => ({ off, data: Buffer.from(s) });
  assert.equal(joinPieces([p(3, 'def'), p(0, 'abc'), p(2, 'cd'), p(9, 'zz')]).toString(), 'abcdef');
});
