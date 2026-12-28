import test from 'node:test';
import assert from 'node:assert/strict';
import { Session, isPrivate } from '../lib/session.mjs';
import { compile } from '../public/filter.js';
import { bytes, rate, kindOf } from '../public/words.js';
import { appName, readNettop } from '../lib/system.mjs';
import * as c from './craft.mjs';

const { ME, MY, GW, GM } = c.addresses;
const fresh = () => new Session({ localIps: [ME], gateway: GW });
const load = () => { const s = fresh(); const rows = c.sample().map((p) => s.add(p)); return { s, rows, flows: [...s.flows.values()].map((f) => s.flowView(f)) }; };
const pkt = (data, ts = 1) => ({ ts, orig: data.length, link: 1, data });

test('connections get their site name, direction and sizes', () => {
  const { flows } = load(), f = flows.find((x) => x.host === 'www.example.com');
  assert.equal(f.a, ME); assert.equal(f.bp, 443); assert.equal(f.proto, 'TLS'); assert.equal(f.tls, 'TLS 1.3'); assert.equal(f.state, 'Closed');
  assert.ok(f.down > f.up); assert.ok(f.rtt > 15 && f.rtt < 30);
});
test('a resent segment is counted once', () => assert.equal(load().flows.find((x) => x.host === 'www.example.com').retrans, 1));
test('a site name split over two QUIC packets is found', () => {
  const { flows, rows } = load();
  assert.equal(flows.find((f) => f.b === '203.0.113.80').host, 'video.example.com');
  assert.ok(rows.some((r) => r[8] === 'Hello, I want video.example.com'));
});
test('a site name split over two TCP packets is found, even out of order', () => {
  const rec = c.record(22, c.clientHello('late.example.com', { pad: 1800 })), s = fresh();
  const send = (seq, d) => s.add(pkt(c.eth(MY, GM, 0x0800, c.ipv4(ME, '203.0.113.5', 6, c.tcp(6000, 443, { seq }, d)))));
  send(1, rec.subarray(0, 700)); send(1401, rec.subarray(1400)); send(701, rec.subarray(700, 1400));
  assert.equal([...s.flows.values()][0].host, 'late.example.com');
});
test('addresses are named after what was asked for, not the CDN behind it', () => assert.equal(load().s.names.get('93.184.216.34').name, 'www.example.com'));
test('a conversation reads in order without repeats', () => {
  const { s, flows } = load(), r = s.stream(flows.find((f) => f.host === 'plain.example.com').id);
  assert.equal(r.turns.length, 2);
  assert.match(Buffer.from(r.turns[0].data, 'base64').toString(), /^GET \/news/);
  assert.match(Buffer.from(r.turns[1].data, 'base64').toString(), /read this sentence too<\/h1>$/);
});
test('plain web pages are flagged, certificate checks are not', () => {
  assert.ok(load().s.insights.has('http:plain.example.com'));
  const s = fresh(), get = (h) => s.add(pkt(c.eth(MY, GM, 0x0800, c.ipv4(ME, '203.0.113.6', 6, c.tcp(6001, 80, {}, Buffer.from(`GET / HTTP/1.1\r\nHost: ${h}\r\n\r\n`))))));
  get('ocsp.example.com'); get('captive.apple.com'); get('o.pki.goog'); assert.equal(s.insights.size, 0);
  get('shop.example.com'); assert.equal(s.insights.size, 1);
});
test('passwords sent in the clear are flagged without repeating them', () => {
  const s = fresh();
  s.add(pkt(c.eth(MY, GM, 0x0800, c.ipv4(ME, '203.0.113.6', 6, c.tcp(6001, 80, {}, Buffer.from('GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic c2VjcmV0\r\n\r\n'))))));
  s.add(pkt(c.eth(MY, GM, 0x0800, c.ipv4(ME, '203.0.113.7', 6, c.tcp(6002, 21, {}, Buffer.from('PASS hunter2\r\n'))))));
  assert.equal([...s.insights.values()].filter((i) => i.level === 'critical').length, 2);
  assert.doesNotMatch(JSON.stringify([...s.insights.values(), ...s.packets.map((p) => p.row)]), /hunter2|c2VjcmV0/);
});
test('a second device answering as the router is critical', () => {
  const s = fresh(), say = (m, ts) => s.add(pkt(c.eth(m, MY, 0x0806, c.arp(2, m, GW, MY, ME)), ts));
  say(GM, 1); say(GM, 2); assert.equal(s.insights.size, 0);
  say('66:66:66:66:66:66', 3); assert.equal(s.insights.get('gw:' + GW).level, 'critical');
});
test('an address handed to another device much later is not a conflict', () => {
  const s = fresh(), say = (m, ts) => s.add(pkt(c.eth(m, MY, 0x0806, c.arp(2, m, '192.168.1.40', MY, ME)), ts));
  say('02:00:00:00:00:0a', 1); say('02:00:00:00:00:0b', 5000); assert.equal(s.insights.size, 0);
  say('02:00:00:00:00:0a', 5010); assert.equal(s.insights.size, 1);
});
test('port scans aimed at this Mac are noticed, normal use is not', () => {
  const s = fresh(), knock = (port, ts) => s.add(pkt(c.eth('02:00:00:00:00:66', MY, 0x0800, c.ipv4('192.168.1.66', ME, 6, c.tcp(40000, port, { flags: 2 }))), ts));
  for (let i = 0; i < 14; i++) knock(1000 + i, 1 + i * 0.1);
  assert.equal(s.insights.size, 0); knock(2000, 3); assert.equal(s.insights.size, 1);
});
test('memory stays bounded', () => {
  const s = fresh(), d = c.eth(MY, GM, 0x0800, c.ipv4(ME, '203.0.113.6', 17, c.udp(1, 2, Buffer.alloc(20))));
  for (let i = 0; i < 60_000; i++) s.add(pkt(d, i));
  assert.ok(s.packets.length <= 55_000); assert.equal(s.packet(60_000).id, 60_000); assert.equal(s.packet(1), undefined); assert.equal(s.total.packets, 60_000);
});
test('private address ranges', () => { for (const [ip, yes] of [['10.1.1.1', 1], ['172.16.0.1', 1], ['172.32.0.1', 0], ['192.168.9.9', 1], ['100.64.0.1', 1], ['100.128.0.1', 0], ['8.8.8.8', 0], ['fe80::1', 1], ['2001:db8::1', 0]]) assert.equal(isPrivate(ip), !!yes, ip); });

const { s, rows, flows } = load(), byId = new Map(flows.map((f) => [f.id, f]));
const ctx = { local: s.local, isLan: isPrivate, host: (r) => `${byId.get(r[9])?.host ?? ''} ${kindOf(r[6]) === 'names' ? r[8] : ''}`, app: () => 'Safari' };
const hits = (f) => rows.filter((r) => compile(f)(r, ctx)).length;
test('filters: plain, short and Wireshark spellings mean the same', () => {
  assert.equal(compile('  '), null);
  assert.ok(hits('dns') > 0); assert.equal(hits('dns'), hits('proto:dns')); assert.equal(hits('dns'), hits('proto == DNS'));
  assert.ok(hits('ip:93.184.216.34') > 0); assert.equal(hits('ip:93.184.216.34'), hits('ip.addr == 93.184.216.34'));
  assert.equal(hits('port:443'), hits('tcp.port==443')); assert.equal(hits('size>1000'), rows.filter((r) => r[7] > 1000).length);
  assert.equal(hits('dns or arp'), hits('dns') + hits('arp')); assert.equal(hits('not dns'), rows.length - hits('dns')); assert.equal(hits('-dns'), hits('!dns'));
  assert.equal(hits('dns and to:192.168.1.1'), hits('dns to:192.168.1.1')); assert.equal(hits('(dns or arp) from:192.168.1.1'), hits('dns from:192.168.1.1') + hits('arp from:192.168.1.1'));
  assert.equal(hits('port!=443') + hits('port:443'), rows.length); assert.equal(hits('ip:203.0.113.0/24'), rows.filter((r) => /^203\.0\.113\./.test(r[2]) || /^203\.0\.113\./.test(r[3])).length);
  assert.ok(hits('host:plain') > 0); assert.ok(hits('info contains "No such"') === 1); assert.equal(hits('is:problem'), 2); assert.equal(hits('app:safari'), rows.length);
  assert.ok(hits('is:outgoing') > 0 && hits('is:incoming') > hits('is:outgoing'));
});
test('filters: mistakes get a readable answer', () => {
  for (const [f, say] of [['colour:red', /no field called/], ['size:big', /needs a number/], ['(dns', /Close the bracket/], ['dns or', /stops halfway/], ['"open', /quotation/], ['is:nice', /takes incoming/], ['proto:carrier', /not a kind/], ['or dns', /missing before/]]) assert.throws(() => compile(f), say, f);
});
test('sizes and speeds read naturally', () => { assert.equal(bytes(999), '999 B'); assert.equal(bytes(1500), '1.5 KB'); assert.equal(bytes(999_600), '1.0 MB'); assert.equal(rate(125_000), '1.0 Mb/s'); assert.equal(rate(0), '0 b/s'); });
test('apps get readable names', () => {
  assert.equal(appName('/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper'), 'Google Chrome');
  assert.equal(appName('/usr/sbin/mDNSResponder'), 'macOS name lookups');
  assert.equal(appName('/Library/SystemExtensions/A/com.maker.product.Agent.systemextension/Contents/MacOS/com.maker.product.Agent'), 'Maker Product Agent');
  assert.equal(appName('node'), 'node'); assert.equal(appName('constructor'), 'constructor');
});
test('nettop lines: apps and connections are told apart, IPv6 included', () => {
  assert.deepEqual(readNettop('Google Chrome He.812,26940,20132,'), { raw: 'Google Chrome He', pid: 812, down: 26940, up: 20132 });
  assert.deepEqual(readNettop('tcp4 192.168.1.34:64389<->203.0.113.7:443,8359,67575,'), { port: 'tcp 64389' });
  assert.deepEqual(readNettop('tcp6 fe80::1486:6a71%en0.65088<->fe80::83a%en0.56717,10,20,'), { port: 'tcp 65088' });
  assert.deepEqual(readNettop('udp4 *:5353<->*:*,1,2,'), { port: 'udp 5353' });
  assert.deepEqual(readNettop('udp6 *.5353<->*.*,1,2,'), { port: 'udp 5353' });
  assert.equal(readNettop('tcp4 garbage.5,1,2,'), null); assert.equal(readNettop(''), null);
});
