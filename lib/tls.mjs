// Just enough TLS and QUIC to learn which site a connection is for.
// Both send the site name before encryption starts. QUIC wraps that first
// message with a key derived from public values (RFC 9001 section 5.2).
import crypto from 'node:crypto';

export const TLS_VERSIONS = { 0x300: 'SSL 3.0', 0x301: 'TLS 1.0', 0x302: 'TLS 1.1', 0x303: 'TLS 1.2', 0x304: 'TLS 1.3' };
const CIPHERS = { 0x1301: 'AES-128-GCM', 0x1302: 'AES-256-GCM', 0x1303: 'ChaCha20-Poly1305', 0xc02b: 'ECDHE-ECDSA AES-128-GCM', 0xc02c: 'ECDHE-ECDSA AES-256-GCM', 0xc02f: 'ECDHE-RSA AES-128-GCM', 0xc030: 'ECDHE-RSA AES-256-GCM', 0xcca8: 'ECDHE-RSA ChaCha20-Poly1305', 0xcca9: 'ECDHE-ECDSA ChaCha20-Poly1305', 0x009c: 'RSA AES-128-GCM', 0x002f: 'RSA AES-128-CBC', 0x0035: 'RSA AES-256-CBC', 0x000a: 'RSA 3DES' };
const isGrease = (v) => (v & 0x0f0f) === 0x0a0a && v >> 8 === (v & 0xff);

/** Parses a ClientHello or ServerHello handshake message, as far as the bytes go. */
export function parseHello(b, o = 0, end = b.length) {
  if (end - o < 6 || (b[o] !== 1 && b[o] !== 2)) return null;
  const client = b[o] === 1;
  const size = b.readUIntBE(o + 1, 3);
  const h = { client, version: b.readUInt16BE(o + 4), complete: o + 4 + size <= end };
  const stop = Math.min(end, o + 4 + size);
  try {
    let p = o + 6 + 32;
    p += 1 + b[p];
    if (client) { p += 2 + b.readUInt16BE(p); p += 1 + b[p]; }
    else { const c = b.readUInt16BE(p); h.cipher = CIPHERS[c] ?? '0x' + c.toString(16).padStart(4, '0'); p += 3; }
    p += 2;
    while (p + 4 <= stop) {
      const type = b.readUInt16BE(p), len = b.readUInt16BE(p + 2), d = p + 4;
      if (d + len > stop) break;
      if (type === 0 && client && len > 5) h.sni = b.toString('latin1', d + 5, d + 5 + b.readUInt16BE(d + 3));
      else if (type === 16 && client && len > 2) {
        h.alpn = [];
        for (let q = d + 2; q < d + len; q += 1 + b[q]) h.alpn.push(b.toString('latin1', q + 1, q + 1 + b[q]));
      } else if (type === 43) {
        if (!client) h.version = b.readUInt16BE(d);
        else for (let q = d + 1; q + 1 < d + len; q += 2) { const v = b.readUInt16BE(q); if (!isGrease(v) && v > h.version) h.version = v; }
      }
      p = d + len;
    }
  } catch (e) { if (!(e instanceof RangeError)) throw e; }
  // The name goes on screen and into filters, so accept only real host names.
  if (h.sni && !/^[a-z0-9._-]{1,253}$/i.test(h.sni)) delete h.sni;
  return h;
}

/** Joins out-of-order pieces ({off, data}) into the bytes known from offset 0. */
export function joinPieces(pieces) {
  const out = [];
  let at = 0;
  for (const p of [...pieces].sort((a, b) => a.off - b.off)) {
    if (p.off > at) break;
    if (p.off + p.data.length <= at) continue;
    out.push(p.data.subarray(at - p.off));
    at = p.off + p.data.length;
  }
  return Buffer.concat(out);
}

const SALT_V1 = Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex');

function expandLabel(secret, label, len) {
  const l = Buffer.from('tls13 ' + label);
  const info = Buffer.concat([Buffer.from([len >> 8, len & 255, l.length]), l, Buffer.from([0, 1])]);
  return crypto.createHmac('sha256', secret).update(info).digest().subarray(0, len);
}

export function quicClientKeys(dcid) {
  const initial = crypto.createHmac('sha256', SALT_V1).update(dcid).digest();
  const secret = expandLabel(initial, 'client in', 32);
  return { key: expandLabel(secret, 'quic key', 16), iv: expandLabel(secret, 'quic iv', 12), hp: expandLabel(secret, 'quic hp', 16) };
}

function varint(b, o) {
  const n = 1 << (b[o] >> 6);
  let v = b[o] & 0x3f;
  for (let i = 1; i < n; i++) v = v * 256 + b[o + i];
  if (o + n > b.length) throw new RangeError('varint cut short');
  return [v, o + n];
}

/** Reads a QUIC long header, and for a client's first packet the hello inside it. */
export function parseQuic(b, o, end, fromClient) {
  if (end - o < 7 || !(b[o] & 0x80)) return null;
  const version = b.readUInt32BE(o + 1);
  let p = o + 5;
  const dl = b[p++]; const dcid = b.subarray(p, p + dl); p += dl;
  const sl = b[p++]; p += sl;
  if (dl > 20 || sl > 20 || p > end) return null;
  if (version === 0) return { version, kind: 'Version negotiation', dcid };
  const v2 = version === 0x6b3343cf;
  if (version !== 1 && !v2 && version >>> 8 !== 0xff0000) return null;
  const t = (b[o] >> 4) & 3;
  const kind = (v2 ? ['Retry', 'Initial', '0-RTT', 'Handshake'] : ['Initial', '0-RTT', 'Handshake', 'Retry'])[t];
  const out = { version, kind, dcid };
  if (kind !== 'Initial' || version !== 1 || !fromClient) return out;
  try {
    let tok, len;
    [tok, p] = varint(b, p); p += tok;
    [len, p] = varint(b, p);
    if (p + len > end || len < 20) return out;
    const k = quicClientKeys(dcid);
    const ecb = crypto.createCipheriv('aes-128-ecb', k.hp, null);
    const mask = ecb.update(b.subarray(p + 4, p + 20));
    const head = Buffer.from(b.subarray(o, p + 4));
    head[0] ^= mask[0] & 0x0f;
    const pnLen = (head[0] & 3) + 1;
    let pn = 0;
    const at = p - o;
    for (let i = 0; i < pnLen; i++) { head[at + i] ^= mask[1 + i]; pn = pn * 256 + head[at + i]; }
    const nonce = Buffer.from(k.iv);
    nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ pn) >>> 0, 8);
    const d = crypto.createDecipheriv('aes-128-gcm', k.key, nonce);
    d.setAAD(head.subarray(0, at + pnLen));
    d.setAuthTag(b.subarray(p + len - 16, p + len));
    const plain = Buffer.concat([d.update(b.subarray(p + pnLen, p + len - 16)), d.final()]);
    out.crypto = cryptoFrames(plain);
  } catch { /* Not decryptable: a later packet of the connection, or cut short. */ }
  return out;
}

function cryptoFrames(b) {
  const out = [];
  let o = 0;
  while (o < b.length) {
    const t = b[o++];
    if (t === 0 || t === 1) continue;
    if (t === 6) {
      let off, len;
      [off, o] = varint(b, o); [len, o] = varint(b, o);
      out.push({ off, data: Buffer.from(b.subarray(o, o + len)) });
      o += len;
    } else if (t === 2 || t === 3) {
      let n, x;
      [x, o] = varint(b, o); [x, o] = varint(b, o); [n, o] = varint(b, o); [x, o] = varint(b, o);
      for (let i = 0; i < n * 2 + (t === 3 ? 3 : 0); i++) [x, o] = varint(b, o);
    } else break;
  }
  return out;
}
