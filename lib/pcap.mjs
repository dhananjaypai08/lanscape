// Reads and writes capture files. Handles classic pcap (either byte order,
// micro- or nanosecond stamps) as a stream, and pcapng as a whole file.

const MAX_PACKET = 1 << 20;

export class PcapStream {
  constructor(onPacket) {
    this.onPacket = onPacket;
    this.rest = Buffer.alloc(0);
    this.header = null;
  }

  push(chunk) {
    let b = this.rest.length ? Buffer.concat([this.rest, chunk]) : chunk;
    let o = 0;
    if (!this.header) {
      if (b.length < 24) { this.rest = b; return; }
      this.header = readHeader(b);
      o = 24;
    }
    const { le, nano, link } = this.header;
    const u32 = le ? (p) => b.readUInt32LE(p) : (p) => b.readUInt32BE(p);
    while (b.length - o >= 16) {
      const cap = u32(o + 8);
      if (cap > MAX_PACKET) throw new Error('This capture is damaged: a packet claims to be ' + cap + ' bytes long.');
      if (b.length - o - 16 < cap) break;
      const ts = u32(o) + u32(o + 4) / (nano ? 1e9 : 1e6);
      // Copy, so one kept packet does not pin the whole read buffer in memory.
      this.onPacket({ ts, orig: u32(o + 12), link, data: Buffer.from(b.subarray(o + 16, o + 16 + cap)) });
      o += 16 + cap;
    }
    this.rest = o ? Buffer.from(b.subarray(o)) : b;
  }
}

function readHeader(b) {
  const m = b.readUInt32BE(0);
  const kinds = {
    0xa1b2c3d4: { le: false, nano: false }, 0xd4c3b2a1: { le: true, nano: false },
    0xa1b23c4d: { le: false, nano: true }, 0x4d3cb2a1: { le: true, nano: true },
  };
  const k = kinds[m];
  if (!k) throw new Error('This is not a packet capture. Open a .pcap or .pcapng file.');
  const net = k.le ? b.readUInt32LE(20) : b.readUInt32BE(20);
  return { ...k, link: net & 0x0fffffff };
}

export function readCapture(buf) {
  const out = [];
  if (buf.length >= 12 && buf.readUInt32BE(0) === 0x0a0d0d0a) { readPcapng(buf, (p) => out.push(p)); return out; }
  if (buf.length < 24) throw new Error('This is not a packet capture. Open a .pcap or .pcapng file.');
  new PcapStream((p) => out.push(p)).push(buf);
  return out;
}

function readPcapng(b, onPacket) {
  let o = 0, le = true, ifaces = [];
  const u16 = (p) => (le ? b.readUInt16LE(p) : b.readUInt16BE(p));
  const u32 = (p) => (le ? b.readUInt32LE(p) : b.readUInt32BE(p));
  while (o + 12 <= b.length) {
    const type = le ? b.readUInt32LE(o) : b.readUInt32BE(o);
    if (type === 0x0a0d0d0a) { le = b.readUInt32BE(o + 8) === 0x4d3c2b1a; ifaces = []; }
    const len = u32(o + 4);
    if (len < 12 || len % 4 || o + len > b.length) break;
    if (type === 1) {
      const it = { link: u16(o + 8), res: 1e6 };
      for (let p = o + 16; p + 4 <= o + len - 4;) {
        const code = u16(p), l = u16(p + 2);
        if (code === 0) break;
        if (code === 9 && l === 1) { const r = b[p + 4]; it.res = r & 0x80 ? 2 ** (r & 0x7f) : 10 ** r; }
        p += 4 + ((l + 3) & ~3);
      }
      ifaces.push(it);
    } else if (type === 6) {
      const it = ifaces[u32(o + 8)] ?? { link: 1, res: 1e6 };
      const ts = (u32(o + 12) * 4294967296 + u32(o + 16)) / it.res;
      const cap = Math.min(u32(o + 20), len - 32);
      onPacket({ ts, orig: u32(o + 24), link: it.link, data: Buffer.from(b.subarray(o + 28, o + 28 + cap)) });
    } else if (type === 3) {
      const orig = u32(o + 8), cap = Math.min(orig, len - 16);
      onPacket({ ts: 0, orig, link: ifaces[0]?.link ?? 1, data: Buffer.from(b.subarray(o + 12, o + 12 + cap)) });
    }
    o += len;
  }
}

export function writeCapture(packets, link = 1) {
  const head = Buffer.alloc(24);
  head.writeUInt32LE(0xa1b2c3d4, 0); head.writeUInt16LE(2, 4); head.writeUInt16LE(4, 6);
  head.writeUInt32LE(262144, 16); head.writeUInt32LE(link, 20);
  const parts = [head];
  for (const p of packets) {
    const h = Buffer.alloc(16);
    let s = Math.floor(p.ts), us = Math.round((p.ts - s) * 1e6);
    if (us >= 1e6) { s++; us -= 1e6; }
    h.writeUInt32LE(s, 0); h.writeUInt32LE(us, 4);
    h.writeUInt32LE(p.data.length, 8); h.writeUInt32LE(p.orig, 12);
    parts.push(h, p.data);
  }
  return Buffer.concat(parts);
}
