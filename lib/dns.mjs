// DNS wire format. Shared by the packet decoder and by device discovery (mDNS).

export const TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 13: 'HINFO', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 41: 'OPT', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY', 257: 'CAA' };
export const RCODES = { 0: 'OK', 1: 'Malformed query', 2: 'Server failed', 3: 'No such name', 4: 'Not supported', 5: 'Refused' };

export const ip4 = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;

export function ip6(b, o) {
  const w = [];
  for (let i = 0; i < 8; i++) w.push(b.readUInt16BE(o + i * 2));
  let best = -1, bestLen = 1;
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && w[j] === 0) j++;
    if (j - i > bestLen) { best = i; bestLen = j - i; }
    if (j > i) i = j;
  }
  const hex = (a) => a.map((x) => x.toString(16)).join(':');
  return best < 0 ? hex(w) : `${hex(w.slice(0, best))}::${hex(w.slice(best + bestLen))}`;
}

export function readName(b, o, base, end) {
  const labels = [];
  let next = -1, hops = 0, total = 0;
  for (;;) {
    if (o >= end) throw new RangeError('name runs past the end');
    const n = b[o];
    if (n === 0) { if (next < 0) next = o + 1; break; }
    if ((n & 0xc0) === 0xc0) {
      if (o + 1 >= end) throw new RangeError('name runs past the end');
      if (next < 0) next = o + 2;
      if (++hops > 32) throw new RangeError('name points at itself');
      o = base + (((n & 0x3f) << 8) | b[o + 1]);
      continue;
    }
    if (n & 0xc0 || o + 1 + n > end || (total += n + 1) > 255) throw new RangeError('bad name');
    labels.push(b.toString('utf8', o + 1, o + 1 + n));
    o += 1 + n;
  }
  return { name: labels.join('.') || '.', next };
}

export function parseDNS(b, start = 0, end = b.length) {
  if (end - start < 12) throw new RangeError('too short for DNS');
  const flags = b.readUInt16BE(start + 2);
  const msg = { id: b.readUInt16BE(start), response: !!(flags & 0x8000), opcode: (flags >> 11) & 15, rcode: flags & 15, authoritative: !!(flags & 0x400), questions: [], answers: [], truncated: false };
  const counts = [4, 6, 8, 10].map((k) => b.readUInt16BE(start + k));
  let o = start + 12;
  try {
    for (let i = 0; i < counts[0]; i++) {
      const at = o, q = readName(b, o, start, end);
      if (q.next + 4 > end) throw new RangeError('question cut short');
      msg.questions.push({ name: q.name, type: TYPES[b.readUInt16BE(q.next)] ?? `TYPE${b.readUInt16BE(q.next)}`, start: at, end: q.next + 4 });
      o = q.next + 4;
    }
    const total = counts[1] + counts[2] + counts[3];
    for (let i = 0; i < total; i++) {
      const at = o, r = readName(b, o, start, end);
      const p = r.next;
      if (p + 10 > end) throw new RangeError('record cut short');
      const t = b.readUInt16BE(p), len = b.readUInt16BE(p + 8), d = p + 10;
      if (d + len > end) throw new RangeError('record cut short');
      const rec = { name: r.name, type: TYPES[t] ?? `TYPE${t}`, ttl: b.readUInt32BE(p + 4), section: i < counts[1] ? 'answer' : i < counts[1] + counts[2] ? 'authority' : 'additional', start: at, end: d + len };
      if (t === 1 && len === 4) rec.data = ip4(b, d);
      else if (t === 28 && len === 16) rec.data = ip6(b, d);
      else if (t === 5 || t === 12 || t === 2) rec.data = readName(b, d, start, end).name;
      else if (t === 15) rec.data = `${b.readUInt16BE(d)} ${readName(b, d + 2, start, end).name}`;
      else if (t === 33) { rec.port = b.readUInt16BE(d + 4); rec.target = readName(b, d + 6, start, end).name; rec.data = `${rec.target}:${rec.port}`; }
      else if (t === 16) {
        rec.txt = [];
        for (let q = d; q < d + len;) { const n = b[q]; rec.txt.push(b.toString('utf8', q + 1, Math.min(q + 1 + n, d + len))); q += 1 + n; }
        rec.data = rec.txt.filter(Boolean).join(' · ');
      } else rec.data = `${len} bytes`;
      msg.answers.push(rec);
      o = d + len;
    }
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    msg.truncated = true;
  }
  return msg;
}

export function buildQuery(questions, { unicast = false, id = 0 } = {}) {
  const parts = [Buffer.alloc(12)];
  parts[0].writeUInt16BE(id, 0);
  parts[0].writeUInt16BE(questions.length, 4);
  for (const q of questions) {
    for (const l of q.name.split('.')) { const s = Buffer.from(l); parts.push(Buffer.from([s.length]), s); }
    const tail = Buffer.alloc(5);
    tail.writeUInt16BE(q.type ?? 12, 1);
    tail.writeUInt16BE(unicast ? 0x8001 : 1, 3);
    parts.push(tail);
  }
  return Buffer.concat(parts);
}
