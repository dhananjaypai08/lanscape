import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { watchApps } from '../lib/system.mjs';

const table = () => execFileSync('ps', ['-axo', 'pid=,ppid=,time=,comm=']).toString().split('\n').map((l) => l.trim().split(/\s+/));
const family = () => { const rows = table(), kids = new Set([String(process.pid)]); for (let i = 0; i < 5; i++) for (const r of rows) if (kids.has(r[1])) kids.add(r[0]); return rows.filter((r) => kids.has(r[0]) && /nettop$/.test(r[3])); };
const cpu = () => family().reduce((a, r) => { const t = r[2].split(':'); return a + t[0] * 60 + +t[1]; }, 0);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test('the per-app helper reports, stays light, and stops when told', { skip: process.platform !== 'darwin' }, async () => {
  let samples = 0, owners = 0;
  const stop = watchApps(() => samples++, (m) => { owners = Math.max(owners, m.size); });
  await wait(4000);
  assert.equal(family().length, 1);
  const before = cpu();
  await wait(6000);
  const used = ((cpu() - before) / 6) * 100, pid = family()[0][0];
  stop();
  await wait(500);
  assert.ok(samples >= 2, `${samples} samples`); assert.ok(owners > 0, 'no connection owners');
  assert.ok(used < 15, `${used.toFixed(0)}% processor use`);
  assert.ok(!table().some((r) => r[0] === pid), 'still running after stop');
});
