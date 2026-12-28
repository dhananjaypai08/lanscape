import test from 'node:test';
import assert from 'node:assert/strict';
import { place } from '../public/charts.js';

let seed = 7;
const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
const NAMES = ['Living room TV', 'Pixel 9', 'Kitchen speaker', 'Unnamed device', 'Office printer', 'Espressif Inc. device', 'iPad', 'MacBook-Pro-35'];
const home = (n) => [{ mac: 'ff', gateway: true, online: true, label: 'Router', latency: 2.5, first: 0 }, ...Array.from({ length: n - 1 }, (_, i) => ({ mac: rand().toString(16), online: true, label: NAMES[i % 8], latency: rand() < 0.25 ? null : 2 + rand() ** 3 * 180, first: i }))];

test('devices on the map never cover each other, and labels never cross', () => {
  for (const n of [1, 3, 8, 15, 25, 45]) for (let round = 0; round < 25; round++) {
    const { n: r, placed } = place(home(n));
    assert.equal(placed.length, n);
    placed.forEach((a, i) => {
      assert.ok(a.x > r && a.x < 520 - r && a.y > r && a.y < 520 - r, 'inside the map');
      placed.slice(i + 1).forEach((b) => {
        assert.ok(Math.hypot(a.x - b.x, a.y - b.y) >= r * 2, `${n} devices: circles overlap`);
        if (a.text && b.text) assert.ok(Math.abs(a.x - b.x) >= a.half + b.half || Math.abs(a.y - b.y) >= 16, `${n} devices: labels cross`);
      });
    });
  }
});
test('most labels fit in a normal home', () => {
  let shown = 0, all = 0;
  for (let i = 0; i < 40; i++) for (const p of place(home(12)).placed) { all++; if (p.text) shown++; }
  assert.ok(shown / all > 0.9, `${Math.round((shown / all) * 100)}% shown`);
});
test('a device keeps its place when others join', () => {
  const a = home(6), before = place(a).placed, after = place([...a, { mac: 'new', online: true, label: 'Guest phone', latency: 20, first: 99 }]).placed;
  before.forEach((p, i) => { assert.equal(after[i].x, p.x); assert.equal(after[i].y, p.y); });
});
