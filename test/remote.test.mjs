import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RemoteCapture, explainFailure, USER_OK, HOST_OK, IFACE_OK } from '../lib/remote.mjs';
import { writeCapture } from '../lib/pcap.mjs';
import * as c from './craft.mjs';

// A fake `ssh` placed first on PATH, so these tests never touch a real
// network or a real remote device — only the argv it was called with.
function stubSSH(body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lanscape-ssh-'));
  const file = path.join(dir, 'ssh');
  fs.writeFileSync(file, `#!/usr/bin/env node\n${body}\n`);
  fs.chmodSync(file, 0o755);
  return dir;
}
function withStub(dir, fn) {
  const old = process.env.PATH;
  process.env.PATH = dir + path.delimiter + old;
  return Promise.resolve(fn()).finally(() => { process.env.PATH = old; });
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(body, { user = 'pi', host = '192.0.2.1', iface = 'any' } = {}) {
  const dir = stubSSH(body);
  const states = [], packets = [];
  const rc = new RemoteCapture({ onPacket: (p) => packets.push(p), onState: () => states.push({ state: rc.state, problem: rc.problem }) });
  await withStub(dir, async () => {
    rc.start({ user, host, iface });
    await wait(800);
  });
  if (rc.state === 'starting' || rc.state === 'on') rc.stop();
  await wait(50);
  fs.rmSync(dir, { recursive: true, force: true });
  return { states, packets, rc };
}

test('a working capture streams real packets and reports "on"', async () => {
  const b64 = writeCapture(c.sample()).toString('base64');
  const { states, packets } = await run(`
    process.stderr.write('tcpdump: verbose output suppressed\\nlistening on any\\n');
    process.stdout.write(Buffer.from(${JSON.stringify(b64)}, 'base64'));
    setInterval(() => {}, 1000);
  `);
  assert.ok(states.some((s) => s.state === 'on'));
  assert.equal(packets.length, c.sample().length);
  assert.ok(packets[0].data.equals(c.sample()[0].data));
});

test('a non-root account runs tcpdump through a non-interactive sudo', async () => {
  const { rc } = await run(`console.error(JSON.stringify(process.argv.slice(2))); process.exit(1);`, { user: 'alice' });
  await wait(50);
  const printed = JSON.parse(rc.problem.detail.match(/^\[.*\]$/m)?.[0] ?? rc.problem.detail);
  const cmd = printed.at(-1);
  assert.match(cmd, /^sudo -n tcpdump -i 'any' /);
});

test('root runs tcpdump directly, with no sudo', async () => {
  const { rc } = await run(`console.error(JSON.stringify(process.argv.slice(2))); process.exit(1);`, { user: 'root' });
  const printed = JSON.parse(rc.problem.detail.match(/^\[.*\]$/m)?.[0] ?? rc.problem.detail);
  const cmd = printed.at(-1);
  assert.match(cmd, /^tcpdump -i 'any' /);
  assert.doesNotMatch(cmd, /sudo/);
});

test('an interface name with a quote in it cannot break out of the remote command', async () => {
  const { rc } = await run(`console.error(JSON.stringify(process.argv.slice(2))); process.exit(1);`, { user: 'root', iface: "a'; rm -rf /; echo '" });
  const printed = JSON.parse(rc.problem.detail.match(/^\[.*\]$/m)?.[0] ?? rc.problem.detail);
  const cmd = printed.at(-1);
  assert.equal(cmd, `tcpdump -i 'a'\\''; rm -rf /; echo '\\''' -n -s 0 -U -w -`);
  assert.ok(!IFACE_OK.test("a'; rm -rf /; echo '"), 'the server layer should reject this value before it ever reaches here');
});

test('failures are explained in plain language, not left as raw ssh output', async () => {
  const cases = [
    ['Permission denied (publickey,password).\\n', /isn.t let in yet/],
    ['Host key verification failed.\\n', /identity hasn.t been confirmed/],
    ['ssh: Could not resolve hostname bogus.invalid: nodename nor servname provided\\n', /couldn.t be found/],
    ['ssh: connect to host 10.0.0.9 port 22: Connection refused\\n', /Couldn.t reach that device/],
    ['sudo: a password is required\\n', /can.t run tcpdump without a password/],
    ['bash: tcpdump: command not found\\n', /isn.t installed there/],
    ['tcpdump: wlan9: No such device exists\\n', /doesn.t exist there/],
  ];
  for (const [said, expect] of cases) {
    const { rc } = await run(`process.stderr.write(${JSON.stringify(said)}); process.exit(1);`);
    assert.equal(rc.state, 'failed');
    assert.match(rc.problem.title, expect, said);
  }
});

test('explainFailure never leaves an empty explanation', () => {
  for (const said of ['', 'something odd happened\n', 'x'.repeat(10000)]) {
    const p = explainFailure(said, 1);
    assert.ok(p.title.length > 0 && p.detail.length > 0);
  }
});

test('stopping mid-capture leaves it "off", not "failed"', async () => {
  const dir = stubSSH(`process.stderr.write('listening on any\\n'); setInterval(() => {}, 1000);`);
  const states = [];
  const rc = new RemoteCapture({ onPacket: () => {}, onState: () => states.push(rc.state) });
  await withStub(dir, async () => { rc.start({ user: 'root', host: 'h', iface: 'any' }); await wait(800); });
  rc.stop();
  await wait(100);
  fs.rmSync(dir, { recursive: true, force: true });
  assert.ok(states.includes('on'));
  assert.equal(rc.state, 'off');
});

test('validators accept ordinary names and reject shell-breaking ones', () => {
  for (const ok of ['root', 'pi', 'ubuntu-admin', 'a.b_c-9']) assert.ok(USER_OK.test(ok), ok);
  for (const bad of ['', '-x', 'a b', 'a;b', 'a$(b)', 'a"b', "a'b"]) assert.ok(!USER_OK.test(bad), bad);
  for (const ok of ['192.168.1.1', 'router.lan', 'openwrt', '2001:db8::1', 'my-router_01']) assert.ok(HOST_OK.test(ok), ok);
  for (const bad of ['', '-oProxyCommand=x', 'a b', 'a;touch /tmp/x']) assert.ok(!HOST_OK.test(bad), bad);
  for (const ok of ['any', 'eth0', 'br-lan', 'wlan0.1']) assert.ok(IFACE_OK.test(ok), ok);
  for (const bad of ['', "a'b", 'a;b', 'a b', '-x']) assert.ok(!IFACE_OK.test(bad), bad);
});
