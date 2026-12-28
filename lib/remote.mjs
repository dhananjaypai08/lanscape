// Captures on a device you administer over SSH: it runs tcpdump there and
// streams the raw bytes back over the same connection. This app never asks
// for or stores a password — it shells out to the `ssh` already on this Mac,
// so it only ever works where `ssh user@host` already does without one (a
// key, not a password), exactly as if you'd typed the command yourself.
import { spawn } from 'node:child_process';
import { PcapStream } from './pcap.mjs';
import { run } from './system.mjs';

// Letters, digits and the handful of punctuation marks real hostnames,
// usernames and interface names use. Rejects anything that could be read as
// another ssh option or break out of the remote command.
export const USER_OK = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const HOST_OK = /^[A-Za-z0-9][A-Za-z0-9.:_-]{0,253}$/;
export const IFACE_OK = /^[A-Za-z0-9][\w.:-]{0,31}$/;

const SSH_OPTS = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=6', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2'];

/** Wraps one piece of text as a single, safe argument inside the remote shell command. */
function shQuote(s) {
  return `'${String(s).replaceAll("'", `'\\''`)}'`;
}

function remoteCommand(user, iface) {
  const tcpdump = `tcpdump -i ${shQuote(iface)} -n -s 0 -U -w -`;
  // Routers you SSH into are usually already root; anyone else needs a sudo
  // rule that asks for no password — `-n` makes that failure instant and
  // readable instead of hanging on a prompt this app would never see.
  return user === 'root' ? tcpdump : `sudo -n ${tcpdump}`;
}

/** Turns what ssh/tcpdump said on the way out into one plain sentence. */
export function explainFailure(said, code) {
  const line = (re) => said.match(re)?.[0];
  if (line(/Host key verification failed/i)) return { title: 'This device’s identity hasn’t been confirmed yet', detail: 'Open Terminal, run ssh to that device once, and answer “yes” — then try connecting here again.' };
  if (line(/Permission denied/i)) return { title: 'This Mac isn’t let in yet', detail: 'Set up a key so “ssh” to that device works here without typing a password, then try again. Lanscape never asks for one itself.' };
  if (line(/Could not resolve hostname|Name or service not known|nodename nor servname/i)) return { title: 'That address couldn’t be found', detail: 'Check the hostname or IP address and try again.' };
  if (line(/Connection refused|Connection timed out|No route to host|Operation timed out/i)) return { title: 'Couldn’t reach that device', detail: 'Check it’s turned on, on the network, and that SSH is enabled there.' };
  if (line(/sudo: a password is required|sudo: \d+ incorrect password/i)) return { title: 'That account can’t run tcpdump without a password', detail: 'Connect as root, or allow tcpdump without a password in that account’s sudo rules.' };
  if (/tcpdump/i.test(said) && line(/command not found|No such file or directory/i)) return { title: 'tcpdump isn’t installed there', detail: 'Install it on that device — for example “opkg install tcpdump” or “apt install tcpdump” — then try again.' };
  if (line(/[Nn]o such device|does not exist|SIOCGIFINDEX/i)) return { title: 'That network interface doesn’t exist there', detail: 'Try “any” to capture on every interface instead.' };
  if (line(/^ssh:/im)) return { title: 'Couldn’t connect', detail: said.match(/^ssh:.*/im)?.[0].replace(/^ssh:\s*/, '') ?? 'Check the address and try again.' };
  const last = said.trim().split('\n').filter(Boolean).at(-1);
  return { title: 'Capture stopped', detail: last ?? `The connection closed (code ${code ?? '?'}).` };
}

export class RemoteCapture {
  constructor({ onPacket, onState }) { Object.assign(this, { onPacket, onState, child: null, state: 'off', problem: null }); }

  start({ user, host, iface }) {
    this.stop();
    const args = [...SSH_OPTS, `${user}@${host}`, remoteCommand(user, iface)];
    const child = this.child = spawn('ssh', args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const reader = new PcapStream((p) => { if (this.child === child) this.onPacket(p); });
    let said = '';
    child.stderr.on('data', (d) => { said = (said + d).slice(-4000); if (/listening on/.test(said) && this.child === child && this.state !== 'on') this.set('on'); });
    child.stdout.on('data', (d) => { try { reader.push(d); } catch (e) { this.set('failed', { title: 'Capture stopped', detail: e.message }); child.kill(); } });
    child.on('error', () => this.set('failed', { title: 'ssh is missing', detail: 'It normally ships with macOS at /usr/bin/ssh.' }));
    child.on('exit', (code) => {
      if (this.child !== child) return;
      this.child = null;
      this.set('failed', explainFailure(said, code));
    });
    this.set('starting');
  }

  stop() { const c = this.child; this.child = null; c?.kill(); if (this.state !== 'off') this.set('off'); }
  set(state, problem = null) { this.state = state; this.problem = problem; this.onState(); }
}

/** Best-effort: the device's own address(es), so "sent by it" reads correctly. Never throws. */
export async function probeIps({ user, host, iface }) {
  const dev = iface === 'any' ? '' : `dev ${shQuote(iface)}`;
  const cmd = `ip -o -4 addr show ${dev} 2>/dev/null | awk '{print $4}' | cut -d/ -f1; ip -o -6 addr show ${dev} scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1`;
  try {
    const out = await run('ssh', [...SSH_OPTS, `${user}@${host}`, cmd], { timeout: 7000 });
    return [...new Set(out.split('\n').map((l) => l.trim()).filter(Boolean))];
  } catch { return []; }
}
