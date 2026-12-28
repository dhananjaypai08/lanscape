// Live capture. tcpdump, which ships with macOS, hands over raw packets;
// everything after that is decoded here.
import { spawn } from 'node:child_process';
import { PcapStream } from './pcap.mjs';

export class Capture {
  constructor({ onPacket, onState, ownPort }) { Object.assign(this, { onPacket, onState, ownPort, child: null, state: 'off', problem: null }); }

  start(iface) {
    this.stop();
    const args = ['-i', iface, '-n', '-s', '0', '-B', '8192', '-U', '-w', '-'];
    // Never record this app talking to its own page.
    if (iface === 'lo0') args.push('not', 'port', String(this.ownPort));
    const child = this.child = spawn('tcpdump', args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const reader = new PcapStream((p) => { if (this.child === child) this.onPacket(p); });
    let said = '';
    child.stderr.on('data', (d) => { said = (said + d).slice(-2000); if (/listening on/.test(said) && this.child === child && this.state !== 'on') this.set('on'); });
    child.stdout.on('data', (d) => { try { reader.push(d); } catch (e) { this.set('failed', { title: 'Capture stopped', detail: e.message }); child.kill(); } });
    child.on('error', () => this.set('failed', { title: 'tcpdump is missing', detail: 'It normally ships with macOS at /usr/sbin/tcpdump.' }));
    child.on('exit', () => {
      if (this.child !== child) return;
      this.child = null;
      const denied = /permission|not permitted|cannot open BPF/i.test(said);
      this.set('failed', denied
        ? { title: 'macOS is not letting this account read packets', detail: 'Install Wireshark’s ChmodBPF helper once, or start Lanscape with: sudo npm start. Devices, apps and speed work without it.' }
        : { title: 'Capture stopped', detail: said.split('\n').filter((l) => /^tcpdump:/.test(l) && !/listening|verbose/.test(l)).at(-1)?.replace('tcpdump: ', '') ?? 'The network connection may have changed. Start again to continue.' });
    });
    this.set('starting');
  }

  stop() { const c = this.child; this.child = null; c?.kill(); if (this.state !== 'off') this.set('off'); }
  set(state, problem = null) { this.state = state; this.problem = problem; this.onState(); }
}
