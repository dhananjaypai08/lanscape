// What macOS can tell us about its own network: addresses, Wi-Fi quality,
// transfer counters, and which app owns which connection.
import { execFile, spawn } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

export function run(cmd, args, { timeout = 8000 } = {}) {
  return new Promise((done) => execFile(cmd, args, { timeout, maxBuffer: 32 * 1024 * 1024 }, (err, out) => done(err && !out ? '' : String(out))));
}

export const padMac = (m) => m.toLowerCase().split(':').map((x) => x.padStart(2, '0')).join(':');
const toInt = (ip) => ip.split('.').reduce((a, x) => a * 256 + +x, 0);
export const fromInt = (n) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');

export async function interfaces() {
  const [ports, route] = await Promise.all([run('networksetup', ['-listallhardwareports']), run('route', ['-n', 'get', 'default'])]);
  const labels = {};
  for (const m of ports.matchAll(/Hardware Port: (.+)\nDevice: (\S+)/g)) labels[m[2]] = m[1];
  const main = route.match(/interface: (\S+)/)?.[1];
  const list = Object.entries(os.networkInterfaces()).map(([id, addrs]) => {
    const v4 = addrs.find((a) => a.family === 'IPv4');
    const label = labels[id] ?? (id === 'lo0' ? 'This Mac only (loopback)' : /^utun|^ipsec|^ppp/.test(id) ? 'VPN' : /^bridge|^vmenet/.test(id) ? 'Virtual machines' : id);
    return { id, label, ip: v4?.address ?? null, main: id === main };
  }).filter((i) => i.ip);
  list.sort((a, b) => b.main - a.main || (a.id === 'lo0') - (b.id === 'lo0') || a.id.localeCompare(b.id));
  return list;
}

export async function describe(iface) {
  const addrs = os.networkInterfaces()[iface] ?? [];
  const v4 = addrs.find((a) => a.family === 'IPv4');
  const [route, dns] = await Promise.all([run('route', ['-n', 'get', '-ifscope', iface, 'default']), run('scutil', ['--dns'])]);
  const gw = route.match(/gateway: ([\d.]+)/)?.[1] ?? null;
  const net = { iface, ip: v4?.address ?? null, mac: v4?.mac ?? null, mask: v4?.netmask ?? null, gateway: gw, ips: addrs.map((a) => a.address), dns: [...new Set([...dns.split('DNS configuration (for scoped')[0].matchAll(/nameserver\[\d+\] : (\S+)/g)].map((m) => m[1]))].slice(0, 4), computer: os.hostname().replace(/\.(local|lan|home)$/, '') };
  if (v4) {
    const mask = toInt(v4.netmask), first = (toInt(v4.address) & mask) >>> 0, last = (first | ~mask) >>> 0;
    Object.assign(net, { first, last, cidr: `${fromInt(first)}/${v4.cidr.split('/')[1]}` });
  }
  return net;
}

export const inSubnet = (net, ip) => net.first !== undefined && /^\d+\.\d+\.\d+\.\d+$/.test(ip) && toInt(ip) > net.first && toInt(ip) < net.last;

export async function wifi(iface) {
  const out = await run('system_profiler', ['-json', 'SPAirPortDataType'], { timeout: 20_000 });
  try {
    const cards = JSON.parse(out).SPAirPortDataType.flatMap((d) => d.spairport_airport_interfaces ?? []);
    const card = cards.find((c) => c._name === iface);
    const cur = card?.spairport_current_network_information;
    if (!cur) return null;
    const num = (s) => (s?.match(/-?\d+/g) ?? []).map(Number);
    const [signal, noise] = num(cur.spairport_signal_noise);
    const ch = String(cur.spairport_network_channel ?? '').match(/(\d+) \((\S+?)GHz, (\d+)MHz\)/);
    const others = card.spairport_airport_other_local_wireless_networks ?? [];
    const name = cur._name && !/redacted/i.test(cur._name) ? cur._name : null;
    return {
      name, signal: signal ?? null, noise: noise ?? null, rate: +cur.spairport_network_rate || null,
      channel: ch ? +ch[1] : null, band: ch ? ch[2] + ' GHz' : null, width: ch ? +ch[3] : null,
      standard: ({ a: '802.11a', b: '802.11b', g: '802.11g', n: 'Wi-Fi 4', ac: 'Wi-Fi 5', ax: 'Wi-Fi 6', be: 'Wi-Fi 7' })[cur.spairport_network_phymode?.replace('802.11', '')] ?? cur.spairport_network_phymode ?? null,
      security: securityName(cur.spairport_security_mode),
      nearby: others.length, sameChannel: ch ? others.filter((o) => parseInt(o.spairport_network_channel, 10) === +ch[1]).length : 0,
    };
  } catch { return null; }
}

function securityName(mode = '') {
  const m = mode.replace('spairport_security_mode_', '');
  const known = { none: 'Open, no password', wep: 'WEP', wpa_personal: 'WPA', wpa_personal_mixed: 'WPA and WPA2 mixed', wpa2_personal_mixed: 'WPA and WPA2 mixed', wpa2_personal: 'WPA2', wpa3_transition: 'WPA2 and WPA3', wpa3_personal: 'WPA3', wpa2_enterprise: 'WPA2 Enterprise', wpa3_enterprise: 'WPA3 Enterprise' };
  return { id: m, label: known[m] ?? (m.replace(/_/g, ' ') || 'Unknown'), weak: ['none', 'wep', 'wpa_personal'].includes(m), mixed: /^wpa2?_personal_mixed$/.test(m) };
}

export async function counters(iface) {
  const out = await run('netstat', ['-ibn', '-I', iface]);
  const line = out.split('\n').find((l) => l.includes('<Link#'));
  if (!line) return null;
  // Count from the right: some interfaces have no hardware address column.
  const c = line.trim().split(/\s+/);
  return { down: +c[c.length - 5], up: +c[c.length - 2], at: performance.now() };
}

// Background parts of macOS, by what they do.
const PLAIN = { mDNSResponder: 'macOS name lookups', apsd: 'macOS notifications', rapportd: 'Apple device link', cloudd: 'iCloud', bird: 'iCloud Drive', nsurlsessiond: 'macOS background transfers', trustd: 'macOS certificate checks', identityservicesd: 'iMessage and FaceTime', sharingd: 'AirDrop and sharing', configd: 'macOS network setup', timed: 'macOS clock', netbiosd: 'Windows name lookups', softwareupdated: 'macOS updates', kernel_task: 'macOS kernel', syspolicyd: 'macOS app checks', launchd: 'macOS startup' };
export function appName(file) {
  const name = file.match(/\/([^/]+)\.app\//)?.[1] ?? path.basename(file);
  if (Object.hasOwn(PLAIN, name)) return PLAIN[name];
  // com.maker.product.part reads better as "Maker Product Part".
  if (/^(com|org|net|io|co|app)(\.[\w-]+){2,}$/.test(name)) return name.split('.').slice(1).map((w) => w[0].toUpperCase() + w.slice(1)).join(' ');
  return name;
}

const appByPid = new Map();
async function appNames(pids) {
  const missing = pids.filter((p) => !appByPid.has(p));
  if (missing.length) {
    const out = await run('ps', ['-o', 'pid=,comm=', '-p', missing.join(',')]);
    for (const l of out.split('\n')) {
      const m = l.match(/^\s*(\d+) (.+)$/);
      if (m) appByPid.set(+m[1], appName(m[2]));
    }
    if (appByPid.size > 5000) appByPid.clear();
  }
  return (pid) => appByPid.get(pid);
}

/** Local port to app, for labelling connections. */
export async function socketOwners() {
  const out = await run('lsof', ['-nP', '-i', '-F', 'pPn']);
  const rows = [];
  let pid = 0, proto = '';
  for (const l of out.split('\n')) {
    const v = l.slice(1);
    if (l[0] === 'p') pid = +v;
    else if (l[0] === 'P') proto = v.toLowerCase();
    else if (l[0] === 'n') { const m = v.split('->')[0].match(/:(\d+)$/); if (m) rows.push([`${proto} ${m[1]}`, pid]); }
  }
  const name = await appNames([...new Set(rows.map((r) => r[1]))]);
  return new Map(rows.map(([k, p]) => [k, name(p)]).filter((r) => r[1]));
}

/** One line of nettop: an app with its totals, or a connection belonging to the app above it. */
export function readNettop(line) {
  const c = line.match(/^(tcp|udp|quic)\d? +\S*?[.:](\d+)<->/);
  if (c) return { port: `${c[1] === 'tcp' ? 'tcp' : 'udp'} ${c[2]}` };
  const m = /^(tcp|udp|quic)\d? /.test(line) ? null : line.match(/^(.*)\.(\d+),(\d+),(\d+),?$/);
  return m && { raw: m[1], pid: +m[2], down: +m[3], up: +m[4] };
}

/**
 * Streams per-app transfer amounts, and who owns which local port. Unlike lsof,
 * nettop also names apps that belong to the system.
 */
export function watchApps(onSample, onOwners) {
  let child, stopped = false, timer;
  const start = () => {
    // nettop needs a terminal, or it holds its output back: `script` provides one.
    // It also needs an input that stays open and silent, or it spins at full
    // processor use. `cat` waits on ours, so all of it ends when this app does.
    child = spawn('sh', ['-c', 'cat | exec script -q /dev/null nettop -n -x -d -t external -L 0 -s 2 -J bytes_in,bytes_out'], { stdio: ['pipe', 'pipe', 'ignore'], detached: true });
    child.stdin.on('error', () => {});
    let rest = '', rows = [], ports = [], blocks = 0, last = Date.now();
    child.stdout.on('data', (d) => {
      rest += d;
      const lines = rest.split(/\r?\n/);
      rest = lines.pop();
      for (const l of lines) {
        if (/bytes_in/.test(l)) {
          // The first block holds totals since each app started, not a recent change.
          if (blocks++) { owners(ports); if (blocks > 2) flush(rows, (Date.now() - last) / 1000); }
          rows = []; ports = []; last = Date.now();
          continue;
        }
        const r = readNettop(l);
        if (r?.port) { if (rows.length) ports.push([r.port, rows.at(-1).pid]); } else if (r) rows.push(r);
      }
    });
    child.on('error', () => {});
    child.on('exit', () => { if (!stopped) timer = setTimeout(start, 5000); });
  };
  const owners = async (ports) => {
    const name = await appNames([...new Set(ports.map((p) => p[1]))]);
    onOwners(new Map(ports.map(([k, pid]) => [k, name(pid)]).filter((p) => p[1])));
  };
  const flush = async (rows, secs) => {
    const busy = rows.filter((r) => r.down || r.up);
    const name = busy.length ? await appNames(busy.map((r) => r.pid)) : () => null;
    const apps = new Map();
    for (const r of busy) {
      const k = name(r.pid) ?? r.raw, a = apps.get(k) ?? { app: k, down: 0, up: 0 };
      a.down += r.down; a.up += r.up; apps.set(k, a);
    }
    onSample([...apps.values()], Math.max(1, secs));
  };
  start();
  return () => { stopped = true; clearTimeout(timer); try { process.kill(-child.pid); } catch { /* Already gone. */ } };
}
