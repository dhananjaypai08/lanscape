// Finds what is on the local network, without admin rights:
//  1. Nudge every address, so macOS looks each one up and fills its neighbor table.
//  2. Read that table: anything listed answered, even if it ignores pings.
//  3. Ask devices to introduce themselves (Bonjour, UPnP, Windows names, router).
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import net from 'node:net';
import { buildQuery, parseDNS } from './dns.mjs';
import { fromInt, inSubnet, padMac, run } from './system.mjs';
import { isRandom, vendor } from './oui.mjs';
import { PORTS } from './decode.mjs';

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const MAX_HOSTS = 1022;

export function scanRange(n) {
  const size = n.last - n.first - 1;
  if (size <= MAX_HOSTS) return { from: n.first + 1, to: n.last - 1, partial: false };
  // Very large network: stay with the 256 addresses around this computer.
  const base = n.ip.split('.').reduce((a, x) => a * 256 + +x, 0) & ~255;
  return { from: (base >>> 0) + 1, to: (base >>> 0) + 254, partial: true };
}

async function nudge(n, onProgress) {
  const { from, to } = scanRange(n);
  const sock = dgram.createSocket('udp4');
  let sent = 0, refused = 0;
  const total = to - from + 1;
  await new Promise((r) => sock.bind(0, n.ip, r));
  sock.on('error', () => {});
  for (let round = 0; round < 2; round++) {
    for (let a = from; a <= to; a++) {
      const ip = fromInt(a);
      if (ip !== n.ip) sock.send(Buffer.alloc(1), 9, ip, (e) => { sent++; if (e && /EHOSTUNREACH|EPERM|EACCES/.test(e.code) && ip === n.gateway) refused++; });
      if ((a - from) % 32 === 31) { await wait(18); onProgress?.((round * total + a - from) / (total * 2)); }
    }
    await wait(350);
  }
  sock.close();
  return { blocked: refused === 2 };
}

export async function neighbors(n) {
  const out = await run('arp', ['-anl', '-i', n.iface]);
  const list = [];
  for (const l of out.split('\n')) {
    const m = l.match(/^([\d.]+)\s+([0-9a-f:]{11,17})\s+(\S+)\s+(\S+)/i);
    if (!m || !inSubnet(n, m[1])) continue;
    const mac = padMac(m[2]);
    if (mac === 'ff:ff:ff:ff:ff:ff') continue;
    list.push({ ip: m[1], mac, fresh: !/expired|none/.test(m[4]) });
  }
  return list;
}

/** Best of three. Wi-Fi radios nap between packets, so a single reply can read 100 ms high. */
export async function ping(ip) {
  const out = await run('ping', ['-n', '-c', '3', '-i', '0.2', '-W', '900', '-t', '2', ip], { timeout: 3000 });
  const times = [...out.matchAll(/time=([\d.]+) ms/g)].map((m) => +m[1]);
  return times.length ? Math.min(...times) : null;
}

export async function each(list, width, fn) {
  const queue = [...list];
  await Promise.all(Array.from({ length: Math.min(width, queue.length) }, async () => { while (queue.length) await fn(queue.shift()); }));
}

const SERVICES = { '_airplay._tcp': 'AirPlay', '_raop._tcp': 'AirPlay audio', '_googlecast._tcp': 'Google Cast', '_ipp._tcp': 'Printing', '_ipps._tcp': 'Printing', '_printer._tcp': 'Printing', '_pdl-datastream._tcp': 'Printing', '_uscan._tcp': 'Scanning', '_smb._tcp': 'File sharing', '_afpovertcp._tcp': 'File sharing', '_ssh._tcp': 'Remote login', '_sftp-ssh._tcp': 'Remote login', '_rfb._tcp': 'Screen sharing', '_hap._tcp': 'HomeKit', '_homekit._tcp': 'HomeKit', '_matter._tcp': 'Matter', '_companion-link._tcp': 'Apple device link', '_device-info._tcp': 'Device info', '_spotify-connect._tcp': 'Spotify Connect', '_sonos._tcp': 'Sonos', '_androidtvremote2._tcp': 'Android TV', '_amzn-wplay._tcp': 'Fire TV', '_http._tcp': 'Web page', '_workstation._tcp': 'Linux computer', '_apple-mobdev2._tcp': 'iPhone or iPad sync', '_sleep-proxy._udp': 'Sleep proxy', '_meshcop._udp': 'Thread border router', '_hue._tcp': 'Philips Hue', '_esphomelib._tcp': 'ESPHome', '_adb-tls-connect._tcp': 'Android debugging' };

/** Asks over Bonjour. Returns ip -> {name, model, services}. */
export async function askBonjour(n, ips, ms = 2600) {
  const found = new Map();
  const at = (ip) => found.get(ip) ?? found.set(ip, { services: new Set(), model: null, name: null, label: null }).get(ip);
  const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  const asked = new Set();
  const ask = (qs) => {
    const fresh = qs.filter((q) => !asked.has(q.name) && asked.add(q.name));
    for (let i = 0; i < fresh.length; i += 12) sock.send(buildQuery(fresh.slice(i, i + 12), { unicast: true }), 5353, '224.0.0.251', () => {});
  };
  sock.on('error', () => {});
  sock.on('message', (msg, from) => {
    if (!inSubnet(n, from.address) && from.address !== n.ip) return;
    let d;
    try { d = parseDNS(msg); } catch { return; }
    // A device can answer on behalf of a sleeping one: trust the address it gives.
    const own = new Map(d.answers.filter((r) => r.type === 'A').map((r) => [r.name.toLowerCase(), r.data]));
    const host = new Map(d.answers.filter((r) => r.type === 'SRV').map((r) => [r.name.toLowerCase(), r.target.toLowerCase()]));
    for (const r of d.answers) {
      const service = r.name.match(/(_[a-z0-9-]+\._(?:tcp|udp))\.local$/i)?.[1]?.toLowerCase();
      const ip = own.get(host.get(r.name.toLowerCase())) ?? from.address;
      if (r.type === 'PTR' && r.name === '_services._dns-sd._udp.local') ask([{ name: r.data }]);
      else if (r.type === 'PTR' && r.name.endsWith('.in-addr.arpa')) {
        const about = r.name.split('.').slice(0, 4).reverse().join('.');
        at(about).name = r.data.replace(/\.local$/, '');
      } else if (r.type === 'A' && inSubnet(n, r.data)) at(r.data).name ??= r.name.replace(/\.local$/, '');
      else if ((r.type === 'PTR' || r.type === 'SRV') && service && SERVICES[service]) {
        const e = at(ip);
        e.services.add(SERVICES[service]);
        const label = (r.type === 'PTR' ? r.data : r.name).split(`.${service}`)[0].replace(/^[0-9A-F]{12}@/, '');
        if (/airplay|ipp|smb|companion|raop/.test(service) && label && !label.startsWith('_')) e.label ??= label;
      } else if (r.type === 'TXT') {
        const kv = Object.fromEntries(r.txt.map((t) => { const i = t.indexOf('='); return i > 0 ? [t.slice(0, i).toLowerCase(), t.slice(i + 1)] : [t, '']; }));
        const e = at(ip);
        const model = kv.model || kv.md || kv.ty || kv.am || kv.rpmd;
        if (model && !/^\d+(,\d+)*$/.test(model)) e.model ??= model;
        if (kv.fn) e.label = kv.fn;
        if (kv.ci && service === '_hap._tcp') e.category = +kv.ci;
      }
    }
  });
  await new Promise((r) => sock.bind(0, r));
  try { sock.setMulticastInterface(n.ip); sock.setMulticastTTL(255); } catch { /* Interface went away mid-scan. */ }
  ask([{ name: '_services._dns-sd._udp.local' }, ...Object.keys(SERVICES).map((s) => ({ name: s + '.local' }))]);
  await wait(250);
  ask(ips.map((ip) => ({ name: ip.split('.').reverse().join('.') + '.in-addr.arpa' })));
  await wait(ms);
  sock.close();
  return found;
}

/** Asks over UPnP, then reads the description each device points to. */
export async function askUpnp(n, ms = 2200) {
  const found = new Map(), pages = new Map();
  const sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  sock.on('message', (m, from) => {
    const h = Object.fromEntries(m.toString('latin1').split('\r\n').map((l) => { const i = l.indexOf(':'); return [l.slice(0, i).toLowerCase(), l.slice(i + 1).trim()]; }));
    if (!inSubnet(n, from.address)) return;
    if (!found.has(from.address)) found.set(from.address, { server: h.server ?? null });
    // Only follow a link that leads back to the device that sent it.
    try { const u = new URL(h.location); if (u.protocol === 'http:' && u.hostname === from.address) pages.set(from.address, u.href); } catch { /* No link given. */ }
  });
  await new Promise((r) => sock.bind(0, r));
  try { sock.setMulticastInterface(n.ip); } catch { /* Interface went away mid-scan. */ }
  for (const st of ['ssdp:all', 'upnp:rootdevice']) sock.send(`M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ${st}\r\n\r\n`, 1900, '239.255.255.250', () => {});
  await wait(ms);
  sock.close();
  await each([...pages], 8, async ([ip, url]) => {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(1500), redirect: 'error' });
      const xml = (await r.text()).slice(0, 65536);
      const tag = (t) => xml.match(new RegExp(`<${t}>([^<]{1,120})</${t}>`))?.[1].trim().replace(/&amp;/g, '&').replace(/&#39;|&apos;/g, "'") ?? null;
      Object.assign(found.get(ip), { label: tag('friendlyName'), maker: tag('manufacturer'), model: tag('modelName'), kind: xml.match(/<deviceType>urn:[^:]+:device:(\w+)/)?.[1] ?? null });
    } catch { /* The description is optional. */ }
  });
  return found;
}

export async function askWindows(ips, ms = 900) {
  const found = new Map(), sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  sock.on('message', (m, from) => {
    if (m.length < 57 || !(m[2] & 0x80)) return;
    const count = m[56];
    for (let i = 0, o = 57; i < count && o + 18 <= m.length; i++, o += 18) if (m[o + 15] === 0 && !(m[o + 16] & 0x80)) { const s = m.toString('latin1', o, o + 15).trim(); if (/^[\w -]+$/.test(s)) { found.set(from.address, s); break; } }
  });
  await new Promise((r) => sock.bind(0, r));
  const q = Buffer.concat([Buffer.from([0x4c, 0x53, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32]), Buffer.from('CK' + 'A'.repeat(30)), Buffer.from([0, 0, 0x21, 0, 1])]);
  for (const ip of ips) sock.send(q, 137, ip, () => {});
  await wait(ms);
  sock.close();
  return found;
}

/** The router usually remembers the name each device gave when it joined. */
export async function askRouter(n, ips) {
  const found = new Map();
  if (!n.gateway) return found;
  const r = new dns.Resolver({ timeout: 900, tries: 1 });
  r.setServers([n.gateway]);
  await each(ips, 16, async (ip) => { try { const [h] = await r.reverse(ip); if (h) found.set(ip, h.replace(/\.(lan|local|home|localdomain|fritz\.box|home\.arpa)\.?$/i, '')); } catch { /* No name on record. */ } });
  return found;
}

export async function scan(n, onProgress = () => {}) {
  onProgress(0.02, 'Knocking on every address');
  const { blocked } = await nudge(n, (p) => onProgress(0.02 + p * 0.38, 'Knocking on every address'));
  await wait(500);
  const near = await neighbors(n);
  const ips = near.map((x) => x.ip);
  onProgress(0.45, `Asking ${ips.length} devices who they are`);
  const lag = new Map();
  const [bonjour, upnp, windows, router] = await Promise.all([askBonjour(n, ips), askUpnp(n), askWindows(ips), askRouter(n, ips)]);
  // Timed last: the questions above fill the air and would make everyone look slow.
  onProgress(0.85, 'Timing how fast each one answers');
  await each(ips, 8, async (ip) => { lag.set(ip, await ping(ip)); });
  const list = near.map((x) => ({ ...x, latency: lag.get(x.ip) ?? null, bonjour: bonjour.get(x.ip), upnp: upnp.get(x.ip), windows: windows.get(x.ip), router: router.get(x.ip) }));
  return { list, self: bonjour.get(n.ip), blocked: blocked && !near.length, partial: scanRange(n).partial };
}

const APPLE = [[/^MacBook|^Mac\d|^MacStudio/i, 'laptop', 'Mac'], [/^iMac|^Macmini|^MacPro/i, 'desktop', 'Mac'], [/^iPhone/i, 'phone', 'iPhone'], [/^iPad/i, 'tablet', 'iPad'], [/^AppleTV/i, 'tv', 'Apple TV'], [/^AudioAccessory/i, 'speaker', 'HomePod'], [/^Watch/i, 'watch', 'Apple Watch']];
const NAME_RULES = [
  [/iphone|android|pixel[- ]?\d|galaxy|oneplus|redmi|realme|\bvivo\b|\boppo\b|\bpoco\b|phone/i, 'phone'], [/ipad|tablet|\btab\b/i, 'tablet'], [/macbook|laptop|thinkpad|notebook|\bmbp\b|\bmba\b/i, 'laptop'],
  [/imac|mac-?mini|desktop|workstation|\bpc\b/i, 'desktop'], [/apple-?tv|chromecast|\btv\b|bravia|roku|fire-?tv|shield|webos|tizen/i, 'tv'], [/homepod|sonos|echo|speaker|soundbar|nest-?(mini|audio|hub)|google-home/i, 'speaker'],
  [/print|laserjet|officejet|deskjet|epson|brother|canon/i, 'printer'], [/cam(era)?\b|doorbell|\bring\b|nvr/i, 'camera'], [/playstation|\bps[45]\b|xbox|nintendo|switch/i, 'console'], [/watch/i, 'watch'], [/nas\b|synology|diskstation|qnap/i, 'server'], [/raspberry|server|ubuntu|debian/i, 'server'], [/bulb|light|plug|esp[-_]|tasmota|shelly|hue|thermostat|vacuum|roborock/i, 'smart'], [/router|gateway|openwrt|access-?point|\bap\b/i, 'router'],
];
const VENDOR_RULES = [[/hp inc|hewlett|epson|brother|canon|lexmark|kyocera/i, 'printer'], [/sonos|bose|harman/i, 'speaker'], [/espressif|tuya|philips lighting|signify|shelly|lifx|ikea|itead|xiaomi communications|roborock|ecovacs/i, 'smart'], [/hikvision|dahua|reolink|wyze|arlo|ezviz|axis comm/i, 'camera'], [/roku|vizio|tcl|hisense|skyworth/i, 'tv'], [/nintendo|sony interactive/i, 'console'], [/synology|qnap|raspberry|supermicro/i, 'server'], [/tp-link|netgear|ubiquiti|d-link|asustek|mikrotik|aruba|ruckus|cisco|arris|sagemcom|zte|huawei tech|linksys|eero|tenda|syrotech|genexis/i, 'router'], [/intel corp|azurewave|liteon|dell|lenovo|quanta|compal|micro-star|gigabyte/i, 'laptop'], [/oneplus|oppo|vivo mobile|motorola|hmd global|samsung electro/i, 'phone'], [/vmware|virtualbox|parallels|qemu/i, 'vm']];
const HAP = { 2: 'smart', 5: 'smart', 7: 'smart', 8: 'smart', 9: 'smart', 10: 'smart', 17: 'camera', 18: 'camera', 26: 'speaker', 31: 'tv', 33: 'router' };

/** Decides what a device is, and says what the guess is based on. */
export function identify(d, n) {
  const bj = d.bonjour, up = d.upnp, svc = [...(bj?.services ?? [])];
  const make = vendor(d.mac), random = isRandom(d.mac);
  const name = bj?.label || up?.label || d.windows || bj?.name || d.hostname || d.router || null;
  const model = bj?.model || up?.model || null;
  const all = [name, bj?.name, d.hostname, d.router, d.windows].filter(Boolean).join(' ');
  let type = 'unknown', why = 'It has not introduced itself yet';
  const pick = (t, w) => { if (type === 'unknown' && t) { type = t; why = w; } };
  if (d.ip === n.gateway) pick('router', 'It is the address your Mac sends internet traffic to');
  const apple = APPLE.find(([r]) => r.test(model ?? ''));
  if (apple) pick(apple[1], `It says its model is ${model}`);
  if (svc.includes('Printing')) pick('printer', 'It offers printing');
  if (svc.includes('Android TV') || svc.includes('Fire TV') || /MediaRenderer|dial/i.test(up?.kind ?? '')) pick('tv', 'It accepts video from other devices');
  if (svc.includes('Sonos') || (svc.includes('Spotify Connect') && !svc.includes('Google Cast'))) pick('speaker', 'It accepts music from other devices');
  if (bj?.category) pick(HAP[bj.category], 'Its HomeKit category');
  if (/InternetGatewayDevice|WLANAccessPoint/.test(up?.kind ?? '')) pick('router', 'It describes itself as a router');
  for (const [r, t] of NAME_RULES) if (r.test(`${all} ${model ?? ''}`)) { pick(t, `Its name: ${name ?? model}`); break; }
  if (/android/i.test(d.dhcpVendor ?? '')) pick('phone', 'It joined the network as an Android device');
  if (/^MSFT/.test(d.dhcpVendor ?? '') || d.windows) pick('desktop', 'It answers as a Windows computer');
  if (svc.includes('Google Cast')) pick('tv', 'It accepts Google Cast');
  if (svc.includes('Remote login') || svc.includes('File sharing') || svc.includes('Screen sharing')) pick('desktop', 'It shares files or a screen');
  if (svc.includes('HomeKit') || svc.includes('Matter')) pick('smart', 'It is a smart home accessory');
  if (make) for (const [r, t] of VENDOR_RULES) if (r.test(make)) { pick(t, `Its maker, ${make}, mostly makes these`); break; }
  if (random) pick('personal', 'It hides its hardware address, which phones, tablets and laptops do');
  return { name, model, vendor: make ?? (random ? null : up?.maker ?? null), random, type, why, services: svc.filter((s) => s !== 'Device info') };
}

const CHECK = [21, 22, 23, 53, 80, 139, 443, 445, 548, 554, 631, 1883, 3306, 3389, 5000, 5432, 5900, 6379, 7000, 8008, 8009, 8080, 8443, 9100, 32400, 62078];
const RISKY = { 21: 'Sends passwords in the clear', 23: 'Sends passwords in the clear', 3306: 'A database, rarely meant to be reachable', 5432: 'A database, rarely meant to be reachable', 6379: 'A database, often without a password' };

/** Tries a short list of well-known ports on one device. */
export async function checkPorts(ip) {
  const open = [];
  await each(CHECK, 13, (port) => new Promise((done) => {
    const s = net.connect({ host: ip, port });
    const end = (ok) => { s.destroy(); if (ok) open.push({ port, name: PORTS[port] ?? 'Unknown', risk: RISKY[port] ?? null }); done(); };
    s.setTimeout(700, () => end(false));
    s.on('connect', () => end(true)).on('error', () => end(false));
  }));
  return { checked: CHECK.length, open: open.sort((a, b) => a.port - b.port) };
}
