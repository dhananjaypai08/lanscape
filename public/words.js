// Numbers, times and plain sentences.
export function bytes(n) {
  if (n < 1000) return `${Math.round(n)} B`;
  for (const u of ['KB', 'MB', 'GB', 'TB']) { n /= 1000; if (n < 999.5 || u === 'TB') return `${n < 9.95 ? n.toFixed(1) : Math.round(n)} ${u}`; }
}
export function rate(bytesPerSec) {
  let n = bytesPerSec * 8;
  if (n < 1000) return `${Math.round(n)} b/s`;
  for (const u of ['kb/s', 'Mb/s', 'Gb/s']) { n /= 1000; if (n < 999.5 || u === 'Gb/s') return `${n < 9.95 ? n.toFixed(1) : Math.round(n)} ${u}`; }
}
export const count = (n) => n.toLocaleString('en-US');
export const some = (n, one, many = one + 's') => `${count(n)} ${n === 1 ? one : many}`;
export const clock = (ts, ms = true) => { const d = new Date(ts * 1000); const t = d.toLocaleTimeString('en-GB'); return ms ? `${t}.${String(Math.floor((ts % 1) * 1000)).padStart(3, '0')}` : t; };
export function ago(ms) {
  const s = (Date.now() - ms) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return some(Math.floor(s / 86400), 'day') + ' ago';
  return new Date(ms).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}
export const latency = (ms) => (ms == null ? 'No ping reply' : ms < 1 ? 'Under 1 ms' : ms < 10 ? `${ms.toFixed(1)} ms` : `${Math.round(ms)} ms`);
export const signalWord = (s) => (s >= -55 ? 'Excellent' : s >= -65 ? 'Good' : s >= -75 ? 'Fair' : 'Weak');

// Traffic kinds, in the fixed color order the palette was checked in.
export const KINDS = [['secure', 'Encrypted web'], ['web', 'Plain web'], ['names', 'Name lookups'], ['upkeep', 'Network upkeep'], ['remote', 'Remote access'], ['tcp', 'Other TCP'], ['udp', 'Other UDP']];
const KIND = { TLS: 'secure', QUIC: 'secure', HTTP: 'web', DNS: 'names', mDNS: 'names', LLMNR: 'names', NBNS: 'names', SSH: 'remote', FTP: 'remote', Telnet: 'remote', TCP: 'tcp', UDP: 'udp', STUN: 'udp' };
export const kindOf = (proto) => KIND[proto] ?? 'upkeep';

const GROUP_NAMES = { '224.0.0.251': 'Everyone (local names)', 'ff02::fb': 'Everyone (local names)', '239.255.255.250': 'Everyone (device discovery)', 'ff02::c': 'Everyone (device discovery)', '255.255.255.255': 'Everyone', 'ff:ff:ff:ff:ff:ff': 'Everyone', '224.0.0.1': 'Everyone', 'ff02::1': 'Everyone', 'ff02::2': 'All routers', '224.0.0.22': 'All routers', 'ff02::16': 'All routers', '224.0.0.252': 'Everyone (Windows names)' };
export const groupName = (ip) => GROUP_NAMES[ip] ?? (/^ff02::1:ff/.test(ip) ? 'Devices nearby' : /\.255$/.test(ip) ? 'Everyone' : /^(22[4-9]|23\d)\./.test(ip) || /^ff[0-9a-f]{2}:/i.test(ip) ? 'A group of devices' : null);

/** One plain sentence about a packet. */
export function explain(r, who) {
  const [, , src, dst, , , proto, size, info] = r, a = who(src), b = who(dst), sni = info.match(/I want (\S+)/)?.[1], asks = info.match(/^Where is (.+?)\?/)?.[1];
  if (asks) return proto === 'mDNS' ? `${a} asked nearby devices about ${asks}.` : `${a} asked ${b} for the address of ${asks}.`;
  if (proto === 'DNS') return /No such name$/.test(info) ? `${a} told ${b} that this name does not exist.` : /(failed|Refused)$/.test(info) ? `${a} could not look up this name for ${b}.` : `${a} answered an address lookup from ${b}.`;
  if (proto === 'mDNS') return `${a} told nearby devices about itself.`;
  if (sni) return `${a} is starting an encrypted connection to ${sni}. The site name is readable, everything after this is not.`;
  if (info.startsWith('Hello back')) return `${a} accepted the encrypted connection from ${b}.`;
  if (proto === 'TLS' || proto === 'QUIC') return `${a} sent ${b} encrypted data. Only the two of them can read it.`;
  if (proto === 'HTTP') return /^\d/.test(info) ? `${a} answered a web request from ${b}, without encryption.` : `${a} made a web request to ${b}, without encryption.`;
  if (proto === 'ARP') return info.startsWith('Who has') ? `${a} is looking for the device that uses ${dst}.` : `${a} told the network which hardware address it uses.`;
  if (info === 'Asking to connect') return `${a} wants to open a connection to ${b}.`;
  if (info === 'Connection accepted') return `${a} agreed to the connection from ${b}.`;
  if (info === 'Connection reset') return `${a} cut off the connection with ${b}. This is normal when an app quits, and a sign of trouble when it repeats.`;
  if (info === 'Closing the connection') return `${a} is done talking to ${b}.`;
  if (info === 'Received, thanks') return `${a} confirmed that data from ${b} arrived.`;
  if (proto === 'DHCP') return 'A device is getting its address from the router.';
  if (proto === 'SSDP') return info.startsWith('Looking') ? `${a} is looking for TVs, speakers and routers nearby.` : `${a} announced itself to nearby devices.`;
  if (info.startsWith('Ping')) return `${a} sent ${b} a ${info.startsWith('Ping reply') ? 'ping reply' : 'ping'}.`;
  return `${a} sent ${size.toLocaleString('en-US')} bytes to ${b}.`;
}
