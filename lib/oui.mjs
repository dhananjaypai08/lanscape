// Hardware address to maker, from a list already on this computer.
import fs from 'node:fs';

const SOURCES = ['/opt/homebrew/share/nmap/nmap-mac-prefixes', '/usr/local/share/nmap/nmap-mac-prefixes', '/usr/share/nmap/nmap-mac-prefixes'];
// Enough to be useful when no full list is installed.
const FALLBACK = { '000C29': 'VMware', '005056': 'VMware', '080027': 'Oracle VirtualBox', B827EB: 'Raspberry Pi Foundation', DCA632: 'Raspberry Pi Trading', E45F01: 'Raspberry Pi Trading', '001A11': 'Google', '3C5AB4': 'Google', '0017F2': 'Apple', '001451': 'Apple' };
let table;

function load() {
  table = new Map(Object.entries(FALLBACK));
  const file = SOURCES.find((f) => fs.existsSync(f));
  if (file) for (const l of fs.readFileSync(file, 'utf8').split('\n')) { const i = l.indexOf(' '); if (i > 5 && l[0] !== '#') table.set(l.slice(0, i), l.slice(i + 1)); }
}

export const isRandom = (mac) => !!(parseInt(mac.slice(0, 2), 16) & 2);

export function vendor(mac) {
  if (!table) load();
  const m = mac.replace(/:/g, '').toUpperCase();
  return table.get(m.slice(0, 9)) ?? table.get(m.slice(0, 7)) ?? table.get(m.slice(0, 6)) ?? null;
}
