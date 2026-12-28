// Remembers devices between runs, separately for each network, so a stranger
// can be told apart from a regular.
import fs from 'node:fs';
import path from 'node:path';

export class Registry {
  constructor(file) {
    this.file = file;
    this.timer = null;
    try { this.data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { this.data = { networks: {} }; }
    this.data.networks ??= {};
    this.data.remotes ??= [];
  }
  network(key) { return (this.data.networks[key] ??= { name: null, baseline: false, devices: {} }); }
  save() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.flush(), 400);
  }
  flush() {
    clearTimeout(this.timer);
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 1), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}
