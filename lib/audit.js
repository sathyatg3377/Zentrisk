'use strict';
/** Append-only audit trail (JSON lines). Every security-relevant action is recorded here. */
const fs = require('fs');
const path = require('path');

const MAX_BYTES = 20 * 1024 * 1024;

class AuditLog {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'audit.log');
  }

  record(entry) {
    const line = JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n';
    try {
      if (fs.existsSync(this.file) && fs.statSync(this.file).size > MAX_BYTES) {
        fs.renameSync(this.file, this.file + '.' + Date.now());
      }
      fs.appendFileSync(this.file, line, { encoding: 'utf8', mode: 0o600 });
    } catch (e) {
      console.error('[audit] failed to write audit log:', e.message);
    }
  }

  /** Return newest-first entries, optionally filtered by a case-insensitive text match. */
  read({ limit = 500, q = '' } = {}) {
    if (!fs.existsSync(this.file)) return [];
    const lines = fs.readFileSync(this.file, 'utf8').split('\n').filter(Boolean);
    const out = [];
    const needle = String(q || '').toLowerCase();
    for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
      if (needle && !lines[i].toLowerCase().includes(needle)) continue;
      try { out.push(JSON.parse(lines[i])); } catch { /* skip corrupt line */ }
    }
    return out;
  }
}

module.exports = { AuditLog };
