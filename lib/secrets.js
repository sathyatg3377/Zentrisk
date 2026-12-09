'use strict';
/**
 * Small encrypted secret store for integration credentials (e.g. the WebInspect API account).
 * Values are encrypted with AES-256-GCM. The key comes from ACC_SECRET_KEY (64 hex chars or any
 * passphrase) or, if unset, from a random key file created in the data directory.
 * Secret values are never returned to the browser; the API only reports whether one is set.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class Secrets {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'secrets.json');
    const env = process.env.ACC_SECRET_KEY;
    if (env) {
      this.key = /^[0-9a-f]{64}$/i.test(env) ? Buffer.from(env, 'hex') : crypto.createHash('sha256').update(env).digest();
    } else {
      const keyFile = path.join(dataDir, '.secret-key');
      if (!fs.existsSync(keyFile)) fs.writeFileSync(keyFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
      this.key = Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex');
    }
    this.store = {};
    if (fs.existsSync(this.file)) { try { this.store = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { this.store = {}; } }
  }

  has(name) { return !!this.store[name]; }

  get(name) {
    const e = this.store[name];
    if (!e) return null;
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', this.key, Buffer.from(e.iv, 'base64'));
      d.setAuthTag(Buffer.from(e.tag, 'base64'));
      return Buffer.concat([d.update(Buffer.from(e.data, 'base64')), d.final()]).toString('utf8');
    } catch { return null; }
  }

  set(name, value) {
    if (value === null || value === undefined || value === '') { delete this.store[name]; }
    else {
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', this.key, iv);
      const data = Buffer.concat([c.update(String(value), 'utf8'), c.final()]);
      this.store[name] = { iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64') };
    }
    fs.writeFileSync(this.file, JSON.stringify(this.store, null, 2), { mode: 0o600 });
  }
}

module.exports = { Secrets };
