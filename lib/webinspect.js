'use strict';
/**
 * Client for the OpenText DAST (WebInspect) REST API ("Fortify DAST API" service).
 * Default base URL: http://<host>:8083/webinspect/api/v1
 *
 * Endpoints used (as documented by the product):
 *   GET    /scanner/scans[?Name=&Status=]                list scans
 *   POST   /scanner/scans                                start a scan {settingsName, overrides}
 *   GET    /scanner/scans/{id}?action=GetCurrentStatus   current status
 *   POST   /scanner/scans/{id}?action=pause|continue|stop
 *   GET    /scanner/scans/{id}.fpr                       export results as FPR
 *   DELETE /scanner/scans/{id}
 *   GET    /scanner/settings                             saved scan settings
 *   GET    /securebase/policy                            audit policies
 */
const fs = require('fs');
const http = require('http');
const https = require('https');

const GUID_RE = /^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$/;
const RUNNING = /^(running|pending|starting|queued|notstarted|paused|pausing|stopping)$/i;

class WebInspectError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

class WebInspectClient {
  /** @param {{url:string, authType?:'none'|'basic', user?:string, password?:string, insecure?:boolean}} cfg */
  constructor(cfg) {
    if (!cfg || !cfg.url) throw new WebInspectError('The WebInspect API URL is not configured. An administrator can set it in Admin → Integrations.', 400);
    this.base = new URL(cfg.url.replace(/\/+$/, '') + '/');
    this.cfg = cfg;
  }

  static checkId(id) {
    if (!GUID_RE.test(String(id || ''))) throw new WebInspectError('Invalid WebInspect scan id', 400);
    return String(id).replace(/[{}]/g, '');
  }

  _options(method, rel, headers = {}) {
    const u = new URL(rel.replace(/^\/+/, ''), this.base);
    const h = { Accept: 'application/json', ...headers };
    if (this.cfg.authType === 'basic' && this.cfg.user) {
      h.Authorization = 'Basic ' + Buffer.from(`${this.cfg.user}:${this.cfg.password || ''}`).toString('base64');
    }
    return { u, opts: { method, headers: h, rejectUnauthorized: !this.cfg.insecure, timeout: 120000 } };
  }

  _send(method, rel, { body, timeoutMs = 120000, raw = false, toFile } = {}) {
    const payload = body === undefined ? undefined : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const { u, opts } = this._options(method, rel, payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : { 'Content-Length': 0 });
    opts.timeout = timeoutMs;
    const lib = u.protocol === 'https:' ? https : http;
    return new Promise((resolve, reject) => {
      const r = lib.request(u, opts, res => {
        if (toFile && res.statusCode >= 200 && res.statusCode < 300) {
          const out = fs.createWriteStream(toFile);
          res.pipe(out);
          out.on('finish', () => resolve({ status: res.statusCode, file: toFile, bytes: out.bytesWritten }));
          out.on('error', reject);
          return;
        }
        const chunks = [];
        res.on('data', d => chunks.push(d));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode === 401 || res.statusCode === 403) return reject(new WebInspectError(`WebInspect API refused the request (HTTP ${res.statusCode}). Check the API credentials in Admin → Integrations.`, 502));
          const isHtml = /text\/html/i.test(res.headers['content-type'] || '') || /^\s*<(!doctype|html)/i.test(text);
          if (isHtml && (res.statusCode === 404 || res.statusCode < 300)) {
            return reject(new WebInspectError(`${this.base.origin} answered, but it is not the WebInspect API (HTTP ${res.statusCode} ${u.pathname}). Check the host, port and path in Admin → Integrations — another service may be using this port. The API path normally ends with /webinspect/api/v1.`, 502));
          }
          if (res.statusCode < 200 || res.statusCode >= 300) {
            let msg = text;
            try { const j = JSON.parse(text); msg = j.message || j.Message || j.error || j.ExceptionMessage || text; } catch { msg = text.replace(/<style[\s\S]*?<\/style>/gi, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(); }
            return reject(new WebInspectError(`WebInspect API ${method} ${u.pathname} failed (HTTP ${res.statusCode}): ${String(msg).slice(0, 400)}`, 502));
          }
          if (raw) return resolve(text);
          if (!text) return resolve(null);
          try { resolve(JSON.parse(text)); } catch { resolve(text); }
        });
      });
      r.on('timeout', () => r.destroy(new WebInspectError(`WebInspect API timed out (${u.host})`, 504)));
      r.on('error', e => reject(e instanceof WebInspectError ? e : new WebInspectError(
        e.code === 'ECONNREFUSED' ? `Cannot reach the WebInspect API at ${this.base.origin}. Make sure the "Fortify DAST API" (WebInspect API) service is running and the URL in Admin → Integrations is correct.` : `WebInspect API error: ${e.message}`, 502)));
      if (payload) r.write(payload);
      r.end();
    });
  }

  async ping() {
    const t = Date.now();
    await this._send('GET', 'securebase/policy', { timeoutMs: 15000 });
    return { ok: true, ms: Date.now() - t, url: this.base.href };
  }

  async listScans({ name, status } = {}) {
    const q = new URLSearchParams();
    if (name) q.set('Name', name);
    if (status) q.set('Status', status);
    const r = await this._send('GET', 'scanner/scans' + (q.toString() ? '?' + q : ''));
    return Array.isArray(r) ? r : [];
  }

  async policies() {
    const r = await this._send('GET', 'securebase/policy');
    return Array.isArray(r) ? r : [];
  }

  async settings() {
    try {
      const r = await this._send('GET', 'scanner/settings');
      return Array.isArray(r) ? r : [];
    } catch { return []; }
  }

  /**
   * Start a scan.
   * @param {{settingsName?:string, scanName:string, startUrls?:string[], crawlAuditMode?:string, scanScope?:string,
   *          policyId?:string|number, loginMacro?:string, apiDefinition?:string, apiType?:string,
   *          networkAuth?:{mode:string,user:string,password:string}}} p
   */
  async startScan(p) {
    const overrides = { scanName: p.scanName };
    if (p.apiDefinition) {
      overrides.startOption = 'Api';
      overrides.apiScan = { apiDefinition: p.apiDefinition, type: p.apiType || 'OpenAPI' };
    } else if (p.startUrls && p.startUrls.length) {
      overrides.startOption = 'Url';
      overrides.startUrls = p.startUrls;
    }
    if (p.crawlAuditMode) overrides.crawlAuditMode = p.crawlAuditMode;
    if (p.scanScope) overrides.scanScope = p.scanScope;
    if (p.policyId !== undefined && p.policyId !== '') overrides.policyId = /^\d+$/.test(String(p.policyId)) ? Number(p.policyId) : p.policyId;
    if (p.loginMacro) overrides.loginMacro = p.loginMacro;
    if (p.networkAuth) { overrides.networkAuthenticationMode = p.networkAuth.mode; overrides.networkCredentials = [p.networkAuth.user, p.networkAuth.password]; }
    const r = await this._send('POST', 'scanner/scans', { body: { settingsName: p.settingsName || 'Default', overrides } });
    const id = r && (r.ScanId || r.scanId || r.id);
    if (!id) throw new WebInspectError('WebInspect API did not return a scan id', 502);
    return { scanId: id };
  }

  async status(id) {
    const r = await this._send('GET', `scanner/scans/${WebInspectClient.checkId(id)}?action=GetCurrentStatus`);
    return (r && (r.ScanStatus || r.scanStatus)) || String(r || 'Unknown');
  }

  async control(id, action) {
    if (!['pause', 'continue', 'stop'].includes(action)) throw new WebInspectError('Unknown scan action', 400);
    await this._send('POST', `scanner/scans/${WebInspectClient.checkId(id)}?action=${action}`, { body: '' });
    return { ok: true };
  }

  async remove(id) { await this._send('DELETE', `scanner/scans/${WebInspectClient.checkId(id)}`); return { ok: true }; }

  async downloadFpr(id, file) {
    return this._send('GET', `scanner/scans/${WebInspectClient.checkId(id)}.fpr`, { toFile: file, timeoutMs: 60 * 60 * 1000 });
  }

  /** Poll until the scan leaves a running state. */
  /** Scan log entries ({Level, Type, Message, DateUTC}); secrets such as DB passwords are masked. */
  async scanLog(id) {
    const r = await this._send('GET', `scanner/scans/${WebInspectClient.checkId(id)}/log`, { timeoutMs: 60000 });
    return (Array.isArray(r) ? r : []).map(l => ({ ...l, Message: String(l.Message || '').replace(/(Password|Pwd)=[^;]*/gi, '$1=***') }));
  }

  /** Human-readable reason why a scan stopped, from its log (connectivity, license, errors). */
  async stopReason(id) {
    const log = await this.scanLog(id).catch(() => []);
    const bad = log.filter(l => /error|critical|warn/i.test(l.Level || '') || /Stop|Connectivity|License/i.test(l.Type || ''));
    const conn = log.find(l => /Connectivity/i.test(l.Type || ''));
    let hint = '';
    if (conn) {
      const m = /Server:([^,]+),\s*Error:(.*)$/.exec(conn.Message || '');
      hint = m ? `WebInspect could not reach ${m[1].trim()} (${m[2].trim()}). Check DNS, proxy and firewall settings on the WebInspect API host, or set a proxy in the scan settings.`
        : `WebInspect lost connectivity to the target: ${conn.Message}`;
    }
    return { hint, entries: bad.slice(-15) };
  }

  async waitFor(id, { intervalMs = 30000, timeoutMs = 48 * 3600 * 1000, onStatus, isCancelled } = {}) {
    const end = Date.now() + timeoutMs;
    let last = null;
    for (;;) {
      if (isCancelled && isCancelled()) throw new WebInspectError('Cancelled', 499);
      const st = await this.status(id);
      if (st !== last) { last = st; if (onStatus) onStatus(st); }
      if (!RUNNING.test(String(st).replace(/\s+/g, ''))) return st;
      if (Date.now() > end) throw new WebInspectError(`Timed out waiting for scan ${id} (last status ${st})`, 504);
      await new Promise(r => setTimeout(r, intervalMs));
    }
  }
}

module.exports = { WebInspectClient, WebInspectError, GUID_RE };
