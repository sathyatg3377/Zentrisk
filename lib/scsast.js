'use strict';
/**
 * ScanCentral SAST controller checks.
 *
 *  GET {ctrl}/rest/v4/public/info  — no authentication; returns {version, authMode}. Proves the controller is up.
 *  GET {ctrl}/rest/v2/ping         — ScanCentral client endpoint; the client auth token is sent in the
 *                                    "fortify-client" header. 401 means the controller rejected the token.
 *
 * The token is only ever sent to the controller URL given here, never logged.
 */
const http = require('http');
const https = require('https');

function get(url, { headers = {}, insecure = false, timeoutMs = 10000 } = {}) {
  const u = new URL(url);
  const lib = u.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const r = lib.request(u, { method: 'GET', headers: { 'User-Agent': 'AppSec-Command-Center', ...headers }, rejectUnauthorized: !insecure, timeout: timeoutMs }, res => {
      let body = '';
      res.on('data', d => { if (body.length < 8000) body += d; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    r.on('timeout', () => r.destroy(new Error(`timed out after ${Math.round(timeoutMs / 1000)}s`)));
    r.on('error', reject);
    r.end();
  });
}

const errText = e => e.message || e.code || (e.errors && e.errors[0] && (e.errors[0].code || e.errors[0].message)) || 'connection failed';
const base = url => String(url || '').trim().replace(/\/+$/, '');

/** Probe the controller; `token` is optional (without it only reachability is checked). */
async function probe(controllerUrl, token, { insecure = false } = {}) {
  const ctrl = base(controllerUrl);
  const out = { url: ctrl || null, reachable: false, version: null, authMode: null, token: token ? 'unknown' : 'missing', error: null };
  if (!ctrl) { out.error = 'No ScanCentral SAST controller URL is known (it is normally configured in SSC under ScanCentral SAST).'; return out; }
  if (!/^https?:\/\//i.test(ctrl)) { out.error = 'Controller URL must start with http:// or https://'; return out; }
  try {
    const r = await get(`${ctrl}/rest/v4/public/info`, { insecure });
    if (r.status === 200) {
      out.reachable = true;
      try { const j = JSON.parse(r.body); out.version = j.version || null; out.authMode = j.authMode || null; } catch { /* older controller */ }
    } else if (r.status === 404) {
      // Older controllers have no v4 info endpoint; fall back to the root page.
      const root = await get(`${ctrl}/`, { insecure });
      out.reachable = root.status < 500;
      if (!out.reachable) out.error = `Controller answered HTTP ${root.status}`;
    } else {
      out.error = `Controller answered HTTP ${r.status} at ${ctrl}`;
    }
  } catch (e) {
    out.error = `Cannot reach the controller at ${ctrl}: ${errText(e)}`;
    return out;
  }
  if (out.reachable && token) {
    try {
      const r = await get(`${ctrl}/rest/v2/ping`, { insecure, headers: { 'fortify-client': token } });
      if (r.status === 401 || r.status === 403) {
        out.token = 'invalid';
        out.error = 'The controller rejected the client auth token. Use the client_auth_token value from the controller\'s config.properties.';
      } else if (r.status < 400 || r.status === 404 || r.status === 405) {
        out.token = 'valid';
      } else {
        out.error = `Token check answered HTTP ${r.status}`;
      }
    } catch (e) { out.error = `Token check failed: ${errText(e)}`; }
  }
  return out;
}

module.exports = { probe, base };
