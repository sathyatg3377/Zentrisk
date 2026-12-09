'use strict';
/** Non-secret application settings, editable by administrators. Secrets live in lib/secrets.js. */
const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  appName: 'Zentrisk',
  organization: '',
  reportClassification: 'Confidential',
  sscSession: 'default',
  avSession: 'default',
  sscSessionUser: '', // SSC user the app's session was created with (protects it from deletion/suspension)
  defaultSscUrl: '',
  defaultAviatorUrl: 'https://ams.aviator.fortify.com',
  // Toolchain — only fcli needs to be located; other tools are managed through fcli's tool registry.
  fcliPath: '',
  scClientVersion: 'auto',
  // Source code management (repository import + one-click ScanCentral SAST). Tokens are stored in secrets.
  githubApiUrl: 'https://api.github.com',
  gitlabUrl: 'https://gitlab.com',
  scmInsecure: false,
  // ScanCentral SAST controller override (empty = use the URL configured in SSC). The client auth token is a secret.
  scSastUrl: '',
  scSastInsecure: false,
  // OpenText DAST (WebInspect) REST API
  webinspectUrl: 'http://localhost:8083/webinspect/api/v1',
  webinspectAuth: 'none',
  webinspectUser: '',
  webinspectInsecure: false,
  allowedSourceRoots: [],
  maxUploadMB: 4096,
  maxConcurrentJobs: 4,
};

// Retired: SAST no longer runs sourceanalyzer on this server (ScanCentral SAST sensors do the scanning).
const RETIRED = ['scaPath', 'wiPath', 'scClientHome', 'scaVersion'];
const SESSION_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const VERSION_RE = /^(auto|latest|\d+(\.\d+){0,3})$/;
const URL_RE = /^https?:\/\/[^\s]+$/i;
const truthy = v => v === true || v === 'true' || v === 'on' || v === 1;

class Settings {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'settings.json');
    let stored = {};
    if (fs.existsSync(this.file)) { try { stored = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { /* defaults */ } }
    this.values = { ...DEFAULTS, ...stored };
    for (const k of RETIRED) delete this.values[k];
  }

  get() { return { ...this.values }; }

  update(patch) {
    const v = { ...this.values };
    if (patch.appName !== undefined) v.appName = String(patch.appName).trim().slice(0, 80) || DEFAULTS.appName;
    for (const k of ['organization', 'reportClassification']) if (patch[k] !== undefined) v[k] = String(patch[k]).trim().slice(0, 120);
    for (const k of ['sscSession', 'avSession']) {
      if (patch[k] !== undefined) {
        if (!SESSION_RE.test(patch[k])) throw new Error(`${k} must be 1-64 characters: letters, digits, _ . -`);
        v[k] = patch[k];
      }
    }
    for (const k of ['defaultSscUrl', 'defaultAviatorUrl', 'webinspectUrl', 'githubApiUrl', 'gitlabUrl', 'scSastUrl']) {
      if (patch[k] !== undefined) {
        const s = String(patch[k]).trim().replace(/\/+$/, '');
        if (s && !URL_RE.test(s)) throw new Error(`${k} must be an http(s) URL`);
        v[k] = s;
      }
    }
    if (patch.fcliPath !== undefined) {
      const s = String(patch.fcliPath).trim();
      if (s && !fs.existsSync(s)) throw new Error(`fcli path does not exist on the server: ${s}`);
      v.fcliPath = s;
    }
    if (patch.scClientVersion !== undefined) {
      const s = String(patch.scClientVersion).trim();
      if (s && !VERSION_RE.test(s)) throw new Error('scClientVersion must be auto, latest or a version number such as 26.4');
      v.scClientVersion = s || 'auto';
    }
    if (patch.scmInsecure !== undefined) v.scmInsecure = truthy(patch.scmInsecure);
    if (patch.sscSessionUser !== undefined) v.sscSessionUser = String(patch.sscSessionUser).trim().slice(0, 100);
    if (patch.scSastInsecure !== undefined) v.scSastInsecure = truthy(patch.scSastInsecure);
    if (patch.webinspectAuth !== undefined) {
      if (!['none', 'basic'].includes(patch.webinspectAuth)) throw new Error('WebInspect API authentication must be none or basic');
      v.webinspectAuth = patch.webinspectAuth;
    }
    if (patch.webinspectUser !== undefined) v.webinspectUser = String(patch.webinspectUser).trim().slice(0, 200);
    if (patch.webinspectInsecure !== undefined) v.webinspectInsecure = truthy(patch.webinspectInsecure);
    if (patch.allowedSourceRoots !== undefined) {
      const list = Array.isArray(patch.allowedSourceRoots) ? patch.allowedSourceRoots : String(patch.allowedSourceRoots).split(/\r?\n/);
      v.allowedSourceRoots = list.map(s => String(s).trim()).filter(Boolean).map(s => path.resolve(s));
    }
    if (patch.maxUploadMB !== undefined) v.maxUploadMB = Math.max(1, Math.min(102400, Number(patch.maxUploadMB) || DEFAULTS.maxUploadMB));
    if (patch.maxConcurrentJobs !== undefined) v.maxConcurrentJobs = Math.max(1, Math.min(32, Number(patch.maxConcurrentJobs) || DEFAULTS.maxConcurrentJobs));
    this.values = v;
    fs.writeFileSync(this.file, JSON.stringify(v, null, 2));
    return this.get();
  }
}

module.exports = { Settings, DEFAULTS };
