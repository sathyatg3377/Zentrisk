'use strict';
/**
 * REST API. Every route declares the permission it needs; the dispatcher enforces
 * authentication, RBAC, CSRF protection and audit logging.
 */
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const fcli = require('./fcli');
const tools = require('./tools');
const reports = require('./reports');
const zip = require('./zip');
const scm = require('./scm');
const sastLib = require('./sast');
const scsast = require('./scsast');
const { WebInspectClient } = require('./webinspect');
const { HttpError, sendJson, readJson, sendFile, SECURITY_HEADERS } = require('./http');
const { ROLES, PERMISSIONS } = require('./auth');

const { opt, ident } = fcli;
const CSRF_HEADER = 'x-requested-with';
const CSRF_VALUE = 'acc';
const APP_VERSION = require('../package.json').version || '1.0.0';

module.exports = function createApi({ auth, audit, jobs, settings, secrets, dataDir, secure }) {
  const routes = [];
  const add = (method, pattern, perm, handler, options = {}) => {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
    routes.push({ method, re, keys, perm, handler, options });
  };

  // ---------- folders ----------
  const DIRS = {};
  for (const d of ['uploads', 'packages', 'fpr', 'reports', 'remediations', 'work']) {
    DIRS[d] = path.join(dataDir, d);
    fs.mkdirSync(DIRS[d], { recursive: true });
  }
  const stamp = () => new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '').replace('T', '-');
  const safeName = s => String(s || 'file').replace(/[^\w.\-]+/g, '_').replace(/^\.+/, '').slice(0, 120) || 'file';
  const rel = abs => path.relative(dataDir, abs).replace(/\\/g, '/');

  // ---------- helpers ----------
  const cfg = () => settings.get();
  const paths = () => tools.detect(settings);
  const S = () => opt('--ssc-session', cfg().sscSession);
  const AV = () => opt('--av-session', cfg().avSession);
  const wi = () => {
    const s = cfg();
    return new WebInspectClient({ url: s.webinspectUrl, authType: s.webinspectAuth, user: s.webinspectUser, password: secrets.get('webinspectPassword'), insecure: s.webinspectInsecure });
  };
  const first = x => (Array.isArray(x) ? x[0] : x) || {};
  const str = (v, max = 500) => (v === undefined || v === null ? '' : String(v).trim().slice(0, max));
  const req = (v, name) => { const s = str(v); if (!s) throw new HttpError(400, `${name} is required`); return s; };
  const bool = v => v === true || v === 'true' || v === 'on' || v === 1;

  function checkDir(dir, what = 'Directory') {
    const abs = path.resolve(req(dir, what));
    if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) throw new HttpError(400, `${what} does not exist on the server: ${abs}`);
    const roots = cfg().allowedSourceRoots || [];
    if (roots.length && !roots.some(r => abs === r || abs.startsWith(r + path.sep))) {
      throw new HttpError(403, `${what} is outside the allowed source roots configured by your administrator.`);
    }
    return abs;
  }

  function checkFile(file, what = 'File') {
    const abs = path.resolve(req(file, what));
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) throw new HttpError(400, `${what} does not exist on the server: ${abs}`);
    const inData = abs.startsWith(dataDir + path.sep);
    const roots = cfg().allowedSourceRoots || [];
    if (!inData && roots.length && !roots.some(r => abs.startsWith(r + path.sep))) throw new HttpError(403, `${what} is outside the allowed roots.`);
    return abs;
  }

  function dataFile(relPath) {
    const abs = path.normalize(path.join(dataDir, String(relPath || '')));
    const ok = Object.values(DIRS).some(d => abs.startsWith(d + path.sep));
    if (!ok || !fs.existsSync(abs) || !fs.statSync(abs).isFile()) throw new HttpError(404, 'File not found');
    return abs;
  }

  const record = (c, action, target, details) => audit.record({ user: c.user?.username, ip: c.ip, action, target, details });

  function startJob(c, type, title, params, fn) {
    const job = jobs.create({ type, title, user: c.user.username, params }, fn);
    record(c, 'job.start', type, { jobId: job.id, title, params });
    return { jobId: job.id, job: jobs.summary(job) };
  }

  // ======================================================================
  // Auth
  // ======================================================================
  add('GET', '/api/auth/me', 'public', c => {
    const s = auth.sessionFromRequest(c.req);
    return {
      user: s ? auth.publicUser(s.user) : null,
      perms: s ? auth.perms(s.user) : [],
      appName: cfg().appName,
      organization: cfg().organization,
      classification: cfg().reportClassification,
      version: APP_VERSION,
    };
  });

  add('POST', '/api/auth/login', 'public', (c, b) => {
    try {
      const { sid, user } = auth.login(str(b.username, 64), String(b.password || ''), c.ip);
      c.res.setHeader('Set-Cookie', auth.cookie(sid, secure));
      record({ ...c, user }, 'auth.login', user.username);
      return { user: auth.publicUser(user), perms: auth.perms(user) };
    } catch (e) {
      audit.record({ user: str(b.username, 64), ip: c.ip, action: 'auth.login.failed', details: { reason: e.message } });
      throw e;
    }
  });

  add('POST', '/api/auth/logout', 'any', c => {
    auth.logout(c.session.sid);
    c.res.setHeader('Set-Cookie', auth.clearCookie(secure));
    record(c, 'auth.logout', c.user.username);
    return { ok: true };
  }, { allowMustChange: true });

  add('POST', '/api/auth/password', 'any', (c, b) => {
    auth.changePassword(c.user.username, b.currentPassword, b.newPassword);
    record(c, 'auth.password.change', c.user.username);
    return { ok: true, user: auth.publicUser(c.user) };
  }, { allowMustChange: true });

  // ======================================================================
  // Admin: users, settings, audit log
  // ======================================================================
  add('GET', '/api/admin/roles', 'view', () => ({ roles: Object.entries(ROLES).map(([id, r]) => ({ id, label: r.label, perms: r.perms })), permissions: PERMISSIONS }));
  add('GET', '/api/admin/users', 'admin', () => auth.listUsers());
  add('POST', '/api/admin/users', 'admin', (c, b) => {
    const u = auth.createUser(b);
    record(c, 'user.create', u.username, { role: u.role });
    return u;
  });
  add('PUT', '/api/admin/users/:name', 'admin', (c, b) => {
    const u = auth.updateUser(c.params.name, b);
    record(c, 'user.update', u.username, { role: b.role, disabled: b.disabled, passwordReset: !!b.password });
    return u;
  });
  add('DELETE', '/api/admin/users/:name', 'admin', c => {
    if (c.params.name === c.user.username) throw new HttpError(400, 'You cannot delete your own account.');
    auth.deleteUser(c.params.name);
    record(c, 'user.delete', c.params.name);
    return { ok: true };
  });

  const settingsView = () => ({ settings: cfg(), detected: paths(), secrets: { webinspectPassword: secrets.has('webinspectPassword'), scSastClientAuthToken: secrets.has('scSastClientAuthToken') } });
  add('GET', '/api/admin/settings', 'admin', () => settingsView());
  add('PUT', '/api/admin/settings', 'admin', (c, b) => {
    const { webinspectPassword, clearWebinspectPassword, ...patch } = b || {};
    let s;
    try { s = settings.update(patch); } catch (e) { throw new HttpError(400, e.message); }
    if (clearWebinspectPassword) secrets.set('webinspectPassword', null);
    else if (typeof webinspectPassword === 'string' && webinspectPassword) secrets.set('webinspectPassword', webinspectPassword);
    fcli.setFcliPath(paths().fcliPath);
    jobs.maxConcurrent = s.maxConcurrentJobs;
    toolCache = null;
    record(c, 'settings.update', 'settings', { ...patch, webinspectPassword: webinspectPassword ? '(changed)' : undefined, clearWebinspectPassword: clearWebinspectPassword || undefined });
    return settingsView();
  });
  add('GET', '/api/admin/audit-log', 'admin', c => audit.read({ limit: Math.min(5000, Number(c.query.limit) || 500), q: c.query.q }));

  // ======================================================================
  // System / toolchain
  // ======================================================================
  let toolCache = null;
  add('GET', '/api/system/tools', 'view', async c => {
    if (!toolCache || c.query.refresh || Date.now() - toolCache.at > 5 * 60 * 1000) {
      const [inv, wiPing] = await Promise.all([
        tools.inventory(paths()),
        wi().ping().catch(e => ({ ok: false, error: e.message, url: cfg().webinspectUrl })),
      ]);
      toolCache = { at: Date.now(), data: { ...inv, webinspect: wiPing } };
    }
    return { ...toolCache.data, sscSession: cfg().sscSession, avSession: cfg().avSession, scClientVersion: cfg().scClientVersion };
  });

  // Toolchain management through fcli's tool registry (portable: no machine-specific paths).
  const TOOL_INSTALL = { 'sc-client': 'ScanCentral SAST Client' };
  add('POST', '/api/jobs/tool-install', 'admin', (c, b) => {
    const tool = b.tool;
    if (!TOOL_INSTALL[tool]) throw new HttpError(400, 'Unsupported tool');
    const version = str(b.version) || 'latest';
    if (!/^(latest|\d+(\.\d+){0,3})$/.test(version)) throw new HttpError(400, 'Version must be latest or a version number');
    return startJob(c, 'tool-install', `Install ${TOOL_INSTALL[tool]} ${version}`, { tool, version }, async ctx => {
      const args = ['tool', tool, 'install', opt('--version', version), '-y', '--progress=none'];
      if (tool === 'sc-client' && b.withJre !== false) args.push('--with-jre');
      await ctx.run(args, { timeoutMs: 60 * 60 * 1000 });
      toolCache = null;
      return { tool, version };
    });
  });
  add('POST', '/api/jobs/tool-detect', 'admin', c => startJob(c, 'tool-detect', 'Detect Fortify tools', {}, async ctx => {
    await ctx.run(['tool', 'env', 'init', '--preinstalled', opt('--tools', 'sc-client'), '--progress=none'], { timeoutMs: 30 * 60 * 1000, allowFail: true });
    toolCache = null;
    return tools.inventory(paths());
  }));

  // ======================================================================
  // Fortify connections (fcli sessions)
  // ======================================================================
  add('GET', '/api/fortify/sessions', 'view', async () => {
    const [ssc, aviator] = await Promise.allSettled([
      fcli.json(['ssc', 'session', 'list']),
      fcli.json(['aviator', 'session', 'list']),
    ]);
    const val = r => (r.status === 'fulfilled' ? (Array.isArray(r.value) ? r.value : [r.value]) : []);
    return {
      ssc: val(ssc), aviator: val(aviator),
      sscError: ssc.status === 'rejected' ? ssc.reason.message : null,
      aviatorError: aviator.status === 'rejected' ? aviator.reason.message : null,
      sscSession: cfg().sscSession, avSession: cfg().avSession,
      defaults: { sscUrl: cfg().defaultSscUrl, aviatorUrl: cfg().defaultAviatorUrl },
    };
  });

  // --- SSC session helpers -------------------------------------------------
  // fcli ties ScanCentral SAST to the SSC session: the client auth token can only be supplied when the
  // session is created (env FCLI_DEFAULT_SSC_CLIENT_AUTH_TOKEN). The app therefore stores the token
  // encrypted (secrets: scSastClientAuthToken) and adds it to every SSC sign-in.
  const SC_TOKEN = 'scSastClientAuthToken';

  async function sscSessionInfo() {
    const list = await fcli.json(['ssc', 'session', 'list']);
    const sess = (Array.isArray(list) ? list : [list]).find(x => x && x.name === cfg().sscSession);
    if (!sess) return null;
    const url = String(sess.url || '');
    const ssc = /SSC:\s*([^\n]+)/.exec(url);
    const sc = /SC-SAST:\s*([^\n]+)/.exec(url);
    const scText = sc ? sc[1].trim() : '';
    const tokenInSession = !!sc && !/^N\/A/i.test(scText);
    return {
      name: sess.name, created: sess.created, expires: sess.expires,
      expired: sess.expired === true || /^(yes|true)$/i.test(String(sess.expired)),
      sscUrl: ssc ? ssc[1].trim() : (/^https?:/i.test(url) ? url.trim() : null),
      scSast: scText || null, tokenInSession, controllerUrl: tokenInSession && /^https?:/i.test(scText) ? scText : null,
    };
  }

  let ctrlCache = { at: 0, url: null };
  async function controllerUrlFromSsc() {
    if (Date.now() - ctrlCache.at < 5 * 60 * 1000) return ctrlCache.url;
    let url = null;
    try {
      const conf = await fcli.json(['ssc', 'rest', 'call', '/api/v1/configuration?group=cloudscan', S()], { timeoutMs: 60000 });
      const props = (first(conf).properties || []);
      const p = props.find(x => x.name === 'cloud.ctrl.url');
      url = p && p.value ? String(p.value).trim() : null;
    } catch { /* SSC unreachable or no permission */ }
    ctrlCache = { at: Date.now(), url };
    return url;
  }

  async function sscLogin(c, b, { clientAuthToken, scSastUrl, audit = 'fortify.ssc.login' } = {}) {
    const url = req(b.url, 'SSC URL').replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(url)) throw new HttpError(400, 'SSC URL must start with http:// or https://');
    const args = ['ssc', 'session', 'login', opt('--url', url), S()];
    const env = {};
    if (b.authType === 'token') {
      env.FCLI_DEFAULT_SSC_TOKEN = req(b.token, 'SSC token');
    } else {
      args.push(opt('--user', req(b.user, 'User name')));
      env.FCLI_DEFAULT_SSC_PASSWORD = req(b.password, 'Password');
      if (str(b.expireIn)) args.push(opt('--expire-in', str(b.expireIn, 10)));
    }
    const token = clientAuthToken || secrets.get(SC_TOKEN);
    if (token) env.FCLI_DEFAULT_SSC_CLIENT_AUTH_TOKEN = token;
    const ctrl = scSastUrl || cfg().scSastUrl;
    if (ctrl) args.push(opt('--sc-sast-url', ctrl));
    if (bool(b.insecure)) args.push('-k');
    try {
      const out = await fcli.json(args, { env, timeoutMs: 120000 });
      ctrlCache.at = 0;
      try { settings.update({ sscSessionUser: b.authType === 'token' ? '' : str(b.user, 100) }); } catch { /* ignore */ }
      record(c, audit, url, { session: cfg().sscSession, authType: b.authType || 'password', user: b.user, scanCentral: !!token });
      return { ok: true, session: first(out), scanCentral: !!token };
    } catch (e) {
      record(c, `${audit}.failed`, url, { error: e.message });
      throw e;
    }
  }

  // Connection 1: SSC. Uses the stored ScanCentral client auth token automatically, if one was saved.
  add('POST', '/api/fortify/ssc/login', 'admin', async (c, b) => {
    const token = str(b.clientAuthToken, 2000);
    const res = await sscLogin(c, b, { clientAuthToken: token, scSastUrl: str(b.scSastUrl, 500) });
    if (token) secrets.set(SC_TOKEN, token);
    return res;
  });

  add('GET', '/api/fortify/ssc/check', 'view', async () => {
    const t0 = Date.now();
    const out = { session: null, api: false, error: null, ms: 0 };
    try {
      out.session = await sscSessionInfo();
      if (!out.session) out.error = `No SSC session named "${cfg().sscSession}" — click Connect SSC.`;
      else if (out.session.expired) out.error = 'The SSC session has expired — click Connect SSC to sign in again.';
      else {
        const r = await fcli.json(['ssc', 'rest', 'call', '/api/v1/projects?limit=1&fields=id', S()], { timeoutMs: 60000 });
        out.api = Array.isArray(r) || !!r;
      }
    } catch (e) { out.error = e.message; }
    out.ms = Date.now() - t0;
    out.connected = !!(out.session && !out.session.expired && out.api);
    return out;
  });

  // Connection 2: ScanCentral SAST. Rides on the SSC session, so connecting re-creates that session with the token.
  add('GET', '/api/fortify/scsast/check', 'view', async () => {
    const t0 = Date.now();
    const out = { session: null, storedToken: secrets.has(SC_TOKEN), tokenInSession: false, controller: null, sensors: null, sensorError: null, error: null };
    try { out.session = await sscSessionInfo(); } catch (e) { out.error = e.message; }
    out.tokenInSession = !!(out.session && out.session.tokenInSession);
    const sessionOk = out.session && !out.session.expired;
    const ctrl = cfg().scSastUrl || (out.session && out.session.controllerUrl) || (sessionOk ? await controllerUrlFromSsc() : null);
    out.controller = await scsast.probe(ctrl, secrets.get(SC_TOKEN), { insecure: cfg().scSastInsecure });
    if (sessionOk) {
      try {
        const list = await fcli.json(['sc-sast', 'sensor', 'list', S()], { timeoutMs: 60000 });
        out.sensors = { total: list.length, active: list.filter(x => /active/i.test(pick(x, 'state') || '')).length };
      } catch (e) { out.sensorError = e.message; }
    }
    out.connected = !!(sessionOk && out.tokenInSession && out.controller.reachable && out.controller.token !== 'invalid');
    out.ready = !!(out.connected && out.sensors && out.sensors.active);
    if (!out.error) {
      out.error = !out.session ? 'Connect SSC first — ScanCentral SAST uses the SSC session.'
        : out.session.expired ? 'The SSC session has expired — reconnect SSC or ScanCentral SAST.'
          : !out.controller.reachable ? out.controller.error
            : out.controller.token === 'invalid' ? out.controller.error
              : !out.tokenInSession ? (out.storedToken ? 'A client auth token is saved, but the current SSC session was created without it — click Connect ScanCentral SAST.' : 'No client auth token — click Connect ScanCentral SAST.')
                : out.sensors && !out.sensors.active ? 'Connected, but no ScanCentral SAST sensor is active.' : null;
    }
    out.ms = Date.now() - t0;
    return out;
  });

  add('POST', '/api/fortify/scsast/connect', 'admin', async (c, b) => {
    const token = str(b.clientAuthToken, 2000) || secrets.get(SC_TOKEN);
    if (!token) throw new HttpError(400, 'Client auth token is required (client_auth_token in the controller config.properties).');
    const scSastUrl = str(b.scSastUrl, 500).replace(/\/+$/, '');
    if (scSastUrl && !/^https?:\/\//i.test(scSastUrl)) throw new HttpError(400, 'Controller URL must start with http:// or https://');
    const insecure = bool(b.insecure);
    // Validate the token against the controller before touching the SSC session.
    let ctrl = scSastUrl || cfg().scSastUrl;
    if (!ctrl) { const s = await sscSessionInfo().catch(() => null); if (s && !s.expired) ctrl = s.controllerUrl || await controllerUrlFromSsc(); }
    if (ctrl) {
      const p = await scsast.probe(ctrl, token, { insecure });
      if (!p.reachable) throw new HttpError(400, p.error || `Cannot reach the ScanCentral SAST controller at ${ctrl}`);
      if (p.token === 'invalid') throw new HttpError(400, p.error);
    }
    if (!str(b.url)) { const s = await sscSessionInfo().catch(() => null); b.url = (s && s.sscUrl) || cfg().defaultSscUrl; }
    const res = await sscLogin(c, b, { clientAuthToken: token, scSastUrl, audit: 'fortify.scsast.connect' });
    secrets.set(SC_TOKEN, token);
    const patch = {};
    if (b.scSastUrl !== undefined) patch.scSastUrl = scSastUrl;
    if (b.insecure !== undefined) patch.scSastInsecure = insecure;
    if (Object.keys(patch).length) try { settings.update(patch); } catch (e) { throw new HttpError(400, e.message); }
    const info = await sscSessionInfo().catch(() => null);
    if (info && !info.tokenInSession) throw new HttpError(502, 'Signed in to SSC, but fcli did not enable ScanCentral SAST for the session. Check that ScanCentral SAST is enabled in SSC (Administration → Configuration → ScanCentral SAST).');
    return { ...res, controllerUrl: info && info.controllerUrl };
  });

  add('POST', '/api/fortify/scsast/forget', 'admin', async c => {
    secrets.set(SC_TOKEN, null);
    record(c, 'fortify.scsast.forget', cfg().sscSession);
    return { ok: true, note: 'Saved token removed. The current SSC session keeps ScanCentral access until you reconnect SSC or sign out.' };
  });

  add('POST', '/api/fortify/ssc/logout', 'admin', async c => {
    const out = await fcli.json(['ssc', 'session', 'logout', S()]);
    record(c, 'fortify.ssc.logout', cfg().sscSession);
    return { ok: true, result: out };
  });

  add('POST', '/api/fortify/aviator/login', 'admin', async (c, b) => {
    const url = req(b.url, 'Aviator URL');
    if (!/^https?:\/\//i.test(url)) throw new HttpError(400, 'Aviator URL must start with https://');
    const out = await fcli.json(['aviator', 'session', 'login', opt('--url', url), '--token=env:ACC_AVIATOR_TOKEN', AV()],
      { env: { ACC_AVIATOR_TOKEN: req(b.token, 'Aviator access token') }, timeoutMs: 120000 });
    record(c, 'fortify.aviator.login', url, { session: cfg().avSession });
    return { ok: true, session: first(out) };
  });

  add('POST', '/api/fortify/aviator/logout', 'admin', async c => {
    const out = await fcli.json(['aviator', 'session', 'logout', AV()]);
    record(c, 'fortify.aviator.logout', cfg().avSession);
    return { ok: true, result: out };
  });

  // ======================================================================
  // SSC application versions, artifacts, issues
  // ======================================================================
  add('GET', '/api/appversions', 'view', () => fcli.json(['ssc', 'appversion', 'list', S()]));

  add('POST', '/api/appversions', 'scan', async (c, b) => {
    const app = req(b.application, 'Application name');
    const ver = req(b.version, 'Version name');
    if (app.includes(':') || ver.includes(':')) throw new HttpError(400, 'Application and version names cannot contain ":"');
    const args = ['ssc', 'appversion', 'create', `${app}:${ver}`, '--auto-required-attrs', '--skip-if-exists', S()];
    if (str(b.description)) args.push(opt('--description', str(b.description, 2000)));
    if (str(b.issueTemplate)) args.push(opt('--issue-template', str(b.issueTemplate)));
    if (str(b.copyFrom)) args.push(opt('--copy-from', str(b.copyFrom)));
    const out = await fcli.json(args, { timeoutMs: 180000 });
    record(c, 'ssc.appversion.create', `${app}:${ver}`);
    return first(out);
  });

  add('GET', '/api/appversions/:id', 'view', async c => first(await fcli.json(['ssc', 'appversion', 'get', ident(c.params.id, 'application version id'), S()])));
  add('GET', '/api/appversions/:id/artifacts', 'view', c => fcli.json(['ssc', 'artifact', 'list', opt('--av', ident(c.params.id)), S()]));
  add('GET', '/api/appversions/:id/filtersets', 'view', c => fcli.json(['ssc', 'issue', 'list-filtersets', opt('--av', ident(c.params.id)), S()]));
  add('GET', '/api/appversions/:id/groups', 'view', c => fcli.json(['ssc', 'issue', 'list-groups', opt('--av', ident(c.params.id)), S()]));
  add('GET', '/api/appversions/:id/issue-templates', 'view', () => fcli.json(['ssc', 'issue-template', 'list', S()]));

  add('GET', '/api/appversions/:id/counts', 'view', c => {
    const args = ['ssc', 'issue', 'count', opt('--av', ident(c.params.id)), S()];
    if (str(c.query.by)) args.push(opt('--by', str(c.query.by)));
    if (str(c.query.fs)) args.push(opt('--filterset', str(c.query.fs)));
    return fcli.json(args);
  });

  add('GET', '/api/appversions/:id/issues', 'view', c => {
    const args = ['ssc', 'issue', 'list', opt('--av', ident(c.params.id)), S()];
    if (str(c.query.fs)) args.push(opt('--filterset', str(c.query.fs)));
    if (str(c.query.filter)) args.push(opt('--filter', str(c.query.filter)));
    const include = str(c.query.include).split(',').filter(x => ['visible', 'hidden', 'removed', 'suppressed'].includes(x));
    if (include.length) args.push(opt('--include', include.join(',')));
    const fetch = Math.min(20000, Number(c.query.fetch) || 2000);
    args.push(opt('--fetch', String(fetch)));
    return fcli.json(args, { timeoutMs: 300000 });
  });

  // Source code of a scanned file, as stored in SSC with the FPR (for the vulnerability details view).
  add('GET', '/api/appversions/:id/source', 'view', async c => {
    const avId = ident(c.params.id, 'application version id');
    if (!/^\d+$/.test(avId)) throw new HttpError(400, 'Application version id must be numeric');
    const p = str(c.query.path, 1000);
    if (!p || /["\r\n\0]/.test(p)) throw new HttpError(400, 'Invalid file path');
    const uri = `/api/v1/projectVersions/${avId}/sourceFiles?q=${encodeURIComponent(`path:"${p}"`)}`;
    const f = first(await fcli.json(['ssc', 'rest', 'call', uri, S()], { timeoutMs: 120000 }));
    if (!f || f.fileContent === undefined) throw new HttpError(404, 'The source for this file is not stored in SSC (the FPR may have been uploaded without source).');
    return { path: f.filePath || p, language: f.languageName || '', content: String(f.fileContent || '') };
  });

  // Portfolio summary for the dashboard (cached; refresh with ?refresh=1).
  let portfolioCache = null;
  add('GET', '/api/portfolio/summary', 'view', async c => {
    if (!portfolioCache || c.query.refresh || Date.now() - portfolioCache.at > 5 * 60 * 1000) {
      const data = await reports.collectPortfolio({ runJson: args => fcli.json(args, { timeoutMs: 120000 }), S: S() }, { maxVersions: 500, concurrency: 6 });
      portfolioCache = { at: Date.now(), data };
    }
    return { ...portfolioCache.data, cachedAt: portfolioCache.at };
  });

  add('GET', '/api/appversions/:id/issues/:iid', 'view', async c => first(await fcli.json([
    'ssc', 'issue', 'get', ident(c.params.iid, 'issue id'), opt('--av', ident(c.params.id)), '--embed=details,comments,auditHistory', S(),
  ])));

  add('POST', '/api/appversions/:id/issues/update', 'audit', async (c, b) => {
    const av = ident(c.params.id);
    const ids = [...new Set((Array.isArray(b.issueIds) ? b.issueIds : []).map(x => ident(x, 'issue id')))];
    if (!ids.length) throw new HttpError(400, 'Select at least one issue');
    if (ids.length > 20000) throw new HttpError(400, 'Too many issues in one update (max 20,000)');
    const tagMap = b.customTags && typeof b.customTags === 'object' ? b.customTags : {};
    // A tag with value '' is cleared (fcli: tagName=).
    const tags = Object.entries(tagMap).filter(([k, v]) => str(k) && typeof v === 'string');
    for (const [k, v] of tags) if (/[,=]/.test(String(k)) || /,/.test(String(v))) throw new HttpError(400, `Custom tag "${k}": names and values cannot contain commas`);
    const comment = str(b.comment, 4000);
    // Enforce "requires comment" tags exactly like SSC does.
    if (tags.length && !comment) {
      let defs = [];
      try { defs = await fcli.json(['ssc', 'rest', 'call', `/api/v1/projectVersions/${av}/customTags?fields=name,requiresComment`, S()], { timeoutMs: 60000 }); } catch { /* ignore */ }
      const need = tags.map(([k]) => k).filter(k => (defs || []).some(d => d.name === k && d.requiresComment));
      if (need.length) throw new HttpError(400, `A comment is required when changing ${need.join(', ')}`);
    }
    const base = ['ssc', 'issue', 'update', opt('--av', av), S()];
    if (tags.length) base.push(opt('--custom-tags', tags.map(([k, v]) => `${str(k, 100)}=${str(v, 500)}`).join(',')));
    if (str(b.assignUser)) base.push(opt('--assign-user', str(b.assignUser, 100)));
    if (comment) base.push(opt('--comment', comment));
    if (b.suppress === true || b.suppress === false) base.push(opt('--suppress', String(b.suppress)));
    if (base.length === 5) throw new HttpError(400, 'Nothing to update');
    // Batch large selections to stay well under the Windows command-line limit.
    const results = [];
    for (let i = 0; i < ids.length; i += 250) {
      const chunk = ids.slice(i, i + 250);
      results.push(await fcli.json([...base, opt('--issue-ids', chunk.join(','))], { timeoutMs: 300000 }));
    }
    record(c, ids.length > 1 ? 'ssc.issue.bulk-update' : 'ssc.issue.update', `av:${av}`, { count: ids.length, issueIds: ids.length <= 50 ? ids : undefined, customTags: tagMap, assignUser: b.assignUser, suppress: b.suppress, comment: comment ? '(comment)' : undefined, scope: b.scope });
    return { ok: true, updated: ids.length, batches: results.length };
  });

  add('GET', '/api/appversions/:id/custom-tags', 'view', async c => {
    const tags = await fcli.json(['ssc', 'rest', 'call', `/api/v1/projectVersions/${ident(c.params.id)}/customTags?fields=id,guid,name,valueType,valueList,customTagType,requiresComment,restriction,hidden,extensible`, S()], { timeoutMs: 60000 });
    return (tags || []).filter(t => !t.hidden).map(t => ({
      name: t.name, guid: t.guid, type: t.valueType, requiresComment: !!t.requiresComment, restricted: !!t.restriction, extensible: !!t.extensible,
      values: (t.valueList || []).filter(v => !v.hidden).sort((a, x) => (a.seqNumber ?? a.lookupIndex) - (x.seqNumber ?? x.lookupIndex)).map(v => ({ value: v.lookupValue, description: v.description || '', consideredIssue: v.consideredIssue })),
    }));
  });

  // Version-wide audit activity: every audit change and comment, newest first (one fcli call with embedded history).
  add('GET', '/api/appversions/:id/audit-activity', 'view', async c => {
    const av = ident(c.params.id);
    const days = Math.min(3650, Math.max(1, Number(c.query.days) || 90));
    const since = Date.now() - days * 86400000;
    const issues = await fcli.json(['ssc', 'issue', 'list', opt('--av', av), opt('--include', 'visible,hidden,suppressed,removed'), '--embed=auditHistory,comments', opt('--fetch', '20000'), S()], { timeoutMs: 600000 });
    const out = [];
    for (const i of issues || []) {
      const base = { issueId: i.id, issueName: i.issueName, file: pick(i, 'primaryLocation', 'fullFileName'), line: i.lineNumber, friority: i.friority };
      for (const x of pick(i, '_embed.auditHistory', 'auditHistory') || []) {
        const t = Date.parse(x.auditDateTime);
        if (t >= since) out.push({ ...base, kind: 'change', at: x.auditDateTime, user: x.userName, attribute: x.attributeName, oldValue: x.oldValue, newValue: x.newValue, conflict: !!x.conflict });
      }
      for (const m of pick(i, '_embed.comments', 'comments') || []) {
        const at = m.commentDate || m.createdDate;
        if (Date.parse(at) >= since) out.push({ ...base, kind: 'comment', at, user: m.username || m.userName, comment: String(m.comment || '').slice(0, 2000) });
      }
    }
    out.sort((a, x) => String(x.at).localeCompare(String(a.at)));
    const users = {};
    for (const e of out) users[e.user || 'unknown'] = (users[e.user || 'unknown'] || 0) + 1;
    return { days, total: out.length, issuesTouched: new Set(out.map(e => e.issueId)).size, users, entries: out.slice(0, 5000) };
  });

  add('POST', '/api/artifacts/:id/approve', 'scan', async c => {
    const out = await fcli.json(['ssc', 'artifact', 'approve', ident(c.params.id, 'artifact id'), S()]);
    record(c, 'ssc.artifact.approve', c.params.id);
    return out;
  });

  // ======================================================================
  // Application version management (SSC "Profile" / settings screens)
  // ======================================================================
  const avId = c => { const id = ident(c.params.id, 'application version id'); if (!/^\d+$/.test(id)) throw new HttpError(400, 'Invalid application version id'); return id; };
  // REST call with a JSON body passed through a temp file (no JSON on the command line).
  async function sscRest(method, uri, body) {
    const args = ['ssc', 'rest', 'call', uri, opt('-X', method), S()];
    let file = null;
    if (body !== undefined) {
      file = path.join(DIRS.work, `rest-${crypto.randomUUID()}.json`);
      fs.writeFileSync(file, JSON.stringify(body), { mode: 0o600 });
      args.push(opt('--data', `@@${file}`));
    }
    try { return await fcli.json(args, { timeoutMs: 120000 }); } finally { if (file) fs.rm(file, { force: true }, () => {}); }
  }

  let attrDefCache = { at: 0, defs: null };
  async function attributeDefinitions() {
    if (attrDefCache.defs && Date.now() - attrDefCache.at < 5 * 60 * 1000) return attrDefCache.defs;
    const defs = await fcli.json(['ssc', 'rest', 'call', '/api/v1/attributeDefinitions?limit=-1&fields=id,guid,name,category,type,required,options,description,appEntityType,hidden', S()], { timeoutMs: 120000 });
    attrDefCache = { at: Date.now(), defs: (defs || []).filter(d => d.appEntityType !== 'PROJECT' && !d.hidden) };
    return attrDefCache.defs;
  }

  add('GET', '/api/appversions/:id/attributes', 'view', async c => {
    const id = avId(c);
    const [defs, vals] = await Promise.all([attributeDefinitions(), fcli.json(['ssc', 'rest', 'call', `/api/v1/projectVersions/${id}/attributes`, S()], { timeoutMs: 120000 })]);
    const byDef = new Map((vals || []).map(v => [v.attributeDefinitionId, v]));
    return defs.map(d => {
      const v = byDef.get(d.id) || {};
      return {
        id: d.id, guid: d.guid, name: d.name, category: d.category, type: d.type, required: !!d.required, description: d.description || '',
        options: (d.options || []).filter(o => !o.hidden).map(o => ({ guid: o.guid, name: o.name, description: o.description || '' })),
        value: d.type === 'SENSITIVE_TEXT' ? null : v.value ?? null, hasValue: v.value !== null && v.value !== undefined && v.value !== '', values: (v.values || []).map(x => x.guid),
        readOnly: d.type === 'SENSITIVE_TEXT' || d.type === 'FILE',
      };
    }).sort((a, b) => String(a.category).localeCompare(String(b.category)) || a.name.localeCompare(b.name));
  });

  add('PUT', '/api/appversions/:id/attributes', 'manage', async (c, b) => {
    const id = avId(c);
    const defs = new Map((await attributeDefinitions()).map(d => [d.id, d]));
    const out = [];
    for (const a of Array.isArray(b.attributes) ? b.attributes : []) {
      const d = defs.get(Number(a.id));
      if (!d) throw new HttpError(400, `Unknown attribute ${a.id}`);
      if (d.type === 'SENSITIVE_TEXT' || d.type === 'FILE') throw new HttpError(400, `${d.name} (${d.type === 'FILE' ? 'file' : 'sensitive'} attribute) cannot be changed from this app`);
      const guids = new Set((d.options || []).map(o => o.guid));
      if (d.type === 'SINGLE' || d.type === 'MULTIPLE') {
        let vs = (Array.isArray(a.values) ? a.values : [a.values]).filter(Boolean).map(String);
        for (const g of vs) if (!guids.has(g)) throw new HttpError(400, `"${g}" is not a valid value for ${d.name}`);
        if (d.type === 'SINGLE') vs = vs.slice(0, 1);
        if (d.required && !vs.length) throw new HttpError(400, `${d.name} is required`);
        out.push({ attributeDefinitionId: d.id, values: vs.map(g => ({ guid: g })), value: null });
      } else {
        let v = a.value === undefined || a.value === null ? '' : String(a.value).trim();
        if (d.type === 'INTEGER' && v && !/^-?\d{1,18}$/.test(v)) throw new HttpError(400, `${d.name} must be a whole number`);
        if (d.type === 'DATE' && v && !/^\d{4}-\d{2}-\d{2}$/.test(v)) throw new HttpError(400, `${d.name} must be a date (YYYY-MM-DD)`);
        if (d.type === 'BOOLEAN' && v && !/^(true|false)$/.test(v)) throw new HttpError(400, `${d.name} must be true or false`);
        v = v.slice(0, d.type === 'LONG_TEXT' ? 8000 : 2000);
        if (d.required && !v) throw new HttpError(400, `${d.name} is required`);
        out.push({ attributeDefinitionId: d.id, values: null, value: v || null });
      }
    }
    if (!out.length) throw new HttpError(400, 'Nothing to update');
    const res = await sscRest('PUT', `/api/v1/projectVersions/${id}/attributes`, out);
    record(c, 'ssc.appversion.attributes', `av:${id}`, { attributes: out.map(x => x.attributeDefinitionId) });
    return { ok: true, result: res };
  });

  add('PUT', '/api/appversions/:id', 'manage', async (c, b) => {
    const id = avId(c);
    const args = ['ssc', 'appversion', 'update', id, S()];
    const changes = {};
    if (str(b.name)) { if (str(b.name).includes(':')) throw new HttpError(400, 'Version name cannot contain ":"'); args.push(opt('--name', str(b.name, 255))); changes.name = str(b.name, 255); }
    if (b.description !== undefined) { args.push(opt('--description', str(b.description, 2000))); changes.description = true; }
    if (b.active === true || b.active === false) { args.push(opt('--active', String(b.active))); changes.active = b.active; }
    if (str(b.issueTemplate)) { args.push(opt('--issue-template', str(b.issueTemplate, 255))); changes.issueTemplate = str(b.issueTemplate, 255); }
    if (args.length === 5) throw new HttpError(400, 'Nothing to update');
    const out = await fcli.json(args, { timeoutMs: 120000 });
    record(c, 'ssc.appversion.update', `av:${id}`, changes);
    return first(out);
  });

  add('GET', '/api/appversions/:id/access', 'view', async c => {
    const id = avId(c);
    const fields = 'id,entityName,displayName,firstName,lastName,email,isLdap,type,ldapType';
    const assigned = await fcli.json(['ssc', 'rest', 'call', `/api/v1/projectVersions/${id}/authEntities?fields=${fields}`, S()], { timeoutMs: 120000 });
    let all = null;
    if (auth.can(c.user, 'manage')) { try { all = await fcli.json(['ssc', 'rest', 'call', `/api/v1/authEntities?limit=-1&fields=${fields}`, S()], { timeoutMs: 120000 }); } catch { /* no permission in SSC */ } }
    return { assigned: assigned || [], all };
  });

  add('PUT', '/api/appversions/:id/access', 'manage', async (c, b) => {
    const id = avId(c);
    const ids = v => (Array.isArray(v) ? v : []).map(x => String(x)).filter(x => /^\d{1,10}$/.test(x));
    const addIds = ids(b.add), rm = ids(b.remove);
    if (!addIds.length && !rm.length) throw new HttpError(400, 'Nothing to change');
    const args = ['ssc', 'appversion', 'update', id, S()];
    if (addIds.length) args.push(opt('--add-users', addIds.join(',')));
    if (rm.length) args.push(opt('--rm-users', rm.join(',')));
    await fcli.json(args, { timeoutMs: 120000 });
    record(c, 'ssc.appversion.access', `av:${id}`, { add: addIds, remove: rm });
    return { ok: true };
  });

  add('DELETE', '/api/artifacts/:id', 'manage', async c => {
    const aid = ident(c.params.id, 'artifact id');
    const out = await fcli.json(['ssc', 'artifact', 'delete', aid, S()], { timeoutMs: 180000 });
    record(c, 'ssc.artifact.delete', aid);
    return { ok: true, result: out };
  });

  add('POST', '/api/appversions/:id/delete', 'manage', async (c, b) => {
    const id = avId(c);
    const v = first(await fcli.json(['ssc', 'appversion', 'get', id, S()]));
    const name = `${pick(v, 'project.name', 'application.name', 'applicationName') || ''}:${v.name || ''}`;
    if (str(b && b.confirm, 600) !== name) throw new HttpError(400, `Type the full name "${name}" to confirm`);
    const out = await fcli.json(['ssc', 'appversion', 'delete', id, S()], { timeoutMs: 300000 });
    record(c, 'ssc.appversion.delete', name, { id });
    return { ok: true, result: out };
  });

  // ======================================================================
  // SSC access control: users, roles, tokens (replaces SSC Administration → Users / Tokens)
  // Passwords are passed to fcli through FCLI_DEFAULT_SSC_PASSWORD only; token values are never logged.
  // ======================================================================
  const userSpec = v => ident(v, 'user');
  // Refuse to delete or suspend the SSC account this app's own session uses.
  async function guardSessionUser(id, what) {
    const me = cfg().sscSessionUser;
    if (!me) return;
    const users = await fcli.json(['ssc', 'ac', 'list-users', S()], { timeoutMs: 120000 });
    const u = (users || []).find(x => String(x.id) === String(id) || x.entityName === id);
    if (u && u.entityName.toLowerCase() === me.toLowerCase()) throw new HttpError(409, `${u.entityName} is the SSC account this app is signed in with. ${what} it would disconnect the app from SSC — reconnect SSC as another administrator first.`);
  }
  const roleList = v => (Array.isArray(v) ? v : []).map(x => ident(x, 'role')).join(',');
  const EXPIRE_RE = /^\d{1,4}[mhd]$/;
  const credEnv = b => ({ FCLI_DEFAULT_SSC_PASSWORD: req(b.password, 'SSC password') });
  const credArgs = b => [opt('--user', req(b.user, 'SSC user name')), S()];

  add('GET', '/api/ssc/users', 'admin', () => fcli.json(['ssc', 'ac', 'list-users', S()], { timeoutMs: 120000 }));
  add('GET', '/api/ssc/roles', 'admin', () => fcli.json(['ssc', 'ac', 'list-roles', S()], { timeoutMs: 120000 }));
  add('GET', '/api/ssc/token-definitions', 'admin', () => fcli.json(['ssc', 'ac', 'list-token-definitions', S()], { timeoutMs: 120000 }));

  add('POST', '/api/ssc/users', 'admin', async (c, b) => {
    const username = req(b.username, 'User name');
    if (!/^[A-Za-z0-9._@-]{1,100}$/.test(username)) throw new HttpError(400, 'User name may use letters, digits and . _ @ - only');
    const args = ['ssc', 'ac', 'create-local-user', opt('--username', username), S()];
    if (str(b.firstName)) args.push(opt('--firstname', str(b.firstName, 100)));
    if (str(b.lastName)) args.push(opt('--lastname', str(b.lastName, 100)));
    if (str(b.email)) { if (!/^[^\s@]+@[^\s@]+$/.test(str(b.email))) throw new HttpError(400, 'Email address is not valid'); args.push(opt('--email', str(b.email, 200))); }
    const roles = roleList(b.roles);
    if (roles) args.push(opt('--roles', roles));
    if (bool(b.passwordNeverExpires)) args.push('--pne');
    if (bool(b.requirePasswordChange)) args.push('--rpc');
    if (bool(b.suspended)) args.push('--suspend');
    const out = await fcli.json(args, { env: { FCLI_DEFAULT_SSC_PASSWORD: req(b.password, 'Initial password') }, timeoutMs: 120000 });
    record(c, 'ssc.user.create', username, { roles, requirePasswordChange: bool(b.requirePasswordChange) });
    return first(out);
  });

  add('PUT', '/api/ssc/users/:id', 'admin', async (c, b) => {
    const id = userSpec(c.params.id);
    if (b.suspended === true) await guardSessionUser(id, 'Suspending');
    const args = ['ssc', 'ac', 'update-local-user', id, S()];
    const changes = {};
    for (const [k, o, max] of [['firstName', '--firstname', 100], ['lastName', '--lastname', 100]]) if (b[k] !== undefined) { args.push(opt(o, str(b[k], max))); changes[k] = true; }
    if (b.email !== undefined) { if (str(b.email) && !/^[^\s@]+@[^\s@]+$/.test(str(b.email))) throw new HttpError(400, 'Email address is not valid'); args.push(opt('--email', str(b.email, 200))); changes.email = true; }
    if (Array.isArray(b.roles)) { const r = roleList(b.roles); if (!r) throw new HttpError(400, 'A user needs at least one role'); args.push(opt('--roles', r)); changes.roles = r; }
    for (const [k, o] of [['passwordNeverExpires', '--pne'], ['requirePasswordChange', '--rpc'], ['suspended', '--suspend']]) if (b[k] === true || b[k] === false) { args.push(`${o}=${b[k]}`); changes[k] = b[k]; }
    const env = {};
    if (str(b.password)) { env.FCLI_DEFAULT_SSC_PASSWORD = str(b.password, 500); args.push('--password'); changes.password = '(reset)'; }
    if (args.length === 5) throw new HttpError(400, 'Nothing to update');
    const out = await fcli.json(args, { env, timeoutMs: 120000 });
    record(c, 'ssc.user.update', id, changes);
    return first(out);
  });

  add('POST', '/api/ssc/users/:id/delete', 'admin', async (c, b) => {
    const id = userSpec(c.params.id);
    if (str(b && b.confirm, 200) !== id) throw new HttpError(400, 'Confirmation does not match the user');
    await guardSessionUser(id, 'Deleting');
    const out = await fcli.json(['ssc', 'ac', 'delete-user', id, S()], { timeoutMs: 120000 });
    record(c, 'ssc.user.delete', id);
    return { ok: true, result: out };
  });

  // Tokens: SSC requires user name + password for every token operation (no session token).
  add('POST', '/api/ssc/tokens/list', 'admin', async (c, b) => {
    const out = await fcli.json(['ssc', 'ac', 'list-tokens', ...credArgs(b)], { env: credEnv(b), timeoutMs: 120000 });
    return (out || []).map(t => { const { token, restToken, ...rest } = t; return rest; });
  });

  add('POST', '/api/ssc/tokens/create', 'admin', async (c, b) => {
    const type = ident(req(b.type, 'Token type'), 'token type');
    const args = ['ssc', 'ac', 'create-token', type, ...credArgs(b)];
    if (str(b.description)) args.push(opt('--description', str(b.description, 500)));
    if (str(b.expireIn)) { if (!EXPIRE_RE.test(str(b.expireIn))) throw new HttpError(400, 'Expiry must look like 30m, 12h or 90d'); args.push(opt('--expire-in', str(b.expireIn))); }
    const t = first(await fcli.json(args, { env: credEnv(b), timeoutMs: 120000 }));
    record(c, 'ssc.token.create', type, { id: t.id, owner: b.user, description: str(b.description, 200), expires: t.terminalDate });
    return { id: t.id, type: t.type || type, terminalDate: t.terminalDate, description: t.description, token: t.restToken || t.token, decodedToken: t.restToken && t.token !== t.restToken ? t.token : undefined };
  });

  add('POST', '/api/ssc/tokens/update', 'admin', async (c, b) => {
    const id = ident(req(b.id, 'Token id'), 'token id');
    const args = ['ssc', 'ac', 'update-token', id, ...credArgs(b)];
    if (b.description !== undefined) args.push(opt('--description', str(b.description, 500)));
    if (str(b.expireIn)) { if (!EXPIRE_RE.test(str(b.expireIn))) throw new HttpError(400, 'Expiry must look like 30m, 12h or 90d'); args.push(opt('--expire-in', str(b.expireIn))); }
    const out = await fcli.json(args, { env: credEnv(b), timeoutMs: 120000 });
    record(c, 'ssc.token.update', id, { owner: b.user });
    const { token, restToken, ...rest } = first(out);
    return rest;
  });

  add('POST', '/api/ssc/tokens/revoke', 'admin', async (c, b) => {
    const ids = (Array.isArray(b.ids) ? b.ids : []).map(x => String(x)).filter(x => /^\d{1,12}$/.test(x));
    if (!ids.length) throw new HttpError(400, 'Choose at least one token');
    const out = await fcli.json(['ssc', 'ac', 'revoke-token', ids.join(','), ...credArgs(b)], { env: credEnv(b), timeoutMs: 120000 });
    record(c, 'ssc.token.revoke', ids.join(','), { owner: b.user });
    return { ok: true, result: (out || []).map(t => { const { token, restToken, ...rest } = t; return rest; }) };
  });

  // ======================================================================
  // SSC configuration: issue templates, custom tags, attribute definitions (SSC Administration → Templates)
  // ======================================================================
  const noComma = (v, what) => { const s = str(v, 200); if (!s) throw new HttpError(400, `${what} cannot be empty`); if (s.includes(',')) throw new HttpError(400, `${what} cannot contain commas`); return s; };
  const tagNames = v => (Array.isArray(v) ? v : []).map(x => noComma(x, 'Custom tag'));

  // ---- Issue templates
  add('GET', '/api/ssc/issue-templates', 'admin', async () => {
    const [list, tags] = await Promise.all([
      fcli.json(['ssc', 'issue-template', 'list', S()], { timeoutMs: 120000 }),
      fcli.json(['ssc', 'custom-tag', 'list', S()], { timeoutMs: 120000 }).catch(() => []),
    ]);
    const byId = new Map((tags || []).map(t => [String(t.id), t.name]));
    // The list endpoint usually leaves customTagIds empty; ask SSC per template (in parallel) when it does.
    return Promise.all((list || []).map(async t => {
      let tagNames = (t.customTagIds || []).map(id => byId.get(String(id)) || `#${id}`);
      if (!t.customTagIds) {
        tagNames = await fcli.json(['ssc', 'custom-tag', 'list', opt('--issue-template', t.id), S()], { timeoutMs: 60000 })
          .then(r => (r || []).map(x => x.name)).catch(() => []);
      }
      return { ...t, tagNames };
    }));
  });
  add('GET', '/api/ssc/issue-templates/:id/tags', 'admin', c => fcli.json(['ssc', 'custom-tag', 'list', opt('--issue-template', ident(c.params.id, 'issue template')), S()], { timeoutMs: 120000 }));

  add('POST', '/api/ssc/issue-templates', 'admin', async (c, b) => {
    const file = uploaded(b.upload);
    if (!/\.xml$/i.test(file)) throw new HttpError(400, 'Issue templates are XML files (ProjectTemplate.xml)');
    const name = req(b.name, 'Template name');
    const args = ['ssc', 'issue-template', 'create', opt('--name', str(name, 200)), opt('--file', file), S()];
    if (str(b.description)) args.push(opt('--description', str(b.description, 2000)));
    if (bool(b.setDefault)) args.push('--set-as-default');
    try {
      const out = await fcli.json(args, { timeoutMs: 180000 });
      record(c, 'ssc.issue-template.create', name, { setDefault: bool(b.setDefault) });
      return first(out);
    } finally { fs.rm(file, { force: true }, () => {}); }
  });

  add('PUT', '/api/ssc/issue-templates/:id', 'admin', async (c, b) => {
    const id = ident(c.params.id, 'issue template');
    const args = ['ssc', 'issue-template', 'update', id, S()];
    const changes = {};
    if (str(b.name)) { args.push(opt('--name', str(b.name, 200))); changes.name = str(b.name, 200); }
    if (b.description !== undefined) { args.push(opt('--description', str(b.description, 2000))); changes.description = true; }
    if (bool(b.setDefault)) { args.push('--set-as-default'); changes.setDefault = true; }
    const addT = tagNames(b.addTags), rmT = tagNames(b.removeTags);
    if (addT.length) { args.push(opt('--add-tags', addT.join(','))); changes.addTags = addT; }
    if (rmT.length) { args.push(opt('--rm-tags', rmT.join(','))); changes.removeTags = rmT; }
    if (args.length === 5) throw new HttpError(400, 'Nothing to update');
    const out = await fcli.json(args, { timeoutMs: 120000 });
    record(c, 'ssc.issue-template.update', id, changes);
    return first(out);
  });

  add('GET', '/api/ssc/issue-templates/:id/download', 'admin', async c => {
    const id = ident(c.params.id, 'issue template');
    const file = path.join(DIRS.work, `template-${crypto.randomUUID()}.xml`);
    await fcli.json(['ssc', 'issue-template', 'download', id, opt('--file', file), '--progress=none', S()], { timeoutMs: 180000 });
    if (!fs.existsSync(file)) throw new HttpError(502, 'SSC did not return the template file');
    sendFile(c.res, file, `${id}.xml`);
    c.res.on('close', () => fs.rm(file, { force: true }, () => {}));
  }, { raw: true });

  add('POST', '/api/ssc/issue-templates/:id/delete', 'admin', async (c, b) => {
    const id = ident(c.params.id, 'issue template');
    if (str(b && b.confirm, 300) !== id) throw new HttpError(400, 'Confirmation does not match the template id');
    const out = await fcli.json(['ssc', 'issue-template', 'delete', id, S()], { timeoutMs: 120000 });
    record(c, 'ssc.issue-template.delete', id);
    return { ok: true, result: out };
  });

  // ---- Custom tags
  add('GET', '/api/ssc/custom-tags', 'manage', () => fcli.json(['ssc', 'custom-tag', 'list', S()], { timeoutMs: 120000 }));

  const tagFlags = (b, args) => {
    for (const [k, o] of [['extensible', 'extensible'], ['hidden', 'hidden'], ['requiresComment', 'requires-comment'], ['restricted', 'restricted']]) {
      if (b[k] === true) args.push(`--${o}`); else if (b[k] === false) args.push(`--no-${o}`);
    }
  };
  add('POST', '/api/ssc/custom-tags', 'admin', async (c, b) => {
    const name = noComma(b.name, 'Tag name');
    const type = ['LIST', 'TEXT', 'DATE', 'DECIMAL'].includes(b.type) ? b.type : 'LIST';
    const args = ['ssc', 'custom-tag', 'create', name, opt('--type', type), S()];
    if (str(b.description)) args.push(opt('--description', str(b.description, 2000)));
    if (type === 'LIST') {
      const values = [...new Set((Array.isArray(b.values) ? b.values : []).map(v => noComma(v, 'Value')))];
      if (!values.length) throw new HttpError(400, 'A list tag needs at least one value');
      args.push(opt('--values', values.join(',')));
    }
    tagFlags(b, args);
    const out = await fcli.json(args, { timeoutMs: 120000 });
    record(c, 'ssc.custom-tag.create', name, { type });
    return first(out);
  });

  add('PUT', '/api/ssc/custom-tags/:id', 'admin', async (c, b) => {
    const id = ident(c.params.id, 'custom tag');
    const args = ['ssc', 'custom-tag', 'update', id, S()];
    const changes = {};
    if (str(b.name)) { args.push(opt('--name', noComma(b.name, 'Tag name'))); changes.name = str(b.name, 200); }
    if (b.description !== undefined) { args.push(opt('--description', str(b.description, 2000))); changes.description = true; }
    const addV = [...new Set((Array.isArray(b.addValues) ? b.addValues : []).map(v => noComma(v, 'Value')))];
    const rmV = [...new Set((Array.isArray(b.removeValues) ? b.removeValues : []).map(v => noComma(v, 'Value')))];
    if (addV.length) { args.push(opt('--add-values', addV.join(','))); changes.addValues = addV; }
    if (rmV.length) { args.push(opt('--rm-values', rmV.join(','))); changes.removeValues = rmV; }
    const before = args.length;
    tagFlags(b, args);
    if (args.length > before) changes.flags = true;
    if (args.length === 5) throw new HttpError(400, 'Nothing to update');
    const out = await fcli.json(args, { timeoutMs: 120000 });
    record(c, 'ssc.custom-tag.update', id, changes);
    return first(out);
  });

  add('POST', '/api/ssc/custom-tags/:id/delete', 'admin', async (c, b) => {
    const id = ident(c.params.id, 'custom tag');
    if (str(b && b.confirm, 200) !== id) throw new HttpError(400, 'Confirmation does not match the tag');
    const out = await fcli.json(['ssc', 'custom-tag', 'delete', id, S()], { timeoutMs: 120000 });
    record(c, 'ssc.custom-tag.delete', id);
    return { ok: true, result: out };
  });

  // Custom tags on an application version (version-specific tag set)
  add('PUT', '/api/appversions/:id/custom-tags', 'manage', async (c, b) => {
    const id = avId(c);
    const addT = tagNames(b.add), rmT = tagNames(b.remove);
    if (!addT.length && !rmT.length) throw new HttpError(400, 'Nothing to change');
    const args = ['ssc', 'appversion', 'update', id, S()];
    if (addT.length) args.push(opt('--add-tags', addT.join(',')));
    if (rmT.length) args.push(opt('--rm-tags', rmT.join(',')));
    await fcli.json(args, { timeoutMs: 120000 });
    record(c, 'ssc.appversion.custom-tags', `av:${id}`, { add: addT, remove: rmT });
    return { ok: true };
  });

  // ---- Attribute definitions (fcli can only list them; create/update/delete use the SSC REST API)
  const ATTR_TYPES = ['SINGLE', 'MULTIPLE', 'TEXT', 'LONG_TEXT', 'INTEGER', 'BOOLEAN', 'DATE'];
  const ATTR_CATS = ['TECHNICAL', 'BUSINESS', 'ORGANIZATION', 'DYNAMIC_SCAN_REQUEST'];
  add('GET', '/api/ssc/attribute-definitions', 'admin', async () => {
    attrDefCache.at = 0;
    return fcli.json(['ssc', 'rest', 'call', '/api/v1/attributeDefinitions?limit=-1', S()], { timeoutMs: 120000 });
  });

  const cleanOptions = list => (Array.isArray(list) ? list : []).map((o, i) => {
    const name = str(o && o.name, 200);
    if (!name) throw new HttpError(400, 'Option names cannot be empty');
    return { name, description: str(o.description, 1000), index: i, hidden: !!o.hidden, ...(o.guid ? { guid: str(o.guid, 200) } : {}) };
  });

  add('POST', '/api/ssc/attribute-definitions', 'admin', async (c, b) => {
    const name = req(b.name, 'Attribute name');
    const type = ATTR_TYPES.includes(b.type) ? b.type : null;
    const category = ATTR_CATS.includes(b.category) ? b.category : null;
    if (!type || !category) throw new HttpError(400, 'Choose a valid type and category');
    const body = { name: str(name, 200), description: str(b.description, 2000), type, category, required: bool(b.required), hidden: false, appEntityType: 'PROJECT_VERSION', hasDefault: false };
    if (type === 'SINGLE' || type === 'MULTIPLE') {
      body.options = cleanOptions(b.options);
      if (!body.options.length) throw new HttpError(400, 'A list attribute needs at least one option');
    }
    const out = await sscRest('POST', '/api/v1/attributeDefinitions', body);
    attrDefCache.at = 0;
    record(c, 'ssc.attribute-definition.create', name, { type, category, required: body.required });
    return first(out);
  });

  add('PUT', '/api/ssc/attribute-definitions/:id', 'admin', async (c, b) => {
    const id = String(c.params.id);
    if (!/^\d{1,10}$/.test(id)) throw new HttpError(400, 'Invalid attribute id');
    const cur = first(await fcli.json(['ssc', 'rest', 'call', `/api/v1/attributeDefinitions/${id}`, S()], { timeoutMs: 60000 }));
    if (!cur || !cur.id) throw new HttpError(404, 'Attribute definition not found');
    const next = { ...cur };
    delete next._href;
    if (str(b.name)) next.name = str(b.name, 200);
    if (b.description !== undefined) next.description = str(b.description, 2000);
    if (b.required === true || b.required === false) next.required = b.required;
    if (b.hidden === true || b.hidden === false) next.hidden = b.hidden;
    if ((cur.type === 'SINGLE' || cur.type === 'MULTIPLE') && Array.isArray(b.options)) {
      // Keep every existing option (by guid); options the user removed are hidden, not deleted, so existing values stay valid.
      const incoming = cleanOptions(b.options);
      const keep = new Set(incoming.filter(o => o.guid).map(o => o.guid));
      const existing = (cur.options || []).map(o => (keep.has(o.guid) ? { ...o, ...incoming.find(x => x.guid === o.guid), hidden: !!incoming.find(x => x.guid === o.guid).hidden } : { ...o, hidden: true }));
      const added = incoming.filter(o => !o.guid);
      next.options = [...existing, ...added].map((o, i) => ({ ...o, index: i }));
      if (!next.options.some(o => !o.hidden)) throw new HttpError(400, 'Keep at least one visible option');
    }
    const out = await sscRest('PUT', `/api/v1/attributeDefinitions/${id}`, next);
    attrDefCache.at = 0;
    record(c, 'ssc.attribute-definition.update', `${cur.name} (#${id})`, { required: next.required, hidden: next.hidden, options: Array.isArray(b.options) });
    return first(out);
  });

  add('POST', '/api/ssc/attribute-definitions/:id/delete', 'admin', async (c, b) => {
    const id = String(c.params.id);
    if (!/^\d{1,10}$/.test(id)) throw new HttpError(400, 'Invalid attribute id');
    if (str(b && b.confirm, 20) !== id) throw new HttpError(400, 'Confirmation does not match the attribute');
    const out = await sscRest('DELETE', `/api/v1/attributeDefinitions/${id}`);
    attrDefCache.at = 0;
    record(c, 'ssc.attribute-definition.delete', id);
    return { ok: true, result: out };
  });

  // ======================================================================
  // Uploads and files
  // ======================================================================
  add('PUT', '/api/uploads', 'scan', async c => {
    const name = safeName(c.query.name);
    const target = path.join(DIRS.uploads, `${stamp()}-${name}`);
    const limit = cfg().maxUploadMB * 1024 * 1024;
    await new Promise((resolve, reject) => {
      let size = 0;
      const out = fs.createWriteStream(target, { mode: 0o600 });
      c.req.on('data', chunk => {
        size += chunk.length;
        if (size > limit) { c.req.unpipe(out); out.destroy(); fs.rm(target, () => {}); reject(new HttpError(413, `Upload exceeds ${cfg().maxUploadMB} MB limit`)); c.req.destroy(); }
      });
      c.req.pipe(out);
      out.on('finish', resolve);
      out.on('error', reject);
      c.req.on('error', reject);
    });
    const size = fs.statSync(target).size;
    record(c, 'file.upload', rel(target), { size });
    return { path: target, rel: rel(target), name, size };
  }, { raw: true });

  add('GET', '/api/files', 'view', () => {
    const out = [];
    for (const [kind, dir] of Object.entries(DIRS)) {
      if (kind === 'work') continue;
      for (const f of fs.readdirSync(dir)) {
        const abs = path.join(dir, f);
        const st = fs.statSync(abs);
        if (st.isFile()) out.push({ kind, name: f, rel: rel(abs), size: st.size, modified: st.mtimeMs });
      }
    }
    return out.sort((a, b) => b.modified - a.modified);
  });

  add('GET', '/api/files/download', 'view', c => {
    const abs = dataFile(c.query.path);
    record(c, 'file.download', rel(abs));
    sendFile(c.res, abs);
  });

  add('DELETE', '/api/files', 'admin', c => {
    const abs = dataFile(c.query.path);
    fs.rmSync(abs);
    record(c, 'file.delete', rel(abs));
    return { ok: true };
  });

  // ======================================================================
  // ScanCentral SAST
  // ======================================================================
  add('GET', '/api/sast/scans', 'view', c => fcli.json(['sc-sast', 'scan', 'list', S(), ...(c.query.fetch ? [opt('--fetch', String(Number(c.query.fetch) || 50))] : [])]));
  add('GET', '/api/sast/scans/:token', 'view', async c => first(await fcli.json(['sc-sast', 'scan', 'status', ident(c.params.token, 'job token'), S()])));
  add('POST', '/api/sast/scans/:token/cancel', 'scan', async c => {
    const out = await fcli.json(['sc-sast', 'scan', 'cancel', ident(c.params.token, 'job token'), S()]);
    record(c, 'sc-sast.scan.cancel', c.params.token);
    return out;
  });
  add('GET', '/api/sast/sensors', 'view', () => fcli.json(['sc-sast', 'sensor', 'list', S()]));
  add('GET', '/api/sast/pools', 'view', () => fcli.json(['sc-sast', 'sensor-pool', 'list', S()]));

  // ======================================================================
  // ScanCentral DAST
  // ======================================================================
  add('GET', '/api/dast/scans', 'view', c => fcli.json(['sc-dast', 'scan', 'list', S(), ...(c.query.fetch ? [opt('--fetch', String(Number(c.query.fetch) || 50))] : [])]));
  add('GET', '/api/dast/settings', 'view', () => fcli.json(['sc-dast', 'scan-settings', 'list', S()]));
  add('GET', '/api/dast/policies', 'view', () => fcli.json(['sc-dast', 'scan-policy', 'list', S()]));
  add('GET', '/api/dast/sensors', 'view', () => fcli.json(['sc-dast', 'sensor', 'list', S()]));
  add('POST', '/api/dast/scans/:id/:op', 'scan', async c => {
    const op = c.params.op;
    if (!['pause', 'resume', 'complete', 'publish'].includes(op)) throw new HttpError(400, 'Unsupported operation');
    const out = await fcli.json(['sc-dast', 'scan', op, ident(c.params.id, 'scan id'), S()]);
    record(c, `sc-dast.scan.${op}`, c.params.id);
    return out;
  });

  // ======================================================================
  // Reports
  // ======================================================================
  add('GET', '/api/reports', 'report', () => fcli.json(['ssc', 'report', 'list', S()]));
  add('GET', '/api/reports/templates', 'report', () => fcli.json(['ssc', 'report', 'list-templates', S()]));

  // ======================================================================
  // Jobs
  // ======================================================================
  add('GET', '/api/jobs', 'view', () => jobs.list());
  add('GET', '/api/jobs/:id', 'view', c => {
    const j = jobs.get(c.params.id);
    if (!j) throw new HttpError(404, 'Job not found');
    return { ...jobs.summary(j), log: j.log };
  });
  add('POST', '/api/jobs/:id/cancel', 'view', c => {
    const j = jobs.get(c.params.id);
    if (!j) throw new HttpError(404, 'Job not found');
    if (j.user !== c.user.username && !auth.can(c.user, 'admin')) throw new HttpError(403, 'Only the job owner or an administrator can cancel this job.');
    const ok = jobs.cancel(j.id);
    record(c, 'job.cancel', j.id);
    return { ok };
  });

  add('GET', '/api/jobs/:id/stream', 'view', c => {
    const j = jobs.get(c.params.id);
    if (!j) throw new HttpError(404, 'Job not found');
    const res = c.res;
    res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    const send = ev => res.write(`data: ${JSON.stringify(ev)}\n\n`);
    send({ type: 'snapshot', job: jobs.summary(j), log: j.log });
    if (!['queued', 'running'].includes(j.status)) { send({ type: 'end', job: jobs.summary(j) }); res.end(); return; }
    const unsub = jobs.subscribe(j.id, ev => { send(ev); if (ev.type === 'end') { unsub(); clearInterval(ping); res.end(); } });
    const ping = setInterval(() => res.write(': ping\n\n'), 20000);
    c.req.on('close', () => { unsub(); clearInterval(ping); });
  });

  // ---------- Job: upload FPR/artifact to SSC ----------
  async function uploadAndWait(ctx, file, av, { wait = true } = {}) {
    const up = first(await ctx.runJson(['ssc', 'artifact', 'upload', opt('--file', file), opt('--av', av), S()], { timeoutMs: 60 * 60 * 1000 }));
    const artifactId = up.id || up.artifactId;
    ctx.log(`Artifact uploaded to SSC (id ${artifactId ?? 'unknown'})`, 'ok');
    if (wait && artifactId) {
      await ctx.run(['ssc', 'artifact', 'wait-for', String(artifactId), '-i', '10s', '-t', '60m', S()], { timeoutMs: 65 * 60 * 1000 });
      ctx.log('SSC finished processing the artifact', 'ok');
    }
    return artifactId;
  }

  add('POST', '/api/jobs/upload-artifact', 'scan', (c, b) => {
    const file = checkFile(b.file, 'Artifact file');
    const av = req(b.av, 'Application version');
    return startJob(c, 'artifact-upload', `Upload ${path.basename(file)} → ${b.avName || av}`, { file: path.basename(file), av }, async ctx => {
      const artifactId = await uploadAndWait(ctx, file, av, { wait: b.wait !== false });
      if (bool(b.aviator)) await ctx.runJson(['aviator', 'ssc', 'audit-sast', opt('--av', av), S(), AV()], { timeoutMs: 6 * 60 * 60 * 1000 });
      return { artifactId, av };
    });
  });

  // ======================================================================
  // SAST — ScanCentral SAST only. This server packages code with the ScanCentral Client (through fcli)
  // and the ScanCentral SAST sensors translate and scan it. OpenText SAST is NOT installed here.
  // Sources: uploaded ZIP / folder, an existing ScanCentral package, or a GitHub / GitLab repository.
  // ======================================================================
  add('GET', '/api/sast/profiles', 'view', () => sastLib.PROFILES.map(p => ({ id: p.id, label: p.label, buildTool: p.bt, needs: p.needs || [], available: !p.needs || p.needs.some(sastLib.which) })));

  async function sastReadiness() {
    const out = { session: null, clientAuthToken: false, controllerUrl: null, sensors: null, sensorError: null };
    try {
      const sess = (await fcli.json(['ssc', 'session', 'list'])).find(x => x.name === cfg().sscSession);
      if (sess) {
        const expired = sess.expired === true || /^(yes|true)$/i.test(String(sess.expired));
        const m = /SC-SAST:\s*([^\n]+)/.exec(sess.url || '');
        out.session = { name: sess.name, expired, expires: sess.expires };
        out.clientAuthToken = !!(m && !/N\/A/.test(m[1]));
        out.controllerUrl = m && !/N\/A/.test(m[1]) ? m[1].trim() : null;
        out.scSastStatus = m ? m[1].trim() : 'unknown';
      }
    } catch (e) { out.sessionError = e.message; }
    if (out.session && !out.session.expired) {
      try {
        const list = await fcli.json(['sc-sast', 'sensor', 'list', S()], { timeoutMs: 60000 });
        out.sensors = { total: list.length, active: list.filter(x => /active/i.test(pick(x, 'state') || '')).length, versions: [...new Set(list.map(x => x.scaVersion).filter(Boolean))] };
      } catch (e) { out.sensorError = e.message; }
    }
    out.storedToken = secrets.has(SC_TOKEN);
    out.ready = !!(out.session && !out.session.expired && out.clientAuthToken && out.sensors && out.sensors.active);
    return out;
  }
  const pick = (o, ...keys) => { for (const k of keys) if (o && o[k] !== undefined && o[k] !== null && o[k] !== '') return o[k]; return undefined; };
  add('GET', '/api/sast/readiness', 'view', () => sastReadiness());

  /** Resolve the SSC application version: an id, or "app:version" created on demand. */
  async function resolveAppVersion(ctx, av, appName, versionName) {
    if (av) return String(av);
    if (!appName) return '';
    const spec = `${appName}:${versionName || 'main'}`;
    ctx.log(`Creating SSC application version ${spec} (if it does not exist)`, 'step');
    const r = first(await ctx.runJson(['ssc', 'appversion', 'create', spec, '--auto-required-attrs', '--skip-if-exists', S()], { timeoutMs: 5 * 60 * 1000 }));
    const id = String(r.id || r.versionId || '');
    if (!id) throw new Error(`Could not create or find SSC application version ${spec}`);
    ctx.log(`Using SSC application version ${spec} (#${id})`, 'ok');
    return id;
  }

  /** Shared ScanCentral SAST pipeline: (source dir | package) → package → submit → wait → Aviator. */
  async function requireScanCentral(ctx) {
    const ready = await sastReadiness();
    if (!ready.session) throw new Error('Not signed in to SSC. Open Fortify connections and sign in.');
    if (ready.session.expired) throw new Error('The SSC session has expired. Sign in again on Fortify connections.');
    if (!ready.clientAuthToken) throw new Error('ScanCentral SAST is not enabled for the SSC session: sign in again on Fortify connections and enter the ScanCentral SAST client auth token (client_auth_token from the controller config.properties).');
    if (ready.sensors && !ready.sensors.active) ctx.log('Warning: no ACTIVE ScanCentral SAST sensor right now — the scan will wait in the queue.', 'err');
  }
  async function scanCentralPipeline(ctx, o) {
    const av = await resolveAppVersion(ctx, o.av, o.appName, o.versionName);
    let file = o.packageFile;
    if (!file) {
      const { profile, opts, notes } = sastLib.packageOptions(o.profile || 'auto', o.sourceDir, o);
      for (const n of notes) ctx.log(n, 'info');
      file = path.join(DIRS.packages, `${safeName(o.label || 'package')}-${stamp()}.zip`);
      const scVer = cfg().scClientVersion || 'auto';
      ctx.log(`Packaging source code with the ScanCentral Client (${profile.label}; options: ${opts.join(' ')})`, 'step');
      const args = ['ssc', 'action', 'run', 'package', opt('--source-dir', o.sourceDir), opt('--output', file), opt('--sc-client-version', scVer), opt('--extra-opts', opts.join(' ')), S()];
      if (av && scVer === 'auto') args.push(opt('--appversion', av));
      await ctx.run(args, { cwd: o.sourceDir, timeoutMs: 3 * 60 * 60 * 1000 });
      if (!fs.existsSync(file)) throw new Error('Packaging did not produce a package file — see the ScanCentral Client output above.');
      ctx.log(`Package created (${(fs.statSync(file).size / 1024 / 1024).toFixed(1)} MB)`, 'ok');
      ctx.addFile(rel(file), 'Source package');
    }
    ctx.log('Submitting the scan to ScanCentral SAST', 'step');
    const args = ['sc-sast', 'scan', 'start', opt('--file', file), S()];
    if (av) args.push(opt('--publish-to', av));
    if (o.sensorVersion) args.push(opt('--sensor-version', o.sensorVersion));
    if (o.pool) args.push(opt('--sensor-pool', o.pool));
    if (o.scanArgs) args.push(opt('--scan-args', o.scanArgs));
    if (o.notify) args.push(opt('--notify', o.notify));
    const started = first(await ctx.runJson(args, { timeoutMs: 60 * 60 * 1000 }));
    const token = started.jobToken || started.token;
    ctx.log(`Scan submitted to ScanCentral SAST. Job token: ${token}`, 'ok');
    ctx.job.result = { jobToken: token, av: av || null };
    if (!o.wait || !token) return { jobToken: token, av: av || null, status: 'Submitted' };
    ctx.log('Waiting for ScanCentral SAST to translate, scan and publish (this can take a while)', 'step');
    await ctx.run(['sc-sast', 'scan', 'wait-for', token, '-i', '30s', '-t', '24h', S()], { timeoutMs: 25 * 60 * 60 * 1000 });
    const st = first(await ctx.runJson(['sc-sast', 'scan', 'status', token, S()]));
    const state = pick(st, 'scanState', 'jobState', 'state') || '';
    ctx.log(`ScanCentral SAST finished: ${state}${pick(st, 'publishState') ? ', publish ' + st.publishState : ''}`, /fail|cancel/i.test(state) ? 'err' : 'ok');
    if (/fail|cancel/i.test(state)) throw new Error(`ScanCentral SAST scan ${state}. Open the scan on the SAST page for the sensor log.`);
    if (av && o.aviator) {
      ctx.log('Running Fortify Aviator SAST audit', 'step');
      await ctx.runJson(['aviator', 'ssc', 'audit-sast', opt('--av', av), S(), AV()], { timeoutMs: 6 * 60 * 60 * 1000 });
    }
    return { jobToken: token, av: av || null, status: state, publishState: pick(st, 'publishState') || null };
  }

  /** Common SAST request options from a form body. */
  function sastOptions(b) {
    const o = {
      profile: str(b.profile) || 'auto', av: str(b.av), appName: str(b.appName, 200), versionName: str(b.versionName, 200),
      includeTests: bool(b.includeTests), skipBuild: bool(b.skipBuild), oss: bool(b.oss), pythonVersion: str(b.pythonVersion, 4), phpVersion: str(b.phpVersion, 10),
      buildFile: str(b.buildFile, 200), excludes: str(b.excludes, 4000).split(/[\r\n,;]+/).map(s => s.trim()).filter(Boolean),
      pool: str(b.pool, 80), sensorVersion: str(b.sensorVersion, 40), scanArgs: str(b.scanArgs, 4000), notify: str(b.notify, 200),
      wait: b.wait === undefined ? true : bool(b.wait), aviator: bool(b.aviator),
    };
    if (!sastLib.PROFILES.some(p => p.id === o.profile)) throw new HttpError(400, 'Unknown language / build option');
    if ((o.appName && /[:]/.test(o.appName)) || (o.versionName && /[:]/.test(o.versionName))) throw new HttpError(400, 'Application and version names cannot contain ":"');
    if (o.notify && !/^[^\s@]+@[^\s@]+$/.test(o.notify)) throw new HttpError(400, 'Notify must be an e-mail address');
    if (o.sensorVersion && !/^\d+(\.\d+){0,3}$/.test(o.sensorVersion)) throw new HttpError(400, 'Invalid sensor version');
    return o;
  }

  const SKIP_ON_EXTRACT = /\/(\.git|node_modules|\.svn|\.hg)(\/|$)/;
  const uploaded = relPath => {
    const abs = path.normalize(path.join(dataDir, String(relPath || '')));
    if (!abs.startsWith(DIRS.uploads + path.sep) || !fs.existsSync(abs)) throw new HttpError(400, 'Uploaded file not found — upload it again');
    return abs;
  };

  // ---------- Job: ScanCentral SAST from an uploaded ZIP / folder or ScanCentral package ----------
  add('POST', '/api/jobs/sast-scancentral', 'scan', (c, b) => {
    const source = b.sourceType === 'package' ? 'package' : 'upload';
    const file = uploaded(b.upload);
    const o = sastOptions(b);
    const label = safeName(str(b.label, 80) || path.basename(file).replace(/^\d{8}-\d{6}-/, '').replace(/\.zip$/i, ''));
    const params = { source, file: path.basename(file), label, ...o, excludes: o.excludes.length ? o.excludes : undefined };
    const target = o.av ? (b.avName || o.av) : o.appName ? `${o.appName}:${o.versionName || 'main'}` : '';
    return startJob(c, 'sast-scancentral', `SAST scan: ${label}${target ? ' → ' + target : ''}`, params, async ctx => {
      await requireScanCentral(ctx);
      if (source === 'package') return scanCentralPipeline(ctx, { ...o, packageFile: file, label });
      const work = path.join(DIRS.work, `src-${ctx.job.id}`);
      try {
        ctx.log('Extracting the uploaded source code', 'step');
        const x = await zip.extract(file, work, { maxBytes: cfg().maxUploadMB * 4 * 1024 * 1024, skip: SKIP_ON_EXTRACT });
        ctx.log(`Extracted ${x.files} files (${(x.bytes / 1024 / 1024).toFixed(1)} MB)${x.root ? ` from folder "${x.root}"` : ''}`, 'ok');
        if (!x.files) throw new Error('The archive contains no files');
        return await scanCentralPipeline(ctx, { ...o, sourceDir: work, label });
      } finally { fs.rm(work, { recursive: true, force: true }, () => {}); }
    });
  });

  // ======================================================================
  // Source code management: GitHub / GitLab connections, imported repositories, one-click scans
  // ======================================================================
  const REPOS_FILE = path.join(dataDir, 'repos.json');
  const loadRepos = () => { try { return JSON.parse(fs.readFileSync(REPOS_FILE, 'utf8')); } catch { return []; } };
  const saveRepos = list => fs.writeFileSync(REPOS_FILE, JSON.stringify(list, null, 2));
  const updateRepo = (id, patch) => { const list = loadRepos(); const r = list.find(x => x.id === id); if (r) { Object.assign(r, patch); saveRepos(list); } return r; };
  const PROVIDERS = { github: 'GitHub', gitlab: 'GitLab' };
  const provider = p => { if (!PROVIDERS[p]) throw new HttpError(400, 'Provider must be github or gitlab'); return p; };
  const scmClient = p => p === 'github'
    ? new scm.GitHub({ apiUrl: cfg().githubApiUrl, token: secrets.get('githubToken'), insecure: cfg().scmInsecure })
    : new scm.GitLab({ url: cfg().gitlabUrl, token: secrets.get('gitlabToken'), insecure: cfg().scmInsecure });
  const scmErr = e => { throw new HttpError(e.status === 401 || e.status === 403 ? 400 : (e.status || 502), e.message); };

  add('GET', '/api/scm/status', 'view', () => ({
    github: { configured: secrets.has('githubToken'), url: cfg().githubApiUrl },
    gitlab: { configured: secrets.has('gitlabToken'), url: cfg().gitlabUrl },
    insecure: cfg().scmInsecure,
  }));
  add('PUT', '/api/scm/:provider', 'admin', async (c, b) => {
    const p = provider(c.params.provider);
    const url = str(b.url, 500);
    if (url && !/^https?:\/\/[^\s]+$/i.test(url)) throw new HttpError(400, 'URL must start with http:// or https://');
    const token = str(b.token, 1000);
    const patch = {};
    if (url) patch[p === 'github' ? 'githubApiUrl' : 'gitlabUrl'] = url;
    if (b.insecure !== undefined) patch.scmInsecure = bool(b.insecure);
    const prevUrl = cfg()[p === 'github' ? 'githubApiUrl' : 'gitlabUrl'];
    try { settings.update(patch); } catch (e) { throw new HttpError(400, e.message); }
    const prevToken = secrets.get(`${p}Token`);
    if (token) secrets.set(`${p}Token`, token);
    try {
      const me = await scmClient(p).me();
      record(c, 'scm.connect', p, { url: cfg()[p === 'github' ? 'githubApiUrl' : 'gitlabUrl'], user: me.login, token: token ? '(changed)' : undefined });
      return { ok: true, user: me };
    } catch (e) {
      // Roll back so a typo does not replace a working connection.
      if (token) secrets.set(`${p}Token`, prevToken || null);
      try { settings.update({ [p === 'github' ? 'githubApiUrl' : 'gitlabUrl']: prevUrl }); } catch { /* ignore */ }
      record(c, 'scm.connect.failed', p, { error: e.message });
      scmErr(e);
    }
  });
  add('DELETE', '/api/scm/:provider', 'admin', c => {
    const p = provider(c.params.provider);
    secrets.set(`${p}Token`, null);
    record(c, 'scm.disconnect', p);
    return { ok: true };
  });
  add('GET', '/api/scm/:provider/me', 'view', async c => { try { return await scmClient(provider(c.params.provider)).me(); } catch (e) { scmErr(e); } });
  add('GET', '/api/scm/:provider/repos', 'scan', async c => {
    const p = provider(c.params.provider);
    let list;
    try { list = await scmClient(p).repos(); } catch (e) { scmErr(e); }
    const imported = new Set(loadRepos().filter(r => r.provider === p).map(r => r.remoteId));
    return list.map(r => ({ ...r, imported: imported.has(r.remoteId) }));
  });

  add('GET', '/api/repos', 'view', () => loadRepos());
  add('POST', '/api/repos/import', 'scan', async (c, b) => {
    const p = provider(b.provider);
    let remote;
    try { remote = await scmClient(p).repos(); } catch (e) { scmErr(e); }
    const want = b.all ? remote.filter(r => !r.archived) : remote.filter(r => (b.remoteIds || []).map(String).includes(r.remoteId));
    const list = loadRepos();
    let added = 0;
    for (const r of want) {
      if (list.some(x => x.provider === p && x.remoteId === r.remoteId)) continue;
      list.push({ id: crypto.randomBytes(6).toString('hex'), ...r, branch: r.defaultBranch, profile: 'auto',
        appName: r.name, versionName: r.defaultBranch, av: '', importedAt: Date.now(), importedBy: c.user.username, lastScan: null });
      added++;
    }
    saveRepos(list);
    record(c, 'repos.import', p, { added, requested: want.length });
    return { added, total: list.length };
  });
  add('PUT', '/api/repos/:id', 'scan', (c, b) => {
    const r = loadRepos().find(x => x.id === c.params.id);
    if (!r) throw new HttpError(404, 'Repository not found');
    const patch = {};
    if (b.branch !== undefined) { const v = str(b.branch, 200); if (!/^[\w./-]+$/.test(v) || v.includes('..')) throw new HttpError(400, 'Invalid branch name'); patch.branch = v; }
    if (b.profile !== undefined) { if (!sastLib.PROFILES.some(p => p.id === b.profile)) throw new HttpError(400, 'Unknown language option'); patch.profile = b.profile; }
    for (const k of ['appName', 'versionName']) if (b[k] !== undefined) { const v = str(b[k], 200); if (/:/.test(v)) throw new HttpError(400, `${k} cannot contain ":"`); patch[k] = v; }
    if (b.av !== undefined) { const v = str(b.av, 20); if (v && !/^\d+$/.test(v)) throw new HttpError(400, 'Invalid application version'); patch.av = v; }
    if (b.excludes !== undefined) patch.excludes = str(b.excludes, 4000);
    if (b.aviator !== undefined) patch.aviator = bool(b.aviator);
    const out = updateRepo(r.id, patch);
    record(c, 'repos.update', r.fullName, patch);
    return out;
  });
  add('DELETE', '/api/repos/:id', 'scan', c => {
    const list = loadRepos();
    const r = list.find(x => x.id === c.params.id);
    if (!r) throw new HttpError(404, 'Repository not found');
    saveRepos(list.filter(x => x.id !== r.id));
    record(c, 'repos.remove', r.fullName);
    return { ok: true };
  });
  add('GET', '/api/repos/:id/branches', 'view', async c => {
    const r = loadRepos().find(x => x.id === c.params.id);
    if (!r) throw new HttpError(404, 'Repository not found');
    try { return await scmClient(r.provider).branches(r); } catch (e) { scmErr(e); }
  });

  /** One-click scan of an imported repository: download archive → extract → package → ScanCentral SAST → SSC. */
  function startRepoScan(c, r, b = {}) {
    const branch = str(b.branch, 200) || r.branch || r.defaultBranch;
    if (!/^[\w./-]+$/.test(branch) || branch.includes('..')) throw new HttpError(400, 'Invalid branch name');
    const o = sastOptions({ ...b, profile: b.profile || r.profile, av: b.av !== undefined ? b.av : r.av, appName: r.appName || r.name, versionName: r.versionName || branch,
      excludes: b.excludes !== undefined ? b.excludes : r.excludes, aviator: b.aviator !== undefined ? b.aviator : r.aviator, wait: b.wait === undefined ? true : b.wait });
    const params = { repo: r.fullName, provider: r.provider, branch, profile: o.profile, av: o.av || undefined, app: o.av ? undefined : `${o.appName}:${o.versionName}` };
    const res = startJob(c, 'sast-repo', `SAST scan: ${r.fullName} (${branch})`, params, async ctx => {
      updateRepo(r.id, { lastScan: { jobId: ctx.job.id, status: 'running', at: Date.now(), branch } });
      try { await requireScanCentral(ctx); } catch (e) { updateRepo(r.id, { lastScan: { jobId: ctx.job.id, status: 'failed', at: Date.now(), branch, error: e.message } }); throw e; }
      const work = path.join(DIRS.work, `repo-${ctx.job.id}`);
      const archive = path.join(DIRS.work, `repo-${ctx.job.id}.zip`);
      try {
        ctx.log(`Downloading ${r.fullName}@${branch} from ${PROVIDERS[r.provider]}`, 'step');
        const dl = await scmClient(r.provider).download(r, branch, archive);
        ctx.log(`Downloaded ${(dl.bytes / 1024 / 1024).toFixed(1)} MB`, 'ok');
        ctx.log('Extracting the repository', 'step');
        const x = await zip.extract(archive, work, { skip: SKIP_ON_EXTRACT });
        ctx.log(`Extracted ${x.files} files (${(x.bytes / 1024 / 1024).toFixed(1)} MB)`, 'ok');
        const out = await scanCentralPipeline(ctx, { ...o, sourceDir: work, label: r.name });
        if (out.av && !r.av) updateRepo(r.id, { av: out.av });
        updateRepo(r.id, { lastScan: { jobId: ctx.job.id, status: out.status === 'Submitted' ? 'submitted' : 'succeeded', at: Date.now(), branch, jobToken: out.jobToken, av: out.av } });
        return { repo: r.fullName, branch, ...out };
      } catch (e) {
        updateRepo(r.id, { lastScan: { jobId: ctx.job.id, status: 'failed', at: Date.now(), branch, error: String(e.message || e).slice(0, 300) } });
        throw e;
      } finally {
        fs.rm(work, { recursive: true, force: true }, () => {});
        fs.rm(archive, { force: true }, () => {});
      }
    });
    return res;
  }
  add('POST', '/api/jobs/sast-repo', 'scan', (c, b) => {
    const r = loadRepos().find(x => x.id === str(b.repoId, 40));
    if (!r) throw new HttpError(404, 'Repository not found');
    return startRepoScan(c, r, b);
  });
  add('POST', '/api/jobs/sast-repos', 'scan', (c, b) => {
    const ids = Array.isArray(b.repoIds) ? b.repoIds.map(String) : [];
    const list = loadRepos().filter(r => ids.includes(r.id));
    if (!list.length) throw new HttpError(400, 'Select at least one repository');
    if (list.length > 200) throw new HttpError(400, 'At most 200 repositories per batch');
    return { jobs: list.map(r => ({ repo: r.fullName, ...startRepoScan(c, r, { wait: b.wait }) })) };
  });

  // ======================================================================
  // DAST through the OpenText DAST (WebInspect) REST API — no local WI.exe required
  // ======================================================================
  add('GET', '/api/dast/wi/status', 'view', () => wi().ping().catch(e => ({ ok: false, error: e.message, url: cfg().webinspectUrl })));
  // Test a DAST API configuration before saving it (admin only). An empty password reuses the stored one.
  add('POST', '/api/dast/wi/test', 'admin', async (c, b) => {
    const url = str(b.webinspectUrl, 500);
    if (!/^https?:\/\/[^\s]+$/i.test(url || '')) throw new HttpError(400, 'Enter an http:// or https:// URL');
    const authType = b.webinspectAuth === 'basic' ? 'basic' : 'none';
    const client = new WebInspectClient({ url, authType, user: str(b.webinspectUser, 200), password: str(b.webinspectPassword, 500) || secrets.get('webinspectPassword'), insecure: bool(b.webinspectInsecure) });
    return client.ping().catch(e => ({ ok: false, error: e.message, url }));
  });
  add('GET', '/api/dast/wi/scans', 'view', c => wi().listScans({ name: str(c.query.name, 200), status: str(c.query.status, 40) }));
  add('GET', '/api/dast/wi/policies', 'view', () => wi().policies());
  add('GET', '/api/dast/wi/settings', 'view', () => wi().settings());
  add('POST', '/api/dast/wi/scans/:id/:op', 'scan', async c => {
    const op = c.params.op;
    if (!['pause', 'continue', 'stop'].includes(op)) throw new HttpError(400, 'Unknown operation');
    const out = await wi().control(c.params.id, op);
    record(c, `webinspect.scan.${op}`, c.params.id);
    return out;
  });
  add('GET', '/api/dast/wi/scans/:id/log', 'view', c => wi().scanLog(c.params.id));
  add('DELETE', '/api/dast/wi/scans/:id', 'scan', async c => {
    const out = await wi().remove(c.params.id);
    record(c, 'webinspect.scan.delete', c.params.id);
    return out;
  });

  async function wiPublish(ctx, client, scanId, name, av, aviator) {
    const fpr = path.join(DIRS.fpr, `${safeName(name)}-${stamp()}.fpr`);
    ctx.log('Exporting results as FPR through the WebInspect API', 'step');
    const r = await client.downloadFpr(scanId, fpr);
    ctx.log(`FPR exported (${(r.bytes / 1024).toFixed(0)} KB)`, 'ok');
    ctx.addFile(rel(fpr), 'DAST results (FPR)');
    let artifactId = null;
    if (av) {
      ctx.log('Publishing results to SSC', 'step');
      artifactId = await uploadAndWait(ctx, fpr, av);
      if (aviator) {
        ctx.log('Running Fortify Aviator DAST audit', 'step');
        await ctx.runJson(['aviator', 'ssc', 'audit-dast', opt('--av', av), S(), AV()], { timeoutMs: 6 * 60 * 60 * 1000 });
      }
    }
    return { fpr: rel(fpr), artifactId };
  }

  add('POST', '/api/jobs/dast-webinspect', 'scan', (c, b) => {
    const kind = b.kind === 'api' ? 'api' : 'web';
    const url = str(b.url, 2000);
    const apiDefinition = str(b.apiDefinition, 4000);
    if (kind === 'web') {
      if (!/^https?:\/\/[^\s]+$/i.test(url)) throw new HttpError(400, 'Target URL must be an http(s) URL');
    } else if (!apiDefinition) throw new HttpError(400, 'API definition URL is required for an API scan');
    const apiType = str(b.apiType) || 'OpenAPI';
    if (kind === 'api' && !['OpenAPI', 'OData', 'GraphQL', 'gRPC', 'SOAP'].includes(apiType)) throw new HttpError(400, 'Unsupported API type');
    const mode = str(b.mode) || 'CrawlAndAudit';
    if (!['CrawlAndAudit', 'CrawlOnly', 'AuditOnly'].includes(mode)) throw new HttpError(400, 'Invalid scan mode');
    const scope = str(b.scope);
    if (scope && !['Unrestricted', 'Self', 'Children', 'Ancestors'].includes(scope)) throw new HttpError(400, 'Invalid scan scope');
    const settingsName = str(b.settingsName, 200) || 'Default';
    if (!/^[\w .()\-]{1,200}$/.test(settingsName)) throw new HttpError(400, 'Invalid settings name');
    const policyId = str(b.policyId, 80);
    if (policyId && !/^(\d+|[0-9a-fA-F-]{36})$/.test(policyId)) throw new HttpError(400, 'Invalid policy id');
    const loginMacro = str(b.loginMacro, 200);
    let networkAuth = null;
    if (['basic', 'ntlm', 'digest', 'kerberos', 'automatic'].includes(b.authType)) {
      networkAuth = { mode: b.authType, user: req(b.authUser, 'Authentication user'), password: req(b.authPassword, 'Authentication password') };
    }
    const target = kind === 'api' ? apiDefinition : url;
    let host = 'target'; try { host = new URL(target).host; } catch { /* plain definition */ }
    const name = str(b.name, 120) || `DAST ${host} ${stamp()}`;
    const av = str(b.av);
    const wait = b.wait !== false && b.wait !== 'false';
    const params = { kind, url: url || undefined, apiDefinition: apiDefinition || undefined, apiType: kind === 'api' ? apiType : undefined, name, settingsName, policyId, mode, scope, loginMacro, authType: networkAuth ? b.authType : 'none', av, wait, aviator: bool(b.aviator) };

    return startJob(c, 'dast-webinspect', `DAST API scan: ${name}`, params, async ctx => {
      const client = wi();
      ctx.log(`Starting scan through the WebInspect API (${cfg().webinspectUrl})`, 'step');
      const { scanId } = await client.startScan({
        scanName: name, settingsName, crawlAuditMode: mode, scanScope: scope || undefined, policyId: policyId || undefined, loginMacro: loginMacro || undefined,
        startUrls: kind === 'web' ? [url] : undefined, apiDefinition: kind === 'api' ? apiDefinition : undefined, apiType, networkAuth,
      });
      ctx.log(`Scan started. Scan id: ${scanId}`, 'ok');
      ctx.job.result = { scanId };
      if (!wait) return { scanId, status: 'Running' };
      ctx.log('Waiting for the scan to finish', 'step');
      const status = await client.waitFor(scanId, {
        intervalMs: 30000,
        onStatus: st => ctx.log(`Scan status: ${st}`, 'info'),
        isCancelled: () => ctx.job.cancelRequested,
      }).catch(async e => {
        if (ctx.job.cancelRequested) { await client.control(scanId, 'stop').catch(() => {}); ctx.log('Stop requested for the WebInspect scan', 'info'); }
        throw e;
      });
      let warning = null;
      if (!/complete/i.test(status)) {
        // Explain why WebInspect stopped, from its own scan log.
        const why = await client.stopReason(scanId);
        for (const l of why.entries) ctx.log(`WebInspect ${l.Level || ''} ${l.Type || ''}: ${l.Message}`, /error|critical/i.test(l.Level || '') ? 'err' : 'info');
        if (why.hint) ctx.log(why.hint, 'err');
        if (!/interrupt|stop/i.test(status)) throw new Error(`Scan ended with status ${status}. ${why.hint || 'See the WebInspect messages above.'}`);
        // Interrupted/stopped scans keep everything found so far: publish those partial results.
        warning = `Scan ${status.toLowerCase()} before completion — partial results were exported. ${why.hint}`.trim();
        ctx.log('Exporting the partial results found before the scan stopped', 'step');
      }
      const pub = await wiPublish(ctx, client, scanId, name, av, bool(b.aviator));
      if (warning) ctx.log(warning, 'err');
      return { scanId, status, ...pub, av: av || null, warning };
    });
  });

  add('POST', '/api/jobs/dast-webinspect-import', 'scan', (c, b) => {
    const scanId = WebInspectClient.checkId(b.scanId);
    const av = str(b.av);
    const name = str(b.name, 120) || `webinspect-${scanId.slice(0, 8)}`;
    return startJob(c, 'dast-webinspect-import', `Export DAST scan ${name}${av ? ' → ' + (b.avName || av) : ''}`, { scanId, av, aviator: bool(b.aviator) }, async ctx => {
      const pub = await wiPublish(ctx, wi(), scanId, name, av, bool(b.aviator));
      return { scanId, ...pub, av: av || null };
    });
  });

  // ---------- Job: ScanCentral DAST ----------
  add('POST', '/api/jobs/dast-scancentral', 'scan', (c, b) => {
    const name = req(b.name, 'Scan name');
    const settingsId = req(b.settings, 'Scan settings');
    const args = ['sc-dast', 'scan', 'start', opt('--name', str(name, 200)), opt('--settings', settingsId), S()];
    if (str(b.mode)) { if (!['CrawlAndAudit', 'CrawlOnly', 'AuditOnly'].includes(b.mode)) throw new HttpError(400, 'Invalid scan mode'); args.push(opt('--mode', b.mode)); }
    if (str(b.policy)) args.push(opt('--policy', str(b.policy)));
    if (str(b.loginMacro)) args.push(opt('--login-macro', str(b.loginMacro)));
    return startJob(c, 'dast-scancentral', `ScanCentral DAST scan: ${name}`, { name, settings: settingsId, mode: b.mode, policy: b.policy, wait: bool(b.wait) }, async ctx => {
      const started = first(await ctx.runJson(args, { timeoutMs: 10 * 60 * 1000 }));
      const id = started.id || started.scanId;
      ctx.log(`Scan started. Scan id: ${id}`, 'ok');
      if (bool(b.wait) && id) {
        ctx.log('Waiting for ScanCentral DAST scan to complete', 'step');
        await ctx.run(['sc-dast', 'scan', 'wait-for', String(id), '-i', '1m', '-t', '48h', S()], { timeoutMs: 49 * 60 * 60 * 1000 });
        return first(await ctx.runJson(['sc-dast', 'scan', 'get', String(id), S()]));
      }
      return started;
    });
  });

  // ---------- Job: Fortify Aviator ----------
  add('POST', '/api/jobs/aviator', 'aviator', (c, b) => {
    const op = b.op;
    const av = req(b.av, 'Application version');
    const OPS = {
      'audit-sast': { title: 'Aviator SAST audit', args: ['aviator', 'ssc', 'audit-sast'] },
      'test-quota': { title: 'Aviator quota check', args: ['aviator', 'ssc', 'audit-sast', '--test-exceeding-quota'] },
      'audit-dast': { title: 'Aviator DAST audit', args: ['aviator', 'ssc', 'audit-dast'] },
      correlate: { title: 'Aviator SAST↔DAST correlation', args: ['aviator', 'ssc', 'correlate-sast-dast'] },
      prepare: { title: 'Prepare SSC for Aviator', args: ['aviator', 'ssc', 'prepare'], noAvSession: true },
    };
    const def = OPS[op];
    if (!def) throw new HttpError(400, 'Unknown Aviator operation');
    const args = [...def.args, opt('--av', av), S()];
    if (!def.noAvSession) args.push(AV());
    if (str(b.app) && op !== 'prepare') args.push(opt('--app', str(b.app, 200)));
    if (op === 'audit-sast' || op === 'test-quota') {
      if (str(b.filterset)) args.push(opt('--filterset', str(b.filterset)));
      if (str(b.folders)) args.push(opt('--folder', str(b.folders)));
      if (bool(b.forceReaudit)) args.push('--force-reaudit');
      if (bool(b.skipIfExceeding) && op === 'audit-sast') args.push('--skip-if-exceeding-quota');
      if (str(b.tagMapping)) args.push(opt('--tag-mapping', str(b.tagMapping)));
    }
    return startJob(c, `aviator-${op}`, `${def.title} → ${b.avName || av}`, { op, av, app: b.app, filterset: b.filterset, folders: b.folders, forceReaudit: bool(b.forceReaudit) }, async ctx => {
      const out = await ctx.runJson(args, { timeoutMs: 6 * 60 * 60 * 1000 });
      return out;
    });
  });

  // ---------- Job: Aviator remediations ----------
  add('POST', '/api/jobs/remediation', 'remediate', (c, b) => {
    const mode = b.mode; // preview | cache | apply
    if (!['preview', 'cache', 'apply'].includes(mode)) throw new HttpError(400, 'Unknown remediation mode');
    if (mode === 'apply' && !auth.can(c.user, 'apply')) throw new HttpError(403, 'Your role cannot apply remediations to source code.');
    const fromCache = str(b.cacheFile) ? dataFile(b.cacheFile) : null;
    const av = fromCache ? str(b.av) : req(b.av, 'Application version');
    const select = [];
    if (!fromCache) {
      if (b.selection === 'artifact') select.push(opt('--artifact-id', ident(b.artifactId, 'artifact id')));
      else select.push(opt('--av', av), b.selection === 'all' ? '--all' : '--latest');
      if (str(b.since) && b.selection !== 'artifact') select.push(opt('--since', str(b.since, 20)));
    }
    const sourceDir = mode === 'apply' ? checkDir(b.sourceDir, 'Source directory') : (str(b.sourceDir) ? checkDir(b.sourceDir, 'Source directory') : null);
    const issueIds = (Array.isArray(b.issueIds) ? b.issueIds : []).map(x => ident(x, 'issue id'));
    const titles = { preview: 'Preview Aviator remediations', cache: 'Download remediations cache', apply: 'Apply Aviator remediations' };

    return startJob(c, `remediation-${mode}`, `${titles[mode]}${av ? ' → ' + (b.avName || av) : ''}`, { mode, av, selection: b.selection, sourceDir, issueIds, cacheFile: b.cacheFile }, async ctx => {
      if (mode === 'cache') {
        const file = path.join(DIRS.remediations, `remediations-${stamp()}.zip`);
        await ctx.run(['aviator', 'ssc', 'download-remediations-cache', ...select, opt('--file', file), '-y', S()], { timeoutMs: 60 * 60 * 1000 });
        ctx.addFile(rel(file), 'Remediations cache');
        return { cacheFile: rel(file) };
      }
      const args = ['aviator', 'ssc', 'apply-remediations'];
      if (fromCache) args.push(opt('--from-cache', fromCache));
      else args.push(...select, S());
      if (issueIds.length) {
        if (!fromCache) throw new Error('Applying selected issues requires a remediations cache — download the cache first.');
        args.push(opt('--issue-ids', issueIds.join(',')));
      }
      if (sourceDir) args.push(opt('--source-dir', sourceDir));
      if (mode === 'preview') args.push('--preview');
      const out = await ctx.runJson(args, { timeoutMs: 60 * 60 * 1000 });
      return out;
    });
  });

  // ======================================================================
  // Enterprise reports (generated in-app from live SSC data)
  // ======================================================================
  const REPORT_INDEX = path.join(DIRS.reports, 'index.json');
  const readIndex = () => { try { return JSON.parse(fs.readFileSync(REPORT_INDEX, 'utf8')); } catch { return []; } };
  const writeIndex = list => fs.writeFileSync(REPORT_INDEX, JSON.stringify(list.slice(0, 1000), null, 2));
  function indexReport(entry) { const list = readIndex(); list.unshift(entry); writeIndex(list); }

  const REPORT_TYPES = {
    assessment: { label: 'Security assessment', perm: 'report' },
    portfolio: { label: 'Portfolio risk', perm: 'report' },
  };

  /** Builds a report job function; shared by interactive requests and schedules. */
  function reportJob(type, p, username) {
    const s = cfg();
    const branding = { org: s.organization, appName: s.appName, classification: s.reportClassification, user: username };
    const formats = (Array.isArray(p.formats) && p.formats.length ? p.formats : ['html', 'csv']).filter(f => ['html', 'csv', 'json'].includes(f));
    return async ctx => {
      const runJson = args => ctx.runJson(args, { timeoutMs: 30 * 60 * 1000 });
      const env = { runJson, S: S(), log: ctx.log };
      let data, base, html, csv, title, meta = {};
      if (type === 'assessment') {
        ctx.log('Collecting application version data from SSC', 'step');
        data = await reports.collectAppVersion(env, p.av, { standard: p.standard, maxFindings: p.maxFindings, filterset: p.filterset });
        const avName = `${data.appversion.application}:${data.appversion.version}`;
        title = `Security assessment — ${avName}`;
        base = path.join(DIRS.reports, `assessment-${safeName(avName)}-${stamp()}`);
        html = () => reports.assessmentHtml(data, branding);
        csv = () => reports.assessmentCsv(data);
        meta = { av: data.appversion.id, avName, grade: data.grade, total: data.total, priorities: data.priorities };
      } else {
        ctx.log('Collecting portfolio data from SSC', 'step');
        data = await reports.collectPortfolio(env, { appFilter: p.appFilter, maxVersions: p.maxVersions });
        title = `Portfolio risk report${p.appFilter ? ' — ' + p.appFilter : ''}`;
        base = path.join(DIRS.reports, `portfolio-${stamp()}`);
        html = () => reports.portfolioHtml(data, { ...branding, filter: p.appFilter });
        csv = () => reports.portfolioCsv(data);
        meta = { versions: data.versions, applications: data.applications, total: data.total, priorities: data.totals, grades: data.grades };
      }
      ctx.log('Rendering report', 'step');
      const files = [];
      if (formats.includes('html')) { reports.write(base + '.html', html()); files.push(rel(base + '.html')); ctx.addFile(rel(base + '.html'), 'Report (HTML / print to PDF)'); }
      if (formats.includes('csv')) { reports.write(base + '.csv', csv()); files.push(rel(base + '.csv')); ctx.addFile(rel(base + '.csv'), 'Data (CSV)'); }
      if (formats.includes('json')) { reports.write(base + '.json', JSON.stringify(data, null, 2)); files.push(rel(base + '.json')); ctx.addFile(rel(base + '.json'), 'Data (JSON)'); }
      indexReport({ id: path.basename(base), type, title, createdAt: Date.now(), createdBy: username, files, schedule: p.scheduleId || null, ...meta });
      ctx.log(`Report ready: ${title}`, 'ok');
      return { title, files, ...meta };
    };
  }

  function reportParams(b) {
    const type = b.type;
    if (!REPORT_TYPES[type]) throw new HttpError(400, 'Unknown report type');
    const p = { formats: Array.isArray(b.formats) ? b.formats.filter(f => ['html', 'csv', 'json'].includes(f)) : undefined };
    if (type === 'assessment') {
      p.av = ident(req(b.av, 'Application version'), 'application version');
      p.avName = str(b.avName, 300);
      p.standard = str(b.standard, 120) || undefined;
      p.filterset = str(b.filterset, 120) || undefined;
      p.maxFindings = Math.max(0, Math.min(20000, Number(b.maxFindings ?? 500) || 0));
    } else {
      p.appFilter = str(b.appFilter, 120) || undefined;
      p.maxVersions = Math.max(1, Math.min(1000, Number(b.maxVersions) || 200));
    }
    return { type, p };
  }

  add('GET', '/api/reports/types', 'report', () => REPORT_TYPES);
  add('POST', '/api/jobs/enterprise-report', 'report', (c, b) => {
    const { type, p } = reportParams(b);
    const title = type === 'assessment' ? `Security assessment report → ${p.avName || p.av}` : `Portfolio risk report${p.appFilter ? ' — ' + p.appFilter : ''}`;
    return startJob(c, `report-${type}`, title, p, reportJob(type, p, c.user.username));
  });
  add('GET', '/api/reports/library', 'report', () => readIndex().map(e => ({ ...e, files: (e.files || []).filter(f => fs.existsSync(path.join(dataDir, f))) })).filter(e => e.files.length));
  add('DELETE', '/api/reports/library/:id', 'report', c => {
    const list = readIndex();
    const e = list.find(x => x.id === c.params.id);
    if (!e) throw new HttpError(404, 'Report not found');
    if (e.createdBy !== c.user.username && !auth.can(c.user, 'admin')) throw new HttpError(403, 'Only the author or an administrator can delete this report.');
    for (const f of e.files || []) { try { fs.rmSync(dataFile(f)); } catch { /* already gone */ } }
    writeIndex(list.filter(x => x !== e));
    record(c, 'report.delete', e.id);
    return { ok: true };
  });

  // Inline viewer for generated HTML reports: no scripts, sandboxed, styles only.
  add('GET', '/api/files/view', 'report', c => {
    const abs = dataFile(c.query.path);
    if (!abs.startsWith(DIRS.reports + path.sep) || path.extname(abs).toLowerCase() !== '.html') throw new HttpError(400, 'Only generated HTML reports can be viewed inline');
    record(c, 'report.view', rel(abs));
    const stat = fs.statSync(abs);
    c.res.writeHead(200, {
      ...SECURITY_HEADERS,
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox allow-modals allow-same-origin",
      'Content-Type': 'text/html; charset=utf-8', 'Content-Length': stat.size, 'Cache-Control': 'no-store',
    });
    fs.createReadStream(abs).pipe(c.res);
  });

  // ---------- Report schedules ----------
  const SCHED_FILE = path.join(dataDir, 'schedules.json');
  const readSched = () => { try { return JSON.parse(fs.readFileSync(SCHED_FILE, 'utf8')); } catch { return []; } };
  const writeSched = l => fs.writeFileSync(SCHED_FILE, JSON.stringify(l, null, 2));
  function nextRun(s, from = Date.now()) {
    const d = new Date(from);
    d.setSeconds(0, 0);
    d.setHours(s.hour, 0, 0, 0);
    if (d.getTime() <= from) d.setDate(d.getDate() + 1);
    if (s.frequency === 'weekly') { while (d.getDay() !== s.weekday) d.setDate(d.getDate() + 1); }
    if (s.frequency === 'monthly') { while (d.getDate() !== 1) d.setDate(d.getDate() + 1); }
    return d.getTime();
  }
  add('GET', '/api/reports/schedules', 'report', () => readSched());
  add('POST', '/api/reports/schedules', 'report', (c, b) => {
    const { type, p } = reportParams(b);
    const frequency = ['daily', 'weekly', 'monthly'].includes(b.frequency) ? b.frequency : 'weekly';
    const hour = Math.max(0, Math.min(23, Number(b.hour ?? 6) || 0));
    const weekday = Math.max(0, Math.min(6, Number(b.weekday ?? 1) || 0));
    const s = { id: require('crypto').randomUUID(), name: str(b.name, 120) || REPORT_TYPES[type].label, type, params: p, frequency, hour, weekday, enabled: true, createdBy: c.user.username, createdAt: Date.now() };
    s.nextRun = nextRun(s);
    const list = readSched(); list.push(s); writeSched(list);
    record(c, 'report.schedule.create', s.name, { type, frequency });
    return s;
  });
  add('PUT', '/api/reports/schedules/:id', 'report', (c, b) => {
    const list = readSched();
    const s = list.find(x => x.id === c.params.id);
    if (!s) throw new HttpError(404, 'Schedule not found');
    if (s.createdBy !== c.user.username && !auth.can(c.user, 'admin')) throw new HttpError(403, 'Only the owner or an administrator can change this schedule.');
    if (b.enabled !== undefined) s.enabled = !!b.enabled;
    if (b.runNow) s.nextRun = Date.now();
    else if (s.enabled) s.nextRun = nextRun(s);
    writeSched(list);
    record(c, 'report.schedule.update', s.name, { enabled: s.enabled, runNow: !!b.runNow });
    if (b.runNow) setImmediate(tickSchedules);
    return s;
  });
  add('DELETE', '/api/reports/schedules/:id', 'report', c => {
    const list = readSched();
    const s = list.find(x => x.id === c.params.id);
    if (!s) throw new HttpError(404, 'Schedule not found');
    if (s.createdBy !== c.user.username && !auth.can(c.user, 'admin')) throw new HttpError(403, 'Only the owner or an administrator can delete this schedule.');
    writeSched(list.filter(x => x !== s));
    record(c, 'report.schedule.delete', s.name);
    return { ok: true };
  });
  function tickSchedules() {
    const list = readSched();
    let changed = false;
    for (const s of list) {
      if (!s.enabled || !s.nextRun || s.nextRun > Date.now()) continue;
      const owner = auth.listUsers().find(u => u.username === s.createdBy && !u.disabled && auth.can(u, 'report'));
      s.nextRun = nextRun(s);
      changed = true;
      if (!owner) { s.lastError = 'Owner account no longer exists, is disabled or lost the report permission'; continue; }
      const job = jobs.create({ type: `report-${s.type}`, title: `Scheduled: ${s.name}`, user: s.createdBy, params: { ...s.params, scheduleId: s.id } },
        reportJob(s.type, { ...s.params, scheduleId: s.id }, s.createdBy));
      s.lastRun = Date.now(); s.lastJobId = job.id; s.lastError = null;
      audit.record({ user: s.createdBy, action: 'report.schedule.run', target: s.name, details: { jobId: job.id } });
    }
    if (changed) writeSched(list);
  }
  setInterval(tickSchedules, 60 * 1000).unref();

  // ---------- Job: SSC report (BIRT templates) ----------
  add('POST', '/api/jobs/report', 'report', (c, b) => {
    const name = req(b.name, 'Report name');
    const template = req(b.template, 'Report template');
    const format = ['pdf', 'doc', 'xls'].includes(b.format) ? b.format : 'pdf';
    const params = str(b.parameters, 4000).split(/[\r\n]+/).map(s => s.trim()).filter(Boolean);
    return startJob(c, 'ssc-report', `SSC report: ${name}`, { name, template, format, parameters: params }, async ctx => {
      const args = ['ssc', 'report', 'create', opt('--name', name), opt('--template', template), opt('--format', format), S()];
      if (params.length) args.push(opt('--parameters', params.join(',')));
      if (str(b.notes)) args.push(opt('--notes', str(b.notes, 1000)));
      const created = first(await ctx.runJson(args, { timeoutMs: 10 * 60 * 1000 }));
      const id = String(created.id);
      await ctx.run(['ssc', 'report', 'wait-for', id, '-i', '5s', '-t', '60m', S()], { timeoutMs: 65 * 60 * 1000 });
      const file = path.join(DIRS.reports, `${safeName(name)}-${stamp()}.${format}`);
      await ctx.run(['ssc', 'report', 'download', id, opt('--file', file), S()], { timeoutMs: 30 * 60 * 1000 });
      ctx.addFile(rel(file), `Report (${format.toUpperCase()})`);
      return { reportId: id, file: rel(file) };
    });
  });

  // ---------- Job: fcli actions (SARIF, summaries, policy checks, integrations) ----------
  const ACTIONS = {
    'appversion-summary': { label: 'Application version summary', ext: 'md', fileOpt: '--file' },
    'sarif-sast-report': { label: 'SARIF SAST report', ext: 'sarif', fileOpt: '--file' },
    'check-policy': { label: 'Security policy check', ext: null },
    'servicenow-csv-report': { label: 'ServiceNow CSV report', ext: 'csv', fileOpt: '--file' },
    'sonarqube-sast-report': { label: 'SonarQube external issues report', ext: 'json', fileOpt: '--file' },
    'gitlab-sast-report': { label: 'GitLab SAST report', ext: 'json', fileOpt: '--file' },
    'gitlab-dast-report': { label: 'GitLab DAST report', ext: 'json', fileOpt: '--file' },
    'gitlab-codequality-report': { label: 'GitLab Code Quality report', ext: 'json', fileOpt: '--file' },
  };
  add('GET', '/api/actions', 'report', () => Object.entries(ACTIONS).map(([id, a]) => ({ id, label: a.label, ext: a.ext })));
  add('POST', '/api/jobs/action', 'report', (c, b) => {
    const a = ACTIONS[b.action];
    if (!a) throw new HttpError(400, 'Unsupported action');
    const av = req(b.av, 'Application version');
    return startJob(c, 'action-' + b.action, `${a.label} → ${b.avName || av}`, { action: b.action, av, filterset: b.filterset }, async ctx => {
      const args = ['ssc', 'action', 'run', b.action, opt('--appversion', av), S()];
      if (str(b.filterset) && ['sarif-sast-report', 'check-policy'].includes(b.action)) args.push(opt('--filterset', str(b.filterset)));
      let file = null;
      if (a.ext) { file = path.join(DIRS.reports, `${b.action}-${safeName(b.avName || av)}-${stamp()}.${a.ext}`); args.push(opt(a.fileOpt, file)); }
      const r = await ctx.run(args, { timeoutMs: 60 * 60 * 1000, allowFail: b.action === 'check-policy' });
      if (file && fs.existsSync(file)) ctx.addFile(rel(file), a.label);
      if (b.action === 'check-policy') return { passed: r.code === 0, exitCode: r.code };
      return { file: file && rel(file) };
    });
  });

  // ---------- Job: fcli console (administrators) ----------
  add('POST', '/api/jobs/fcli', 'admin', (c, b) => {
    const args = fcli.parseCommandLine(req(b.command, 'Command'));
    if (!args.length) throw new HttpError(400, 'Empty command');
    if (['session'].includes(args[1]) && ['login'].includes(args[2])) throw new HttpError(400, 'Use the Fortify Connections page to log in, so secrets are never placed on the command line.');
    return startJob(c, 'fcli-console', 'fcli ' + fcli.redactArgs(args).join(' ').slice(0, 120), { command: fcli.redactArgs(args).join(' ') }, async ctx => {
      const r = await ctx.run(args, { timeoutMs: 2 * 60 * 60 * 1000, allowFail: true });
      if (r.code !== 0) throw new Error(`fcli exited with code ${r.code}`);
      return { exitCode: r.code };
    });
  });

  // ======================================================================
  // Dispatcher
  // ======================================================================
  return async function handle(req, res, url, ip) {
    const method = req.method === 'HEAD' ? 'GET' : req.method;
    let match = null, params = {};
    for (const r of routes) {
      if (r.method !== method) continue;
      const m = r.re.exec(url.pathname);
      if (m) { match = r; r.keys.forEach((k, i) => { params[k] = decodeURIComponent(m[i + 1]); }); break; }
    }
    if (!match) return sendJson(res, 404, { error: 'Not found' });

    try {
      if (method !== 'GET' && req.headers[CSRF_HEADER] !== CSRF_VALUE) throw new HttpError(403, 'Missing CSRF header');
      const session = auth.sessionFromRequest(req);
      if (match.perm !== 'public') {
        if (!session) throw new HttpError(401, 'Not signed in');
        if (session.user.mustChange && !match.options.allowMustChange) throw new HttpError(403, 'You must change your password before continuing.');
        if (match.perm !== 'any' && !auth.can(session.user, match.perm)) throw new HttpError(403, `Your role does not have the "${match.perm}" permission.`);
      }
      const c = { req, res, params, query: Object.fromEntries(url.searchParams), session, user: session?.user, ip };
      const body = match.options.raw || method === 'GET' || method === 'DELETE' ? {} : await readJson(req);
      const result = await match.handler(c, body);
      if (!res.headersSent && result !== undefined) sendJson(res, 200, result);
    } catch (e) {
      const status = e.status && e.status >= 400 && e.status < 600 ? e.status : 500;
      if (status >= 500 && !(e instanceof fcli.FcliError)) console.error('[api]', method, url.pathname, e);
      if (!res.headersSent) sendJson(res, status, { error: e.message || 'Internal error', needsLogin: !!e.needsLogin, output: e.output ? String(e.output).slice(0, 4000) : undefined });
      else try { res.end(); } catch { /* ignore */ }
    }
  };
};
