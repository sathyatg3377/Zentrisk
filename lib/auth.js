'use strict';
/**
 * Application users, roles (RBAC), password hashing and login sessions.
 * Passwords are hashed with scrypt; sessions are random 256-bit tokens kept in memory
 * and sent as HttpOnly, SameSite=Strict cookies.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PERMISSIONS = {
  view: 'View applications, issues, scans and jobs',
  audit: 'Audit issues (analysis, comments, suppression, assignment)',
  scan: 'Start/stop SAST & DAST scans, upload artifacts, create application versions',
  manage: 'Manage application versions: settings, attributes, user access, delete artifacts and versions',
  aviator: 'Run Fortify Aviator audits and correlation',
  remediate: 'Preview and download Aviator remediations',
  apply: 'Apply Aviator remediations to source code on the server',
  report: 'Generate reports and run reporting actions',
  admin: 'Manage users, settings, Fortify connections, fcli console and audit log',
};

const ROLES = {
  admin: { label: 'Administrator', perms: Object.keys(PERMISSIONS) },
  lead: { label: 'Security Lead', perms: ['view', 'audit', 'scan', 'manage', 'aviator', 'remediate', 'apply', 'report'] },
  auditor: { label: 'Security Auditor', perms: ['view', 'audit', 'aviator', 'report'] },
  developer: { label: 'Developer', perms: ['view', 'remediate', 'report'] },
  viewer: { label: 'Viewer', perms: ['view'] },
};

const IDLE_MS = 8 * 60 * 60 * 1000;
const ABSOLUTE_MS = 24 * 60 * 60 * 1000;
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const COOKIE = 'acc_sid';

class AuthError extends Error { constructor(msg, status = 401) { super(msg); this.status = status; } }

function hashPassword(pwd) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pwd, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$${salt.toString('base64')}$${hash.toString('base64')}`;
}

function verifyPassword(pwd, stored) {
  try {
    const [alg, n, salt, hash] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(hash, 'base64');
    const actual = crypto.scryptSync(pwd, Buffer.from(salt, 'base64'), expected.length, { N: Number(n), r: 8, p: 1 });
    return crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}

function checkPasswordPolicy(pwd) {
  if (typeof pwd !== 'string' || pwd.length < 12) throw new AuthError('Password must be at least 12 characters long.', 400);
  if (!/[A-Za-z]/.test(pwd) || !/[0-9]/.test(pwd)) throw new AuthError('Password must contain both letters and digits.', 400);
}

const USERNAME_RE = /^[A-Za-z0-9._@-]{2,64}$/;

class Auth {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'users.json');
    this.users = fs.existsSync(this.file) ? JSON.parse(fs.readFileSync(this.file, 'utf8')) : {};
    this.sessions = new Map();
    this.failures = new Map();
    setInterval(() => this._sweep(), 10 * 60 * 1000).unref();
  }

  _save() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.users, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  _sweep() {
    const now = Date.now();
    for (const [sid, s] of this.sessions) if (now - s.lastSeen > IDLE_MS || now - s.created > ABSOLUTE_MS) this.sessions.delete(sid);
    for (const [k, f] of this.failures) if (now - f.first > LOCK_MS) this.failures.delete(k);
  }

  /** Create an initial administrator when no users exist. Returns the generated password, or null. */
  bootstrap() {
    if (Object.keys(this.users).length) return null;
    const pwd = crypto.randomBytes(12).toString('base64url') + '7a';
    this.users.admin = { username: 'admin', displayName: 'Administrator', role: 'admin', hash: hashPassword(pwd), mustChange: true, disabled: false, createdAt: new Date().toISOString() };
    this._save();
    return pwd;
  }

  publicUser(u) {
    if (!u) return null;
    return { username: u.username, displayName: u.displayName || u.username, role: u.role, roleLabel: ROLES[u.role]?.label, disabled: !!u.disabled, mustChange: !!u.mustChange, createdAt: u.createdAt, lastLogin: u.lastLogin || null };
  }

  perms(u) { return u ? (ROLES[u.role]?.perms || []) : []; }
  can(u, perm) { return !!u && this.perms(u).includes(perm); }

  login(username, password, ip) {
    const key = `${ip}|${String(username).toLowerCase()}`;
    const f = this.failures.get(key);
    if (f && f.count >= MAX_FAILS && Date.now() - f.first < LOCK_MS) {
      throw new AuthError('Too many failed attempts. Try again in 15 minutes.', 429);
    }
    const u = this.users[String(username).toLowerCase()];
    // Always run a hash comparison to keep timing similar for unknown users.
    const ok = verifyPassword(String(password || ''), u ? u.hash : 'scrypt$16384$AAAAAAAAAAAAAAAAAAAAAA==$AAAA');
    if (!u || !ok || u.disabled) {
      const cur = f && Date.now() - f.first < LOCK_MS ? f : { count: 0, first: Date.now() };
      cur.count++;
      this.failures.set(key, cur);
      throw new AuthError(u && u.disabled && ok ? 'Account is disabled.' : 'Invalid username or password.');
    }
    this.failures.delete(key);
    u.lastLogin = new Date().toISOString();
    this._save();
    const sid = crypto.randomBytes(32).toString('base64url');
    this.sessions.set(sid, { username: u.username, created: Date.now(), lastSeen: Date.now(), ip });
    return { sid, user: u };
  }

  logout(sid) { this.sessions.delete(sid); }

  sidFromRequest(req) {
    const header = req.headers.cookie || '';
    for (const part of header.split(';')) {
      const [k, ...v] = part.trim().split('=');
      if (k === COOKIE) return v.join('=');
    }
    return null;
  }

  sessionFromRequest(req) {
    const sid = this.sidFromRequest(req);
    if (!sid) return null;
    const s = this.sessions.get(sid);
    if (!s) return null;
    const now = Date.now();
    if (now - s.lastSeen > IDLE_MS || now - s.created > ABSOLUTE_MS) { this.sessions.delete(sid); return null; }
    const u = this.users[s.username];
    if (!u || u.disabled) { this.sessions.delete(sid); return null; }
    s.lastSeen = now;
    return { sid, user: u };
  }

  cookie(sid, secure) {
    const attrs = [`${COOKIE}=${sid}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${Math.floor(ABSOLUTE_MS / 1000)}`];
    if (secure) attrs.push('Secure');
    return attrs.join('; ');
  }

  clearCookie(secure) { return `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`; }

  changePassword(username, current, next) {
    const u = this.users[username];
    if (!u || !verifyPassword(String(current || ''), u.hash)) throw new AuthError('Current password is incorrect.', 400);
    if (current === next) throw new AuthError('New password must differ from the current password.', 400);
    checkPasswordPolicy(next);
    u.hash = hashPassword(next);
    u.mustChange = false;
    this._save();
  }

  listUsers() { return Object.values(this.users).map(u => this.publicUser(u)).sort((a, b) => a.username.localeCompare(b.username)); }

  _adminCount(exclude) { return Object.values(this.users).filter(u => u.role === 'admin' && !u.disabled && u.username !== exclude).length; }

  createUser({ username, displayName, role, password }) {
    const name = String(username || '').toLowerCase();
    if (!USERNAME_RE.test(name)) throw new AuthError('Username must be 2-64 characters: letters, digits, . _ @ -', 400);
    if (this.users[name]) throw new AuthError('User already exists.', 409);
    if (!ROLES[role]) throw new AuthError('Unknown role.', 400);
    checkPasswordPolicy(password);
    this.users[name] = { username: name, displayName: String(displayName || name).slice(0, 100), role, hash: hashPassword(password), mustChange: true, disabled: false, createdAt: new Date().toISOString() };
    this._save();
    return this.publicUser(this.users[name]);
  }

  updateUser(username, { displayName, role, disabled, password }) {
    const u = this.users[username];
    if (!u) throw new AuthError('User not found.', 404);
    if (role !== undefined) {
      if (!ROLES[role]) throw new AuthError('Unknown role.', 400);
      if (u.role === 'admin' && role !== 'admin' && this._adminCount(username) === 0) throw new AuthError('Cannot remove the last administrator.', 400);
      u.role = role;
    }
    if (disabled !== undefined) {
      if (disabled && u.role === 'admin' && this._adminCount(username) === 0) throw new AuthError('Cannot disable the last administrator.', 400);
      u.disabled = !!disabled;
    }
    if (displayName !== undefined) u.displayName = String(displayName).slice(0, 100);
    if (password) { checkPasswordPolicy(password); u.hash = hashPassword(password); u.mustChange = true; }
    this._save();
    if (u.disabled || password || role !== undefined) this.killSessions(username);
    return this.publicUser(u);
  }

  deleteUser(username) {
    const u = this.users[username];
    if (!u) throw new AuthError('User not found.', 404);
    if (u.role === 'admin' && this._adminCount(username) === 0) throw new AuthError('Cannot delete the last administrator.', 400);
    delete this.users[username];
    this._save();
    this.killSessions(username);
  }

  killSessions(username) { for (const [sid, s] of this.sessions) if (s.username === username) this.sessions.delete(sid); }
}

module.exports = { Auth, AuthError, ROLES, PERMISSIONS };
