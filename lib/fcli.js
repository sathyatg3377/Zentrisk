'use strict';
/**
 * Thin, safe wrapper around the fcli executable.
 * - Never uses a shell: arguments are passed as an array, so user input cannot inject commands.
 * - User-supplied option values are always passed as a single "--opt=value" token (see opt()).
 * - Secrets are passed through environment variables, never on the command line.
 */
const { spawn } = require('child_process');

let FCLI = process.env.FCLI_PATH || 'fcli';
function setFcliPath(p) { if (p) FCLI = p; }
function getFcliPath() { return FCLI; }

class FcliError extends Error {
  constructor(message, { status = 502, output = '', code } = {}) {
    super(message);
    this.status = status;
    this.output = output;
    this.exitCode = code;
    this.needsLogin = /session|expired|not logged|unauthori[sz]ed|\b401\b|login/i.test(message);
  }
}

// fcli secret options, plus WebInspect (WI.exe) credential options whose next token is a secret.
const SECRET_OPTS = new Set([
  '--password', '--token', '--client-auth-token', '--client-secret', '--publish-token', '-p', '-c',
  '-ab', '-an', '-ad', '-ak', '-ac', '-aa', '-at', '-ls', '-pxp', '-ccp',
]);

function redactArgs(args) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    const eq = a.indexOf('=');
    if (a.startsWith('-') && eq > 0 && SECRET_OPTS.has(a.slice(0, eq))) {
      const v = a.slice(eq + 1);
      out.push(a.slice(0, eq) + '=' + (v.startsWith('env:') || v.startsWith('file:') ? v : '****'));
      continue;
    }
    out.push(a);
    if (SECRET_OPTS.has(a) && i + 1 < args.length && !String(args[i + 1]).startsWith('-')) { out.push('****'); i++; }
  }
  return out;
}

function quoteArg(a) { return /[\s"']/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a; }
function displayCommand(args, bin) {
  const name = bin ? require('path').basename(bin) : 'fcli';
  return name + ' ' + redactArgs(args).map(quoteArg).join(' ');
}

const ANSI = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
function stripAnsi(s) { return s.replace(ANSI, ''); }

/** Build a single "--name=value" token. Rejects control characters. */
function opt(name, value) {
  const v = String(value);
  if (/[\r\n\0]/.test(v)) throw new FcliError(`Invalid value for ${name}`, { status: 400 });
  return `${name}=${v}`;
}

/** Validate a positional identifier (ids, job tokens). */
function ident(value, what = 'identifier') {
  const v = String(value ?? '');
  if (!/^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$/.test(v)) throw new FcliError(`Invalid ${what}`, { status: 400 });
  return v;
}

/** Turn a (possibly huge, Java stack-trace laden) fcli error output into a short human message. */
function summarizeError(text) {
  if (!text) return '';
  const lines = stripAnsi(text).split(/\r?\n/).map(l => l.trim())
    .filter(l => l && !/^at\s/.test(l) && !/^\.\.\.\s\d+\smore/.test(l) && !/^Suppressed:/.test(l));
  const cleaned = [];
  for (let l of lines) {
    l = l.replace(/^Caused by:\s*/, '');
    let prev;
    do { prev = l; l = l.replace(/^(?:[\w$]+\.)*[\w$]*(Exception|Error)\s*:\s*/, ''); } while (l !== prev);
    if (l && !cleaned.includes(l)) cleaned.push(l);
    if (cleaned.length >= 3) break;
  }
  const msg = cleaned.join(' — ');
  return msg.length > 600 ? msg.slice(0, 600) + '…' : msg;
}

function exec(args, opts = {}) {
  const { env = {}, timeoutMs = 10 * 60 * 1000, onLine, onSpawn, cwd } = opts;
  const bin = opts.bin || FCLI;
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(bin, args.map(String), {
        env: { ...process.env, ...env, NO_COLOR: '1', TERM: 'dumb' },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        cwd,
      });
    } catch (e) {
      return reject(new FcliError(`Unable to start fcli (${FCLI}): ${e.message}`, { status: 500 }));
    }
    if (onSpawn) onSpawn(child);
    let stdout = '', stderr = '', timedOut = false;
    const partial = { out: '', err: '' };
    const feed = (stream, chunk) => {
      if (!onLine) return;
      const text = partial[stream] + stripAnsi(chunk);
      const parts = text.split(/\r\n|\n|\r/);
      partial[stream] = parts.pop();
      for (const p of parts) if (p.trim()) onLine(p, stream);
    };
    child.stdout.on('data', d => { const s = d.toString('utf8'); stdout += s; feed('out', s); });
    child.stderr.on('data', d => { const s = d.toString('utf8'); stderr += s; feed('err', s); });
    const timer = setTimeout(() => { timedOut = true; try { child.kill(); } catch { /* ignore */ } }, timeoutMs);
    child.on('error', e => {
      clearTimeout(timer);
      reject(new FcliError(e.code === 'ENOENT'
        ? `Executable not found (${bin}). Install it or set its path in Admin → Settings.`
        : `${bin} failed to start: ${e.message}`, { status: 500 }));
    });
    child.on('close', code => {
      clearTimeout(timer);
      if (onLine) for (const s of ['out', 'err']) if (partial[s].trim()) onLine(partial[s], s);
      resolve({ code, stdout: stripAnsi(stdout), stderr: stripAnsi(stderr), timedOut });
    });
  });
}

function parseJson(stdout) {
  const t = (stdout || '').trim();
  if (!t) return [];
  try { return JSON.parse(t); } catch { /* fall through */ }
  const m = t.search(/^[\[{]/m);
  if (m >= 0) { try { return JSON.parse(t.slice(m)); } catch { /* fall through */ } }
  throw new FcliError('fcli returned output that is not valid JSON', { output: t.slice(0, 2000) });
}

/** Run fcli and return parsed JSON output; throw FcliError on failure. */
async function json(args, opts = {}) {
  const r = await exec([...args, '-o', 'json'], opts);
  if (r.timedOut) throw new FcliError('fcli command timed out', { status: 504 });
  if (r.code !== 0) {
    throw new FcliError(summarizeError(r.stderr || r.stdout) || `fcli exited with code ${r.code}`, { output: (r.stderr || r.stdout).slice(0, 4000), code: r.code });
  }
  return parseJson(r.stdout);
}

/** Run fcli and return plain text output; throw FcliError on failure. */
async function text(args, opts = {}) {
  const r = await exec(args, opts);
  if (r.code !== 0) throw new FcliError(summarizeError(r.stderr || r.stdout) || `fcli exited with code ${r.code}`, { code: r.code });
  return r.stdout;
}

/** Split a command line typed in the console into arguments (no shell semantics, no variable expansion). */
function parseCommandLine(str) {
  const args = [];
  let cur = '', quote = null, has = false;
  for (const ch of String(str)) {
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; has = true; continue; }
    if (/\s/.test(ch)) { if (has || cur) { args.push(cur); cur = ''; has = false; } continue; }
    cur += ch; has = true;
  }
  if (quote) throw new FcliError('Unterminated quote in command', { status: 400 });
  if (has || cur) args.push(cur);
  if (args[0] && args[0].toLowerCase().replace(/\.exe$/, '') === 'fcli') args.shift();
  return args;
}

module.exports = {
  FcliError, exec, json, text, parseJson, opt, ident, redactArgs, displayCommand,
  summarizeError, parseCommandLine, stripAnsi, setFcliPath, getFcliPath,
};
