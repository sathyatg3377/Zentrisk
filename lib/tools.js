'use strict';
/**
 * Portable Fortify toolchain management.
 *
 * The only binary the server needs to locate itself is fcli. Everything else is managed through
 * fcli's own tool registry ("fcli tool ..."), so nothing depends on machine-specific install paths:
 *   - ScanCentral SAST Client: installed on demand by fcli (with its own JRE),
 *     or auto-installed by the `package` action for the right controller version.
 *   - SAST scans run on ScanCentral SAST sensors; OpenText SAST (sourceanalyzer) is not needed here.
 *   - DAST runs through REST APIs (WebInspect API, ScanCentral DAST), so no local DAST binary is used.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const fcli = require('./fcli');

const IS_WIN = process.platform === 'win32';
const FCLI_BIN = IS_WIN ? 'fcli.exe' : 'fcli';

function isFile(p) { try { return !!p && fs.statSync(p).isFile(); } catch { return false; } }

function onPath(name) {
  for (const d of (process.env.PATH || '').split(path.delimiter).filter(Boolean)) {
    const p = path.join(d, name);
    if (isFile(p)) return p;
  }
  return null;
}

/** Candidate locations for fcli, in priority order. */
function fcliCandidates(settings) {
  const s = settings.get();
  const appDir = path.join(__dirname, '..');
  const home = os.homedir();
  return [
    s.fcliPath && { source: 'settings', path: s.fcliPath },
    process.env.FCLI_PATH && { source: 'FCLI_PATH', path: process.env.FCLI_PATH },
    process.env.FCLI_HOME && { source: 'FCLI_HOME', path: path.join(process.env.FCLI_HOME, FCLI_BIN) },
    process.env.FCLI_HOME && { source: 'FCLI_HOME', path: path.join(process.env.FCLI_HOME, 'bin', FCLI_BIN) },
    { source: 'bundled', path: path.join(appDir, 'tools', FCLI_BIN) },
    { source: 'bundled', path: path.join(appDir, 'tools', 'fcli', FCLI_BIN) },
    { source: 'fcli tool home', path: path.join(home, 'fortify', 'tools', 'bin', FCLI_BIN) },
    { source: 'PATH', path: onPath(FCLI_BIN) },
  ].filter(c => c && c.path);
}

/** Resolve the fcli binary. Explicit configuration always wins. */
function detect(settings) {
  const found = fcliCandidates(settings).find(c => isFile(c.path));
  return { fcliPath: found ? found.path : 'fcli', fcliSource: found ? found.source : 'not found' };
}

const asArray = x => (Array.isArray(x) ? x : x ? [x] : []);
const pickTool = t => ({
  version: t.version, aliases: t.aliasesString || '', installed: t.installed === 'Yes' || t.installed === true,
  isDefault: !!t.default || t.isDefaultMarker === '*', installDir: t.installDir || null, stable: t.stable,
});

/** Inventory of fcli plus the tools it manages (installed versions only, plus latest available). */
async function inventory(paths) {
  const out = { fcli: { path: paths.fcliPath, source: paths.fcliSource } };
  try {
    const r = await fcli.exec(['--version'], { timeoutMs: 30000 });
    out.fcli.available = true;
    out.fcli.version = (r.stdout || '').trim().split(/\r?\n/)[0];
  } catch (e) { out.fcli.available = false; out.fcli.error = e.message; return out; }

  const list = async tool => {
    try {
      const all = asArray(await fcli.json(['tool', tool, 'list'], { timeoutMs: 60000 })).map(pickTool);
      return { installed: all.filter(t => t.installed), latest: all.find(t => /\blatest\b/.test(t.aliases))?.version || all[0]?.version || null };
    } catch (e) { return { installed: [], error: e.message }; }
  };
  out.scClient = await list('sc-client');
  return out;
}

module.exports = { detect, inventory, fcliCandidates };
