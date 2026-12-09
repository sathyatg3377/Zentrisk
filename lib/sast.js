'use strict';
/**
 * ScanCentral SAST packaging profiles. The server only needs fcli and the ScanCentral Client:
 * source code is packaged with `scancentral package` (through fcli) and translated + scanned on the
 * ScanCentral SAST sensors — OpenText SAST (sourceanalyzer) is never run on this server.
 */
const fs = require('fs');
const path = require('path');

/** Language / build profiles shown in the UI. `bt` is the ScanCentral Client build tool. */
const PROFILES = [
  { id: 'auto', label: 'Auto-detect from the code', bt: null },
  { id: 'java-maven', label: 'Java — Maven (pom.xml)', bt: 'mvn', needs: ['mvn'], wrapper: 'mvnw' },
  { id: 'java-gradle', label: 'Java / Kotlin — Gradle', bt: 'gradle', needs: ['gradle'], wrapper: 'gradlew' },
  { id: 'java', label: 'Java / Kotlin / Scala — sources only (no build)', bt: 'none' },
  { id: 'dotnet', label: '.NET / C# — dotnet SDK', bt: 'dotnet', needs: ['dotnet'] },
  { id: 'msbuild', label: '.NET Framework — MSBuild', bt: 'msbuild', needs: ['msbuild'] },
  { id: 'javascript', label: 'JavaScript / TypeScript / Node.js', bt: 'none' },
  { id: 'python', label: 'Python', bt: 'none' },
  { id: 'php', label: 'PHP', bt: 'none' },
  { id: 'go', label: 'Go', bt: 'none' },
  { id: 'ruby', label: 'Ruby', bt: 'none' },
  { id: 'apex', label: 'Salesforce Apex', bt: 'none' },
  { id: 'other', label: 'Other (SQL, ColdFusion, config, IaC…)', bt: 'none' },
];

const SKIP_DIRS = new Set(['.git', 'node_modules', '.idea', '.vscode', 'target', 'build', 'dist', 'bin', 'obj', '.gradle', 'vendor', '__pycache__', '.venv', 'venv']);
const EXT_LANG = {
  '.java': 'java', '.kt': 'java', '.scala': 'java', '.cs': 'dotnet', '.vb': 'dotnet', '.js': 'javascript', '.jsx': 'javascript', '.ts': 'javascript',
  '.tsx': 'javascript', '.vue': 'javascript', '.py': 'python', '.php': 'php', '.go': 'go', '.rb': 'ruby', '.cls': 'apex', '.trigger': 'apex',
  '.sql': 'other', '.cfm': 'other', '.cfc': 'other',
};

function which(cmd) {
  const exts = process.platform === 'win32' ? (process.env.PATHEXT || '.EXE;.CMD;.BAT').split(';') : [''];
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    for (const e of exts) {
      const f = path.join(dir, cmd + e.toLowerCase());
      const F = path.join(dir, cmd + e);
      if (fs.existsSync(F)) return F;
      if (fs.existsSync(f)) return f;
    }
  }
  return null;
}

/** Walk up to `maxFiles` files, collecting build files and a language histogram. */
function scan(dir, maxFiles = 20000) {
  const counts = {}, build = new Set();
  let n = 0;
  const walk = (d, depth) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of list) {
      if (n > maxFiles) return;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && depth < 12) walk(path.join(d, e.name), depth + 1); continue; }
      n++;
      const name = e.name.toLowerCase();
      if (depth <= 3) {
        if (name === 'pom.xml') build.add('maven');
        if (name === 'build.gradle' || name === 'build.gradle.kts') build.add('gradle');
        if (name === 'mvnw' || name === 'mvnw.cmd') build.add('mvnw');
        if (name === 'gradlew' || name === 'gradlew.bat') build.add('gradlew');
        if (name.endsWith('.sln')) build.add('sln');
        if (name.endsWith('.csproj') || name.endsWith('.vbproj')) build.add('csproj');
        if (name === 'package.json') build.add('npm');
        if (name === 'requirements.txt' || name === 'pyproject.toml' || name === 'setup.py') build.add('python');
        if (name === 'composer.json') build.add('php');
        if (name === 'go.mod') build.add('go');
        if (name === 'gemfile') build.add('ruby');
        if (name === 'sfdx-project.json') build.add('apex');
      }
      const lang = EXT_LANG[path.extname(name)];
      if (lang) counts[lang] = (counts[lang] || 0) + 1;
    }
  };
  walk(dir, 0);
  const languages = Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ id: k, files: v }));
  return { files: n, languages, build: [...build] };
}

/** Choose a profile for a source tree. Returns { profile, reason, notes[] }. */
function detect(dir) {
  const s = scan(dir);
  const notes = [];
  const has = b => s.build.includes(b);
  const main = (s.languages[0] || {}).id;
  let id;
  if (has('maven') && (main === 'java' || !main)) {
    if (which('mvn') || has('mvnw')) id = 'java-maven';
    else { id = 'java'; notes.push('pom.xml found but Maven is not installed on this server (and there is no mvnw wrapper): packaging Java sources without resolving dependencies.'); }
  } else if (has('gradle') && (main === 'java' || !main)) {
    if (which('gradle') || has('gradlew')) id = 'java-gradle';
    else { id = 'java'; notes.push('build.gradle found but Gradle is not installed on this server (and there is no gradlew wrapper): packaging Java sources without a build.'); }
  } else if ((has('sln') || has('csproj')) && (main === 'dotnet' || !main)) {
    if (which('dotnet')) id = 'dotnet';
    else if (which('msbuild')) id = 'msbuild';
    else id = 'dotnet';
  } else if (main === 'java') id = 'java';
  else if (main && PROFILES.some(p => p.id === main)) id = main;
  else if (has('npm')) id = 'javascript';
  else if (has('python')) id = 'python';
  else if (has('php')) id = 'php';
  else if (has('go')) id = 'go';
  else id = 'other';
  const profile = PROFILES.find(p => p.id === id);
  const reason = `${s.files} files; main language ${main || 'unknown'}${s.build.length ? `; build files: ${s.build.join(', ')}` : ''}`;
  return { profile, reason, notes, summary: s };
}

/**
 * Build `scancentral package` options for a profile. Values are validated so they can be passed
 * through fcli's --extra-opts (space separated).
 */
function packageOptions(profileId, dir, o = {}) {
  let profile = PROFILES.find(p => p.id === profileId) || PROFILES[0];
  const notes = [];
  if (profile.id === 'auto') { const d = detect(dir); profile = d.profile; notes.push(`Auto-detected: ${profile.label} (${d.reason})`, ...d.notes); }
  if (profile.needs && !profile.needs.some(which) && !(profile.wrapper && fs.existsSync(path.join(dir, profile.wrapper)))) {
    const tool = profile.needs.join('/');
    if (profile.bt === 'mvn' || profile.bt === 'gradle') {
      notes.push(`${tool} is not installed on this server — packaging the sources without a build instead.`);
      profile = PROFILES.find(p => p.id === 'java');
    } else {
      throw new Error(`${profile.label} needs "${tool}" on this server to package the project. Install the .NET SDK / Build Tools, or choose another option.`);
    }
  }
  const opts = ['-bt', profile.bt];
  if (o.includeTests) opts.push('-t');
  if (o.skipBuild && profile.bt !== 'none') opts.push('-skipBuild');
  if (o.oss) opts.push('-oss');
  if (profile.id === 'python' && o.pythonVersion) {
    if (!/^[23]$/.test(String(o.pythonVersion))) throw new Error('Python version must be 2 or 3');
    opts.push('-yv', String(o.pythonVersion));
  }
  if (profile.id === 'php' && o.phpVersion) {
    if (!/^\d+(\.\d+){0,2}$/.test(String(o.phpVersion))) throw new Error('PHP version must look like 8.2');
    opts.push('-hv', String(o.phpVersion));
  }
  if (o.buildFile) {
    if (!/^[\w./-]{1,200}$/.test(o.buildFile) || o.buildFile.includes('..')) throw new Error('Build file must be a relative path without spaces');
    if (profile.bt !== 'none') opts.push('-bf', o.buildFile);
  }
  for (const ex of o.excludes || []) {
    if (!/^[\w./*?-]{1,200}$/.test(ex) || ex.includes('..')) throw new Error(`Exclude pattern "${ex}" may only contain letters, digits and . / * ? - _`);
    opts.push('-exclude', ex);
  }
  return { profile, opts, notes };
}

module.exports = { PROFILES, detect, packageOptions, which, scan };
