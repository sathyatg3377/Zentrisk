'use strict';
/**
 * Zentrisk — enterprise web console for the Fortify toolchain.
 *
 * Environment variables:
 *   HOST            Interface to bind (default 127.0.0.1; use 0.0.0.0 to serve your network)
 *   PORT            Port (default 8087)
 *   DATA_DIR        Where users, settings, jobs, audit log and scan files are stored (default ./data)
 *   TLS_CERT/TLS_KEY  PEM files to enable HTTPS (strongly recommended when HOST is not localhost)
 *   TRUST_PROXY     Set to 1 when running behind a reverse proxy, to log the client IP from X-Forwarded-For
 *   FCLI_PATH       Path to fcli (otherwise auto-detected / configured in Admin → Settings)
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');

const { Auth } = require('./lib/auth');
const { AuditLog } = require('./lib/audit');
const { Jobs } = require('./lib/jobs');
const { Settings } = require('./lib/settings');
const { serveStatic, sendJson, SECURITY_HEADERS } = require('./lib/http');
const tools = require('./lib/tools');
const fcli = require('./lib/fcli');
const createApi = require('./lib/routes');
const { Secrets } = require('./lib/secrets');

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 8087);
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const PUBLIC_DIR = path.join(__dirname, 'public');
const TLS = process.env.TLS_CERT && process.env.TLS_KEY;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

fs.mkdirSync(DATA_DIR, { recursive: true });

const settings = new Settings(DATA_DIR);
const audit = new AuditLog(DATA_DIR);
const secrets = new Secrets(DATA_DIR);
const auth = new Auth(DATA_DIR);
const jobs = new Jobs(DATA_DIR, audit, { maxConcurrent: settings.get().maxConcurrentJobs });
const detected = tools.detect(settings);
fcli.setFcliPath(detected.fcliPath);

const api = createApi({ auth, audit, jobs, settings, secrets, dataDir: DATA_DIR, secure: !!TLS });

function clientIp(req) {
  if (TRUST_PROXY && req.headers['x-forwarded-for']) return String(req.headers['x-forwarded-for']).split(',')[0].trim();
  return req.socket.remoteAddress;
}

async function onRequest(req, res) {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch { res.writeHead(400); return res.end(); }
  if (TLS) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  if (url.pathname.startsWith('/api/')) return api(req, res, url, clientIp(req));
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed' });
  if (serveStatic(req, res, PUBLIC_DIR)) return;
  res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain' });
  res.end('Not found');
}

const server = TLS
  ? https.createServer({ cert: fs.readFileSync(process.env.TLS_CERT), key: fs.readFileSync(process.env.TLS_KEY) }, onRequest)
  : http.createServer(onRequest);

server.requestTimeout = 0; // large uploads and long-lived log streams
server.headersTimeout = 60000;

server.on('error', err => {
  if (err.code === 'EADDRINUSE') {
    console.error(`\n  Port ${PORT} on ${HOST} is already in use — most likely another copy of this app is still running.`);
    console.error('  Stop it first (Ctrl+C in the window where it runs), or find its process ID with:');
    console.error(`    Get-NetTCPConnection -LocalPort ${PORT} -State Listen | Select-Object OwningProcess`);
    console.error('  and stop it with Stop-Process -Id <id>. Or start this copy on another port: $env:PORT=8091; npm start\n');
  } else if (err.code === 'EACCES') {
    console.error(`\n  Not allowed to listen on port ${PORT}. Choose another port: $env:PORT=8091; npm start\n`);
  } else {
    console.error(err);
  }
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  const proto = TLS ? 'https' : 'http';
  const shown = HOST === '0.0.0.0' ? 'localhost' : HOST;
  console.log(`\n  ${settings.get().appName}`);
  console.log(`  Listening on ${proto}://${shown}:${PORT}`);
  console.log(`  Data directory: ${DATA_DIR}`);
  console.log(`  fcli: ${detected.fcliPath} (${detected.fcliSource})`);
  console.log(`  WebInspect API: ${settings.get().webinspectUrl || 'not configured'}`);
  console.log('  Scan tools are managed through fcli (Admin → Integrations → Toolchain).');
  if (!TLS && HOST !== '127.0.0.1' && HOST !== 'localhost') {
    console.warn('\n  WARNING: serving plain HTTP on a network interface. Set TLS_CERT and TLS_KEY to enable HTTPS.');
  }
  const pwd = auth.bootstrap();
  if (pwd) {
    const file = path.join(DATA_DIR, 'initial-admin-password.txt');
    fs.writeFileSync(file, `username: admin\npassword: ${pwd}\n\nYou will be asked to change this password at first sign-in. Delete this file afterwards.\n`, { mode: 0o600 });
    console.log('\n  First start: created administrator account "admin".');
    console.log(`  The initial password is in: ${file}`);
    console.log('  You must change it at first sign-in.\n');
  }
});

function shutdown() { console.log('Shutting down…'); server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); }
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
