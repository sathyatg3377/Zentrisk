'use strict';
/**
 * GitHub (github.com and GitHub Enterprise Server) and GitLab (gitlab.com and self-managed) REST clients.
 * Only the REST API is used — repositories are downloaded as ZIP archives, so git is not needed on the server.
 * Tokens: GitHub personal access token (repo / contents:read), GitLab personal/group access token (read_api, read_repository).
 */
const fs = require('fs');
const http = require('http');
const https = require('https');

class ScmError extends Error { constructor(message, status) { super(message); this.status = status; } }

function request(url, { headers = {}, toFile, maxRedirects = 5, insecure = false, timeoutMs = 60000, authHost } = {}) {
  const u = new URL(url);
  const lib = u.protocol === 'https:' ? https : http;
  // Only send credentials to the API host itself, never to a redirect target on another host.
  const h = { 'User-Agent': 'AppSec-Command-Center', ...headers };
  if (authHost && u.host !== authHost) { delete h.Authorization; delete h['PRIVATE-TOKEN']; }
  return new Promise((resolve, reject) => {
    const r = lib.request(u, { method: 'GET', headers: h, rejectUnauthorized: !insecure, timeout: timeoutMs }, res => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && maxRedirects > 0) {
        res.resume();
        return resolve(request(new URL(res.headers.location, u).href, { headers: h, toFile, maxRedirects: maxRedirects - 1, insecure, timeoutMs, authHost }));
      }
      if (res.statusCode >= 400) {
        let body = '';
        res.on('data', d => { if (body.length < 4000) body += d; });
        res.on('end', () => {
          let msg = body;
          try { const j = JSON.parse(body); msg = j.message || j.error_description || j.error || body; } catch { /* text */ }
          const hint = res.statusCode === 401 ? ' — the access token is invalid or expired'
            : res.statusCode === 403 ? ' — the token lacks permission (or the API rate limit was reached)'
              : res.statusCode === 404 ? ' — not found, or the token cannot see it' : '';
          reject(new ScmError(`${u.host} answered HTTP ${res.statusCode}${hint}${msg ? ': ' + String(msg).slice(0, 300) : ''}`, res.statusCode));
        });
        return;
      }
      if (toFile) {
        const out = fs.createWriteStream(toFile);
        res.pipe(out);
        out.on('finish', () => resolve({ file: toFile, bytes: out.bytesWritten }));
        out.on('error', reject);
        return;
      }
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = text;
        try { data = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ data, headers: res.headers });
      });
    });
    r.on('timeout', () => r.destroy(new ScmError(`Timed out contacting ${u.host}`)));
    r.on('error', e => reject(e instanceof ScmError ? e : new ScmError(`Cannot reach ${u.host}: ${e.message}`)));
    r.end();
  });
}

class GitHub {
  constructor({ apiUrl, token, insecure }) {
    if (!token) throw new ScmError('GitHub is not connected. Add an access token under Repositories → Connect GitHub.', 400);
    this.api = (apiUrl || 'https://api.github.com').replace(/\/+$/, '');
    this.host = new URL(this.api).host;
    this.headers = { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    this.insecure = !!insecure;
  }
  get(p) { return request(this.api + p, { headers: this.headers, insecure: this.insecure, authHost: this.host }); }
  async me() { const { data } = await this.get('/user'); return { login: data.login, name: data.name || data.login, url: data.html_url }; }
  async repos({ max = 2000 } = {}) {
    const out = [];
    for (let page = 1; out.length < max; page++) {
      const { data } = await this.get(`/user/repos?per_page=100&page=${page}&sort=full_name&affiliation=owner,collaborator,organization_member`);
      if (!Array.isArray(data) || !data.length) break;
      for (const r of data) {
        out.push({ provider: 'github', remoteId: String(r.id), fullName: r.full_name, name: r.name, owner: r.owner && r.owner.login,
          defaultBranch: r.default_branch || 'main', language: r.language || '', private: !!r.private, archived: !!r.archived,
          webUrl: r.html_url, description: r.description || '', updatedAt: r.pushed_at || r.updated_at, sizeKB: r.size });
      }
      if (data.length < 100) break;
    }
    return out;
  }
  async branches(repo) {
    const { data } = await this.get(`/repos/${encodeRepo(repo.fullName)}/branches?per_page=100`);
    return (Array.isArray(data) ? data : []).map(b => b.name);
  }
  async languages(repo) { const { data } = await this.get(`/repos/${encodeRepo(repo.fullName)}/languages`); return data && typeof data === 'object' ? data : {}; }
  async download(repo, ref, file) {
    return request(`${this.api}/repos/${encodeRepo(repo.fullName)}/zipball/${encodeURIComponent(ref)}`, { headers: this.headers, toFile: file, insecure: this.insecure, authHost: this.host, timeoutMs: 30 * 60 * 1000 });
  }
}

class GitLab {
  constructor({ url, token, insecure }) {
    if (!token) throw new ScmError('GitLab is not connected. Add an access token under Repositories → Connect GitLab.', 400);
    this.base = (url || 'https://gitlab.com').replace(/\/+$/, '').replace(/\/api\/v4$/, '');
    this.api = this.base + '/api/v4';
    this.host = new URL(this.api).host;
    this.headers = { 'PRIVATE-TOKEN': token };
    this.insecure = !!insecure;
  }
  get(p) { return request(this.api + p, { headers: this.headers, insecure: this.insecure, authHost: this.host }); }
  async me() { const { data } = await this.get('/user'); return { login: data.username, name: data.name || data.username, url: data.web_url }; }
  async repos({ max = 2000 } = {}) {
    const out = [];
    for (let page = 1; out.length < max; page++) {
      const { data } = await this.get(`/projects?membership=true&simple=true&archived=false&order_by=path&sort=asc&per_page=100&page=${page}`);
      if (!Array.isArray(data) || !data.length) break;
      for (const r of data) {
        out.push({ provider: 'gitlab', remoteId: String(r.id), fullName: r.path_with_namespace, name: r.path || r.name, owner: r.namespace && r.namespace.full_path,
          defaultBranch: r.default_branch || 'main', language: '', private: r.visibility !== 'public', archived: !!r.archived,
          webUrl: r.web_url, description: r.description || '', updatedAt: r.last_activity_at });
      }
      if (data.length < 100) break;
    }
    return out;
  }
  async branches(repo) {
    const { data } = await this.get(`/projects/${encodeURIComponent(repo.remoteId || repo.fullName)}/repository/branches?per_page=100`);
    return (Array.isArray(data) ? data : []).map(b => b.name);
  }
  async languages(repo) {
    const { data } = await this.get(`/projects/${encodeURIComponent(repo.remoteId || repo.fullName)}/languages`);
    return data && typeof data === 'object' ? data : {};
  }
  async download(repo, ref, file) {
    return request(`${this.api}/projects/${encodeURIComponent(repo.remoteId || repo.fullName)}/repository/archive.zip?sha=${encodeURIComponent(ref)}`,
      { headers: this.headers, toFile: file, insecure: this.insecure, authHost: this.host, timeoutMs: 30 * 60 * 1000 });
  }
}

const encodeRepo = fullName => String(fullName).split('/').map(encodeURIComponent).join('/');

module.exports = { GitHub, GitLab, ScmError };
