'use strict';
/**
 * Background job engine. Long-running fcli work (packaging, scans, Aviator audits, reports...)
 * runs as a job with a live log that the UI streams over Server-Sent Events.
 * Jobs are queued with a configurable concurrency limit and persisted (with truncated logs).
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const fcli = require('./fcli');

const MAX_LOG = 5000;
const KEEP_JOBS = 300;

class Jobs {
  constructor(dataDir, audit, { maxConcurrent = 4 } = {}) {
    this.file = path.join(dataDir, 'jobs.json');
    this.audit = audit;
    this.maxConcurrent = maxConcurrent;
    this.jobs = new Map();
    this.ctx = new Map();
    this.listeners = new Map();
    this.queue = [];
    this.running = 0;
    this._saveTimer = null;
    if (fs.existsSync(this.file)) {
      try {
        for (const j of JSON.parse(fs.readFileSync(this.file, 'utf8'))) {
          if (j.status === 'running' || j.status === 'queued') { j.status = 'interrupted'; j.error = 'Server restarted while job was active.'; j.endedAt = j.endedAt || Date.now(); }
          this.jobs.set(j.id, j);
        }
      } catch (e) { console.error('[jobs] could not load job history:', e.message); }
    }
  }

  summary(j) {
    const { log, ...rest } = j;
    return { ...rest, logLines: log.length, lastLine: log.length ? log[log.length - 1].m : '' };
  }

  list() { return [...this.jobs.values()].sort((a, b) => b.createdAt - a.createdAt).map(j => this.summary(j)); }
  get(id) { return this.jobs.get(id); }

  /**
   * Create and enqueue a job.
   * @param {object} meta { type, title, user, params }
   * @param {(ctx) => Promise<any>} fn job body; return value becomes job.result
   */
  create(meta, fn) {
    const id = crypto.randomBytes(5).toString('hex');
    const job = {
      id, type: meta.type, title: meta.title, user: meta.user, params: meta.params || {},
      status: 'queued', createdAt: Date.now(), startedAt: null, endedAt: null,
      error: null, result: null, files: [], links: [], commands: [], log: [],
    };
    this.jobs.set(id, job);
    const ctx = this._makeCtx(job);
    this.ctx.set(id, ctx);
    this.queue.push({ job, fn, ctx });
    this._log(job, `Job queued by ${job.user}`, 'info');
    this._pump();
    this._trim();
    return job;
  }

  _makeCtx(job) {
    const self = this;
    const ctx = {
      job, child: null,
      log: (m, k = 'info') => self._log(job, m, k),
      /** Run fcli, streaming output into the job log. */
      async run(args, opts = {}) {
        if (job.cancelRequested) throw new Error('Cancelled by user');
        const cmd = fcli.displayCommand(args, opts.bin);
        job.commands.push(cmd);
        self._log(job, '$ ' + cmd, 'cmd');
        const r = await fcli.exec(args, {
          ...opts,
          onSpawn: c => { ctx.child = c; },
          onLine: (line, stream) => { if (stream === 'err' || opts.logStdout !== false) self._log(job, line, stream === 'err' ? 'err' : 'out'); },
        });
        ctx.child = null;
        if (job.cancelRequested) throw new Error('Cancelled by user');
        if (r.timedOut) throw new Error('fcli command timed out');
        if (r.code !== 0 && !opts.allowFail) {
          throw new Error(fcli.summarizeError(r.stderr || r.stdout) || `fcli exited with code ${r.code}`);
        }
        return r;
      },
      /** Run fcli with JSON output; stdout is parsed instead of logged. */
      async runJson(args, opts = {}) {
        const r = await ctx.run([...args, '-o', 'json'], { ...opts, logStdout: false });
        const data = fcli.parseJson(r.stdout);
        const n = Array.isArray(data) ? data.length : 1;
        self._log(job, `→ ${n} record${n === 1 ? '' : 's'} returned`, 'info');
        return data;
      },
      addFile(rel, label) { job.files.push({ path: rel.replace(/\\/g, '/'), label: label || path.basename(rel) }); self._emit(job.id, { type: 'update', job: self.summary(job) }); },
      addLink(label, href) { job.links.push({ label, href }); },
    };
    return ctx;
  }

  _pump() {
    while (this.running < this.maxConcurrent && this.queue.length) {
      const { job, fn, ctx } = this.queue.shift();
      if (job.cancelRequested) { this._finish(job, 'cancelled', null, 'Cancelled before start'); continue; }
      this.running++;
      job.status = 'running';
      job.startedAt = Date.now();
      this._emit(job.id, { type: 'update', job: this.summary(job) });
      Promise.resolve()
        .then(() => fn(ctx))
        .then(result => this._finish(job, 'succeeded', result))
        .catch(e => this._finish(job, job.cancelRequested ? 'cancelled' : 'failed', null, e.message || String(e)))
        .finally(() => { this.running--; this._pump(); });
    }
  }

  _finish(job, status, result, error) {
    job.status = status;
    job.endedAt = Date.now();
    if (result !== undefined && result !== null) job.result = result;
    if (error) { job.error = error; this._log(job, error, 'err'); }
    this._log(job, `Job ${status} in ${((job.endedAt - (job.startedAt || job.createdAt)) / 1000).toFixed(1)}s`, status === 'succeeded' ? 'ok' : 'info');
    this.ctx.delete(job.id);
    this._emit(job.id, { type: 'end', job: this.summary(job) });
    this.audit.record({ user: job.user, action: 'job.' + status, target: job.type, details: { jobId: job.id, title: job.title, commands: job.commands, error: job.error || undefined } });
    this._scheduleSave();
  }

  cancel(id) {
    const job = this.jobs.get(id);
    if (!job || !['queued', 'running'].includes(job.status)) return false;
    job.cancelRequested = true;
    const ctx = this.ctx.get(id);
    if (ctx && ctx.child) { try { ctx.child.kill(); } catch { /* ignore */ } }
    if (job.status === 'queued') {
      this.queue = this.queue.filter(q => q.job.id !== id);
      this._finish(job, 'cancelled', null, 'Cancelled before start');
    }
    return true;
  }

  _log(job, m, k) {
    const entry = { t: Date.now(), k, m: String(m) };
    job.log.push(entry);
    if (job.log.length > MAX_LOG) job.log.splice(0, job.log.length - MAX_LOG);
    this._emit(job.id, { type: 'log', entry });
  }

  subscribe(id, fn) {
    if (!this.listeners.has(id)) this.listeners.set(id, new Set());
    this.listeners.get(id).add(fn);
    return () => { const s = this.listeners.get(id); if (s) { s.delete(fn); if (!s.size) this.listeners.delete(id); } };
  }

  _emit(id, ev) { const s = this.listeners.get(id); if (s) for (const fn of s) { try { fn(ev); } catch { /* ignore */ } } }

  _trim() {
    if (this.jobs.size <= KEEP_JOBS) return;
    const done = [...this.jobs.values()].filter(j => j.endedAt).sort((a, b) => a.createdAt - b.createdAt);
    for (const j of done.slice(0, this.jobs.size - KEEP_JOBS)) this.jobs.delete(j.id);
  }

  _scheduleSave() {
    clearTimeout(this._saveTimer);
    this._saveTimer = setTimeout(() => {
      const data = [...this.jobs.values()].map(j => ({ ...j, cancelRequested: undefined, log: j.log.slice(-500) }));
      try { fs.writeFileSync(this.file, JSON.stringify(data)); } catch (e) { console.error('[jobs] save failed:', e.message); }
    }, 500);
  }
}

module.exports = { Jobs };
