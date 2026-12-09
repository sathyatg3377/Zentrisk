// Shared, app-aware components: application-version picker, job log viewer, job launcher.
import { h, mount, select, toast, statusBadge, fmtDate, fmtDuration, dataTable, autoColumns, kv, card, icon, errorBox, loading } from './ui.js';
import { get, post, downloadUrl } from './api.js';
import { state, setAv, avName } from './store.js';

let avPromise = null;
export function loadAppVersions(force = false) {
  if (force || !avPromise) {
    avPromise = get('/api/appversions').then(list => {
      state.appversions = (Array.isArray(list) ? list : [list]).map(r => ({ id: String(r.id), name: avName(r), raw: r }))
        .sort((a, b) => a.name.localeCompare(b.name));
      return state.appversions;
    }).catch(e => { avPromise = null; throw e; });
  }
  return avPromise;
}

/** <select name="av"> for forms, prefilled with the globally selected application version. */
export function avSelect(name = 'av', { required = true, allowNone = false, value } = {}) {
  const el = select(name, [{ value: '', label: 'Loading application versions…' }], '');
  loadAppVersions().then(list => {
    const opts = [];
    if (allowNone) opts.push({ value: '', label: '— Do not publish to SSC —' });
    else opts.push({ value: '', label: list.length ? 'Select application version…' : 'No application versions found' });
    for (const v of list) opts.push({ value: v.id, label: `${v.name}  (#${v.id})` });
    mount(el, opts.map(o => h('option', { value: o.value }, o.label)));
    const pre = value !== undefined ? value : (state.av && state.av.id);
    if (pre && list.some(v => v.id === String(pre))) el.value = String(pre);
  }).catch(() => mount(el, h('option', { value: '' }, 'SSC not reachable — sign in on Fortify Connections')));
  if (required) el.required = true;
  return el;
}
export const avLabel = id => (state.appversions || []).find(v => v.id === String(id))?.name || id;

/** Page-level guard: render a prompt when no application version is selected. */
export function needAv(container, render) {
  if (state.av && state.av.id) return render(state.av);
  const sel = avSelect('av');
  mount(container, card('Select an application version', h('div', { class: 'stack' },
    h('p', { class: 'muted' }, 'This page works on one SSC application version. Pick one here or in the selector at the top of the page.'),
    h('div', { class: 'row' }, sel, h('button', { class: 'btn primary', onclick: () => { if (sel.value) setAv({ id: sel.value, name: avLabel(sel.value) }); } }, 'Open')))));
}

/** Start a job via POST and navigate to its live log. */
export async function launchJob(url, body, { navigate = true } = {}) {
  const r = await post(url, body);
  toast('Job started — streaming the log…', 'ok');
  if (navigate) location.hash = `#/jobs/${r.jobId}`;
  return r;
}

/** Live job viewer: header, log console (SSE), files and results. */
export function jobView(jobId) {
  const root = h('div', { class: 'stack' }, loading('Loading job…'));
  let es = null;
  let job = null;
  const consoleEl = h('div', { class: 'console', role: 'log', 'aria-live': 'polite' });
  const headEl = h('div');
  const resultEl = h('div', { class: 'stack' });
  let autoScroll = true;
  consoleEl.addEventListener('scroll', () => { autoScroll = consoleEl.scrollTop + consoleEl.clientHeight >= consoleEl.scrollHeight - 30; });

  const line = e => {
    const t = new Date(e.t).toLocaleTimeString(undefined, { hour12: false });
    consoleEl.appendChild(h('div', { class: `l-${e.k}` }, h('span', { class: 't' }, t), e.m));
    if (autoScroll) consoleEl.scrollTop = consoleEl.scrollHeight;
  };

  function renderHead() {
    const running = ['queued', 'running'].includes(job.status);
    mount(headEl, card(null, h('div', { class: 'stack' },
      h('div', { class: 'row between' },
        h('div', h('h1', job.title), h('div', { class: 'muted small' }, `Job ${job.id} · ${job.type} · started by ${job.user}`)),
        h('div', { class: 'row' }, statusBadge(job.status),
          running ? h('button', { class: 'btn danger sm', onclick: async () => { try { await post(`/api/jobs/${job.id}/cancel`); toast('Cancellation requested'); } catch (e) { toast(e.message, 'error'); } } }, 'Cancel job') : null)),
      kv([
        ['Created', fmtDate(job.createdAt)],
        ['Duration', fmtDuration((job.endedAt || Date.now()) - (job.startedAt || job.createdAt))],
        ['Error', job.error ? h('span', { class: 'badge fail plain' }, job.error) : null],
        ['Parameters', Object.keys(job.params || {}).length ? h('code', JSON.stringify(job.params)) : null],
      ]))));
  }

  function renderResult() {
    const parts = [];
    if (job.files && job.files.length) {
      parts.push(card('Output files', h('div', { class: 'row' }, job.files.map(f => h('a', { class: 'btn', href: downloadUrl(f.path) }, icon('download'), f.label, h('span', { class: 'muted small' }, ' ' + f.path.split('/').pop()))))));
    }
    const res = job.result;
    if (res !== null && res !== undefined && !(Array.isArray(res) && !res.length)) {
      if (Array.isArray(res) && typeof res[0] === 'object') parts.push(card('Result', dataTable(autoColumns(res, 10), res, { pageSize: 25 }), { flush: true }));
      else if (typeof res === 'object') parts.push(card('Result', kv(Object.entries(res).map(([k, v]) => [k, typeof v === 'object' && v !== null ? h('code', JSON.stringify(v)) : v]))));
      else parts.push(card('Result', h('pre', String(res))));
    }
    mount(resultEl, parts);
  }

  function connect() {
    es = new EventSource(`/api/jobs/${jobId}/stream`);
    es.onmessage = msg => {
      const ev = JSON.parse(msg.data);
      if (ev.type === 'snapshot') {
        job = ev.job;
        mount(root, headEl, card('Live log', consoleEl, { flush: true, sub: 'Output from the Fortify tools, streamed in real time' }), resultEl);
        consoleEl.textContent = '';
        ev.log.forEach(line);
        renderHead(); renderResult();
      } else if (ev.type === 'log') line(ev.entry);
      else if (ev.type === 'update' || ev.type === 'end') {
        job = ev.job; renderHead();
        if (ev.type === 'end') { es.close(); get(`/api/jobs/${jobId}`).then(full => { job = full; renderResult(); renderHead(); }).catch(() => {}); }
      }
    };
    es.onerror = () => { if (!job) mount(root, errorBox(new Error('Unable to load this job.'))); es.close(); };
  }
  connect();
  const timer = setInterval(() => { if (job && ['queued', 'running'].includes(job.status)) renderHead(); }, 1000);
  root.dispose = () => { if (es) es.close(); clearInterval(timer); };
  return root;
}

/** Recent jobs table filtered by a predicate (used on several pages). */
export function recentJobs(filter, { limit = 8, title = 'Recent jobs' } = {}) {
  const body = h('div', loading());
  get('/api/jobs').then(list => {
    const rows = list.filter(filter).slice(0, limit);
    mount(body, dataTable([
      { key: 'title', label: 'Job', render: j => h('a', { href: `#/jobs/${j.id}` }, j.title) },
      { key: 'status', label: 'Status', render: j => statusBadge(j.status) },
      { key: 'user', label: 'By' },
      { key: 'createdAt', label: 'Started', render: j => fmtDate(j.createdAt) },
    ], rows, { search: false, empty: 'No jobs yet' }));
  }).catch(e => mount(body, errorBox(e)));
  return card(title, body, { flush: true, actions: h('a', { class: 'btn sm', href: '#/jobs' }, 'All jobs') });
}
