import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, fmtDuration, statusBadge, icon, select } from '../ui.js';
import { get } from '../api.js';
import { jobView } from '../components.js';

export function render(root, params) {
  if (params[0]) {
    const view = jobView(params[0]);
    mount(root, h('div', { class: 'row', style: { marginBottom: '14px' } }, h('a', { class: 'btn sm', href: '#/jobs' }, '← All jobs')), view);
    return { dispose: () => view.dispose() };
  }
  let status = '';
  const body = h('div', loading());
  let table = null;
  const statusSel = select('status', ['', 'running', 'queued', 'succeeded', 'failed', 'cancelled', 'interrupted'].map(v => ({ value: v, label: v ? v[0].toUpperCase() + v.slice(1) : 'All statuses' })), '', { onchange: e => { status = e.target.value; table && table.rerender(); } });
  statusSel.style.width = 'auto';
  const load = () => get('/api/jobs').then(rows => {
    if (table) { table.update(rows); return; }
    table = dataTable([
      { key: 'title', label: 'Job', render: j => h('div', h('a', { href: `#/jobs/${j.id}` }, j.title), h('div', { class: 'sub mono' }, j.lastLine ? j.lastLine.slice(0, 120) : '')) },
      { key: 'type', label: 'Type', render: j => h('span', { class: 'badge plain' }, j.type) },
      { key: 'status', label: 'Status', render: j => statusBadge(j.status) },
      { key: 'user', label: 'Started by' },
      { key: 'createdAt', label: 'Created', render: j => fmtDate(j.createdAt) },
      { key: 'duration', label: 'Duration', value: j => (j.endedAt || Date.now()) - (j.startedAt || j.createdAt), render: j => fmtDuration((j.endedAt || Date.now()) - (j.startedAt || j.createdAt)) },
    ], rows, { rowKey: j => j.id, defaultSort: 'createdAt', defaultDir: -1, toolbar: statusSel, filter: j => !status || j.status === status, onRowClick: j => { location.hash = `#/jobs/${j.id}`; }, empty: 'No jobs yet' });
    mount(body, table);
  }).catch(e => mount(body, errorBox(e, { retry: load })));
  load();
  const timer = setInterval(load, 4000);
  mount(root,
    pageHead('Jobs', 'Every scan, upload, Aviator run and report runs as a background job with a live log. The list refreshes automatically.',
      h('button', { class: 'btn', onclick: load }, icon('refresh'), 'Refresh')),
    card(null, body, { flush: true }));
  return { dispose: () => clearInterval(timer) };
}
