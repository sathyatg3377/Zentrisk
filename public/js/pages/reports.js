// Report center: executive & assessment reports, library, schedules, integration exports and SSC BIRT reports.
import { h, mount, card, pageHead, loading, errorBox, icon, busy, field, select, checkbox, formValues, dataTable, fmtDate, fmtBytes, tabs, statusBadge, pick, confirmDialog, toast, modal } from '../ui.js';
import { get, del, put, post, downloadUrl, qs } from '../api.js';
import { can, state } from '../store.js';
import { avSelect, avLabel, launchJob, recentJobs } from '../components.js';

let tab = 'generate';
let type = 'assessment';
const GRADE_CLS = { A: 'ok', B: 'ok', C: 'med', D: 'high', F: 'crit' };
const viewUrl = rel => '/api/files/view' + qs({ path: rel });
const STANDARDS = ['OWASP Top 10 2021', 'OWASP Top 10 2025', 'CWE Top 25 2024', 'OWASP API Top 10 2023', 'PCI DSS 4.0', 'NIST SP 800-53 Rev.5', 'OWASP ASVS 4.0', 'DISA STIG 6.1', 'GDPR', 'HIPAA'];

export function render(root, args = []) {
  if (args[0]) tab = args[0];
  const body = h('div');
  const draw = () => {
    mount(root,
      pageHead('Report center', 'Executive, assessment and compliance reports generated from live Fortify SSC data, plus developer and tool integration exports.',
        [h('button', { class: 'btn', onclick: () => { tab = 'library'; draw(); } }, icon('files'), 'Report library')]),
      tabs([
        { id: 'generate', label: 'Generate' },
        { id: 'library', label: 'Library' },
        { id: 'schedules', label: 'Schedules' },
        { id: 'exports', label: 'Integration exports' },
        { id: 'ssc', label: 'SSC report templates' },
        { id: 'files', label: 'All files' },
      ], tab, t => { tab = t; history.replaceState(null, '', '#/reports/' + t); draw(); }),
      body);
    ({ library: libraryTab, schedules: schedulesTab, exports: exportsTab, ssc: sscReports, files: filesTab }[tab] || generateTab)(body, draw);
  };
  draw();
}

// ---------------------------------------------------------------- Generate
function typeCard(id, title, desc, bullets, redraw) {
  return h('button', { type: 'button', class: `report-type ${type === id ? 'on' : ''}`, onclick: () => { type = id; redraw(); } },
    h('div', { class: 'rt-icon' }, icon(id === 'portfolio' ? 'dashboard' : 'shield')),
    h('b', title), h('span', desc), h('ul', bullets.map(b => h('li', b))));
}

function reportForm(t, { schedule = false } = {}) {
  const parts = [];
  if (schedule) parts.push(field('Schedule name', h('input', { name: 'name', required: true, placeholder: t === 'portfolio' ? 'Weekly portfolio risk' : 'Monthly assessment' })));
  if (t === 'assessment') {
    parts.push(field('Application version', avSelect('av')));
    parts.push(field('Compliance standard', h('input', { name: 'standard', list: 'std-list', value: 'OWASP Top 10 2021', placeholder: 'e.g. OWASP Top 10 2021' }),
      'An SSC issue grouping (external category). Leave empty to skip the compliance section.'));
    parts.push(h('datalist', { id: 'std-list' }, STANDARDS.map(s => h('option', { value: s }))));
    parts.push(field('Filter set', h('input', { name: 'filterset', placeholder: 'Default filter set' })));
    parts.push(field('Findings in report', select('maxFindings', [['0', 'Summary only'], ['100', 'Top 100'], ['500', 'Top 500'], ['2000', 'Up to 2,000'], ['10000', 'Up to 10,000']].map(([value, label]) => ({ value, label })), '500')));
  } else {
    parts.push(field('Application filter', h('input', { name: 'appFilter', placeholder: 'All applications (or part of a name)' })));
    parts.push(field('Maximum versions', h('input', { name: 'maxVersions', type: 'number', min: 1, max: 1000, value: 200 })));
  }
  parts.push(h('div', { class: 'field' }, h('label', 'Formats'), h('div', { class: 'row' },
    checkbox('f_html', 'HTML / PDF', true), checkbox('f_csv', 'CSV', true), checkbox('f_json', 'JSON', false))));
  return parts;
}

function collect(form, t) {
  const v = formValues(form);
  v.type = t;
  v.formats = ['html', 'csv', 'json'].filter(f => v['f_' + f]);
  if (v.av) v.avName = avLabel(v.av);
  return v;
}

function generateTab(body, redraw) {
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(form.querySelector('[type=submit]'), () => launchJob('/api/jobs/enterprise-report', collect(form, type)));
  } }, ...reportForm(type),
  h('div', { class: 'form-actions' },
    h('button', { class: 'btn', type: 'button', onclick: () => scheduleDialog(type) }, icon('jobs'), 'Schedule…'),
    h('button', { class: 'btn primary', type: 'submit' }, icon('report'), 'Generate report')));
  mount(body, h('div', { class: 'stack' },
    h('div', { class: 'report-types' },
      typeCard('assessment', 'Security assessment', 'Detailed report for one application version.', ['Grade, risk level & executive summary', 'Priority, category and audit breakdowns', 'Compliance mapping (OWASP, CWE, PCI…)', 'Scan history and findings list'], redraw),
      typeCard('portfolio', 'Portfolio risk', 'Executive overview across all applications.', ['Totals by Fortify priority', 'Grade distribution (A–F)', 'Application risk register', 'CSV for spreadsheets and BI tools'], redraw)),
    card(type === 'assessment' ? 'Security assessment report' : 'Portfolio risk report', form, { sub: 'HTML reports are print-ready: open them and use Print → Save as PDF.' }),
    recentJobs(j => /^report-|^action-|ssc-report/.test(j.type), { limit: 8, title: 'Recent report jobs' })));
}

// ---------------------------------------------------------------- Library
function libraryTab(body) {
  const list = h('div', loading());
  const load = () => get('/api/reports/library').then(rows => {
    if (!rows.length) return mount(list, h('div', { class: 'empty' }, h('b', 'No reports yet'), 'Generate one from the Generate tab.'));
    mount(list, dataTable([
      { key: 'title', label: 'Report', render: r => h('div', h('b', r.title), h('div', { class: 'sub' }, r.type === 'portfolio' ? `${r.versions} versions · ${r.applications} applications` : r.avName || '')) },
      { key: 'grade', label: 'Grade', render: r => r.grade ? h('span', { class: `grade-pill ${GRADE_CLS[r.grade] || ''}` }, r.grade) : h('span', { class: 'muted' }, '—') },
      { key: 'prio', label: 'Critical / High / Medium / Low', sortable: false, render: r => r.priorities ? h('div', { class: 'prio-mini' },
        ['Critical', 'High', 'Medium', 'Low'].map(k => h('span', { class: `pm ${k.toLowerCase()}`, title: k }, String(r.priorities[k] ?? 0)))) : null },
      { key: 'createdAt', label: 'Created', render: r => h('div', fmtDate(r.createdAt), h('div', { class: 'sub' }, r.schedule ? `Scheduled · ${r.createdBy}` : r.createdBy)) },
      { key: 'act', label: '', sortable: false, render: r => h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
        r.files.filter(f => f.endsWith('.html')).map(f => h('a', { class: 'btn sm primary', href: viewUrl(f), target: '_blank', rel: 'noopener' }, icon('report'), 'Open')),
        r.files.map(f => h('a', { class: 'btn sm', href: downloadUrl(f), title: 'Download' }, icon('download'), f.split('.').pop().toUpperCase())),
        h('button', { class: 'btn sm ghost', title: 'Delete report', 'aria-label': 'Delete report', onclick: async e => {
          if (!await confirmDialog(`Delete "${r.title}" and its files? This cannot be undone.`, { danger: true, okLabel: 'Delete' })) return;
          await busy(e.currentTarget, () => del(`/api/reports/library/${encodeURIComponent(r.id)}`)); toast('Report deleted', 'ok'); load();
        } }, icon('x'))) },
    ], rows, { defaultSort: 'createdAt', defaultDir: -1 }));
  }).catch(e => mount(list, errorBox(e, { retry: load })));
  load();
  mount(body, card('Report library', list, { flush: true, sub: 'Generated reports, newest first', actions: [h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh')] }));
}

// ---------------------------------------------------------------- Schedules
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
function scheduleDialog(t, done) {
  const freq = select('frequency', [{ value: 'daily', label: 'Daily' }, { value: 'weekly', label: 'Weekly' }, { value: 'monthly', label: 'Monthly (1st day)' }], 'weekly',
    { onchange: e => dayField.classList.toggle('hidden', e.target.value !== 'weekly') });
  const dayField = field('Day of week', select('weekday', DAYS.map((d, i) => ({ value: String(i), label: d })), '1'));
  const typeSel = select('rtype', [{ value: 'assessment', label: 'Security assessment' }, { value: 'portfolio', label: 'Portfolio risk' }], t, { onchange: e => { m.close(); scheduleDialog(e.target.value, done); } });
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    field('Report type', typeSel), ...reportForm(t, { schedule: true }),
    field('Frequency', freq), dayField,
    field('Time (server)', select('hour', Array.from({ length: 24 }, (_, i) => ({ value: String(i), label: `${String(i).padStart(2, '0')}:00` })), '6')));
  const m = modal({ title: 'Schedule report', wide: true, body: form, actions: [
    { label: 'Cancel', onClick: c => c() },
    { label: 'Create schedule', class: 'primary', onClick: async c => {
      if (!form.reportValidity()) return;
      const v = collect(form, t);
      try { await post('/api/reports/schedules', v); toast('Schedule created', 'ok'); c(); if (done) done(); else { tab = 'schedules'; location.hash = '#/reports/schedules'; } }
      catch (e) { toast(e.message, 'error', 8000); }
    } }] });
}

function schedulesTab(body) {
  const list = h('div', loading());
  const load = () => get('/api/reports/schedules').then(rows => mount(list, dataTable([
    { key: 'name', label: 'Schedule', render: s => h('div', h('b', s.name), h('div', { class: 'sub' }, s.type === 'portfolio' ? 'Portfolio risk' : `Assessment · ${s.params.avName || s.params.av}`)) },
    { key: 'frequency', label: 'Runs', value: s => `${s.frequency} ${s.hour}`, render: s => `${s.frequency === 'weekly' ? `Every ${DAYS[s.weekday]}` : s.frequency === 'daily' ? 'Every day' : 'Monthly, 1st'} at ${String(s.hour).padStart(2, '0')}:00` },
    { key: 'enabled', label: 'Status', render: s => statusBadge(s.enabled ? 'Active' : 'Disabled') },
    { key: 'nextRun', label: 'Next run', render: s => s.enabled ? fmtDate(s.nextRun) : '—' },
    { key: 'lastRun', label: 'Last run', render: s => h('div', s.lastRun ? h('a', { href: `#/jobs/${s.lastJobId}` }, fmtDate(s.lastRun)) : '—', s.lastError ? h('div', { class: 'sub', style: { color: 'var(--crit)' } }, s.lastError) : null) },
    { key: 'createdBy', label: 'Owner' },
    { key: 'act', label: '', sortable: false, render: s => h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
      h('button', { class: 'btn sm', onclick: async e => { await busy(e.target, () => put(`/api/reports/schedules/${s.id}`, { runNow: true })); toast('Report started', 'ok'); setTimeout(load, 1500); } }, icon('play'), 'Run now'),
      h('button', { class: 'btn sm', onclick: async e => { await busy(e.target, () => put(`/api/reports/schedules/${s.id}`, { enabled: !s.enabled })); load(); } }, s.enabled ? 'Disable' : 'Enable'),
      h('button', { class: 'btn sm ghost', 'aria-label': 'Delete schedule', title: 'Delete schedule', onclick: async e => {
        if (!await confirmDialog(`Delete schedule "${s.name}"? Reports it already produced are kept.`, { danger: true, okLabel: 'Delete' })) return;
        await busy(e.currentTarget, () => del(`/api/reports/schedules/${s.id}`)); load();
      } }, icon('x'))) },
  ], rows, { empty: 'No schedules. Create one to deliver reports automatically.' }))).catch(e => mount(list, errorBox(e, { retry: load })));
  load();
  mount(body, card('Report schedules', list, { flush: true, sub: 'Scheduled reports run as their owner and land in the library.',
    actions: [h('button', { class: 'btn primary sm', onclick: () => scheduleDialog('portfolio', load) }, icon('plus'), 'New schedule')] }));
}

// ---------------------------------------------------------------- Integration exports (fcli actions)
function exportsTab(body) {
  const actionSel = select('action', [{ value: '', label: 'Loading…' }], '');
  get('/api/actions').then(list => mount(actionSel, list.map(a => h('option', { value: a.id }, `${a.label}${a.ext ? ` (.${a.ext})` : ''}`)))).catch(() => {});
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(form);
    await busy(form.querySelector('[type=submit]'), () => launchJob('/api/jobs/action', { ...v, avName: avLabel(v.av) }));
  } },
  field('Export type', actionSel),
  field('Application version', avSelect('av')),
  field('Filter set', h('input', { name: 'filterset', placeholder: 'Default filter set' }), 'Used by SARIF and the policy check.'),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('report'), 'Export')));
  mount(body, h('div', { class: 'stack' },
    card('Developer & tool integration exports', form, { sub: 'SARIF for GitHub/Azure DevOps, GitLab reports, SonarQube, ServiceNow CSV and security policy checks — via signed fcli actions.' }),
    recentJobs(j => /^action-/.test(j.type), { limit: 10, title: 'Export jobs' })));
}

// ---------------------------------------------------------------- SSC BIRT
function sscReports(body) {
  const tplSel = select('template', [{ value: '', label: 'Loading templates…' }], '', { required: true });
  get('/api/reports/templates').then(list => mount(tplSel, h('option', { value: '' }, 'Select a template…'), list.map(t => h('option', { value: t.id }, `${t.name}${t.type ? ` (${t.type})` : ''}`))))
    .catch(e => mount(tplSel, h('option', { value: '' }, e.message)));
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(form.querySelector('[type=submit]'), () => launchJob('/api/jobs/report', formValues(form)));
  } },
  field('Report name', h('input', { name: 'name', required: true, placeholder: 'Q4 OWASP compliance' })),
  field('Template', tplSel),
  field('Format', select('format', [{ value: 'pdf', label: 'PDF' }, { value: 'doc', label: 'Word (.doc)' }, { value: 'xls', label: 'Excel (.xls)' }], 'pdf')),
  field('Notes', h('input', { name: 'notes' })),
  field('Template parameters', h('textarea', { name: 'parameters', placeholder: 'Application Version=MyApp:1.0\nInclude Section=true' }), 'One PARAM=VALUE per line, as listed by "fcli ssc report list-parameters".', { full: true }),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit', disabled: !can('report') }, icon('report'), 'Create report')));

  const list = h('div', loading());
  get('/api/reports').then(rows => mount(list, dataTable([
    { key: 'id', label: 'ID', num: true }, { key: 'name', label: 'Name' },
    { key: 'type', label: 'Type' }, { key: 'format', label: 'Format' },
    { key: 'status', label: 'Status', render: r => statusBadge(r.status) },
    { key: 'generationDate', label: 'Generated', render: r => fmtDate(pick(r, 'generationDate', 'generatedDate')) },
    { key: 'authEntity', label: 'By', value: r => pick(r, 'authEntity.userName', 'authEntity.displayName') },
  ], rows, { defaultSort: 'id', defaultDir: -1, empty: 'No reports in SSC' }))).catch(e => mount(list, errorBox(e)));
  mount(body, h('div', { class: 'stack' }, card('Create SSC report', form, { sub: 'Uses the BIRT report templates installed in Fortify SSC.' }), card('Reports in SSC', list, { flush: true })));
}

// ---------------------------------------------------------------- Files
function filesTab(body) {
  const list = h('div', loading());
  const load = () => get('/api/files').then(rows => mount(list, dataTable([
    { key: 'kind', label: 'Type', render: f => h('span', { class: 'badge plain' }, f.kind) },
    { key: 'name', label: 'File', render: f => h('a', { href: downloadUrl(f.rel) }, f.name) },
    { key: 'size', label: 'Size', num: true, render: f => fmtBytes(f.size) },
    { key: 'modified', label: 'Modified', render: f => fmtDate(f.modified) },
    { key: 'act', label: '', sortable: false, render: f => h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
      f.kind === 'reports' && f.name.endsWith('.html') ? h('a', { class: 'btn sm', href: viewUrl(f.rel), target: '_blank', rel: 'noopener' }, 'Open') : null,
      h('a', { class: 'btn sm', href: downloadUrl(f.rel) }, icon('download'), 'Download'),
      can('admin') ? h('button', { class: 'btn sm danger', onclick: async e => {
        if (!await confirmDialog(`Delete ${f.name} from the server? This cannot be undone.`, { danger: true, okLabel: 'Delete' })) return;
        await busy(e.target, () => del(`/api/files?path=${encodeURIComponent(f.rel)}`)); toast('File deleted', 'ok'); load();
      } }, 'Delete') : null) },
  ], rows.filter(f => f.name !== 'index.json'), { defaultSort: 'modified', defaultDir: -1, empty: 'No files yet' }))).catch(e => mount(list, errorBox(e)));
  load();
  mount(body, card('Scan results, packages, reports and caches', list, { flush: true, sub: 'Files produced by jobs on this server.' }));
}
