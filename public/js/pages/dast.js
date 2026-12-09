// DAST: OpenText DAST (WebInspect) REST API and ScanCentral DAST — all API driven, no local binaries.
import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, pick, icon, toast, busy, tabs, statusBadge, field, select, checkbox, formValues, showJson, confirmDialog, autoColumns, modal } from '../ui.js';
import { get, post, put, del } from '../api.js';
import { can } from '../store.js';
import { avSelect, avLabel, launchJob, recentJobs } from '../components.js';

let tab = 'new';
let engine = 'wi';
let kind = 'web';

export function render(root) {
  const body = h('div');
  const draw = () => {
    mount(root,
      pageHead('DAST scans', 'Dynamic testing of running web applications and APIs through the OpenText DAST (WebInspect) REST API or ScanCentral DAST. No desktop scanner is required on this server.',
        [can('admin') ? h('button', { class: 'btn', onclick: () => configureApi(draw) }, icon('settings'), 'DAST API settings') : null,
          h('a', { class: 'btn', href: '#/reports' }, icon('report'), 'Reports')]),
      tabs([
        { id: 'new', label: 'New scan', hidden: !can('scan') },
        { id: 'wi', label: 'DAST API scans' },
        { id: 'scans', label: 'ScanCentral DAST scans' },
        { id: 'settings', label: 'Settings & policies' },
        { id: 'sensors', label: 'Sensors' },
        { id: 'jobs', label: 'Scan jobs' },
      ], tab, t => { tab = t; draw(); }),
      body);
    if (tab === 'new' && can('scan')) newScan(body, draw);
    else if (tab === 'wi') wiList(body, draw);
    else if (tab === 'settings') settingsTab(body);
    else if (tab === 'sensors') sensorsTab(body);
    else if (tab === 'jobs') mount(body, recentJobs(j => /^dast-/.test(j.type), { limit: 30, title: 'DAST jobs' }));
    else { tab = 'scans'; scList(body); }
  };
  draw();
}

function apiStatus(redraw) {
  const el = h('div', loading('Checking the DAST API…'));
  const cfgBtn = () => can('admin')
    ? h('button', { class: 'btn sm', onclick: () => configureApi(redraw) }, icon('settings'), 'Configure DAST API')
    : h('span', { class: 'small muted' }, 'An administrator configures the DAST API in Administration → Integrations.');
  get('/api/dast/wi/status').then(s => mount(el, s.ok
    ? h('div', { class: 'alert ok' }, icon('shield'), h('div', { class: 'grow' }, h('b', 'DAST API connected'), h('span', { class: 'small muted' }, ` ${s.url} · ${s.ms} ms`)), can('admin') ? cfgBtn() : null)
    : h('div', { class: 'alert warn' }, icon('link'), h('div', { class: 'grow' }, h('b', 'DAST API not reachable'), h('div', { class: 'small' }, s.error),
      s.url ? h('div', { class: 'small muted mono' }, s.url) : null), cfgBtn())))
    .catch(e => mount(el, e.status === 404
      ? h('div', { class: 'alert warn' }, icon('link'), h('div', { class: 'grow' }, h('b', 'The server is running an older version'), h('div', { class: 'small' }, 'Restart the Zentrisk server (npm start) to enable the DAST API.')))
      : errorBox(e)));
  return el;
}

/** Admin dialog: where the OpenText DAST (WebInspect) REST API is configured. Saved server-side; password encrypted. */
export async function configureApi(onSaved) {
  let data;
  try { data = await get('/api/admin/settings'); } catch (e) { toast(e.message, 'error', 8000); return; }
  const s = data.settings;
  const hasPw = data.secrets && data.secrets.webinspectPassword;
  const result = h('div');
  const authBox = h('div', { class: `full form ${s.webinspectAuth === 'basic' ? '' : 'hidden'}` },
    field('API user', h('input', { name: 'webinspectUser', value: s.webinspectUser || '', autocomplete: 'off' })),
    field('API password', h('input', { name: 'webinspectPassword', type: 'password', autocomplete: 'new-password', placeholder: hasPw ? '•••••••• (stored)' : '' }),
      hasPw ? 'A password is stored encrypted. Leave empty to keep it.' : 'Stored encrypted on this server; never shown again.'));
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    h('div', { class: 'full alert info' }, icon('dast'), h('div',
      h('b', 'OpenText DAST API (WebInspect REST API)'),
      h('div', { class: 'small' }, 'Install WebInspect on any Windows host, then open "Fortify WebInspect API Configuration", set a port (for example 8089 — 8083 is often used by SSC), choose the authentication and start the "WebInspect API" service. Enter its base URL below.'))),
    field('API base URL', h('input', { name: 'webinspectUrl', value: s.webinspectUrl || '', required: true, placeholder: 'http://dast-host:8089/webinspect/api/v1' }),
      'Format: http(s)://<host>:<port>/webinspect/api/v1', { full: true }),
    field('Authentication', select('webinspectAuth', [{ value: 'none', label: 'None / Windows (anonymous)' }, { value: 'basic', label: 'Basic' }], s.webinspectAuth || 'none',
      { onchange: e => authBox.classList.toggle('hidden', e.target.value !== 'basic') })),
    h('div', { class: 'field' }, h('label', 'TLS'), checkbox('webinspectInsecure', 'Allow self-signed certificates', !!s.webinspectInsecure)),
    authBox,
    h('div', { class: 'full' }, result));
  const values = () => { const v = formValues(form); if (v.webinspectAuth !== 'basic') { v.webinspectUser = ''; delete v.webinspectPassword; } return v; };
  modal({ title: 'DAST API settings', wide: true, body: form, actions: [
    { label: 'Test connection', onClick: async () => {
      mount(result, loading('Testing…'));
      try {
        const r = await post('/api/dast/wi/test', values());
        mount(result, r.ok ? h('div', { class: 'alert ok' }, icon('shield'), h('div', h('b', 'Connected'), h('span', { class: 'small' }, ` ${r.url} responded in ${r.ms} ms`)))
          : h('div', { class: 'alert warn' }, icon('link'), h('div', h('b', 'Not reachable'), h('div', { class: 'small' }, r.error))));
      } catch (e) { mount(result, errorBox(e)); }
    } },
    { label: 'Cancel', onClick: c => c() },
    { label: 'Save', class: 'primary', onClick: async c => {
      if (!form.reportValidity()) return;
      const v = values();
      if (!v.webinspectPassword) delete v.webinspectPassword;
      try { await put('/api/admin/settings', v); toast('DAST API settings saved', 'ok'); c(); if (onSaved) onSaved(); }
      catch (e) { toast(e.message, 'error', 8000); }
    } }] });
}

function newScan(body, redraw) {
  const opt = (id, title, desc, tag) => h('button', { type: 'button', class: `engine ${engine === id ? 'on' : ''}`, onclick: () => { engine = id; redraw(); } },
    h('div', { class: 'row between' }, h('b', title), tag ? h('span', { class: 'badge plain run' }, tag) : null), h('span', desc));
  mount(body, h('div', { class: 'stack' },
    h('div', { class: 'engine-pick' },
      opt('wi', 'OpenText DAST API (WebInspect)', 'Starts the scan through the WebInspect REST API, exports the FPR and publishes it to SSC.', 'REST API'),
      opt('sc', 'ScanCentral DAST', 'Starts a scan on ScanCentral DAST sensors with saved scan settings, through fcli.', 'fcli')),
    engine === 'wi' ? apiStatus(redraw) : null,
    card(engine === 'wi' ? 'Scan configuration' : 'ScanCentral DAST scan', engine === 'wi' ? wiForm(redraw) : scForm(),
      { sub: engine === 'wi' ? 'Only scan applications that you own or are authorized to test.' : 'Settings are managed in ScanCentral DAST.' })));
}

function wiForm(redraw) {
  const policySel = select('policyId', [{ value: '', label: 'From scan settings' }], '');
  get('/api/dast/wi/policies').then(list => {
    for (const p of list) {
      const id = pick(p, 'id', 'Id', 'policyId', 'PolicyId', 'uniqueId');
      if (id !== undefined) policySel.appendChild(h('option', { value: id }, pick(p, 'name', 'Name') || id));
    }
  }).catch(() => {});
  const settingsSel = select('settingsName', [{ value: 'Default', label: 'Default' }], 'Default');
  get('/api/dast/wi/settings').then(list => {
    for (const s of list) { const n = typeof s === 'string' ? s : pick(s, 'name', 'Name'); if (n && n !== 'Default') settingsSel.appendChild(h('option', { value: n }, n)); }
  }).catch(() => {});

  const authBox = h('div', { class: 'full form hidden' },
    field('Username', h('input', { name: 'authUser', autocomplete: 'off' })),
    field('Password', h('input', { name: 'authPassword', type: 'password', autocomplete: 'new-password' }), 'Sent to the DAST API for this scan only; never stored.'));
  const authSel = select('authType', [['none', 'None'], ['basic', 'Basic'], ['ntlm', 'NTLM'], ['digest', 'Digest'], ['kerberos', 'Kerberos'], ['automatic', 'Automatic']].map(([value, label]) => ({ value, label })), 'none',
    { onchange: e => authBox.classList.toggle('hidden', e.target.value === 'none') });

  const seg = h('div', { class: 'seg full' },
    h('button', { type: 'button', class: kind === 'web' ? 'on' : '', onclick: () => { kind = 'web'; redraw(); } }, 'Web application'),
    h('button', { type: 'button', class: kind === 'api' ? 'on' : '', onclick: () => { kind = 'api'; redraw(); } }, 'API (OpenAPI, GraphQL, SOAP…)'));

  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(form);
    await busy(form.querySelector('[type=submit]'), () => launchJob('/api/jobs/dast-webinspect', { ...v, kind, avName: avLabel(v.av) }));
  } },
  h('div', { class: 'field full' }, h('label', 'Target type'), seg),
  kind === 'web'
    ? field('Start URL', h('input', { name: 'url', type: 'url', required: true, placeholder: 'https://staging.example.com/' }), null, { full: true })
    : h('div', { class: 'full form' },
      field('API definition URL', h('input', { name: 'apiDefinition', required: true, placeholder: 'https://staging.example.com/openapi.json' })),
      field('API type', select('apiType', ['OpenAPI', 'OData', 'GraphQL', 'gRPC', 'SOAP'].map(v => ({ value: v, label: v })), 'OpenAPI'))),
  field('Scan name', h('input', { name: 'name', placeholder: 'Generated if empty' })),
  field('Scan settings', settingsSel, 'Settings file saved on the DAST API server.'),
  field('Audit policy', policySel),
  field('Scan mode', select('mode', [{ value: 'CrawlAndAudit', label: 'Crawl and audit' }, { value: 'CrawlOnly', label: 'Crawl only' }, { value: 'AuditOnly', label: 'Audit only' }], 'CrawlAndAudit')),
  field('Scope', select('scope', [{ value: '', label: 'From scan settings' }, { value: 'Self', label: 'This folder only' }, { value: 'Children', label: 'Folder and sub-folders' }, { value: 'Ancestors', label: 'Folder and parents' }, { value: 'Unrestricted', label: 'Unrestricted' }], '')),
  field('Network authentication', authSel), authBox,
  field('Login macro', h('input', { name: 'loginMacro', placeholder: 'Macro name in the scan settings folder (optional)' })),
  fieldsetPublish());
  form.appendChild(h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('play'), 'Start DAST scan')));
  return form;
}

function fieldsetPublish() {
  return h('fieldset', h('legend', 'Results'), h('div', { class: 'form' },
    field('Publish to SSC application version', avSelect('av', { required: false, allowNone: true })),
    h('div', { class: 'field' }, h('label', 'Options'),
      checkbox('wait', 'Wait for completion and export the FPR', true),
      checkbox('aviator', 'Run Fortify Aviator DAST audit after publishing', false))));
}

function scForm() {
  const settingsSel = select('settings', [{ value: '', label: 'Loading scan settings…' }], '', { required: true });
  const policySel = select('policy', [{ value: '', label: 'From scan settings' }], '');
  get('/api/dast/settings').then(list => {
    mount(settingsSel, h('option', { value: '' }, list.length ? 'Select scan settings…' : 'No scan settings found'),
      list.map(s => h('option', { value: s.cicdToken || s.id }, `${s.name}${s.applicationName ? ` — ${s.applicationName}:${s.applicationVersionName || ''}` : ''}`)));
  }).catch(() => mount(settingsSel, h('option', { value: '' }, 'ScanCentral DAST not available')));
  get('/api/dast/policies').then(list => { for (const p of list) policySel.appendChild(h('option', { value: p.id || p.name }, p.name)); }).catch(() => {});
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(form.querySelector('[type=submit]'), () => launchJob('/api/jobs/dast-scancentral', formValues(form)));
  } },
  field('Scan name', h('input', { name: 'name', required: true, placeholder: 'Nightly DAST – staging' })),
  field('Scan settings', settingsSel, 'Saved ScanCentral DAST settings (CI/CD token).'),
  field('Scan mode', select('mode', [{ value: '', label: 'From scan settings' }, { value: 'CrawlAndAudit', label: 'Crawl and audit' }, { value: 'CrawlOnly', label: 'Crawl only' }, { value: 'AuditOnly', label: 'Audit only' }], '')),
  field('Scan policy', policySel),
  field('Login macro id', h('input', { name: 'loginMacro', placeholder: 'Optional binary file id' })),
  h('div', { class: 'field' }, h('label', 'Job behaviour'), checkbox('wait', 'Wait for the scan to complete', false)),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('play'), 'Start ScanCentral DAST scan')));
  return form;
}

function exportDialog(scan) {
  const id = pick(scan, 'ID', 'Id', 'id', 'scanId', 'ScanId');
  const form = h('form', { class: 'form' },
    field('Publish to SSC application version', avSelect('av', { required: false, allowNone: true }), 'Leave empty to only export the FPR to this server.', { full: true }),
    h('div', { class: 'full' }, checkbox('aviator', 'Run Fortify Aviator DAST audit after publishing', false)));
  modal({ title: `Export scan “${pick(scan, 'Name', 'name') || id}”`, body: form, actions: [
    { label: 'Cancel', onClick: c => c() },
    { label: 'Export', class: 'primary', onClick: async c => {
      const v = formValues(form);
      try { await launchJob('/api/jobs/dast-webinspect-import', { scanId: id, name: pick(scan, 'Name', 'name'), av: v.av, avName: avLabel(v.av), aviator: v.aviator }); c(); }
      catch (e) { toast(e.message, 'error', 8000); }
    } }] });
}

function wiList(body, redraw) {
  const list = h('div', loading('Loading scans from the DAST API…'));
  const status = h('select', { 'aria-label': 'Status filter', style: { width: 'auto' }, onchange: () => load() },
    ['', 'Running', 'Complete', 'Interrupted', 'NotRunning', 'Failed'].map(s => h('option', { value: s }, s || 'All statuses')));
  const idOf = r => pick(r, 'ID', 'Id', 'id', 'scanId', 'ScanId');
  const stOf = r => String(pick(r, 'Status', 'status', 'ScanStatus') || '');
  const act = (r, op, label, cls = '') => h('button', { class: `btn sm ${cls}`, onclick: async e => {
    e.stopPropagation();
    if (op === 'stop' && !await confirmDialog('Stop this scan? Partial results are kept.', { okLabel: 'Stop scan', danger: true })) return;
    await busy(e.target, () => post(`/api/dast/wi/scans/${encodeURIComponent(idOf(r))}/${op}`)); toast(`${label} requested`, 'ok'); load();
  } }, label);
  const load = () => get('/api/dast/wi/scans' + (status.value ? `?status=${encodeURIComponent(status.value)}` : '')).then(rows => mount(list, dataTable([
    { key: 'name', label: 'Scan', value: r => pick(r, 'Name', 'name'), render: r => h('div', h('b', pick(r, 'Name', 'name') || '—'), h('div', { class: 'sub mono' }, idOf(r))) },
    { key: 'status', label: 'Status', value: stOf, render: r => statusBadge(stOf(r)) },
    { key: 'start', label: 'Started', value: r => pick(r, 'StartTime', 'startTime'), render: r => fmtDate(pick(r, 'StartTime', 'startTime')) },
    { key: 'act', label: '', sortable: false, render: r => {
      const s = stOf(r).toLowerCase();
      return h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
        h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); scanLog(r); } }, icon('log'), 'Log'),
        can('scan') && /running/.test(s) ? act(r, 'pause', 'Pause') : null,
        can('scan') && /paus|interrupt|notrunning/.test(s) ? act(r, 'continue', 'Continue') : null,
        can('scan') && /running|paus/.test(s) ? act(r, 'stop', 'Stop', 'danger') : null,
        can('scan') && /complete|interrupt|stop/.test(s) ? h('button', { class: 'btn sm primary', onclick: e => { e.stopPropagation(); exportDialog(r); } }, icon('upload'), 'Export / publish') : null,
        can('scan') && !/running/.test(s) ? h('button', { class: 'btn sm ghost', title: 'Delete scan', 'aria-label': 'Delete scan', onclick: async e => {
          e.stopPropagation();
          if (!await confirmDialog(`Delete scan "${pick(r, 'Name', 'name')}" from the DAST API server? This cannot be undone.`, { danger: true, okLabel: 'Delete' })) return;
          await busy(e.currentTarget, () => del(`/api/dast/wi/scans/${encodeURIComponent(idOf(r))}`)); toast('Scan deleted', 'ok'); load();
        } }, icon('x')) : null);
    } },
  ], rows, { defaultSort: 'start', defaultDir: -1, empty: 'No scans on the DAST API server' }))).catch(e => mount(list, errorBox(e, { retry: load })));
  load();
  mount(body, h('div', { class: 'stack' }, apiStatus(redraw),
    card('Scans on the DAST API server', list, { flush: true, actions: [status, h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh')] })));
}

function scanLog(scan) {
  const id = pick(scan, 'ID', 'Id', 'id', 'scanId', 'ScanId');
  const body = h('div', loading('Loading the WebInspect scan log…'));
  modal({ title: `Scan log — ${pick(scan, 'Name', 'name') || id}`, wide: true, body, actions: [{ label: 'Raw scan JSON', onClick: () => showJson('Scan', scan) }, { label: 'Close', class: 'primary', onClick: c => c() }] });
  get(`/api/dast/wi/scans/${encodeURIComponent(id)}/log`).then(rows => mount(body, rows.length ? dataTable([
    { key: 'DateUTC', label: 'Time', render: r => h('span', { class: 'nowrap' }, fmtDate(r.DateUTC || r.Date)) },
    { key: 'Level', label: 'Level', render: r => h('span', { class: `badge plain ${/error|critical/i.test(r.Level) ? 'fail' : /warn/i.test(r.Level) ? 'warn' : 'low'}` }, r.Level) },
    { key: 'Type', label: 'Event' },
    { key: 'Message', label: 'Message', render: r => h('div', { class: 'small', style: { maxWidth: '620px', overflowWrap: 'anywhere' } }, r.Message) },
  ], rows, { pageSize: 50, searchPlaceholder: 'Filter log…' }) : h('div', { class: 'empty' }, 'No log entries'))).catch(e => mount(body, errorBox(e)));
}

function scList(body) {
  const list = h('div', loading('Loading ScanCentral DAST scans…'));
  const act = (r, op, label, cls = '') => h('button', { class: `btn sm ${cls}`, onclick: async e => {
    e.stopPropagation();
    if (op === 'complete' && !await confirmDialog('Mark this scan as complete? It stops the scan.', { okLabel: 'Complete scan' })) return;
    await busy(e.target, () => post(`/api/dast/scans/${encodeURIComponent(r.id)}/${op}`)); toast(`${label} requested`, 'ok'); load();
  } }, label);
  const load = () => get('/api/dast/scans').then(rows => mount(list, dataTable([
    { key: 'id', label: 'ID', num: true },
    { key: 'name', label: 'Scan' },
    { key: 'app', label: 'Application version', value: r => [r.applicationName, r.applicationVersionName].filter(Boolean).join(':') },
    { key: 'status', label: 'Status', value: r => pick(r, 'scanStatusTypeDescription', 'scanStatusType'), render: r => statusBadge(pick(r, 'scanStatusTypeDescription', 'scanStatusType')) },
    { key: 'created', label: 'Created', value: r => pick(r, 'createdDateTime', 'createdDate'), render: r => fmtDate(pick(r, 'createdDateTime', 'createdDate')) },
    { key: 'act', label: '', sortable: false, render: r => {
      const s = String(pick(r, 'scanStatusTypeDescription', 'scanStatusType') || '').toLowerCase();
      return h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
        h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); showJson('Scan details', r); } }, 'Details'),
        can('scan') && /run|crawl|audit/.test(s) ? act(r, 'pause', 'Pause') : null,
        can('scan') && /pause/.test(s) ? act(r, 'resume', 'Resume') : null,
        can('scan') && /run|pause|crawl|audit/.test(s) ? act(r, 'complete', 'Complete', 'danger') : null,
        can('scan') && /complete/.test(s) ? act(r, 'publish', 'Publish to SSC') : null);
    } },
  ], rows, { defaultSort: 'id', defaultDir: -1, empty: 'No ScanCentral DAST scans' }))).catch(e => mount(list, errorBox(e, { retry: load })));
  load();
  mount(body, card('ScanCentral DAST scans', list, { flush: true, actions: [h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh')] }));
}

function settingsTab(body) {
  const wiP = h('div', loading());
  const s = h('div', loading());
  const p = h('div', loading());
  get('/api/dast/wi/policies').then(rows => mount(wiP, dataTable([
    { key: 'id', label: 'ID', value: r => pick(r, 'id', 'Id', 'policyId', 'PolicyId') },
    { key: 'name', label: 'Policy', value: r => pick(r, 'name', 'Name') },
    { key: 'uniqueId', label: 'Unique ID', render: r => h('code', String(pick(r, 'uniqueId', 'UniqueId') || '')) },
  ], rows, { empty: 'No policies' }))).catch(e => mount(wiP, errorBox(e)));
  get('/api/dast/settings').then(rows => mount(s, dataTable([
    { key: 'id', label: 'ID', num: true }, { key: 'name', label: 'Name' },
    { key: 'cicdToken', label: 'CI/CD token', render: r => h('code', r.cicdToken || '—') },
    { key: 'app', label: 'Application version', value: r => [r.applicationName, r.applicationVersionName].filter(Boolean).join(':') },
    { key: 'modifiedDateTime', label: 'Modified', render: r => fmtDate(pick(r, 'modifiedDateTime', 'createdDateTime')) },
  ], rows, { empty: 'No scan settings' }))).catch(e => mount(s, errorBox(e)));
  get('/api/dast/policies').then(rows => mount(p, dataTable(autoColumns(rows, 6), rows, { empty: 'No policies' }))).catch(e => mount(p, errorBox(e)));
  mount(body, h('div', { class: 'stack' },
    card('DAST API audit policies', wiP, { flush: true, sub: 'From /securebase/policy on the WebInspect API server' }),
    h('div', { class: 'grid cols-2' }, card('ScanCentral DAST scan settings', s, { flush: true }), card('ScanCentral DAST policies', p, { flush: true }))));
}

function sensorsTab(body) {
  const s = h('div', loading());
  get('/api/dast/sensors').then(rows => mount(s, dataTable(autoColumns(rows, 8), rows, { empty: 'No DAST sensors' }))).catch(e => mount(s, errorBox(e)));
  mount(body, card('ScanCentral DAST sensors', s, { flush: true }));
}
