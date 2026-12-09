import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, icon, toast, busy, field, select, checkbox, formValues, tabs, modal, confirmDialog, statusBadge, kv } from '../ui.js';
import { launchJob } from '../components.js';
import { get, post, put, del, qs } from '../api.js';
import { state } from '../store.js';

let tab = 'users';

export function render(root, args = []) {
  if (args[0]) tab = args[0];
  const body = h('div');
  const draw = () => {
    mount(root, pageHead('Administration', 'Users and roles, integrations and toolchain, server settings and the audit trail.'),
      tabs([{ id: 'users', label: 'Users & roles' }, { id: 'integrations', label: 'Integrations' }, { id: 'settings', label: 'Settings' }, { id: 'audit', label: 'Audit log' }], tab, t => { tab = t; history.replaceState(null, '', '#/admin/' + t); draw(); }),
      body);
    if (tab === 'settings') settingsTab(body);
    else if (tab === 'integrations') integrationsTab(body);
    else if (tab === 'audit') auditTab(body);
    else usersTab(body);
  };
  draw();
}

async function usersTab(body) {
  mount(body, loading());
  let roles;
  try { roles = await get('/api/admin/roles'); } catch (e) { return mount(body, errorBox(e)); }
  const roleOpts = roles.roles.map(r => ({ value: r.id, label: r.label }));
  const list = h('div', loading());
  const load = () => get('/api/admin/users').then(users => mount(list, dataTable([
    { key: 'username', label: 'Username', render: u => h('div', h('b', u.username), h('div', { class: 'sub' }, u.displayName)) },
    { key: 'roleLabel', label: 'Role', render: u => h('span', { class: 'badge plain run' }, u.roleLabel) },
    { key: 'status', label: 'Status', value: u => (u.disabled ? 'Disabled' : u.mustChange ? 'Password change pending' : 'Active'), render: u => statusBadge(u.disabled ? 'Disabled' : u.mustChange ? 'Password change pending' : 'Active') },
    { key: 'lastLogin', label: 'Last sign-in', render: u => fmtDate(u.lastLogin) },
    { key: 'createdAt', label: 'Created', render: u => fmtDate(u.createdAt) },
    { key: 'act', label: '', sortable: false, render: u => h('div', { class: 'row' },
      h('button', { class: 'btn sm', onclick: () => editUser(u, roleOpts, load) }, 'Edit'),
      u.username !== state.user.username ? h('button', { class: 'btn sm danger', onclick: async e => {
        if (!await confirmDialog(`Delete user "${u.username}"? This cannot be undone. Their jobs and audit entries are kept.`, { danger: true, okLabel: 'Delete user' })) return;
        await busy(e.target, () => del(`/api/admin/users/${encodeURIComponent(u.username)}`)); toast('User deleted', 'ok'); load();
      } }, 'Delete') : null) },
  ], users, { rowKey: u => u.username, empty: 'No users' }))).catch(e => mount(list, errorBox(e)));
  load();
  const matrix = h('table', { class: 'data' },
    h('thead', h('tr', h('th', 'Permission'), roles.roles.map(r => h('th', r.label)))),
    h('tbody', Object.entries(roles.permissions).map(([p, desc]) => h('tr', h('td', h('b', p), h('div', { class: 'sub' }, desc)), roles.roles.map(r => h('td', r.perms.includes(p) ? h('span', { class: 'badge ok plain' }, '✓') : h('span', { class: 'muted' }, '—')))))));
  mount(body, h('div', { class: 'stack' },
    card('Users', list, { flush: true, actions: h('button', { class: 'btn primary sm', onclick: () => createUser(roleOpts, load) }, icon('plus'), 'Add user') }),
    card('Role permissions', h('div', { class: 'table-wrap' }, matrix), { flush: true })));
}

function createUser(roleOpts, done) {
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    field('Username', h('input', { name: 'username', required: true, autocomplete: 'off' })),
    field('Display name', h('input', { name: 'displayName' })),
    field('Role', select('role', roleOpts, 'viewer')),
    field('Temporary password', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'new-password' }), 'At least 12 characters with letters and digits. The user must change it at first sign-in.'));
  modal({ title: 'Add user', body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Create user', class: 'primary', onClick: async c => {
    if (!form.reportValidity()) return;
    try { await post('/api/admin/users', formValues(form)); toast('User created', 'ok'); c(); done(); } catch (e) { toast(e.message, 'error', 8000); }
  } }] });
}

function editUser(u, roleOpts, done) {
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    field('Display name', h('input', { name: 'displayName', value: u.displayName })),
    field('Role', select('role', roleOpts, u.role)),
    field('Status', select('disabled', [{ value: 'false', label: 'Active' }, { value: 'true', label: 'Disabled' }], String(u.disabled))),
    field('Reset password', h('input', { name: 'password', type: 'password', autocomplete: 'new-password', placeholder: 'Leave empty to keep' }), 'Signs the user out and forces a password change.'));
  modal({ title: `Edit ${u.username}`, body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Save', class: 'primary', onClick: async c => {
    const v = formValues(form);
    const body = { displayName: v.displayName, role: v.role, disabled: v.disabled === 'true' };
    if (v.password) body.password = v.password;
    try { await put(`/api/admin/users/${encodeURIComponent(u.username)}`, body); toast('User updated', 'ok'); c(); done(); } catch (e) { toast(e.message, 'error', 8000); }
  } }] });
}

async function settingsTab(body) {
  mount(body, loading());
  let data;
  try { data = await get('/api/admin/settings'); } catch (e) { return mount(body, errorBox(e)); }
  const s = data.settings;
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(form);
    await busy(form.querySelector('[type=submit]'), async () => {
      const r = await put('/api/admin/settings', v);
      toast('Settings saved', 'ok');
      state.appName = r.settings.appName;
      settingsTab(body);
    });
  } },
  h('fieldset', h('legend', 'Organization & branding'), h('div', { class: 'form' },
    field('Application name', h('input', { name: 'appName', value: s.appName })),
    field('Organization', h('input', { name: 'organization', value: s.organization, placeholder: 'Example Corp — Product Security' }), 'Shown on generated reports.'),
    field('Data classification', select('reportClassification', ['', 'Public', 'Internal', 'Confidential', 'Restricted', 'Highly Confidential'].map(v => ({ value: v, label: v || 'None' })), s.reportClassification),
      'Displayed as a banner in the app and on every report.'))),
  h('fieldset', h('legend', 'Fortify sessions used by the app'), h('div', { class: 'form' },
    field('SSC session name', h('input', { name: 'sscSession', value: s.sscSession }), 'fcli --ssc-session used for SSC, ScanCentral SAST and DAST.'),
    field('Aviator session name', h('input', { name: 'avSession', value: s.avSession }), 'fcli --av-session used for Aviator.'),
    field('Default SSC URL', h('input', { name: 'defaultSscUrl', value: s.defaultSscUrl, placeholder: 'https://ssc.example.com/ssc' })),
    field('Default Aviator URL', h('input', { name: 'defaultAviatorUrl', value: s.defaultAviatorUrl })))),
  h('fieldset', h('legend', 'Jobs & limits'), h('div', { class: 'form' },
    field('Max concurrent jobs', h('input', { name: 'maxConcurrentJobs', type: 'number', min: 1, max: 32, value: s.maxConcurrentJobs })),
    field('Max upload size (MB)', h('input', { name: 'maxUploadMB', type: 'number', min: 1, value: s.maxUploadMB })))),
  h('fieldset', h('legend', 'Security'), h('div', { class: 'form' },
    field('Allowed source roots', h('textarea', { name: 'allowedSourceRoots', value: (s.allowedSourceRoots || []).join('\n'), placeholder: 'C:\\src\nD:\\builds' }),
      'One directory per line. Scans, remediation and settings files are limited to these folders. Leave empty to allow any path (not recommended for shared servers).', { full: true }))),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, 'Save settings')));
  mount(body, card('Server settings', form));
}

const toolRow = (name, desc, ok, detail, actions) => h('div', { class: 'tool-row' },
  h('div', { class: `tool-ico ${ok ? 'ok' : 'off'}` }, icon(ok ? 'shield' : 'x')),
  h('div', { class: 'grow' }, h('div', { class: 'row' }, h('b', name), ok ? h('span', { class: 'badge ok' }, 'Ready') : h('span', { class: 'badge warn' }, 'Not ready')),
    h('div', { class: 'small muted' }, desc), detail ? h('div', { class: 'small mono', style: { marginTop: '4px', overflowWrap: 'anywhere' } }, detail) : null),
  actions ? h('div', { class: 'row' }, actions) : null);

async function integrationsTab(body) {
  mount(body, loading('Checking integrations…'));
  let data, t;
  try { [data, t] = await Promise.all([get('/api/admin/settings'), get('/api/system/tools?refresh=1')]); } catch (e) { return mount(body, errorBox(e)); }
  const s = data.settings;
  const job = (url, payload) => btn => busy(btn, () => launchJob(url, payload || {}));

  // ---- DAST API
  const pwHint = data.secrets.webinspectPassword ? 'A password is stored (encrypted). Leave empty to keep it.' : 'Stored encrypted on the server; never shown again.';
  const authBox = h('div', { class: `full form ${s.webinspectAuth === 'basic' ? '' : 'hidden'}` },
    field('API user', h('input', { name: 'webinspectUser', value: s.webinspectUser, autocomplete: 'off' })),
    field('API password', h('input', { name: 'webinspectPassword', type: 'password', autocomplete: 'new-password', placeholder: data.secrets.webinspectPassword ? '••••••••' : '' }), pwHint));
  const dastForm = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(dastForm);
    if (!v.webinspectPassword) delete v.webinspectPassword;
    await busy(dastForm.querySelector('[type=submit]'), async () => { await put('/api/admin/settings', v); toast('DAST API settings saved', 'ok'); integrationsTab(body); });
  } },
  field('WebInspect API URL', h('input', { name: 'webinspectUrl', value: s.webinspectUrl, placeholder: 'http://dast-host:8083/webinspect/api/v1' }), 'The "Fortify DAST API" service. Can run on any host reachable from this server.', { full: true }),
  field('Authentication', select('webinspectAuth', [{ value: 'none', label: 'None (Windows/anonymous)' }, { value: 'basic', label: 'Basic' }], s.webinspectAuth,
    { onchange: e => authBox.classList.toggle('hidden', e.target.value !== 'basic') })),
  h('div', { class: 'field' }, h('label', 'TLS'), checkbox('webinspectInsecure', 'Allow self-signed certificates', s.webinspectInsecure)),
  authBox,
  h('div', { class: 'form-actions' },
    data.secrets.webinspectPassword ? h('button', { class: 'btn danger', type: 'button', onclick: async e => {
      if (!await confirmDialog('Remove the stored DAST API password?', { danger: true, okLabel: 'Remove' })) return;
      await busy(e.target, () => put('/api/admin/settings', { clearWebinspectPassword: true })); toast('Password removed', 'ok'); integrationsTab(body);
    } }, 'Remove password') : null,
    h('button', { class: 'btn primary', type: 'submit' }, 'Save & test')));
  const wiState = t.webinspect && t.webinspect.ok
    ? h('div', { class: 'alert ok' }, icon('shield'), h('div', h('b', 'Connected'), h('span', { class: 'small' }, `${t.webinspect.url} responded in ${t.webinspect.ms} ms`)))
    : h('div', { class: 'alert warn' }, icon('link'), h('div', h('b', 'Not reachable'), h('div', { class: 'small' }, (t.webinspect && t.webinspect.error) || 'Not configured')));

  // ---- Toolchain
  const scc = t.scClient || { installed: [] };
  const verForm = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(verForm.querySelector('[type=submit]'), async () => { await put('/api/admin/settings', formValues(verForm)); toast('Toolchain settings saved', 'ok'); integrationsTab(body); });
  } },
  field('fcli executable (optional)', h('input', { name: 'fcliPath', value: s.fcliPath, placeholder: t.fcli.path }), `Found via ${t.fcli.source}. Leave empty to auto-detect (FCLI_PATH, FCLI_HOME, ./tools, ~/fortify/tools/bin, PATH).`),
  field('ScanCentral Client version', select('scClientVersion', [{ value: 'auto', label: 'Auto (match the controller)' }, { value: 'latest', label: 'Latest' }, ...scc.installed.map(x => ({ value: x.version, label: x.version }))], s.scClientVersion),
    'fcli downloads the matching client (with its own Java runtime) when needed.'),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, 'Save toolchain settings')));

  mount(body, h('div', { class: 'stack' },
    h('div', { class: 'alert info' }, icon('shield'), h('div', h('b', 'Portable by design'),
      h('div', { class: 'small' }, 'This server only needs fcli. SAST tools are located and installed through fcli\'s tool registry, and DAST runs through REST APIs, so nothing depends on fixed install paths. The same configuration works on Windows and Linux.'))),
    h('div', { class: 'grid cols-2' },
      card('OpenText DAST API (WebInspect)', h('div', { class: 'stack' }, wiState, dastForm), { sub: 'Runs DAST scans through REST — replaces the local WI.exe' }),
      card('ScanCentral, Aviator & source control', h('div', { class: 'stack' },
        h('p', { class: 'muted' }, 'SAST runs on ScanCentral SAST sensors (sign in to SSC with the ScanCentral client auth token). ScanCentral DAST and Aviator are reached through fcli sessions. GitHub and GitLab are connected on the Repositories page.'),
        h('div', { class: 'row' }, h('a', { class: 'btn', href: '#/connections' }, icon('link'), 'Fortify connections'), h('a', { class: 'btn', href: '#/repos' }, icon('files'), 'GitHub / GitLab'))), { sub: 'Through fcli sessions and REST APIs' })),
    card('Toolchain (managed by fcli)', h('div', { class: 'stack' },
      toolRow('fcli', 'Orchestrates SSC, ScanCentral, Aviator and the tool registry.', t.fcli.available, `${t.fcli.version || t.fcli.error || ''} — ${t.fcli.path}`),
      toolRow('ScanCentral SAST Client', 'Packages source code for ScanCentral SAST. Downloaded and verified by fcli on demand.',
        scc.installed.length > 0, scc.installed.map(x => `${x.version}${x.isDefault ? ' (default)' : ''} — ${x.installDir}`).join('\n') || `Not installed — will be installed automatically on first use (latest: ${scc.latest || 'unknown'})`,
        [h('button', { class: 'btn sm', onclick: e => job('/api/jobs/tool-install', { tool: 'sc-client', version: 'latest' })(e.target) }, icon('download'), 'Install latest')]),
      h('hr', { class: 'sep' }), verForm), { sub: 'No machine-specific paths required' })));
}

function auditTab(body) {
  const list = h('div', loading());
  let q = '';
  const search = h('input', { type: 'search', placeholder: 'Search user, action, target…', onkeydown: e => { if (e.key === 'Enter') { q = search.value; load(); } } });
  const load = () => get('/api/admin/audit-log' + qs({ limit: 2000, q })).then(rows => mount(list, dataTable([
    { key: 'ts', label: 'Time', render: r => h('span', { class: 'nowrap' }, fmtDate(r.ts)) },
    { key: 'user', label: 'User' },
    { key: 'action', label: 'Action', render: r => h('span', { class: `badge plain ${/fail|denied/.test(r.action) ? 'fail' : /delete|logout|cancel/.test(r.action) ? 'warn' : 'run'}` }, r.action) },
    { key: 'target', label: 'Target' },
    { key: 'ip', label: 'IP', render: r => h('span', { class: 'mono small' }, r.ip || '') },
    { key: 'details', label: 'Details', sortable: false, render: r => r.details ? h('code', { class: 'small' }, JSON.stringify(r.details).slice(0, 220)) : null },
  ], rows, { search: false, pageSize: 100, empty: 'No audit entries' }))).catch(e => mount(list, errorBox(e)));
  load();
  mount(body, card('Audit trail', list, { flush: true, sub: 'Every sign-in, setting change, scan, audit decision and fcli command, newest first. Stored in data/audit.log (JSON lines).',
    actions: [search, h('button', { class: 'btn sm', onclick: () => { q = search.value; load(); } }, 'Search')] }));
}
