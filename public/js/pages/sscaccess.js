// SSC access control: SSC users, roles and tokens — managed here instead of SSC Administration.
import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, pick, icon, toast, busy, tabs, field, select, formValues, confirmDialog, modal, badge } from '../ui.js';
import { get, post, put } from '../api.js';

export function render(root, params) {
  let tab = params[0] || 'users';
  const body = h('div');
  const draw = () => {
    mount(body,
      tabs([{ id: 'users', label: 'SSC users' }, { id: 'roles', label: 'SSC roles' }, { id: 'tokens', label: 'SSC tokens' }], tab, t => { tab = t; history.replaceState(null, '', '#/sscaccess/' + t); draw(); }),
      h('div', { class: 'tab-body' }));
    const content = body.querySelector('.tab-body');
    if (tab === 'roles') return rolesTab(content);
    if (tab === 'tokens') return tokensTab(content);
    return usersTab(content);
  };
  mount(root,
    pageHead('SSC users & tokens', 'People, roles and API tokens in Fortify SSC. These are SSC accounts (used by SSC, ScanCentral and CI tools) — app sign-ins are under Administration → Users & roles.'),
    body);
  draw();
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------
let rolesCache = null;
const loadRoles = () => rolesCache || (rolesCache = get('/api/ssc/roles').catch(e => { rolesCache = null; throw e; }));
const userRoles = u => ((u._embed && u._embed.roles) || u.roles || []).map(r => r.name || r.id);

function roleChecks(roles, selected = []) {
  const wrap = h('div', { class: 'role-checks' }, roles.map(r => h('label', { class: 'check', title: r.description || '' },
    h('input', { type: 'checkbox', value: r.id, checked: selected.includes(r.id) || selected.includes(r.name) }),
    h('span', r.name, r.allApplicationRole ? h('span', { class: 'small muted' }, ' · all versions') : null))));
  wrap.values = () => [...wrap.querySelectorAll('input:checked')].map(x => x.value);
  return wrap;
}

function usersTab(content) {
  const list = h('div', loading('Loading SSC users…'));
  const load = () => get('/api/ssc/users').then(rows => mount(list, dataTable([
    { key: 'entityName', label: 'User name', render: u => h('b', u.entityName) },
    { key: 'name', label: 'Name', value: u => [u.firstName, u.lastName].filter(Boolean).join(' ') || u.displayName || '' },
    { key: 'email', label: 'Email' },
    { key: 'kind', label: 'Type', value: u => (u.isLdap ? `LDAP ${String(u.type || '').toLowerCase()}` : 'Local user'), render: u => badge(u.isLdap ? `LDAP ${String(u.type || '').toLowerCase()}` : 'Local', u.isLdap ? 'run' : '') },
    { key: 'roles', label: 'Roles', value: u => userRoles(u).join(', '), render: u => h('div', { class: 'row wrap' }, userRoles(u).map(r => badge(r))) },
    { key: 'act', label: '', sortable: false, render: u => h('div', { class: 'row' },
      !u.isLdap ? h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); userDialog(u, load); } }, 'Edit') : null,
      h('button', { class: 'btn sm danger', onclick: async e => {
        e.stopPropagation();
        if (!await confirmDialog(`Delete SSC ${u.isLdap ? 'LDAP entity' : 'user'} "${u.entityName}"? They lose access to SSC, and tokens they own stop working. This cannot be undone.`, { danger: true, okLabel: 'Delete user' })) return;
        await busy(e.currentTarget, () => post(`/api/ssc/users/${encodeURIComponent(u.id)}/delete`, { confirm: String(u.id) }));
        toast(`Deleted ${u.entityName}`, 'ok'); load();
      } }, 'Delete')) },
  ], rows, { rowKey: u => u.id, defaultSort: 'entityName', searchPlaceholder: 'Search SSC users…', empty: 'No SSC users' }))).catch(e => mount(list, errorBox(e, { retry: load })));
  load();
  mount(content, card('SSC users and LDAP entities', list, { flush: true, actions: [
    h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh'),
    h('button', { class: 'btn sm primary', onclick: () => userDialog(null, load) }, icon('plus'), 'New SSC user')] }));
}

async function userDialog(u, onDone) {
  let roles;
  try { roles = await loadRoles(); } catch (e) { return toast(e.message, 'error', 8000); }
  const creating = !u;
  const rc = roleChecks(roles, u ? userRoles(u) : []);
  const tri = (name, label) => h('div', { class: 'field' }, h('label', label), select(name, [{ value: '', label: 'Keep as is' }, { value: 'true', label: 'Yes' }, { value: 'false', label: 'No' }], ''));
  const form = h('form', { class: 'form', autocomplete: 'off', onsubmit: e => e.preventDefault() },
    field('User name', h('input', { name: 'username', required: creating, disabled: !creating, value: u ? u.entityName : '', autocomplete: 'off', maxlength: 100 })),
    field('Email', h('input', { name: 'email', type: 'email', value: (u && u.email) || '', autocomplete: 'off' })),
    field('First name', h('input', { name: 'firstName', value: (u && u.firstName) || '' })),
    field('Last name', h('input', { name: 'lastName', value: (u && u.lastName) || '' })),
    field(creating ? 'Initial password' : 'New password', h('input', { name: 'password', type: 'password', required: creating, autocomplete: 'new-password' }), creating ? 'Must meet the SSC password policy.' : 'Leave blank to keep the current password.'),
    field('Confirm password', h('input', { name: 'password2', type: 'password', required: creating, autocomplete: 'new-password' })),
    h('div', { class: 'field full' }, h('label', 'Roles'), rc),
    creating ? h('div', { class: 'field full' }, h('label', 'Options'), h('div', { class: 'row wrap' },
      h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'requirePasswordChange', checked: true }), 'Must change password at first sign-in'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'passwordNeverExpires' }), 'Password never expires'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'suspended' }), 'Suspended')))
      : h('div', { class: 'full grid cols-3' }, tri('requirePasswordChange', 'Must change password'), tri('passwordNeverExpires', 'Password never expires'), tri('suspended', 'Suspended')));
  modal({
    title: creating ? 'New SSC user' : `Edit SSC user ${u.entityName}`, body: form, wide: true,
    actions: [{ label: 'Cancel', onClick: c => c() }, { label: creating ? 'Create user' : 'Save changes', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      const f = formValues(form);
      if ((f.password || f.password2) && f.password !== f.password2) return toast('The passwords do not match', 'error');
      const roleIds = rc.values();
      if (!roleIds.length) return toast('Choose at least one role', 'error');
      const b = { firstName: f.firstName || '', lastName: f.lastName || '', email: f.email || '', roles: roleIds };
      if (f.password) b.password = f.password;
      try {
        if (creating) {
          Object.assign(b, { username: f.username, requirePasswordChange: !!form.querySelector('[name=requirePasswordChange]').checked, passwordNeverExpires: !!form.querySelector('[name=passwordNeverExpires]').checked, suspended: !!form.querySelector('[name=suspended]').checked });
          await post('/api/ssc/users', b);
          toast(`SSC user ${f.username} created`, 'ok');
        } else {
          for (const k of ['requirePasswordChange', 'passwordNeverExpires', 'suspended']) if (f[k]) b[k] = f[k] === 'true';
          await put(`/api/ssc/users/${encodeURIComponent(u.id)}`, b);
          toast(`SSC user ${u.entityName} updated`, 'ok');
        }
        close(); onDone();
      } catch (e) { toast(e.message, 'error', 9000); }
    } }],
  });
}

// ---------------------------------------------------------------------------
// Roles (read-only overview)
// ---------------------------------------------------------------------------
function rolesTab(content) {
  const list = h('div', loading('Loading SSC roles…'));
  loadRoles().then(rows => mount(list, dataTable([
    { key: 'name', label: 'Role', render: r => h('b', r.name) },
    { key: 'id', label: 'ID', render: r => h('code', r.id) },
    { key: 'builtIn', label: 'Type', value: r => (r.builtIn ? 'Built-in' : 'Custom'), render: r => badge(r.builtIn ? 'Built-in' : 'Custom', r.builtIn ? '' : 'run') },
    { key: 'all', label: 'Application versions', value: r => (r.allApplicationRole ? 'All' : 'Assigned only') },
    { key: 'description', label: 'Description', render: r => h('span', { class: 'small' }, r.description || '') },
  ], rows, { defaultSort: 'name', search: rows.length > 10 }))).catch(e => mount(list, errorBox(e)));
  mount(content, card('SSC roles', list, { flush: true, sub: 'Roles decide what an SSC user or token can do. Roles marked "All" see every application version; others only see versions they are assigned to (Applications → version → Access).' }));
}

// ---------------------------------------------------------------------------
// Tokens — SSC requires user name + password for every token operation.
// The credentials stay in this page's memory only and are sent with each request.
// ---------------------------------------------------------------------------
function tokensTab(content) {
  let cred = null;
  let defs = [];
  get('/api/ssc/token-definitions').then(d => { defs = d || []; }).catch(() => {});
  const list = h('div');
  const credForm = h('form', { class: 'form token-cred', autocomplete: 'off', onsubmit: async e => {
    e.preventDefault();
    const f = formValues(credForm);
    cred = { user: f.user, password: f.password };
    await busy(credForm.querySelector('[type=submit]'), load).catch(() => {});
  } },
  h('div', { class: 'alert info full' }, 'SSC only allows token management with a user name and password (not with a session). Tokens are listed and created for this SSC user. The password is used for these requests only and is not stored.'),
  field('SSC user name', h('input', { name: 'user', required: true, autocomplete: 'off' })),
  field('SSC password', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' })),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('link'), 'Show my tokens')));

  const load = async () => {
    if (!cred) return;
    mount(list, loading('Loading tokens…'));
    try {
      const rows = await post('/api/ssc/tokens/list', cred);
      const selected = new Set();
      const revokeBtn = h('button', { class: 'btn sm danger', disabled: true, onclick: async e => {
        if (!await confirmDialog(`Revoke ${selected.size} token${selected.size === 1 ? '' : 's'}? Pipelines and tools using ${selected.size === 1 ? 'it' : 'them'} stop working immediately.`, { danger: true, okLabel: 'Revoke' })) return;
        await busy(e.currentTarget, () => post('/api/ssc/tokens/revoke', { ...cred, ids: [...selected] }));
        toast('Token(s) revoked', 'ok'); load();
      } }, 'Revoke selected');
      const sync = () => { revokeBtn.disabled = !selected.size; revokeBtn.textContent = selected.size ? `Revoke selected (${selected.size})` : 'Revoke selected'; };
      const expired = t => t.terminalDate && new Date(t.terminalDate) < new Date();
      mount(list, card(`SSC tokens owned by ${cred.user}`, dataTable([
        { key: 'sel', label: '', sortable: false, render: t => h('input', { type: 'checkbox', onclick: e => e.stopPropagation(), onchange: e => { e.target.checked ? selected.add(String(t.id)) : selected.delete(String(t.id)); sync(); } }) },
        { key: 'id', label: 'ID', num: true },
        { key: 'type', label: 'Type', render: t => h('b', t.type) },
        { key: 'description', label: 'Description' },
        { key: 'creationDate', label: 'Created', render: t => fmtDate(t.creationDate) },
        { key: 'terminalDate', label: 'Expires', render: t => h('span', fmtDate(t.terminalDate), expired(t) ? h('span', { class: 'badge fail', style: { marginLeft: '6px' } }, 'Expired') : null) },
        { key: 'remainingUsages', label: 'Uses left', value: t => (t.remainingUsages === -1 || t.remainingUsages === undefined ? 'Unlimited' : t.remainingUsages) },
        { key: 'act', label: '', sortable: false, render: t => h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); editToken(t); } }, 'Edit') },
      ], rows || [], { rowKey: t => t.id, defaultSort: 'id', defaultDir: -1, empty: 'This user has no tokens' }), { flush: true, actions: [
        revokeBtn,
        h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh'),
        h('button', { class: 'btn sm primary', onclick: createToken }, icon('plus'), 'New token'),
        h('button', { class: 'btn sm ghost', onclick: () => { cred = null; credForm.reset(); mount(list); } }, 'Forget credentials')] }));
    } catch (e) { mount(list, errorBox(e)); throw e; }
  };

  function createToken() {
    const info = h('div', { class: 'small muted' });
    const typeSel = select('type', defs.length ? defs.map(d => ({ value: d.type, label: d.type })) : ['CIToken', 'AutomationToken', 'UnifiedLoginToken', 'AnalysisUploadToken', 'ScanCentralCtrlToken', 'ToolsConnectToken', 'ReportToken'].map(v => ({ value: v, label: v })), 'CIToken', {
      onchange: e => { const d = defs.find(x => x.type === e.target.value); mount(info, d ? `${d.capabilityDescription || d.description || ''}${d.maxDaysToLive ? ` Maximum lifetime: ${d.maxDaysToLive} days.` : ''}` : ''); },
    });
    const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
      h('div', { class: 'field full' }, h('label', 'Token type'), typeSel, info),
      field('Description', h('input', { name: 'description', maxlength: 500, placeholder: 'e.g. Jenkins pipeline for Payments API' }), null, { full: true }),
      field('Expires in', h('input', { name: 'expireIn', placeholder: 'e.g. 30d, 12h (blank = maximum for this type)', pattern: '\\d{1,4}[mhd]' })));
    typeSel.dispatchEvent(new Event('change'));
    modal({ title: `New SSC token for ${cred.user}`, body: form, wide: true, actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Create token', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      try {
        const t = await post('/api/ssc/tokens/create', { ...cred, ...formValues(form) });
        close(); showNewToken(t); load();
      } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
  }

  function showNewToken(t) {
    const val = h('input', { class: 'mono', readonly: true, value: t.token || '' });
    modal({ title: `${t.type} created`, wide: true, body: h('div', { class: 'stack' },
      h('div', { class: 'alert warn' }, 'Copy this token now. It is shown only once and is not stored by this app. Treat it like a password.'),
      h('div', { class: 'row' }, val, h('button', { class: 'btn primary', onclick: async () => { try { await navigator.clipboard.writeText(val.value); toast('Token copied', 'ok'); } catch { val.select(); toast('Press Ctrl+C to copy', 'info'); } } }, 'Copy')),
      h('div', { class: 'small muted' }, `Token id ${t.id}${t.terminalDate ? ` · expires ${fmtDate(t.terminalDate)}` : ''}`)),
    actions: [{ label: 'Done', class: 'primary', onClick: c => { val.value = ''; c(); } }], onClose: () => { val.value = ''; } });
  }

  function editToken(t) {
    const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
      field('Description', h('input', { name: 'description', value: t.description || '', maxlength: 500 }), null, { full: true }),
      field('Extend expiry to', h('input', { name: 'expireIn', placeholder: 'e.g. 30d (blank = keep)', pattern: '\\d{1,4}[mhd]' }), 'Counted from now; capped at the maximum lifetime of the token type.'));
    modal({ title: `Edit ${t.type} #${t.id}`, body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Save', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      try { await post('/api/ssc/tokens/update', { ...cred, id: String(t.id), ...formValues(form) }); toast('Token updated', 'ok'); close(); load(); } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
  }

  mount(content, h('div', { class: 'stack' }, card('Sign in to manage tokens', credForm), list));
}
