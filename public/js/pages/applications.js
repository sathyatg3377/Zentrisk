import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, pick, icon, modal, field, formValues, toast, busy, kv, tabs, statusBadge, stackedBar, PRIO_COLORS, fmtNum, showJson, select, confirmDialog } from '../ui.js';
import { get, post, put, del, upload } from '../api.js';
import { state, can, setAv, avName } from '../store.js';
import { loadAppVersions, launchJob, recentJobs } from '../components.js';
import { countsToPriority } from './dashboard.js';

export function render(root, params) {
  if (params[0]) return renderDetail(root, params[0], params[1] || 'overview');
  const body = h('div', loading('Loading application versions from SSC…'));
  const load = force => loadAppVersions(force).then(list => {
    mount(body, dataTable([
      { key: 'app', label: 'Application', value: r => r.name.split(':')[0], render: r => h('b', r.name.split(':')[0]) },
      { key: 'version', label: 'Version', value: r => r.raw.name },
      { key: 'id', label: 'ID', num: true, value: r => Number(r.id) },
      { key: 'createdBy', label: 'Created by', value: r => r.raw.createdBy },
      { key: 'creationDate', label: 'Created', value: r => r.raw.creationDate, render: r => fmtDate(r.raw.creationDate) },
      { key: 'issueTemplate', label: 'Issue template', value: r => pick(r.raw, 'issueTemplateName', 'issueTemplate.name') },
      { key: 'status', label: 'Status', value: r => (r.raw.committed === false ? 'Uncommitted' : r.raw.active === false ? 'Inactive' : 'Active'), render: r => statusBadge(r.raw.committed === false ? 'Uncommitted' : r.raw.active === false ? 'Inactive' : 'Active') },
    ], list, { rowKey: r => r.id, defaultSort: 'app', searchPlaceholder: 'Search applications…', onRowClick: r => { setAv({ id: r.id, name: r.name }); location.hash = `#/applications/${r.id}`; }, empty: 'No application versions in SSC' }));
  }).catch(e => mount(body, errorBox(e, { retry: () => load(true) })));
  load(false);

  mount(root,
    pageHead('Applications', 'Fortify SSC applications and versions. Select one to see its risk, artifacts and scan history.',
      [h('button', { class: 'btn', onclick: () => { mount(body, loading()); load(true); } }, icon('refresh'), 'Refresh'),
        can('scan') ? h('button', { class: 'btn primary', onclick: () => createDialog(() => load(true)) }, icon('plus'), 'New application version') : null]),
    card(null, body, { flush: true }));
}

function createDialog(onDone) {
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    field('Application name', h('input', { name: 'application', required: true, placeholder: 'e.g. Payments API' })),
    field('Version name', h('input', { name: 'version', required: true, placeholder: 'e.g. 1.0 or main' })),
    field('Description', h('textarea', { name: 'description' }), null, { full: true }),
    field('Issue template', h('input', { name: 'issueTemplate', placeholder: 'Default template' }), 'Optional. Name or id of an SSC issue template.'),
    field('Copy from version', h('input', { name: 'copyFrom', placeholder: 'App:Version or id' }), 'Optional. Copies attributes, users and audit state.'));
  modal({
    title: 'New application version', body: form,
    actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Create', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      try {
        const r = await post('/api/appversions', formValues(form));
        toast('Application version created', 'ok');
        close();
        window.dispatchEvent(new Event('acc:appversions-changed'));
        if (r && r.id) setAv({ id: String(r.id), name: avName(r) });
        onDone();
      } catch (e) { toast(e.message, 'error', 8000); }
    } }],
  });
}

function renderDetail(root, id, tab) {
  const head = h('div', loading());
  const tabBody = h('div');
  const go = t => { location.hash = `#/applications/${id}/${t}`; };

  get(`/api/appversions/${id}`).then(v => {
    const name = avName(v);
    if (!state.av || state.av.id !== String(id)) setAv({ id: String(id), name });
    mount(head, pageHead(name, v.description || 'Fortify SSC application version',
      [h('a', { class: 'btn', href: '#/applications' }, '← All applications'),
        h('a', { class: 'btn', href: '#/audit' }, icon('audit'), 'Audit issues'),
        can('scan') ? h('a', { class: 'btn primary', href: '#/sast' }, icon('play'), 'Scan') : null]));
    renderTab(v);
  }).catch(e => mount(head, errorBox(e)));

  function renderTab(v) {
    const t = tabs([{ id: 'overview', label: 'Overview' }, { id: 'artifacts', label: 'Artifacts & uploads' }, { id: 'attributes', label: 'Attributes' }, { id: 'access', label: 'Access' }, { id: 'settings', label: 'Settings' }, { id: 'details', label: 'Details' }], tab, go);
    const content = h('div');
    mount(tabBody, t, content);
    if (tab === 'artifacts') return artifactsTab(content, id);
    if (tab === 'attributes') return attributesTab(content, id);
    if (tab === 'access') return accessTab(content, id);
    if (tab === 'settings') return settingsTab(content, v);
    if (tab === 'details') return mount(content, card('Application version record', h('div', kv(Object.entries(v).filter(([, x]) => x === null || typeof x !== 'object').map(([k, x]) => [k, String(x)])), h('button', { class: 'btn sm', style: { marginTop: '12px' }, onclick: () => showJson('Raw record', v) }, 'View raw JSON'))));
    // overview
    const risk = h('div', loading());
    get(`/api/appversions/${id}/counts`).then(rows => {
      const p = countsToPriority(rows);
      mount(risk, p ? h('div', { class: 'stack' },
        h('div', { class: 'grid cols-4' }, Object.entries(p).map(([k, n]) => h('div', { class: 'card kpi' }, h('div', { class: 'label' }, k), h('div', { class: 'value', style: { color: PRIO_COLORS[k] } }, fmtNum(n))))),
        stackedBar(Object.entries(p).map(([label, value]) => ({ label, value, color: PRIO_COLORS[label] }))))
        : h('p', { class: 'muted' }, 'No priority data in the default filter set.'));
    }).catch(e => mount(risk, errorBox(e)));
    mount(content, h('div', { class: 'stack' },
      card('Open issues by Fortify priority', risk),
      h('div', { class: 'grid cols-2' },
        card('Summary', kv([
          ['Application', pick(v, 'project.name', 'application.name', 'applicationName')], ['Version', v.name], ['ID', v.id], ['Created by', v.createdBy], ['Created', fmtDate(v.creationDate)],
          ['Issue template', pick(v, 'issueTemplateName')], ['Active', String(v.active ?? '—')], ['Committed', String(v.committed ?? '—')],
        ])),
        recentJobs(j => String(j.params?.av) === String(id), { title: 'Jobs for this version' }))));
  }
  mount(root, head, tabBody);
}

function artifactsTab(content, id) {
  const list = h('div', loading());
  const load = () => get(`/api/appversions/${id}/artifacts`).then(rows => mount(list, dataTable([
    { key: 'id', label: 'ID', num: true },
    { key: 'originalFileName', label: 'File', value: r => pick(r, 'originalFileName', 'fileName') },
    { key: 'uploadDate', label: 'Uploaded', render: r => fmtDate(r.uploadDate) },
    { key: 'status', label: 'Status', render: r => statusBadge(r.status) },
    { key: 'scanTypes', label: 'Engine', value: r => pick(r, 'scanTypes', '_embed.scans.0.type') },
    { key: 'uploadIP', label: 'Source', value: r => pick(r, 'uploadIP', 'userName') },
    { key: 'act', label: '', sortable: false, render: r => h('div', { class: 'row' },
      r.status === 'REQUIRE_AUTH' && can('scan') ? h('button', { class: 'btn sm', onclick: async e => { e.stopPropagation(); await busy(e.currentTarget, () => post(`/api/artifacts/${r.id}/approve`)); toast('Artifact approved', 'ok'); load(); } }, 'Approve') : null,
      can('manage') ? h('button', { class: 'btn sm danger', onclick: async e => {
        e.stopPropagation();
        if (!await confirmDialog(`Delete artifact ${pick(r, 'originalFileName', 'fileName') || r.id} from SSC? Issues found only by this upload are removed and SSC recalculates the version. This cannot be undone.`, { danger: true, okLabel: 'Delete artifact' })) return;
        await busy(e.currentTarget, () => del(`/api/artifacts/${r.id}`)); toast('Artifact deleted', 'ok'); load();
      } }, 'Delete') : null) },
  ], rows, { search: false, defaultSort: 'id', defaultDir: -1, empty: 'No artifacts uploaded yet' }))).catch(e => mount(list, errorBox(e)));
  load();

  let uploadCard = null;
  if (can('scan')) {
    const file = h('input', { type: 'file', accept: '.fpr,.zip,.xml,.json,.scan' });
    const progress = h('span', { class: 'muted small' });
    const aviator = h('input', { type: 'checkbox' });
    const btn = h('button', { class: 'btn primary', onclick: async () => {
      if (!file.files[0]) return toast('Choose a file first', 'error');
      await busy(btn, async () => {
        const up = await upload(file.files[0], p => { progress.textContent = `Uploading… ${Math.round(p * 100)}%`; });
        progress.textContent = 'Uploaded — processing in SSC';
        await launchJob('/api/jobs/upload-artifact', { file: up.path, av: id, avName: state.av?.name, aviator: aviator.checked });
      });
    } }, icon('upload'), 'Upload to SSC');
    uploadCard = card('Upload scan results', h('div', { class: 'stack' },
      h('p', { class: 'muted' }, 'Upload an FPR (from Fortify SAST, WebInspect or Audit Workbench) or another supported artifact into this application version.'),
      h('div', { class: 'row' }, file, h('label', { class: 'check' }, aviator, 'Run Fortify Aviator SAST audit after processing'), btn, progress)));
  }
  mount(content, h('div', { class: 'stack' }, uploadCard, card('Artifacts', list, { flush: true, actions: h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh') })));
}

// ---------------------------------------------------------------------------
// Attributes (SSC application version attributes, edited in place)
// ---------------------------------------------------------------------------
function attributesTab(content, id) {
  const box = h('div', loading('Loading attributes…'));
  const editable = can('manage');
  const load = () => get(`/api/appversions/${id}/attributes`).then(attrs => {
    const inputs = new Map();
    const control = a => {
      if (a.readOnly) return h('input', { disabled: true, value: a.type === 'SENSITIVE_TEXT' ? (a.hasValue ? '•••••• (set)' : '') : a.value || '', placeholder: a.type === 'FILE' ? 'File attribute: managed in SSC' : 'Sensitive value: managed in SSC' });
      const dis = editable ? {} : { disabled: true };
      if (a.type === 'SINGLE') return select(`a${a.id}`, [{ value: '', label: a.required ? '— choose —' : '— none —' }, ...a.options.map(o => ({ value: o.guid, label: o.name }))], a.values[0] || '', dis);
      if (a.type === 'MULTIPLE') {
        const wrap = h('div', { class: 'checks' }, a.options.map(o => h('label', { class: 'check', title: o.description }, h('input', { type: 'checkbox', value: o.guid, checked: a.values.includes(o.guid), ...dis }), o.name)));
        wrap.getValues = () => [...wrap.querySelectorAll('input:checked')].map(x => x.value);
        return wrap;
      }
      if (a.type === 'BOOLEAN') return select(`a${a.id}`, [{ value: '', label: '—' }, { value: 'true', label: 'Yes' }, { value: 'false', label: 'No' }], a.value ?? '', dis);
      if (a.type === 'LONG_TEXT') return h('textarea', { rows: 3, value: a.value || '', ...dis });
      return h('input', { type: a.type === 'INTEGER' ? 'number' : a.type === 'DATE' ? 'date' : 'text', value: a.value ? String(a.value).slice(0, a.type === 'DATE' ? 10 : 2000) : '', ...dis });
    };
    const groups = {};
    for (const a of attrs) (groups[a.category || 'OTHER'] ||= []).push(a);
    const title = s => ({ TECHNICAL: 'Technical', BUSINESS: 'Business', ORGANIZATION: 'Organization', DYNAMIC_SCAN_REQUEST: 'Dynamic scan request' }[s] || s.charAt(0) + s.slice(1).toLowerCase().replace(/_/g, ' '));
    const valueOf = (a, el) => (a.type === 'MULTIPLE' ? el.getValues() : el.value);
    const save = h('button', { class: 'btn primary', onclick: async e => {
      const changed = attrs.filter(a => !a.readOnly && JSON.stringify(a.type === 'SINGLE' || a.type === 'MULTIPLE' ? [].concat(valueOf(a, inputs.get(a.id))).filter(Boolean) : (valueOf(a, inputs.get(a.id)) || ''))
        !== JSON.stringify(a.type === 'SINGLE' || a.type === 'MULTIPLE' ? a.values : (a.value ? String(a.value).slice(0, a.type === 'DATE' ? 10 : 8000) : '')));
      if (!changed.length) return toast('No changes to save', 'info');
      await busy(e.currentTarget, async () => {
        await put(`/api/appversions/${id}/attributes`, { attributes: changed.map(a => { const v = valueOf(a, inputs.get(a.id)); return a.type === 'SINGLE' || a.type === 'MULTIPLE' ? { id: a.id, values: [].concat(v).filter(Boolean) } : { id: a.id, value: v }; }) });
        toast(`Saved ${changed.length} attribute${changed.length === 1 ? '' : 's'}`, 'ok');
        load();
      });
    } }, 'Save attributes');
    mount(box, h('div', { class: 'stack' },
      Object.entries(groups).map(([cat, list]) => card(title(cat), h('div', { class: 'form attr-form' }, list.map(a => {
        const el = control(a); inputs.set(a.id, el);
        return h('div', { class: `field ${a.type === 'MULTIPLE' || a.type === 'LONG_TEXT' ? 'full' : ''}` },
          h('label', a.name, a.required ? h('span', { class: 'req', title: 'Required' }, ' *') : null), el,
          a.description ? h('div', { class: 'hint' }, a.description) : null);
      })))),
      editable ? h('div', { class: 'form-actions sticky-actions' }, h('button', { class: 'btn', onclick: load }, 'Discard changes'), save)
        : h('div', { class: 'alert info' }, 'Your role can view attributes but not change them.')));
  }).catch(e => mount(box, errorBox(e, { retry: load })));
  load();
  mount(content, box);
}

// ---------------------------------------------------------------------------
// Access (which SSC users / LDAP entities can see this version in SSC)
// ---------------------------------------------------------------------------
function accessTab(content, id) {
  const box = h('div', loading('Loading access…'));
  const label = u => u.displayName && u.displayName !== u.entityName ? `${u.entityName} (${u.displayName})` : u.entityName;
  const load = () => get(`/api/appversions/${id}/access`).then(r => {
    const rows = r.assigned.map(u => ({ ...u, kind: u.isLdap ? `LDAP ${u.ldapType || u.type || ''}`.trim() : u.type || 'User' }));
    const table = dataTable([
      { key: 'entityName', label: 'Name', render: u => h('b', u.entityName) },
      { key: 'displayName', label: 'Display name' },
      { key: 'kind', label: 'Type' },
      { key: 'act', label: '', sortable: false, render: u => can('manage') ? h('button', { class: 'btn sm danger', onclick: async e => {
        if (!await confirmDialog(`Remove ${label(u)}'s access to this application version in SSC?`, { danger: true, okLabel: 'Remove access' })) return;
        await busy(e.currentTarget, () => put(`/api/appversions/${id}/access`, { remove: [u.id] })); toast('Access removed', 'ok'); load();
      } }, 'Remove') : null },
    ], rows, { search: rows.length > 10, empty: 'No users or groups are assigned. SSC administrators and users with "universal access" can still see it.' });
    let addRow = null;
    if (can('manage')) {
      if (r.all) {
        const have = new Set(r.assigned.map(u => u.id));
        const avail = r.all.filter(u => !have.has(u.id));
        const sel = select('user', [{ value: '', label: avail.length ? 'Choose a user or group…' : 'Everyone already has access' }, ...avail.map(u => ({ value: String(u.id), label: `${label(u)}${u.isLdap ? ' · LDAP' : ''}` }))], '');
        addRow = h('div', { class: 'row' }, sel, h('button', { class: 'btn primary', onclick: async e => {
          if (!sel.value) return toast('Choose a user or group first', 'error');
          await busy(e.currentTarget, () => put(`/api/appversions/${id}/access`, { add: [sel.value] })); toast('Access granted', 'ok'); load();
        } }, icon('plus'), 'Grant access'));
      } else addRow = h('div', { class: 'alert warn' }, 'The SSC account this app uses cannot list SSC users, so access can only be removed here.');
    }
    mount(box, card('Users and groups with access in SSC', h('div', { class: 'stack' }, addRow, table), { sub: 'Controls who can see this application version when they work in SSC or with their own SSC tokens.' }));
  }).catch(e => mount(box, errorBox(e, { retry: load })));
  load();
  mount(content, box);
}

// ---------------------------------------------------------------------------
// Settings (name, description, active, issue template) and danger zone
// ---------------------------------------------------------------------------
function settingsTab(content, v) {
  const id = String(v.id);
  const editable = can('manage');
  const tmpl = select('issueTemplate', [{ value: '', label: pick(v, 'issueTemplateName') || 'Loading templates…' }], '', editable ? {} : { disabled: true });
  get(`/api/appversions/${id}/issue-templates`).then(list => {
    mount(tmpl, (list || []).map(t => h('option', { value: t.id }, t.name)));
    tmpl.value = v.issueTemplateId || (list.find(t => t.name === v.issueTemplateName) || {}).id || '';
  }).catch(() => {});
  const dis = editable ? {} : { disabled: true };
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const f = formValues(form);
    const body = {};
    if (f.name && f.name !== v.name) body.name = f.name;
    if ((f.description || '') !== (v.description || '')) body.description = f.description || '';
    const active = form.querySelector('[name=active]').checked;
    if (active !== (v.active !== false)) body.active = active;
    if (f.issueTemplate && f.issueTemplate !== v.issueTemplateId) body.issueTemplate = f.issueTemplate;
    if (!Object.keys(body).length) return toast('No changes to save', 'info');
    await busy(form.querySelector('[type=submit]'), async () => {
      await put(`/api/appversions/${id}`, body);
      toast('Application version updated', 'ok');
      window.dispatchEvent(new Event('acc:appversions-changed'));
      if (body.name) setAv({ id, name: `${pick(v, 'project.name', 'application.name', 'applicationName')}:${body.name}` });
      location.reload();
    });
  } },
  field('Application', h('input', { value: pick(v, 'project.name', 'application.name', 'applicationName') || '', disabled: true }), 'Applications are renamed in SSC.'),
  field('Version name', h('input', { name: 'name', value: v.name || '', required: true, maxlength: 255, ...dis })),
  field('Description', h('textarea', { name: 'description', rows: 3, value: v.description || '', ...dis }), null, { full: true }),
  field('Issue template', tmpl, 'Changing the template can change folders and priorities shown for existing issues.'),
  h('div', { class: 'field' }, h('label', 'Status'), h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'active', checked: v.active !== false, ...dis }), 'Active (inactive versions are hidden from most SSC views)')),
  editable ? h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, 'Save settings')) : null);

  let danger = null;
  if (editable) {
    const full = `${pick(v, 'project.name', 'application.name', 'applicationName')}:${v.name}`;
    danger = card('Danger zone', h('div', { class: 'row between' },
      h('div', h('b', 'Delete this application version'), h('div', { class: 'small muted' }, 'Deletes the version, its artifacts, issues and audit history from SSC. This cannot be undone.')),
      h('button', { class: 'btn danger', onclick: () => {
        const inp = h('input', { placeholder: full, autocomplete: 'off' });
        const dlg = modal({ title: 'Delete application version', body: h('div', { class: 'stack' },
          h('div', { class: 'alert warn' }, `This permanently deletes ${full} from SSC, with all its artifacts, issues and audit history. It cannot be undone.`),
          field(`Type ${full} to confirm`, inp, null, { full: true })),
        actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Delete permanently', class: 'danger', onClick: async close => {
          if (inp.value !== full) return toast(`Type ${full} exactly to confirm`, 'error');
          try {
            await post(`/api/appversions/${id}/delete`, { confirm: inp.value });
            toast(`${full} deleted`, 'ok'); close();
            window.dispatchEvent(new Event('acc:appversions-changed'));
            location.hash = '#/applications';
          } catch (e) { toast(e.message, 'error', 8000); }
        } }] });
        return dlg;
      } }, 'Delete version…')), { cls: 'danger-zone' });
  }
  mount(content, h('div', { class: 'stack' }, card('Version settings', form), versionTagsCard(id, editable), danger));
}

/** Audit custom tags used by this version (SSC: version → Custom Tags). */
function versionTagsCard(id, editable) {
  const body = h('div', loading('Loading custom tags…'));
  const load = () => Promise.all([get(`/api/appversions/${id}/custom-tags`), editable ? get('/api/ssc/custom-tags').catch(() => null) : null]).then(([mine, all]) => {
    const have = new Set(mine.map(t => t.name));
    if (!editable || !all) return mount(body, mine.length ? h('div', { class: 'row wrap' }, mine.map(t => h('span', { class: 'badge plain' }, t.name))) : h('div', { class: 'muted small' }, 'No custom tags.'));
    const choices = all.filter(t => !t.hidden || have.has(t.name));
    const checks = h('div', { class: 'role-checks' }, choices.map(t => h('label', { class: 'check', title: t.description || '' },
      h('input', { type: 'checkbox', value: t.name, checked: have.has(t.name), disabled: t.name === 'Analysis' }), t.name, h('span', { class: 'small muted' }, ' · ' + String(t.valueType || '').toLowerCase()))));
    const save = h('button', { class: 'btn primary', onclick: () => busy(save, async () => {
      const now = [...checks.querySelectorAll('input:checked')].map(x => x.value);
      const add = now.filter(n => !have.has(n)), remove = [...have].filter(n => !now.includes(n) && n !== 'Analysis');
      if (!add.length && !remove.length) return toast('No changes to save', 'info');
      try { await put(`/api/appversions/${id}/custom-tags`, { add, remove }); toast('Custom tags updated', 'ok'); load(); } catch (e) { toast(e.message, 'error', 9000); }
    }) }, 'Save custom tags');
    mount(body, h('div', { class: 'stack' }, checks, h('div', { class: 'hint' }, 'Removing a tag hides its values on this version’s issues. Manage tag definitions on ', h('a', { href: '#/sscconfig/tags' }, 'SSC templates & tags'), '.'), h('div', { class: 'form-actions' }, save)));
  }).catch(e => mount(body, errorBox(e, { retry: load })));
  load();
  return card('Audit custom tags', body, { sub: 'Fields auditors can set on this version’s issues.' });
}
