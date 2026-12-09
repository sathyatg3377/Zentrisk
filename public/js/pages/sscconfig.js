// SSC configuration: issue templates, custom tags and application attributes — SSC Administration → Templates, in this app.
import { h, mount, card, pageHead, loading, errorBox, dataTable, pick, icon, toast, busy, tabs, field, select, formValues, modal, badge, fmtNum } from '../ui.js';
import { get, post, put, upload } from '../api.js';

export function render(root, params) {
  let tab = params[0] || 'templates';
  const body = h('div');
  const draw = () => {
    mount(body,
      tabs([{ id: 'templates', label: 'Issue templates' }, { id: 'tags', label: 'Custom tags' }, { id: 'attributes', label: 'Application attributes' }], tab, t => { tab = t; history.replaceState(null, '', '#/sscconfig/' + t); draw(); }),
      h('div', { class: 'tab-body' }));
    const content = body.querySelector('.tab-body');
    if (tab === 'tags') return tagsTab(content);
    if (tab === 'attributes') return attributesTab(content);
    return templatesTab(content);
  };
  mount(root, pageHead('SSC templates & tags', 'Issue templates, audit custom tags and application attributes in Fortify SSC — managed here instead of SSC Administration.'), body);
  draw();
}

/** Typed confirmation for destructive actions. */
function typedConfirm({ title, message, expect, okLabel, run }) {
  const inp = h('input', { placeholder: expect, autocomplete: 'off' });
  modal({ title, body: h('div', { class: 'stack' }, h('div', { class: 'alert warn' }, message), field(`Type ${expect} to confirm`, inp, null, { full: true })),
    actions: [{ label: 'Cancel', onClick: c => c() }, { label: okLabel, class: 'danger', onClick: async close => {
      if (inp.value !== expect) return toast(`Type ${expect} exactly to confirm`, 'error');
      try { await run(); close(); } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
}

const flagBadges = t => [t.requiresComment && badge('needs comment', 'warn'), t.restriction && badge('restricted'), t.extensible && badge('extensible', 'run'), t.hidden && badge('hidden')].filter(Boolean);

// ---------------------------------------------------------------------------
// Issue templates
// ---------------------------------------------------------------------------
function templatesTab(content) {
  const list = h('div', loading('Loading issue templates…'));
  let allTags = [];
  const load = () => Promise.all([get('/api/ssc/issue-templates'), get('/api/ssc/custom-tags').catch(() => [])]).then(([rows, tags]) => {
    allTags = tags || [];
    mount(list, dataTable([
      { key: 'name', label: 'Template', render: t => h('div', h('b', t.name), ' ', t.defaultTemplate ? badge('Default', 'ok') : null, t.inUse ? badge('In use', 'run') : null, t.obsolete ? badge('Obsolete') : null, h('div', { class: 'mono small muted' }, t.id)) },
      { key: 'description', label: 'Description', render: t => h('div', { class: 'small clamp-3', title: t.description || '' }, t.description || '') },
      { key: 'tags', label: 'Custom tags', value: t => t.tagNames.join(', '), render: t => h('div', { class: 'row wrap' }, t.tagNames.map(n => badge(n))) },
      { key: 'act', label: '', sortable: false, render: t => h('div', { class: 'row' },
        h('a', { class: 'btn sm', href: `/api/ssc/issue-templates/${encodeURIComponent(t.id)}/download`, download: `${t.id}.xml` }, icon('download'), 'XML'),
        h('button', { class: 'btn sm', onclick: () => editTemplate(t) }, 'Edit'),
        h('button', { class: 'btn sm danger', disabled: !!t.inUse, title: t.inUse ? 'Used by application versions — change their template first' : '', onclick: () => typedConfirm({
          title: 'Delete issue template', expect: t.id, okLabel: 'Delete template',
          message: `Deletes the issue template "${t.name}" from SSC. New versions can no longer use it. This cannot be undone.`,
          run: async () => { await post(`/api/ssc/issue-templates/${encodeURIComponent(t.id)}/delete`, { confirm: t.id }); toast('Template deleted', 'ok'); load(); },
        }) }, 'Delete')) },
    ], rows, { rowKey: t => t.id, defaultSort: 'name', search: rows.length > 8 }));
  }).catch(e => mount(list, errorBox(e, { retry: load })));

  function editTemplate(t) {
    const checks = h('div', { class: 'role-checks' }, allTags.map(x => h('label', { class: 'check', title: x.description || '' },
      h('input', { type: 'checkbox', value: x.name, checked: t.tagNames.includes(x.name) }), x.name, x.hidden ? h('span', { class: 'small muted' }, ' (hidden)') : null)));
    const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
      field('Name', h('input', { name: 'name', value: t.name, required: true, maxlength: 200 }), null, { full: true }),
      field('Description', h('textarea', { name: 'description', rows: 4, value: t.description || '' }), null, { full: true }),
      h('div', { class: 'field full' }, h('label', 'Custom tags in this template'), checks, h('div', { class: 'hint' }, 'New application versions created with this template get these audit tags.')),
      t.defaultTemplate ? null : h('div', { class: 'field full' }, h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'setDefault' }), 'Make this the default issue template')));
    modal({ title: `Edit issue template`, wide: true, body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Save', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      const f = formValues(form);
      const now = [...checks.querySelectorAll('input:checked')].map(x => x.value);
      const b = {};
      if (f.name !== t.name) b.name = f.name;
      if ((f.description || '') !== (t.description || '')) b.description = f.description || '';
      if (form.querySelector('[name=setDefault]')?.checked) b.setDefault = true;
      const addTags = now.filter(n => !t.tagNames.includes(n)), removeTags = t.tagNames.filter(n => !now.includes(n));
      if (addTags.length) b.addTags = addTags;
      if (removeTags.length) b.removeTags = removeTags;
      if (!Object.keys(b).length) return toast('No changes to save', 'info');
      try { await put(`/api/ssc/issue-templates/${encodeURIComponent(t.id)}`, b); toast('Template updated', 'ok'); close(); load(); } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
  }

  function uploadTemplate() {
    const file = h('input', { type: 'file', accept: '.xml', required: true });
    const prog = h('span', { class: 'small muted' });
    const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
      h('div', { class: 'field full' }, h('label', 'Template file (ProjectTemplate.xml)'), file, h('div', { class: 'hint' }, 'Export a template from Audit Workbench or download one here and edit it.')),
      field('Name', h('input', { name: 'name', required: true, maxlength: 200 }), null, { full: true }),
      field('Description', h('textarea', { name: 'description', rows: 3 }), null, { full: true }),
      h('div', { class: 'field full' }, h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'setDefault' }), 'Make this the default issue template')), prog);
    modal({ title: 'Upload issue template', body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: 'Upload', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      try {
        const up = await upload(file.files[0], p => { prog.textContent = `Uploading… ${Math.round(p * 100)}%`; });
        prog.textContent = 'Processing in SSC…';
        const f = formValues(form);
        await post('/api/ssc/issue-templates', { upload: up.rel, name: f.name, description: f.description, setDefault: !!form.querySelector('[name=setDefault]').checked });
        toast('Issue template uploaded', 'ok'); close(); load();
      } catch (e) { prog.textContent = ''; toast(e.message, 'error', 9000); }
    } }] });
  }

  load();
  mount(content, card('Issue templates', list, { flush: true, sub: 'An issue template defines folders, filter sets and audit custom tags for the application versions that use it.', actions: [
    h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh'),
    h('button', { class: 'btn sm primary', onclick: uploadTemplate }, icon('upload'), 'Upload template')] }));
}

// ---------------------------------------------------------------------------
// Custom tags
// ---------------------------------------------------------------------------
function tagsTab(content) {
  const list = h('div', loading('Loading custom tags…'));
  const vals = t => (t.valueList || []).filter(v => !v.hidden).map(v => v.lookupValue);
  const load = () => get('/api/ssc/custom-tags').then(rows => mount(list, dataTable([
    { key: 'name', label: 'Tag', render: t => h('div', h('b', t.name), ' ', t.inUse ? badge('In use', 'run') : null, h('div', { class: 'small muted clamp-2' }, t.description || '')) },
    { key: 'valueType', label: 'Type' },
    { key: 'values', label: 'Values', value: t => vals(t).join(', '), render: t => t.valueType === 'LIST' ? h('div', { class: 'row wrap' }, vals(t).slice(0, 10).map(v => badge(v)), vals(t).length > 10 ? h('span', { class: 'small muted' }, `+${vals(t).length - 10}`) : null) : h('span', { class: 'muted small' }, 'free value') },
    { key: 'flags', label: 'Options', sortable: false, render: t => h('div', { class: 'row wrap' }, flagBadges(t)) },
    { key: 'act', label: '', sortable: false, render: t => h('div', { class: 'row' },
      h('button', { class: 'btn sm', onclick: () => tagDialog(t) }, 'Edit'),
      h('button', { class: 'btn sm danger', disabled: t.deletable === false, title: t.deletable === false ? 'SSC does not allow deleting this tag (built-in or in use)' : '', onclick: () => typedConfirm({
        title: 'Delete custom tag', expect: t.name, okLabel: 'Delete tag',
        message: `Deletes the custom tag "${t.name}" from SSC, including its values on every issue that has it. This cannot be undone.`,
        run: async () => { await post(`/api/ssc/custom-tags/${encodeURIComponent(t.guid)}/delete`, { confirm: t.guid }); toast('Custom tag deleted', 'ok'); load(); },
      }) }, 'Delete')) },
  ], rows, { rowKey: t => t.guid, defaultSort: 'name', search: rows.length > 8 }))).catch(e => mount(list, errorBox(e, { retry: load })));

  function tagDialog(t) {
    const creating = !t;
    const type = creating ? select('type', ['LIST', 'TEXT', 'DATE', 'DECIMAL'].map(v => ({ value: v, label: v === 'LIST' ? 'List of values' : v.charAt(0) + v.slice(1).toLowerCase() })), 'LIST') : null;
    const current = creating ? [] : vals(t);
    const keep = h('div', { class: 'role-checks' }, current.map(v => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: v, checked: true }), v)));
    const addVals = h('textarea', { rows: 4, placeholder: 'One value per line' });
    const valuesBox = h('div', { class: 'field full' }, h('label', creating ? 'Values' : 'Values (untick to remove)'), creating ? null : keep, addVals,
      h('div', { class: 'hint' }, creating ? 'One value per line. Commas are not allowed.' : 'Add new values, one per line.'));
    const flag = (name, label, on) => h('label', { class: 'check' }, h('input', { type: 'checkbox', name, checked: !!on }), label);
    const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
      field('Name', h('input', { name: 'name', required: true, value: t ? t.name : '', maxlength: 200 })),
      creating ? h('div', { class: 'field' }, h('label', 'Type'), type) : field('Type', h('input', { value: t.valueType, disabled: true })),
      field('Description', h('textarea', { name: 'description', rows: 2, value: (t && t.description) || '' }), null, { full: true }),
      valuesBox,
      h('div', { class: 'field full' }, h('label', 'Options'), h('div', { class: 'row wrap' },
        flag('requiresComment', 'Requires a comment when set', t && t.requiresComment),
        flag('restricted', 'Restricted (only users with permission can set it)', t && t.restriction),
        flag('extensible', 'Extensible (auditors can add values)', t && t.extensible),
        flag('hidden', 'Hidden', t && t.hidden))));
    const syncType = () => { valuesBox.style.display = (creating ? type.value : t.valueType) === 'LIST' ? '' : 'none'; };
    if (type) type.addEventListener('change', syncType);
    syncType();
    modal({ title: creating ? 'New custom tag' : `Edit custom tag ${t.name}`, wide: true, body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: creating ? 'Create tag' : 'Save', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      const f = formValues(form);
      const lines = addVals.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      if (lines.some(v => v.includes(','))) return toast('Values cannot contain commas', 'error');
      const flags = Object.fromEntries(['requiresComment', 'restricted', 'extensible', 'hidden'].map(k => [k, !!form.querySelector(`[name=${k}]`).checked]));
      try {
        if (creating) {
          await post('/api/ssc/custom-tags', { name: f.name, type: type.value, description: f.description, values: lines, ...flags });
          toast(`Custom tag ${f.name} created`, 'ok');
        } else {
          const b = {};
          if (f.name !== t.name) b.name = f.name;
          if ((f.description || '') !== (t.description || '')) b.description = f.description || '';
          const kept = [...keep.querySelectorAll('input:checked')].map(x => x.value);
          const removeValues = current.filter(v => !kept.includes(v));
          const addValues = lines.filter(v => !current.includes(v));
          if (removeValues.length) b.removeValues = removeValues;
          if (addValues.length) b.addValues = addValues;
          const was = { requiresComment: !!t.requiresComment, restricted: !!t.restriction, extensible: !!t.extensible, hidden: !!t.hidden };
          for (const k of Object.keys(flags)) if (flags[k] !== was[k]) b[k] = flags[k];
          if (!Object.keys(b).length) return toast('No changes to save', 'info');
          await put(`/api/ssc/custom-tags/${encodeURIComponent(t.guid)}`, b);
          toast('Custom tag updated', 'ok');
        }
        close(); load();
      } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
  }

  load();
  mount(content, card('Custom tags', list, { flush: true, sub: 'Audit fields auditors set on issues (Analysis is the built-in one). Add tags to issue templates or to individual application versions.', actions: [
    h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh'),
    h('button', { class: 'btn sm primary', onclick: () => tagDialog(null) }, icon('plus'), 'New custom tag')] }));
}

// ---------------------------------------------------------------------------
// Application attributes (attribute definitions)
// ---------------------------------------------------------------------------
const CATS = [['TECHNICAL', 'Technical'], ['BUSINESS', 'Business'], ['ORGANIZATION', 'Organization'], ['DYNAMIC_SCAN_REQUEST', 'Dynamic scan request']];
const TYPES = [['SINGLE', 'Single choice'], ['MULTIPLE', 'Multiple choice'], ['TEXT', 'Text'], ['LONG_TEXT', 'Long text'], ['INTEGER', 'Whole number'], ['BOOLEAN', 'Yes / No'], ['DATE', 'Date']];
const TYPE_LABELS = [...TYPES, ['SENSITIVE_TEXT', 'Sensitive text'], ['FILE', 'File']];
const label = (pairs, v) => (pairs.find(p => p[0] === v) || [v, v])[1];

function optionsEditor(options = []) {
  const rows = h('div', { class: 'opt-rows' });
  const addRow = o => rows.appendChild(h('div', { class: 'opt-row', dataset: { guid: o.guid || '' } },
    h('input', { class: 'opt-name', value: o.name || '', placeholder: 'Option name', maxlength: 200 }),
    h('input', { class: 'opt-desc', value: o.description || '', placeholder: 'Description (optional)', maxlength: 1000 }),
    h('label', { class: 'check small' }, h('input', { type: 'checkbox', class: 'opt-hidden', checked: !!o.hidden }), 'hidden'),
    h('button', { type: 'button', class: 'btn sm ghost', title: 'Remove (existing options are hidden, not deleted)', onclick: e => e.currentTarget.parentElement.remove() }, icon('x'))));
  options.forEach(addRow);
  const el = h('div', { class: 'stack tight' }, rows, h('button', { type: 'button', class: 'btn sm', onclick: () => addRow({}) }, icon('plus'), 'Add option'));
  el.values = () => [...rows.children].map(r => ({ guid: r.dataset.guid || undefined, name: r.querySelector('.opt-name').value.trim(), description: r.querySelector('.opt-desc').value.trim(), hidden: r.querySelector('.opt-hidden').checked })).filter(o => o.name);
  return el;
}

function attributesTab(content) {
  const list = h('div', loading('Loading attribute definitions…'));
  const load = () => get('/api/ssc/attribute-definitions').then(rows => {
    rows = (rows || []).filter(d => d.appEntityType !== 'PROJECT');
    mount(list, dataTable([
      { key: 'name', label: 'Attribute', render: d => h('div', h('b', d.name), d.required ? h('span', { class: 'req' }, ' *') : null, ' ', d.hidden ? badge('hidden') : null, h('div', { class: 'small muted clamp-2' }, d.description || '')) },
      { key: 'category', label: 'Category', value: d => label(CATS, d.category) },
      { key: 'type', label: 'Type', value: d => label(TYPE_LABELS, d.type) },
      { key: 'required', label: 'Required', value: d => (d.required ? 'Yes' : 'No') },
      { key: 'options', label: 'Options', value: d => (d.options || []).filter(o => !o.hidden).length, render: d => d.type === 'SINGLE' || d.type === 'MULTIPLE' ? h('span', { class: 'small', title: (d.options || []).filter(o => !o.hidden).map(o => o.name).join('\n') }, `${fmtNum((d.options || []).filter(o => !o.hidden).length)} options`) : h('span', { class: 'muted small' }, '—') },
      { key: 'act', label: '', sortable: false, render: d => h('div', { class: 'row' },
        h('button', { class: 'btn sm', onclick: () => attrDialog(d) }, 'Edit'),
        h('button', { class: 'btn sm danger', onclick: () => typedConfirm({
          title: 'Delete attribute', expect: String(d.id), okLabel: 'Delete attribute',
          message: `Deletes the attribute "${d.name}" and its value on every application version. SSC refuses if it is still required or in use. This cannot be undone.`,
          run: async () => { await post(`/api/ssc/attribute-definitions/${d.id}/delete`, { confirm: String(d.id) }); toast('Attribute deleted', 'ok'); load(); },
        }) }, 'Delete')) },
    ], rows, { rowKey: d => d.id, defaultSort: 'category', search: true, searchPlaceholder: 'Search attributes…' }));
  }).catch(e => mount(list, errorBox(e, { retry: load })));

  function attrDialog(d) {
    const creating = !d;
    const typeSel = creating ? select('type', TYPES.map(([value, l]) => ({ value, label: l })), 'SINGLE') : null;
    const catSel = creating ? select('category', CATS.map(([value, l]) => ({ value, label: l })), 'ORGANIZATION') : null;
    const opts = optionsEditor(d ? (d.options || []) : [{}]);
    const optBox = h('div', { class: 'field full' }, h('label', 'Options'), opts, creating ? null : h('div', { class: 'hint' }, 'Removing an existing option hides it, so versions that use it keep their value.'));
    const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
      field('Name', h('input', { name: 'name', required: true, value: d ? d.name : '', maxlength: 200 })),
      creating ? h('div', { class: 'field' }, h('label', 'Category'), catSel) : field('Category', h('input', { value: label(CATS, d.category), disabled: true })),
      creating ? h('div', { class: 'field' }, h('label', 'Type'), typeSel) : field('Type', h('input', { value: label(TYPE_LABELS, d.type), disabled: true }), 'The type cannot change after creation.'),
      h('div', { class: 'field' }, h('label', 'Flags'), h('div', { class: 'row wrap' },
        h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'required', checked: !!(d && d.required) }), 'Required'),
        creating ? null : h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'hidden', checked: !!(d && d.hidden) }), 'Hidden'))),
      field('Description', h('textarea', { name: 'description', rows: 2, value: (d && d.description) || '' }), null, { full: true }),
      optBox);
    const sync = () => { const t = creating ? typeSel.value : d.type; optBox.style.display = t === 'SINGLE' || t === 'MULTIPLE' ? '' : 'none'; };
    if (typeSel) typeSel.addEventListener('change', sync);
    sync();
    modal({ title: creating ? 'New application attribute' : `Edit attribute ${d.name}`, wide: true, body: form, actions: [{ label: 'Cancel', onClick: c => c() }, { label: creating ? 'Create attribute' : 'Save', class: 'primary', onClick: async close => {
      if (!form.reportValidity()) return;
      const f = formValues(form);
      const isList = (creating ? typeSel.value : d.type) === 'SINGLE' || (creating ? typeSel.value : d.type) === 'MULTIPLE';
      const options = isList ? opts.values() : undefined;
      if (isList && !options.some(o => !o.hidden)) return toast('Add at least one visible option', 'error');
      try {
        if (creating) {
          await post('/api/ssc/attribute-definitions', { name: f.name, description: f.description, category: catSel.value, type: typeSel.value, required: !!form.querySelector('[name=required]').checked, options });
          toast(`Attribute ${f.name} created`, 'ok');
        } else {
          await put(`/api/ssc/attribute-definitions/${d.id}`, { name: f.name, description: f.description || '', required: !!form.querySelector('[name=required]').checked, hidden: !!form.querySelector('[name=hidden]').checked, options });
          toast('Attribute updated', 'ok');
        }
        close(); load();
      } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
  }

  load();
  mount(content, card('Application attributes', list, { flush: true, sub: 'Attributes describe each application version (business risk, data classification, team…). Values are set on Applications → version → Attributes.', actions: [
    h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh'),
    h('button', { class: 'btn sm primary', onclick: () => attrDialog(null) }, icon('plus'), 'New attribute')] }));
}
