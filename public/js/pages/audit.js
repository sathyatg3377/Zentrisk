// Audit workbench: triage issues (single, selected or every issue matching the filters), group like SSC,
// and review the version's audit activity (who changed what, when).
import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, pick, icon, toast, busy, prioBadge, htmlToText, select, kv, PRIO_COLORS, fmtNum, showJson, empty, tabs, modal, badge } from '../ui.js';
import { get, post, qs } from '../api.js';
import { can } from '../store.js';
import { needAv } from '../components.js';

const PRIOS = ['Critical', 'High', 'Medium', 'Low'];
const DEFAULT_ANALYSIS = ['Not an Issue', 'Reliability Issue', 'Bad Practice', 'Suspicious', 'Exploitable'];
const GROUPS = [
  { id: '', label: 'No grouping' },
  { id: 'issueName', label: 'Category' },
  { id: 'folderName', label: 'Folder' },
  { id: 'primaryTag', label: 'Analysis', empty: 'Unaudited' },
  { id: 'kingdom', label: 'Kingdom' },
  { id: 'fullFileName', label: 'File' },
  { id: 'engineType', label: 'Engine' },
  { id: 'scanStatus', label: 'Scan status' },
  { id: 'issueStatus', label: 'Review status' },
];

export function render(root, params) {
  needAv(root, av => page(root, av, params[0] === 'activity' ? 'activity' : 'issues'));
}

function page(root, av, view) {
  const body = h('div');
  const go = v => { history.replaceState(null, '', v === 'activity' ? '#/audit/activity' : '#/audit'); view = v; draw(); };
  const draw = () => {
    mount(body, tabs([{ id: 'issues', label: 'Issues' }, { id: 'activity', label: 'Audit activity' }], view, go), h('div', { class: 'tab-body' }));
    const content = body.querySelector('.tab-body');
    if (view === 'activity') activity(content, av); else workbench(content, av);
  };
  mount(root,
    pageHead('Audit issues', `Triage findings for ${av.name}: analysis, custom tags, owners, comments and suppression — one issue, a selection, or every issue matching your filters.`,
      [h('a', { class: 'btn', href: '#/aviator' }, icon('aviator'), 'Run Aviator audit')]),
    body);
  draw();
}

// ---------------------------------------------------------------------------
// Shared: custom tags and assignable users for this version (cached per page)
// ---------------------------------------------------------------------------
function versionMeta(av) {
  const tags = get(`/api/appversions/${av.id}/custom-tags`).catch(() => [{ name: 'Analysis', type: 'LIST', values: DEFAULT_ANALYSIS.map(value => ({ value })) }]);
  const users = get(`/api/appversions/${av.id}/access`).then(r => {
    const seen = new Map();
    for (const u of [...(r.assigned || []), ...(r.all || [])]) if (!u.isLdap || u.type === 'User') seen.set(u.entityName, u.displayName || u.entityName);
    return [...seen.entries()].map(([name, display]) => ({ name, display }));
  }).catch(() => []);
  return { tags, users };
}

/** Full audit form: every custom tag of the version, assignment, comment, suppression. */
function auditForm(meta, { issue = null } = {}) {
  const tagBox = h('div', { class: 'form' }, loading('Loading custom tags…'));
  const controls = new Map();
  let tagDefs = [];
  meta.tags.then(tags => {
    tagDefs = tags;
    mount(tagBox, tags.map(t => {
      let el;
      if (t.type === 'LIST') {
        const current = t.name === 'Analysis' ? issue?.primaryTag || '' : '';
        el = select(`tag:${t.name}`, [{ value: '\u0000keep', label: issue ? (current ? `${current} (current)` : '— not set —') : '— keep —' }, ...t.values.map(v => ({ value: v.value, label: v.value })), { value: '', label: '— clear value —' }], '\u0000keep');
      } else if (t.type === 'DATE') el = h('input', { type: 'date' });
      else if (t.type === 'DECIMAL') el = h('input', { type: 'number', step: 'any', placeholder: 'leave blank to keep' });
      else el = h('input', { placeholder: 'leave blank to keep', maxlength: 500 });
      controls.set(t.name, el);
      return h('div', { class: 'field' }, h('label', t.name, t.requiresComment ? h('span', { class: 'small muted' }, ' · needs comment') : null), el);
    }));
  });
  const listId = `users-${Math.random().toString(36).slice(2)}`;
  const userList = h('datalist', { id: listId });
  meta.users.then(us => mount(userList, us.map(u => h('option', { value: u.name }, u.display))));
  const assign = h('input', { placeholder: 'SSC user name', list: listId, autocomplete: 'off' });
  const comment = h('textarea', { rows: 3, placeholder: 'Audit comment (required by some tags)…' });
  const suppress = select('suppress', [{ value: '', label: '— keep —' }, { value: 'true', label: 'Suppress' }, { value: 'false', label: 'Unsuppress' }], '');
  const el = h('div', { class: 'stack' }, tagBox,
    h('div', { class: 'form' },
      h('div', { class: 'field' }, h('label', 'Assign to'), assign, userList),
      h('div', { class: 'field' }, h('label', 'Suppression'), suppress),
      h('div', { class: 'field full' }, h('label', 'Comment'), comment)));
  el.values = () => {
    const customTags = {};
    for (const [name, c] of controls) {
      const def = tagDefs.find(t => t.name === name);
      if (def.type === 'LIST') { if (c.value !== '\u0000keep') customTags[name] = c.value; } else if (c.value.trim()) customTags[name] = c.value.trim();
    }
    const body = { customTags, assignUser: assign.value.trim(), comment: comment.value.trim() };
    if (suppress.value) body.suppress = suppress.value === 'true';
    const changed = Object.keys(customTags).length || body.assignUser || body.comment || suppress.value;
    const needComment = Object.keys(customTags).filter(n => tagDefs.find(t => t.name === n)?.requiresComment);
    return { body, changed, needComment };
  };
  return el;
}

async function applyAudit(av, ids, form, scope) {
  const { body, changed, needComment } = form.values();
  if (!changed) throw new Error('Choose at least one change to apply');
  if (needComment.length && !body.comment) throw new Error(`Add a comment: ${needComment.join(', ')} requires one`);
  const r = await post(`/api/appversions/${av.id}/issues/update`, { ...body, issueIds: ids, scope });
  toast(`Updated ${fmtNum(r.updated)} issue${r.updated === 1 ? '' : 's'}`, 'ok');
  return r;
}

// ---------------------------------------------------------------------------
// Issues workbench
// ---------------------------------------------------------------------------
function workbench(root, av) {
  const meta = versionMeta(av);
  const f = { prio: '', fs: '', include: { hidden: false, suppressed: false, removed: false }, audited: 'all', groupBy: '', group: null };
  let issues = [];
  let selected = [];
  const listBody = h('div', loading('Loading issues from SSC…'));
  const detail = h('div', { class: 'card detail' }, empty('No issue selected', 'Select an issue for a quick view, or click its category to open the full vulnerability details.'));
  const chips = h('div', { class: 'chips' });
  const groupBar = h('div', { class: 'group-bar hidden' });
  const bulk = h('div', { class: 'bulkbar hidden' });
  const fsSel = select('fs', [{ value: '', label: 'Default filter set' }], '', { onchange: e => { f.fs = e.target.value; load(); } });
  fsSel.style.width = 'auto';
  get(`/api/appversions/${av.id}/filtersets`).then(list => {
    for (const s of list) fsSel.appendChild(h('option', { value: s.guid || s.title }, s.title + (s.defaultFilterSet ? ' (default)' : '')));
  }).catch(() => {});

  const gval = r => { const g = GROUPS.find(x => x.id === f.groupBy); const v = r[f.groupBy]; return v === null || v === undefined || v === '' ? (g?.empty || '(none)') : String(v); };
  const baseFilter = r => (!f.prio || r.friority === f.prio) && (f.audited === 'all' || (f.audited === 'unaudited' ? !r.primaryTag : !!r.primaryTag));

  const table = dataTable([
    { key: 'friority', label: 'Priority', value: r => PRIOS.indexOf(r.friority) < 0 ? 9 : PRIOS.indexOf(r.friority), render: r => prioBadge(r.friority), width: '96px' },
    { key: 'issueName', label: 'Category', render: r => h('div', h('a', { href: `#/issue/${av.id}/${r.id}`, class: 'issue-link', title: 'Open full vulnerability details', onclick: e => e.stopPropagation() }, r.issueName), h('div', { class: 'sub' }, r.kingdom || '')) },
    { key: 'location', label: 'Location', value: r => `${pick(r, 'primaryLocation', 'fullFileName') || ''}:${r.lineNumber || ''}`, render: r => h('div', { class: 'mono small' }, `${pick(r, 'primaryLocation', 'fullFileName') || '—'}${r.lineNumber ? ':' + r.lineNumber : ''}`) },
    { key: 'primaryTag', label: 'Analysis', render: r => r.primaryTag ? h('span', { class: `badge plain ${/exploit/i.test(r.primaryTag) ? 'crit' : /not an issue/i.test(r.primaryTag) ? 'ok' : 'warn'}` }, r.primaryTag) : h('span', { class: 'muted small' }, 'Unaudited') },
    { key: 'scanStatus', label: 'Status', render: r => h('div', r.scanStatus ? h('span', { class: 'small' }, r.scanStatus) : null,
      r.suppressed ? h('div', h('span', { class: 'badge plain low' }, 'Suppressed')) : null, r.removed ? h('div', h('span', { class: 'badge plain low' }, 'Removed')) : null, r.hidden ? h('div', h('span', { class: 'badge plain low' }, 'Hidden')) : null,
      r.hasComments ? h('span', { class: 'small muted', title: 'Has comments' }, ' 💬') : null) },
    { key: 'engineType', label: 'Engine', render: r => h('span', { class: 'small muted' }, r.engineType || r.analyzer || '') },
  ], [], {
    rowKey: r => r.id, selectable: can('audit'), pageSize: 100, searchPlaceholder: 'Search category, file, analysis…',
    filter: r => baseFilter(r) && (!f.groupBy || f.group === null || gval(r) === f.group),
    onRowClick: r => showDetail(r), onSelect: rows => { selected = rows; renderBulk(); },
    emptyEl: () => empty('No issues', 'No issues match the current filters.'),
  });

  function renderChips() {
    const counts = Object.fromEntries(PRIOS.map(p => [p, issues.filter(i => i.friority === p).length]));
    mount(chips,
      h('button', { class: `chip ${!f.prio ? 'on' : ''}`, onclick: () => { f.prio = ''; refresh(); } }, 'All', h('span', { class: 'n' }, fmtNum(issues.length))),
      PRIOS.map(p => h('button', { class: `chip ${f.prio === p ? 'on' : ''}`, style: { borderLeft: `4px solid ${PRIO_COLORS[p]}` }, onclick: () => { f.prio = f.prio === p ? '' : p; refresh(); } }, p, h('span', { class: 'n' }, fmtNum(counts[p])))));
  }

  function renderGroups() {
    if (!f.groupBy) { groupBar.classList.add('hidden'); return; }
    groupBar.classList.remove('hidden');
    const counts = new Map();
    for (const r of issues.filter(baseFilter)) { const k = gval(r); counts.set(k, (counts.get(k) || 0) + 1); }
    const list = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    const label = GROUPS.find(g => g.id === f.groupBy).label;
    mount(groupBar,
      h('div', { class: 'small muted' }, `${label} · ${list.length} group${list.length === 1 ? '' : 's'} — click one to filter`),
      h('div', { class: 'chips' },
        h('button', { class: `chip ${f.group === null ? 'on' : ''}`, onclick: () => { f.group = null; refresh(); } }, 'All groups'),
        list.slice(0, 80).map(([k, n]) => h('button', { class: `chip ${f.group === k ? 'on' : ''}`, title: k, onclick: () => { f.group = f.group === k ? null : k; refresh(); } },
          f.groupBy === 'fullFileName' ? k.split(/[\\/]/).pop() : k, h('span', { class: 'n' }, fmtNum(n)))),
        list.length > 80 ? h('span', { class: 'small muted' }, `+${list.length - 80} more (use search)`) : null));
  }

  function refresh() { renderChips(); renderGroups(); table.rerender(); renderBulk(); }

  function load() {
    mount(listBody, loading('Loading issues from SSC…'));
    const include = ['visible', ...Object.entries(f.include).filter(([, v]) => v).map(([k]) => k)].join(',');
    get(`/api/appversions/${av.id}/issues` + qs({ fs: f.fs, include, fetch: 20000 })).then(rows => {
      issues = Array.isArray(rows) ? rows : [rows];
      table.update(issues);
      refresh();
      mount(listBody, table);
    }).catch(e => mount(listBody, errorBox(e, { retry: load })));
  }

  function openAuditDialog(ids, title, scope) {
    const form = auditForm(meta);
    modal({ title, wide: true, body: h('div', { class: 'stack' },
      ids.length > 1 ? h('div', { class: `alert ${ids.length > 100 ? 'warn' : 'info'}` }, `These changes are applied to ${fmtNum(ids.length)} issues in SSC${ids.length > 250 ? ` (in ${Math.ceil(ids.length / 250)} batches)` : ''}. Fields left on "keep" are not changed.`) : null,
      form),
    actions: [{ label: 'Cancel', onClick: c => c() }, { label: `Apply to ${fmtNum(ids.length)} issue${ids.length === 1 ? '' : 's'}`, class: 'primary', onClick: async close => {
      try { await applyAudit(av, ids, form, scope); close(); table.clearSelection(); load(); } catch (e) { toast(e.message, 'error', 9000); }
    } }] });
  }

  function renderBulk() {
    const visible = table.visibleRows ? table.visibleRows() : [];
    if (!can('audit') || (!selected.length && !visible.length)) { bulk.classList.add('hidden'); return; }
    bulk.classList.remove('hidden');
    mount(bulk,
      selected.length ? [h('b', `${fmtNum(selected.length)} selected`),
        h('button', { class: 'btn primary sm', onclick: () => openAuditDialog(selected.map(r => r.id), `Audit ${fmtNum(selected.length)} selected issue${selected.length === 1 ? '' : 's'}`, 'selection') }, 'Audit selected…'),
        h('button', { class: 'btn ghost sm', onclick: () => table.clearSelection() }, 'Clear')]
        : h('span', { class: 'small muted' }, 'Tick issues to audit them together, or audit everything that matches the filters.'),
      h('span', { class: 'grow' }),
      h('button', { class: 'btn sm', title: 'Applies to every issue matching the current priority, group, filter set and search — on all pages', onclick: () => {
        const rows = table.visibleRows();
        if (!rows.length) return toast('No issues match the filters', 'error');
        openAuditDialog(rows.map(r => r.id), `Audit all ${fmtNum(rows.length)} matching issues`, 'filter');
      } }, 'Audit all matching…'));
  }

  function exportCsv() {
    const rows = table.visibleRows();
    const cols = [['Id', 'id'], ['Priority', 'friority'], ['Category', 'issueName'], ['Kingdom', 'kingdom'], ['File', 'fullFileName'], ['Line', 'lineNumber'], ['Analysis', 'primaryTag'], ['Folder', 'folderName'], ['Status', 'scanStatus'], ['Review status', 'issueStatus'], ['Engine', 'engineType'], ['Suppressed', 'suppressed'], ['Removed', 'removed'], ['Found', 'foundDate'], ['Instance ID', 'issueInstanceId']];
    const esc = v => { const s = v === null || v === undefined ? '' : String(v); return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : '') + s.replace(/"/g, '""')}"` : s; };
    const csv = [cols.map(c => c[0]).join(','), ...rows.map(r => cols.map(c => esc(r[c[1]])).join(','))].join('\r\n');
    const a = h('a', { href: URL.createObjectURL(new Blob(['﻿' + csv], { type: 'text/csv' })), download: `${av.name.replace(/[^\w.-]+/g, '_')}-issues.csv` });
    document.body.appendChild(a); a.click(); a.remove();
    toast(`Exported ${fmtNum(rows.length)} issues`, 'ok');
  }

  function showDetail(r) {
    mount(detail, loading('Loading issue details…'));
    get(`/api/appversions/${av.id}/issues/${r.id}`).then(full => {
      const d = pick(full, '_embed.details', 'details') || {};
      const comments = pick(full, '_embed.comments', 'comments') || [];
      const hist = pick(full, '_embed.auditHistory', 'auditHistory') || [];
      const sec = (title, ...b) => h('div', { class: 'section' }, h('h4', title), ...b);
      const text = v => (v ? h('div', { class: 'prose' }, htmlToText(v)) : null);
      const form = can('audit') ? auditForm(meta, { issue: full }) : null;
      mount(detail,
        h('div', { class: 'section' },
          h('div', { class: 'row between' }, prioBadge(full.friority || r.friority), h('div', { class: 'row' },
            h('a', { class: 'btn primary sm', href: `#/issue/${av.id}/${r.id}` }, icon('ext'), 'Full details'),
            h('button', { class: 'btn ghost sm', onclick: () => showJson('Issue JSON', full) }, 'Raw JSON'))),
          h('h2', { style: { marginTop: '8px' } }, h('a', { href: `#/issue/${av.id}/${r.id}`, class: 'issue-link' }, full.issueName || r.issueName)),
          h('div', { class: 'mono small muted', style: { marginTop: '4px' } }, `${pick(full, 'fullFileName', 'primaryLocation') || ''}${full.lineNumber ? ':' + full.lineNumber : ''}`)),
        sec('Classification', kv([
          ['Kingdom', full.kingdom], ['Analysis', full.primaryTag || 'Unaudited'], ['Severity', full.severity], ['Likelihood', full.likelihood],
          ['Impact', full.impact], ['Confidence', full.confidence], ['Engine', full.engineType], ['Status', full.scanStatus],
          ['Found', fmtDate(full.foundDate)], ['Instance ID', full.issueInstanceId], ['Assigned to', (u => !u ? null : typeof u === 'string' ? u : pick(u, 'displayName', 'userName', 'username', 'name') || null)(pick(full, '_embed.details.assignedUser', 'details.assignedUser', 'assignedUser'))],
        ])),
        form ? sec('Audit', form, h('div', { class: 'row' }, h('button', { class: 'btn primary sm', onclick: e => busy(e.currentTarget, async () => { await applyAudit(av, [r.id], form, 'single'); load(); showDetail(r); }) }, 'Save audit'))) : null,
        comments.length ? sec(`Comments (${comments.length})`, comments.map(c => h('div', { class: `comment ${/aviator/i.test((c.comment || '') + (c.username || '')) ? 'aviator' : ''}` },
          h('div', { class: 'small muted' }, `${c.username || c.userName || 'user'} · ${fmtDate(c.commentDate || c.createdDate)}`),
          h('div', { class: 'prose' }, c.comment)))) : null,
        hist.length ? sec(`Audit history (${hist.length})`, historyList(hist.slice().sort((a, b) => String(b.auditDateTime).localeCompare(String(a.auditDateTime))).slice(0, 50))) : null,
        d.brief || d.abstract ? sec('Abstract', text(d.brief || d.abstract)) : null,
        d.recommendation || d.recommendations ? sec('Recommendation', text(d.recommendation || d.recommendations)) : null);
    }).catch(e => mount(detail, h('div', { class: 'section' }, errorBox(e))));
  }

  const includeBox = (k, label) => h('label', { class: 'check small' }, h('input', { type: 'checkbox', onchange: e => { f.include[k] = e.target.checked; load(); } }), label);
  const auditedSel = select('audited', [{ value: 'all', label: 'All issues' }, { value: 'unaudited', label: 'Unaudited only' }, { value: 'audited', label: 'Audited only' }], 'all', { onchange: e => { f.audited = e.target.value; refresh(); } });
  auditedSel.style.width = 'auto';
  const groupSel = select('groupBy', GROUPS.map(g => ({ value: g.id, label: g.id ? `Group by ${g.label.toLowerCase()}` : g.label })), '', { onchange: e => { f.groupBy = e.target.value; f.group = null; refresh(); } });
  groupSel.style.width = 'auto';

  mount(root, h('div', { class: 'stack' },
    card(null, h('div', { class: 'stack tight' },
      h('div', { class: 'row between wrap' }, chips, h('div', { class: 'row wrap' }, fsSel, groupSel, auditedSel,
        includeBox('hidden', 'Hidden'), includeBox('suppressed', 'Suppressed'), includeBox('removed', 'Removed'),
        h('button', { class: 'btn sm', onclick: exportCsv, title: 'Export the issues matching the filters' }, icon('download'), 'CSV'),
        h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh'))),
      groupBar)),
    h('div', { class: 'workbench' },
      h('section', { class: 'card' }, bulk, h('div', { class: 'list' }, listBody)),
      detail)));
  load();
}

function historyList(entries) {
  return h('div', { class: 'timeline compact' }, entries.map(x => h('div', { class: 'tl-item' },
    h('div', { class: 'small muted' }, `${fmtDate(x.auditDateTime || x.at)} · ${x.userName || x.user || 'unknown'}`, x.conflict ? h('span', { class: 'badge plain warn', style: { marginLeft: '6px' } }, 'conflict') : null),
    h('div', { class: 'small' }, h('b', x.attributeName || x.attribute || 'change'), ': ', h('span', { class: 'muted' }, x.oldValue ?? '—'), ' → ', h('b', x.newValue ?? '—')))));
}

// ---------------------------------------------------------------------------
// Audit activity: every audit change and comment in the version
// ---------------------------------------------------------------------------
function activity(root, av) {
  let days = 30;
  let userFilter = '';
  const box = h('div', loading('Collecting audit history from SSC…'));
  const daysSel = select('days', [7, 30, 90, 365, 3650].map(d => ({ value: String(d), label: d === 3650 ? 'All time' : `Last ${d} days` })), String(days), { onchange: e => { days = Number(e.target.value); load(); } });
  daysSel.style.width = 'auto';
  const load = () => {
    mount(box, loading('Collecting audit history from SSC…'));
    get(`/api/appversions/${av.id}/audit-activity` + qs({ days })).then(r => { last = r; show(r); }).catch(e => mount(box, errorBox(e, { retry: load })));
  };
  let last = null;
  const show = r => {
    {
      const users = Object.entries(r.users).sort((a, b) => b[1] - a[1]);
      const rows = r.entries.map((e, i) => ({ ...e, key: i }));
      const table = dataTable([
        { key: 'at', label: 'When', render: e => fmtDate(e.at) },
        { key: 'user', label: 'Who', render: e => h('span', e.user || 'unknown', /aviator/i.test(e.user || '') ? h('span', { class: 'badge plain run', style: { marginLeft: '6px' } }, 'Aviator') : null) },
        { key: 'issueName', label: 'Issue', render: e => h('div', h('a', { class: 'issue-link', href: `#/issue/${av.id}/${e.issueId}` }, e.issueName), h('div', { class: 'mono small muted' }, `${e.file || ''}${e.line ? ':' + e.line : ''}`)) },
        { key: 'change', label: 'Change', value: e => (e.kind === 'comment' ? `Comment: ${e.comment}` : `${e.attribute}: ${e.oldValue ?? ''} → ${e.newValue ?? ''}`),
          render: e => e.kind === 'comment' ? h('div', { class: 'small' }, badge('Comment'), ' ', h('span', { class: 'prose' }, e.comment.length > 240 ? e.comment.slice(0, 240) + '…' : e.comment))
            : h('div', { class: 'small' }, h('b', e.attribute), ': ', h('span', { class: 'muted' }, e.oldValue ?? '—'), ' → ', h('b', e.newValue ?? '—'), e.conflict ? h('span', { class: 'badge plain warn', style: { marginLeft: '6px' } }, 'conflict') : null) },
      ], rows, { rowKey: e => e.key, defaultSort: 'at', defaultDir: -1, pageSize: 100, searchPlaceholder: 'Search user, issue, change…',
        filter: e => !userFilter || (e.user || 'unknown') === userFilter, empty: 'No audit activity in this period' });
      mount(box, h('div', { class: 'stack' },
        h('div', { class: 'grid cols-3' },
          h('div', { class: 'card kpi' }, h('div', { class: 'label' }, 'Audit changes & comments'), h('div', { class: 'value' }, fmtNum(r.total))),
          h('div', { class: 'card kpi' }, h('div', { class: 'label' }, 'Issues touched'), h('div', { class: 'value' }, fmtNum(r.issuesTouched))),
          h('div', { class: 'card kpi' }, h('div', { class: 'label' }, 'Auditors'), h('div', { class: 'value' }, fmtNum(users.length)))),
        users.length ? card('By auditor', h('div', { class: 'chips' },
          h('button', { class: `chip ${!userFilter ? 'on' : ''}`, onclick: () => { userFilter = ''; show(last); } }, 'Everyone'),
          users.map(([u, n]) => h('button', { class: `chip ${userFilter === u ? 'on' : ''}`, onclick: () => { userFilter = userFilter === u ? '' : u; show(last); } }, u, h('span', { class: 'n' }, fmtNum(n)))))) : null,
        card('Audit trail', table, { flush: true, sub: r.total > r.entries.length ? `Showing the newest ${fmtNum(r.entries.length)} of ${fmtNum(r.total)} entries.` : null })));
    }
  };
  load();
  mount(root, h('div', { class: 'stack' },
    card(null, h('div', { class: 'row between wrap' }, h('div', { class: 'small muted' }, 'Every analysis change, custom tag update, suppression and comment recorded by SSC for this version — by people, Aviator and imports.'),
      h('div', { class: 'row' }, daysSel, h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh')))),
    box));
}
