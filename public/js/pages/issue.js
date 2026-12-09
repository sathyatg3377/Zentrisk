// Vulnerability details: everything SSC knows about one issue — description, source and trace, classification, audit, comments, history.
import { h, mount, card, loading, errorBox, fmtDate, pick, icon, toast, busy, prioBadge, select, kv, showJson, tabs, richText, codeView, empty } from '../ui.js';
import { get, post } from '../api.js';
import { can, setAv, state } from '../store.js';

const ANALYSIS = ['', 'Not an Issue', 'Reliability Issue', 'Bad Practice', 'Suspicious', 'Exploitable'];
const NODE_LABEL = {
  TRACE_RUNTIME_SOURCE: 'Source', TRACE_RUNTIME_SINK: 'Sink', TRACE_RUNTIME_PASSTHROUGH: 'Pass-through',
  IN_CALL: 'Call', OUT_CALL: 'Return', ASSIGN: 'Assignment', BRANCH: 'Branch', READ: 'Read', EXTERNAL_ENTRY: 'Entry point', GENERIC: 'Location',
};
let tab = 'overview';

export function render(root, args) {
  const [avId, issueId] = args;
  if (!/^\d+$/.test(avId || '') || !/^\d+$/.test(issueId || '')) { mount(root, errorBox(new Error('Invalid issue link'))); return; }
  mount(root, loading('Loading vulnerability details from SSC…'));
  const load = () => get(`/api/appversions/${avId}/issues/${issueId}`).then(full => view(root, avId, issueId, full, load)).catch(e => mount(root, errorBox(e, { retry: load })));
  load();
}

const text = v => String(v || '').replace(/<[^>]*>/g, '').trim();
const isAviator = s => /aviator/i.test(String(s || ''));

function view(root, avId, issueId, full, reload) {
  const d = pick(full, '_embed.details', 'details') || {};
  const comments = pick(full, '_embed.comments', 'comments') || [];
  const history = pick(full, '_embed.auditHistory', 'auditHistory') || [];
  const traces = Array.isArray(d.traceNodes) ? d.traceNodes : [];
  const file = pick(full, 'fullFileName', 'primaryLocation') || d.fullFileName || '';
  const line = Number(full.lineNumber || d.lineNumber) || 0;
  const avName = [full.projectName, full.projectVersionName].filter(Boolean).join(' : ');
  const analysis = full.primaryTag || d.primaryTag || '';
  // SSC returns assignedUser as {} when unassigned, or an object with userName/displayName/firstName.
  const au = d.assignedUser;
  const assigned = !au ? '' : typeof au === 'string' ? au : pick(au, 'displayName', 'userName', 'username', 'name') || [au.firstName, au.lastName].filter(Boolean).join(' ');
  // Make this the working application version, so "Back to issues" lands on the right list.
  if (!state.av || String(state.av.id) !== String(avId)) setAv({ id: String(avId), name: avName || `Version ${avId}` });

  const stat = (label, value, cls = '') => h('div', { class: `istat ${cls}` }, h('span', label), h('b', String(value || '—')));
  const header = h('div', { class: 'issue-head card' },
    h('div', { class: 'issue-title' },
      h('a', { class: 'btn ghost sm', href: '#/audit' }, icon('back'), 'Back to issues'),
      h('div', { class: 'row', style: { gap: '10px', marginTop: '10px' } }, prioBadge(full.friority), h('h1', full.issueName || 'Issue'),
        full.suppressed ? h('span', { class: 'badge plain low' }, 'Suppressed') : null, full.removed ? h('span', { class: 'badge plain low' }, 'Removed') : null,
        full.hasAviatorRemediation ? h('span', { class: 'badge plain run' }, 'Aviator fix available') : null),
      h('div', { class: 'mono small muted', style: { marginTop: '6px' } }, `${file}${line ? ':' + line : ''}`),
      h('div', { class: 'small muted' }, `${avName} · Issue #${full.id} · Instance ${full.issueInstanceId || '—'}`)),
    h('div', { class: 'istats' },
      stat('Analysis', analysis || 'Unaudited', /exploit/i.test(analysis) ? 'crit' : /not an issue/i.test(analysis) ? 'ok' : analysis ? 'warn' : ''),
      stat('Scan status', full.scanStatus),
      stat('Engine', full.displayEngineType || full.engineType),
      stat('Kingdom', full.kingdom),
      stat('Found', fmtDate(full.foundDate)),
      stat('Assigned to', assigned || 'Unassigned')),
    h('div', { class: 'row', style: { gap: '8px' } },
      d.appSecTrainingUrl ? h('a', { class: 'btn sm', href: d.appSecTrainingUrl, target: '_blank', rel: 'noopener noreferrer' }, icon('ext'), 'Secure coding training') : null,
      full.hasAviatorRemediation && can('remediate') ? h('a', { class: 'btn sm', href: '#/remediation' }, icon('fix'), 'Aviator remediation') : null,
      h('button', { class: 'btn ghost sm', onclick: () => showJson(`Issue ${full.id}`, full) }, icon('code'), 'Raw JSON')));

  const body = h('div');
  const tabBar = h('div');
  const drawTabs = () => mount(tabBar, tabs([
    { id: 'overview', label: 'Overview' },
    { id: 'source', label: `Source & trace${traces.length ? ` (${traces.reduce((n, t) => n + flatten(t).length, 0)})` : ''}` },
    { id: 'comments', label: `Comments (${comments.length})` },
    { id: 'history', label: `Audit history (${history.length})` },
  ], tab, t => { tab = t; drawTabs(); drawBody(); }));
  const drawBody = () => {
    if (tab === 'source') sourceTab(body, avId, file, line, traces, d);
    else if (tab === 'comments') mount(body, commentsView(comments));
    else if (tab === 'history') mount(body, historyView(history));
    else mount(body, overview(d, full, file, line, avId, () => { tab = 'source'; drawTabs(); drawBody(); }));
  };
  drawTabs(); drawBody();

  const side = h('div', { class: 'stack' },
    can('audit') ? card('Audit', auditForm(avId, issueId, analysis, () => { toast('Issue updated in SSC', 'ok'); reload(); }), { sub: 'Changes are written to SSC' }) : null,
    card('Classification', kv([
      ['Category', full.issueName], ['Kingdom', full.kingdom], ['Mapped category', d.mappedCategory], ['Priority', full.friority], ['Engine priority', full.enginePriority],
      ['Severity', num(full.severity)], ['Likelihood', num(full.likelihood)], ['Impact', num(full.impact)], ['Confidence', num(full.confidence)],
      ['Accuracy', num(d.accuracy)], ['Probability', num(d.probability)], ['Analyzer', full.analyzer], ['Engine', full.engineType], ['Engine category', full.engineCategory],
      ['Package', d.packageName], ['Rule ID', full.primaryRuleGuid ? h('code', { class: 'small' }, full.primaryRuleGuid) : null],
      ['Instance ID', full.issueInstanceId ? h('code', { class: 'small' }, full.issueInstanceId) : null], ['Issue state', d.issueState], ['Issue status', full.issueStatus],
      ['Found', fmtDate(full.foundDate)], ['Removed', full.removedDate ? fmtDate(full.removedDate) : null], ['Last scan', full.lastScanId], ['Bug', full.bugURL ? h('a', { href: full.bugURL, target: '_blank', rel: 'noopener noreferrer' }, full.externalBugId || 'Open') : null],
    ])));

  mount(root, h('div', { class: 'stack' }, header, h('div', { class: 'issue-grid' }, h('div', { class: 'stack' }, tabBar, body), side)));
}

const num = v => (v === null || v === undefined || v === '' ? null : Number(v).toFixed(1).replace(/\.0$/, ''));
const flatten = nodes => { const out = []; const walk = list => { for (const n of list || []) { out.push(n); walk(n.childNodes); } }; walk(nodes); return out; };

function overview(d, full, file, line, avId, openSource) {
  const sec = (title, html) => (text(html) ? card(title, richText(html)) : null);
  const snippet = h('div', loading('Loading source…'));
  if (file) {
    get(`/api/appversions/${avId}/source?path=${encodeURIComponent(file)}`)
      .then(src => mount(snippet, codeView(src.content, { line, context: 6, path: src.path }), h('div', { class: 'row', style: { marginTop: '8px' } }, h('button', { class: 'btn sm', onclick: openSource }, icon('flow'), 'Open full source and trace'))))
      .catch(e => mount(snippet, h('div', { class: 'muted small' }, e.message)));
  }
  const parts = [
    sec('Abstract', d.brief),
    file ? card('Vulnerable code', snippet, { sub: `${file}${line ? ' line ' + line : ''}` }) : null,
    sec('Explanation', d.detail),
    sec('Recommendation', d.recommendation),
    sec('Tips', d.tips),
    sec('References', d.references),
  ].filter(Boolean);
  return h('div', { class: 'stack' }, parts.length ? parts : card(null, empty('No description', 'SSC returned no rule description for this issue.')));
}

function sourceTab(body, avId, file, line, traces, d) {
  const cache = new Map();
  const code = h('div', { class: 'card' }, h('div', { class: 'body' }, loading('Loading source…')));
  const show = (path, ln) => {
    for (const el of body.querySelectorAll('.tnode')) el.classList.toggle('on', el.dataset.path === path && Number(el.dataset.line) === ln);
    if (!path) { mount(code, h('div', { class: 'body' }, empty('No file', 'This issue has no source location.'))); return; }
    mount(code, h('div', { class: 'body' }, loading(`Loading ${path}…`)));
    const p = cache.get(path) || get(`/api/appversions/${avId}/source?path=${encodeURIComponent(path)}`);
    cache.set(path, p);
    p.then(src => mount(code, codeView(src.content, { line: ln, path: src.path })))
      .catch(e => { cache.delete(path); mount(code, h('div', { class: 'body' }, errorBox(e))); });
  };
  const traceList = traces.length
    ? traces.map((t, i) => h('div', { class: 'trace' }, traces.length > 1 ? h('div', { class: 'small muted', style: { margin: '4px 0' } }, `Trace ${i + 1}`) : null,
      flatten(t).map((n, j) => h('button', { class: `tnode ${n.primary ? 'primary' : ''}`, dataset: { path: n.fullPath || '', line: String(n.line || 0) }, onclick: () => show(n.fullPath, Number(n.line) || 0) },
        h('span', { class: 'tstep' }, String(j + 1)),
        h('span', { class: 'grow' }, h('b', NODE_LABEL[n.nodeType] || String(n.nodeType || 'Node').replace(/_/g, ' ').toLowerCase()), h('div', { class: 'mono small' }, n.text || `${n.file}:${n.line}`),
          n.toolTip && !/^Rule ID/.test(n.toolTip) ? h('div', { class: 'small muted' }, n.toolTip) : null)))))
    : empty('No trace', 'This issue has a single location.');
  mount(body, h('div', { class: 'source-grid' },
    card('Analysis trace', h('div', { class: 'trace-list' }, traceList), { sub: d.sourceLine ? `Source line ${d.sourceLine}` : 'Click a step to view its code', flush: true }),
    code));
  show(file, line);
}

function commentsView(comments) {
  if (!comments.length) return card(null, empty('No comments', 'Nobody has commented on this issue yet.'));
  return card(null, h('div', { class: 'timeline' }, [...comments].sort((a, b) => String(b.auditTime || b.commentDate || '').localeCompare(String(a.auditTime || a.commentDate || ''))).map(c => {
    const who = c.userName || c.username || 'user';
    const av = isAviator(who) || isAviator(c.comment);
    return h('div', { class: `comment ${av ? 'aviator' : ''}` },
      h('div', { class: 'small muted' }, h('b', who), ` · ${fmtDate(c.auditTime || c.commentDate || c.createdDate)}`, av ? h('span', { class: 'badge plain run', style: { marginLeft: '6px' } }, 'Aviator') : null),
      h('div', { class: 'prose' }, c.comment || ''));
  })));
}

function historyView(history) {
  if (!history.length) return card(null, empty('No audit history', 'No audit changes have been recorded.'));
  return card(null, h('div', { class: 'timeline' }, [...history].sort((a, b) => String(b.auditDateTime || '').localeCompare(String(a.auditDateTime || ''))).map(x =>
    h('div', { class: `hist ${isAviator(x.userName) ? 'aviator' : ''}` },
      h('div', { class: 'small muted' }, h('b', x.userName || x.username || 'system'), ` · ${fmtDate(x.auditDateTime || x.auditTime)}`),
      h('div', h('span', { class: 'muted' }, `${x.attributeName || x.customTagName || 'Change'}: `), x.oldValue ? h('s', { class: 'muted' }, String(x.oldValue)) : null, x.oldValue ? ' → ' : '', h('b', String(x.newValue ?? '—')))))));
}

function auditForm(avId, issueId, current, done) {
  const analysis = select('analysis', ANALYSIS.map(a => ({ value: a, label: a || '— keep —' })), '');
  const suppress = select('suppress', [{ value: '', label: '— keep —' }, { value: 'true', label: 'Suppress' }, { value: 'false', label: 'Unsuppress' }], '');
  const user = h('input', { name: 'assign', placeholder: 'SSC user name' });
  const comment = h('textarea', { name: 'comment', placeholder: 'Add an audit comment…', rows: 3 });
  const btn = h('button', { class: 'btn primary', onclick: () => busy(btn, async () => {
    if (!analysis.value && !user.value && !comment.value && !suppress.value) throw new Error('Choose at least one change to apply');
    const body = { issueIds: [Number(issueId)], customTags: analysis.value ? { Analysis: analysis.value } : {}, assignUser: user.value, comment: comment.value };
    if (suppress.value) body.suppress = suppress.value === 'true';
    await post(`/api/appversions/${avId}/issues/update`, body);
    done();
  }) }, 'Save audit');
  return h('div', { class: 'stack' },
    h('div', { class: 'small muted' }, `Current analysis: ${current || 'Unaudited'}`),
    h('div', { class: 'field' }, h('label', 'Analysis'), analysis),
    h('div', { class: 'field' }, h('label', 'Suppression'), suppress),
    h('div', { class: 'field' }, h('label', 'Assign user'), user),
    h('div', { class: 'field' }, h('label', 'Comment'), comment),
    btn);
}
