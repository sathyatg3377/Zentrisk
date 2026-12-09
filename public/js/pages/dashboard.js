// Enterprise security posture dashboard: portfolio risk across every SSC application version, drill-down to findings.
import { h, mount, card, pageHead, loading, errorBox, statusBadge, fmtDate, fmtNum, dataTable, pick, stackedBar, PRIO_COLORS, icon, prioBadge, empty } from '../ui.js';
import { get } from '../api.js';
import { state, can, setAv } from '../store.js';
import { recentJobs } from '../components.js';

export const isExpired = s => s.expired === true || String(s.expired).toLowerCase() === 'yes' || String(s.expired).toLowerCase() === 'true';

export function countsToPriority(rows) {
  const out = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  let matched = false;
  for (const r of rows || []) {
    const name = String(pick(r, 'cleanName', 'name', 'id', 'folderName') || '');
    const key = Object.keys(out).find(k => k.toLowerCase() === name.toLowerCase());
    if (key) { out[key] += Number(pick(r, 'visibleCount', 'totalCount', 'count') || 0); matched = true; }
  }
  return matched ? out : null;
}

const PRIOS = ['Critical', 'High', 'Medium', 'Low'];
const GRADE_CLS = { A: 'ok', B: 'ok', C: 'med', D: 'high', F: 'crit' };
const GRADE_COLOR = { A: '#1a7f37', B: '#4c9a2a', C: '#c99400', D: '#d35400', F: '#c0262d' };
const NS = 'http://www.w3.org/2000/svg';

function kpi(label, value, hint, accent, href) {
  const el = h(href ? 'a' : 'div', { class: `card kpi ${accent || ''}`, href }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), hint ? h('div', { class: 'hint' }, hint) : null);
  return el;
}

function async(el, promise, renderFn) {
  mount(el, loading());
  promise.then(d => mount(el, renderFn(d))).catch(e => mount(el, errorBox(e)));
  return el;
}

/** Donut chart (SVG) with the total in the middle. */
function donut(segments, { size = 168, thickness = 22, center, sub } = {}) {
  const total = segments.reduce((a, s) => a + s.value, 0);
  const r = (size - thickness) / 2, c = 2 * Math.PI * r;
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`); svg.setAttribute('width', size); svg.setAttribute('height', size);
  svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', segments.map(s => `${s.label} ${s.value}`).join(', '));
  const ring = (color, len, off, title) => {
    const el = document.createElementNS(NS, 'circle');
    el.setAttribute('cx', size / 2); el.setAttribute('cy', size / 2); el.setAttribute('r', r); el.setAttribute('fill', 'none');
    el.setAttribute('stroke-width', thickness); el.style.stroke = color;
    if (len !== undefined) { el.setAttribute('stroke-dasharray', `${len} ${c - len}`); el.setAttribute('stroke-dashoffset', String(-off)); }
    el.setAttribute('transform', `rotate(-90 ${size / 2} ${size / 2})`);
    if (title) { const t = document.createElementNS(NS, 'title'); t.textContent = title; el.appendChild(t); }
    svg.appendChild(el);
  };
  ring('var(--surface-3)');
  let off = 0;
  if (total) for (const s of segments) { if (!s.value) continue; const len = (s.value / total) * c; ring(s.color, Math.max(0, len - 1.5), off, `${s.label}: ${s.value}`); off += len; }
  const txt = (y, value, cls) => { const t = document.createElementNS(NS, 'text'); t.setAttribute('x', size / 2); t.setAttribute('y', y); t.setAttribute('text-anchor', 'middle'); t.setAttribute('class', cls); t.textContent = value; svg.appendChild(t); };
  txt(size / 2 + 4, center ?? fmtNum(total), 'donut-value');
  if (sub) txt(size / 2 + 22, sub, 'donut-sub');
  return svg;
}

function gradeBars(grades, total) {
  return h('div', { class: 'grade-bars' }, ['A', 'B', 'C', 'D', 'F'].map(g => h('div', { class: 'grade-row' },
    h('span', { class: `grade-pill ${GRADE_CLS[g]}` }, g),
    h('div', { class: 'gbar' }, h('span', { style: { width: `${total ? (grades[g] / total) * 100 : 0}%`, background: GRADE_COLOR[g] } })),
    h('b', fmtNum(grades[g] || 0)))));
}

const prioMini = p => h('div', { class: 'prio-mini' }, PRIOS.map(k => h('span', { class: `pm ${k.toLowerCase()}`, title: k }, String(p[k] ?? 0))));

export function render(root, args = []) {
  const refresh = args[0] === 'refresh';
  const kpis = h('div', { class: 'grid kpis-6' }, ['Applications', 'Application versions', 'Open issues', 'Critical', 'High', 'Versions at risk'].map(l => kpi(l, '…')));
  const prioBody = h('div', loading('Collecting portfolio risk from SSC…'));
  const gradeBody = h('div', loading());
  const riskBody = h('div', loading());
  const focusBody = h('div');
  const owaspBody = h('div');
  const focusTitle = h('span', 'Critical and high findings');
  const owaspTitle = h('span', 'OWASP Top 10 2021');
  const stamp = h('span', { class: 'small muted' });

  const openAv = (row, page = 'audit') => { setAv({ id: row.id, name: `${row.application}:${row.version}` }); location.hash = `#/${page}`; };

  // ---- Focus version: the selected application version, else the riskiest one
  const loadFocus = av => {
    if (!av) { mount(focusBody, empty('No application version', 'Select an application version at the top.')); mount(owaspBody, ''); return; }
    mount(focusTitle, 'Critical and high findings — ', h('b', av.name));
    mount(owaspTitle, 'OWASP Top 10 2021 — ', h('b', av.name));
    async(focusBody, get(`/api/appversions/${av.id}/issues`), rows => {
      const list = (Array.isArray(rows) ? rows : [rows]).filter(r => r && /^(critical|high)$/i.test(r.friority || ''))
        .sort((a, b) => PRIOS.indexOf(a.friority) - PRIOS.indexOf(b.friority) || String(a.issueName).localeCompare(String(b.issueName)));
      if (!list.length) return empty('No critical or high findings', 'Nothing to fix urgently in this version.');
      return dataTable([
        { key: 'friority', label: 'Priority', value: r => PRIOS.indexOf(r.friority), render: r => prioBadge(r.friority), width: '92px' },
        { key: 'issueName', label: 'Vulnerability', render: r => h('div', h('a', { class: 'issue-link', href: `#/issue/${av.id}/${r.id}` }, r.issueName), h('div', { class: 'sub mono' }, `${pick(r, 'fullFileName', 'primaryLocation') || ''}${r.lineNumber ? ':' + r.lineNumber : ''}`)) },
        { key: 'primaryTag', label: 'Analysis', render: r => r.primaryTag ? h('span', { class: `badge plain ${/exploit/i.test(r.primaryTag) ? 'crit' : /not an issue/i.test(r.primaryTag) ? 'ok' : 'warn'}` }, r.primaryTag) : h('span', { class: 'muted small' }, 'Unaudited') },
        { key: 'engineType', label: 'Engine', render: r => h('span', { class: 'small muted' }, r.engineType || '') },
      ], list, { pageSize: 8, searchPlaceholder: 'Filter findings…', onRowClick: r => { location.hash = `#/issue/${av.id}/${r.id}`; } });
    });
    async(owaspBody, get(`/api/appversions/${av.id}/counts?by=${encodeURIComponent('OWASP Top 10 2021')}`), rows => {
      const items = (Array.isArray(rows) ? rows : []).map(r => ({ name: String(pick(r, 'cleanName', 'name', 'id') || ''), n: Number(pick(r, 'visibleCount', 'totalCount', 'count') || 0) }))
        .filter(x => x.n && !/^\[?none\]?$/i.test(x.name)).sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }));
      if (!items.length) return empty('No OWASP mapping', 'No findings map to the OWASP Top 10 2021.');
      const max = Math.max(...items.map(x => x.n));
      return h('div', { class: 'hbars' }, items.map(x => h('div', { class: 'hbar' },
        h('span', { class: 'hl', title: x.name }, x.name), h('div', { class: 'gbar' }, h('span', { style: { width: `${(x.n / max) * 100}%` } })), h('b', fmtNum(x.n)))));
    });
  };

  // ---- Portfolio
  const loadPortfolio = force => get('/api/portfolio/summary' + (force ? '?refresh=1' : '')).then(p => {
    const atRisk = p.rows.filter(r => r.grade === 'D' || r.grade === 'F').length;
    mount(kpis,
      kpi('Applications', fmtNum(p.applications), 'in Fortify SSC', '', '#/applications'),
      kpi('Application versions', fmtNum(p.versions), `${p.rows.filter(r => r.total).length} with open issues`, '', '#/applications'),
      kpi('Open issues', fmtNum(p.total), 'all priorities', ''),
      kpi('Critical', fmtNum(p.totals.Critical), `${p.rows.filter(r => r.priorities.Critical).length} versions affected`, 'k-crit'),
      kpi('High', fmtNum(p.totals.High), `${p.rows.filter(r => r.priorities.High).length} versions affected`, 'k-high'),
      kpi('Versions at risk', fmtNum(atRisk), 'grade D or F', atRisk ? 'k-crit' : 'k-ok'));
    stamp.textContent = `Portfolio data from ${fmtDate(p.cachedAt)}`;
    mount(prioBody, h('div', { class: 'donut-wrap' },
      donut(PRIOS.map(k => ({ label: k, value: p.totals[k], color: PRIO_COLORS[k] })), { sub: 'open issues' }),
      h('div', { class: 'donut-legend' }, PRIOS.map(k => h('div', h('i', { style: { background: PRIO_COLORS[k] } }), h('span', k), h('b', fmtNum(p.totals[k])),
        h('span', { class: 'muted small' }, p.total ? `${Math.round((p.totals[k] / p.total) * 100)}%` : '0%'))))));
    mount(gradeBody, h('div', { class: 'stack' }, gradeBars(p.grades, p.versions),
      h('div', { class: 'small muted' }, 'Grade: F = any Critical, D = High issues, C = Medium, B = Low only, A = no open issues.')));
    mount(riskBody, p.rows.length ? dataTable([
      { key: 'grade', label: 'Grade', value: r => 'FDCBA?'.indexOf(r.grade), render: r => h('span', { class: `grade-pill ${GRADE_CLS[r.grade] || ''}` }, r.grade), width: '64px' },
      { key: 'application', label: 'Application version', value: r => `${r.application}:${r.version}`, render: r => h('div', h('b', r.application), h('div', { class: 'sub' }, r.version)) },
      { key: 'prio', label: 'Critical / High / Medium / Low', value: r => r.priorities.Critical * 1e6 + r.priorities.High * 1e3 + r.priorities.Medium, render: r => r.error ? h('span', { class: 'small muted', title: r.error }, 'Unavailable') : prioMini(r.priorities) },
      { key: 'total', label: 'Open', num: true },
      { key: 'act', label: '', sortable: false, render: r => h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
        h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); openAv(r, 'audit'); } }, icon('audit'), 'Issues'),
        can('report') ? h('button', { class: 'btn sm ghost', title: 'Generate an assessment report', onclick: e => { e.stopPropagation(); setAv({ id: r.id, name: `${r.application}:${r.version}` }); location.hash = '#/reports/generate'; } }, icon('report')) : null) },
    ], p.rows, { pageSize: 8, searchPlaceholder: 'Search applications…', onRowClick: r => { setAv({ id: r.id, name: `${r.application}:${r.version}` }); loadFocus({ id: r.id, name: `${r.application}:${r.version}` }); focusBody.scrollIntoView({ behavior: 'smooth', block: 'start' }); } })
      : empty('No application versions', 'Create application versions in SSC, then scan them.'));
    if (!state.av) { const top = p.rows.find(r => !r.error && r.total); if (top) loadFocus({ id: top.id, name: `${top.application}:${top.version}` }); else loadFocus(null); }
  }).catch(e => {
    mount(kpis, errorBox(e, { title: 'Portfolio data unavailable', retry: () => loadPortfolio(true) }));
    mount(prioBody, ''); mount(gradeBody, ''); mount(riskBody, errorBox(e));
    if (!state.av) loadFocus(null);
  });
  loadPortfolio(refresh);
  if (state.av) loadFocus(state.av);

  // ---- Platform health
  const healthBody = h('div');
  async(healthBody, Promise.allSettled([get('/api/fortify/sessions'), get('/api/system/tools'), get('/api/sast/readiness')]), ([sr, tr, rr]) => {
    const rd = rr.status === 'fulfilled' ? rr.value : null;
    const s = sr.status === 'fulfilled' ? sr.value : null, t = tr.status === 'fulfilled' ? tr.value : null;
    const ssc = s && s.ssc.find(x => x.name === s.sscSession), av = s && s.aviator.find(x => x.name === s.avSession);
    const wi = (t && t.webinspect) || {};
    const ver = list => (list.find(x => x.isDefault) || list[0] || {}).version;
    const row = (name, ok, detail, href) => h('a', { class: 'health-row', href }, h('i', { class: ok === null ? 'unk' : ok ? 'ok' : 'off' }), h('div', { class: 'grow' }, h('b', name), h('div', { class: 'small muted' }, detail || '')), h('span', { class: 'muted' }, '›'));
    return h('div', { class: 'health' },
      row('Fortify SSC', ssc ? !isExpired(ssc) : false, ssc ? (isExpired(ssc) ? 'Session expired' : pick(ssc, 'url', 'urlDescriptor') || 'Connected') : 'Not connected', '#/connections'),
      row('Fortify Aviator', av ? !isExpired(av) : false, av ? (isExpired(av) ? 'Session expired — sign in again' : 'Connected') : 'Not connected', '#/connections'),
      row('DAST API (WebInspect)', !!wi.ok, wi.ok ? `${wi.url} · ${wi.ms} ms` : wi.error || 'Not configured', can('admin') ? '#/admin/integrations' : '#/dast'),
      row('ScanCentral SAST', rd ? rd.ready : null, !rd ? 'Unknown' : rd.ready ? `${rd.sensors.active} active sensor(s) · ${rd.controllerUrl}` : !rd.clientAuthToken ? 'Client auth token missing — sign in again' : rd.sensors && !rd.sensors.active ? 'No active sensors' : 'Not ready', '#/sast'),
      row('fcli', t ? !!t.fcli.available : null, t ? (t.fcli.available ? String(t.fcli.version || '') : 'Not found') : 'Unknown', can('admin') ? '#/admin/integrations' : '#/connections'));
  });

  mount(root,
    pageHead(state.organization ? `${state.organization} — security posture` : 'Security posture', 'Portfolio risk across every application version in Fortify SSC. Click a version to focus on it, or a finding to open its full details.',
      [stamp,
        h('button', { class: 'btn', onclick: () => { mount(prioBody, loading('Refreshing portfolio from SSC…')); loadPortfolio(true); } }, icon('refresh'), 'Refresh'),
        can('report') ? h('a', { class: 'btn', href: '#/reports/generate' }, icon('report'), 'Reports') : null,
        can('scan') ? h('a', { class: 'btn primary', href: '#/sast' }, icon('play'), 'New scan') : null]),
    h('div', { class: 'stack' },
      kpis,
      h('div', { class: 'grid cols-3' },
        card('Open issues by priority', prioBody, { sub: 'All application versions' }),
        card('Risk grade distribution', gradeBody, { sub: 'Application versions by grade' }),
        card('Platform health', healthBody, { flush: true })),
      card('Application versions by risk', riskBody, { flush: true, sub: 'Riskiest first — click a row to focus the findings below' }),
      h('div', { class: 'grid cols-3' },
        card(focusTitle, focusBody, { flush: true, cls: 'span-2', actions: h('a', { class: 'btn sm', href: '#/audit' }, icon('audit'), 'Audit workbench') }),
        card(owaspTitle, owaspBody)),
      recentJobs(() => true, { limit: 6 })));
  return null;
}
