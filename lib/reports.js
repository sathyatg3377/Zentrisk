'use strict';
/**
 * Enterprise report generation from live SSC data (via fcli).
 *  - Security Assessment report for one application version
 *  - Portfolio (executive) risk report across application versions
 * Output: self-contained, print-ready HTML (Save as PDF from the browser), CSV and JSON.
 * The HTML contains no scripts and is served with a locked-down CSP.
 */
const fs = require('fs');
const { opt } = require('./fcli');

const PRIOS = ['Critical', 'High', 'Medium', 'Low'];
const PRIO_COLOR = { Critical: '#b3261e', High: '#e8710a', Medium: '#f2b600', Low: '#4a7ab8' };
const arr = x => (Array.isArray(x) ? x : x ? [x] : []);
const first = x => (Array.isArray(x) ? x[0] : x) || {};
const num = v => Number(v) || 0;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pick = (o, ...keys) => { for (const k of keys) { const v = k.split('.').reduce((a, p) => (a == null ? a : a[p]), o); if (v !== undefined && v !== null && v !== '') return v; } return undefined; };
const fmtDate = d => { if (!d) return ''; const t = new Date(d); return isNaN(t) ? String(d) : t.toISOString().slice(0, 10); };

function groupCounts(rows) {
  return arr(rows).map(r => ({
    name: String(pick(r, 'cleanName', 'name', 'id') || 'Unknown').replace(/^\[NONE\]$/i, 'Not mapped'),
    count: num(pick(r, 'visibleCount', 'totalCount', 'count')),
    audited: num(pick(r, 'visibleAuditedCount', 'auditedCount')),
  })).filter(g => g.count > 0).sort((a, b) => b.count - a.count);
}

function priorities(rows) {
  const out = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const g of groupCounts(rows)) {
    const k = PRIOS.find(p => p.toLowerCase() === g.name.toLowerCase());
    if (k) out[k] += g.count;
  }
  return out;
}

/** Letter grade, in line with common AppSec program scoring. */
function grade(p) {
  if (p.Critical > 5) return 'F';
  if (p.Critical > 0) return 'D';
  if (p.High > 5) return 'C';
  if (p.High > 0) return 'B';
  return 'A';
}
const riskLevel = p => (p.Critical ? 'Critical' : p.High ? 'High' : p.Medium ? 'Medium' : p.Low ? 'Low' : 'None');
const GRADE_COLOR = { A: '#1e8e3e', B: '#5f9b2f', C: '#f2b600', D: '#e8710a', F: '#b3261e' };

// ---------------------------------------------------------------- data collection
async function tryRun(runJson, args, log, what) {
  try { return await runJson(args); } catch (e) { if (log) log(`${what} not available: ${e.message}`, 'info'); return null; }
}

async function collectAppVersion({ runJson, S, log }, av, { standard, maxFindings = 500, filterset } = {}) {
  const fs_ = filterset ? [opt('--filterset', filterset)] : [];
  const info = first(await runJson(['ssc', 'appversion', 'get', av, S]));
  const avId = String(info.id || av);
  const avArg = opt('--av', avId);
  const [prio, analysis, categories, std, engines, artifacts, issues] = await Promise.all([
    runJson(['ssc', 'issue', 'count', avArg, ...fs_, S]),
    tryRun(runJson, ['ssc', 'issue', 'count', avArg, opt('--by', 'Analysis'), ...fs_, S], log, 'Audit analysis breakdown'),
    tryRun(runJson, ['ssc', 'issue', 'count', avArg, opt('--by', 'Category'), ...fs_, S], log, 'Category breakdown'),
    standard ? tryRun(runJson, ['ssc', 'issue', 'count', avArg, opt('--by', standard), ...fs_, S], log, `${standard} breakdown`) : null,
    tryRun(runJson, ['ssc', 'issue', 'count', avArg, opt('--by', 'Analysis Type'), ...fs_, S], log, 'Analysis type breakdown'),
    tryRun(runJson, ['ssc', 'artifact', 'list', avArg, S], log, 'Artifact history'),
    maxFindings > 0 ? tryRun(runJson, ['ssc', 'issue', 'list', avArg, ...fs_, opt('--fetch', String(maxFindings)), S], log, 'Findings') : null,
  ]);
  const p = priorities(prio);
  return {
    generatedAt: new Date().toISOString(),
    appversion: { id: avId, application: pick(info, 'project.name', 'application.name', 'applicationName') || '', version: info.name || '', description: info.description || '', created: info.creationDate, owner: pick(info, 'owner', 'createdBy') },
    priorities: p,
    total: PRIOS.reduce((a, k) => a + p[k], 0),
    grade: grade(p),
    risk: riskLevel(p),
    analysis: groupCounts(analysis),
    categories: groupCounts(categories).slice(0, 15),
    standard: standard ? { name: standard, groups: groupCounts(std) } : null,
    engines: groupCounts(engines),
    artifacts: arr(artifacts).slice(0, 20).map(a => ({
      id: a.id, name: pick(a, 'originalFileName', 'fileName', 'name'), uploaded: pick(a, 'uploadDate', 'lastScanDate'),
      status: pick(a, 'status', 'artifactStatus'), engines: arr(a._embed?.scans || a.scans).map(s => s.type).filter(Boolean).join(', ') || pick(a, 'scanTypes') || '',
    })),
    findings: arr(issues).map(i => ({
      id: i.id, priority: i.friority || i.priority || '', category: i.issueName || '', kingdom: i.kingdom || '',
      location: [pick(i, 'fullFileName', 'primaryLocation'), i.lineNumber].filter(Boolean).join(':'),
      analysis: pick(i, 'primaryTag', 'analysis') || 'Not audited', engine: i.engineType || i.analyzer || '', found: fmtDate(i.foundDate), foundAt: i.foundDate || null,
      status: i.scanStatus || '', instanceId: i.issueInstanceId || '',
    })).sort((a, b) => PRIOS.indexOf(a.priority) - PRIOS.indexOf(b.priority)),
  };
}

async function collectPortfolio({ runJson, S, log }, { appFilter, maxVersions = 100, concurrency = 4 } = {}) {
  let versions = arr(await runJson(['ssc', 'appversion', 'list', S]));
  if (appFilter) { const f = appFilter.toLowerCase(); versions = versions.filter(v => `${pick(v, 'project.name', 'application.name') || ''}:${v.name}`.toLowerCase().includes(f)); }
  versions = versions.slice(0, maxVersions);
  if (log) log(`Collecting issue counts for ${versions.length} application version(s)`, 'info');
  const rows = [];
  let i = 0;
  const worker = async () => {
    while (i < versions.length) {
      const v = versions[i++];
      const name = `${pick(v, 'project.name', 'application.name') || ''}:${v.name}`;
      try {
        const p = priorities(await runJson(['ssc', 'issue', 'count', opt('--av', String(v.id)), S]));
        rows.push({ id: String(v.id), application: pick(v, 'project.name', 'application.name') || '', version: v.name, priorities: p, total: PRIOS.reduce((a, k) => a + p[k], 0), grade: grade(p), risk: riskLevel(p), created: v.creationDate });
      } catch (e) {
        rows.push({ id: String(v.id), application: pick(v, 'project.name', 'application.name') || '', version: v.name, error: e.message, priorities: { Critical: 0, High: 0, Medium: 0, Low: 0 }, total: 0, grade: '?', risk: 'Unknown' });
        if (log) log(`Could not read counts for ${name}: ${e.message}`, 'err');
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, versions.length) }, worker));
  const order = { F: 0, D: 1, C: 2, B: 3, A: 4, '?': 5 };
  rows.sort((a, b) => order[a.grade] - order[b.grade] || b.priorities.Critical - a.priorities.Critical || b.priorities.High - a.priorities.High || b.total - a.total);
  const totals = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const r of rows) for (const k of PRIOS) totals[k] += r.priorities[k];
  const grades = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  for (const r of rows) if (grades[r.grade] !== undefined) grades[r.grade]++;
  return {
    generatedAt: new Date().toISOString(), rows, totals, grades,
    applications: new Set(rows.map(r => r.application)).size, versions: rows.length,
    total: PRIOS.reduce((a, k) => a + totals[k], 0),
  };
}

// ---------------------------------------------------------------- rendering helpers
const CSS = `
*{box-sizing:border-box}body{font:13px/1.5 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;color:#1d2433;margin:0;background:#eef1f6}
.page{max-width:1040px;margin:24px auto;background:#fff;box-shadow:0 2px 12px rgba(16,24,40,.08);border-radius:6px;overflow:hidden}
.cover{background:linear-gradient(135deg,#0b1f44 0%,#123a7a 60%,#1b5fc1 100%);color:#fff;padding:48px 48px 36px}
.cover .brand{font-size:12px;letter-spacing:.14em;text-transform:uppercase;opacity:.8}
.cover h1{font-size:30px;margin:18px 0 6px;font-weight:600}.cover .sub{font-size:16px;opacity:.9}
.cover .meta{display:flex;gap:32px;margin-top:28px;font-size:12px;flex-wrap:wrap}.cover .meta b{display:block;font-size:11px;opacity:.7;text-transform:uppercase;letter-spacing:.08em;font-weight:600}
.class{display:inline-block;border:1px solid rgba(255,255,255,.6);padding:2px 10px;border-radius:3px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;margin-top:18px}
section{padding:28px 48px;border-top:1px solid #e4e8ef}h2{font-size:18px;margin:0 0 4px;color:#0b1f44}h2+p.lead{margin:0 0 16px;color:#5b6475}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:12px 0}.kpi{border:1px solid #e4e8ef;border-radius:6px;padding:12px 14px}
.kpi .l{font-size:11px;color:#5b6475;text-transform:uppercase;letter-spacing:.06em}.kpi .v{font-size:26px;font-weight:600;margin-top:2px}
.grade{display:inline-flex;align-items:center;justify-content:center;width:64px;height:64px;border-radius:50%;color:#fff;font-size:32px;font-weight:700}
.row{display:flex;gap:28px;align-items:center;flex-wrap:wrap}.muted{color:#5b6475}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:12px}th{background:#f4f6fa;text-align:left;font-weight:600;color:#38425a;padding:8px 10px;border-bottom:2px solid #dfe4ec}
td{padding:7px 10px;border-bottom:1px solid #edf0f5;vertical-align:top}tr:nth-child(even) td{background:#fafbfd}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;color:#fff}
.bar{height:10px;border-radius:5px;background:#edf0f5;overflow:hidden;display:flex}.bar span{display:block;height:100%}
.legend{display:flex;gap:16px;font-size:12px;margin-top:8px;flex-wrap:wrap}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:28px}.note{background:#f4f7fc;border-left:3px solid #1b5fc1;padding:10px 14px;border-radius:0 4px 4px 0;color:#38425a}
footer{padding:16px 48px;font-size:11px;color:#7a8396;display:flex;justify-content:space-between;border-top:1px solid #e4e8ef}
.print-hint{max-width:1040px;margin:12px auto 0;font-size:12px;color:#5b6475;text-align:right}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;border-radius:0}.print-hint{display:none}section{break-inside:avoid-page}table{break-inside:auto}tr{break-inside:avoid}
.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}.pill,.bar span,.grade,.legend i{-webkit-print-color-adjust:exact;print-color-adjust:exact}@page{margin:14mm}}
`;

const pill = (txt, color) => `<span class="pill" style="background:${color}">${esc(txt)}</span>`;
const prioPill = p => pill(p || '—', PRIO_COLOR[p] || '#7a8396');

function donut(parts, size = 150) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  const r = size / 2 - 14, c = 2 * Math.PI * r;
  let off = 0;
  const segs = total ? parts.filter(p => p.value).map(p => {
    const len = (p.value / total) * c;
    const s = `<circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="${p.color}" stroke-width="22" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}" transform="rotate(-90 ${size / 2} ${size / 2})"/>`;
    off += len; return s;
  }).join('') : `<circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="#e4e8ef" stroke-width="22"/>`;
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img">${segs}<text x="50%" y="48%" text-anchor="middle" font-size="22" font-weight="700" fill="#1d2433">${total}</text><text x="50%" y="62%" text-anchor="middle" font-size="10" fill="#5b6475">ISSUES</text></svg>`;
}

function hbars(groups, color = '#1b5fc1', max = 10) {
  const top = groups.slice(0, max);
  const m = Math.max(1, ...top.map(g => g.count));
  return `<table><thead><tr><th>Name</th><th style="width:45%"></th><th class="n">Issues</th></tr></thead><tbody>${top.map(g =>
    `<tr><td>${esc(g.name)}</td><td><div class="bar"><span style="width:${(g.count / m) * 100}%;background:${color}"></span></div></td><td class="n">${g.count}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No data</td></tr>'}</tbody></table>`;
}

function shell({ title, subtitle, brand, classification, meta, body }) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>${CSS}</style></head><body>
<div class="print-hint">To create a PDF, use your browser's Print → Save as PDF.</div>
<div class="page"><div class="cover"><div class="brand">${esc(brand)}</div><h1>${esc(title)}</h1><div class="sub">${esc(subtitle)}</div>
<div class="meta">${meta.map(([k, v]) => `<div><b>${esc(k)}</b>${esc(v)}</div>`).join('')}</div>${classification ? `<div class="class">${esc(classification)}</div>` : ''}</div>
${body}
<footer><span>${esc(brand)} · ${esc(classification || '')}</span><span>Generated ${esc(new Date().toUTCString())}</span></footer></div></body></html>`;
}

// ---------------------------------------------------------------- Security assessment report
// Remediation SLA (days) used for ageing and the fix-first list.
const SLA_DAYS = { Critical: 30, High: 90, Medium: 180, Low: 365 };
function ageing(findings, now = Date.now()) {
  const buckets = ['0–30 days', '31–90 days', '91–180 days', 'Over 180 days'];
  const rows = ['Critical', 'High'].map(pr => {
    const list = findings.filter(f => f.priority === pr && f.foundAt);
    const ages = list.map(f => (now - new Date(f.foundAt).getTime()) / 86400000);
    const b = [0, 0, 0, 0];
    for (const a of ages) b[a <= 30 ? 0 : a <= 90 ? 1 : a <= 180 ? 2 : 3]++;
    return { priority: pr, buckets: b, overdue: ages.filter(a => a > SLA_DAYS[pr]).length, oldest: ages.length ? Math.floor(Math.max(...ages)) : 0, total: list.length };
  });
  return { buckets, rows };
}
function fixFirst(findings, n = 10) {
  const rank = f => (f.priority === 'Critical' ? 0 : f.priority === 'High' ? 1 : 9) * 10 + (/exploit/i.test(f.analysis) ? 0 : /suspicious/i.test(f.analysis) ? 1 : /not an issue/i.test(f.analysis) ? 8 : 2);
  return findings.filter(f => /critical|high/i.test(f.priority) && !/not an issue/i.test(f.analysis))
    .sort((a, b) => rank(a) - rank(b) || String(a.foundAt || '').localeCompare(String(b.foundAt || ''))).slice(0, n);
}
const isDast = e => /webinspect|dast|dynamic/i.test(e);

function assessmentHtml(d, { org, appName, classification, user }) {
  const p = d.priorities;
  const avName = `${d.appversion.application}:${d.appversion.version}`;
  const unaudited = /^(not ?(set|audited)|\[?<?none>?\]?)$/i;
  const audited = d.analysis.some(g => g.audited) ? d.analysis.reduce((a, g) => a + (unaudited.test(g.name) ? 0 : g.audited || g.count), 0)
    : d.analysis.filter(g => !unaudited.test(g.name)).reduce((a, g) => a + g.count, 0);
  const auditPct = d.total ? Math.round((audited / d.total) * 100) : 0;
  const parts = PRIOS.map(k => ({ label: k, value: p[k], color: PRIO_COLOR[k] }));
  const summary = d.total === 0
    ? 'No open issues were found in the current filter set. Continue scanning on every release to maintain this posture.'
    : `${avName} currently has <b>${d.total}</b> open issue(s): <b>${p.Critical}</b> critical, <b>${p.High}</b> high, <b>${p.Medium}</b> medium and <b>${p.Low}</b> low. `
      + (p.Critical || p.High ? 'Critical and high priority issues should be remediated before release, or formally risk-accepted.' : 'No critical or high priority issues remain open.')
      + ` ${auditPct}% of issues have been reviewed by an auditor.`;

  const body = `
<section><h2>Executive summary</h2><p class="lead">Overall security posture of the application version.</p>
<div class="row"><div class="grade" style="background:${GRADE_COLOR[d.grade]}">${d.grade}</div>
<div style="flex:1;min-width:280px"><div style="font-size:15px;font-weight:600">Risk level: ${esc(d.risk)}</div><p>${summary}</p></div>${donut(parts)}</div>
<div class="kpis">${PRIOS.map(k => `<div class="kpi" style="border-top:3px solid ${PRIO_COLOR[k]}"><div class="l">${k}</div><div class="v">${p[k]}</div></div>`).join('')}<div class="kpi" style="border-top:3px solid #1b5fc1"><div class="l">Audited</div><div class="v">${auditPct}%</div></div></div>
<div class="legend">${parts.map(x => `<span><i style="background:${x.color}"></i>${x.label}</span>`).join('')}</div>
<div class="note" style="margin-top:14px">Grading: A — no critical/high · B — 1-5 high · C — more than 5 high · D — 1-5 critical · F — more than 5 critical.</div></section>
<section><div class="two"><div><h2>Top vulnerability categories</h2><p class="lead">Most frequent issue types.</p>${hbars(d.categories, '#123a7a')}</div>
<div><h2>Audit status</h2><p class="lead">Analysis assigned by auditors and Fortify Aviator.</p>${hbars(d.analysis, '#1e8e3e')}
${d.engines.length ? `<h2 style="margin-top:20px">Analysis type</h2><p class="lead">Findings by testing technique (SAST, DAST, SCA…).</p>${hbars(d.engines, '#6b4fbb')}` : ''}</div></div></section>
${d.standard ? `<section><h2>Compliance: ${esc(d.standard.name)}</h2><p class="lead">Open issues mapped to the ${esc(d.standard.name)} standard.</p>${hbars(d.standard.groups, '#b3261e', 25)}</section>` : ''}
${(() => {
    const ff = fixFirst(d.findings);
    const ag = ageing(d.findings);
    const sast = d.findings.filter(f => !isDast(f.engine)).length, dast = d.findings.filter(f => isDast(f.engine)).length;
    const overdue = ag.rows.reduce((a, r) => a + r.overdue, 0);
    return `<section><h2>Fix first</h2><p class="lead">The ${ff.length} most urgent findings: critical before high, confirmed-exploitable before unaudited, oldest first.</p>
<table><thead><tr><th>#</th><th>Priority</th><th>Category</th><th>Location</th><th>Analysis</th><th class="n">Age (days)</th></tr></thead><tbody>${ff.map((f, i) =>
      `<tr><td>${i + 1}</td><td>${prioPill(f.priority)}</td><td>${esc(f.category)}</td><td style="word-break:break-all">${esc(f.location)}</td><td>${esc(f.analysis)}</td><td class="n">${f.foundAt ? Math.floor((Date.now() - new Date(f.foundAt).getTime()) / 86400000) : '—'}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No open critical or high findings</td></tr>'}</tbody></table></section>
<section><div class="two"><div><h2>Remediation SLA</h2><p class="lead">Age of open critical and high findings. Target: critical within ${SLA_DAYS.Critical} days, high within ${SLA_DAYS.High} days.</p>
<table><thead><tr><th>Priority</th>${ag.buckets.map(b => `<th class="n">${b}</th>`).join('')}<th class="n">Overdue</th></tr></thead><tbody>${ag.rows.map(r =>
      `<tr><td>${prioPill(r.priority)}</td>${r.buckets.map(n => `<td class="n">${n}</td>`).join('')}<td class="n" style="font-weight:700;color:${r.overdue ? '#b3261e' : '#1e8e3e'}">${r.overdue}</td></tr>`).join('')}</tbody></table>
<div class="note" style="margin-top:12px">${overdue ? `<b>${overdue}</b> finding(s) are past their remediation target.` : 'All open critical and high findings are within their remediation target.'}</div></div>
<div><h2>Testing coverage</h2><p class="lead">Findings by testing technique in this report.</p>
<table><tbody><tr><td>Static analysis (SAST — ScanCentral SAST)</td><td class="n"><b>${sast}</b></td></tr><tr><td>Dynamic analysis (DAST — WebInspect / ScanCentral DAST)</td><td class="n"><b>${dast}</b></td></tr>
<tr><td>Scans uploaded to SSC (latest 20)</td><td class="n"><b>${d.artifacts.length}</b></td></tr><tr><td>Last scan</td><td class="n">${esc(d.artifacts[0] ? fmtDate(d.artifacts[0].uploaded) : '—')}</td></tr></tbody></table>
${!dast ? '<div class="note" style="margin-top:12px">No dynamic (DAST) results are present. Run a DAST scan of the deployed application to cover runtime and configuration issues.</div>' : ''}${!sast ? '<div class="note" style="margin-top:12px">No static (SAST) results are present. Scan the source code with ScanCentral SAST.</div>' : ''}</div></div></section>`;
  })()}
<section><h2>Scan history</h2><p class="lead">Most recent results uploaded to Fortify SSC.</p>
<table><thead><tr><th>Uploaded</th><th>File</th><th>Engines</th><th>Status</th></tr></thead><tbody>${d.artifacts.map(a => `<tr><td>${esc(fmtDate(a.uploaded))}</td><td>${esc(a.name)}</td><td>${esc(a.engines)}</td><td>${esc(a.status)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No artifacts</td></tr>'}</tbody></table></section>
<section><h2>Findings</h2><p class="lead">${d.findings.length} finding(s), ordered by priority${d.findings.length >= 500 ? ' (truncated; see the CSV export for the list)' : ''}.</p>
<table><thead><tr><th>Priority</th><th>Category</th><th>Location</th><th>Analysis</th><th>Engine</th><th>Found</th></tr></thead><tbody>${d.findings.map(f =>
    `<tr><td>${prioPill(f.priority)}</td><td>${esc(f.category)}</td><td style="word-break:break-all">${esc(f.location)}</td><td>${esc(f.analysis)}</td><td>${esc(f.engine)}</td><td>${esc(f.found)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No findings</td></tr>'}</tbody></table></section>
<section><h2>Methodology</h2><p class="muted">Results come from OpenText Fortify Software Security Center (SSC). Static analysis is performed with OpenText SAST on ScanCentral SAST sensors (source code uploaded or pulled from GitHub / GitLab and packaged with the ScanCentral Client); dynamic analysis is performed with OpenText DAST (WebInspect) or ScanCentral DAST through their REST APIs. Auditing may include OpenText Fortify Aviator AI predictions. Counts reflect the visible issues of the application version's default filter set at the time of generation.</p></section>`;

  return shell({
    title: 'Application Security Assessment', subtitle: avName, brand: org || appName, classification,
    meta: [['Application', d.appversion.application], ['Version', d.appversion.version], ['Report date', fmtDate(d.generatedAt)], ['Prepared by', user || ''], ['Grade', d.grade]],
    body,
  });
}

// ---------------------------------------------------------------- Portfolio report
function portfolioHtml(d, { org, appName, classification, user, filter }) {
  const parts = PRIOS.map(k => ({ label: k, value: d.totals[k], color: PRIO_COLOR[k] }));
  const atRisk = d.rows.filter(r => ['D', 'F'].includes(r.grade)).length;
  const body = `
<section><h2>Portfolio overview</h2><p class="lead">Open issues across ${d.versions} application version(s) in ${d.applications} application(s)${filter ? ` matching “${esc(filter)}”` : ''}.</p>
<div class="row">${donut(parts, 170)}<div style="flex:1;min-width:300px"><div class="kpis" style="grid-template-columns:repeat(3,1fr)">
<div class="kpi"><div class="l">Applications</div><div class="v">${d.applications}</div></div><div class="kpi"><div class="l">Versions</div><div class="v">${d.versions}</div></div>
<div class="kpi" style="border-top:3px solid #b3261e"><div class="l">At risk (D/F)</div><div class="v">${atRisk}</div></div></div>
<div class="kpis" style="grid-template-columns:repeat(4,1fr)">${PRIOS.map(k => `<div class="kpi" style="border-top:3px solid ${PRIO_COLOR[k]}"><div class="l">${k}</div><div class="v">${d.totals[k]}</div></div>`).join('')}</div></div></div></section>
<section><h2>Grade distribution</h2><p class="lead">How many application versions fall into each security grade.</p>
<div class="bar" style="height:22px">${Object.entries(d.grades).map(([g, n]) => n ? `<span title="${g}" style="width:${(n / Math.max(1, d.versions)) * 100}%;background:${GRADE_COLOR[g]}"></span>` : '').join('')}</div>
<div class="legend">${Object.entries(d.grades).map(([g, n]) => `<span><i style="background:${GRADE_COLOR[g]}"></i>Grade ${g}: ${n}</span>`).join('')}</div>
<div class="note" style="margin-top:14px">Grading: A — no critical/high · B — 1-5 high · C — more than 5 high · D — 1-5 critical · F — more than 5 critical.</div></section>
<section><h2>Application risk register</h2><p class="lead">Sorted by grade, then by critical and high issues.</p>
<table><thead><tr><th>Grade</th><th>Application</th><th>Version</th><th class="n">Critical</th><th class="n">High</th><th class="n">Medium</th><th class="n">Low</th><th class="n">Total</th><th style="width:18%">Distribution</th></tr></thead><tbody>
${d.rows.map(r => `<tr><td>${pill(r.grade, GRADE_COLOR[r.grade] || '#7a8396')}</td><td>${esc(r.application)}</td><td>${esc(r.version)}${r.error ? ' <span class="muted">(unavailable)</span>' : ''}</td>${PRIOS.map(k => `<td class="n">${r.priorities[k]}</td>`).join('')}<td class="n"><b>${r.total}</b></td>
<td><div class="bar">${PRIOS.map(k => (r.total ? `<span style="width:${(r.priorities[k] / r.total) * 100}%;background:${PRIO_COLOR[k]}"></span>` : '')).join('')}</div></td></tr>`).join('') || '<tr><td colspan="9" class="muted">No application versions</td></tr>'}
</tbody></table></section>`;
  return shell({
    title: 'Application Security Portfolio Report', subtitle: 'Executive risk overview', brand: org || appName, classification,
    meta: [['Report date', fmtDate(d.generatedAt)], ['Scope', filter ? `Filter: ${filter}` : 'All application versions'], ['Prepared by', user || '']],
    body,
  });
}

// ---------------------------------------------------------------- CSV
const csvCell = v => {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // neutralise spreadsheet formulas
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
const toCsv = (cols, rows) => [cols.map(c => csvCell(c[0])).join(','), ...rows.map(r => cols.map(c => csvCell(c[1](r))).join(','))].join('\r\n') + '\r\n';

const assessmentCsv = d => toCsv([
  ['Issue ID', r => r.id], ['Instance ID', r => r.instanceId], ['Priority', r => r.priority], ['Category', r => r.category], ['Kingdom', r => r.kingdom],
  ['Location', r => r.location], ['Analysis', r => r.analysis], ['Engine', r => r.engine], ['Found', r => r.found], ['Scan status', r => r.status],
  ['Age (days)', r => (r.foundAt ? Math.floor((Date.now() - new Date(r.foundAt).getTime()) / 86400000) : '')],
  ['SLA', r => { if (!r.foundAt || !SLA_DAYS[r.priority]) return ''; const age = (Date.now() - new Date(r.foundAt).getTime()) / 86400000; return age > SLA_DAYS[r.priority] ? 'Overdue' : 'Within target'; }],
], d.findings);

const portfolioCsv = d => toCsv([
  ['Application', r => r.application], ['Version', r => r.version], ['Version ID', r => r.id], ['Grade', r => r.grade], ['Risk', r => r.risk],
  ['Critical', r => r.priorities.Critical], ['High', r => r.priorities.High], ['Medium', r => r.priorities.Medium], ['Low', r => r.priorities.Low], ['Total', r => r.total],
], d.rows);

function write(file, content) { fs.writeFileSync(file, content, 'utf8'); return file; }

module.exports = {
  collectAppVersion, collectPortfolio, assessmentHtml, portfolioHtml, assessmentCsv, portfolioCsv, write, grade, priorities,
};
