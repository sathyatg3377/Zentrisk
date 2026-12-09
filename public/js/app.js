// Application bootstrap: authentication, enterprise shell layout, navigation, command palette and routing.
import { h, mount, icon, toast, modal, field, formValues, select, errorBox } from './ui.js';
import { get, post, setUnauthorizedHandler } from './api.js';
import { state, can, setAv, onAvChange } from './store.js';
import { loadAppVersions, avLabel } from './components.js';

const PAGES = {
  dashboard: () => import('./pages/dashboard.js'),
  issue: () => import('./pages/issue.js'),
  applications: () => import('./pages/applications.js'),
  audit: () => import('./pages/audit.js'),
  sast: () => import('./pages/sast.js'),
  repos: () => import('./pages/repos.js'),
  dast: () => import('./pages/dast.js'),
  aviator: () => import('./pages/aviator.js'),
  remediation: () => import('./pages/remediation.js'),
  reports: () => import('./pages/reports.js'),
  jobs: () => import('./pages/jobs.js'),
  console: () => import('./pages/console.js'),
  connections: () => import('./pages/connections.js'),
  admin: () => import('./pages/admin.js'),
  sscaccess: () => import('./pages/sscaccess.js'),
  sscconfig: () => import('./pages/sscconfig.js'),
};

const NAV = [
  { group: 'Overview' },
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard', perm: 'view' },
  { id: 'applications', label: 'Applications', icon: 'apps', perm: 'view' },
  { group: 'Security testing' },
  { id: 'sast', label: 'SAST scans', icon: 'sast', perm: 'view' },
  { id: 'repos', label: 'Repositories', icon: 'files', perm: 'view' },
  { id: 'dast', label: 'DAST scans', icon: 'dast', perm: 'view' },
  { group: 'Triage & fix' },
  { id: 'audit', label: 'Audit issues', icon: 'audit', perm: 'view' },
  { id: 'aviator', label: 'Fortify Aviator', icon: 'aviator', perm: 'view' },
  { id: 'remediation', label: 'Remediation', icon: 'fix', perm: 'remediate' },
  { group: 'Governance' },
  { id: 'reports', label: 'Report center', icon: 'report', perm: 'report' },
  { id: 'jobs', label: 'Jobs', icon: 'jobs', perm: 'view', badge: true },
  { group: 'Platform' },
  { id: 'connections', label: 'Fortify connections', icon: 'link', perm: 'view' },
  { id: 'sscaccess', label: 'SSC users & tokens', icon: 'users', perm: 'admin' },
  { id: 'sscconfig', label: 'SSC templates & tags', icon: 'settings', perm: 'admin' },
  { id: 'console', label: 'fcli console', icon: 'console', perm: 'admin' },
  { id: 'admin', label: 'Administration', icon: 'settings', perm: 'admin' },
];

const QUICK = [
  { label: 'Start a SAST scan', hint: 'SAST scans', href: '#/sast', perm: 'scan', icon: 'sast' },
  { label: 'Start a DAST scan', hint: 'DAST scans', href: '#/dast', perm: 'scan', icon: 'dast' },
  { label: 'Upload scan results (FPR)', hint: 'SAST scans', href: '#/sast', perm: 'scan', icon: 'upload' },
  { label: 'Import GitHub / GitLab repositories', hint: 'Repositories', href: '#/repos', perm: 'scan', icon: 'files' },
  { label: 'Generate a security assessment report', hint: 'Report center', href: '#/reports/generate', perm: 'report', icon: 'report' },
  { label: 'Open the report library', hint: 'Report center', href: '#/reports/library', perm: 'report', icon: 'files' },
  { label: 'Schedule a report', hint: 'Report center', href: '#/reports/schedules', perm: 'report', icon: 'jobs' },
  { label: 'Run Fortify Aviator audit', hint: 'Fortify Aviator', href: '#/aviator', perm: 'aviator', icon: 'aviator' },
  { label: 'Configure integrations & toolchain', hint: 'Administration', href: '#/admin/integrations', perm: 'admin', icon: 'settings' },
  { label: 'Manage users and roles', hint: 'Administration', href: '#/admin/users', perm: 'admin', icon: 'users' },
  { label: 'Manage SSC users, roles and tokens', hint: 'SSC users & tokens', href: '#/sscaccess', perm: 'admin', icon: 'users' },
  { label: 'Create an SSC token (CIToken, AutomationToken…)', hint: 'SSC users & tokens', href: '#/sscaccess/tokens', perm: 'admin', icon: 'link' },
  { label: 'Manage issue templates and custom tags', hint: 'SSC templates & tags', href: '#/sscconfig', perm: 'admin', icon: 'settings' },
  { label: 'Define application attributes', hint: 'SSC templates & tags', href: '#/sscconfig/attributes', perm: 'admin', icon: 'settings' },
  { label: 'View the audit trail', hint: 'Administration', href: '#/admin/audit', perm: 'admin', icon: 'log' },
];

// Must match package.json "version". When the browser loads newer files than the running server, warn the user to restart it.
const CLIENT_VERSION = '2.7.0';

const app = document.getElementById('app');
let current = null;        // current page instance (for dispose)
let shell = null;

setUnauthorizedHandler(() => { state.user = null; renderLogin('Your session has expired. Please sign in again.'); });

async function boot() {
  try {
    const me = await get('/api/auth/me');
    state.appName = me.appName || state.appName;
    state.organization = me.organization || '';
    state.classification = me.classification || '';
    state.version = me.version || '';
    document.title = state.appName;
    if (!me.user) return renderLogin();
    state.user = me.user; state.perms = me.perms;
    if (me.user.mustChange) return renderChangePassword(true);
    renderShell();
  } catch (e) {
    mount(app, h('div', { class: 'content' }, errorBox(e, { retry: boot })));
  }
}

const banner = () => (state.classification ? h('div', { class: 'classification', role: 'note' }, state.classification) : null);

// ---------------------------------------------------------------- login
function renderLogin(message) {
  if (current && current.dispose) current.dispose();
  current = null; shell = null;
  const err = h('div', { class: message ? 'alert warn' : 'hidden' }, message || '');
  const form = h('form', { onsubmit: async e => {
    e.preventDefault();
    const btn = form.querySelector('button');
    btn.disabled = true;
    try {
      const r = await post('/api/auth/login', formValues(form));
      state.user = r.user; state.perms = r.perms;
      if (r.user.mustChange) renderChangePassword(true); else { if (!location.hash) location.hash = '#/dashboard'; renderShell(); }
    } catch (ex) {
      err.className = 'alert error'; err.textContent = ex.message;
    } finally { btn.disabled = false; }
  } },
  h('div', { class: 'login-title' }, h('img', { src: '/img/logo.svg', alt: '', width: 40, height: 40 }), h('div', h('h1', 'Sign in'), h('p', { class: 'muted' }, state.organization || state.appName))),
  err,
  field('Username', h('input', { name: 'username', autocomplete: 'username', required: true })),
  field('Password', h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true })),
  h('button', { class: 'btn primary lg', type: 'submit' }, 'Sign in'),
  h('p', { class: 'muted small legal' }, 'Authorized use only. Activity on this system is monitored and recorded in the audit log.'));

  const feat = (ic, title, text) => h('div', { class: 'feat' }, h('div', { class: 'feat-ico' }, icon(ic)), h('div', h('b', title), h('span', text)));
  mount(app, h('div', { class: 'login-wrap' }, banner(), h('div', { class: 'login' },
    h('div', { class: 'hero' },
      h('div', { class: 'row' }, h('img', { src: '/img/logo.svg', alt: '', width: 34, height: 34 }), h('div', h('b', { class: 'hero-brand' }, state.appName), h('div', { class: 'hero-sub' }, 'Application Security Platform'))),
      h('div',
        h('h1', 'Application security, from scan to fix — in one place.'),
        h('p', 'Run static and dynamic analysis with your OpenText Fortify tools, triage findings with Fortify Aviator, remediate, and report risk to leadership.'),
        h('div', { class: 'feats' },
          feat('sast', 'SAST', 'ScanCentral SAST · GitHub & GitLab'),
          feat('dast', 'DAST', 'WebInspect API & ScanCentral DAST'),
          feat('aviator', 'AI auditing', 'Fortify Aviator triage & fixes'),
          feat('report', 'Governance', 'Executive & compliance reporting'))),
      h('div', { class: 'hero-foot' }, 'Powered by OpenText Fortify · fcli')),
    h('div', { class: 'panel' }, form))));
  form.querySelector('input').focus();
}

function passwordForm(forced, onDone) {
  const err = h('div', { class: 'hidden' });
  const form = h('form', { class: 'stack', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(form);
    if (v.newPassword !== v.confirm) { err.className = 'alert error'; err.textContent = 'New passwords do not match.'; return; }
    try {
      const r = await post('/api/auth/password', { currentPassword: v.currentPassword, newPassword: v.newPassword });
      state.user = r.user; toast('Password changed', 'ok'); onDone();
    } catch (ex) { err.className = 'alert error'; err.textContent = ex.message; }
  } },
  forced ? h('div', { class: 'alert info' }, 'For security, you must set a new password before continuing.') : null,
  err,
  field('Current password', h('input', { name: 'currentPassword', type: 'password', autocomplete: 'current-password', required: true })),
  field('New password', h('input', { name: 'newPassword', type: 'password', autocomplete: 'new-password', required: true, minlength: 12 }), 'At least 12 characters, with letters and digits.'),
  field('Confirm new password', h('input', { name: 'confirm', type: 'password', autocomplete: 'new-password', required: true })),
  h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'submit' }, 'Change password'),
    forced ? h('button', { class: 'btn ghost', type: 'button', onclick: logout }, 'Sign out') : null));
  return form;
}

function renderChangePassword(forced) {
  mount(app, h('div', { class: 'login-wrap' }, banner(), h('div', { class: 'login' }, h('div', { class: 'hero' }, h('div'), h('h1', 'Set your password'), h('div')),
    h('div', { class: 'panel' }, h('div', { style: { width: 'min(380px,100%)' } }, h('h1', 'Change password'), h('br'), passwordForm(forced, () => { if (!location.hash) location.hash = '#/dashboard'; renderShell(); }))))));
}

async function logout() {
  try { await post('/api/auth/logout'); } catch { /* ignore */ }
  state.user = null; state.perms = [];
  clearInterval(jobTimer); clearInterval(statusTimer);
  renderLogin();
}

// ---------------------------------------------------------------- shell
function renderShell() {
  const nav = h('nav', { class: 'nav', 'aria-label': 'Main' });
  let pendingGroup = null;
  for (const item of NAV) {
    if (item.group) { pendingGroup = item.group; continue; }
    if (!can(item.perm)) continue;
    if (pendingGroup) { nav.appendChild(h('div', { class: 'group' }, pendingGroup)); pendingGroup = null; }
    nav.appendChild(h('a', { href: `#/${item.id}`, dataset: { page: item.id }, title: item.label }, icon(item.icon), h('span', { class: 'label' }, item.label),
      item.badge ? h('span', { class: 'count hidden', id: 'jobcount' }) : null));
  }

  const avSel = select('globalAv', [{ value: '', label: 'Loading…' }], '', { 'aria-label': 'Current application version', onchange: e => setAv(e.target.value ? { id: e.target.value, name: avLabel(e.target.value) } : null) });
  const fillAv = (force) => loadAppVersions(force).then(list => {
    mount(avSel, h('option', { value: '' }, list.length ? '— Select application version —' : 'No application versions'), list.map(v => h('option', { value: v.id }, v.name)));
    avSel.value = state.av ? state.av.id : '';
  }).catch(() => mount(avSel, h('option', { value: '' }, 'SSC not connected')));
  fillAv();
  onAvChange(av => { avSel.value = av ? av.id : ''; });
  window.addEventListener('acc:appversions-changed', () => fillAv(true));

  const u = state.user;
  const initials = (u.displayName || u.username).split(/\s+/).map(s => s[0]).join('').slice(0, 2).toUpperCase();
  let menuEl = null;
  const closeMenu = () => { if (menuEl) { menuEl.remove(); menuEl = null; } };
  const userBtn = h('button', { class: 'userchip', 'aria-haspopup': 'true', onclick: e => {
    e.stopPropagation();
    if (menuEl) return closeMenu();
    menuEl = h('div', { class: 'menu', role: 'menu' },
      h('div', { class: 'menu-head' }, h('div', { class: 'avatar lg' }, initials), h('div', h('b', u.displayName || u.username), h('div', { class: 'small muted' }, `${u.username} · ${u.roleLabel}`))),
      h('hr'),
      h('button', { onclick: () => { closeMenu(); modal({ title: 'Change password', body: passwordForm(false, () => document.querySelector('.overlay')?.remove()) }); } }, 'Change password'),
      h('button', { onclick: () => { closeMenu(); toggleTheme(); } }, 'Switch light / dark theme'),
      h('button', { onclick: () => { closeMenu(); openPalette(); } }, 'Command palette', h('kbd', 'Ctrl K')),
      h('hr'),
      h('button', { onclick: () => { closeMenu(); logout(); } }, 'Sign out'));
    document.querySelector('.topbar').appendChild(menuEl);
  } }, h('div', { class: 'avatar' }, initials), h('div', { class: 'who' }, u.displayName || u.username, h('small', u.roleLabel)));
  document.addEventListener('click', closeMenu);

  const crumbs = h('div', { class: 'crumbs', id: 'crumbs' });
  const statusEl = h('div', { class: 'status-pills', id: 'status-pills' });
  const content = h('main', { class: 'content', id: 'content' });
  const collapsed = localStorage.getItem('acc.nav') === 'collapsed';
  shell = h('div', { class: `shell ${collapsed ? 'collapsed' : ''}` },
    h('aside', { class: 'sidebar' },
      h('div', { class: 'brand' }, h('img', { src: '/img/logo.svg', alt: '' }), h('div', { class: 'brand-text' }, h('b', state.appName), h('span', state.organization || 'Application Security Platform'))),
      nav,
      h('button', { class: 'collapse-btn', 'aria-label': 'Collapse navigation', title: 'Collapse navigation', onclick: () => {
        shell.classList.toggle('collapsed');
        try { localStorage.setItem('acc.nav', shell.classList.contains('collapsed') ? 'collapsed' : 'open'); } catch { /* ignore */ }
      } }, icon('menu'), h('span', { class: 'label' }, 'Collapse'))),
    h('div', { class: 'main' },
      banner(),
      h('header', { class: 'topbar' },
        h('button', { class: 'btn ghost sm menu-btn', 'aria-label': 'Toggle navigation', onclick: () => shell.classList.toggle('nav-open') }, icon('menu')),
        crumbs,
        h('div', { class: 'spacer' }),
        h('button', { class: 'search-btn', onclick: openPalette, 'aria-label': 'Search and commands' }, icon('search'), h('span', 'Search or jump to…'), h('kbd', 'Ctrl K')),
        statusEl,
        userBtn),
      h('div', { class: 'contextbar' },
        h('div', { class: 'avpicker' }, icon('apps'), h('label', { for: 'globalAv' }, 'Application version'), avSel,
          h('button', { class: 'btn ghost sm', title: 'Reload application versions', 'aria-label': 'Reload application versions', onclick: () => fillAv(true) }, icon('refresh')))),
      state.version !== CLIENT_VERSION ? h('div', { class: 'alert warn version-warn', role: 'alert' }, icon('refresh'),
        h('div', h('b', 'The server process is running an older version'), h('div', { class: 'small' },
          `The server reports ${state.version ? 'v' + state.version : 'an older version'} but these pages are v${CLIENT_VERSION}. Some features (DAST API, vulnerability details, portfolio dashboard) answer "Not found" until an administrator restarts the server (npm start).`))) : null,
      content,
      h('footer', { class: 'statusbar' },
        h('span', `${state.appName} ${state.version ? 'v' + state.version : ''}`),
        h('span', { id: 'sb-fcli' }),
        h('span', { class: 'spacer' }),
        h('span', `Signed in as ${u.username} (${u.roleLabel})`))));
  avSel.id = 'globalAv';
  mount(app, shell);
  pollJobs();
  pollStatus();
  route();
}

let jobTimer = null;
function pollJobs() {
  clearInterval(jobTimer);
  const tick = () => get('/api/jobs').then(list => {
    const n = list.filter(j => j.status === 'running' || j.status === 'queued').length;
    const el = document.getElementById('jobcount');
    if (el) { el.textContent = n; el.classList.toggle('hidden', !n); }
  }).catch(() => {});
  tick();
  jobTimer = setInterval(tick, 5000);
}

let statusTimer = null;
function pollStatus() {
  clearInterval(statusTimer);
  const pill = (label, ok, title, href) => h('a', { class: `spill ${ok === null ? 'unk' : ok ? 'ok' : 'off'}`, title, href }, h('i'), label);
  const tick = async () => {
    const el = document.getElementById('status-pills');
    if (!el) return;
    const [sess, tools] = await Promise.allSettled([get('/api/fortify/sessions'), get('/api/system/tools')]);
    const s = sess.status === 'fulfilled' ? sess.value : null;
    const t = tools.status === 'fulfilled' ? tools.value : null;
    const live = (list, name) => { const x = (list || []).find(v => v.name === name); return x ? !(x.expired === true || /^(yes|true)$/i.test(String(x.expired))) : false; };
    mount(el,
      pill('SSC', s ? live(s.ssc, s.sscSession) : null, s ? (live(s.ssc, s.sscSession) ? 'Fortify SSC connected' : 'Fortify SSC not connected') : 'Unknown', '#/connections'),
      pill('Aviator', s ? live(s.aviator, s.avSession) : null, 'Fortify Aviator session', '#/connections'),
      pill('DAST API', t ? !!(t.webinspect && t.webinspect.ok) : null, t && t.webinspect ? (t.webinspect.ok ? `WebInspect API ${t.webinspect.url}` : t.webinspect.error || 'Not reachable') : 'Unknown', can('admin') ? '#/admin/integrations' : '#/dast'));
    const sb = document.getElementById('sb-fcli');
    if (sb && t && t.fcli) sb.textContent = t.fcli.available ? `fcli ${String(t.fcli.version || '').replace(/^fcli\s*/i, '')}` : 'fcli not found';
  };
  tick();
  statusTimer = setInterval(tick, 60000);
}

function toggleTheme() {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark ? 'light' : 'dark';
  try { localStorage.setItem('acc.theme', root.dataset.theme); } catch { /* ignore */ }
}
try { const t = localStorage.getItem('acc.theme'); if (t) document.documentElement.dataset.theme = t; } catch { /* ignore */ }

// ---------------------------------------------------------------- command palette
let paletteOpen = false;
function openPalette() {
  if (!shell || paletteOpen) return;
  paletteOpen = true;
  const items = [
    ...NAV.filter(n => n.id && can(n.perm)).map(n => ({ label: `Go to ${n.label}`, hint: 'Navigate', href: `#/${n.id}`, icon: n.icon })),
    ...QUICK.filter(q => can(q.perm)),
    ...(state.appversions || []).slice(0, 500).map(v => ({ label: v.name, hint: 'Open application version', icon: 'apps', run: () => { setAv({ id: v.id, name: v.name }); location.hash = '#/audit'; } })),
    { label: 'Switch light / dark theme', hint: 'Preferences', icon: 'settings', run: toggleTheme },
  ];
  let sel = 0, shown = items;
  const list = h('div', { class: 'pal-list', role: 'listbox' });
  const input = h('input', { type: 'search', placeholder: 'Type a page, action or application version…', 'aria-label': 'Search commands', autocomplete: 'off' });
  const close = () => { overlay.remove(); paletteOpen = false; document.removeEventListener('keydown', onKey, true); };
  const go = it => { close(); if (it.run) it.run(); else location.hash = it.href; };
  const draw = () => {
    const q = input.value.trim().toLowerCase();
    shown = (q ? items.filter(i => `${i.label} ${i.hint}`.toLowerCase().includes(q)) : items).slice(0, 40);
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    mount(list, shown.length ? shown.map((it, i) => h('button', { class: `pal-item ${i === sel ? 'on' : ''}`, role: 'option', onclick: () => go(it), onmousemove: () => { if (sel !== i) { sel = i; draw(); } } },
      icon(it.icon || 'play'), h('span', { class: 'grow' }, it.label), h('span', { class: 'pal-hint' }, it.hint))) : h('div', { class: 'empty' }, 'No matches'));
    const on = list.querySelector('.on'); if (on) on.scrollIntoView({ block: 'nearest' });
  };
  const onKey = e => {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(sel + 1, shown.length - 1); draw(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(sel - 1, 0); draw(); }
    else if (e.key === 'Enter' && shown[sel]) { e.preventDefault(); go(shown[sel]); }
  };
  input.addEventListener('input', () => { sel = 0; draw(); });
  const overlay = h('div', { class: 'overlay pal-overlay', onclick: e => { if (e.target === overlay) close(); } },
    h('div', { class: 'palette', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Command palette' }, h('div', { class: 'pal-input' }, icon('search'), input), list,
      h('div', { class: 'pal-foot' }, h('span', h('kbd', '↑'), h('kbd', '↓'), ' navigate'), h('span', h('kbd', 'Enter'), ' open'), h('span', h('kbd', 'Esc'), ' close'))));
  document.body.appendChild(overlay);
  document.addEventListener('keydown', onKey, true);
  draw();
  setTimeout(() => input.focus(), 10);
}
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
});

// ---------------------------------------------------------------- router
function setCrumbs(page, sub) {
  const el = document.getElementById('crumbs');
  if (!el) return;
  const idx = NAV.findIndex(n => n.id === page);
  let group = '';
  for (let i = idx; i >= 0; i--) if (NAV[i].group) { group = NAV[i].group; break; }
  const item = NAV[idx];
  mount(el, group ? h('span', { class: 'crumb-group' }, group) : null, group ? h('span', { class: 'sep' }, '/') : null,
    h('a', { href: `#/${page}`, class: 'crumb-page' }, item ? item.label : page),
    sub ? h('span', { class: 'sep' }, '/') : null, sub ? h('span', { class: 'crumb-sub' }, sub) : null);
}

async function route() {
  if (!shell) return;
  const [, page = 'dashboard', ...rest] = (location.hash || '#/dashboard').slice(1).split('/');
  const content = document.getElementById('content');
  shell.classList.remove('nav-open');
  const navPage = page === 'issue' ? 'audit' : page;   // detail pages live under a nav section
  for (const a of shell.querySelectorAll('.nav a')) a.classList.toggle('active', a.dataset.page === navPage);
  setCrumbs(navPage, page === 'issue' ? 'Vulnerability details' : rest[0] && page !== 'jobs' ? rest[0].replace(/^\w/, c => c.toUpperCase()) : rest[0] ? `Job ${rest[0].slice(0, 8)}` : '');
  if (current && current.dispose) current.dispose();
  current = null;
  const item = NAV.find(n => n.id === navPage);
  if (!PAGES[page]) { mount(content, errorBox(new Error(`Unknown page "${page}"`))); return; }
  if (item && !can(item.perm)) { mount(content, errorBox(new Error('Your role does not have access to this page.'), { title: 'Access denied' })); return; }
  try {
    const mod = await PAGES[page]();
    content.scrollTop = 0; window.scrollTo(0, 0);
    current = mod.render(content, rest.map(decodeURIComponent)) || null;
  } catch (e) {
    console.error(e);
    mount(content, errorBox(e));
  }
}

window.addEventListener('hashchange', route);
onAvChange(() => { const p = (location.hash || '').split('/')[1]; if (['audit', 'aviator', 'remediation'].includes(p)) route(); });
boot();
