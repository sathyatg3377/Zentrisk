// Source repositories: connect GitHub / GitLab, import repositories, and scan them with ScanCentral SAST in one click.
import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, icon, toast, busy, statusBadge, field, select, checkbox, formValues, confirmDialog, modal, empty } from '../ui.js';
import { get, post, put, del } from '../api.js';
import { can } from '../store.js';
import { avSelect, avLabel, launchJob, loadAppVersions } from '../components.js';
import { profileSelect, readinessBanner } from './sast.js';

const NAMES = { github: 'GitHub', gitlab: 'GitLab' };
let profiles = null;
const profileLabel = id => (profiles || []).find(p => p.id === id)?.label || (id === 'auto' ? 'Auto-detect' : id);

export function render(root) {
  const conn = h('div', { class: 'grid cols-2' });
  const list = h('div', loading('Loading repositories…'));
  let selected = [];
  let table = null;
  const bulk = h('div', { class: 'row' });

  const drawBulk = () => mount(bulk,
    can('scan') ? h('button', { class: 'btn primary', disabled: !selected.length, onclick: e => busy(e.currentTarget, async () => {
      const r = await post('/api/jobs/sast-repos', { repoIds: selected.map(x => x.id), wait: true });
      toast(`${r.jobs.length} SAST scan(s) queued`, 'ok');
      location.hash = '#/jobs';
    }).catch(() => {}) }, icon('play'), selected.length ? `Scan ${selected.length} selected` : 'Scan selected') : null);

  const loadConn = () => get('/api/scm/status').then(s => mount(conn, ['github', 'gitlab'].map(p => providerCard(p, s[p], s.insecure, () => { loadConn(); loadRepos(); })))).catch(e => mount(conn, errorBox(e)));

  const loadRepos = () => Promise.all([get('/api/repos'), profiles ? profiles : get('/api/sast/profiles').then(p => (profiles = p)), loadAppVersions().catch(() => [])]).then(([rows]) => {
    selected = []; drawBulk();
    if (!rows.length) return mount(list, empty('No repositories yet', 'Connect GitHub or GitLab above, then use Import to bring in your repositories.'));
    table = dataTable([
      { key: 'fullName', label: 'Repository', render: r => h('div',
        h('div', { class: 'row', style: { gap: '6px' } }, h('span', { class: `prov ${r.provider}` }, NAMES[r.provider]), h('a', { href: r.webUrl, target: '_blank', rel: 'noopener noreferrer', class: 'issue-link', onclick: e => e.stopPropagation() }, r.fullName), r.private ? h('span', { class: 'badge plain low' }, 'Private') : null),
        r.description ? h('div', { class: 'sub' }, r.description.slice(0, 120)) : null) },
      { key: 'language', label: 'Language', value: r => profileLabel(r.profile), render: r => h('div', h('div', { class: 'small' }, profileLabel(r.profile)), r.language ? h('div', { class: 'sub' }, r.language) : null) },
      { key: 'branch', label: 'Branch', render: r => h('code', r.branch || r.defaultBranch) },
      { key: 'ssc', label: 'SSC application version', value: r => r.av ? avLabel(r.av) : `${r.appName}:${r.versionName}`, render: r => h('div', { class: 'small' }, r.av ? avLabel(r.av) : h('span', `${r.appName}:${r.versionName}`, h('span', { class: 'muted' }, ' (created on first scan)'))) },
      { key: 'last', label: 'Last scan', value: r => r.lastScan ? r.lastScan.at : 0, render: r => r.lastScan ? h('div', h('a', { href: `#/jobs/${r.lastScan.jobId}`, onclick: e => e.stopPropagation() }, statusBadge(r.lastScan.status)),
        h('div', { class: 'sub', title: r.lastScan.error || '' }, fmtDate(r.lastScan.at))) : h('span', { class: 'muted small' }, 'Never') },
      { key: 'act', label: '', sortable: false, render: r => h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
        can('scan') ? h('button', { class: 'btn sm primary', title: 'Download, package and scan with ScanCentral SAST', onclick: e => { e.stopPropagation(); busy(e.currentTarget, () => launchJob('/api/jobs/sast-repo', { repoId: r.id })).catch(() => {}); } }, icon('play'), 'Scan') : null,
        can('scan') ? h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); repoSettings(r, loadRepos); } }, icon('settings'), 'Settings') : null,
        r.av ? h('a', { class: 'btn sm ghost', title: 'Open findings', href: '#/audit', onclick: () => { import('../store.js').then(m => m.setAv({ id: r.av, name: avLabel(r.av) })); } }, icon('audit')) : null,
        can('scan') ? h('button', { class: 'btn sm ghost', title: 'Remove from this list', 'aria-label': 'Remove repository', onclick: async e => {
          e.stopPropagation();
          if (!await confirmDialog(`Remove ${r.fullName} from the repository list? Nothing is deleted on ${NAMES[r.provider]} or in SSC.`, { okLabel: 'Remove', danger: true })) return;
          await busy(e.currentTarget, () => del(`/api/repos/${r.id}`)); toast('Repository removed', 'ok'); loadRepos();
        } }, icon('x')) : null) },
    ], rows, { rowKey: r => r.id, selectable: can('scan'), pageSize: 50, searchPlaceholder: 'Search repositories…', onSelect: s => { selected = s; drawBulk(); } });
    mount(list, table);
  }).catch(e => mount(list, errorBox(e, { retry: loadRepos })));

  loadConn(); loadRepos();
  mount(root,
    pageHead('Repositories', 'Import repositories from GitHub and GitLab and scan them with ScanCentral SAST in one click: the code is downloaded through the API, packaged on this server and scanned on the ScanCentral sensors. Results are published to SSC.',
      [h('button', { class: 'btn', onclick: () => { loadConn(); loadRepos(); } }, icon('refresh'), 'Refresh')]),
    h('div', { class: 'stack' },
      readinessBanner(),
      conn,
      card('Imported repositories', list, { flush: true, actions: [
        can('scan') ? h('button', { class: 'btn sm', onclick: () => importDialog('github', loadRepos) }, icon('download'), 'Import from GitHub') : null,
        can('scan') ? h('button', { class: 'btn sm', onclick: () => importDialog('gitlab', loadRepos) }, icon('download'), 'Import from GitLab') : null,
        bulk] })));
}

function providerCard(p, s, insecure, refresh) {
  const status = h('div', { class: 'small muted' }, s.configured ? 'Checking…' : 'Not connected');
  if (s.configured) get(`/api/scm/${p}/me`).then(me => mount(status, h('span', { class: 'badge ok' }, 'Connected'), ` as ${me.name} (${me.login})`))
    .catch(e => mount(status, h('span', { class: 'badge fail' }, 'Error'), ' ', e.message));
  return card(null, h('div', { class: 'scm-card' },
    h('div', { class: `scm-logo ${p}` }, NAMES[p][0]),
    h('div', { class: 'grow' }, h('b', NAMES[p]), h('div', { class: 'small muted mono' }, s.url), status),
    h('div', { class: 'row' },
      can('admin') ? h('button', { class: `btn sm ${s.configured ? '' : 'primary'}`, onclick: () => connectDialog(p, s, insecure, refresh) }, icon('link'), s.configured ? 'Change' : 'Connect') : null,
      can('admin') && s.configured ? h('button', { class: 'btn sm ghost', onclick: async e => {
        if (!await confirmDialog(`Disconnect ${NAMES[p]}? The stored access token is deleted. Imported repositories stay in the list.`, { okLabel: 'Disconnect', danger: true })) return;
        await busy(e.currentTarget, () => del(`/api/scm/${p}`)); toast(`${NAMES[p]} disconnected`, 'ok'); refresh();
      } }, 'Disconnect') : null,
      !can('admin') && !s.configured ? h('span', { class: 'small muted' }, 'An administrator connects this.') : null)));
}

function connectDialog(p, s, insecure, refresh) {
  const gh = p === 'github';
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    h('div', { class: 'full alert info' }, icon('shield'), h('div', { class: 'small' }, gh
      ? 'Create a fine-grained personal access token (Settings → Developer settings) with read access to "Contents" and "Metadata" for the repositories to scan — or a classic token with the "repo" scope. For GitHub Enterprise Server use https://<host>/api/v3.'
      : 'Create a personal, group or project access token with the "read_api" and "read_repository" scopes. For self-managed GitLab enter its base URL, e.g. https://gitlab.example.com.')),
    field(gh ? 'GitHub API URL' : 'GitLab URL', h('input', { name: 'url', value: s.url || '', required: true, placeholder: gh ? 'https://api.github.com' : 'https://gitlab.com' }), null, { full: true }),
    field('Access token', h('input', { name: 'token', type: 'password', autocomplete: 'new-password', required: !s.configured, placeholder: s.configured ? '•••••••• (stored — leave empty to keep)' : '' }),
      'Stored encrypted on this server; never shown again.', { full: true }),
    h('div', { class: 'full' }, checkbox('insecure', 'Allow self-signed TLS certificates (self-hosted servers)', !!insecure)));
  modal({ title: `Connect ${NAMES[p]}`, wide: true, body: form, actions: [
    { label: 'Cancel', onClick: c => c() },
    { label: 'Connect & test', class: 'primary', onClick: async c => {
      if (!form.reportValidity()) return;
      const v = formValues(form);
      try { const r = await put(`/api/scm/${p}`, v); toast(`Connected to ${NAMES[p]} as ${r.user.login}`, 'ok'); c(); refresh(); }
      catch (e) { toast(e.message, 'error', 10000); }
    } }] });
}

function importDialog(p, done) {
  const body = h('div', loading(`Loading your ${NAMES[p]} repositories…`));
  let rows = [], sel = [];
  const count = h('span', { class: 'small muted' });
  const dlg = modal({ title: `Import repositories from ${NAMES[p]}`, wide: true, body, actions: [
    { label: 'Cancel', onClick: c => c() },
    { label: 'Import all', onClick: async c => {
      try { const r = await post('/api/repos/import', { provider: p, all: true }); toast(`${r.added} repositories imported`, 'ok'); c(); done(); } catch (e) { toast(e.message, 'error', 8000); }
    } },
    { label: 'Import selected', class: 'primary', onClick: async c => {
      if (!sel.length) return toast('Select repositories to import', 'error');
      try { const r = await post('/api/repos/import', { provider: p, remoteIds: sel.map(x => x.remoteId) }); toast(`${r.added} repositories imported`, 'ok'); c(); done(); } catch (e) { toast(e.message, 'error', 8000); }
    } }] });
  get(`/api/scm/${p}/repos`).then(list => {
    rows = list;
    count.textContent = `${list.length} repositories, ${list.filter(r => r.imported).length} already imported`;
    mount(body, h('div', { class: 'stack' }, count, dataTable([
      { key: 'fullName', label: 'Repository', render: r => h('div', h('b', r.fullName), r.description ? h('div', { class: 'sub' }, r.description.slice(0, 100)) : null) },
      { key: 'language', label: 'Language' },
      { key: 'defaultBranch', label: 'Default branch', render: r => h('code', r.defaultBranch) },
      { key: 'private', label: 'Visibility', render: r => r.private ? 'Private' : 'Public' },
      { key: 'imported', label: '', render: r => r.imported ? h('span', { class: 'badge ok' }, 'Imported') : r.archived ? h('span', { class: 'badge plain low' }, 'Archived') : null },
    ], rows.filter(r => !r.imported), { rowKey: r => r.remoteId, selectable: true, pageSize: 25, searchPlaceholder: 'Search…', onSelect: s => { sel = s; }, empty: 'All repositories are already imported' })));
  }).catch(e => mount(body, errorBox(e)));
  return dlg;
}

function repoSettings(r, done) {
  let mode = r.av ? 'existing' : 'new';
  const branchSel = select('branch', [{ value: r.branch || r.defaultBranch, label: r.branch || r.defaultBranch }], r.branch || r.defaultBranch);
  get(`/api/repos/${r.id}/branches`).then(list => { for (const b of list) if (b !== branchSel.value) branchSel.appendChild(h('option', { value: b }, b)); }).catch(() => {});
  const tBox = h('div', { class: 'full form' });
  const drawT = () => mount(tBox, mode === 'existing'
    ? field('Application version', avSelect('av', { value: r.av }), null, { full: true })
    : [field('Application name', h('input', { name: 'appName', value: r.appName || r.name, required: true })), field('Version name', h('input', { name: 'versionName', value: r.versionName || r.branch, required: true }), 'Created in SSC on the first scan.')]);
  drawT();
  const modeSel = select('mode', [{ value: 'new', label: 'Application name and version' }, { value: 'existing', label: 'Existing application version' }], mode, { onchange: e => { mode = e.target.value; drawT(); } });
  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    field('Branch to scan', branchSel),
    field('Language / build tool', profileSelect('profile', r.profile || 'auto')),
    field('Publish to SSC', modeSel, null, { full: true }), tBox,
    field('Exclude patterns', h('textarea', { name: 'excludes', placeholder: '**/test/**' }, r.excludes || ''), 'One Ant pattern per line.', { full: true }),
    h('div', { class: 'full' }, checkbox('aviator', 'Run Fortify Aviator audit after each scan', !!r.aviator)));
  modal({ title: `Scan settings — ${r.fullName}`, wide: true, body: form, actions: [
    { label: 'Cancel', onClick: c => c() },
    { label: 'Save', onClick: c => save(c, false) },
    { label: 'Save & scan', class: 'primary', onClick: c => save(c, true) }] });
  async function save(c, scan) {
    if (!form.reportValidity()) return;
    const v = formValues(form);
    const body = { branch: v.branch, profile: v.profile, excludes: v.excludes, aviator: v.aviator };
    if (mode === 'existing') { if (!v.av) return toast('Select an application version', 'error'); body.av = v.av; }
    else { body.av = ''; body.appName = v.appName; body.versionName = v.versionName; }
    try {
      await put(`/api/repos/${r.id}`, body);
      toast('Settings saved', 'ok'); c(); done();
      if (scan) await launchJob('/api/jobs/sast-repo', { repoId: r.id });
    } catch (e) { toast(e.message, 'error', 8000); }
  }
}
