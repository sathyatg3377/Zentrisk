// SAST: ScanCentral SAST only. Code is uploaded (ZIP or folder) or pulled from GitHub / GitLab, packaged here with the
// ScanCentral Client (through fcli) and scanned on the ScanCentral SAST sensors. No OpenText SAST install on this server.
import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, pick, icon, toast, busy, tabs, statusBadge, field, select, checkbox, formValues, showJson, confirmDialog, autoColumns } from '../ui.js';
import { get, post, upload } from '../api.js';
import { can } from '../store.js';
import { avSelect, avLabel, launchJob, recentJobs } from '../components.js';
import { zipFolder } from '../zipper.js';
import { connectSsc, connectScanCentral } from './connections.js';

let tab = 'new';
let source = 'zip';
let target = 'existing';

export function render(root, args = []) {
  if (args[0] === 'repo' && args[1]) { tab = 'new'; source = 'repo'; }
  const body = h('div');
  const draw = () => {
    mount(root,
      pageHead('SAST scans', 'Static analysis on ScanCentral SAST. Upload code or pick a GitHub / GitLab repository, choose the language and scan — the ScanCentral sensors do the analysis and publish to SSC.',
        [h('a', { class: 'btn', href: '#/repos' }, icon('apps'), 'Repositories')]),
      tabs([
        { id: 'new', label: 'New scan', hidden: !can('scan') },
        { id: 'scans', label: 'ScanCentral SAST scans' },
        { id: 'upload', label: 'Upload FPR', hidden: !can('scan') },
        { id: 'sensors', label: 'Sensors & pools' },
        { id: 'jobs', label: 'Scan jobs' },
      ], tab, t => { tab = t; draw(); }),
      body);
    if (tab === 'new' && can('scan')) newScan(body, draw, args[0] === 'repo' ? args[1] : null);
    else if (tab === 'upload' && can('scan')) uploadFpr(body);
    else if (tab === 'sensors') sensors(body);
    else if (tab === 'jobs') mount(body, recentJobs(j => /^sast-|artifact-upload/.test(j.type), { limit: 30, title: 'SAST jobs' }));
    else { tab = 'scans'; scList(body); }
  };
  draw();
}

/** ScanCentral SAST readiness: SSC session, client auth token, sensors. */
export function readinessBanner() {
  const el = h('div', loading('Checking ScanCentral SAST…'));
  const draw = () => get('/api/sast/readiness').then(r => {
    const item = (ok, label, detail) => h('div', { class: `ready-item ${ok ? 'ok' : 'off'}` }, h('i'), h('div', h('b', label), h('div', { class: 'small muted' }, detail)));
    const sess = r.session;
    const sscOk = !!(sess && !sess.expired);
    const admin = can('admin');
    mount(el, h('div', { class: `card readiness ${r.ready ? 'ok' : 'warn'}` },
      h('div', { class: 'row between' }, h('div', h('b', r.ready ? 'ScanCentral SAST is ready' : 'ScanCentral SAST needs attention'),
        h('div', { class: 'small muted' }, 'Code is packaged on this server with the ScanCentral Client and scanned on the ScanCentral SAST sensors.')),
      h('div', { class: 'ready-actions' },
        admin && !sscOk ? h('button', { class: 'btn sm primary', onclick: () => connectSsc(draw) }, icon('link'), 'Connect SSC') : null,
        admin && sscOk && !r.clientAuthToken ? h('button', { class: 'btn sm primary', onclick: () => connectScanCentral(draw) }, icon('sast'), 'Connect ScanCentral SAST') : null,
        h('button', { class: 'btn sm', onclick: e => busy(e.currentTarget, draw) }, icon('refresh'), 'Check'),
        h('a', { class: 'btn sm ghost', href: '#/connections' }, 'Connections'))),
      h('div', { class: 'ready-grid' },
        item(sscOk, 'SSC', !sess ? 'Not connected' : sess.expired ? 'Session expired — reconnect SSC' : `Connected · valid until ${sess.expires || '—'}`),
        item(r.clientAuthToken, 'ScanCentral SAST', r.clientAuthToken ? `Connected · controller ${r.controllerUrl}`
          : !sscOk ? 'Connect SSC first'
            : r.storedToken ? 'Token saved but not in this SSC session — click Connect ScanCentral SAST'
              : 'Not connected — click Connect ScanCentral SAST (needs the controller client_auth_token)'),
        item(r.sensors && r.sensors.active > 0, 'Sensors', r.sensors ? `${r.sensors.active} active of ${r.sensors.total}${r.sensors.versions.length ? ' · SAST ' + r.sensors.versions.join(', ') : ''}` : r.sensorError || 'Unknown'))));
  }).catch(e => mount(el, errorBox(e)));
  draw();
  const onChange = () => (el.isConnected ? draw() : window.removeEventListener('acc:connections-changed', onChange));
  window.addEventListener('acc:connections-changed', onChange);
  return el;
}

/** Language / build dropdown from the server's ScanCentral profiles. */
export function profileSelect(name = 'profile', value = 'auto', onchange) {
  const sel = select(name, [{ value: 'auto', label: 'Auto-detect from the code' }], value, { onchange });
  get('/api/sast/profiles').then(list => {
    mount(sel, list.map(p => h('option', { value: p.id }, p.label + (p.available ? '' : p.buildTool === 'mvn' || p.buildTool === 'gradle' ? ' — not installed here, sources only' : ` — needs ${p.needs.join('/')} on the server`))));
    sel.value = value;
    if (onchange) onchange({ target: sel });
  }).catch(() => {});
  return sel;
}

function seg(options, value, onPick) {
  const el = h('div', { class: 'seg full' });
  for (const [id, label, ic] of options) el.appendChild(h('button', { type: 'button', class: value === id ? 'on' : '', onclick: () => onPick(id) }, ic ? icon(ic) : null, label));
  return el;
}

function newScan(body, redraw, preRepo) {
  const progress = h('div', { class: 'upload-progress hidden' }, h('div', { class: 'bar' }, h('span')), h('div', { class: 'small muted msg' }));
  const setProgress = (p, msg) => { progress.classList.remove('hidden'); progress.querySelector('span').style.width = `${Math.round(p * 100)}%`; progress.querySelector('.msg').textContent = msg; };

  // ---- 1. source
  const srcBox = h('div', { class: 'full form' });
  let repos = [];
  const drawSource = () => {
    if (source === 'zip') mount(srcBox, field('Source code (.zip)', h('input', { type: 'file', name: 'zipFile', accept: '.zip', required: true }), 'A ZIP of the project source. Dependencies and build output are not needed.', { full: true }));
    else if (source === 'folder') {
      const info = h('div', { class: 'small muted' }, 'Pick the project root folder. .git, node_modules and IDE folders are skipped; the rest is zipped in your browser and uploaded.');
      const input = h('input', { type: 'file', name: 'folder', webkitdirectory: '', directory: '', multiple: true, required: true, onchange: e => {
        const files = [...e.target.files];
        const size = files.reduce((a, f) => a + f.size, 0);
        info.textContent = files.length ? `${(files[0].webkitRelativePath || '').split('/')[0]} — ${files.length} files, ${(size / 1024 / 1024).toFixed(1)} MB` : 'No folder selected';
      } });
      mount(srcBox, field('Source folder', input, null, { full: true }), h('div', { class: 'full' }, info));
    } else if (source === 'repo') {
      const repoSel = select('repoId', [{ value: '', label: 'Loading imported repositories…' }], '', { required: true });
      const branchSel = select('branch', [{ value: '', label: 'Default branch' }], '');
      const loadBranches = () => {
        const r = repos.find(x => x.id === repoSel.value);
        mount(branchSel, h('option', { value: '' }, r ? `${r.branch || r.defaultBranch} (configured)` : 'Default branch'));
        if (!r) return;
        get(`/api/repos/${r.id}/branches`).then(list => { for (const b of list) if (b !== (r.branch || r.defaultBranch)) branchSel.appendChild(h('option', { value: b }, b)); }).catch(() => {});
      };
      repoSel.addEventListener('change', loadBranches);
      get('/api/repos').then(list => {
        repos = list;
        mount(repoSel, h('option', { value: '' }, list.length ? 'Select a repository…' : 'No repositories imported yet'),
          list.map(r => h('option', { value: r.id }, `${r.provider === 'github' ? 'GitHub' : 'GitLab'} · ${r.fullName}`)));
        if (preRepo && list.some(r => r.id === preRepo)) { repoSel.value = preRepo; loadBranches(); }
      }).catch(e => mount(repoSel, h('option', { value: '' }, e.message)));
      mount(srcBox,
        field('Repository', repoSel, h('span', 'Import repositories from GitHub / GitLab on the ', h('a', { href: '#/repos' }, 'Repositories'), ' page.')),
        field('Branch', branchSel, 'Downloaded through the GitHub / GitLab API — git is not needed on this server.'));
    } else mount(srcBox, field('ScanCentral package (.zip)', h('input', { type: 'file', name: 'pkgFile', accept: '.zip', required: true }), 'Created with "scancentral package" (for example in a CI pipeline). Language options are ignored.', { full: true }));
  };
  drawSource();

  // ---- 2. language
  const langExtra = h('div', { class: 'full form' });
  const onLang = e => {
    const v = e.target.value;
    mount(langExtra,
      v === 'python' ? field('Python version', select('pythonVersion', [{ value: '', label: 'Auto' }, { value: '3', label: 'Python 3' }, { value: '2', label: 'Python 2' }], '')) : null,
      v === 'php' ? field('PHP version', h('input', { name: 'phpVersion', placeholder: 'e.g. 8.2' })) : null,
      ['java-maven', 'java-gradle', 'dotnet', 'msbuild'].includes(v) ? field('Build file', h('input', { name: 'buildFile', placeholder: v === 'java-maven' ? 'pom.xml' : v === 'java-gradle' ? 'build.gradle' : 'MySolution.sln' }), 'Only if it is not at the project root / default name.') : null);
  };
  const langSel = profileSelect('profile', 'auto', onLang);

  // ---- 3. SSC target
  const TARGETS = [['existing', 'Existing application version'], ['new', 'New application version'], ['none', 'Do not publish']];
  const targetSegBox = h('div', { class: 'full' });
  const targetBox = h('div', { class: 'full form' });
  const drawTarget = () => {
    mount(targetSegBox, seg(TARGETS, target, id => { target = id; drawTarget(); }));
    if (target === 'existing') mount(targetBox, field('Application version', avSelect('av'), 'Results are published here when the scan completes.', { full: true }));
    else if (target === 'new') mount(targetBox, field('Application name', h('input', { name: 'appName', required: true, placeholder: 'e.g. payments-service' })),
      field('Version name', h('input', { name: 'versionName', required: true, placeholder: 'e.g. main' }), 'Created in SSC if it does not exist.'));
    else mount(targetBox, h('div', { class: 'small muted full' }, 'The scan runs on ScanCentral only; download the FPR from the ScanCentral SAST scans tab afterwards.'));
  };
  drawTarget();

  const poolSel = select('pool', [{ value: '', label: 'Default pool' }], '');
  get('/api/sast/pools').then(list => { for (const p of list) poolSel.appendChild(h('option', { value: p.uuid || p.name }, p.name || p.uuid)); }).catch(() => {});

  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(form);
    const btn = form.querySelector('[type=submit]');
    await busy(btn, async () => {
      const body = { ...v, avName: avLabel(v.av) };
      if (target !== 'existing') delete body.av;
      if (target !== 'new') { delete body.appName; delete body.versionName; }
      if (source === 'repo') {
        if (!v.repoId) throw new Error('Select a repository');
        return launchJob('/api/jobs/sast-repo', body);
      }
      let file, label;
      if (source === 'folder') {
        const files = form.querySelector('[name=folder]').files;
        if (!files || !files.length) throw new Error('Choose a folder');
        btn.textContent = 'Zipping…';
        const z = await zipFolder(files, { onProgress: (d, t) => setProgress(d / Math.max(t, 1) * 0.3, `Preparing ${(d / 1024 / 1024).toFixed(0)} of ${(t / 1024 / 1024).toFixed(0)} MB…`) });
        label = z.root;
        file = new File([z.blob], `${z.root}.zip`, { type: 'application/zip' });
        if (z.skipped) toast(`${z.skipped} files in .git / node_modules / IDE folders were skipped`, 'info');
      } else {
        file = form.querySelector(source === 'zip' ? '[name=zipFile]' : '[name=pkgFile]').files[0];
        if (!file) throw new Error('Choose a file');
        label = file.name.replace(/\.zip$/i, '');
      }
      btn.textContent = 'Uploading…';
      const base = source === 'folder' ? 0.3 : 0;
      const up = await upload(file, p => setProgress(base + p * (1 - base), `Uploading ${(file.size / 1024 / 1024).toFixed(1)} MB… ${Math.round(p * 100)}%`));
      setProgress(1, 'Uploaded — starting the scan');
      await launchJob('/api/jobs/sast-scancentral', { ...body, sourceType: source === 'package' ? 'package' : 'upload', upload: up.rel, label });
    }).catch(() => {});
  } },
  h('div', { class: 'step-title full' }, h('span', '1'), 'Source code'),
  h('div', { class: 'full' }, seg([['zip', 'Upload ZIP', 'upload'], ['folder', 'Upload folder', 'files'], ['repo', 'GitHub / GitLab', 'link'], ['package', 'ScanCentral package', 'download']], source, id => { source = id; redraw(); })),
  srcBox,
  h('div', { class: 'step-title full' }, h('span', '2'), 'Language and build'),
  field('Language / build tool', langSel, 'Auto-detect reads the files and build files. Maven, Gradle and .NET builds are used only if those tools exist on this server.'),
  h('div', { class: 'field' }, h('label', 'Options'), checkbox('includeTests', 'Include test code', false), checkbox('oss', 'Collect open-source dependencies (Debricked)', false)),
  langExtra,
  h('div', { class: 'step-title full' }, h('span', '3'), 'Results in SSC'),
  targetSegBox, targetBox,
  h('div', { class: 'field' }, h('label', 'Job'), checkbox('wait', 'Wait for the scan to complete', true), checkbox('aviator', 'Run Fortify Aviator audit afterwards', false)),
  h('details', { class: 'full' }, h('summary', 'Advanced'), h('div', { class: 'form', style: { marginTop: '12px' } },
    field('Exclude patterns', h('textarea', { name: 'excludes', placeholder: '**/test/**\n**/*.min.js' }), 'One Ant pattern per line.', { full: true }),
    field('Sensor pool', poolSel),
    field('Sensor version', h('input', { name: 'sensorVersion', placeholder: 'Auto' })),
    field('Scan arguments', h('input', { name: 'scanArgs', placeholder: "'-quick'" }), 'Fortify SAST scan arguments, each in single quotes.'),
    field('Notify e-mail', h('input', { name: 'notify', type: 'email', placeholder: 'appsec@example.com' })))),
  h('div', { class: 'form-actions full' }, progress, h('button', { class: 'btn primary lg', type: 'submit' }, icon('play'), 'Start SAST scan')));

  mount(body, h('div', { class: 'stack' }, readinessBanner(), card('New ScanCentral SAST scan', form, { sub: 'Only scan code you are authorized to test.' })));
}

function scList(body) {
  const list = h('div', loading('Loading ScanCentral SAST scans…'));
  const load = () => get('/api/sast/scans').then(rows => mount(list, dataTable([
    { key: 'token', label: 'Job token', value: r => pick(r, 'jobToken', 'token'), render: r => h('code', pick(r, 'jobToken', 'token')) },
    { key: 'app', label: 'Application version', value: r => [pick(r, 'applicationName', 'sscApplicationName'), pick(r, 'applicationVersionName', 'sscApplicationVersionName')].filter(Boolean).join(':') },
    { key: 'state', label: 'Scan state', value: r => pick(r, 'scanState', 'jobState', 'state'), render: r => statusBadge(pick(r, 'scanState', 'jobState', 'state')) },
    { key: 'publish', label: 'Publish state', value: r => pick(r, 'publishState', 'sscUploadState'), render: r => pick(r, 'publishState', 'sscUploadState') ? statusBadge(pick(r, 'publishState', 'sscUploadState')) : null },
    { key: 'sensor', label: 'Sensor', value: r => pick(r, 'sensorName', 'sensor.hostName', 'assignedSensor') },
    { key: 'submitted', label: 'Submitted', value: r => pick(r, 'jobQueuedTime', 'queuedTime', 'submitTime', 'creationTime'), render: r => fmtDate(pick(r, 'jobQueuedTime', 'queuedTime', 'submitTime', 'creationTime')) },
    { key: 'act', label: '', sortable: false, render: r => h('div', { class: 'row' },
      h('button', { class: 'btn sm', onclick: e => { e.stopPropagation(); showJson('Scan details', r); } }, 'Details'),
      can('scan') && /queue|pend|run/i.test(pick(r, 'scanState', 'jobState', 'state') || '') ? h('button', { class: 'btn sm danger', onclick: async e => {
        e.stopPropagation();
        if (!await confirmDialog('Cancel this ScanCentral SAST scan?', { danger: true, okLabel: 'Cancel scan' })) return;
        await busy(e.target, () => post(`/api/sast/scans/${encodeURIComponent(pick(r, 'jobToken', 'token'))}/cancel`)); toast('Cancel requested', 'ok'); load();
      } }, 'Cancel') : null) },
  ], rows, { rowKey: r => pick(r, 'jobToken', 'token'), defaultSort: 'submitted', defaultDir: -1, empty: 'No ScanCentral SAST scans' }))).catch(e => mount(list, errorBox(e, { retry: load })));
  load();
  mount(body, card('ScanCentral SAST scans', list, { flush: true, actions: h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Refresh') }));
}

function uploadFpr(body) {
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const v = formValues(form);
    const f = form.querySelector('[name=fpr]').files[0];
    const btn = form.querySelector('[type=submit]');
    const progress = form.querySelector('.progress');
    await busy(btn, async () => {
      if (!f) throw new Error('Choose a file');
      const up = await upload(f, p => { progress.textContent = `Uploading… ${Math.round(p * 100)}%`; });
      progress.textContent = '';
      await launchJob('/api/jobs/upload-artifact', { file: up.path, av: v.av, avName: avLabel(v.av), aviator: v.aviator });
    }).catch(() => {});
  } },
  field('Scan results file', h('input', { type: 'file', name: 'fpr', accept: '.fpr,.zip,.xml,.json', required: true }), 'FPR from ScanCentral, Fortify SAST, Audit Workbench or WebInspect.'),
  field('Application version', avSelect('av')),
  h('div', { class: 'field' }, h('label', 'After processing'), checkbox('aviator', 'Run Fortify Aviator SAST audit', false)),
  h('div', { class: 'form-actions' }, h('span', { class: 'progress muted small' }), h('button', { class: 'btn primary', type: 'submit' }, icon('upload'), 'Upload to SSC')));
  mount(body, card('Upload an FPR to SSC', form));
}

function sensors(body) {
  const s = h('div', loading());
  const p = h('div', loading());
  get('/api/sast/sensors').then(rows => mount(s, dataTable([
    { key: 'hostName', label: 'Host', value: r => pick(r, 'hostName', 'name') },
    { key: 'state', label: 'State', value: r => pick(r, 'state', 'status'), render: r => statusBadge(pick(r, 'state', 'status')) },
    { key: 'scaVersion', label: 'Fortify SAST version', value: r => pick(r, 'scaVersion', 'sensorVersion', 'version') },
    { key: 'pool', label: 'Pool', value: r => pick(r, 'sensorPoolName', 'pool.name', 'workerPool') },
    { key: 'ipAddress', label: 'IP' },
    { key: 'lastActivity', label: 'Last seen', value: r => pick(r, 'lastActivity', 'lastSeen'), render: r => fmtDate(pick(r, 'lastActivity', 'lastSeen')) },
  ], rows, { search: false, empty: 'No sensors registered' }))).catch(e => mount(s, errorBox(e)));
  get('/api/sast/pools').then(rows => mount(p, dataTable(autoColumns(rows, 6), rows, { search: false, empty: 'No pools' }))).catch(e => mount(p, errorBox(e)));
  mount(body, h('div', { class: 'stack' }, readinessBanner(), card('ScanCentral SAST sensors', s, { flush: true }), card('Sensor pools', p, { flush: true })));
}
