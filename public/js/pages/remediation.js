import { h, mount, card, pageHead, loading, errorBox, icon, busy, field, select, formValues, dataTable, fmtDate, fmtBytes, toast, confirmDialog } from '../ui.js';
import { get, post, downloadUrl } from '../api.js';
import { can } from '../store.js';
import { avSelect, avLabel, launchJob, recentJobs } from '../components.js';

export function render(root) {
  let selection = 'latest';
  const selExtra = h('div', { class: 'full form' });
  const drawSel = () => mount(selExtra, selection === 'artifact'
    ? field('Artifact ID', h('input', { name: 'artifactId', required: true, placeholder: 'Aviator-processed artifact id' }))
    : field('Only artifacts uploaded since', h('input', { name: 'since', placeholder: 'e.g. 7d, 2w (optional)' })));
  drawSel();

  const run = mode => async () => {
    const v = formValues(form);
    if (!v.av && selection !== 'artifact') return toast('Select an application version', 'error');
    if (mode === 'apply') {
      if (!v.sourceDir) return toast('Enter the source directory to modify', 'error');
      if (!await confirmDialog(`Apply Aviator code fixes to ${v.sourceDir}? Files in that directory will be modified. Make sure it is a clean working copy (e.g. a git branch) so you can review the changes.`, { okLabel: 'Apply fixes', danger: true })) return;
    }
    await launchJob('/api/jobs/remediation', { ...v, selection, mode, avName: avLabel(v.av) });
  };

  const form = h('form', { class: 'form', onsubmit: e => e.preventDefault() },
    field('Application version', avSelect('av')),
    field('Remediations from', select('selection', [{ value: 'latest', label: 'Latest Aviator-audited artifact' }, { value: 'all', label: 'All Aviator-audited artifacts' }, { value: 'artifact', label: 'A specific artifact' }], 'latest', { onchange: e => { selection = e.target.value; drawSel(); } })),
    selExtra,
    field('Source directory (on the server)', h('input', { name: 'sourceDir', placeholder: 'C:\\src\\my-app' }), 'The checked-out code that matches the scanned version. Needed to apply fixes; optional for preview.', { full: true }),
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn', type: 'button', onclick: e => busy(e.currentTarget, run('cache')) }, icon('download'), 'Download remediations cache'),
      h('button', { class: 'btn', type: 'button', onclick: e => busy(e.currentTarget, run('preview')) }, 'Preview fixes'),
      can('apply') ? h('button', { class: 'btn primary', type: 'button', onclick: e => busy(e.currentTarget, run('apply')) }, icon('fix'), 'Apply fixes to source') : null));

  // Cached remediation zips: preview / apply selected issues
  const caches = h('div', loading());
  get('/api/files').then(files => {
    const rows = files.filter(f => f.kind === 'remediations');
    mount(caches, dataTable([
      { key: 'name', label: 'Cache file', render: f => h('a', { href: downloadUrl(f.rel) }, f.name) },
      { key: 'size', label: 'Size', num: true, render: f => fmtBytes(f.size) },
      { key: 'modified', label: 'Downloaded', render: f => fmtDate(f.modified) },
      { key: 'act', label: '', sortable: false, render: f => h('div', { class: 'row' },
        h('button', { class: 'btn sm', onclick: e => busy(e.target, () => launchJob('/api/jobs/remediation', { mode: 'preview', cacheFile: f.rel })) }, 'Preview'),
        can('apply') ? h('button', { class: 'btn sm primary', onclick: e => applyFromCache(e.target, f) }, 'Apply…') : null) },
    ], rows, { search: false, empty: 'No remediation caches yet. Use "Download remediations cache".' }));
  }).catch(e => mount(caches, errorBox(e)));

  mount(root,
    pageHead('Remediation', 'Apply Fortify Aviator code fixes to your source code. Preview them first, then apply all or selected fixes.'),
    h('div', { class: 'stack' },
      h('div', { class: 'alert info' }, h('div', h('b', 'How it works'), '1. Scan and publish to SSC. 2. Run an Aviator SAST audit, which creates fix suggestions. 3. Preview or apply them here. Apply changes files in the given directory, so use a separate branch and review the diff before you merge.')),
      card('Aviator remediations', form),
      card('Remediation caches', caches, { flush: true, sub: 'Download once, then preview or apply selected issues offline.' }),
      recentJobs(j => /^remediation-/.test(j.type), { limit: 10, title: 'Remediation jobs' })));
}

function applyFromCache(btn, f) {
  const ids = h('input', { name: 'issueIds', placeholder: 'Comma-separated issue instance IDs (empty = all)' });
  const dir = h('input', { name: 'sourceDir', required: true, placeholder: 'C:\\src\\my-app' });
  const overlay = h('div', { class: 'overlay' });
  const close = () => overlay.remove();
  const go = h('button', { class: 'btn primary', onclick: () => busy(go, async () => {
    if (!dir.value) throw new Error('Source directory is required');
    const issueIds = ids.value.split(',').map(s => s.trim()).filter(Boolean);
    await launchJob('/api/jobs/remediation', { mode: 'apply', cacheFile: f.rel, sourceDir: dir.value, issueIds });
    close();
  }) }, 'Apply fixes');
  overlay.appendChild(h('div', { class: 'modal' },
    h('div', { class: 'head' }, h('h2', `Apply from ${f.name}`), h('button', { class: 'btn ghost sm', onclick: close }, icon('x'))),
    h('div', { class: 'body stack' }, field('Source directory (on the server)', dir), field('Issue instance IDs', ids, 'Use "Preview" first to see which instance IDs have fixes.'),
      h('div', { class: 'alert warn' }, 'Files in the source directory will be modified.')),
    h('div', { class: 'foot' }, h('button', { class: 'btn', onclick: close }, 'Cancel'), go)));
  document.body.appendChild(overlay);
}
