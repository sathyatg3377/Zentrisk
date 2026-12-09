// Small DOM toolkit: element builder, tables, modals, toasts, badges, charts.

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) { children.unshift(attrs); attrs = null; }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value' && 'value' in el) el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'required' || k === 'multiple') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

export const $ = (sel, root = document) => root.querySelector(sel);
export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
export function mount(el, ...children) { clear(el); append(el, children); return el; }

export function get(obj, path) {
  if (!obj || !path) return undefined;
  return path.split('.').reduce((o, k) => (o === null || o === undefined ? undefined : o[k]), obj);
}
export function pick(obj, ...paths) {
  for (const p of paths) { const v = get(obj, p); if (v !== undefined && v !== null && v !== '') return v; }
  return undefined;
}

// ---------- formatting ----------
export function fmtDate(v) {
  if (v === undefined || v === null || v === '') return '—';
  const d = typeof v === 'number' ? new Date(v) : new Date(String(v));
  if (isNaN(d)) return String(v);
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}
export function fmtAgo(ms) {
  if (!ms) return '—';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
export function fmtDuration(ms) {
  if (ms === null || ms === undefined) return '—';
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}
export function fmtBytes(n) {
  if (!n && n !== 0) return '—';
  const u = ['B', 'KB', 'MB', 'GB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
export const fmtNum = n => (n === undefined || n === null || n === '' ? '—' : Number(n).toLocaleString());

/** Convert an HTML snippet from SSC into safe plain text (never inserted as HTML). */
export function htmlToText(html) {
  if (!html) return '';
  const prepared = String(html).replace(/<\/(Paragraph|p|div|li|AltParagraph)>/gi, '\n\n').replace(/<br\s*\/?>/gi, '\n').replace(/<li>/gi, '• ');
  const doc = new DOMParser().parseFromString(prepared, 'text/html');
  return (doc.body.textContent || '').replace(/\n{3,}/g, '\n\n').trim();
}

// ---------- badges ----------
const PRIO = { critical: 'crit', high: 'high', medium: 'med', low: 'low' };
export const PRIO_COLORS = { Critical: 'var(--crit)', High: 'var(--high)', Medium: 'var(--med)', Low: 'var(--low)' };
export function prioBadge(p) { return p ? h('span', { class: `badge ${PRIO[String(p).toLowerCase()] || 'low'}` }, p) : h('span', { class: 'muted' }, '—'); }

export function statusBadge(s) {
  const v = String(s || 'unknown');
  const l = v.toLowerCase();
  let cls = 'low';
  if (/(succe|complete|processed|finished|ok|pass|active|true|valid|published|approved)/.test(l) && !/(not|un|fail)/.test(l)) cls = 'ok';
  else if (/(run|progress|queue|pending|scanning|crawl|audit|upload|wait|start|processing)/.test(l)) cls = 'run';
  else if (/(fail|error|fault|cancel|interrupt|abort|expired|denied|reject|stopped)/.test(l)) cls = 'fail';
  else if (/(pause|warn|requires|attention)/.test(l)) cls = 'warn';
  return h('span', { class: `badge ${cls}` }, v);
}

export function badge(text, cls = '') { return h('span', { class: `badge plain ${cls}` }, text); }

// ---------- icons ----------
const ICONS = {
  back: 'M19 12H5M12 19l-7-7 7-7',
  ext: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14L21 3',
  code: 'M16 18l6-6-6-6M8 6l-6 6 6 6',
  flow: 'M5 3v12M5 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19 9c0 6-14 3-14 9',
  dashboard: 'M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z',
  apps: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
  audit: 'M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11',
  sast: 'M16 18l6-6-6-6M8 6l-6 6 6 6',
  dast: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20',
  aviator: 'M12 2l2.4 7.4H22l-6.2 4.5 2.4 7.4L12 16.8l-6.2 4.5 2.4-7.4L2 9.4h7.6z',
  fix: 'M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z',
  report: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M16 13H8M16 17H8M10 9H8',
  jobs: 'M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83',
  console: 'M4 17l6-6-6-6M12 19h8',
  link: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71',
  users: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  refresh: 'M23 4v6h-6M1 20v-6h6M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15',
  plus: 'M12 5v14M5 12h14',
  play: 'M5 3l14 9-14 9V3z',
  upload: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12',
  download: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3',
  x: 'M18 6L6 18M6 6l12 12',
  menu: 'M3 12h18M3 6h18M3 18h18',
  files: 'M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM13 2v7h7',
  log: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35',
  bell: 'M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0',
};
export function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', ICONS[name] || ICONS.shield);
  svg.appendChild(p);
  return svg;
}

// ---------- feedback ----------
export function toast(msg, type = 'info', ms = 4500) {
  const el = h('div', { class: `toast ${type}`, role: 'status' }, msg);
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => el.remove(), ms);
}

export function loading(text = 'Loading…') { return h('div', { class: 'loading' }, h('div', { class: 'spinner' }), text); }

export function errorBox(err, { retry, title } = {}) {
  const needsLogin = err && err.needsLogin;
  return h('div', { class: 'alert error' },
    h('div', { class: 'grow' },
      h('b', title || (needsLogin ? 'Fortify session not available' : 'Something went wrong')),
      h('div', err && err.message ? err.message : String(err)),
      needsLogin ? h('div', { class: 'small' }, 'An administrator can sign in to SSC / Aviator on the ', h('a', { href: '#/connections' }, 'Fortify Connections'), ' page.') : null,
      err && err.output ? h('details', h('summary', 'fcli output'), h('pre', err.output)) : null),
    retry ? h('button', { class: 'btn sm', onclick: retry }, 'Retry') : null);
}

export function empty(title, text) { return h('div', { class: 'empty' }, h('b', title), text || ''); }

export function modal({ title, body, actions = [], wide = false, onClose }) {
  const close = () => { overlay.remove(); document.removeEventListener('keydown', onKey); onClose && onClose(); };
  const onKey = e => { if (e.key === 'Escape') close(); };
  const overlay = h('div', { class: 'overlay', onclick: e => { if (e.target === overlay) close(); } },
    h('div', { class: `modal ${wide ? 'wide' : ''}`, role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'head' }, h('h2', title), h('button', { class: 'btn ghost sm', onclick: close, 'aria-label': 'Close' }, icon('x'))),
      h('div', { class: 'body' }, body),
      actions.length ? h('div', { class: 'foot' }, actions.map(a => h('button', { class: `btn ${a.class || ''}`, onclick: () => a.onClick(close) }, a.label))) : null));
  document.body.appendChild(overlay);
  document.addEventListener('keydown', onKey);
  const firstInput = overlay.querySelector('input, select, textarea');
  if (firstInput) setTimeout(() => firstInput.focus(), 30);
  return { close, el: overlay };
}

export function confirmDialog(message, { title = 'Please confirm', okLabel = 'Confirm', danger = false } = {}) {
  return new Promise(resolve => {
    let done = false;
    const finish = v => { if (!done) { done = true; resolve(v); } };
    modal({
      title, body: h('p', message), onClose: () => finish(false),
      actions: [
        { label: 'Cancel', onClick: c => { finish(false); c(); } },
        { label: okLabel, class: danger ? 'danger' : 'primary', onClick: c => { finish(true); c(); } },
      ],
    });
  });
}

export function showJson(title, data) {
  modal({ title, wide: true, body: h('pre', { class: 'console' }, JSON.stringify(data, null, 2)) });
}

// ---------- layout ----------
export function card(title, body, { actions, sub, flush = false, cls = '' } = {}) {
  return h('section', { class: `card ${cls}` },
    title ? h('div', { class: 'head' }, h('div', h('h2', title), sub ? h('div', { class: 'sub' }, sub) : null), actions ? h('div', { class: 'row' }, actions) : null) : null,
    h('div', { class: `body ${flush ? 'flush' : ''}` }, body));
}

export function pageHead(title, desc, actions) {
  return h('div', { class: 'page-head' }, h('div', h('h1', title), desc ? h('p', desc) : null), actions ? h('div', { class: 'row' }, actions) : null);
}

export function tabs(items, active, onChange) {
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  for (const it of items) {
    if (it.hidden) continue;
    bar.appendChild(h('button', { class: it.id === active ? 'on' : '', role: 'tab', 'aria-selected': String(it.id === active), onclick: () => onChange(it.id) }, it.label));
  }
  return bar;
}

export function kv(pairs) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of pairs) {
    if (v === undefined || v === null || v === '') continue;
    dl.appendChild(h('dt', k));
    dl.appendChild(h('dd', v instanceof Node ? v : String(v)));
  }
  return dl;
}

// ---------- forms ----------
export function field(label, input, hint, { full = false } = {}) {
  return h('div', { class: `field ${full ? 'full' : ''}` }, h('label', label), input, hint ? h('div', { class: 'hint' }, hint) : null);
}
export function select(name, options, value, attrs = {}) {
  const el = h('select', { name, ...attrs });
  for (const o of options) {
    const opt = typeof o === 'object' ? o : { value: o, label: o };
    el.appendChild(h('option', { value: opt.value, selected: String(opt.value) === String(value ?? '') }, opt.label));
  }
  return el;
}
export function checkbox(name, label, checked = false) {
  return h('label', { class: 'check' }, h('input', { type: 'checkbox', name, checked }), label);
}
export function formValues(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === 'checkbox') out[el.name] = el.checked;
    else if (el.type === 'radio') { if (el.checked) out[el.name] = el.value; }
    else out[el.name] = el.value;
  }
  return out;
}

/** Run an async action while disabling a button and showing errors as toasts. */
export async function busy(btn, fn) {
  const label = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Working…'; }
  try { return await fn(); }
  catch (e) { toast(e.message || String(e), 'error', 8000); throw e; }
  finally { if (btn) { btn.disabled = false; btn.textContent = label; } }
}

// ---------- data table ----------
/**
 * columns: [{ key, label, render?(row), value?(row), num?, sortable?(default true), width? }]
 * options: { rows, search=true, pageSize=50, onRowClick, rowKey, selectable, onSelect, empty, toolbar }
 */
export function dataTable(columns, rows, opts = {}) {
  const state = { q: '', sort: opts.defaultSort || null, dir: opts.defaultDir || 1, page: 0, selected: new Set(), active: null };
  const pageSize = opts.pageSize || 50;
  const val = (c, r) => (c.value ? c.value(r) : get(r, c.key));
  const root = h('div');
  const tools = h('div', { class: 'table-tools' });
  const wrap = h('div', { class: 'table-wrap' });
  const pager = h('div', { class: 'pager' });
  let searchInput = null;
  if (opts.search !== false) {
    searchInput = h('input', { type: 'search', placeholder: opts.searchPlaceholder || 'Filter…', 'aria-label': 'Filter rows', oninput: e => { state.q = e.target.value.toLowerCase(); state.page = 0; render(); } });
    tools.appendChild(searchInput);
  }
  if (opts.toolbar) for (const t of [].concat(opts.toolbar)) tools.appendChild(t);
  const countEl = h('span', { class: 'muted small', style: { marginLeft: 'auto' } });
  tools.appendChild(countEl);
  if (opts.search !== false || opts.toolbar) root.appendChild(tools);
  root.append(wrap, pager);

  function filtered() {
    let list = rows;
    if (opts.filter) list = list.filter(opts.filter);
    if (state.q) list = list.filter(r => columns.some(c => { const v = val(c, r); return v !== undefined && v !== null && String(v).toLowerCase().includes(state.q); }) || (opts.searchText && opts.searchText(r).toLowerCase().includes(state.q)));
    if (state.sort) {
      const c = columns.find(x => x.key === state.sort);
      if (c) list = [...list].sort((a, b) => {
        const x = val(c, a), y = val(c, b);
        if (x === y) return 0; if (x === undefined || x === null) return 1; if (y === undefined || y === null) return -1;
        return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * state.dir;
      });
    }
    return list;
  }

  function render() {
    const list = filtered();
    const pages = Math.max(1, Math.ceil(list.length / pageSize));
    if (state.page >= pages) state.page = pages - 1;
    const slice = list.slice(state.page * pageSize, (state.page + 1) * pageSize);
    countEl.textContent = `${list.length.toLocaleString()} of ${rows.length.toLocaleString()}`;
    const thead = h('thead', h('tr',
      opts.selectable ? h('th', { style: { width: '34px' } }, h('input', { type: 'checkbox', 'aria-label': 'Select all', checked: slice.length > 0 && slice.every(r => state.selected.has(key(r))), onclick: e => { e.stopPropagation(); for (const r of slice) e.target.checked ? state.selected.add(key(r)) : state.selected.delete(key(r)); emitSel(); render(); } })) : null,
      columns.map(c => h('th', {
        class: `${c.sortable === false ? '' : 'sortable'} ${c.num ? 'num' : ''}`, style: c.width ? { width: c.width } : null,
        onclick: c.sortable === false ? null : () => { if (state.sort === c.key) state.dir *= -1; else { state.sort = c.key; state.dir = 1; } render(); },
      }, c.label, state.sort === c.key ? (state.dir > 0 ? ' ▲' : ' ▼') : ''))));
    const tbody = h('tbody');
    for (const r of slice) {
      const k = key(r);
      const tr = h('tr', { class: `${opts.onRowClick ? 'clickable' : ''} ${state.active === k || state.selected.has(k) ? 'selected' : ''}`, onclick: opts.onRowClick ? () => { state.active = k; opts.onRowClick(r); render(); } : null },
        opts.selectable ? h('td', { onclick: e => e.stopPropagation() }, h('input', { type: 'checkbox', 'aria-label': 'Select row', checked: state.selected.has(k), onchange: e => { e.target.checked ? state.selected.add(k) : state.selected.delete(k); emitSel(); render(); } })) : null,
        columns.map(c => { const v = c.render ? c.render(r) : val(c, r); return h('td', { class: c.num ? 'num' : '' }, v === undefined || v === null || v === '' ? h('span', { class: 'muted' }, '—') : v); }));
      tbody.appendChild(tr);
    }
    mount(wrap, list.length ? h('table', { class: 'data' }, thead, tbody) : (opts.emptyEl ? opts.emptyEl() : empty(opts.empty || 'No records', state.q ? 'No rows match the filter.' : '')));
    mount(pager, pages > 1 ? [
      h('span', `Page ${state.page + 1} of ${pages}`),
      h('div', { class: 'row' },
        h('button', { class: 'btn sm', disabled: state.page === 0, onclick: () => { state.page--; render(); } }, 'Previous'),
        h('button', { class: 'btn sm', disabled: state.page >= pages - 1, onclick: () => { state.page++; render(); } }, 'Next')),
    ] : []);
    if (pages <= 1) pager.classList.add('hidden'); else pager.classList.remove('hidden');
  }
  function key(r) { return String(opts.rowKey ? opts.rowKey(r) : (r.id ?? JSON.stringify(r))); }
  function emitSel() { if (opts.onSelect) opts.onSelect(rows.filter(r => state.selected.has(key(r)))); }

  render();
  root.update = newRows => { rows = newRows; const keys = new Set(rows.map(key)); for (const k of [...state.selected]) if (!keys.has(k)) state.selected.delete(k); render(); emitSel(); };
  root.rerender = render;
  root.clearSelection = () => { state.selected.clear(); emitSel(); render(); };
  root.visibleRows = () => filtered();
  root.setQuery = q => { state.q = q.toLowerCase(); if (searchInput) searchInput.value = q; render(); };
  return root;
}

/** Auto-generate columns for an arbitrary list of JSON records (used for generic fcli output). */
export function autoColumns(rows, max = 8) {
  const keys = [];
  for (const r of rows.slice(0, 20)) for (const [k, v] of Object.entries(r || {})) {
    if (keys.includes(k) || (v !== null && typeof v === 'object')) continue;
    keys.push(k);
  }
  return keys.slice(0, max).map(k => ({ key: k, label: k.replace(/([a-z])([A-Z])/g, '$1 $2') }));
}

// ---------- charts ----------
export function stackedBar(segments) {
  const total = segments.reduce((a, s) => a + (s.value || 0), 0);
  const bar = h('div', { class: 'prio-bar', role: 'img', 'aria-label': segments.map(s => `${s.label}: ${s.value}`).join(', ') });
  for (const s of segments) if (s.value) bar.appendChild(h('span', { style: { width: `${(s.value / total) * 100}%`, background: s.color }, title: `${s.label}: ${s.value}` }));
  const legend = h('div', { class: 'legend' }, segments.map(s => h('span', h('i', { style: { background: s.color } }), `${s.label} `, h('b', fmtNum(s.value)))));
  return h('div', bar, legend);
}

export function barChart(items, { height = 180 } = {}) {
  const max = Math.max(1, ...items.map(i => i.value || 0));
  const NS = 'http://www.w3.org/2000/svg';
  const w = Math.max(320, items.length * 70);
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${w} ${height + 40}`);
  svg.setAttribute('width', '100%');
  svg.setAttribute('role', 'img');
  const bw = Math.min(46, (w / items.length) * 0.55);
  items.forEach((it, i) => {
    const x = (w / items.length) * i + (w / items.length - bw) / 2;
    const bh = ((it.value || 0) / max) * (height - 20);
    const rect = document.createElementNS(NS, 'rect');
    rect.setAttribute('x', x); rect.setAttribute('y', height - bh); rect.setAttribute('width', bw); rect.setAttribute('height', Math.max(bh, 1)); rect.setAttribute('rx', 4);
    rect.setAttribute('fill', it.color || 'var(--primary)');
    const title = document.createElementNS(NS, 'title'); title.textContent = `${it.label}: ${it.value}`; rect.appendChild(title);
    const t = document.createElementNS(NS, 'text');
    t.setAttribute('x', x + bw / 2); t.setAttribute('y', height - bh - 6); t.setAttribute('text-anchor', 'middle'); t.setAttribute('font-size', '13'); t.setAttribute('font-weight', '650'); t.setAttribute('fill', 'currentColor');
    t.textContent = fmtNum(it.value);
    const l = document.createElementNS(NS, 'text');
    l.setAttribute('x', x + bw / 2); l.setAttribute('y', height + 22); l.setAttribute('text-anchor', 'middle'); l.setAttribute('font-size', '12'); l.setAttribute('fill', 'currentColor'); l.setAttribute('opacity', '.7');
    l.textContent = it.label.length > 12 ? it.label.slice(0, 11) + '…' : it.label;
    svg.append(rect, t, l);
  });
  return svg;
}

// ---------- rich text (sanitized subset of SSC rule HTML) ----------
const RICH_TAGS = new Set(['B', 'STRONG', 'I', 'EM', 'U', 'BR', 'P', 'PRE', 'CODE', 'UL', 'OL', 'LI', 'SPAN', 'DIV', 'TABLE', 'TR', 'TD', 'TH', 'TBODY', 'THEAD', 'H1', 'H2', 'H3', 'H4', 'A']);
/** Render untrusted rule/description HTML as safe DOM: whitelisted tags, no attributes except safe links. */
export function richText(html) {
  const out = h('div', { class: 'rich' });
  if (!html) return out;
  const doc = new DOMParser().parseFromString(`<div>${String(html)}</div>`, 'text/html');
  const walk = (src, dst) => {
    for (const n of src.childNodes) {
      if (n.nodeType === 3) { dst.appendChild(document.createTextNode(n.textContent)); continue; }
      if (n.nodeType !== 1) continue;
      const tag = n.tagName;
      if (!RICH_TAGS.has(tag)) { walk(n, dst); continue; }
      let el;
      if (tag === 'A') {
        const raw = (n.getAttribute('href') || '').replace(/^event:loc=/, '');
        el = /^https?:\/\//i.test(raw) ? h('a', { href: raw, target: '_blank', rel: 'noopener noreferrer' }) : h('span');
      } else if (tag === 'SPAN' && /\bcode\b/.test(n.getAttribute('class') || '')) {
        el = h(/\n/.test(n.textContent) ? 'pre' : 'code', { class: 'snippet' });
      } else el = document.createElement(tag.toLowerCase());
      walk(n, el);
      dst.appendChild(el);
    }
  };
  walk(doc.body.firstChild, out);
  return out;
}

/** Source code view with line numbers; highlights `line` and scrolls it into view. */
export function codeView(content, { line, context = 0, path } = {}) {
  const lines = String(content || '').replace(/\r\n/g, '\n').split('\n');
  let from = 1, to = lines.length;
  if (context && line) { from = Math.max(1, line - context); to = Math.min(lines.length, line + context); }
  const body = h('div', { class: 'code-body' });
  for (let i = from; i <= to; i++) {
    body.appendChild(h('div', { class: `code-line ${i === line ? 'hit' : ''}`, dataset: { line: String(i) } },
      h('span', { class: 'ln' }, String(i)), h('span', { class: 'lc' }, lines[i - 1] || ' ')));
  }
  const view = h('div', { class: 'code-view' }, path ? h('div', { class: 'code-head' }, icon('files'), h('span', { class: 'mono' }, path), line ? h('span', { class: 'muted small' }, `line ${line}`) : null) : null, body);
  if (line) setTimeout(() => { const hit = body.querySelector('.hit'); if (hit) body.scrollTop = hit.offsetTop - body.clientHeight / 3; }, 30);
  return view;
}
