import { h, mount, card, pageHead, loading, errorBox, dataTable, fmtDate, pick, icon, toast, busy, field, select, checkbox, formValues, confirmDialog, modal } from '../ui.js';
import { get, post } from '../api.js';
import { can } from '../store.js';
import { isExpired } from './dashboard.js';

const changed = () => window.dispatchEvent(new Event('acc:connections-changed'));

// ---------------------------------------------------------------------------
// Shared SSC credential fields (user/password or token). Nothing typed here is stored.
// ---------------------------------------------------------------------------
function sscCredentials(form) {
  let authType = 'password';
  const box = h('div', { class: 'full form' });
  const draw = () => mount(box, authType === 'password'
    ? [field('User name', h('input', { name: 'user', required: true, autocomplete: 'off' })),
      field('Password', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'new-password' }), 'Used once to create an SSC token; not stored by this app.')]
    : [field('SSC token', h('input', { name: 'token', type: 'password', required: true, autocomplete: 'off' }), 'CIToken, AutomationToken or UnifiedLoginToken.', { full: true })]);
  draw();
  return {
    authType: () => authType,
    nodes: [
      h('div', { class: 'field full' }, h('label', 'Authentication'), select('authType', [{ value: 'password', label: 'User name and password' }, { value: 'token', label: 'SSC token' }], 'password', { onchange: e => { authType = e.target.value; draw(); } })),
      box,
    ],
  };
}

/** Dialog: connect (sign in to) SSC. */
export async function connectSsc(onDone) {
  const s = await get('/api/fortify/sessions').catch(() => ({ defaults: {} }));
  const chk = await get('/api/fortify/ssc/check').catch(() => ({}));
  const sc = await get('/api/sast/readiness').catch(() => ({}));
  const cred = sscCredentials();
  let dlg;
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(form.querySelector('[type=submit]'), async () => {
      const r = await post('/api/fortify/ssc/login', { ...formValues(form), authType: cred.authType() });
      toast(r.scanCentral ? 'Connected to SSC (ScanCentral SAST token included)' : 'Connected to SSC', 'ok');
      window.dispatchEvent(new Event('acc:appversions-changed'));
      changed(); dlg.close(); onDone && onDone();
    });
  } },
  field('SSC URL', h('input', { name: 'url', type: 'url', required: true, value: (chk.session && chk.session.sscUrl) || s.defaults.sscUrl || '', placeholder: 'https://ssc.example.com/ssc' }), null, { full: true }),
  ...cred.nodes,
  field('Session lifetime', select('expireIn', ['', '8h', '1d', '3d', '7d'].map(v => ({ value: v, label: v || 'Default (3 days)' })), '')),
  h('div', { class: 'field' }, h('label', 'TLS'), checkbox('insecure', 'Allow self-signed certificates (-k)', false)),
  h('div', { class: 'alert info full' }, sc.storedToken
    ? 'A ScanCentral SAST client auth token is saved on this server — it is added to this SSC session automatically.'
    : 'ScanCentral SAST is connected separately with the "Connect ScanCentral SAST" button.'),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('link'), 'Connect SSC')));
  dlg = modal({ title: `Connect SSC — session "${s.sscSession || 'default'}"`, body: form });
}

/** Dialog: connect ScanCentral SAST (validates the token on the controller, then re-creates the SSC session with it). */
export async function connectScanCentral(onDone) {
  const [s, chk] = await Promise.all([
    get('/api/fortify/sessions').catch(() => ({ defaults: {} })),
    get('/api/fortify/scsast/check').catch(() => ({ controller: {} })),
  ]);
  const settings = await get('/api/admin/settings').then(x => x.settings).catch(() => ({}));
  const cred = sscCredentials();
  let dlg;
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(form.querySelector('[type=submit]'), async () => {
      const r = await post('/api/fortify/scsast/connect', { ...formValues(form), authType: cred.authType() });
      toast(`ScanCentral SAST connected${r.controllerUrl ? ' — ' + r.controllerUrl : ''}`, 'ok');
      window.dispatchEvent(new Event('acc:appversions-changed'));
      changed(); dlg.close(); onDone && onDone();
    });
  } },
  h('div', { class: 'step-title full' }, h('span', '1'), 'ScanCentral SAST controller'),
  field('Client auth token', h('input', { name: 'clientAuthToken', type: 'password', required: !chk.storedToken, autocomplete: 'off', placeholder: chk.storedToken ? 'Saved — leave blank to reuse' : '' }),
    'client_auth_token from the controller\'s config.properties. Checked against the controller, then saved encrypted on this server.', { full: true }),
  field('Controller URL', h('input', { name: 'scSastUrl', value: settings.scSastUrl || '', placeholder: (chk.controller && chk.controller.url) || 'Use the URL configured in SSC' }),
    chk.controller && chk.controller.url ? `Leave blank to use ${chk.controller.url} (from SSC).` : 'Leave blank to use the URL configured in SSC.', { full: true }),
  h('div', { class: 'field full' }, h('label', 'TLS'), checkbox('insecure', 'Allow self-signed certificates on the controller and SSC (-k)', !!settings.scSastInsecure)),
  h('div', { class: 'step-title full' }, h('span', '2'), 'SSC sign-in'),
  h('div', { class: 'alert info full' }, 'fcli attaches ScanCentral SAST to the SSC session, and the token can only be added when the session is created — so sign in to SSC once more here.'),
  field('SSC URL', h('input', { name: 'url', type: 'url', required: true, value: (chk.session && chk.session.sscUrl) || s.defaults.sscUrl || '', placeholder: 'https://ssc.example.com/ssc' }), null, { full: true }),
  ...cred.nodes,
  field('Session lifetime', select('expireIn', ['', '8h', '1d', '3d', '7d'].map(v => ({ value: v, label: v || 'Default (3 days)' })), '')),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('sast'), 'Connect ScanCentral SAST')));
  dlg = modal({ title: 'Connect ScanCentral SAST', body: form, wide: true });
}

/** Dialog: connect Fortify Aviator. */
export async function connectAviator(onDone) {
  const s = await get('/api/fortify/sessions').catch(() => ({ defaults: {} }));
  let dlg;
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    await busy(form.querySelector('[type=submit]'), async () => {
      await post('/api/fortify/aviator/login', formValues(form)); toast('Connected to Fortify Aviator', 'ok'); changed(); dlg.close(); onDone && onDone();
    });
  } },
  field('Aviator URL', h('input', { name: 'url', type: 'url', required: true, value: s.defaults.aviatorUrl || '' }), null, { full: true }),
  field('Access token', h('input', { name: 'token', type: 'password', required: true, autocomplete: 'off' }), 'Aviator user access token. Passed to fcli through an environment variable, never on the command line.', { full: true }),
  h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit' }, icon('aviator'), 'Connect Aviator')));
  dlg = modal({ title: `Connect Fortify Aviator — session "${s.avSession || 'default'}"`, body: form });
}

// ---------------------------------------------------------------------------
// Status cards
// ---------------------------------------------------------------------------
const line = (ok, label, detail) => h('div', { class: `ready-item ${ok === true ? 'ok' : ok === null ? 'na' : 'off'}` }, h('i'), h('div', h('b', label), detail ? h('div', { class: 'small muted' }, detail) : null));
const pill = (state) => state === 'checking' ? h('span', { class: 'badge run' }, 'Checking…')
  : state === 'ok' ? h('span', { class: 'badge ok' }, 'Connected')
    : state === 'warn' ? h('span', { class: 'badge warn' }, 'Connected — attention')
      : h('span', { class: 'badge fail' }, 'Not connected');

function connCard({ title, logo, sub, check, renderChecks, actions }) {
  const head = h('div', { class: 'conn-head' });
  const body = h('div', { class: 'conn-checks' });
  const foot = h('div', { class: 'conn-actions' });
  const el = h('section', { class: 'card conn-card' }, h('div', { class: 'body' }, head, body, foot));
  const run = async () => {
    mount(head, h('div', { class: 'conn-logo' }, icon(logo)), h('div', { class: 'grow' }, h('h2', title), h('div', { class: 'small muted' }, sub)), pill('checking'));
    mount(body, loading('Checking…'));
    el.className = 'card conn-card';
    let r;
    try { r = await check(); } catch (e) { r = { error: e.message }; }
    const { state, lines, error } = renderChecks(r);
    el.className = `card conn-card ${state}`;
    mount(head, h('div', { class: 'conn-logo' }, icon(logo)), h('div', { class: 'grow' }, h('h2', title), h('div', { class: 'small muted' }, sub)), pill(state));
    mount(body, h('div', { class: 'conn-lines' }, lines), error ? h('div', { class: `alert ${state === 'ok' ? 'info' : 'warn'}` }, error) : null,
      h('div', { class: 'small muted' }, `Checked ${new Date().toLocaleTimeString()}${r && r.ms ? ` · ${r.ms} ms` : ''}`));
    mount(foot, actions(r, run), h('button', { class: 'btn', onclick: e => busy(e.currentTarget, run) }, icon('refresh'), 'Check'));
  };
  run();
  return { el, run };
}

export function render(root) {
  const admin = can('admin');
  const sessions = h('div', loading());
  const loadSessions = () => get('/api/fortify/sessions').then(s => {
    const rows = [...s.ssc.map(x => ({ ...x, product: 'SSC / ScanCentral SAST' })), ...s.aviator.map(x => ({ ...x, product: 'Aviator' }))];
    mount(sessions, h('div',
      s.sscError || s.aviatorError ? h('div', { class: 'alert warn', style: { margin: '12px' } }, [s.sscError, s.aviatorError].filter(Boolean).join(' · ')) : null,
      dataTable([
        { key: 'product', label: 'Product' },
        { key: 'name', label: 'Session', render: r => h('span', h('b', r.name), (r.product === 'Aviator' ? r.name === s.avSession : r.name === s.sscSession) ? h('span', { class: 'badge plain run', style: { marginLeft: '6px' } }, 'used by this app') : null) },
        { key: 'url', label: 'URL', value: r => pick(r, 'url', 'urlDescriptor'), render: r => h('span', { class: 'pre-line small' }, pick(r, 'url', 'urlDescriptor')) },
        { key: 'created', label: 'Created', render: r => fmtDate(pick(r, 'created', 'createdDate')) },
        { key: 'expires', label: 'Expires', render: r => fmtDate(pick(r, 'expires', 'expiryDate')) },
        { key: 'state', label: 'State', render: r => isExpired(r) ? h('span', { class: 'badge fail' }, 'Expired') : h('span', { class: 'badge ok' }, 'Active') },
      ], rows, { search: false, empty: 'No fcli sessions on this server' })));
  }).catch(e => mount(sessions, errorBox(e, { retry: loadSessions })));

  let cards = [];
  const refreshAll = () => { cards.forEach(c => c.run()); loadSessions(); };

  const sscCard = connCard({
    title: 'Fortify SSC', logo: 'shield', sub: 'Applications, issues, audit, reports and FPR uploads',
    check: () => get('/api/fortify/ssc/check'),
    renderChecks: r => {
      const s = r.session;
      return {
        state: r.connected ? 'ok' : 'off',
        error: r.error,
        lines: [
          line(!!(s && !s.expired), 'Session', !s ? 'Not signed in' : s.expired ? `Expired ${s.expires}` : `"${s.name}" valid until ${s.expires}`),
          line(s ? !!s.sscUrl : false, 'Server', s && s.sscUrl ? s.sscUrl : '—'),
          line(!!r.api, 'REST API', r.api ? 'Responding to this session' : s && !s.expired ? 'Not responding' : 'Not checked'),
        ],
      };
    },
    actions: (r, rerun) => admin ? [
      h('button', { class: 'btn primary', onclick: () => connectSsc(refreshAll) }, icon('link'), r.connected ? 'Reconnect SSC' : 'Connect SSC'),
      r.session ? h('button', { class: 'btn danger', onclick: async e => {
        if (!await confirmDialog('Sign out of SSC? This also disconnects ScanCentral SAST (it uses the SSC session), and running scans that publish to SSC may fail.', { danger: true, okLabel: 'Sign out' })) return;
        await busy(e.currentTarget, () => post('/api/fortify/ssc/logout')); toast('Signed out of SSC', 'ok'); changed(); refreshAll();
      } }, 'Sign out') : null,
    ] : [],
  });

  const scCard = connCard({
    title: 'ScanCentral SAST', logo: 'sast', sub: 'Remote SAST scans on ScanCentral sensors (uses the SSC session)',
    check: () => get('/api/fortify/scsast/check'),
    renderChecks: r => {
      const c = r.controller || {};
      const sessOk = !!(r.session && !r.session.expired);
      return {
        state: r.ready ? 'ok' : r.connected ? 'warn' : 'off',
        error: r.error,
        lines: [
          line(sessOk, 'SSC session', sessOk ? 'Valid' : 'Connect SSC first'),
          line(!!c.reachable, 'Controller', c.url ? `${c.url}${c.version ? ' · v' + c.version : ''}${c.reachable ? '' : ' · unreachable'}` : 'Unknown — set it in SSC or in the connect dialog'),
          line(r.tokenInSession && c.token !== 'invalid', 'Client auth token',
            c.token === 'invalid' ? 'Rejected by the controller'
              : r.tokenInSession ? `Active in the SSC session${c.token === 'valid' ? ' · accepted by the controller' : ''}`
                : r.storedToken ? 'Saved, but not in the current SSC session' : 'Missing'),
          line(!!(r.sensors && r.sensors.active), 'Sensors', r.sensors ? `${r.sensors.active} active of ${r.sensors.total}` : r.sensorError || 'Not checked'),
        ],
      };
    },
    actions: r => admin ? [
      h('button', { class: 'btn primary', onclick: () => connectScanCentral(refreshAll) }, icon('sast'), r.connected ? 'Reconnect ScanCentral SAST' : 'Connect ScanCentral SAST'),
      r.storedToken ? h('button', { class: 'btn danger', onclick: async e => {
        if (!await confirmDialog('Remove the saved ScanCentral SAST client auth token from this server? The current SSC session keeps ScanCentral access until it is re-created.', { danger: true, okLabel: 'Forget token' })) return;
        await busy(e.currentTarget, () => post('/api/fortify/scsast/forget')); toast('Saved token removed', 'ok'); refreshAll();
      } }, 'Forget token') : null,
    ] : [],
  });

  const avCard = connCard({
    title: 'Fortify Aviator', logo: 'aviator', sub: 'AI audit and remediation guidance',
    check: () => get('/api/fortify/sessions').then(s => {
      const sess = (s.aviator || []).find(x => x.name === s.avSession);
      return { session: sess, error: s.aviatorError };
    }),
    renderChecks: r => {
      const s = r.session;
      const ok = !!(s && !isExpired(s));
      return {
        state: ok ? 'ok' : 'off',
        error: ok ? null : r.error || (s ? 'The Aviator session has expired — reconnect.' : 'Not signed in to Aviator (optional — needed for AI audit).'),
        lines: [
          line(ok, 'Session', !s ? 'Not signed in' : isExpired(s) ? 'Expired' : `"${s.name}" valid until ${fmtDate(pick(s, 'expires', 'expiryDate'))}`),
          line(s ? true : false, 'Server', s ? pick(s, 'url', 'urlDescriptor') : '—'),
        ],
      };
    },
    actions: r => admin ? [
      h('button', { class: 'btn primary', onclick: () => connectAviator(refreshAll) }, icon('aviator'), r.session ? 'Reconnect Aviator' : 'Connect Aviator'),
      r.session ? h('button', { class: 'btn danger', onclick: async e => {
        if (!await confirmDialog('Sign out of Fortify Aviator?', { danger: true, okLabel: 'Sign out' })) return;
        await busy(e.currentTarget, () => post('/api/fortify/aviator/logout')); toast('Signed out of Aviator', 'ok'); refreshAll();
      } }, 'Sign out') : null,
    ] : [],
  });
  cards = [sscCard, scCard, avCard];

  loadSessions();
  mount(root,
    pageHead('Fortify connections', 'Each Fortify product is connected separately. Users sign in to this app; the app works with Fortify as a service account through fcli.',
      h('button', { class: 'btn', onclick: refreshAll }, icon('refresh'), 'Check all')),
    h('div', { class: 'stack' },
      admin ? null : h('div', { class: 'alert info' }, 'Only administrators can connect or disconnect Fortify products.'),
      h('div', { class: 'conn-grid' }, sscCard.el, scCard.el, avCard.el),
      card('fcli sessions on this server', sessions, { flush: true })));
}
