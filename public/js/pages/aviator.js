import { h, mount, card, pageHead, loading, errorBox, icon, busy, field, select, checkbox, formValues, kv, fmtDate, pick } from '../ui.js';
import { get } from '../api.js';
import { can } from '../store.js';
import { avSelect, avLabel, launchJob, recentJobs } from '../components.js';
import { isExpired } from './dashboard.js';

const OPS = [
  { id: 'audit-sast', title: 'Audit SAST findings', desc: 'Aviator reviews each SAST issue, predicts whether it is exploitable or not an issue, adds an explanation and a suggested code fix, and uploads the audited FPR to SSC.' },
  { id: 'audit-dast', title: 'Audit DAST findings', desc: 'Aviator triages DAST (WebInspect / ScanCentral DAST) findings in the application version.' },
  { id: 'correlate', title: 'Correlate SAST ↔ DAST', desc: 'Links static and dynamic findings that describe the same weakness, to prioritize confirmed, exploitable issues.' },
  { id: 'test-quota', title: 'Check Aviator quota', desc: 'Checks whether the open issues fit in your remaining Aviator quota, without auditing anything.' },
  { id: 'prepare', title: 'Prepare SSC for Aviator', desc: 'One-time setup: creates the Aviator custom tags and adds them to the issue template of this application version.' },
];

let op = 'audit-sast';

export function render(root) {
  const status = h('div', loading());
  get('/api/fortify/sessions').then(s => {
    const av = s.aviator.find(x => x.name === s.avSession);
    mount(status, av ? h('div', { class: 'row between' },
      kv([['Session', av.name], ['URL', pick(av, 'url', 'urlDescriptor')], ['Expires', fmtDate(pick(av, 'expires', 'expiryDate'))]]),
      isExpired(av) ? h('span', { class: 'badge fail' }, 'Expired') : h('span', { class: 'badge ok' }, 'Connected'))
      : h('div', { class: 'alert warn' }, h('div', { class: 'grow' }, h('b', 'No Fortify Aviator session'), `An administrator must sign in to Aviator (session "${s.avSession}") on the `, h('a', { href: '#/connections' }, 'Fortify Connections'), ' page.')));
  }).catch(e => mount(status, errorBox(e)));

  const formBox = h('div');
  const drawForm = () => {
    const def = OPS.find(o => o.id === op);
    const opPicker = h('div', { class: 'chips' }, OPS.map(o => h('button', { type: 'button', class: `chip ${o.id === op ? 'on' : ''}`, onclick: () => { op = o.id; drawForm(); } }, o.title)));
    const sastOpts = op === 'audit-sast' || op === 'test-quota';
    const form = h('form', { class: 'form', onsubmit: async e => {
      e.preventDefault();
      const v = formValues(form);
      await busy(form.querySelector('[type=submit]'), () => launchJob('/api/jobs/aviator', { ...v, op, avName: avLabel(v.av) }));
    } },
    h('div', { class: 'full' }, opPicker),
    h('div', { class: 'alert info full' }, h('div', h('b', def.title), def.desc)),
    field('Application version', avSelect('av')),
    op !== 'prepare' ? field('Aviator application name', h('input', { name: 'app', placeholder: 'Defaults to the SSC application / build ID' }), 'Aviator app used for quota and entitlement.') : h('div'),
    sastOpts ? field('Filter set', h('input', { name: 'filterset', placeholder: 'Default filter set' })) : null,
    sastOpts ? field('Folders', h('input', { name: 'folders', placeholder: 'e.g. Critical,High' }), 'Audit only these folders of the filter set.') : null,
    op === 'audit-sast' ? h('div', { class: 'field full' }, h('label', 'Options'),
      checkbox('forceReaudit', 'Re-audit issues already processed by Aviator (keeps manual triage)', false),
      checkbox('skipIfExceeding', 'Skip the audit if open issues exceed the remaining quota', false)) : null,
    h('div', { class: 'form-actions' }, h('button', { class: 'btn primary', type: 'submit', disabled: !can('aviator') }, icon('aviator'), `Run: ${def.title}`)));
    mount(formBox, form);
  };
  drawForm();

  mount(root,
    pageHead('Fortify Aviator', 'AI-assisted triage, SAST↔DAST correlation and auto-remediation for findings in Fortify SSC.',
      [h('a', { class: 'btn', href: '#/remediation' }, icon('fix'), 'Remediation'), h('a', { class: 'btn', href: '#/audit' }, icon('audit'), 'Review results')]),
    h('div', { class: 'stack' },
      h('div', { class: 'grid cols-3' },
        card('Run Aviator', can('aviator') ? formBox : h('p', { class: 'muted' }, 'Your role cannot run Aviator jobs.'), { cls: 'span-2' }),
        card('Aviator connection', status)),
      recentJobs(j => /^aviator-/.test(j.type), { limit: 12, title: 'Aviator jobs' })));
}
