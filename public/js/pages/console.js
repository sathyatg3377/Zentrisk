import { h, mount, card, pageHead, toast } from '../ui.js';
import { post } from '../api.js';
import { jobView } from '../components.js';

const QUICK = [
  'ssc session list', 'ssc appversion list', 'ssc artifact list --av <id>', 'ssc issue count --av <id>',
  'sc-sast sensor list', 'sc-sast scan list', 'sc-dast scan list', 'sc-dast sensor list',
  'aviator session list', 'ssc action list', 'util all-commands list --query "module==\'aviator\'"', '--version',
];

let history = [];
try { history = JSON.parse(localStorage.getItem('acc.console') || '[]'); } catch { /* ignore */ }

export function render(root) {
  let view = null;
  let hIdx = history.length;
  const out = h('div');
  const input = h('input', { 'aria-label': 'fcli command', placeholder: 'ssc appversion list', autocomplete: 'off', spellcheck: 'false',
    onkeydown: e => {
      if (e.key === 'Enter') run();
      else if (e.key === 'ArrowUp' && hIdx > 0) { input.value = history[--hIdx]; e.preventDefault(); }
      else if (e.key === 'ArrowDown') { hIdx = Math.min(history.length, hIdx + 1); input.value = history[hIdx] || ''; e.preventDefault(); }
    } });
  async function run() {
    const cmd = input.value.trim();
    if (!cmd) return;
    history = [...history.filter(x => x !== cmd), cmd].slice(-50);
    hIdx = history.length;
    try { localStorage.setItem('acc.console', JSON.stringify(history)); } catch { /* ignore */ }
    try {
      const r = await post('/api/jobs/fcli', { command: cmd });
      if (view) view.dispose();
      view = jobView(r.jobId);
      mount(out, view);
    } catch (e) { toast(e.message, 'error', 8000); }
  }
  mount(root,
    pageHead('fcli console', 'Run any fcli command on the server with its Fortify sessions. Commands run without a shell, are logged to the audit trail, and are limited to administrators.'),
    h('div', { class: 'stack' },
      card(null, h('div',
        h('div', { class: 'console-input' }, h('span', { class: 'prompt' }, 'fcli ›'), input, h('button', { class: 'btn primary', onclick: run }, 'Run')),
        h('div', { style: { padding: '10px 16px' } }, h('div', { class: 'chips' }, QUICK.map(q => h('button', { class: 'chip', onclick: () => { input.value = q; input.focus(); } }, q))))), { flush: true }),
      out));
  input.focus();
  return { dispose: () => view && view.dispose() };
}
