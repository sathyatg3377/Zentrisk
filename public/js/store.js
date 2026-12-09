// Global client state: current user, permissions and the selected application version.
const listeners = new Set();

function loadAv() { try { return JSON.parse(localStorage.getItem('acc.av') || 'null'); } catch { return null; } }

export const state = {
  user: null,
  perms: [],
  appName: 'Zentrisk',
  av: loadAv(),          // { id, name }
  appversions: null,      // cached list
};

export const can = perm => state.perms.includes(perm);

export function setAv(av) {
  state.av = av && av.id ? { id: String(av.id), name: av.name } : null;
  try { localStorage.setItem('acc.av', JSON.stringify(state.av)); } catch { /* ignore */ }
  for (const fn of listeners) fn(state.av);
}

export function onAvChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }

/** Name like "MyApp:1.0" for an SSC application version record. */
export function avName(r) {
  const app = (r.project && r.project.name) || r.applicationName || r.appName || (r.application && r.application.name) || '';
  return app ? `${app}:${r.name}` : String(r.name || r.id);
}
