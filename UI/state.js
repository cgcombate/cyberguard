// Shared state and formatting helpers
export const state = {
  status: null,    // GET /api/status
  alerts: [],      // GET /api/alerts
  snapshots: [],   // GET /api/snapshots
  commands: [],    // GET /api/commands
  apiError: null,  // set when the API cannot be reached
  polling: true
};

export function esc(s) {
  return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

export function formatTime(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
  } catch { return iso; }
}

function formatBytes(bytes) {
  if (bytes == null) return '—';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(1)} MB`;
  const kb = bytes / 1024;
  if (kb >= 1) return `${kb.toFixed(0)} KB`;
  return `${bytes} bytes`;
}

function ageSeconds(iso) {
  if (!iso) return Infinity;
  return (Date.now() - new Date(iso).getTime()) / 1000;
}

function ageDisplay(iso) {
  if (!iso) return '—';
  const secs = Math.floor(ageSeconds(iso));
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins} min ago`;
  const hrs = Math.floor(secs / 3600);
  return `${hrs} hr ago`;
}
