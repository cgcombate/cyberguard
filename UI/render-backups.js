import {state} from './state.js';
import {esc, formatTime, formatBytes} from './state.js';

export function renderSnapshots() {
  const list = $('#backup-list');
  const snaps = state.snapshots || [];

  list.innerHTML = snaps.length
    ? snaps.map(s => `
      <li class="backup${s.suspect ? ' suspect' : ''}">
        <span class="ico">${ICONS.down}</span>
        <div class="info">
          <strong>${esc(s.name)}</strong>
          ${s.suspect ? '<em class="badge suspect-badge" title="Captured while an alert was active. Files in this backup may be affected.">Suspect</em>' : ''}
          <span class="snapshot-meta">
            ${s.files_copied === 0 ? '<em class="muted-text">No changes</em>' : esc(s.files_copied) + ' files · ' + formatBytes(s.total_bytes)}
            · ${formatTime(s.created_at)} (${ageDisplay(s.created_at)})
            <span class="snapshot-path" title="${esc(s.source_folder)}">${truncatePath(s.source_folder)}</span>
          </span>
        </div>
        <button class="btn" data-restore="${esc(s.name)}" aria-label="Restore backup ${esc(s.name)}">Restore this backup</button>
      </li>`).join('')
      : '<li class="empty-item"><span class="muted-text">No snapshots yet.</span></li>';
}

function esc(s) {
  return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

function formatBytes(bytes) {
  if (bytes == null) return '—';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(1)} MB`;
  const kb = bytes / 1024;
  if (kb >= 1) return `${kb.toFixed(0)} KB`;
  return `${bytes} bytes`;
}

function truncatePath(path, maxLen = 40) {
  if (!path) return '—';
  if (path.length <= maxLen) return path;
  return path.slice(0, maxLen - 3) + '…';
}
