import {state} from './state.js';
import {formatTime} from './state.js';

export function renderSnapshotStats() {
  const snapshots = state.snapshots || [];
  const total = snapshots.length;
  const suspectCount = snapshots.filter(s => s.suspect).length;

  $('#stat-snapshot-count').textContent = String(total);
  $('#stat-suspect-count').textContent = String(suspectCount);

  const lastSnap = snapshots.length > 0 ? snapshots[snapshots.length - 1] : null;
  $('#stat-last-backup').textContent = lastSnap ? formatTime(lastSnap.created_at) : '—';
}
