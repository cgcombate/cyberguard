import {state} from './state.js';
import {esc, formatTime, formatBytes} from './state.js';

export function renderRecentActivity() {
  const items = [];

  (state.alerts || []).forEach(a => {
    items.push({
      time: a.detected_at,
      title: `Unusual file activity on ${esc(a.folder)}`,
      subtitle: `${esc(a.event_count)} file changes · ${esc(a.status)}`,
      type: a.status === 'active' ? 'alert' : (a.status === 'dismissed' ? 'dismissed' : 'resolved')
    });
  });

  (state.snapshots || []).forEach(s => {
    items.push({
      time: s.created_at,
      title: `Backup completed: ${esc(s.name)}`,
      subtitle: `${s.files_copied === 0 ? 'No changes' : esc(s.files_copied) + ' files · ' + formatBytes(s.total_bytes)}${s.suspect ? ' · SUSPECT' : ''}`,
      type: s.suspect ? 'suspect' : 'backup'
    });
  });

  (state.commands || []).forEach(c => {
    const isSimulated = c.result_message && c.result_message.startsWith('SIMULATED');
    const typeLabel = c.type.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase());
    items.push({
      time: c.created_at,
      title: `${typeLabel} #${c.id}`,
      subtitle: c.status === 'done'
        ? (isSimulated ? `Simulated — ${c.result_message}` : c.result_message || 'Completed')
        : c.status === 'failed'
          ? `Failed — ${c.result_message || 'Unknown error'}`
          : `Status: ${c.status}`,
      type: c.status === 'done' ? 'command-done' : (c.status === 'failed' ? 'command-failed' : 'command'),
      simulated: isSimulated
    });
  });

  items.sort((a, b) => new Date(b.time) - new Date(a.time));
  const top8 = items.slice(0, 8);

  const list = $('#recent-activity');
  if (items.length === 0) {
    list.innerHTML = '<li class="empty-activity"><span class="muted-text">No activity yet. Events will appear here as they happen.</span></li>';
    return;
  }

  list.innerHTML = top8.map(item => {
    const typeClass = `activity-${item.type}`;
    const simMarker = item.simulated ? ' <span class="badge" style="background:var(--pale);color:var(--text2)">SIMULATED</span>' : '';
    return `
      <li class="${typeClass}">
        <span>
          <strong>${item.title}</strong>${simMarker}<br>
          <span class="muted-text" style="font-size:12px">${item.subtitle}</span>
        </span>
        <span class="when">${formatTime(item.time)}</span>
      </li>`;
    }).join('');
  }
