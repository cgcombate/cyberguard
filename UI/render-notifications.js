import {state} from './state.js';
import {esc, formatTime} from './state.js';
import {ICONS} from './state.js';

export function renderNotifications() {
  const alerts = state.alerts || [];
  $('#notif-list').innerHTML = alerts.length
    ? alerts.map(a => `
        <div class="toast" role="status" style="margin-bottom:10px">
          <span class="icon-box ${a.status === 'active' ? 'ib-danger' : 'ib-info'}">${ICONS.warn}</span>
          <div>
            <h4>Unusual file activity on ${esc(a.folder)}</h4>
            <p>${esc(a.event_count)} file changes · detected ${formatTime(a.detected_at)}</p>
          </div>
          <span class="badge ${a.status === 'active' ? 'red' : (a.status === 'dismissed' ? 'gray' : 'green')}">${esc(a.status)}</span>
        </div>`).join('')
      : '<div class="empty-item" style="padding:10px"><span class="muted-text">No notifications yet.</span></div>';
}
