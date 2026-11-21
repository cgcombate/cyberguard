import {state} from './state.js';
import {esc, formatTime} from './state.js';

export function renderAlerts() {
  const alerts = state.alerts || [];
  const active = alerts.filter(a => a.status === 'active');
  $('#alert-list').innerHTML = alerts.length
    ? active.map(a => alertCard(a, true)).join('')
      : '<li class="empty-item"><span class="muted-text">No active alerts.</span></li>';
  $('#no-active-alerts').hidden = active.length !== 0;

  const history = alerts.filter(a => a.status !== 'active');
  $('#alert-history').innerHTML = history.length
    ? history.map(a => `
        <li>
          <span>Unusual file activity on ${esc(a.folder)} — ${esc(a.event_count)} file changes</span>
          <span class="when">${formatTime(a.detected_at)} <em class="badge ${a.status === 'dismissed' ? 'gray' : 'green'}">${esc(a.status)}</em></span>
        </li>`).join('')
      : '<li class="empty-item"><span class="muted-text">No alert history yet.</span></li>';
}

function alertMeta(alert) {
  return `<dl class="meta">
    <div><dt>FOLDER</dt><dd>${esc(alert.folder)}</dd></div>
    <div><dt>FILE CHANGES</dt><dd>${esc(alert.event_count)}</dd></div>
    <div><dt>DISTINCT TYPES</dt><dd>${esc(alert.distinct_extensions)}</dd></div>
    <div><dt>AVG ENTROPY</dt><dd>${esc(alert.avg_entropy)}</dd></div>
    <div><dt>DETECTED</dt><dd>${formatTime(alert.detected_at)}</dd></div>
  </dl>`;
}

function alertCard(alert, active) {
  const dismissed = alert.status === 'dismissed';
  const resolved = alert.status === 'resolved';
  const badgeCls = dismissed ? 'gray' : (resolved ? 'green' : 'red');
  const actions = active ? `
    <div class="btn-row">
      <button class="btn secondary" data-dismiss="${alert.id}">This was expected — dismiss</button>
      <button class="btn danger" data-disconnect="${alert.id}">Disconnect this computer from the network</button>
      <button class="btn primary" data-recover="${alert.id}" data-folder="${esc(alert.folder)}" data-detected="${esc(alert.detected_at)}">Recover from backup</button>
      </div>` : '';
  return `<article class="card alert-card${active ? '' : ' faded'}">
    <div class="alert-head">
      <span class="icon-box ${active ? 'red big' : 'gray big'}"><b>${active ? '!' : 'i'}</b></span>
      <div>
        <h2>Unusual file activity on ${esc(alert.folder)}</h2>
        <div class="time">${formatTime(alert.detected_at)} · <em class="badge ${badgeCls}">${esc(a.status)}</em></div>
      </div>
    </div>
    <p>A large number of files started changing very quickly in ${esc(alert.folder)} (${esc(alert.event_count)} file changes, average write entropy ${esc(alert.avg_entropy)}). This can be a sign of a ransomware attack, where files are locked and held for ransom.</p>
    ${alertMeta(alert)}
    ${actions}
  </article>`;
}
