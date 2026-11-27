(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  const POLL_MS = 3000, MONITOR_STALE_S = 15, WORKER_STALE_S = 30, BACKUP_SLACK_S = 60;
  const state = {status: null, alerts: [], snapshots: [], commands: [], adapters: [], error: null, canary_armed: false,
    errors: {alerts: null, snapshots: null, adapters: null}};
  const hashes = {};
  const seenAlerts = new Set();
  let busy = false, polling = false, modal = null;

  // ---------- formatting ----------
  const fmt = v => { const d = new Date(v); return isNaN(d) ? '—' : d.toLocaleString(undefined, {month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit'}); };
  const ago = iso => {
    const s = Math.floor((Date.now() - Date.parse(iso)) / 1000);
    if (isNaN(s)) return '';
    if (s < 10) return 'just now';
    if (s < 60) return s + 's ago';
    const m = Math.floor(s / 60); if (m < 60) return m + ' min ago';
    const h = Math.floor(m / 60); return h < 24 ? h + ' hr ago' : Math.floor(h / 24) + ' d ago';
  };
  const agoSpan = iso => `<span class="cg-num" data-ago="${esc(iso)}">${esc(ago(iso))}</span>`;
  const bytes = n => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n >= 1024 ? Math.round(n / 1024) + ' KB' : n + ' B';
  const ageOf = (last, nowMs) => { const t = Date.parse(last); return Number.isFinite(t) && Number.isFinite(nowMs) ? Math.max(0, (nowMs - t) / 1000) : null; };
  const dur = s => s === null || !Number.isFinite(s) ? 'unknown' : s < 60 ? Math.floor(s) + 's' : s < 3600 ? Math.floor(s / 60) + 'm' : Math.floor(s / 3600) + 'h';
  const isReal = c => /^REAL\b/.test(String(c && c.result_message || ''));
  const modeBadge = c => isSim(c) ? '<em class="badge orange">SIMULATED</em>' : isReal(c) ? '<em class="badge red">REAL</em>' : '';
  const payloadSummary = c => {
    let p = c && c.payload;
    if (typeof p === 'string') { try { p = JSON.parse(p); } catch { p = {}; } }
    if (!p || typeof p !== 'object') return '';
    const parts = [];
    if (p.alert_id !== undefined && p.alert_id !== null) parts.push('alert #' + p.alert_id);
    if (p.snapshot_name) parts.push('snapshot ' + p.snapshot_name + (p.target_folder ? ' → ' + p.target_folder : ''));
    if (p.interface) parts.push('interface ' + p.interface);
    if (p.reason) parts.push('reason ' + p.reason);
    return parts.join(' · ');
  };
  const staleLimit = (name, interval) => name === 'file_monitor' ? MONITOR_STALE_S : name === 'command_worker' ? WORKER_STALE_S : name === 'backup_agent' ? (Number(interval) || 5) * 60 + BACKUP_SLACK_S : 60;
  const setText = (el, t) => { if (el && el.textContent !== String(t)) el.textContent = t; };

  // ---------- API ----------
  async function api(path, opts = {}) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 5000);
    try {
      const res = await fetch(path, {
        method: opts.method || 'GET',
        headers: opts.body ? {'Content-Type': 'application/json'} : undefined,
        body: opts.body ? JSON.stringify(opts.body) : undefined,
        signal: ctl.signal,
      });
      if (!res.ok) {
        let d = ''; try { d = (await res.json()).error || ''; } catch { /* ignore */ }
        throw new Error(`HTTP ${res.status} ${d}`.trim());
      }
      return await res.json();
    } finally { clearTimeout(timer); }
  }

  // ---------- status rules ----------
  function computeStatus() {
    if (state.error || !state.status) {
      return {kind: 'error', cls: 'red', label: 'SERVICE UNREACHABLE', title: 'Cannot reach the protection service',
        msg: 'Retrying every few seconds. Check that start_system.py is still running.', warns: []};
    }
    const s = state.status, now = Date.parse(s.server_time);   // server clock, not the browser's
    const comp = n => (s.components || []).find(c => c.component === n);
    const age = c => c ? (now - Date.parse(c.last_seen)) / 1000 : Infinity;
    const warns = [];
    const bk = comp('backup_agent'), wk = comp('command_worker'), fm = comp('file_monitor');
    if (!bk || bk.state === 'stopped' || age(bk) > s.backup_interval_minutes * 60 + BACKUP_SLACK_S) warns.push('Automatic backups are not running.');
    if (!wk || age(wk) > WORKER_STALE_S) warns.push('The command service is not responding, so action buttons will not work.');
    if (s.active_alerts > 0) {
      return {kind: 'alert', cls: 'red', label: 'ACTIVE ALERT', title: `${s.active_alerts} active alert(s): attention needed`,
        msg: 'Open the Alerts page to review it and choose what to do.', warns};
    }
    if (!fm || fm.state !== 'monitoring' || age(fm) > MONITOR_STALE_S) {
      return {kind: 'off', cls: 'orange', label: 'PROTECTION OFF', title: 'Protection is off',
        msg: 'The file monitor has not checked in recently. Start monitoring to resume protection.', warns};
    }
    return {kind: 'ok', cls: 'green', label: 'PROTECTED', title: 'Your store is protected',
      msg: 'No unusual file activity found.' + (s.last_backup ? ' Last backup: ' + fmt(s.last_backup) + '.' : ' No backup yet.'), warns};
  }

  // ---------- top status bar (API connection, canary armed, refresh controls) ----------
  function renderStatusBar() {
    const s = state.status || {};
    const apiUp = !state.error && !!s;
    const sbApiPill = $('#sb-api-pill');
    const sbApiState = $('#sb-api-state');
    if (sbApiPill) sbApiPill.className = 'pill cg-num ' + (state.error ? 'red' : (apiUp ? 'green' : 'gray'));
    if (sbApiState) sbApiState.textContent = state.error ? 'UNREACHABLE' : (apiUp ? 'CONNECTED' : 'CHECKING');
    const active = Number(s.active_alerts) || 0;
    const sbAlertsPill = $('#sb-alerts-pill');
    if (sbAlertsPill) {
      sbAlertsPill.className = 'pill cg-num ' + (active > 0 ? 'red' : 'gray');
      sbAlertsPill.textContent = String(active);
      sbAlertsPill.title = active > 0 ? active + ' active alert(s)' : 'No active alerts';
    }
    const fresh = $('#sb-fresh');
    if (fresh) {
      const serverAge = ageOf(s.server_time, Date.now());
      const stale = !!state.error || serverAge === null || serverAge > 9;
      fresh.textContent = serverAge === null ? 'As of —' : 'As of ' + dur(serverAge) + ' ago';
      fresh.className = 'cg-num' + (stale ? ' stale' : '');
      fresh.title = stale ? 'Status data may be stale or unreachable' : 'Age of the data returned by the API';
    }
    const armed = !!state.canary_armed;
    const sbCanPill = $('#sb-canary-pill');
    const sbCanState = $('#sb-canary-state');
    if (sbCanPill) sbCanPill.className = 'pill ' + (armed ? 'red' : 'green');
    if (sbCanState) sbCanState.textContent = armed ? 'ARMED' : (state.status ? 'NOT ARMED' : 'UNKNOWN');
    const btnRefresh = $('#btn-refresh');
    if (btnRefresh) btnRefresh.textContent = 'Refresh now';
    const btnAuto = $('#btn-autorefresh');
    if (btnAuto) btnAuto.textContent = polling ? 'Auto: ON' : 'Auto: OFF';
  }

  // ---------- renderers ----------
  function renderStatus(vm) {
    const s = state.status || {};
    const color = {green: '#2e9460', orange: '#b96f0c', red: '#b9382d'}[vm.cls];
    const lab = $('#status-label'); lab.textContent = vm.label; lab.className = 'label ' + vm.cls;
    setText($('#status-title'), vm.title); setText($('#status-msg'), vm.msg);
    $('#ring-circle').setAttribute('stroke', color);
    const mark = $('#ring-mark');
    mark.setAttribute('stroke', color);
    mark.setAttribute('d', vm.kind === 'ok' ? 'M33 56l16 16 29-30' : 'M55 30V62M55 74V76');
    $('#status-warns').innerHTML = vm.warns.map(w => `<li>${esc(w)}</li>`).join('');
    setText($('#stat-backup'), s.last_backup ? fmt(s.last_backup) : 'No backup yet');
    setText($('#stat-backup-interval'), s.backup_interval_minutes !== undefined ? '· Every ' + s.backup_interval_minutes + ' min' : '');
    setText($('#stat-alerts'), s.active_alerts ?? '—');
  }

  function renderComponents() {
    const s = state.status || {};
    const comps = s.components || [];
    const now = Date.parse(s.server_time);
    const list = $('#component-list');
    if (!list) return;
    list.innerHTML = comps.length ? comps.map(c => {
      const age = ageOf(c.last_seen, now);
      const stopped = c.state === 'stopped';
      const stale = !stopped && (age === null || age > staleLimit(c.component, s.backup_interval_minutes));
      const tag = stopped ? '<em class="badge red">Stopped</em>' : stale ? '<em class="badge orange">Stale</em>' : '<em class="badge green">Healthy</em>';
      const ageText = age === null ? 'unknown' : dur(age) + ' ago';
      return `<li><span><strong>${esc(c.component)}</strong><br><span class="muted-text">${esc(c.state)} · last seen ${esc(fmt(c.last_seen))} (${esc(ageText)})</span></span>
        <span class="when"><span class="cg-num">${esc(ageText)}</span> ${tag}</span></li>`;
    }).join('') : '<li><span class="muted-text">No component heartbeats reported yet.</span></li>';
  }

  function renderLoadErrors() {
    const box = $('#load-errors');
    if (!box) return;
    const errs = [];
    if (state.errors.alerts) errs.push('Alerts feed unavailable: ' + state.errors.alerts);
    if (state.errors.snapshots) errs.push('Snapshots feed unavailable: ' + state.errors.snapshots);
    if (state.errors.adapters) errs.push('Adapter state unavailable: ' + state.errors.adapters);
    box.hidden = errs.length === 0;
    box.innerHTML = errs.map(e => `<div>${esc(e)}</div>`).join('');
  }

  const CMD = {dismiss_alert: 'Alert marked as false alarm', resolve_alert: 'Alert resolved', restore_snapshot: 'Files restored from backup',
    disconnect_computer: 'Disconnect computer', reconnect_computer: 'Reconnect computer'};
  const PILL = {pending: ['Waiting', 'gray'], running: ['Running', 'orange'], done: ['Done', 'green'], failed: ['Failed', 'red']};
  const isSim = c => String(c.result_message || '').startsWith('SIMULATED');
  const cmdLabel = c => (CMD[c.type] || c.type);
  const alertTag = st => st === 'active' ? ['Active', 'red'] : st === 'dismissed' ? ['False alarm', 'gray'] : ['Resolved', 'green'];

  function alertCard(a) {
    const canary = a.source === 'canary';
    const narrative = canary
      ? 'A monitoring decoy was tampered with. This is a high-confidence sign of unauthorized file activity.'
      : 'A large number of files changed very quickly. This can be a sign of ransomware, where files are locked and held for ransom.';
    return `<article class="card alert-card${canary ? ' canary' : ''}">
      <div class="alert-head"><span class="icon-box red big"><b>!</b></span><div><h2>Unusual file activity detected${canary ? ' <em class="badge red">Canary tripwire</em>' : ''}</h2>
        <div class="time">Alert #${esc(a.id)} · ${esc(fmt(a.detected_at))} · ${agoSpan(a.detected_at)}</div></div></div>
      <p>${esc(narrative)} Files in <strong>${esc(a.folder)}</strong> are affected.</p>
      <dl class="meta">
        <div><dt>FILE CHANGES</dt><dd class="cg-num">${esc(a.event_count)} in ${esc(a.window_seconds)}s</dd></div>
        <div><dt>FILE TYPES TOUCHED</dt><dd class="cg-num">${esc(a.distinct_extensions)}</dd></div>
        <div><dt>DATA RANDOMNESS</dt><dd class="cg-num">${esc(Number(a.avg_entropy).toFixed(1))} of 8</dd></div>
        <div><dt>SOURCE</dt><dd>${esc(a.source || 'behavioral')}</dd></div>
      </dl>
      <div class="btn-row">
        <button class="btn secondary" data-act="dismiss" data-id="${esc(a.id)}">This is a false alarm</button>
        <button class="btn secondary" data-act="resolve" data-id="${esc(a.id)}">Mark resolved</button>
        <button class="btn primary" data-act="recover" data-id="${esc(a.id)}">Recover files</button>
        <button class="btn danger" data-act="disconnect" data-id="${esc(a.id)}">Disconnect computer</button>
      </div></article>`;
  }

  function renderAlerts() {
    const all = state.alerts;
    const active = all.filter(a => a.status === 'active').sort((a, b) =>
      (b.source === 'canary') - (a.source === 'canary') || (Date.parse(b.detected_at) || 0) - (Date.parse(a.detected_at) || 0));
    $('#alert-list').innerHTML = active.length ? active.map(alertCard).join('')
      : '<p class="empty">No active alerts. New alerts will appear here as soon as the file monitor detects unusual activity.</p>';
    const cap = $('#alert-cap');
    if (cap) cap.hidden = all.length < 50;
    const past = all.filter(a => a.status !== 'active');
    $('#alert-history').innerHTML = past.length ? past.map(a => {
      const [t, c] = alertTag(a.status);
      const resolved = a.resolved_at ? ` · resolved ${esc(fmt(a.resolved_at))} <span class="cg-num" title="${esc(a.resolved_at)}">(${esc(ago(a.resolved_at))})</span>` : '';
      return `<li><span>Alert #${esc(a.id)} · Unusual file activity in ${esc(a.folder)} (${esc(a.event_count)} file changes) · Source: ${esc(a.source || 'behavioral')}</span><span class="when cg-num">${esc(fmt(a.detected_at))}${resolved} <em class="badge ${esc(c)}">${esc(t)}</em></span></li>`;
    }).join('') : '<li><span class="muted-text">No alert history yet. Dismissed and resolved alerts will be listed here.</span></li>';
  }

  function renderBackups() {
    const s = state.status || {}, snaps = state.snapshots;
    const shown = snaps.slice(0, 20);
    const recommended = snaps.find(x => !x.suspect);
    setText($('#tile-total'), s.total_snapshots ?? '—');
    setText($('#tile-last'), s.last_backup ? fmt(s.last_backup) : 'No backup yet');
    setText($('#tile-suspect'), snaps.filter(x => x.suspect).length);
    const cap = $('#backup-cap');
    if (cap) cap.hidden = snaps.length <= 20;
    $('#backup-list').innerHTML = shown.length ? shown.map(x => {
      const failed = Number(x.files_failed) || 0;
      const failedLabel = failed + (failed === 1 ? ' file' : ' files');
      const subtitle = failed > 0
        ? 'Incomplete: ' + esc(failedLabel) + ' could not be saved'
        : (Number(x.files_copied) === 0 ? 'No changes since the last backup'
          : esc(x.files_copied) + (Number(x.files_copied) === 1 ? ' file' : ' files') + ' · <span class="cg-num">' + esc(bytes(x.total_bytes)) + '</span>');
      const badges = (x === recommended ? '<em class="badge green">Recommended clean recovery point</em>' : '')
        + (x.suspect ? '<em class="badge orange">Possibly affected</em>' : '')
        + (failed > 0 ? '<em class="badge red">' + esc(failedLabel) + ' not backed up</em>' : '');
      const suspectWarn = x.suspect ? '<small class="cg-danger-text">Warning: an alert was active when this backup ran. Restoring it may bring back encrypted files — prefer a clean recovery point.</small>' : '';
      return `<li class="backup${x === recommended ? ' recent' : ''}">
      <span class="ico" aria-hidden="true">↓</span>
      <div class="info"><strong>${esc(x.name)}</strong> ${badges}
        <small>${subtitle} · ${esc(fmt(x.created_at))} (${agoSpan(x.created_at)}) · duration <span class="cg-num">${esc(dur(Number(x.duration_sec)))}</span></small>
        <small>Source: <span class="cg-mono">${esc(x.source_folder)}</span></small>${suspectWarn}</div>
      <button class="btn" data-act="restore" data-name="${esc(x.name)}">Restore this backup</button></li>`;
    }).join('')
      : '<li class="empty">No backups yet. Automatic snapshots appear here on the configured backup interval.</li>';
  }

  function renderNotifications() {
    $('#notif-list').innerHTML = state.commands.length ? state.commands.map(c => {
      const [t, k] = PILL[c.status] || [c.status, 'gray'];
      const summary = payloadSummary(c);
      return `<li><span><strong>${esc(cmdLabel(c))}</strong> ${modeBadge(c)}<br><span class="muted-text">${summary ? esc(summary) + '<br>' : ''}<span class="${c.status === 'failed' ? 'cg-danger-text' : ''}">${esc(c.result_message || '')}</span></span></span>
        <span class="when">${esc(fmt(c.created_at))} <em class="pill ${esc(k)}">${esc(t)}</em></span></li>`;
    }).join('') : '<li><span class="muted-text">No actions yet. Use an action button to request a command.</span></li>';
  }

  function renderRecent() {
    const items = [
      ...state.alerts.map(a => ({t: a.detected_at, text: `Unusual file activity in ${a.folder}`, tag: alertTag(a.status)})),
      ...state.snapshots.map(x => {
        const failed = Number(x.files_failed) || 0;
        if (failed > 0) {
          return {t: x.created_at, text: `Backup incomplete (${failed} file${failed === 1 ? '' : 's'} not saved)`, tag: ['Incomplete', 'red']};
        }
        const copied = Number(x.files_copied) || 0;
        return {t: x.created_at, text: `Backup saved (${copied === 0 ? 'no changes' : copied + (copied === 1 ? ' file' : ' files')})`, tag: x.suspect ? ['Possibly affected', 'orange'] : ['Normal', 'green']};
      }),
      ...state.commands.map(c => ({t: c.created_at, text: cmdLabel(c) + (isSim(c) ? ' · SIMULATED' : isReal(c) ? ' · REAL' : ''), tag: PILL[c.status] || [c.status, 'gray']})),
    ].sort((a, b) => Date.parse(b.t) - Date.parse(a.t)).slice(0, 10);
    $('#recent-activity').innerHTML = items.length ? items.map(i =>
      `<li><span>${esc(i.text)}</span><span class="when">${esc(fmt(i.t))} <em class="badge ${esc(i.tag[1])}">${esc(i.tag[0])}</em></span></li>`).join('')
      : '<li><span class="muted-text">No activity yet.</span></li>';
  }

  function renderCommands() {
    const cmds = state.commands || [];
    const cap = $('#cmd-cap');
    if (cap) cap.hidden = cmds.length < 50;
    $('#cmd-list').innerHTML = cmds.length ? cmds.map(c => {
      const [t, k] = PILL[c.status] || [c.status, 'gray'];
      const summary = payloadSummary(c);
      const span = c.created_at && c.completed_at ? Math.max(0, ((Date.parse(c.completed_at) || 0) - (Date.parse(c.created_at) || 0)) / 1000) : null;
      const completed = c.completed_at ? ` · finished ${esc(fmt(c.completed_at))} <span class="cg-num">(${esc(dur(span))})</span>` : '';
      return `<li>
        <span><strong>${esc(cmdLabel(c))}</strong> ${modeBadge(c)}<br>
          <span class="muted-text">${summary ? esc(summary) + '<br>' : ''}<span class="${c.status === 'failed' ? 'cg-danger-text' : ''}">${esc(c.result_message || '')}</span></span></span>
        <span class="when cg-num">${esc(fmt(c.created_at))}${completed} <em class="pill ${esc(k)}">${esc(t)}</em></span>
      </li>`;
    }).join('')
      : '<li class="empty">No commands yet. Dismiss, resolve, recover or disconnect actions will appear here.</li>';
  }

  function renderAdapters() {
    const list = $('#adapter-list');
    const adapters = state.adapters || [];
    const sel = $('#adapter-select');
    if (sel) {
      sel.innerHTML = adapters.map(a => `<option value="${esc(a.name)}">${esc(a.name)}</option>`).join('');
    }
    if (state.adaptersError) {
      if (list) list.innerHTML = `<li class="empty">${esc(state.adaptersError)}</li>`;
      return;
    }
    if (list) list.innerHTML = adapters.length ? adapters.map(a => `
      <li class="backup">
        <span class="ico" aria-hidden="true">⇢</span>
        <div class="info"><strong>${esc(a.name)}</strong>
          <small>Admin: ${esc(a.admin_state)} · Connection: ${esc(a.connection_state)} · Active: ${a.active ? 'yes' : 'no'}</small>
        </div>
        <span class="badge ${a.active ? 'green' : 'gray'}">${esc(a.active ? 'connected' : 'disconnected')}</span>
      </li>`).join('')
      : '<li class="empty">No adapters reported yet. They appear once command_worker polls the host and publishes adapters.json.</li>';
  }

  function renderNetwork() {
    const badge = $('#containment-mode');
    const outcome = $('#network-outcome');
    const recent = state.commands.find(c => c.type === 'disconnect_computer' || c.type === 'reconnect_computer');
    const real = !!recent && isReal(recent);
    if (badge) {
      badge.textContent = real ? 'REAL' : 'SIMULATED';
      badge.className = 'pill ' + (real ? 'red' : 'orange');
      badge.title = real ? 'Real network containment is enabled by the administrator' : 'Network containment actions are simulated; no network change is made';
    }
    if (!outcome) return;
    outcome.innerHTML = recent ? `<div class="card storage"><strong>${esc(cmdLabel(recent))}</strong> ${modeBadge(recent)}
      <div class="muted-text">${esc(recent.result_message || '')}</div>
      <div class="when cg-num">${esc(fmt(recent.created_at))} · ${esc(recent.status)}</div></div>`
      : '<p class="empty">No containment action requested yet. Use the buttons below to ask the command service to disconnect or reconnect.</p>';
  }

  // Re-render a section only when ITS data changed; one failing section never stops the others.
  function section(name, data, fn) {
    const h = JSON.stringify(data);
    if (hashes[name] === h) return;
    try { fn(); hashes[name] = h; } catch (e) { console.error('render failed: ' + name, e); }
  }

  function updateLive() {   // in-place text updates that depend on the clock
    const s = state.status;
    let next = '—';
    if (s && s.last_backup) {
      const due = Date.parse(s.last_backup) + s.backup_interval_minutes * 60000;
      next = due <= Date.now() ? 'Due now' : fmt(due);
    }
    setText($('#stat-next'), next);
    $$('[data-ago]').forEach(e => setText(e, ago(e.dataset.ago)));
  }

  function renderAll() {
    const vm = computeStatus(), s = state.status || {};
    renderStatusBar();
    section('status', {vm, last: s.last_backup, active: s.active_alerts, interval: s.backup_interval_minutes}, () => renderStatus(vm));
    section('components', [s.components, s.server_time], renderComponents);
    section('loaderrors', state.errors, renderLoadErrors);
    section('alerts', state.alerts, renderAlerts);
    section('backups', [state.snapshots, s.last_backup, s.total_snapshots], renderBackups);
    section('adapters', [state.adapters, state.adaptersError], renderAdapters);
    section('network', state.commands, renderNetwork);
    section('cmds', state.commands, renderCommands);
    section('notifs', state.commands, renderNotifications);
    section('recent', [state.alerts, state.snapshots, state.commands], renderRecent);
    try { updateLive(); } catch (e) { console.error('updateLive', e); }
  }

  // ---------- toasts ----------
  function toast(kind, title, msg, ms = 8000) {
    const region = $('#toasts');
    const el = document.createElement('div');
    el.className = 'toast t-' + kind;
    el.setAttribute('role', kind === 'bad' ? 'alert' : 'status');
    const box = document.createElement('div');
    const h = document.createElement('h4'); h.textContent = title;
    const p = document.createElement('p'); p.textContent = msg;
    box.append(h, p);
    const x = document.createElement('button');
    x.className = 'x'; x.setAttribute('aria-label', 'Dismiss'); x.textContent = '×';
    x.addEventListener('click', () => el.remove());
    el.append(box, x);
    region.append(el);
    while (region.children.length > 4) region.firstChild.remove();
    setTimeout(() => el.remove(), ms);
  }

  // ---------- modal (Cancel + confirm always visible; body scrolls) ----------
  function closeModal() {
    if (!modal) return;
    document.removeEventListener('keydown', modal.onKey);
    modal.root.removeEventListener('click', modal.onClick);
    modal.root.hidden = true; modal.root.innerHTML = '';
    modal = null;
  }
  function openModal({title, body, confirm, danger, onConfirm}) {
    closeModal();
    const root = $('#modal-root');
    root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-labelledby="m-title">
      <h2 id="m-title">${esc(title)}</h2><div class="modal-body">${body}</div>
      <div class="modal-foot"><button class="btn secondary" data-m="cancel">Cancel</button>
      <button class="btn ${danger ? 'danger' : 'primary'}" data-m="ok">${esc(confirm)}</button></div></div>`;
    root.hidden = false;
    const onKey = e => { if (e.key === 'Escape') closeModal(); };
    const onClick = e => {
      const m = e.target.dataset && e.target.dataset.m;
      if (e.target === root || m === 'cancel') { closeModal(); return; }
      if (m === 'ok') { e.target.disabled = true; try { onConfirm && onConfirm(); } finally { closeModal(); } }
    };
    document.addEventListener('keydown', onKey);
    root.addEventListener('click', onClick);
    modal = {root, onKey, onClick};
    $('[data-m=cancel]', root).focus();
  }

  // ---------- commands: one click = one command ----------
  async function runCommand(type, payload) {
    if (busy) { toast('warn', 'Please wait', 'Another action is still running.'); return; }
    busy = true; document.body.classList.add('busy');
    try {
      const {id} = await api('/api/commands', {method: 'POST', body: {type, payload}});
      toast('info', 'Request sent', 'Waiting for the command service…', 6000);
      for (let i = 0; i < 60; i++) {
        await sleep(1000);
        const c = await api('/api/commands/' + id);
        if (c.status === 'done' || c.status === 'failed') {
          toast(c.status === 'done' ? 'ok' : 'bad', c.status === 'done' ? 'Done' : 'Failed', c.result_message || '(no message)', 12000);
          return;
        }
      }
      toast('warn', 'Still waiting', 'The command service has not finished. Check the Notifications page.');
    } catch (e) {
      toast('bad', 'Could not complete the request', e.message);
    } finally {
      busy = false; document.body.classList.remove('busy'); poll();
    }
  }

  function openRestore(snap) {
    openModal({
      title: 'Restore files from this backup?',
      body: `<p>Files from <strong>${esc(snap.name)}</strong> (${esc(fmt(snap.created_at))}) will be copied back.</p>
        ${snap.suspect ? '<p class="warn-text"><strong>Warning:</strong> this backup was taken while an alert was active. Its files may already be encrypted or otherwise damaged. Restoring it can put those files back on your computer. Prefer a clean recovery point unless this is the only copy.</p>' : ''}
        <label for="r-target">Restore to</label>
        <select id="r-target">
          <option value="${esc('restored/' + snap.name)}">A new safe folder (your current files are not touched)</option>
          <option value="${esc(snap.source_folder)}">The original folder (replaces current files)</option>
        </select>`,
      confirm: 'Restore',
      onConfirm: () => {
        const target = $('#r-target').value;   // read before the modal closes
        runCommand('restore_snapshot', {snapshot_name: snap.name, target_folder: target});
      },
    });
  }

  function onAction(b) {
    const id = Number(b.dataset.id), alert = state.alerts.find(a => a.id === id);
    switch (b.dataset.act) {
      case 'dismiss':
        if (!alert) return;
        openModal({title: 'Mark as a false alarm?', body: '<p>The alert will be closed. No files or computers are changed.</p>',
          confirm: 'Mark as false alarm', onConfirm: () => runCommand('dismiss_alert', {alert_id: id})});
        break;
      case 'resolve':
        if (!alert) return;
        openModal({title: 'Mark this alert resolved?', body: '<p>The alert will be marked resolved.</p>',
          confirm: 'Mark resolved', onConfirm: () => runCommand('resolve_alert', {alert_id: id})});
        break;
      case 'recover': {
        if (!alert) return;
        const t = Date.parse(alert.detected_at);   // newest backup that is not suspect and predates the alert
        const snap = state.snapshots.find(x => !x.suspect && Date.parse(x.created_at) < t);
        if (!snap) { toast('bad', 'No clean backup found', 'No backup taken before this alert is marked safe.'); return; }
        openRestore(snap);
        break;
      }
      case 'disconnect':
        openModal({title: 'Disconnect this computer?', danger: true,
          body: '<p>This asks the system to cut the computer off from the network. Unless real disconnection was enabled by an administrator, this is only simulated and the result will say so.</p>',
          confirm: 'Disconnect', onConfirm: () => runCommand('disconnect_computer', {reason: 'dashboard'})});
        break;
      case 'restore': {
        const snap = state.snapshots.find(x => x.name === b.dataset.name);
        if (snap) openRestore(snap);
        break;
      }
    }
  }

  document.addEventListener('click', e => {
    const b = e.target.closest('[data-act]');
    if (b && !busy) onAction(b);
  });

  $('#btn-refresh').addEventListener('click', () => poll());
  $('#btn-autorefresh').addEventListener('click', () => { polling = !polling; renderStatusBar(); });
  $('#btn-disconnect').addEventListener('click', () => openModal({
    title: 'Disconnect this computer?',
    danger: true,
    body: '<p>This asks the system to cut the computer off from the network. Unless real disconnection was enabled by an administrator, this is only simulated and the result will say so.</p>',
    confirm: 'Disconnect',
    onConfirm: () => {
      const sel = $('#adapter-select');
      const iface = (sel && sel.value) || (state.adapters[0] && state.adapters[0].name) || '';
      runCommand('disconnect_computer', {reason: 'dashboard', interface: iface});
    },
  }));
  $('#btn-reconnect').addEventListener('click', () => {
    const sel = $('#adapter-select');
    const iface = (sel && sel.value) || (state.adapters[0] && state.adapters[0].name) || '';
    runCommand('reconnect_computer', {interface: iface, reason: 'dashboard'});
  });

  // ---------- polling ----------
  function checkNewAlerts() {
    state.alerts.filter(a => a.status === 'active' && !seenAlerts.has(a.id)).forEach(a => {
      seenAlerts.add(a.id);
      toast('bad', 'Possible ransomware activity', `${a.event_count} file changes in ${a.folder}. Open Alerts to respond.`, 15000);
    });
  }

  async function poll() {
    if (polling) return;   // never overlap requests
    polling = true;
    try {
      const [st, al, sn, cm, ad] = await Promise.allSettled([
        api('/api/status'), api('/api/alerts?limit=50'), api('/api/snapshots?limit=50'), api('/api/commands?limit=50'), api('/api/adapters')]);
      if (st.status === 'rejected') state.error = st.reason.message; else { state.error = null; state.status = st.value; if (st.value && typeof st.value.canary_armed !== 'undefined') state.canary_armed = !!st.value.canary_armed; }
      if (al.status === 'fulfilled') { state.alerts = al.value.alerts || []; state.errors.alerts = null; }
      else { state.errors.alerts = (al.reason && al.reason.message) || 'Failed to load alerts'; }
      if (sn.status === 'fulfilled') { state.snapshots = sn.value.snapshots || []; state.errors.snapshots = null; }
      else { state.errors.snapshots = (sn.reason && sn.reason.message) || 'Failed to load snapshots'; }
      if (cm.status === 'fulfilled') state.commands = cm.value.commands || [];
      if (ad.status === 'fulfilled') { state.adapters = ad.value.adapters || []; state.adaptersError = null; state.errors.adapters = null; }
      else { state.adapters = []; state.adaptersError = (ad.reason && ad.reason.message) || 'Failed to read adapter state'; state.errors.adapters = state.adaptersError; }
      renderAll();
      checkNewAlerts();
    } catch (e) { console.error('poll failed', e); }
    finally { polling = false; }
  }

  // ---------- navigation ----------
  const VIEWS = ['home', 'alerts', 'backups', 'notifications', 'network', 'commands'];
  function show(v) {
    if (!VIEWS.includes(v)) v = 'home';
    $$('.view').forEach(x => { x.hidden = x.id !== 'view-' + v; });
    $$('nav a').forEach(a => a.dataset.view === v ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  }
  window.addEventListener('hashchange', () => show(location.hash.slice(1)));

  show(location.hash.slice(1));
  poll();
  setInterval(poll, POLL_MS);
})();