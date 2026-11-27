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
  let busy = false, polling = false, autoPolling = true, modal = null, lastFocus = null;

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
  const modeBadge = c => isSim(c) ? '<em class="badge orange">SIMULATED</em>' : isReal(c) ? '<em class="badge red">LIVE</em>' : '';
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
  const payloadOf = c => {
    let p = c && c.payload;
    if (typeof p === 'string') { try { p = JSON.parse(p); } catch { p = {}; } }
    return p && typeof p === 'object' ? p : {};
  };
  const plainSummary = c => {
    const p = payloadOf(c), sim = isSim(c), real = isReal(c);
    switch (c.type) {
      case 'dismiss_alert': return 'Closed alert #' + (p.alert_id ?? '') + ' as a false alarm. Your files were not changed.';
      case 'resolve_alert': return 'Marked alert #' + (p.alert_id ?? '') + ' as handled. Your files were not changed.';
      case 'restore_snapshot': return 'Copied files from backup ' + (p.snapshot_name || 'this backup') + (p.target_folder ? ' into ' + p.target_folder : '') + '.';
      case 'disconnect_computer': return sim ? 'Practice run: no network change was made.' : real ? 'This computer was taken off the network.' : 'Disconnect request was processed.';
      case 'reconnect_computer': return sim ? 'Practice run: no network change was made.' : real ? 'This computer was put back on the network.' : 'Reconnect request was processed.';
      default: return 'Request was sent to the action service.';
    }
  };
  const friendlyComponent = n => ({file_monitor: 'File watcher', command_worker: 'Action runner', backup_agent: 'Automatic backups', notifier: 'Notifications', api: 'Protection service'}[n] || String(n || '').replace(/_/g, ' ').replace(/\b\w/g, x => x.toUpperCase()));
  const componentJob = n => ({file_monitor: 'watches your files for unusual changes', command_worker: 'carries out the buttons you press', backup_agent: 'saves copies of your files automatically', notifier: 'sends you updates', api: 'answers requests from this dashboard'}[n] || 'helps keep your files protected');
  const alertSource = s => s === 'canary' ? 'Decoy tripwire' : 'Unusual file activity';
  const entropyWord = n => n >= 7 ? 'High' : n >= 5 ? 'Elevated' : 'Normal';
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
      return {kind: 'error', cls: 'red', label: "CAN'T REACH SERVICE", title: "We can't reach your protection right now",
        msg: "We'll keep trying on our own. If this doesn't clear up, restart CyberGuard.", warns: []};
    }
    const s = state.status, now = Date.parse(s.server_time);   // server clock, not the browser's
    const comp = n => (s.components || []).find(c => c.component === n);
    const age = c => c ? (now - Date.parse(c.last_seen)) / 1000 : Infinity;
    const warns = [];
    const bk = comp('backup_agent'), wk = comp('command_worker'), fm = comp('file_monitor');
    if (!bk || bk.state === 'stopped' || age(bk) > s.backup_interval_minutes * 60 + BACKUP_SLACK_S) warns.push('Automatic backups are not running. Your files are not being saved right now.');
    if (!wk || age(wk) > WORKER_STALE_S) warns.push("Action buttons may not work. We can't reach the service that carries them out.");
    const n = Number(s.active_alerts) || 0;
    if (n > 0) {
      return {kind: 'alert', cls: 'red', label: 'NEEDS ATTENTION', title: n === 1 ? '1 alert needs your attention' : n + ' alerts need your attention',
        msg: 'Open Alerts to see what was detected and choose how to respond.', warns};
    }
    if (!fm || fm.state !== 'monitoring' || age(fm) > MONITOR_STALE_S) {
      return {kind: 'off', cls: 'orange', label: 'NOT WATCHING FILES', title: "We're not watching your files right now",
        msg: "The file watcher hasn't checked in. This usually clears on its own; if it doesn't, restart CyberGuard.", warns};
    }
    return {kind: 'ok', cls: 'green', label: 'PROTECTED', title: 'Your files are protected',
      msg: "We're watching your files and everything looks normal." + (s.last_backup ? ' Last backup: ' + fmt(s.last_backup) + '.' : ' No backup yet.'), warns};
  }

  // ---------- top status bar (API connection, canary armed, refresh controls) ----------
  function renderStatusBar() {
    const s = state.status || {};
    const apiUp = !state.error && !!s;
    const sbApiPill = $('#sb-api-pill');
    const sbApiState = $('#sb-api-state');
    if (sbApiPill) sbApiPill.className = 'pill cg-num ' + (state.error ? 'red' : (apiUp ? 'green' : 'gray'));
    if (sbApiState) sbApiState.textContent = state.error ? 'Not reachable' : (apiUp ? 'Connected' : 'Connecting…');
    const active = Number(s.active_alerts) || 0;
    const sbAlertsPill = $('#sb-alerts-pill');
    if (sbAlertsPill) {
      sbAlertsPill.className = 'pill cg-num ' + (active > 0 ? 'red' : 'gray');
      sbAlertsPill.textContent = String(active);
      sbAlertsPill.title = active > 0 ? active + (active === 1 ? ' alert needs attention' : ' alerts need attention') : 'No alerts need your attention';
    }
    const fresh = $('#sb-fresh');
    if (fresh) {
      const serverAge = ageOf(s.server_time, Date.now());
      const stale = !!state.error || serverAge === null || serverAge > 9;
      fresh.textContent = serverAge === null ? 'Waiting for update…' : 'Updated ' + dur(serverAge) + ' ago';
      fresh.className = 'cg-num' + (stale ? ' stale' : '');
      fresh.title = stale ? 'This information may be out of date' : 'When this information was last updated';
    }
    const armed = !!state.canary_armed;
    const sbCanPill = $('#sb-canary-pill');
    const sbCanState = $('#sb-canary-state');
    if (sbCanPill) sbCanPill.className = 'pill ' + (armed ? 'red' : 'green');
    if (sbCanState) sbCanState.textContent = armed ? 'Watching decoy files' : (state.status ? 'Not watching' : 'Checking…');
    const live = $('#sb-live');
    if (live) {
      live.textContent = autoPolling ? 'Live' : 'Paused';
      live.className = 'pill cg-num ' + (autoPolling ? 'green' : 'gray');
      live.title = autoPolling ? 'This dashboard updates automatically' : 'Updates are paused; what you see may be out of date';
    }
    if (fresh && !autoPolling) {
      fresh.textContent = 'Updates paused';
      fresh.className = 'cg-num stale';
      fresh.title = 'Click Resume live updates to see fresh information';
    }
    const btnRefresh = $('#btn-refresh');
    if (btnRefresh) btnRefresh.textContent = 'Refresh now';
    const btnAuto = $('#btn-autorefresh');
    if (btnAuto) btnAuto.textContent = autoPolling ? 'Pause live updates' : 'Resume live updates';
  }

  // ---------- renderers ----------
  function renderStatus(vm) {
    const s = state.status || {};
    const color = {green: '#2e9460', orange: '#b96f0c', red: '#b9382d'}[vm.cls];
    const lab = $('#status-label'); lab.textContent = vm.label; lab.className = 'label ' + vm.cls;
    const hero = $('.status-card'); if (hero) hero.dataset.state = vm.kind;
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
      const meaning = stopped ? 'Not running right now' : stale ? "Hasn't checked in recently" : 'Working normally';
      const ageText = age === null ? 'unknown' : dur(age) + ' ago';
      return `<li><span><strong>${esc(friendlyComponent(c.component))}</strong><span class="muted-text">: ${esc(componentJob(c.component))}</span><br>
        <span class="muted-text">Last check-in: <span class="cg-num">${esc(fmt(c.last_seen))}</span> (${esc(ageText)})</span></span>
        <span class="when"><span class="cg-num">${esc(ageText)}</span> ${tag} <span class="muted-text">${esc(meaning)}</span></span></li>`;
    }).join('') : `<li><span class="muted-text">We haven't heard from the protection tools yet. They'll appear here as soon as they check in.</span></li>`;
  }

  function renderLoadErrors() {
    const box = $('#load-errors');
    if (!box) return;
    const errs = [];
    if (state.errors.alerts) errs.push('Alerts feed unavailable: ' + state.errors.alerts);
    if (state.errors.snapshots) errs.push('Snapshots feed unavailable: ' + state.errors.snapshots);
    if (state.errors.adapters) errs.push('Adapter state unavailable: ' + state.errors.adapters);
    box.hidden = errs.length === 0;
    box.innerHTML = errs.length ? errs.map(e => `<div>${esc(e)}</div>`).join('')
      + '<button class="btn small" data-act="retry" type="button">Try again</button>' : '';
  }

  function renderLiveWarning() {
    const box = $('#live-warning');
    if (box) box.hidden = autoPolling;
  }

  function renderIncident() {
    const home = $('#view-home'), panel = $('#incident-panel');
    if (!home || !panel) return;
    const active = state.alerts.filter(a => a.status === 'active');
    const incident = active.length > 0;
    home.classList.toggle('incident', incident);
    panel.hidden = !incident;
    if (!incident) return;
    const first = active[0];
    setText($('#incident-count'), active.length + (active.length === 1 ? ' active alert' : ' active alerts'));
    setText($('#incident-copy'), 'We saw unusual file activity in ' + first.folder
      + ' at ' + fmt(first.detected_at) + '. A clean backup is ready. Open the alert to see what happened and choose a safe copy to restore.');
  }

  const CMD = {dismiss_alert: 'Marked alert as false alarm', resolve_alert: 'Marked alert resolved', restore_snapshot: 'Restored files from backup',
    disconnect_computer: 'Disconnect from network', reconnect_computer: 'Reconnect to network'};
  const PILL = {pending: ['Waiting', 'gray'], running: ['Running', 'orange'], done: ['Done', 'green'], failed: ['Failed', 'red']};
  const isSim = c => String(c.result_message || '').startsWith('SIMULATED');
  const cmdLabel = c => (CMD[c.type] || c.type);
  const alertTag = st => st === 'active' ? ['Active', 'red'] : st === 'dismissed' ? ['False alarm', 'gray'] : ['Resolved', 'green'];

  function alertCard(a) {
    const canary = a.source === 'canary';
    const narrative = canary
      ? 'We placed a decoy file here as a tripwire. It was just touched or changed. That is a strong sign that someone or something is altering your files without permission. Treat this as high-confidence ransomware activity.'
      : 'Many files changed in a short burst, the kind of pattern we see when ransomware locks files and holds them for ransom.';
    const entropy = Number(a.avg_entropy);
    const ent = Number.isFinite(entropy) ? entropy.toFixed(1) : '—';
    const badge = canary ? '<em class="badge red">Canary tripwire</em>' : '<em class="badge orange">Behavioral burst</em>';
    return `<article class="card alert-card${canary ? ' canary' : ''}">
      <div class="alert-head"><span class="icon-box red big"><b>!</b></span><div><h2>${canary ? 'Decoy file was touched' : 'Sudden burst of file changes'} ${badge}</h2>
        <div class="time cg-num">Alert #${esc(a.id)} · ${esc(fmt(a.detected_at))} · ${agoSpan(a.detected_at)}</div></div></div>
      <p>${esc(narrative)} Files in <strong>${esc(a.folder)}</strong> are affected.</p>
      <dl class="meta">
        <div><dt>FILES CHANGED</dt><dd class="cg-num">${esc(a.event_count)} in ${esc(a.window_seconds)} seconds</dd></div>
        <div><dt>KINDS OF FILES TOUCHED</dt><dd class="cg-num">${esc(a.distinct_extensions)}</dd></div>
        <div><dt>HOW SCRAMBLED THEY LOOK</dt><dd class="cg-num">${esc(entropyWord(entropy))} · ${esc(ent)} out of 8</dd></div>
        <div><dt>HOW WE SPOTTED IT</dt><dd>${esc(alertSource(a.source))}</dd></div>
      </dl>
      <p class="help-note">Not sure which button to use? <strong>False alarm</strong> closes this alert and changes nothing. <strong>Resolved</strong> marks it handled after you've checked. Your files stay as they are. <strong>Recover files</strong> restores an earlier clean copy. <strong>Disconnect</strong> takes this computer off the network (a practice run here).</p>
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
      : '<p class="empty">No alerts need your attention right now. If we notice unusual file activity, it will show up here automatically.</p>';
    const cap = $('#alert-cap');
    if (cap) cap.hidden = all.length < 50;
    const past = all.filter(a => a.status !== 'active');
    $('#alert-history').innerHTML = past.length ? past.map(a => {
      const [t, c] = alertTag(a.status);
      const resolved = a.resolved_at ? ` · resolved ${esc(fmt(a.resolved_at))} <span class="cg-num" title="${esc(a.resolved_at)}">(${esc(ago(a.resolved_at))})</span>` : '';
      return `<li><span>Alert #${esc(a.id)} · ${esc(alertSource(a.source))} in ${esc(a.folder)} (${esc(a.event_count)} file changes)</span><span class="when cg-num">${esc(fmt(a.detected_at))}${resolved} <em class="badge ${esc(c)}">${esc(t)}</em></span></li>`;
    }).join('') : '<li><span class="muted-text">No past alerts yet. Once you mark an alert as a false alarm or resolved, it will appear here.</span></li>';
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
        ? `Incomplete: ${esc(failedLabel)} could not be saved. Don't rely on this copy`
        : (Number(x.files_copied) === 0 ? 'No changes since the last backup'
          : esc(x.files_copied) + (Number(x.files_copied) === 1 ? ' file' : ' files') + ' · <span class="cg-num">' + esc(bytes(x.total_bytes)) + '</span>');
      const badges = (x === recommended ? '<em class="badge green">Recommended clean copy</em>' : '')
        + (x.suspect ? '<em class="badge orange">Flagged: may be unsafe</em>' : '')
        + (failed > 0 ? '<em class="badge red">' + esc(failedLabel) + ' not backed up</em>' : '');
      const recNote = x === recommended ? '<small class="rec-note">Safest choice: this copy was made while no alert was active.</small>' : '';
      const suspectWarn = x.suspect ? '<small class="cg-danger-text">Why this is flagged: an alert was active while this copy was being saved. Files inside may already be locked or scrambled. Restoring it could put those damaged files back. Choose a clean copy above whenever you can.</small>' : '';
      return `<li class="backup${x === recommended ? ' recent' : ''}${x.suspect ? ' suspect' : ''}">
      <span class="ico" aria-hidden="true">↓</span>
      <div class="info"><strong>${esc(x.name)}</strong> ${badges}
        <small>${subtitle} · <span class="cg-num">${esc(fmt(x.created_at))}</span> (${agoSpan(x.created_at)}) · took <span class="cg-num">${esc(dur(Number(x.duration_sec)))}</span></small>
        <small>Original folder: <span class="cg-mono" title="${esc(x.source_folder)}">${esc(x.source_folder)}</span></small>${recNote}${suspectWarn}</div>
      <button class="btn" data-act="restore" data-name="${esc(x.name)}">Restore this backup</button></li>`;
    }).join('')
      : `<li class="empty">No backups yet. We'll save copies of your files automatically on a regular schedule, and they'll show up here.</li>`;
  }

  function renderNotifications() {
    $('#notif-list').innerHTML = state.commands.length ? state.commands.map(c => {
      const [t, k] = PILL[c.status] || [c.status, 'gray'];
      const summary = payloadSummary(c);
      return `<li><span><strong>${esc(cmdLabel(c))}</strong> ${modeBadge(c)}<br>
        <span class="plain-summary">${esc(plainSummary(c))}</span><br>
        <span class="muted-text cg-num">Exact details: ${esc(summary ? summary + ' · ' : '')}${esc(c.result_message || '')}</span></span>
        <span class="when cg-num">${esc(fmt(c.created_at))} <em class="pill ${esc(k)}">${esc(t)}</em></span></li>`;
    }).join('') : '<li><span class="muted-text">Nothing here yet. Actions like restoring a backup or disconnecting will appear here.</span></li>';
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
      `<li><span>${esc(i.text)}</span><span class="when cg-num">${esc(fmt(i.t))} <em class="badge ${esc(i.tag[1])}">${esc(i.tag[0])}</em></span></li>`).join('')
      : `<li><span class="muted-text">Nothing has happened yet. Backups and alerts will appear here as soon as there's something to report.</span></li>`;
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
          <span class="plain-summary">${esc(plainSummary(c))}</span><br>
          <span class="muted-text cg-num">Exact details: ${esc(summary ? summary + ' · ' : '')}${esc(c.result_message || '')}</span></span>
        <span class="when cg-num">${esc(fmt(c.created_at))}${completed} <em class="pill ${esc(k)}">${esc(t)}</em></span>
      </li>`;
    }).join('')
      : '<li class="empty">No actions yet. When you mark an alert, restore a backup, or disconnect, it will be recorded here.</li>';
  }

  function renderAdapters() {
    const list = $('#adapter-list');
    const adapters = state.adapters || [];
    const sel = $('#adapter-select');
    if (sel) {
      sel.innerHTML = adapters.map(a => `<option value="${esc(a.name)}">${esc(a.name)}</option>`).join('');
    }
    if (state.adaptersError) {
      if (list) list.innerHTML = `<li class="empty">${esc(state.adaptersError)} We'll try again automatically.</li>`;
      return;
    }
    if (list) list.innerHTML = adapters.length ? adapters.map(a => `
      <li class="backup">
        <span class="ico" aria-hidden="true">⇢</span>
        <div class="info"><strong>${esc(a.name)}</strong>
          <small>Network connection: ${a.active ? 'connected' : 'disconnected'} · Adapter: ${esc(a.admin_state)} · ${esc(a.connection_state)}</small>
        </div>
        <span class="badge ${a.active ? 'green' : 'gray'}">${esc(a.active ? 'connected' : 'disconnected')}</span>
      </li>`).join('')
      : `<li class="empty">No network adapters found yet. They'll appear here once the app checks your computer's connections.</li>`;
  }

  function renderNetwork() {
    const badge = $('#containment-mode');
    const outcome = $('#network-outcome');
    const recent = state.commands.find(c => c.type === 'disconnect_computer' || c.type === 'reconnect_computer');
    const real = !!recent && isReal(recent);
    if (badge) {
      badge.textContent = real ? 'LIVE' : 'SIMULATED';
      badge.className = 'pill ' + (real ? 'red' : 'orange');
      badge.title = real ? 'Live isolation is on: these buttons make a real network change' : 'Practice run: these buttons do not change your network';
    }
    if (!outcome) return;
    outcome.innerHTML = recent ? `<div class="card storage"><strong>${esc(cmdLabel(recent))}</strong> ${modeBadge(recent)}
      <div class="outcome-plain">${real ? 'This really changed your network connection.' : 'Practice run. Your network was not actually changed.'}</div>
      <div class="muted-text">Exact result: ${esc(recent.result_message || '')}</div>
      <div class="when cg-num">${esc(fmt(recent.created_at))} · ${esc(recent.status)}</div></div>`
      : '<p class="empty">No isolation action yet. Use the buttons below to take this computer off the network, or put it back on.</p>';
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
    renderLiveWarning();
    section('incident', state.alerts, renderIncident);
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
    if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
    lastFocus = null;
  }
  function openModal({title, body, confirm, danger, onConfirm}) {
    closeModal();
    lastFocus = document.activeElement;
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
      toast('info', 'Request sent', "We're carrying out your request…", 6000);
      for (let i = 0; i < 60; i++) {
        await sleep(1000);
        const c = await api('/api/commands/' + id);
        if (c.status === 'done' || c.status === 'failed') {
          toast(c.status === 'done' ? 'ok' : 'bad', plainSummary(c), c.result_message || '(no message)', 12000);
          return;
        }
      }
      toast('warn', 'Still waiting', 'This is taking longer than expected. Check Notifications for the result.');
    } catch (e) {
      toast('bad', 'Could not complete the request', e.message);
    } finally {
      busy = false; document.body.classList.remove('busy'); poll();
    }
  }

  function openRestore(snap) {
    openModal({
      title: 'Restore files from this backup?',
      body: `<p>We'll copy the files from <strong>${esc(snap.name)}</strong> (saved ${esc(fmt(snap.created_at))}) back onto this computer.</p>
        ${snap.suspect ? `<p class="warn-text"><strong>Don't use this copy unless it's your only option.</strong> An alert was active while it was being saved, so files inside may already be locked or scrambled by ransomware. Restoring it would put those damaged files back. Choose a copy marked "Recommended" on the Backups page instead.</p>` : ''}
        <label for="r-target">Where should the files go?</label>
        <select id="r-target">
          <option value="${esc('restored/' + snap.name)}">A new folder (leaves your current files alone, recommended)</option>
          <option value="${esc(snap.source_folder)}">The original folder (overwrites your current files)</option>
        </select>`,
      confirm: 'Restore files',
      onConfirm: () => {
        const target = $('#r-target').value;   // read before the modal closes
        runCommand('restore_snapshot', {snapshot_name: snap.name, target_folder: target});
      },
    });
  }

  function onAction(b) {
    const id = Number(b.dataset.id), alert = state.alerts.find(a => a.id === id);
    switch (b.dataset.act) {
      case 'retry':
        poll();
        break;
      case 'dismiss':
        if (!alert) return;
        openModal({title: 'Mark this as a false alarm?', body: "<p>If this turns out to be harmless, choose this. We'll close the alert and leave your files and computer exactly as they are. Nothing is restored or disconnected.</p>",
          confirm: 'Mark as false alarm', onConfirm: () => runCommand('dismiss_alert', {alert_id: id})});
        break;
      case 'resolve':
        if (!alert) return;
        openModal({title: 'Mark this alert resolved?', body: "<p>Choose this once you've checked things and are confident it's handled. We'll mark the alert resolved and keep it in your history. Your files are not changed.</p>",
          confirm: 'Mark resolved', onConfirm: () => runCommand('resolve_alert', {alert_id: id})});
        break;
      case 'recover': {
        if (!alert) return;
        const t = Date.parse(alert.detected_at);   // newest backup that is not suspect and predates the alert
        const snap = state.snapshots.find(x => !x.suspect && Date.parse(x.created_at) < t);
        if (!snap) { toast('bad', 'No clean backup found', "We couldn't find a clean backup made before this alert. Open Backups and check the flagged copies carefully."); return; }
        openRestore(snap);
        break;
      }
      case 'disconnect':
        openModal({title: 'Disconnect from the network?', danger: true,
          body: "<p>This takes this computer off the network to stop an attack from spreading.</p><p><strong>In this prototype it's a practice run:</strong> nothing is actually disconnected unless real isolation was switched on by an administrator. The result will tell you what happened.</p>",
          confirm: 'Disconnect from network', onConfirm: () => runCommand('disconnect_computer', {reason: 'dashboard'})});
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
  $('#btn-autorefresh').addEventListener('click', () => {
    autoPolling = !autoPolling;
    renderStatusBar();
    renderLiveWarning();
    if (autoPolling) poll();
  });
  $('#btn-resume').addEventListener('click', () => {
    autoPolling = true;
    renderStatusBar();
    renderLiveWarning();
    poll();
  });
  $('#btn-incident-review').addEventListener('click', () => { location.hash = 'alerts'; });
  $('#btn-disconnect').addEventListener('click', () => openModal({
    title: 'Disconnect from the network?',
    danger: true,
    body: "<p>This takes this computer off the network to stop an attack from spreading.</p><p><strong>In this prototype it's a practice run:</strong> nothing is actually disconnected unless real isolation was switched on by an administrator. The result will tell you what happened.</p>",
    confirm: 'Disconnect from network',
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
      toast('bad', 'Possible ransomware activity', `${a.source === 'canary' ? 'A decoy file was touched' : a.event_count + ' files changed quickly'} in ${a.folder}. Open Alerts to see what to do.`, 15000);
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
  setInterval(() => { if (autoPolling) poll(); }, POLL_MS);
})();