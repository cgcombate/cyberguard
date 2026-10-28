(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const svg = p => `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
  const ICONS = {
    warn: svg('<path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17v.5"/>'),
    cloud: svg('<path d="M7 18a4 4 0 0 1-.5-7.97A6 6 0 0 1 18 9.5 4.5 4.5 0 0 1 17.5 18H7z"/><path d="M9 13l3-3 3 3"/>'),
    storage: svg('<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M12 16V9M9 12l3-3 3 3"/>'),
    file: svg('<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M12 17v-6M9 13l3-3 3 3"/>'),
    restore: svg('<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 8v4l3 2"/>'),
    net: svg('<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 21h8M12 16v5M9.5 7.5l5 5M14.5 7.5l-5 5"/>'),
    info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.5"/>'),
    down: svg('<path d="M12 4v12M7 11l5 5 5-5M5 20h14"/>')
  };
  // Crisp warning triangle + exclamation mark (SVG, not raster) used in all
  // non-green states. Scaled to ~40% of the 110px ring, thin stroke with
  // rounded joins, exclamation mark centered inside.
  const WARNING_ICON = `<svg x="35" y="35" width="40" height="40" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
    <path d="M12 2 L2 22 L22 22 Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>
    <path d="M12 9 V15" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
    <path d="M12 17 L12 19" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
  </svg>`;
  const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

  // ------------------------------------------------------------------
  // Configuration
  // ------------------------------------------------------------------
  const API = '';
  const POLL_INTERVAL = 3000;
  const COMMAND_POLL = 1000;
  const STALE_SECONDS = 15;
  let backupIntervalMinutes = 5;

  // ------------------------------------------------------------------
  // Render-state tracking (avoid full re-render on every poll)
  // ------------------------------------------------------------------
  const renderState = {
    statusHash: null,
    alertsHash: null,
    snapshotsHash: null,
    commandsHash: null,
    lastRenderTime: 0,
  };

  function hashOf(obj) {
    return JSON.stringify(obj);
  }

  function dataChanged() {
    const h = {
      status: hashOf(state.status),
      alerts: hashOf(state.alerts),
      snapshots: hashOf(state.snapshots),
      commands: hashOf(state.commands),
    };
    const changed =
      h.status !== renderState.statusHash ||
      h.alerts !== renderState.alertsHash ||
      h.snapshots !== renderState.snapshotsHash ||
      h.commands !== renderState.commandsHash;
    renderState.statusHash = h.status;
    renderState.alertsHash = h.alerts;
    renderState.snapshotsHash = h.snapshots;
    renderState.commandsHash = h.commands;
    return changed;
  }

  // ------------------------------------------------------------------
  // API helpers
  // ------------------------------------------------------------------
  async function apiFetch(path, {method = 'GET', body} = {}) {
    const opts = {method};
    if (body) {
      opts.headers = {'Content-Type': 'application/json'};
      opts.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(`${API}${path}`, opts);
    } catch (err) {
      throw new Error(`NETWORK_ERROR: ${err.message}`);
    }
    if (!res.ok) {
      let detail = '';
      try {
        const d = await res.json();
        detail = d.error || '';
      } catch { /* ignore */ }
      throw new Error(`HTTP ${res.status}${detail ? ': ' + detail : ''}`);
    }
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }

  // ------------------------------------------------------------------
  // Formatting
  // ------------------------------------------------------------------
  function formatTime(iso) {
    if (!iso) return '—';
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return iso;
      return d.toLocaleString(undefined, {month: 'short', day: 'numeric',
                                          hour: '2-digit', minute: '2-digit'});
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
    const hrs = Math.floor(mins / 60);
    return `${hrs} hr ago`;
  }

  function truncatePath(path, maxLen = 40) {
    if (!path) return '—';
    if (path.length <= maxLen) return path;
    return path.slice(0, maxLen - 3) + '…';
  }

  // ------------------------------------------------------------------
  // Shared state
  // ------------------------------------------------------------------
  const state = {
    status: null,
    alerts: [],
    snapshots: [],
    commands: [],
    apiError: null,
    polling: true,
  };

  // ------------------------------------------------------------------
  // Animation state
  // ------------------------------------------------------------------
  const prefersReduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const anim = {
    enabled: !prefersReduced,
    initialized: false,
    previousKind: null,
    lastStats: { backup: null, alerts: null, snapshots: null },
  };

  function shouldAnimate(newKind) {
    if (!anim.enabled) return false;
    if (!anim.initialized) { anim.initialized = true; return true; }
    return newKind !== anim.previousKind;
  }

  function countUp(el, from, to) {
    if (!anim.enabled) { el.textContent = to; return; }
    anime({
      targets: { value: from },
      value: to,
      duration: 700,
      easing: 'easeOutExpo',
      round: 1,
      update: a => { el.textContent = Math.round(a.animatables[0].target.value); }
    });
  }

  function setRingPulse(kind) {
    const ring = $('#status-ring');
    ring.classList.remove('pulse-calm', 'pulse-alert');
    if (kind === 'ok') ring.classList.add('pulse-calm');
    else if (kind === 'alert') ring.classList.add('pulse-alert');
  }

  function staggeredEntrance() {
    if (!anim.enabled) return;
    const targets = [$('#status-card'), ...$$('.stat')];
    anime({
      targets,
      opacity: [0, 1],
      translateY: [12, 0],
      duration: 600,
      delay: anime.stagger(100),
      easing: 'easeOutCubic',
    });
  }

  function animateOnKindChange(newKind) {
    if (!anim.enabled) return;
    setRingPulse(newKind);
    if (!anim.initialized) {
      staggeredEntrance();
    }
  }

  // ------------------------------------------------------------------
  // Status rules
  // ------------------------------------------------------------------
  function statusRule(st) {
    if (st.apiError) {
      const isNetwork = st.apiError.startsWith('NETWORK_ERROR');
      return {
        kind: 'error', cls: 'red', icon: 'warn',
        label: isNetwork ? 'SERVICE UNREACHABLE' : 'API ERROR',
        title: isNetwork
          ? 'CyberGuard service unreachable'
          : st.apiError.replace('NETWORK_ERROR: ', 'API error '),
        message: st.apiError.replace('NETWORK_ERROR: ', ''),
      };
    }
    const data = st.status || {};
    if (data.active_alerts > 0) {
      return {
        kind: 'alert', cls: 'red', icon: 'warn',
        label: 'ACTIVE ALERT',
        title: `${data.active_alerts} active alert(s) - attention needed`,
        message: 'Open the Alerts page to dismiss the alert or disconnect the affected computer.',
      };
    }
    const fm = (data.components || []).find(c => c.component === 'file_monitor');
    const stale = fm ? ageSeconds(fm.last_seen) > STALE_SECONDS : true;
    const monitoring = fm ? fm.state === 'monitoring' : false;
    if (!fm || stale || !monitoring) {
      return {
        kind: 'off', cls: 'orange', icon: 'warn',
        label: 'PROTECTION OFF',
        title: 'Protection off - monitor heartbeat stale',
        message: 'The file monitor has not checked in recently. Start monitoring to resume protection.',
      };
    }
    return {
      kind: 'ok', cls: 'green', icon: 'ok',
      label: 'PROTECTED',
      title: 'Your store is protected',
      message: '',
    };
  }

  // ------------------------------------------------------------------
  // Alert modal / notification signaling
  // ------------------------------------------------------------------
  function showAlertModal(alert) {
    openModal({
      icon: 'warn', iconClass: 'ib-danger', variant: 'danger',
      title: '⚠ Active Alert Detected',
      desc: `Unusual file activity detected on ${esc(alert.folder)} (${esc(alert.event_count)} file changes, entropy ${esc(alert.avg_entropy)}). This can be a sign of a ransomware attack.`,
      extra: `<div class="modal-actions">
        <button class="btn secondary" data-alert-act="view" data-alert-id="${alert.id}" data-folder="${esc(alert.folder)}" data-detected="${esc(alert.detected_at)}">View alert</button>
        <button class="btn primary" data-alert-act="false-alarm" data-alert-id="${alert.id}" data-folder="${esc(alert.folder)}" data-detected="${esc(alert.detected_at)}">Mark as false alarm</button>
        <button class="btn danger" data-alert-act="recover" data-alert-id="${alert.id}" data-folder="${esc(alert.folder)}" data-detected="${esc(alert.detected_at)}">Recover from backup</button>
      </div>`,
      confirm: 'Close',
      onConfirm: () => {
        closeModal();
      },
    });
  }

  let lastAlertedId = null;
  let alertQueue = [];
  let alertModalShown = false;

  function checkNewAlerts() {
    const active = (state.alerts || []).filter(a => a.status === 'active');
    const newest = active.length ? active[0] : null;
    if (newest && newest.id !== lastAlertedId) {
      lastAlertedId = newest.id;
      if (alertModalShown) {
        alertQueue.push(newest);
      } else {
        alertModalShown = true;
        showAlertModal(newest);
        toast('danger', 'Active alert detected',
          `Unusual file activity on ${esc(newest.folder)} — ${esc(newest.event_count)} file changes. Open Alerts to dismiss or disconnect.`, 15000);
      }
    }
  }

  // ------------------------------------------------------------------
  // Shared modal
  // ------------------------------------------------------------------
  let modalState = null;
  function openModal(c, opener) {
    closeModal(true);
    const root = $('#modal-root');
    const extra = c.extra ? `<div class="modal-fields">${c.extra}</div>` : '';
    const actions = c.actions ? `<div class="modal-actions">${c.actions}</div>` : '';
    root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-labelledby="m-title" aria-describedby="m-desc">
      <span class="icon-box ${c.iconClass}">${ICONS[c.icon]}</span><h2 id="m-title">${esc(c.title)}</h2><p id="m-desc">${esc(c.desc)}</p>
      ${extra}${actions}
      <button class="btn ${c.variant}" data-act="ok">${esc(c.confirm)}</button><button class="btn secondary" data-act="cancel">Cancel</button></div>`;
    root.hidden = false;
    const opener_ = opener || document.activeElement;
    const dlg = $('.modal', root);
    const bg = [$('#app-header'), $('#app-main'), $('#toasts')];
    bg.forEach(n => n.setAttribute('inert', ''));
    const onKey = e => {
      if (e.key === 'Escape') { e.preventDefault(); closeModal(); }
      if (e.key === 'Tab') {
        const f = $$('button', dlg), first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    const onClick = e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (act === 'cancel' || e.target === root) { closeModal(); return; }
      if (act === 'ok') { c.onConfirm && c.onConfirm(); return; }
      if (act && act.startsWith('alert-')) {
        const subAct = act.replace('alert-', '');
        closeModal();
        handleAlertAction(subAct, c.data || {});
        return;
      }
      if (act && act.startsWith('restore-')) {
        const subAct = act.replace('restore-', '');
        closeModal();
        handleRestoreAction(subAct, c.data || {});
        return;
      }
    };
    document.addEventListener('keydown', onKey); root.addEventListener('click', onClick);
    modalState = {root, bg, onKey, onClick, opener: opener_};
    $('[data-act=ok]', dlg).focus();
  }
  function closeModal(silent) {
    if (!modalState) return;
    const {root, bg, onKey, onClick, opener} = modalState;
    document.removeEventListener('keydown', onKey); root.removeEventListener('click', onClick);
    bg.forEach(n => n.removeAttribute('inert'));
    root.hidden = true; root.innerHTML = ''; modalState = null;
    alertModalShown = false;
    // Process queued alert
    if (alertQueue.length > 0) {
      const next = alertQueue.shift();
      alertModalShown = true;
      showAlertModal(next);
      toast('danger', 'Active alert detected',
        `Unusual file activity on ${esc(next.folder)} — ${esc(next.event_count)} file changes. Open Alerts to dismiss or disconnect.`, 15000);
    }
    if (!silent && opener && document.contains(opener)) opener.focus();
  }

  // ------------------------------------------------------------------
  // Alert action handlers
  // ------------------------------------------------------------------
  async function handleAlertAction(action, data) {
    const alertId = data.alertId;
    if (action === 'false-alarm') {
      await postCommand('resolve_alert', {alert_id: alertId}, pollOnce);
    } else if (action === 'recover') {
      await handleRecover(alertId, data.folder, data.detected);
    } else if (action === 'view') {
      show('alerts', {focus: true});
    }
  }

  async function handleRecover(alertId, folder, detectedAt) {
    // Find latest non-suspect snapshot before the alert's detected_at
    const snaps = state.snapshots || [];
    const alertTime = new Date(detectedAt).getTime();
    const nonSuspectBefore = snaps
      .filter(s => !s.suspect && new Date(s.created_at).getTime() < alertTime)
      .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());

    if (nonSuspectBefore.length === 0) {
      toast('danger', 'Recover failed', 'No clean snapshot found before the alert was detected.');
      return;
    }

    const targetSnap = nonSuspectBefore[0];
    openModal({
      icon: 'restore', iconClass: 'ib-warn', variant: 'danger',
      title: 'Recover from clean backup',
      desc: `This will restore files from snapshot "${esc(targetSnap.name)}" (taken ${formatTime(targetSnap.created_at)}) into the watched folder "${esc(folder)}". This will overwrite current files.`,
      extra: `<div class="restore-options">
        <p><strong>Snapshot:</strong> ${esc(targetSnap.name)}</p>
        <p><strong>Snapshot time:</strong> ${formatTime(targetSnap.created_at)}</p>
        <p><strong>Alert time:</strong> ${formatTime(detectedAt)}</p>
        <p><strong>Files in snapshot:</strong> ${esc(targetSnap.files_copied)}</p>
        <p style="color:var(--red)"><strong>Warning:</strong> This will overwrite files in the watched folder. Any changes since the snapshot will be lost.</p>
      </div>`,
      confirm: 'Recover now',
      data: {snapshotName: targetSnap.name, targetFolder: folder, alertId},
      onConfirm: async () => {
        closeModal();
        await postCommand('restore_snapshot',
          {snapshot_name: targetSnap.name, target_folder: folder},
          pollOnce);
      },
    });
  }

  async function handleRestoreAction(action, data) {
    if (action === 'confirm-recover') {
      closeModal();
      await postCommand('restore_snapshot',
        {snapshot_name: data.snapshotName, target_folder: data.targetFolder},
        pollOnce);
    }
  }

  // ------------------------------------------------------------------
  // Toasts
  // ------------------------------------------------------------------
  function toast(type, title, msg, duration = 7000) {
    const region = $('#toasts');
    const el = document.createElement('div');
    el.className = 'toast';
    el.setAttribute('role', type === 'danger' ? 'alert' : 'status');
    const ib = {danger: 'ib-danger', success: 'ib-success', warn: 'ib-warn', info: 'ib-info'}[type] || 'ib-info';
    el.innerHTML = `<span class="icon-box ${ib}">${ICONS.info}</span><div><h4>${esc(title)}</h4><p>${esc(msg)}</p></div>`;
    const x = document.createElement('button');
    x.className = 'x'; x.setAttribute('aria-label', 'Dismiss notification'); x.innerHTML = '&times;';
    x.addEventListener('click', () => { clearTimeout(t); el.remove(); });
    el.append(x);
    region.append(el);
    while (region.children.length > 4) region.firstChild.remove();
    const t = setTimeout(() => el.remove(), duration);
    return el;
  }

  // ------------------------------------------------------------------
  // Commands
  // ------------------------------------------------------------------
  let pendingCommandId = null;

  async function postCommand(type, payload, onTerminal) {
    if (pendingCommandId !== null) {
      toast('danger', 'Command in progress', 'Wait for the current command to finish.');
      return;
    }
    pendingCommandId = Date.now();
    toast('info', 'Command sent', `Creating ${type} command…`, 12000);
    try {
      const res = await apiFetch('/api/commands', {method: 'POST', body: {type, payload}});
      const cmdId = res.id;
      toast('info', `Command #${cmdId} created`, 'Waiting for the command worker to finish…', 12000);
      await pollCommand(cmdId, onTerminal);
      return cmdId;
    } finally {
      pendingCommandId = null;
    }
  }

  async function pollCommand(cmdId, onTerminal) {
    try {
      const cmd = await apiFetch(`/api/commands/${cmdId}`);
      if (cmd.status === 'pending' || cmd.status === 'running') {
        setTimeout(() => pollCommand(cmdId, onTerminal), COMMAND_POLL);
        return;
      }
      showCommandResult(cmd);
      if (onTerminal) onTerminal(cmd);
    } catch (err) {
      toast('danger', 'Command check failed', err.message);
      if (onTerminal) onTerminal(null);
    }
  }

  function showCommandResult(cmd) {
    const ok = cmd && cmd.status === 'done';
    const msg = cmd && cmd.result_message ? cmd.result_message : 'No result returned';
    toast(ok ? 'success' : 'danger',
          `Command #${cmd.id} ${cmd.status || 'failed'}`,
          msg,
          ok ? 7000 : 12000);
    setTimeout(pollOnce, 1000);
  }

  // ------------------------------------------------------------------
  // Action handlers
  // ------------------------------------------------------------------
  async function handleDismiss(alertId) {
    openModal({
      icon: 'warn', iconClass: 'ib-warn', variant: 'primary',
      title: 'Mark as false alarm?',
      desc: 'This will mark the alert as resolved (false alarm). No files or computers are changed.',
      confirm: 'Mark as false alarm',
      data: {alertId},
      onConfirm: async () => {
        closeModal();
        await postCommand('resolve_alert', {alert_id: alertId}, pollOnce);
      },
    });
  }

  async function handleDisconnect(alertId) {
    openModal({
      icon: 'net', iconClass: 'ib-danger', variant: 'danger',
      title: 'Disconnect this computer from the network?',
      desc: 'This will stop the computer from communicating with other devices until you reconnect it. This command runs in simulated mode: no real network connection is changed.',
      confirm: 'Disconnect now',
      onConfirm: async () => {
        closeModal();
        await postCommand('disconnect_computer', {}, pollOnce);
      },
    });
  }

  async function handleRestore(snapshotName) {
    // Fetch adapter list for restore location dropdown
    let adapters = [];
    try {
      const resp = await apiFetch('/api/adapters');
      adapters = resp.adapters || [];
    } catch { /* ignore */ }

    const options = [
      {value: `restored_${snapshotName}`, label: 'Restored files folder (safe copy)'},
      {value: `original_${snapshotName}`, label: 'Original location (overwrites current files)'},
    ];
    const optionsHtml = options.map(o =>
      `<option value="${esc(o.value)}">${esc(o.label)}</option>`
    ).join('');

    openModal({
      icon: 'restore', iconClass: 'ib-warn', variant: 'primary',
      title: 'Restore files from this backup?',
      desc: `This will replace the files in the target folder with the copy saved in snapshot ${esc(snapshotName)}.`,
      extra: `<div class="restore-options">
        <label>Restore to</label>
        <select id="restore-target">${optionsHtml}</select>
      </div>`,
      confirm: 'Restore now',
      data: {snapshotName},
      onConfirm: async () => {
        const target = $('#restore-target') && $('#restore-target').value.trim();
        if (!target) {
          toast('danger', 'Restore cancelled', 'Please select a target folder.');
          return;
        }
        closeModal();
        await postCommand('restore_snapshot',
          {snapshot_name: snapshotName, target_folder: target},
          pollOnce);
      },
    });
  }

  // ------------------------------------------------------------------
  // Polling
  // ------------------------------------------------------------------
  let pollTimer = null;
  let visibilityPaused = false;

  async function pollOnce() {
    if (!state.polling || visibilityPaused) return;
    const results = await Promise.allSettled([
      apiFetch('/api/status'),
      apiFetch('/api/alerts?limit=50'),
      apiFetch('/api/snapshots?limit=50'),
      apiFetch('/api/commands?limit=50'),
    ]);

    if (results[0].status === 'rejected') {
      state.apiError = results[0].reason.message;
      state.status = null;
    } else {
      state.apiError = null;
      state.status = results[0].value;
      if (state.status && typeof state.status.backup_interval_minutes === 'number') {
        backupIntervalMinutes = state.status.backup_interval_minutes;
      }
    }
    if (results[1].status === 'fulfilled') state.alerts = results[1].value.alerts || [];
    if (results[2].status === 'fulfilled') state.snapshots = results[2].value.snapshots || [];
    if (results[3].status === 'fulfilled') state.commands = results[3].value.commands || [];

    if (!dataChanged()) return; // Skip render if nothing changed

    const newRule = statusRule(state);
    const animate = shouldAnimate(newRule.kind);
    renderAll(animate);
    if (animate) animateOnKindChange(newRule.kind);
    anim.previousKind = newRule.kind;

    checkNewAlerts();
  }

  function startPolling() {
    pollOnce();
    pollTimer = setInterval(pollOnce, POLL_INTERVAL);
  }
  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
  }

  // Pause polling when tab is hidden
  document.addEventListener('visibilitychange', () => {
    visibilityPaused = document.hidden;
    if (!visibilityPaused) pollOnce();
  });

  // ------------------------------------------------------------------
  // Renderers
  // ------------------------------------------------------------------
  function renderStatus(animate = false) {
    const rule = statusRule(state);
    const label = $('#status-label');
    const title = $('#status-title');
    const message = $('#status-message');
    const ring = $('#status-ring');
    const mark = $('#status-mark');
    const errorBanner = $('#api-error');
    const homeBanner = $('#home-banner');
    const heartbeatText = $('#heartbeat-text');
    const heartbeatValue = $('#heartbeat-value');
    const connDot = $('#conn-status');

    label.textContent = rule.label;
    label.className = 'label ' + rule.cls;
    title.textContent = rule.title;

    if (rule.kind === 'ok') {
      const lb = state.status && state.status.last_backup;
      if (lb) {
        message.textContent = `No unusual activity found. Last backup ${ageDisplay(lb)}.`;
      } else {
        message.textContent = 'No unusual activity found. No backup yet.';
      }
    } else {
      message.textContent = rule.message;
    }

    const isGreen = rule.cls === 'green';
    ring.setAttribute('stroke', isGreen ? '#2e9460' :
                      rule.cls === 'orange' ? '#b96f0c' : '#b9382d');
    if (isGreen) {
      mark.setAttribute('d', 'M33 56l16 16 29-30');
      mark.setAttribute('stroke', '#2e9460');
      mark.removeAttribute('hidden');
    } else {
      mark.setAttribute('d', '');
      mark.setAttribute('hidden', '');
      ring.parentNode.innerHTML = ring.parentNode.innerHTML.replace(
        /<path[^>]*id="status-mark"[^>]*\/>/, ''
      ) + WARNING_ICON;
    }

    if (state.status) {
      const backupVal = formatTime(state.status.last_backup) || 'No backup yet';
      const alertsVal = state.status.active_alerts;
      const snapshotsVal = state.status.total_snapshots;

      $('#stat-backup').textContent = backupVal;
      $('#stat-alerts').textContent = alertsVal;
      $('#stat-snapshots').textContent = snapshotsVal;

      if (animate && anim.enabled) {
        try {
          countUp($('#stat-alerts'), anim.lastStats.alerts ?? 0, alertsVal);
          countUp($('#stat-snapshots'), anim.lastStats.snapshots ?? 0, snapshotsVal);
        } catch { /* animation failed */ }
      }

      anim.lastStats.backup = backupVal;
      anim.lastStats.alerts = alertsVal;
      anim.lastStats.snapshots = snapshotsVal;

      const fm = (state.status.components || []).find(c => c.component === 'file_monitor');
      if (fm && fm.last_seen) {
        const secs = Math.floor(ageSeconds(fm.last_seen));
        heartbeatText.hidden = false;
        heartbeatValue.textContent = secs < 60 ? `${secs}s` : `${Math.floor(secs / 60)} min`;
        heartbeatValue.className = secs > STALE_SECONDS ? 'muted-text' : '';
      } else {
        heartbeatText.hidden = true;
      }
    } else {
      $('#stat-backup').textContent = '—';
      $('#stat-alerts').textContent = '—';
      $('#stat-snapshots').textContent = '—';
      heartbeatText.hidden = true;
    }

    if (state.apiError) {
      errorBanner.hidden = false;
      errorBanner.className = 'banner api-error error';
      connDot.className = 'conn-dot conn-disconnected';
    } else {
      errorBanner.hidden = true;
      errorBanner.className = 'banner api-error';
      connDot.className = 'conn-dot conn-connected';
    }
    homeBanner.hidden = rule.kind !== 'ok';

    if (animate) setRingPulse(rule.kind);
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
    const isActive = alert.status === 'active';
    const actions = isActive ? `
      <div class="btn-row">
        <button class="btn secondary" data-dismiss="${alert.id}">Mark as false alarm</button>
        <button class="btn danger" data-disconnect="${alert.id}">Disconnect computer</button>
        <button class="btn primary" data-recover="${alert.id}" data-folder="${esc(alert.folder)}" data-detected="${esc(alert.detected_at)}">Recover from backup</button>
      </div>` : '';
    return `<article class="card alert-card${active ? '' : ' faded'}">
      <div class="alert-head">
        <span class="icon-box ${active ? 'red big' : 'gray big'}">${active ? ICONS.warn : ICONS.info}</span>
        <div>
          <h2>Unusual file activity on ${esc(alert.folder)}</h2>
          <div class="time">${formatTime(alert.detected_at)} · <em class="badge ${badgeCls}">${esc(alert.status)}</em></div>
        </div>
      </div>
      <p>A large number of files started changing very quickly in ${esc(alert.folder)} (${esc(alert.event_count)} file changes, average write entropy ${esc(alert.avg_entropy)}). This can be a sign of a ransomware attack, where files are locked and held for ransom.</p>
      ${alertMeta(alert)}
      ${actions}
    </article>`;
  }

  function renderAlerts() {
    const active = (state.alerts || []).filter(a => a.status === 'active');
    $('#alert-list').innerHTML = active.length
      ? active.map(a => alertCard(a, true)).join('')
      : '<li class="empty-item"><span class="muted-text">No active alerts.</span></li>';
    $('#no-active-alerts').hidden = active.length !== 0;

    const history = (state.alerts || []).filter(a => a.status !== 'active');
    $('#alert-history').innerHTML = history.length
      ? history.map(a => `
        <li>
          <span>Unusual file activity on ${esc(a.folder)} — ${esc(a.event_count)} file changes</span>
          <span class="when">${formatTime(a.detected_at)} <em class="badge ${a.status === 'dismissed' ? 'gray' : 'green'}">${esc(a.status)}</em></span>
        </li>`).join('')
      : '<li class="empty-item"><span class="muted-text">No alert history yet.</span></li>';
  }

  function renderSnapshots() {
    const list = $('#backup-list');
    const snaps = state.snapshots || [];

    // Show latest 10, collapse consecutive "No changes" runs
    const displaySnaps = [];
    let prevZero = false;
    for (const s of snaps) {
      const isZero = s.files_copied === 0;
      if (isZero && prevZero) continue;
      displaySnaps.push(s);
      prevZero = isZero;
      if (displaySnaps.length >= 10) break;
    }
    const hasMore = snaps.length > displaySnaps.length;

    list.innerHTML = displaySnaps.length
      ? displaySnaps.map(s => `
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
      + (hasMore ? `<li class="empty-item"><button class="btn secondary" onclick="showMoreSnapshots()">Show more (${snaps.length - displaySnaps.length} more)</button></li>` : '')
      : '<li class="empty-item"><span class="muted-text">No snapshots yet.</span></li>';
  }

  window.showMoreSnapshots = function() {
    // Simple approach: increase limit and re-poll
    // For now, just fetch more
    apiFetch('/api/snapshots?limit=50').then(d => {
      state.snapshots = d.snapshots || [];
      renderSnapshots();
    });
  };

  function renderSnapshotChart() {
    const svgEl = $('#size-chart');
    const emptyEl = $('#size-chart-empty');
    const card = $('#backup-size-chart');
    const snaps = (state.snapshots || []).slice().reverse();

    if (snaps.length < 2) {
      card.hidden = true;
      emptyEl.hidden = false;
      return;
    }
    card.hidden = false;
    emptyEl.hidden = true;

    const maxBytes = Math.max(...snaps.map(s => s.total_bytes));
    const width = 700;
    const height = 150;
    const padding = { top: 40, right: 30, bottom: 40, left: 45 };
    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;
    const step = chartWidth / Math.max(snaps.length - 1, 1);

    let points = '';
    let bars = '';
    let labels = '';
    snaps.forEach((s, i) => {
      const x = padding.left + i * step;
      const y = height - padding.bottom - (s.total_bytes / maxBytes) * chartHeight;
      points += `${x},${y} `;
      const barColor = s.suspect ? '#b9382d' : '#1d6654';
      bars += `<rect x="${x - 4}" y="${y}" width="8" height="${height - padding.bottom - y}" fill="${barColor}"/>`;
      // X-axis label (every other one to avoid crowding)
      if (i % Math.ceil(snaps.length / 8) === 0 || i === snaps.length - 1) {
        const labelY = height - padding.bottom + 16;
        labels += `<text x="${x}" y="${labelY}" text-anchor="middle" font-size="10" fill="var(--text2)">${new Date(s.created_at).toLocaleDateString()}</text>`;
      }
    });

    svgEl.setAttribute('width', width);
    svgEl.setAttribute('height', height);
    svgEl.innerHTML = `
      <polyline points="${points.trim()}" fill="none" stroke="#1d6654" stroke-width="2" stroke-linecap="round"/>
      ${bars}
      ${labels}
      <text x="10" y="18" font-size="11" fill="var(--text2)">Snapshot size</text>
      <text x="10" y="30" font-size="9" fill="var(--text2)">Max: ${formatBytes(maxBytes)}</text>
      <rect x="10" y="45" width="12" height="12" fill="#b9382d"/>
      <text x="26" y="55" font-size="9" fill="var(--text2)">Suspect</text>
      <rect x="10" y="62" width="12" height="12" fill="#1d6654"/>
      <text x="26" y="72" font-size="9" fill="var(--text2)">Normal</text>
      ${snaps[0] ? `<text x="${padding.left}" y="${height - padding.bottom + 5}" text-anchor="middle" font-size="9" fill="#b9382d" font-weight="bold">Initial</text>` : ''}
    `;
  }

  function renderNotifications() {
    const notifs = state.alerts || [];
    $('#notif-list').innerHTML = notifs.length
      ? notifs.map(a => `
        <div class="notif-card ${a.status === 'active' ? 'alert-active' : ''}" role="status">
          <span class="icon-box ${a.status === 'active' ? 'ib-danger' : 'ib-info'}">${ICONS.warn}</span>
          <div class="notif-body">
            <div class="notif-header">
              <h4><span class="folder-name" title="${esc(a.folder)}">${truncatePath(a.folder)}</span></h4>
              <span class="badge ${a.status === 'active' ? 'red' : (a.status === 'dismissed' ? 'gray' : 'green')}">${esc(a.status)}</span>
            </div>
            <p>${esc(a.event_count)} file changes · detected ${formatTime(a.detected_at)}</p>
          </div>
        </div>`).join('')
      : '<div class="empty-item" style="padding:10px"><span class="muted-text">No notifications yet.</span></div>';
  }

  function renderRecentActivity() {
    const items = [];

    (state.alerts || []).forEach(a => {
      items.push({
        time: a.detected_at,
        title: `Unusual file activity on ${esc(a.folder)}`,
        subtitle: `${esc(a.event_count)} file changes · ${esc(a.status)}`,
        type: a.status === 'active' ? 'alert' : (a.status === 'dismissed' ? 'dismissed' : 'resolved'),
      });
    });

    (state.snapshots || []).forEach(s => {
      items.push({
        time: s.created_at,
        title: `Backup completed: ${esc(s.name)}`,
        subtitle: `${s.files_copied === 0 ? 'No changes' : esc(s.files_copied) + ' files · ' + formatBytes(s.total_bytes)}${s.suspect ? ' · SUSPECT' : ''}`,
        type: s.suspect ? 'suspect' : 'backup',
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
        simulated: isSimulated,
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

  function renderAll(animate = false) {
    renderStatus(animate);
    renderAlerts();
    renderSnapshots();
    renderSnapshotChart();
    renderNotifications();
    renderRecentActivity();
  }

  // ------------------------------------------------------------------
  // Navigation
  // ------------------------------------------------------------------
  function show(view, opts = {}) {
    $$('.view').forEach(v => {
      const shouldShow = v.id === 'view-' + view;
      v.hidden = !shouldShow;
      v.style.display = shouldShow ? '' : 'none';
    });
    $$('nav a').forEach(a => {
      const cur = a.dataset.view === view;
      a.toggleAttribute('aria-current', cur);
      if (!cur) a.removeAttribute('aria-current');
      if (cur) a.setAttribute('aria-current', 'page');
    });
    if (history.replaceState) history.replaceState(null, '', '#' + view);
    window.scrollTo(0, 0);
    if (opts.focus) {
      const h = $('h1', $('#view-' + view));
      h.setAttribute('tabindex', '-1'); h.focus({preventScroll: true});
    }
  }

  // ------------------------------------------------------------------
  // Events
  // ------------------------------------------------------------------
  document.addEventListener('click', e => {
    const nav = e.target.closest('nav a');
    if (nav) {
      e.preventDefault();
      e.stopPropagation();
      const targetView = nav.dataset.view;
      if (targetView) show(targetView);
      return;
    }

    const dismiss = e.target.closest('[data-dismiss]');
    if (dismiss) { e.preventDefault(); e.stopPropagation(); handleDismiss(Number(dismiss.dataset.dismiss)); return; }

    const disconnect = e.target.closest('[data-disconnect]');
    if (disconnect) { e.preventDefault(); e.stopPropagation(); postCommand('disconnect_computer', {}, pollOnce); return; }

    const recover = e.target.closest('[data-recover]');
    if (recover) { e.preventDefault(); e.stopPropagation(); handleRecover(
      Number(recover.dataset.recover),
      recover.dataset.folder,
      recover.dataset.detected
    ); return; }

    const restore = e.target.closest('[data-restore]');
    if (restore) { e.preventDefault(); e.stopPropagation(); handleRestore(restore.dataset.restore); return; }

    const alertAct = e.target.closest('[data-alert-act]');
    if (alertAct) {
      e.preventDefault(); e.stopPropagation();
      const subAct = alertAct.dataset.alertAct;
      closeModal();
      handleAlertAction(subAct, alertAct.dataset);
      return;
    }
  });

  startPolling();
  const start = location.hash.slice(1);
  show(['home', 'alerts', 'backups', 'notifications'].includes(start) ? start : 'home');
})();
