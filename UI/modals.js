import {state} from './state.js';
import {esc} from './state.js';
import {ICONS} from './state.js';
import {toast} from './toasts.js';

let modalState = null;

export function openModal(c, opener) {
  closeModal(true);
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-labelledby="m-title" aria-describedby="m-desc">
    <span class="icon-box ${c.iconClass}">${ICONS[c.icon]}</span><h2 id="m-title">${esc(c.title)}</h2><p id="m-desc">${esc(c.desc)}</p>
    ${c.extra ? `<div class="modal-fields">${c.extra}</div>` : ''}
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
    if (act === 'ok') { closeModal(); c.onConfirm && c.onConfirm(); return; }
    if (act && act.startsWith('alert-')) {
      const actName = act.replace('alert-', '');
      closeModal();
      handleAlertAction(subAct, c.data || {});
      return;
    }
    if (act && act.startsWith('restore-')) {
      const actName = act.replace('restore-', '');
      closeModal();
      handleRestoreAction(subAct, c.data || {});
      return;
    }
  };
  document.addEventListener('keydown', onKey);
  root.addEventListener('click', onClick);
  modalState = {root, bg, onKey, onClick, opener: opener_};
  $('[data-act=ok]', dlg).focus();
}

function closeModal(silent) {
  if (!modalState) return;
  const {root, bg, onKey, onClick, opener} = modalState;
  document.removeEventListener('keydown', onKey);
  root.removeEventListener('click', onClick);
  bg.forEach(n => n.removeAttribute('inert'));
  root.hidden = true; root.innerHTML = ''; modalState = null;
  alertModalShown = false;
  if (alertQueue.length > 0) {
    const next = alertQueue.shift();
    alertModalShown = true;
    showAlertModal(next);
    toast('danger', 'Active alert detected',
      `Unusual file activity on ${esc(next.folder)} — ${esc(next.event_count)} file changes. Open Alerts to dismiss or disconnect.`, 15000);
  }
  if (!silent && opener && document.contains(opener)) opener.focus();
}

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
      show('alerts', {focus: true});
    },
    data: alert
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

async function handleAlertAction(action, data) {
  const alertId = data.alertId;
  if (action === 'false-alarm') {
    await postCommand('resolve_alert', {alert_id: alertId}, pollOnce);
  } else if (action === 'recover') {
    await handleRecover(alertId, data.folder, data.detectedAt);
  } else if (action === 'view') {
    show('alerts', {focus: true});
  }
}

async function handleRecover(alertId, folder, detectedAt) {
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