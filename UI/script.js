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
const BACKUPS = [
  ['Today, 3:14 AM', '12,480', true], ['Yesterday, 3:10 AM', '12,402'],
  ['Tuesday, 3:11 AM', '12,388'], ['Monday, 3:09 AM', '12,350']
];
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

/* ---------- Navigation ---------- */
function show(view, opts = {}) {
  $$('.view').forEach(v => v.hidden = v.id !== 'view-' + view);
  $$('nav a').forEach(a => a.toggleAttribute('aria-current', a.dataset.view === view) || (a.dataset.view !== view && a.removeAttribute('aria-current')));
  $$('nav a').forEach(a => { if (a.dataset.view === view) a.setAttribute('aria-current', 'page'); });
  if (history.replaceState) history.replaceState(null, '', '#' + view);
  window.scrollTo(0, 0);
  if (opts.focus) $('h1', $('#view-' + view)).setAttribute('tabindex', '-1'), $('h1', $('#view-' + view)).focus({preventScroll: true});
}

/* ---------- Toasts ---------- */
const TOASTS = {
  security: () => ({type: 'danger', icon: 'warn', title: 'Unusual activity on Front Desk PC',
    msg: '142 files started changing very fast. This can be a sign of a ransomware attack.',
    actions: [{label: 'Disconnect now', cls: 'danger', run: (e) => openDisconnect(e)}, {label: 'View alert', run: () => viewAlert()}]}),
  backup: () => ({type: 'success', icon: 'cloud', title: 'Backup completed',
    msg: 'All 3 computers were safely backed up — 12,480 files, finished at 3:14 AM.'}),
  storage: () => ({type: 'warn', icon: 'storage', title: 'Backup storage almost full',
    msg: "You've used 18 of 20 GB included. Older backups may stop saving soon.",
    actions: [{label: 'Manage storage', run: () => manageStorage()}]})
};
function toastEl(o, {inline = false, onClose} = {}) {
  const el = document.createElement('div');
  el.className = 'toast';
  el.setAttribute('role', o.type === 'danger' ? 'alert' : 'status');
  const ib = {danger: 'ib-danger', success: 'ib-success', warn: 'ib-warn', info: 'ib-info'}[o.type];
  el.innerHTML = `<span class="icon-box ${ib}">${ICONS[o.icon]}</span><div><h4>${esc(o.title)}</h4><p>${esc(o.msg)}</p></div>`;
  if (o.actions) {
    const row = document.createElement('div'); row.className = 'acts';
    o.actions.forEach(a => {
      const b = document.createElement('button');
      b.className = 'btn small ' + (a.cls || ''); b.textContent = a.label;
      b.addEventListener('click', () => { a.run(b); if (!inline && onClose) onClose(); });
      row.append(b);
    });
    el.lastElementChild.append(row);
  }
  if (!inline) {
    const x = document.createElement('button');
    x.className = 'x'; x.setAttribute('aria-label', 'Dismiss notification'); x.innerHTML = '&times;';
    x.addEventListener('click', () => onClose && onClose());
    el.append(x);
  }
  return el;
}
function toast(o, duration = o.actions ? 12000 : 7000) {
  const region = $('#toasts');
  let t;
  const close = () => { clearTimeout(t); el.remove(); };
  const el = toastEl(o, {onClose: close});
  region.append(el);
  while (region.children.length > 4) region.firstChild.remove();
  t = setTimeout(close, duration);
  return el;
}
const demoNote = (type, title, msg) => toast({type, icon: type === 'warn' ? 'warn' : type === 'success' ? 'cloud' : 'info', title, msg});

/* ---------- Shared modal ---------- */
let modalState = null;
function openModal(c, opener) {
  closeModal(true);
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-labelledby="m-title" aria-describedby="m-desc">
    <span class="icon-box ${c.iconClass}">${ICONS[c.icon]}</span><h2 id="m-title">${esc(c.title)}</h2><p id="m-desc">${esc(c.desc)}</p>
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
    if (act === 'cancel' || e.target === root) closeModal();
    if (act === 'ok') { closeModal(); c.onConfirm && c.onConfirm(); }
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
  if (!silent && opener && document.contains(opener)) opener.focus();
}

/* ---------- Modal configs ---------- */
const openPermission = opener => openModal({icon: 'file', iconClass: 'ib-info', variant: 'primary',
  title: 'Allow access to back up your files?',
  desc: 'CyberGuard SME needs permission to read and copy files on Front Desk PC so it can keep a daily safety copy.',
  confirm: 'Allow backup access',
  onConfirm: () => demoNote('info', 'Demonstration only', 'This is a frontend prototype. No permission was requested and no files were accessed.')}, opener);
const openRestore = (ts, opener) => openModal({icon: 'restore', iconClass: 'ib-warn', variant: 'primary',
  title: 'Restore files from this backup?',
  desc: `This will replace the current files on Front Desk PC with the copy saved ${ts}.`,
  confirm: 'Restore now',
  onConfirm: () => {
    const p = toast({type: 'info', icon: 'info', title: 'Restoring (simulated)…', msg: `Pretending to restore ${ts}.`}, 1800);
    setTimeout(() => demoNote('success', 'Restore simulated', `This was a demonstration of restoring ${ts}. No files were restored or changed.`), 1900);
  }}, opener);
function openDisconnect(opener) {
  openModal({icon: 'net', iconClass: 'ib-danger', variant: 'danger',
    title: 'Disconnect Front Desk PC from the network?',
    desc: 'This will stop the computer from communicating with other devices until you reconnect it.',
    confirm: 'Yes, disconnect now',
    onConfirm: () => demoNote('warn', 'Simulated disconnect', 'This is a frontend demonstration. No actual network connection was changed.')}, opener instanceof Element ? opener : undefined);
}

/* ---------- Actions ---------- */
function viewAlert() {
  show('alerts', {focus: true});
  const a = $('#active-alert');
  if (a.hidden) demoNote('info', 'Alert already dismissed', 'The active alert was dismissed in this demo session. Reload to see it again.');
}
function manageStorage() {
  show('backups');
  const s = $('#storage-usage');
  s.scrollIntoView({behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center'});
  s.classList.add('flash'); s.setAttribute('tabindex', '-1'); s.focus({preventScroll: true});
  setTimeout(() => s.classList.remove('flash'), 2500);
}
function dismissAlert() {
  $('#active-alert').hidden = true; $('#no-alerts').hidden = false;
  const li = document.createElement('li');
  li.innerHTML = '<span>Unusual file activity on Front Desk PC — marked as expected by owner</span><span class="when">Just now <em class="badge gray">Dismissed</em></span>';
  $('#activity').prepend(li);
  demoNote('info', 'Alert dismissed', 'The alert was removed from this page. This is a prototype; nothing was changed on any computer.');
  $('#no-alerts').scrollIntoView({block: 'nearest'});
}

/* ---------- Render ---------- */
function renderBackups() {
  $('#backup-list').innerHTML = BACKUPS.map(([ts, n, recent], i) => `<li class="backup${recent ? ' recent' : ''}">
    <span class="ico">${ICONS.down}</span><div class="info"><strong>${ts}</strong>${recent ? '<em class="badge">Most recent</em>' : ''}
    <small>All 3 computers · ${n} files · Automatic daily backup</small></div>
    <button class="btn" data-restore="${i}" aria-label="Restore backup from ${ts}">Restore this backup</button></li>`).join('');
}
function renderNotifications() {
  $('#active-warnings').replaceChildren(toastEl(TOASTS.security(), {inline: true}), toastEl(TOASTS.storage(), {inline: true}));
  $('#toast-examples').replaceChildren(toastEl(TOASTS.security(), {inline: true}), toastEl(TOASTS.backup(), {inline: true}), toastEl(TOASTS.storage(), {inline: true}));
}

/* ---------- Events ---------- */
document.addEventListener('click', e => {
  const nav = e.target.closest('nav a');
  if (nav) { e.preventDefault(); show(nav.dataset.view); return; }
  const go = e.target.closest('[data-go]'); if (go) return show(go.dataset.go);
  const r = e.target.closest('[data-restore]');
  if (r) return openRestore(BACKUPS[r.dataset.restore][0], r);
  const d = e.target.closest('[data-demo]');
  if (d) {
    ({permission: () => openPermission(d), restore: () => openRestore(BACKUPS[0][0], d), disconnect: () => openDisconnect(d),
      'backup-toast': () => toast(TOASTS.backup()), 'info-toast': () => demoNote('info', 'Informational notice', 'Daily backups run at about 3 AM. This message is a prototype example.')})[d.dataset.demo]();
  }
});
$('#btn-disconnect').addEventListener('click', e => openDisconnect(e.currentTarget));
$('#btn-dismiss').addEventListener('click', dismissAlert);

renderBackups(); renderNotifications();
const start = location.hash.slice(1);
show(['home', 'alerts', 'backups', 'notifications'].includes(start) ? start : 'home');
})();
