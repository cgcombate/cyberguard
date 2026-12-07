(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  /** Escape every dynamic string before interpolating into innerHTML. */
  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const PREFS_KEY = 'cyberguard_ui_prefs_v1';
  const DEFAULT_PREFS = { pollMs: 3000, toastOnAlert: true, defaultRestoreTarget: 'safe', customRestoreFolder: '' };

  function loadPrefs() {
    try {
      const raw = JSON.parse(localStorage.getItem(PREFS_KEY) || '{}');
      return {
        pollMs: [3000, 5000, 10000].includes(Number(raw.pollMs)) ? Number(raw.pollMs) : 3000,
        toastOnAlert: typeof raw.toastOnAlert === 'boolean' ? raw.toastOnAlert : true,
        defaultRestoreTarget: ['safe', 'original', 'custom'].includes(raw.defaultRestoreTarget) ? raw.defaultRestoreTarget : 'safe',
        customRestoreFolder: typeof raw.customRestoreFolder === 'string' ? raw.customRestoreFolder : '',
      };
    } catch {
      return { ...DEFAULT_PREFS };
    }
  }

  function savePrefs(next) {
    appState.prefs = { ...appState.prefs, ...next };
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(appState.prefs));
    } catch {
      // ignore storage quota errors
    }
  }

  const FETCH_TIMEOUT_MS = 4500;
  const MONITOR_STALE_S = 15;
  const WORKER_STALE_S = 30;
  const BACKUP_SLACK_S = 60;
  const BACKUP_STORAGE_CAPACITY_BYTES = 20 * 1024 * 1024 * 1024;
  const BACKUP_RETENTION_DAYS = 7;
  const BACKUPS_PER_PAGE = 10;
  const ACTIVITY_PER_PAGE = 10;
  const DEFAULT_FOLDER = 'C:\\Users\\ShopOwner\\Documents\\ShopFiles';

  function sourceLabel(source) {
    const map = {
      canary: 'Canary tripwire',
      behavioral: 'Detected by activity pattern',
    };
    return map[source] || String(source || '').replace(/_/g, ' ');
  }

  // Which detector actually fired.  Older alert rows have no trigger_source, so
  // fall back to the coarse source while every new alert is labelled precisely.
  function triggerSourceLabel(source, triggerSource) {
    const map = {
      canary_decoy: 'Canary decoy touch',
      hash_heartbeat: 'Silent change (SHA-256 heartbeat)',
      rename_burst: 'Rapid rename burst',
      entropy_burst: 'High-entropy write burst',
    };
    if (triggerSource && map[triggerSource]) return map[triggerSource];
    return sourceLabel(source);
  }

  function triggerSourceLabel(triggerSource) {
    const map = {
      canary_decoy: 'Decoy file touched',
      hash_heartbeat: 'Silent hash checksum change',
      rename_burst: 'Rapid rename burst',
      entropy_burst: 'High-entropy write burst',
    };
    const key = String(triggerSource || '').trim().toLowerCase();
    return map[key] || (key ? key.replace(/_/g, ' ') : '');
  }

  const TABS = ['overview', 'backups', 'alerts', 'network', 'activity', 'settings'];
  const TAB_ALIASES = { home: 'overview', commands: 'activity', notifications: 'activity' };

  /* ------------------------------------------------------------------------
     SVG Icon Helpers (100% Inline, Offline)
     ------------------------------------------------------------------------ */
  const ICONS = {
    shieldCheck: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
    alertTriangle: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    restoreClock: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/></svg>`,
    archiveShield: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>`,
    donut: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="5"/></svg>`,
    cloudDone: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/><path d="m9 14 2 2 4-4"/></svg>`,
    folderSpecial: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>`,
    shield: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
    lock: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
    verified: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>`,
    history: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/></svg>`,
    arrowRight: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`,
    chevronRight: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>`,
    networkPlug: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/></svg>`,
    lockShield: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
    checkCircle: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>`,
    checkSmall: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`,
    clock: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
    shieldOff: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="4" y1="4" x2="20" y2="20"/></svg>`,
  };

  /* ------------------------------------------------------------------------
     Application State
     ------------------------------------------------------------------------ */
  const appState = {
    activeTab: 'overview',
    bootState: 'loading',
    demoMode: false,
    demoScenario: 'protected',
    paused: false,
    protectionPaused: false,
    protectionPausedUntil: null,
    protectionPauseReason: '',
    busyAction: null,
    errorMsg: null,
    activityFilter: 'all',
    activityPage: 1,
    alertsFilter: 'all',
    backupsPage: 1,
    settingsDraft: null,
    settingsSaving: false,
    highlightedSnapshot: null,
    lastVerifiedAt: null,
    prefs: loadPrefs(),
    status: null,
    isAdmin: false,
    networkMode: 'live',
    autoIsolateNetwork: true,
    disabledAdapters: [],
    adminDisabledAdapters: [],
    affectedAdapters: [],
    alerts: [],
    snapshots: [],
    backupsMeta: null,
    commands: [],
    adapters: [],
    networkIsolated: false,
    canary: null,
    seenAlertIds: new Set(),
  };

  let activePollController = null;
  let pollInFlight = false;
  let pollTimerId = null;
  let modalContext = null;
  let lastFocusedElement = null;
  let settingsRenderedSig = null;
  let restoreModalSnapshot = null;
  let restoreModalPaths = { safe: '', original: '', custom: '' };

  /* ------------------------------------------------------------------------
     Formatting Helpers
     ------------------------------------------------------------------------ */
  function formatClock(iso) {
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return '—';
    const d = new Date(ms);
    const now = new Date();
    const sameDay = d.toDateString() === now.toDateString();
    const yesterday = new Date(now.getTime() - 86400000).toDateString() === d.toDateString();
    const timeStr = d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    if (sameDay) return `Today, ${timeStr}`;
    if (yesterday) return `Yesterday, ${timeStr}`;
    return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
  }

  function formatShortTime(iso) {
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return '—';
    const d = new Date(ms);
    const now = new Date();
    if (d.toDateString() === now.toDateString()) {
      return d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    }
    if (new Date(now.getTime() - 86400000).toDateString() === d.toDateString()) {
      return 'Yesterday';
    }
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }

  function formatAgo(iso) {
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return 'unknown';
    const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (sec < 10) return 'just now';
    if (sec < 60) return `${sec}s ago`;
    const min = Math.floor(sec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.floor(min / 60);
    if (hr < 24) return `${hr}h ago`;
    return `${Math.floor(hr / 24)}d ago`;
  }

  function formatAgoLong(iso) {
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return 'recently';
    const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (sec < 15) return 'just now';
    if (sec < 60) return `${sec} seconds ago`;
    const min = Math.floor(sec / 60);
    if (min === 1) return '1 minute ago';
    if (min < 60) return `${min} minutes ago`;
    const hr = Math.floor(min / 60);
    if (hr === 1) return '1 hour ago';
    if (hr < 24) return `${hr} hours ago`;
    const days = Math.floor(hr / 24);
    return days === 1 ? '1 day ago' : `${days} days ago`;
  }

  function formatBytes(n) {
    const num = Number(n) || 0;
    if (num >= 1073741824) return `${(num / 1073741824).toFixed(2)} GB`;
    if (num >= 1048576) return `${(num / 1048576).toFixed(1)} MB`;
    if (num >= 1024) return `${Math.round(num / 1024)} KB`;
    return `${num} B`;
  }

  function formatDurationShort(sec) {
    const n = Number(sec);
    if (!Number.isFinite(n) || n < 0) return null;
    if (n > 0 && n < 0.001) return '< 1ms';
    if (n < 1) return `${Math.round(n * 1000)}ms`;
    if (n < 10) return `${n.toFixed(1)}s`;
    if (n < 60) return `${Math.round(n)}s`;
    const m = Math.floor(n / 60);
    const rem = Math.round(n % 60);
    return rem > 0 ? `${m}m ${rem}s` : `${m}m`;
  }

  function snapshotSummary(snap) {
    const copied = Number(snap && snap.files_copied) || 0;
    const failed = Number(snap && snap.files_failed) || 0;
    if (failed > 0) {
      return `Incomplete: ${failed} ${failed === 1 ? 'file' : 'files'} could not be saved`;
    }
    if (copied === 0) {
      return 'No changes since previous backup';
    }
    return `${copied.toLocaleString()} ${copied === 1 ? 'file' : 'files'} saved • ${formatBytes(snap.total_bytes)}`;
  }

  function parsePayload(cmd) {
    if (!cmd) return {};
    if (typeof cmd.payload === 'string') {
      try {
        return JSON.parse(cmd.payload) || {};
      } catch {
        return {};
      }
    }
    return cmd.payload && typeof cmd.payload === 'object' ? cmd.payload : {};
  }

  function isRealCommand(cmd) {
    return /^REAL\b/i.test(String(cmd && cmd.result_message || ''));
  }

  function isSimulatedCommand(cmd) {
    return /^SIMULATED\b/i.test(String(cmd && cmd.result_message || ''));
  }

  function threatSnapshot() {
    // Unify every threat surface (hero banner, Threat Defense card, Alerts
    // nav counter, backups lock) on the same backend state. A canary trip
    // always counts as an active threat even if its alert row was dismissed
    // or the alerts feed is momentarily incomplete.
    const active = (appState.alerts || []).filter((a) => a.status === 'active');
    const canary = appState.canary || {};
    const meta = appState.backupsMeta || {};
    const canaryTripped = canary.state === 'tripped'
      || Boolean(canary.backup_locked);
    const backupsLocked = Boolean(canary.backup_locked || meta.backup_locked);
    const hasThreat = active.length > 0 || canaryTripped || backupsLocked;
    return {
      active,
      canaryTripped,
      backupsLocked,
      hasThreat,
      count: Math.max(active.length, hasThreat ? 1 : 0),
      primary: active.find((a) => a.source === 'canary') || active[0] || null,
    };
  }

  /* ------------------------------------------------------------------------
     Realistic Standalone Demo Data Generator
     ------------------------------------------------------------------------ */
  function buildDemoData(scenario) {
    const now = Date.now();
    const isoOffset = (minutesAgo) => new Date(now - minutesAgo * 60000).toISOString();

    const baseComponents = [
      { component: 'file_monitor', last_seen: isoOffset(0.05), state: 'monitoring' },
      { component: 'canary_tripwire', last_seen: isoOffset(0.05), state: 'armed' },
      { component: 'backup_agent', last_seen: isoOffset(4), state: 'running' },
      { component: 'command_worker', last_seen: isoOffset(0.08), state: 'idle' },
      { component: 'api', last_seen: isoOffset(0.03), state: 'running' },
    ];

    const pastAlerts = [
      {
        id: 102,
        detected_at: isoOffset(195),
        resolved_at: isoOffset(188),
        folder: `${DEFAULT_FOLDER}\\Tax_2025`,
        event_count: 18,
        window_seconds: 6,
        distinct_extensions: 1,
        avg_entropy: 4.8,
        status: 'dismissed',
        source: 'behavioral',
        outcome: 'Confirmed as routine QuickBooks year-end export by shop owner.',
      },
      {
        id: 101,
        detected_at: isoOffset(1460),
        resolved_at: isoOffset(1450),
        folder: `${DEFAULT_FOLDER}\\Receipts`,
        event_count: 26,
        window_seconds: 5,
        distinct_extensions: 2,
        avg_entropy: 7.4,
        status: 'resolved',
        source: 'behavioral',
        outcome: 'Stopped suspicious batch rename and verified clean snapshot.',
      },
    ];

    const activeAlert = {
      id: 103,
      detected_at: isoOffset(2),
      resolved_at: null,
      folder: `${DEFAULT_FOLDER}\\Invoices`,
      event_count: 14,
      window_seconds: 4,
      distinct_extensions: 3,
      avg_entropy: 7.8,
      status: 'active',
      source: 'canary',
      sample_file: `${DEFAULT_FOLDER}\\Invoices\\2026_Q4_Ledger.xlsx`,
    };

    const cleanSnapshots = [
      {
        id: 42,
        name: 'snap_20261128_1203',
        created_at: isoOffset(4),
        files_copied: 1420,
        total_bytes: 505834700,
        duration_sec: 3.8,
        suspect: 0,
        files_failed: 0,
        source_folder: DEFAULT_FOLDER,
        note: 'Verified before any alert',
      },
      {
        id: 41,
        name: 'snap_20261128_1145',
        created_at: isoOffset(29),
        files_copied: 1418,
        total_bytes: 504995840,
        duration_sec: 3.4,
        suspect: 0,
        files_failed: 0,
        source_folder: DEFAULT_FOLDER,
        note: 'Automatic 15-minute snapshot',
      },
      {
        id: 40,
        name: 'snap_20261128_1000',
        created_at: isoOffset(134),
        files_copied: 1411,
        total_bytes: 501432320,
        duration_sec: 4.1,
        suspect: 0,
        files_failed: 0,
        source_folder: DEFAULT_FOLDER,
        note: 'Automatic 15-minute snapshot',
      },
      {
        id: 39,
        name: 'snap_20261127_1800',
        created_at: isoOffset(1094),
        files_copied: 1396,
        total_bytes: 494120960,
        duration_sec: 4.5,
        suspect: 0,
        files_failed: 0,
        source_folder: DEFAULT_FOLDER,
        note: 'End-of-day clean snapshot',
      },
    ];

    const threatSnapshots = [
      {
        id: 43,
        name: 'snap_20261128_1205',
        created_at: isoOffset(1),
        files_copied: 1434,
        total_bytes: 511900000,
        duration_sec: 4.2,
        suspect: 1,
        files_failed: 0,
        source_folder: DEFAULT_FOLDER,
        note: 'Captured while alert was active',
      },
      ...cleanSnapshots,
    ];

    const commands = [
      {
        id: 204,
        type: 'backup_snapshot',
        category: 'backups',
        summary: 'Automatic clean backup completed — 1,420 files saved',
        payload: { folder: DEFAULT_FOLDER, snapshot_name: 'snap_20261128_1203' },
        status: 'done',
        created_at: isoOffset(4),
        completed_at: isoOffset(3.9),
        result_message: 'Verified 1,420 files (482.4 MB) in isolated vault',
      },
      {
        id: 203,
        type: 'canary_check',
        category: 'system',
        summary: 'Canary decoy tripwire check passed',
        payload: { decoys_armed: 12, folder: DEFAULT_FOLDER },
        status: 'done',
        created_at: isoOffset(9),
        completed_at: isoOffset(9),
        result_message: 'All 12 invisible decoy files intact',
      },
      {
        id: 202,
        type: 'dismiss_alert',
        category: 'alerts',
        summary: 'Marked alert #102 as false alarm',
        payload: { alert_id: 102, folder: `${DEFAULT_FOLDER}\\Tax_2025` },
        status: 'done',
        created_at: isoOffset(188),
        completed_at: isoOffset(188),
        result_message: 'Alert #102 dismissed without modifying any files.',
      },
      {
        id: 201,
        type: 'disconnect_computer',
        category: 'network',
        summary: 'Network isolation drill verified (Simulated)',
        payload: { reason: 'weekly_readiness_check', interface: 'Ethernet' },
        status: 'done',
        created_at: isoOffset(1452),
        completed_at: isoOffset(1452),
        result_message: 'SIMULATED: would disconnect (weekly_readiness_check); no network change made',
      },
    ];

    const adapters = [
      { name: 'Ethernet', admin_state: 'enabled', connection_state: 'connected', active: true },
      { name: 'Wi-Fi', admin_state: 'enabled', connection_state: 'disconnected', active: false },
    ];

    const isThreat = scenario === 'threat';
    const alerts = isThreat ? [activeAlert, ...pastAlerts] : pastAlerts;
    const snapshots = isThreat ? threatSnapshots : cleanSnapshots;

    return {
      status: {
        components: baseComponents,
        active_alerts: isThreat ? 1 : 0,
        last_backup: cleanSnapshots[0].created_at,
        total_snapshots: snapshots.length,
        backup_interval_minutes: 15,
        server_time: new Date(now).toISOString(),
        canary_armed: true,
        protected_files: 1420,
        watched_folder: DEFAULT_FOLDER,
      },
      alerts,
      snapshots,
      commands,
      adapters,
    };
  }

  function applyDemoScenario(scenario) {
    appState.demoMode = true;
    appState.bootState = 'ready';
    appState.demoScenario = scenario;
    appState.paused = scenario === 'paused';
    appState.networkIsolated = false;
    appState.networkMode = 'simulated';
    appState.disabledAdapters = [];
    appState.adminDisabledAdapters = [];
    appState.affectedAdapters = [];
    appState.errorMsg = null;

    const data = buildDemoData(scenario === 'threat' ? 'threat' : 'protected');
    appState.status = data.status;
    appState.alerts = data.alerts;
    appState.snapshots = data.snapshots;
    appState.commands = data.commands;
    appState.adapters = data.adapters;
    appState.lastVerifiedAt = new Date().toISOString();

    renderAll();
  }

  /* ------------------------------------------------------------------------
     Loopback HTTP Communication (No js_api)
     ------------------------------------------------------------------------ */
  async function fetchJson(path, options = {}, externalSignal = null) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    if (externalSignal) {
      externalSignal.addEventListener('abort', () => controller.abort(), { once: true });
    }

    try {
      const headers = { Accept: 'application/json', ...(options.headers || {}) };
      if (options.body) {
        headers['Content-Type'] = 'application/json';
      }
      const url = new URL(path, window.location.origin).toString();
      const res = await fetch(url, {
        method: options.method || 'GET',
        credentials: 'same-origin',
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });

      const contentType = res.headers.get('content-type') || '';
      const isJson = contentType.includes('application/json');
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        if (isJson) {
          try {
            const payload = await res.json();
            if (payload && payload.error) msg = `${msg}: ${payload.error}`;
          } catch {
            // ignore parse error
          }
        }
        const err = new Error(msg);
        err.status = res.status;
        throw err;
      }

      if (!isJson) {
        const err = new Error('Unexpected non-JSON response');
        err.status = 406;
        throw err;
      }

      return await res.json();
    } finally {
      clearTimeout(timeoutId);
    }
  }

  async function fetchBackupsWithFallback(signal) {
    try {
      return await fetchJson('/api/backups?limit=500', {}, signal);
    } catch (err) {
      if (err && err.status === 404) {
        return await fetchJson('/api/snapshots?limit=500', {}, signal);
      }
      throw err;
    }
  }

  async function pollLiveBackend({ initialBoot = false, manualCheck = false, force = false } = {}) {
    if (appState.paused && !initialBoot && !manualCheck && !force) return;
    if (pollInFlight && !initialBoot && !force) return;

    if (activePollController) {
      activePollController.abort();
    }
    activePollController = new AbortController();
    const signal = activePollController.signal;

    pollInFlight = true;
    setRefreshSpinning(true);

    if (initialBoot) {
      appState.bootState = 'loading';
      appState.errorMsg = null;
      renderAll();
    }

    try {
      const statusData = await fetchJson('/api/status', {}, signal);
      if (!statusData || typeof statusData !== 'object' || !('active_alerts' in statusData)) {
        throw new Error('Invalid status payload');
      }

      appState.demoMode = false;
      appState.bootState = 'ready';
      appState.status = statusData;
      appState.isAdmin = Boolean(statusData.is_admin);
      appState.errorMsg = null;
      appState.lastVerifiedAt = statusData.server_time || new Date().toISOString();

      const [alertsRes, snapsRes, cmdsRes, adaptersRes, settingsRes, networkRes] = await Promise.allSettled([
        fetchJson('/api/alerts?limit=50', {}, signal),
        fetchBackupsWithFallback(signal),
        fetchJson('/api/commands?limit=500', {}, signal),
        fetchJson('/api/adapters', {}, signal),
        fetchJson('/api/settings', {}, signal),
        fetchJson('/api/network/status', {}, signal),
      ]);

      if (alertsRes.status === 'fulfilled') appState.alerts = alertsRes.value.alerts || [];
      if (snapsRes.status === 'fulfilled') {
        const payload = snapsRes.value || {};
        appState.snapshots = payload.snapshots || payload.backups || [];
        if ('total_unique_bytes' in payload) {
          appState.backupsMeta = payload;
        }
      }
      if (cmdsRes.status === 'fulfilled') {
        appState.commands = cmdsRes.value.commands || [];
        syncNetworkStateFromCommands();
      }
      if (adaptersRes.status === 'fulfilled') appState.adapters = adaptersRes.value.adapters || [];
      if (networkRes.status === 'fulfilled' && networkRes.value) {
        const net = networkRes.value;
        appState.networkMode = net.network_isolation_mode === 'simulated' ? 'simulated' : 'live';
        appState.autoIsolateNetwork = Boolean(net.auto_isolate_network);
        appState.disabledAdapters = Array.isArray(net.disabled_adapters) ? net.disabled_adapters : [];
        appState.adminDisabledAdapters = Array.isArray(net.admin_disabled_adapters)
          ? net.admin_disabled_adapters : [];
        appState.affectedAdapters = Array.isArray(net.affected_adapters)
          ? net.affected_adapters : [];
        appState.networkIsolated = typeof net.isolated === 'boolean'
          ? net.isolated
          : (appState.disabledAdapters.length > 0
            || appState.adminDisabledAdapters.length > 0);
        if (typeof net.is_admin === 'boolean') appState.isAdmin = net.is_admin;
        if (Array.isArray(net.adapters) && net.adapters.length) appState.adapters = net.adapters;
      }

      // Sync persisted backend settings (refresh cadence & restore destination)
      if (settingsRes.status === 'fulfilled' && settingsRes.value) {
        const sv = settingsRes.value;
        appState.status = {
          ...appState.status,
          poll_ms: sv.poll_ms,
          default_restore_target: sv.default_restore_target,
          custom_restore_folder: sv.custom_restore_folder,
          restore_root: sv.restore_root,
          max_file_size_mb: sv.max_file_size_mb,
          storage_soft_cap_mb: sv.storage_soft_cap_mb,
        };
        const backendPoll = Number(sv.poll_ms);
        const backendTarget = sv.default_restore_target;
        const backendCustom = sv.custom_restore_folder;
        const patch = {};
        if ([3000, 5000, 10000].includes(backendPoll) && backendPoll !== appState.prefs.pollMs) {
          patch.pollMs = backendPoll;
        }
        if (['safe', 'original', 'custom'].includes(backendTarget) && backendTarget !== appState.prefs.defaultRestoreTarget) {
          patch.defaultRestoreTarget = backendTarget;
        }
        if (typeof backendCustom === 'string' && backendCustom !== appState.prefs.customRestoreFolder) {
          patch.customRestoreFolder = backendCustom;
        }
        if (Object.keys(patch).length > 0) {
          savePrefs(patch);
          if (patch.pollMs) restartPollingTimer();
        }
      }

      try {
        const canaryData = await fetchJson('/api/canary/status', {}, signal);
        appState.canary = canaryData;
        renderCanaryCard();
      } catch (e) { /* card stays as-is */ }

      try {
        const focusRes = await fetchJson('/api/focus-tab', {}, signal);
        if (focusRes && focusRes.tab) {
          setActiveTab(focusRes.tab);
          await fetchJson('/api/focus-tab/consumed', { method: 'POST' }, signal);
        }
      } catch (e) { /* no pending tab */ }

      const partialFails = [alertsRes, snapsRes, cmdsRes].filter((r) => r.status === 'rejected');
      if (partialFails.length > 0) {
        appState.errorMsg = 'Some protection feeds took too long to respond. Retrying automatically.';
      }

      notifyNewActiveAlerts();
      renderAll();

      if (manualCheck) {
        const activeCount = appState.alerts.filter((a) => a.status === 'active').length;
        showToast(
          activeCount > 0 ? 'danger' : 'safe',
          activeCount > 0 ? 'Attention needed' : 'System check complete',
          activeCount > 0
            ? `${activeCount} active security alert requires your review.`
            : 'All monitored folders and protection engines verified clean.'
        );
      }
    } catch (err) {
      if (err && err.name === 'AbortError') return;
      if (initialBoot) {
        appState.demoMode = false;
        appState.bootState = 'error';
        appState.errorMsg = null;
        renderAll();
      } else if (!appState.demoMode) {
        appState.errorMsg = `Unable to reach the CyberGuard service (${err.message || 'connection error'}).`;
        renderAll();
      }
    } finally {
      pollInFlight = false;
      setRefreshSpinning(false);
    }
  }

  // A single source of truth for the Network tab and Overview banner.
  // The server payload is authoritative, but a live snapshot that still lists
  // an admin-disabled adapter is also conclusive evidence of isolation (this
  // is the state Windows reports after netsh turns the adapter off).
  function networkIsolationState() {
    const adapters = appState.adapters || [];
    const adminDisabled = adapters
      .filter((a) => String((a && a.admin_state) || '').toLowerCase() === 'disabled')
      .map((a) => String((a && a.name) || '').trim())
      .filter(Boolean);
    const reported = Array.isArray(appState.affectedAdapters) ? appState.affectedAdapters : [];
    const persisted = Array.isArray(appState.disabledAdapters) ? appState.disabledAdapters : [];
    const affected = [...new Set([...reported, ...persisted, ...adminDisabled])];
    return {
      isolated: Boolean(appState.networkIsolated) || affected.length > 0,
      adminDisabled,
      affected,
    };
  }

  function syncNetworkStateFromCommands() {
    const netCmd = appState.commands.find(
      (c) => (c.type === 'disconnect_computer' || c.type === 'reconnect_computer') && c.status === 'done'
    );
    if (!netCmd) return;
    appState.networkIsolated = netCmd.type === 'disconnect_computer';
  }

  function notifyNewActiveAlerts() {
    appState.alerts
      .filter((a) => a.status === 'active' && !appState.seenAlertIds.has(a.id))
      .forEach((a) => {
        appState.seenAlertIds.add(a.id);
        if (appState.prefs.toastOnAlert) {
          showToast(
            'danger',
            'Unusual file activity detected',
            `${a.source === 'canary' ? 'Canary decoy touched' : `${a.event_count} rapid file changes`} in ${a.folder}.`,
            4500,
            'alerts'
          );
        }
      });
  }

  /* ------------------------------------------------------------------------
     Command Execution
     ------------------------------------------------------------------------ */
  async function executeAction(type, payload = {}, busyKey = null) {
    if (appState.busyAction) {
      showToast('warn', 'Action in progress', 'Please wait for the current operation to finish.');
      return;
    }
    appState.busyAction = busyKey || type;
    renderAll();

    try {
      if (appState.demoMode) {
        await executeDemoCommand(type, payload);
        return;
      }

      const isNetworkControl = type === 'disconnect_computer' || type === 'reconnect_computer';
      if (isNetworkControl && appState.networkMode === 'live' && !appState.isAdmin) {
        showToast('danger', 'Administrator privileges required to modify network adapters', 'Restart CyberGuard as administrator, or switch Network Isolation to Simulated (Dry-Run) mode.');
        return;
      }

      const created = await fetchJson('/api/commands', {
        method: 'POST',
        body: { type, payload },
      });

      showToast('safe', 'Request sent', 'CyberGuard is processing your action now.');
      for (let i = 0; i < 45; i++) {
        await sleep(800);
        const cmd = await fetchJson(`/api/commands/${created.id}`);
        if (cmd.status === 'done' || cmd.status === 'failed') {
          if (cmd.status === 'done') {
            showToast('safe', commandTitle(cmd), cmd.result_message || 'Completed cleanly.');
          } else {
            showToast('danger', 'Action could not complete', cmd.result_message || 'Command failed.');
          }
          break;
        }
      }
      await pollLiveBackend({ manualCheck: true });
    } catch (err) {
      showToast('danger', 'Request failed', err.message || 'Could not reach CyberGuard.');
    } finally {
      appState.busyAction = null;
      renderAll();
    }
  }

  async function executeDemoCommand(type, payload) {
    await sleep(750);
    const nowIso = new Date().toISOString();
    const nextId = Math.max(200, ...appState.commands.map((c) => Number(c.id) || 0)) + 1;

    if (type === 'backup_now') {
      const snapNum = Math.max(40, ...appState.snapshots.map((s) => Number(s.id) || 0)) + 1;
      const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 12);
      const hasActiveAlert = appState.alerts.some((a) => a.status === 'active');
      const newSnap = {
        id: snapNum,
        name: `snap_${stamp}`,
        created_at: nowIso,
        files_copied: 1420,
        total_bytes: 506250000,
        duration_sec: 2.9,
        suspect: hasActiveAlert ? 1 : 0,
        files_failed: 0,
        source_folder: DEFAULT_FOLDER,
        note: hasActiveAlert ? 'Captured while alert was active' : 'Manual clean backup',
      };
      appState.snapshots.unshift(newSnap);
      if (appState.status) {
        appState.status.last_backup = nowIso;
        appState.status.total_snapshots = appState.snapshots.length;
      }
      appState.commands.unshift({
        id: nextId,
        type: 'backup_snapshot',
        category: 'backups',
        summary: 'Manual backup completed — 1,420 files saved',
        payload: { snapshot_name: newSnap.name, folder: DEFAULT_FOLDER },
        status: 'done',
        created_at: nowIso,
        completed_at: nowIso,
        result_message: `Saved ${newSnap.name} (482.8 MB)`,
      });
      showToast('safe', 'Backup completed', `Clean recovery point ${newSnap.name} is ready.`);
      return;
    }

    if (type === 'dismiss_alert' || type === 'resolve_alert') {
      const target = appState.alerts.find((a) => a.id === payload.alert_id);
      if (target) {
        target.status = type === 'dismiss_alert' ? 'dismissed' : 'resolved';
        target.resolved_at = nowIso;
        target.outcome = type === 'dismiss_alert'
          ? 'Marked as false alarm by owner — files kept untouched.'
          : 'Marked as resolved after review.';
      }
      const activeCount = appState.alerts.filter((a) => a.status === 'active').length;
      if (appState.status) appState.status.active_alerts = activeCount;
      if (activeCount === 0 && appState.demoScenario === 'threat') {
        appState.demoScenario = 'protected';
      }
      appState.commands.unshift({
        id: nextId,
        type,
        category: 'alerts',
        summary: `Marked alert #${payload.alert_id} as false alarm`,
        payload,
        status: 'done',
        created_at: nowIso,
        completed_at: nowIso,
        result_message: `Alert #${payload.alert_id} cleared without modifying files.`,
      });
      showToast('safe', 'Alert cleared', 'No files were changed. Monitoring remains active.');
      return;
    }

    if (type === 'restore_snapshot') {
      const targetFolder = payload.target_folder || `restored/${payload.snapshot_name}`;
      appState.commands.unshift({
        id: nextId,
        type,
        category: 'backups',
        summary: `Restored files from ${payload.snapshot_name}`,
        payload: { snapshot_name: payload.snapshot_name, target_folder: targetFolder },
        status: 'done',
        created_at: nowIso,
        completed_at: nowIso,
        result_message: `Restored 1,420 files (482.4 MB) to ${targetFolder}`,
      });
      showToast('safe', 'Files restored safely', `Clean files from ${payload.snapshot_name} copied to ${targetFolder}.`);
      return;
    }

    if (type === 'delete_snapshot') {
      const name = payload.snapshot_name;
      appState.snapshots = appState.snapshots.filter((sn) => sn.name !== name);
      if (appState.status) appState.status.total_snapshots = appState.snapshots.length;
      appState.commands.unshift({
        id: nextId,
        type,
        category: 'backups',
        summary: `Deleted backup ${name}`,
        payload: { snapshot_name: name },
        status: 'done',
        created_at: nowIso,
        completed_at: nowIso,
        result_message: `Removed snapshot ${name} to free space.`,
      });
      showToast('safe', 'Backup deleted', `${name} removed.`);
      return;
    }

    if (type === 'disconnect_computer') {
      appState.networkIsolated = true;
      appState.commands.unshift({
        id: nextId,
        type,
        category: 'network',
        summary: (appState.networkMode === 'live')
          ? 'Computer disconnected via Windows Firewall'
          : 'Network isolation requested (Simulated)',
        payload: { reason: payload.reason || 'owner_action', interface: payload.interface || 'Ethernet' },
        status: 'done',
        created_at: nowIso,
        completed_at: nowIso,
        result_message: (appState.networkMode === 'live')
          ? 'REAL: inbound and outbound shared-folder traffic blocked'
          : 'SIMULATED: would disconnect (owner_action); no network change made',
      });
      showToast(
        'danger',
        'Computer isolated from network',
        appState.networkMode === 'live'
          ? 'Shared folders and internet traffic are blocked.'
          : 'Simulated containment active. Your local files remain accessible.',
        4500,
        'network'
      );
      return;
    }

    if (type === 'reconnect_computer') {
      appState.networkIsolated = false;
      appState.commands.unshift({
        id: nextId,
        type,
        category: 'network',
        summary: (appState.networkMode === 'live')
          ? 'Network reconnected via Windows Firewall'
          : 'Network reconnect requested (Simulated)',
        payload: { reason: 'owner_reconnect', interface: payload.interface || 'Ethernet' },
        status: 'done',
        created_at: nowIso,
        completed_at: nowIso,
        result_message: (appState.networkMode === 'live')
          ? 'REAL: normal network access restored'
          : 'SIMULATED: would reconnect (Ethernet); no network change made',
      });
      showToast('safe', 'Network reconnected', 'Normal network connections are active again.', 4500, 'network');
    }
  }

  /* ------------------------------------------------------------------------
     View Derived Helpers
     ------------------------------------------------------------------------ */
  function computeComponentCards() {
    const s = appState.status || {};
    const nowMs = Date.parse(s.server_time) || Date.now();
    const raw = s.components || [];
    const byName = new Map(raw.map((c) => [c.component, c]));

    const specs = [
      {
        key: 'file_monitor',
        title: 'File Monitor',
        staleLimit: MONITOR_STALE_S,
        checkRunning: (c) => c.state === 'monitoring',
      },
      {
        key: 'canary_tripwire',
        title: 'Canary Tripwire',
        staleLimit: MONITOR_STALE_S,
        virtualState: s.canary_armed
          ? 'Healthy'
          : (byName.has('file_monitor') && byName.get('file_monitor').state === 'monitoring' ? 'Standby' : 'Stale'),
      },
      {
        key: 'backup_agent',
        title: 'Backup Agent',
        staleLimit: (Number(s.backup_interval_minutes) || 15) * 60 + BACKUP_SLACK_S,
      },
      {
        key: 'command_worker',
        title: 'Command Worker',
        staleLimit: WORKER_STALE_S,
      },
      {
        key: 'api',
        title: 'Local API',
        staleLimit: 60,
      },
    ];

    return specs.map((spec) => {
      if (spec.virtualState && !byName.has(spec.key)) {
        return { title: spec.title, status: spec.virtualState };
      }
      const c = byName.get(spec.key);
      if (!c || c.state === 'stopped') {
        return { title: spec.title, status: 'Stopped' };
      }
      const seenMs = Date.parse(c.last_seen);
      const age = Number.isFinite(seenMs) ? Math.max(0, (nowMs - seenMs) / 1000) : Infinity;
      const healthy = age <= spec.staleLimit && (!spec.checkRunning || spec.checkRunning(c));
      return { title: spec.title, status: healthy ? 'Healthy' : 'Stale' };
    });
  }

  function commandTitle(cmd) {
    if (cmd.summary) return cmd.summary;
    const sim = isSimulatedCommand(cmd);
    switch (cmd.type) {
      case 'disconnect_computer':
        return sim ? 'Network isolation requested (Simulated)' : 'Computer disconnected from network';
      case 'reconnect_computer':
        return sim ? 'Network reconnect requested (Simulated)' : 'Computer reconnected to network';
      case 'restore_snapshot':
        return 'Backup restoration completed';
      case 'dismiss_alert':
        return 'Alert marked as false alarm';
      case 'resolve_alert':
        return 'Alert marked as resolved';
      case 'backup_snapshot':
        return 'Clean backup snapshot verified';
      default:
        return String(cmd.type || 'System action').replace(/_/g, ' ');
    }
  }

  function commandCategory(cmd) {
    if (cmd.category) return cmd.category;
    switch (cmd.type) {
      case 'disconnect_computer':
      case 'reconnect_computer':
        return 'network';
      case 'restore_snapshot':
      case 'backup_snapshot':
        return 'backups';
      case 'dismiss_alert':
      case 'resolve_alert':
        return 'alerts';
      default:
        return 'system';
    }
  }

  /* ------------------------------------------------------------------------
     Renderers
     ------------------------------------------------------------------------ */
  function renderHeaderAndChrome() {
    const threat = threatSnapshot();
    const activeCount = threat.count;
    const badge = $('#nav-alert-badge');
    if (badge) {
      badge.hidden = activeCount === 0;
      badge.textContent = String(activeCount);
      badge.setAttribute('aria-label', `${activeCount} active ${activeCount === 1 ? 'alert' : 'alerts'}`);
    }

    const demoSwitcher = $('#demo-switcher');
    if (demoSwitcher) {
      demoSwitcher.hidden = !appState.demoMode;
      $$('[data-demo-state]', demoSwitcher).forEach((btn) => {
        const match = btn.dataset.demoState === appState.demoScenario;
        btn.setAttribute('aria-pressed', match ? 'true' : 'false');
      });
    }

    const toggleBtn = $('#btn-toggle-live');
    if (toggleBtn) {
      const protPaused = appState.protectionPaused;
      toggleBtn.classList.toggle('is-live', !protPaused && !appState.paused && activeCount === 0);
      toggleBtn.classList.toggle('is-paused', !protPaused && (appState.paused || activeCount > 0));
      toggleBtn.classList.toggle('is-threat', !protPaused && !appState.paused && activeCount > 0);
      toggleBtn.classList.toggle('is-protection-paused', protPaused);
      const label = appState.paused
        ? 'Live updates paused — click to resume'
        : activeCount > 0
          ? 'Active security alert — click to pause live updates'
          : 'CyberGuard Live Updates Active — click to pause';
      toggleBtn.setAttribute('title', label);
      toggleBtn.setAttribute('aria-label', appState.paused ? 'Resume live updates' : 'Pause live updates');
    }

    const pausedBanner = $('#paused-banner');
    if (pausedBanner) {
      pausedBanner.hidden = !appState.paused;
    }

    const protBanner = $('#protection-paused-banner');
    if (protBanner) protBanner.hidden = true;
    if (protBanner) protBanner.hidden = true;
    const protInline = $('#protection-paused-inline');
    if (protInline) protInline.hidden = !appState.protectionPaused;
    if (protBanner) protBanner.hidden = true;
    const protCountdown = $('#protection-paused-inline-countdown');
    if (protCountdown) {
      if (appState.protectionPaused && appState.protectionPausedUntil) {
        const ms = Date.parse(appState.protectionPausedUntil) - Date.now();
        const m = Math.max(0, Math.ceil(ms / 60000));
        protCountdown.textContent = m > 0 ? `${m}m left` : 'expiring';
      } else if (appState.protectionPaused) {
        protCountdown.textContent = 'until manually resumed';
      } else {
        protCountdown.textContent = '';
      }
    }

    const liveBadge = $('#setting-live-badge');
    if (liveBadge) {
      liveBadge.textContent = appState.paused ? 'Paused' : 'Active';
      liveBadge.className = `badge-pill ${appState.paused ? 'pill-warn' : 'pill-safe-soft'}`;
    }

    const errBanner = $('#inline-error-banner');
    const errText = $('#inline-error-text');
    if (errBanner && errText) {
      errBanner.hidden = !appState.errorMsg;
      if (appState.errorMsg) errText.textContent = appState.errorMsg;
    }

    const footerStatus = $('#footer-status');
    const footerStatusText = $('#footer-status-text');
    const footerMode = $('#footer-mode-label');
    if (footerStatus && footerStatusText) {
      const isBooting = appState.bootState === 'loading';
      const isBootError = appState.bootState === 'error';
      footerStatus.classList.toggle('is-danger', isBootError || (activeCount > 0 && !appState.paused));
      footerStatus.classList.toggle('is-warn', !isBootError && (isBooting || appState.paused));
      footerStatusText.textContent = isBootError
        ? 'Protection service unreachable'
        : isBooting
          ? 'Connecting to protection service…'
          : appState.paused
            ? 'Live Monitoring Updates Paused'
            : activeCount > 0
              ? `${activeCount} Active Threat Alert Needs Review`
              : 'Automatic Protection Active';
    }
    if (footerMode) {
      footerMode.textContent = appState.demoMode
        ? 'CyberGuard SME • Standalone Demo Mode'
        : appState.bootState === 'error'
          ? 'CyberGuard SME • Local Service Unreachable'
          : 'CyberGuard SME • Live Local Service';
    }
  }

  function renderOverview() {
    const root = $('#overview-content');
    if (!root) return;

    const s = appState.status || {};
    const threat = threatSnapshot();
    const activeAlerts = threat.active;
    const primaryAlert = threat.primary;
    const hasThreat = threat.hasThreat;
    const canaryTripped = threat.canaryTripped;
    const isPaused = appState.paused;
    const components = computeComponentCards();
    const healthyCount = components.filter((c) => c.status === 'Healthy').length;
    const watchedFolder = s.watched_folder
      || (appState.snapshots[0] && appState.snapshots[0].source_folder)
      || DEFAULT_FOLDER;

    const totalSnaps = Number(s.total_snapshots ?? appState.snapshots.length) || 0;
    const totalBytesRecent = appState.snapshots.reduce((acc, item) => acc + (Number(item.total_bytes) || 0), 0);
    const latestSnap = appState.snapshots[0] || null;
    const lastBackupClock = s.last_backup ? formatClock(s.last_backup) : 'No backup yet';
    const interval = Number(s.backup_interval_minutes || 15);
    const verifiedStamp = appState.lastVerifiedAt ? formatShortTime(appState.lastVerifiedAt) : 'just now';
    const isChecking = appState.busyAction === 'security-check';

    // Hero Banner State
    const heroCls = hasThreat ? 'is-threat' : isPaused ? 'is-paused' : '';
    const heroBadgeText = hasThreat
      ? 'Active Threat Alert'
      : isPaused
        ? 'Live Updates Paused'
        : 'Real-Time Protection Active';
    const heroTitle = hasThreat
      ? 'Unusual File Activity Detected'
      : isPaused
        ? 'Live Updates Are Paused'
        : 'This Computer is Protected';
    const heroLead = hasThreat
      ? (primaryAlert
        ? `${primaryAlert.event_count} rapid file changes were spotted in ${primaryAlert.folder}. Review the threat and protect your files immediately.`
        : 'The canary tripwire was triggered. Backups are locked until you review the incident and re-arm the decoys.')
      : isPaused
        ? 'Dashboard auto-refresh is paused. Resume live updates to see real-time telemetry from your protection engines.'
        : `CyberGuard is monitoring ${watchedFolder} and saving incremental backups in real time.`;
    const netEffectivelyIsolated = networkIsolationState().isolated;
    const heroIsolationNote = (hasThreat && netEffectivelyIsolated)
      ? ' Network isolated — Threat alert remains active until you review and click Re-arm Decoys.'
      : '';
    const heroLeadText = hasThreat
      ? `${heroLead}${heroIsolationNote}`.trim()
      : heroLead;

    const meta1Text = hasThreat
      ? `${primaryAlert
        ? (primaryAlert.source === 'canary' ? 'Canary Tripwire Triggered' : 'Behavioral Burst Flagged')
        : 'Canary Tripwire Triggered'}`
      : 'Local Snapshot Vault';
    const meta2Text = hasThreat
      ? `${primaryAlert ? `${primaryAlert.event_count} Files Affected` : 'Backups Locked'}`
      : s.canary_armed
        ? 'Canary Tripwires Armed'
        : 'Zero Suspicious Behaviors';

    const heroActionBtn = hasThreat
      ? `<button type="button" class="btn btn-danger" data-action="review-threat">
           ${ICONS.alertTriangle}
           <span>Review Threat &amp; Protect Files</span>
         </button>`
      : isPaused
        ? `<button type="button" class="btn btn-mint" data-action="resume-live">
             ${ICONS.shieldCheck}
             <span>Resume Live Updates</span>
           </button>`
        : `<button type="button" class="btn btn-mint" data-action="run-security-check" ${isChecking ? 'aria-busy="true" disabled' : ''}>
             ${isChecking ? '<span class="btn-spinner" aria-hidden="true"></span><span>Checking folders...</span>' : `${ICONS.shieldCheck}<span>Run Security Check</span>`}
           </button>`;

    const heroActionMeta = hasThreat
      ? (primaryAlert
        ? `First noticed ${formatAgoLong(primaryAlert.detected_at)}`
        : 'Backups locked until the canary incident is reviewed')
      : isPaused
        ? 'Auto-refresh paused by user'
        : `Last verified today at ${verifiedStamp} • Clean`;

    const heroHtml = `
      <section class="hero-banner ${heroCls}" aria-label="Protection status summary">
        <div class="hero-grid">
          <div class="hero-copy-col">
            <div class="hero-status-badge">
              <span class="hero-badge-dot" aria-hidden="true"></span>
              <span>${esc(heroBadgeText)}</span>
            </div>
            <h1 class="display-headline">${esc(heroTitle)}</h1>
            <p class="hero-lead">${esc(heroLeadText)}</p>
            <div class="hero-meta-strip">
              <span class="hero-meta-item">${ICONS.lock}<span>${esc(meta1Text)}</span></span>
              <span class="hero-meta-sep" aria-hidden="true"></span>
              <span class="hero-meta-item">${ICONS.verified}<span>${esc(meta2Text)}</span></span>
            </div>
          </div>
          <div class="hero-action-panel">
            ${heroActionBtn}
            <div class="hero-action-meta">
              <span class="hero-action-dot" aria-hidden="true"></span>
              <span class="cg-num">${esc(heroActionMeta)}</span>
            </div>
          </div>
        </div>
      </section>
    `;

    // Card 1: Safe Daily Backups
    const backupValueMain = appState.demoMode
      ? '482.4 MB'
      : `${totalSnaps.toLocaleString()}`;
    const backupValueUnit = appState.demoMode
      ? 'latest clean snapshot'
      : `${totalSnaps === 1 ? 'snapshot' : 'snapshots'} saved (${formatBytes(totalBytesRecent)} recent)`;
    const backupDescHtml = latestSnap
      ? `Last saved copy: <strong>${esc(lastBackupClock)}</strong> (${esc(snapshotSummary(latestSnap))}).`
      : `Automatic snapshots run every ${esc(interval)} minutes.`;

    // Card 2: Protected Folders & Engines
    const enginePillsHtml = components.map((c) => {
      const cls = c.status === 'Healthy'
        ? ''
        : c.status === 'Standby'
          ? 'is-standby'
          : c.status === 'Stale'
            ? 'is-stale'
            : 'is-stopped';
      return `<span class="engine-chip ${cls}" title="${esc(c.title)}: ${esc(c.status)}"><span class="engine-chip-dot" aria-hidden="true"></span>${esc(c.title)}</span>`;
    }).join('');

    // Card 3: Threat Defense
    const defenseCount = threat.count;
    const defenseValueText = defenseCount === 0
      ? '0 Threats'
      : `${defenseCount} ${defenseCount === 1 ? 'Threat' : 'Threats'}`;
    const defenseBadgeText = defenseCount === 0 ? 'Clean' : 'Action Needed';
    const canaryLabel = canaryTripped
      ? 'Canary Tripwire Tripped — backups locked'
      : s.canary_armed
        ? 'Canary Tripwire Armed'
        : (components.some((c) => c.title === 'Canary Tripwire' && c.status === 'Standby') ? 'Canary Standby' : 'Auto-Lock Enabled');

    const metricsHtml = `
      <section class="overview-metrics-grid" aria-label="Core protection metrics">
        <article class="cg-card metric-card">
          <div>
            <div class="metric-card-top">
              <span class="metric-eyebrow">Safe Daily Backups</span>
              <span class="metric-icon-box" aria-hidden="true">${ICONS.cloudDone}</span>
            </div>
            <div class="metric-headline-row">
              <span class="metric-figure cg-num">${esc(backupValueMain)}</span>
              <span class="metric-unit cg-num">${esc(backupValueUnit)}</span>
            </div>
            <p class="metric-desc">${backupDescHtml}</p>
          </div>
          <div>
            <button type="button" class="btn-text-link" data-action="go-tab" data-target="backups">
              <span>View &amp; Restore Files</span>
              ${ICONS.arrowRight}
            </button>
          </div>
        </article>

        <article class="cg-card metric-card">
          <div>
            <div class="metric-card-top">
              <span class="metric-eyebrow">Protection Engines</span>
              <span class="metric-icon-box" aria-hidden="true">${ICONS.folderSpecial}</span>
            </div>
            <div class="metric-headline-row">
              <span class="metric-figure cg-num">${esc(healthyCount)} / ${esc(components.length)} Healthy</span>
            </div>
            <div class="metric-pills-wrap">${enginePillsHtml}</div>
            <p class="metric-desc">
              Monitoring <span class="path-text cg-mono">${esc(watchedFolder)}</span>.
            </p>
          </div>
          <div>
            <button type="button" class="btn-text-link" data-action="go-tab" data-target="network">
              <span>Manage Network Isolation</span>
              ${ICONS.arrowRight}
            </button>
          </div>
        </article>

        <article class="cg-card metric-card">
          <div>
            <div class="metric-card-top">
              <span class="metric-eyebrow">Threat Defense</span>
              <span class="metric-icon-box ${hasThreat ? 'is-danger' : 'is-safe'}" aria-hidden="true">${ICONS.shield}</span>
            </div>
            <div class="metric-headline-row">
              <span class="metric-figure ${hasThreat ? 'is-danger' : 'is-safe'} cg-num">${esc(defenseValueText)}</span>
              <span class="badge-pill ${hasThreat ? 'pill-danger' : 'pill-safe'}">${esc(defenseBadgeText)}</span>
            </div>
            <p class="metric-desc">
              ${hasThreat
                ? 'Suspicious activity detected. Open Alerts to isolate this computer or restore a clean backup.'
                : 'Automatic ransomware detection active. If unauthorized encryption starts, CyberGuard flags it instantly.'}
            </p>
          </div>
          <div class="metric-footer">
            <span class="metric-footer-status ${hasThreat ? 'is-danger' : ''}">
              <span class="metric-footer-dot" aria-hidden="true"></span>
              <span>${esc(canaryLabel)}</span>
            </span>
            <span class="metric-footer-tag">Real-time</span>
          </div>
        </article>
      </section>
    `;

    // Recent Protection & Backup Activity (3-column horizontal timeline)
    const timelineItems = buildOverviewRecentRows().slice(0, 3);
    const timelineHtml = `
      <section class="cg-card timeline-card" aria-label="Recent protection and backup activity">
        <div class="timeline-header">
          <div class="timeline-title-wrap">
            ${ICONS.history}
            <h2 class="h3-headline">Recent Protection &amp; Backup Activity</h2>
          </div>
          <span class="timeline-feed-pill">${appState.paused ? 'Updates Paused' : 'Live Audit Feed'}</span>
        </div>
        <div class="timeline-grid">
          ${timelineItems.length ? timelineItems.map((item) => `
            <div class="timeline-item">
              <span class="timeline-icon ${esc(item.toneClass)}" aria-hidden="true">${item.icon}</span>
              <div class="timeline-body">
                <div class="timeline-top">
                  <span class="timeline-item-title">${esc(item.title)}</span>
                  <span class="timeline-time cg-num">${esc(formatShortTime(item.time))}</span>
                </div>
                <p class="timeline-desc">${esc(item.detail)}</p>
                <div class="timeline-status ${esc(item.statusClass)}">
                  ${ICONS.checkSmall}
                  <span>${esc(item.statusText)}</span>
                </div>
              </div>
            </div>
          `).join('') : `
            <div class="timeline-item">
              <div class="timeline-body">
                <p class="timeline-desc">No protection events recorded yet. Backups and alerts will appear here automatically.</p>
              </div>
            </div>
          `}
        </div>
        <div class="timeline-footer">
          <span class="timeline-retention">Audited logs are stored locally in CyberGuard's SQLite ledger.</span>
          <button type="button" class="btn-text-link" data-action="go-tab" data-target="activity">
            <span>Full Log History</span>
            ${ICONS.chevronRight}
          </button>
        </div>
      </section>
    `;

    root.innerHTML = `<div class="view-stack">${heroHtml}${metricsHtml}${timelineHtml}</div>`;
  }

  function buildOverviewRecentRows() {
    if (appState.demoMode && appState.alerts.every((a) => a.status !== 'active')) {
      const now = Date.now();
      return [
        {
          icon: ICONS.verified,
          toneClass: 'is-safe',
          title: 'Routine integrity check',
          detail: `Protected folder ${DEFAULT_FOLDER} checked against heuristic models.`,
          statusText: 'Clean • No anomalies found',
          statusClass: '',
          time: new Date(now - 2 * 60000).toISOString(),
        },
        {
          icon: ICONS.cloudDone,
          toneClass: 'is-safe',
          title: 'Clean backup verified',
          detail: '1,420 files (482.4 MB) saved to isolated backup vault.',
          statusText: 'Successful • snap_20261128_1203',
          statusClass: '',
          time: (appState.snapshots[0] && appState.snapshots[0].created_at) || new Date(now - 4 * 60000).toISOString(),
        },
        {
          icon: ICONS.shieldCheck,
          toneClass: 'is-neutral',
          title: 'Canary decoy tripwires verified',
          detail: '12 invisible decoy files intact and armed for instant detection.',
          statusText: 'Normal operational state',
          statusClass: 'is-neutral',
          time: new Date(now - 19 * 60000).toISOString(),
        },
      ];
    }

    const items = [
      ...appState.alerts.map((a) => ({
        icon: a.status === 'active' ? ICONS.alertTriangle : ICONS.verified,
        toneClass: a.status === 'active' ? 'is-danger' : 'is-neutral',
        title: a.status === 'active'
          ? `Alert #${a.id}: unusual activity`
          : `Alert #${a.id} ${a.status}`,
        detail: `${a.event_count} file changes in ${a.folder}`,
        statusText: a.status === 'active' ? 'Needs review' : `${sourceLabel(a.source)} • ${a.status}`,
        statusClass: a.status === 'active' ? 'is-danger' : 'is-neutral',
        time: a.detected_at,
      })),
      ...appState.snapshots.map((s) => {
        const failed = Number(s.files_failed) || 0;
        const durText = formatDurationShort(s.duration_sec);
        return {
          icon: failed > 0 || s.suspect ? ICONS.alertTriangle : ICONS.cloudDone,
          toneClass: failed > 0 ? 'is-danger' : s.suspect ? 'is-warn' : 'is-safe',
          title: failed > 0
            ? 'Backup warning'
            : s.suspect
              ? 'Suspect snapshot flagged'
              : 'Clean backup created',
          detail: `${snapshotSummary(s)}${s.name ? ` (${s.name})` : ''}`,
          statusText: failed > 0 ? 'Incomplete copy' : s.suspect ? 'Taken during alert' : `Verified${durText ? ` • ${durText}` : ''}`,
          statusClass: failed > 0 ? 'is-danger' : s.suspect ? 'is-warn' : '',
          time: s.created_at,
        };
      }),
      ...appState.commands.map((c) => ({
        icon: c.status === 'failed' ? ICONS.alertTriangle : ICONS.clock,
        toneClass: c.status === 'failed' ? 'is-danger' : 'is-neutral',
        title: commandTitle(c),
        detail: c.result_message || 'Processed by CyberGuard worker.',
        statusText: c.status === 'done' ? 'Completed' : c.status,
        statusClass: c.status === 'failed' ? 'is-danger' : 'is-neutral',
        time: c.created_at,
      })),
    ];

    return items.sort((a, b) => (Date.parse(b.time) || 0) - (Date.parse(a.time) || 0));
  }

  function renderThreatIncidentCard(alert) {
    const isCanary = alert.source === 'canary';
    const triggerSource = String(alert.trigger_source || '');
    const triggerLabel = triggerSourceLabel(alert.source, triggerSource);
    const detectorLabel = isCanary ? 'CyberGuard Canary Tripwire' : 'CyberGuard File Sentinel';
    const entropyVal = Number(alert.avg_entropy);
    const entropyText = Number.isFinite(entropyVal) && entropyVal > 0 ? `Avg entropy ${entropyVal.toFixed(2)}` : 'High-entropy writes';
    const extCount = Number(alert.distinct_extensions) || 0;
    const extText = extCount > 0 ? `${extCount} distinct ${extCount === 1 ? 'extension' : 'extensions'}` : 'Rapid file renames';

    const canaryEvent = alert.event_type ? String(alert.event_type) : 'tampered';
    const canaryPath = alert.file_path || alert.folder || 'the watched folder';
    let narrative;
    if (triggerSource === 'hash_heartbeat') {
      narrative = `CRITICAL: the periodic SHA-256 heartbeat found that a decoy file changed silently (${canaryEvent}) at ${canaryPath}, without a normal file event. Memory-mapped or low-level writes look like this. Disconnecting this computer stops the spread while keeping your backups intact.`;
    } else if (triggerSource === 'rename_burst') {
      narrative = `CRITICAL: ${alert.event_count} different files in ${alert.folder} were renamed to suspicious extensions within ${alert.window_seconds}s. That is the classic encryption-in-place pattern. Disconnecting this computer prevents any spread while you review and restore a clean backup.`;
    } else if (isCanary) {
      narrative = `CRITICAL canary tripwire: a decoy file was ${canaryEvent} (${canaryPath}). No legitimate process should touch it. Disconnecting this computer stops the spread to shared drives while keeping your backups intact.`;
    } else {
      narrative = `A large number of files in your folder (${alert.event_count} changes in ${alert.window_seconds}s) started changing very quickly, one after another. Disconnecting this computer prevents any spread while you review and restore a clean backup.`;
    }
    const severityBadge = String(alert.severity || '').toUpperCase() === 'CRITICAL'
      ? '<span class="badge-pill pill-danger">CRITICAL</span>'
      : '';
    const backupsLocked = threatSnapshot().backupsLocked;

    const isDisconnecting = appState.busyAction === 'disconnect';
    const isDismissing = appState.busyAction === `dismiss:${alert.id}`;
    const networkControlDisabled = appState.networkMode === 'live' && !appState.isAdmin;
    const affectedFiles = Array.isArray(alert.affected_files) ? alert.affected_files : [];
    const filesHtml = affectedFiles.length ? `
      <details class="threat-files-details">
        <summary class="threat-files-toggle">
          <span>See ${esc(affectedFiles.length)} affected file ${affectedFiles.length === 1 ? 'name' : 'names'}</span>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
        </summary>
        <div class="threat-files-list cg-mono">
          ${affectedFiles.map((f) => `<span class="threat-file-item" title="${esc(f)}">${esc(f)}</span>`).join('')}
        </div>
      </details>
    ` : '';

    return `
      <article class="threat-card" aria-label="Active security alert">
        <div class="threat-header">
          <div class="threat-header-left">
            <span class="threat-icon-box" aria-hidden="true">${ICONS.alertTriangle}</span>
            <div class="threat-title-block">
              <div class="threat-title-line">
                <h2 class="threat-headline">Unusual file activity detected</h2>
                ${severityBadge}
                <span class="badge-pill pill-danger cg-num">${esc(formatAgo(alert.detected_at))}</span>
              </div>
              <p class="threat-subline">Detected by ${esc(detectorLabel)}${triggerSource ? ` • ${esc(triggerSourceLabel(alert.source, triggerSource))}` : ''} • First noticed ${esc(formatClock(alert.detected_at))}</p>
            </div>
          </div>
          <div class="threat-rate-summary cg-num">
            <span class="threat-rate-label">Burst Rate</span>
            <span class="threat-rate-value">${esc(alert.event_count)} files / ${esc(alert.window_seconds)}s</span>
          </div>
        </div>
        <div class="threat-narrative-box">
          ${backupsLocked ? `<div class="threat-lock-note" role="alert">${ICONS.lockShield}<span><strong>Backups are locked.</strong> Clean recovery points are protected until you review this incident and re-arm the decoy tripwire.</span></div>` : ''}
          <p class="alert-narrative">${esc(narrative)}</p>
        </div>
        <dl class="threat-meta-grid">
          <div class="meta-cell">
            <dt class="meta-label">Detection Type</dt>
            <dd class="meta-value">${esc(triggerSource ? triggerSourceLabel(alert.source, triggerSource) : (isCanary ? 'Canary Tripwire' : 'Behavioral Burst'))}</dd>
            <dd class="meta-sub cg-num">${esc(triggerLabel)} • ${esc(entropyText)}</dd>
          </div>
          <div class="meta-cell">
            <dt class="meta-label">Files Affected</dt>
            <dd class="meta-value is-danger cg-num">${esc(alert.event_count)} files</dd>
            <dd class="meta-sub cg-num">${esc(extText)}</dd>
          </div>
          <div class="meta-cell">
            <dt class="meta-label">Folder</dt>
            <dd class="meta-value path-text cg-mono" title="${esc(alert.folder)}">${esc(alert.folder)}</dd>
            <dd class="meta-sub">Monitored folder</dd>
          </div>
          <div class="meta-cell">
            <dt class="meta-label">First Noticed</dt>
            <dd class="meta-value cg-num">${esc(formatClock(alert.detected_at))}</dd>
            <dd class="meta-sub cg-num">${esc(formatAgoLong(alert.detected_at))}</dd>
          </div>
        </dl>
        <div class="threat-actions-block">
          <div class="threat-actions-top">
            <div class="action-row">
              <button type="button" class="btn btn-danger" data-action="open-disconnect" data-alert-id="${esc(alert.id)}" ${isDisconnecting || networkControlDisabled ? 'aria-busy="true" disabled' : ''} title="${networkControlDisabled ? 'Administrator privileges required to modify network adapters' : ''}">
                ${isDisconnecting ? '<span class="btn-spinner" aria-hidden="true"></span>Disconnecting...' : 'Disconnect this computer from the network'}
              </button>
              <button type="button" class="btn btn-primary" data-action="go-clean-backup">
                Restore clean backup
              </button>
              <button type="button" class="btn btn-outline" data-action="open-dismiss" data-alert-id="${esc(alert.id)}" ${isDismissing ? 'aria-busy="true" disabled' : ''}>
                ${isDismissing ? '<span class="btn-spinner" aria-hidden="true"></span>Clearing...' : 'This was expected — dismiss'}
              </button>
            </div>
            <p class="helper-caption">Dismissing clears this alert without changing any files.</p>
          </div>
          ${filesHtml}
        </div>
      </article>
    `;
  }

  function renderAlerts() {
    const root = $('#alerts-content');
    if (!root) return;

    const active = appState.alerts
      .filter((a) => a.status === 'active')
      .sort((a, b) => (b.source === 'canary') - (a.source === 'canary') || (Date.parse(b.detected_at) || 0) - (Date.parse(a.detected_at) || 0));

    const all = appState.alerts.filter((a) => a.status !== 'active');
    const f = appState.alertsFilter;
    const past = f === 'all' ? all : all.filter((a) => a.status === f);

    const hasActive = active.length > 0 || threatSnapshot().canaryTripped;

    const urgencyBadge = hasActive
      ? `<div class="alerts-urgency-badge">
           <span>Immediate Review Needed</span>
         </div>`
      : '';

    const FILTER_CHIPS = [
      { id: 'all',       label: 'All' },
      { id: 'resolved',  label: 'Resolved' },
      { id: 'dismissed', label: 'Dismissed' },
    ];

    const filterBarHtml = all.length > 0 ? `
      <div class="filter-bar" role="group" aria-label="Filter past alerts">
        ${FILTER_CHIPS.map((chip) => `
          <button type="button" class="filter-chip" data-alerts-filter="${esc(chip.id)}"
            aria-pressed="${f === chip.id ? 'true' : 'false'}">${esc(chip.label)}</button>
        `).join('')}
      </div>
    ` : '';

    const activeHtml = active.length
      ? active.map((a) => renderThreatIncidentCard(a)).join('')
      : `
        <section class="cg-card calm-empty-card" aria-label="No active threats">
          <div class="calm-empty-icon" aria-hidden="true">${ICONS.checkCircle}</div>
          <h2 class="h2-headline">No active threats right now</h2>
          <p class="lead-copy">
            CyberGuard SME checks your protected folder and decoy tripwires continuously in the background.
            Any suspicious activity will appear here immediately.
          </p>
        </section>
      `;

    const pastHtml = `
      <section aria-label="Past alerts">
        <div class="section-header-row">
          <h2 class="section-label">PAST ALERTS</h2>
          ${filterBarHtml}
        </div>
        <div class="cg-card list-card">
          ${past.length ? past.map((a) => {
            const isResolved = a.status === 'resolved';
            const pill = isResolved
              ? '<span class="status-pill pill-safe-soft">Resolved</span>'
              : a.status === 'dismissed'
                ? '<span class="status-pill pill-neutral">Dismissed</span>'
                : '<span class="status-pill pill-warn">Warning</span>';
            const rowTone = isResolved ? 'is-done' : a.status === 'dismissed' ? '' : 'is-queued';
            const outcome = a.outcome || (a.status === 'dismissed'
              ? 'Marked as a false alarm — files were left unchanged.'
              : 'Reviewed and marked resolved.');
            const detectionType = triggerSourceLabel(a.source, a.trigger_source);
            const triggerBadge = a.trigger_source
              ? `<span class="activity-cat-tag">${esc(triggerSourceLabel(a.source, a.trigger_source))}</span>`
              : '';
            return `
              <div class="activity-row ${rowTone}">
                <div class="activity-row-left">
                  <span class="activity-icon-box ${isResolved ? 'row-icon-safe' : 'row-icon-neutral'}" aria-hidden="true">${isResolved ? ICONS.checkCircle : ICONS.clock}</span>
                  <div class="activity-row-body">
                    <div class="activity-title-line">
                      <span class="row-title">${esc(detectionType)} — ${esc(a.event_count)} files</span>
                      ${triggerBadge}
                    </div>
                    <div class="row-sub activity-detail">${esc(outcome)} <span class="path-text cg-mono">${esc(a.folder)}</span></div>
                  </div>
                </div>
                <div class="list-row-right">
                  <span class="timestamp-text cg-num">${esc(formatClock(a.detected_at))}</span>
                  ${pill}
                </div>
              </div>
            `;
          }).join('') : `
            <div class="activity-row">
              <div class="activity-row-body">
                <div class="row-sub">${f === 'all'
                  ? 'No past alerts yet. Cleared or resolved alerts are recorded here.'
                  : `No ${esc(f)} alerts to show.`
                }</div>
              </div>
            </div>
          `}
        </div>
      </section>
    `;

    root.innerHTML = `
      <div class="view-stack">
        ${renderBackupLockBanner({ inAlerts: true })}
        <div class="section-heading-group">
          ${urgencyBadge}
          <h1 class="h1-headline">Alerts</h1>
          <p class="lead-copy">Suspicious file behavior and decoy tripwire detections appear here with plain-English next steps.</p>
        </div>
        ${activeHtml}
        ${pastHtml}
      </div>
    `;
  }

  function renderPaginationHtml({ totalItems, currentPage, perPage, shownCount, actionName, ariaLabel }) {
    const totalPages = Math.max(1, Math.ceil(totalItems / perPage));
    if (totalPages <= 1) return '';

    const pageItems = [];
    for (let p = 1; p <= totalPages; p++) {
      const isEdge = p === 1 || p === totalPages;
      const isNear = Math.abs(p - currentPage) <= 1;
      if (totalPages <= 7 || isEdge || isNear) {
        pageItems.push(p);
      } else if (pageItems[pageItems.length - 1] !== '...') {
        pageItems.push('...');
      }
    }
    const rangeStart = (currentPage - 1) * perPage + 1;
    const rangeEnd = rangeStart + shownCount - 1;
    return `
      <nav class="backup-pagination" aria-label="${esc(ariaLabel)}">
        <span class="backup-page-summary cg-num">Showing ${esc(rangeStart)}–${esc(rangeEnd)} of ${esc(totalItems)}</span>
        <div class="backup-page-tabs" role="group" aria-label="Page navigation">
          <button type="button" class="page-tab" data-action="${esc(actionName)}" data-page="${currentPage - 1}" ${currentPage <= 1 ? 'disabled' : ''} aria-label="Previous page">Prev</button>
          ${pageItems.map((item) => item === '...'
            ? '<span class="page-tab-ellipsis" aria-hidden="true">…</span>'
            : `<button type="button" class="page-tab cg-num ${item === currentPage ? 'is-active' : ''}" data-action="${esc(actionName)}" data-page="${item}" ${item === currentPage ? 'aria-current="page"' : ''}>${item}</button>`
          ).join('')}
          <button type="button" class="page-tab" data-action="${esc(actionName)}" data-page="${currentPage + 1}" ${currentPage >= totalPages ? 'disabled' : ''} aria-label="Next page">Next</button>
        </div>
      </nav>
    `;
  }

  function renderBackupLockBanner({ inAlerts = false } = {}) {
    const { backupsLocked } = threatSnapshot();
    if (!backupsLocked) return '';
    const action = inAlerts
      ? `<button type="button" class="btn btn-primary btn-sm" data-action="rearm-canary-unlock">Re-arm Decoys to Unlock</button>`
      : `<button type="button" class="btn btn-primary btn-sm" data-action="review-threat-unlock">Review Threat &amp; Unlock</button>`;
    return `
      <section class="backup-lock-banner" role="alert" aria-live="assertive" data-testid="backups-locked-banner">
        <span class="backup-lock-icon" aria-hidden="true">${ICONS.lockShield}</span>
        <div class="backup-lock-copy">
          <h2 class="backup-lock-title">Backups Locked</h2>
          <p class="backup-lock-desc">
            A canary incident is active. New snapshots and backup deletion are paused so clean recovery points cannot be overwritten.
            ${inAlerts
              ? 'Review the incident below, then choose <strong>Re-arm Decoys</strong> to unlock backups.'
              : 'Open <strong>Alerts</strong> to review the incident, then choose <strong>Re-arm Decoys</strong> to unlock backups.'}
          </p>
        </div>
        ${action}
      </section>
    `;
  }

  function renderBackups() {
    const root = $('#backups-content');
    if (!root) return;

    const s = appState.status || {};
    const snaps = appState.snapshots || [];
    const totalPages = Math.max(1, Math.ceil(snaps.length / BACKUPS_PER_PAGE));
    const currentPage = Math.min(Math.max(1, Number(appState.backupsPage) || 1), totalPages);
    appState.backupsPage = currentPage;
    const startIdx = (currentPage - 1) * BACKUPS_PER_PAGE;
    const shown = snaps.slice(startIdx, startIdx + BACKUPS_PER_PAGE);
    const recommended = snaps.find((x) => !x.suspect && (Number(x.files_failed) || 0) === 0) || snaps.find((x) => !x.suspect);
    const interval = Number(s.backup_interval_minutes || 15);
    const meta = appState.backupsMeta || {};
    const totalCount = Number(meta.snapshot_count ?? s.total_snapshots ?? snaps.length) || 0;
    const suspectCount = snaps.filter((x) => Boolean(x.suspect)).length;
    const lastBackupIso = s.last_backup || (snaps[0] && snaps[0].created_at) || '';
    const lastBackupText = lastBackupIso ? formatAgoLong(lastBackupIso) : 'no snapshots yet';
    const isBackingUp = appState.busyAction === 'backup-now';
    const locked = threatSnapshot().backupsLocked;
    const totalUnique = Number(meta.total_unique_bytes) || 0;
    const softCapMb = Number(meta.storage_soft_cap_mb) || 0;
    const softCapBytes = softCapMb * 1024 * 1024;
    const overCap = Boolean(meta.over_storage_cap);
    const usagePct = softCapBytes > 0
      ? Math.min(100, Math.round((totalUnique / softCapBytes) * 100))
      : 0;
    const lastChecked = meta.last_checked_at ? formatAgo(meta.last_checked_at) : '';
    const checkResult = meta.last_check_result || '';
    const checkLabels = {
      no_changes: 'No changes',
      snapshot_created: 'New snapshot saved',
      low_disk: 'Low disk space — snapshot skipped',
      locked: 'Locked — snapshot skipped',
      no_sources: 'No watched folder available',
    };
    const checkLabel = checkLabels[checkResult] || '';
    const unpinnedCount = snaps.filter((snap) => !snap.pinned).length;

    const storageHtml = `
      <section class="cg-card backup-storage" aria-label="Backup storage usage">
        <div class="backup-storage-head">
          <div class="backup-storage-copy">
            <span class="backup-hero-eyebrow">Storage</span>
            <h2 class="h3-headline">
              Actual disk used: <span class="cg-num">${esc(formatBytes(totalUnique))}</span>
            </h2>
            <p class="helper-caption cg-num">
              Deduplicated across ${esc(totalCount.toLocaleString())} ${totalCount === 1 ? 'recovery point' : 'recovery points'}${softCapMb > 0 ? ` • warning threshold ${esc(formatBytes(softCapBytes))}` : ''}.
            </p>
            ${lastChecked ? `<p class="helper-caption cg-num">Last checked: ${esc(lastChecked)}${checkLabel ? ` (${esc(checkLabel)})` : ''}</p>` : ''}
          </div>
          ${overCap && !locked ? `
            <button type="button" class="btn btn-outline" data-action="open-cleanup">
              Review &amp; Clean Up Old Snapshots
            </button>
          ` : ''}
        </div>
        ${softCapMb > 0 ? `
          <div class="backup-storage-bar" role="img" aria-label="Storage usage ${usagePct}% of warning threshold">
            <span class="${overCap ? 'is-over' : ''}" style="width: ${usagePct}%"></span>
          </div>
        ` : ''}
        ${overCap ? `
          <p class="suspect-warning-note">
            ${locked
              ? 'Backups are locked while a canary incident is active. Cleanup is disabled until you re-arm the tripwire.'
              : 'Storage is above your warning threshold. Old snapshots are never deleted automatically — review and approve what to remove.'}
          </p>
        ` : ''}
      </section>
    `;

    const backupTooltip = locked
      ? 'Backups are locked while a canary incident is active. Review the incident in Alerts and choose Re-arm Decoys to unlock.'
      : 'Save a new recovery point now. The backup agent runs immediately in the background.';
    const backupNowButton = `<button type="button" class="btn btn-primary" data-action="backup-now"
         data-testid="backup-now" ${isBackingUp ? 'aria-busy="true"' : ''}
         ${isBackingUp || locked ? 'disabled' : ''} title="${esc(backupTooltip)}">
         ${isBackingUp ? '<span class="btn-spinner" aria-hidden="true"></span>Backing up...' : 'Backup Now'}
       </button>`;
    const ctaHtml = appState.demoMode
      ? backupNowButton
      : `<div class="backup-live-cta">
           <span class="helper-caption">Backups run automatically every ${esc(interval)} minutes.</span>
           <div class="backup-cta-actions">
             ${backupNowButton}
             <button type="button" class="btn btn-outline" data-action="refresh-backups">Refresh list</button>
           </div>
         </div>`;

    const bannerHtml = `
      <section class="cg-card backup-hero" aria-label="Backup status summary">
        <div class="backup-banner-left">
          <span class="backup-hero-badge" aria-hidden="true">${ICONS.archiveShield}</span>
          <div class="row-text">
            <h1 class="h1-headline">Automatic Backups</h1>
            <p class="lead-copy">
              CyberGuard saves incremental snapshots of your watched folder every ${esc(interval)} minutes so you can restore clean files if anything is modified or locked.
            </p>
            <p class="helper-caption cg-num" style="margin-top: 8px;">
              ${esc(totalCount.toLocaleString())} ${totalCount === 1 ? 'recovery point' : 'recovery points'} • Last backup: ${esc(lastBackupText)}${suspectCount > 0 ? ` • ${esc(suspectCount)} flagged during alert` : ''}
            </p>
          </div>
        </div>
        ${ctaHtml}
      </section>
    `;

    const paginationHtml = renderPaginationHtml({
      totalItems: snaps.length,
      currentPage,
      perPage: BACKUPS_PER_PAGE,
      shownCount: shown.length,
      actionName: 'backups-page',
      ariaLabel: 'Saved copies pages',
    });

    const savedCopiesHtml = `
      <section aria-label="Saved copies" class="backup-saved">
        <div class="section-header-row">
          <div class="backup-saved-heading">
            <h2 class="h3-headline">Saved Copies</h2>
            <span class="helper-caption">(${esc(snaps.length)} available ${snaps.length === 1 ? 'point' : 'points'})</span>
          </div>
          ${(suspectCount > 0 || (appState.snapshots || []).some((sn) => Number(sn.files_failed) > 0)) ? `
            <span class="badge-pill pill-warn backup-health-pill">Some snapshots flagged — review before restoring</span>
          ` : ''}
        </div>
        <div class="cg-card list-card">
          ${shown.length ? shown.map((snap) => {
            const failed = Number(snap.files_failed) || 0;
            const isRec = recommended && snap.name === recommended.name;
            const isSuspect = Boolean(snap.suspect);
            const rowCls = isSuspect ? 'suspect' : isRec ? 'recommended' : '';
            const highlightCls = appState.highlightedSnapshot === snap.name ? 'is-highlighted' : '';
            const iconCls = failed > 0 || isSuspect ? 'backup-icon-warn' : isRec ? 'backup-icon-safe' : 'backup-icon-neutral';
            const iconSvg = failed > 0 || isSuspect ? ICONS.alertTriangle : ICONS.restoreClock;
            const sizeBytes = Number(snap.logical_bytes ?? snap.total_bytes) || 0;
            const skippedLarge = Number(snap.skipped_large_files) || 0;
            const skippedLocked = Number(snap.skipped_locked_files) || 0;
            const pinned = Boolean(snap.pinned);
            const isLastUnpinned = !pinned && unpinnedCount <= 1;
            const badgeHtml = (isRec ? '<span class="badge-pill pill-safe-soft">Recommended clean copy</span>' : '')
              + (isSuspect ? '<span class="badge-pill pill-warn">Suspect — taken during alert</span>' : '')
              + (pinned ? '<span class="badge-pill pill-safe-soft">Pinned</span>' : '')
              + `<span class="badge-pill pill-neutral cg-num">${esc(formatBytes(sizeBytes))}</span>`
              + (failed > 0 ? `<span class="badge-pill pill-danger">${esc(failed)} ${failed === 1 ? 'file' : 'files'} not backed up</span>` : '')
              + (skippedLarge > 0 ? `<span class="badge-pill pill-warn">${esc(skippedLarge)} large ${skippedLarge === 1 ? 'file' : 'files'} skipped</span>` : '')
              + (skippedLocked > 0 ? `<span class="badge-pill pill-warn">${esc(skippedLocked)} locked ${skippedLocked === 1 ? 'file' : 'files'} skipped</span>` : '');

            const durText = formatDurationShort(snap.duration_sec);
            const noteLabel = snap.note || (isRec ? 'Verified before any alert' : 'Incremental recovery point');
            const summaryLine = `${snapshotSummary(snap)}${sizeBytes ? ` • ${formatBytes(sizeBytes)} logical` : ''}${durText ? ` • took ${durText}` : ''} • ${noteLabel}`;
            const isRestoring = appState.busyAction === `restore:${snap.name}`;
            const isPinning = appState.busyAction === `pin:${snap.name}`;
            const btnCls = isSuspect || failed > 0 ? 'btn-warn-outline' : isRec ? 'btn-primary' : 'btn-outline';
            const btnLabel = isSuspect || failed > 0 ? 'Restore flagged' : 'Restore';
            const deleteDisabled = locked || pinned || isLastUnpinned || isRestoring;
            const deleteTitle = locked
              ? 'Backups are locked while a canary incident is active'
              : pinned
                ? 'Unpin this snapshot before deleting it'
                : isLastUnpinned
                  ? 'The final remaining snapshot cannot be deleted'
                  : 'Delete this backup';

            return `
              <div class="backup-row ${rowCls} ${highlightCls}" data-snapshot-row="${esc(snap.name)}">
                <div class="backup-row-left">
                  <span class="backup-icon-box ${iconCls}" aria-hidden="true">${iconSvg}</span>
                  <div class="backup-info">
                    <div class="backup-title-line">
                      <span class="backup-time cg-num">${esc(formatClock(snap.created_at))}</span>
                      <span class="timestamp-text cg-num">(${esc(formatAgo(snap.created_at))})</span>
                      <span class="backup-snap-name cg-mono">${esc(snap.name)}</span>
                      ${badgeHtml}
                    </div>
                    <div class="backup-meta cg-num">${esc(summaryLine)}</div>
                    <div class="backup-path path-text cg-mono" title="${esc(snap.source_folder)}${snap.backup_root ? ` • Vault: ${esc(snap.backup_root)}` : ''}">
                      Source: ${esc(snap.source_folder)}${snap.backup_root ? ` • Vault: ${esc(snap.backup_root)}` : ''}
                    </div>
                    ${isSuspect ? `
                      <div class="suspect-warning-note">
                        Warning: This backup was captured while suspicious file changes were active and may contain locked or scrambled files. Use the Recommended clean copy instead.
                      </div>
                    ` : ''}
                    ${failed > 0 ? `
                      <div class="suspect-warning-note">
                        Warning: ${esc(failed)} ${failed === 1 ? 'file' : 'files'} could not be copied during this snapshot. Prefer a complete clean copy above if available.
                      </div>
                    ` : ''}
                  </div>
                </div>
                <div class="backup-row-actions">
                  <button type="button" class="btn ${btnCls} btn-sm" data-action="open-restore" data-snapshot="${esc(snap.name)}" ${isRestoring ? 'aria-busy="true" disabled' : ''}>
                    ${isRestoring ? '<span class="btn-spinner" aria-hidden="true"></span>Restoring...' : esc(btnLabel)}
                  </button>
                  <button type="button" class="btn btn-outline btn-sm" data-action="toggle-pin" data-snapshot="${esc(snap.name)}" ${isPinning ? 'aria-busy="true" disabled' : ''} title="${pinned ? 'Unpin this snapshot' : 'Pin this snapshot to protect it from cleanup'}">
                    ${isPinning ? '<span class="btn-spinner" aria-hidden="true"></span>' : ''}${pinned ? 'Unpin' : 'Pin'}
                  </button>
                  <button type="button" class="btn btn-outline btn-sm" data-action="open-delete" data-snapshot="${esc(snap.name)}" ${deleteDisabled ? 'disabled' : ''} title="${esc(deleteTitle)}">
                    Delete
                  </button>
                </div>
              </div>
            `;
          }).join('') : `
            <div class="list-row">
              <div class="row-text">
                <div class="row-sub">No snapshots available yet. Automatic backups will appear here shortly.</div>
              </div>
            </div>
          `}
        </div>
        ${paginationHtml}
      </section>
    `;

    const includedFolders = [
      { title: 'Monitored Business Folder', path: (appState.status && appState.status.watched_folder) || (appState.snapshots[0] && appState.snapshots[0].source_folder) || DEFAULT_FOLDER },
    ];
    const includedItemsHtml = includedFolders.map((folder) => `
      <div class="backup-included-row">
        <span class="backup-included-icon" aria-hidden="true">${ICONS.folderSpecial}</span>
        <div class="backup-included-copy">
          <span class="backup-included-title">${esc(folder.title)}</span>
          <span class="helper-caption cg-mono">${esc(folder.path)}</span>
        </div>
      </div>
    `).join('');

    const includedHtml = `
      <section class="cg-card backup-side-card" aria-label="What's included">
        <div class="backup-side-head">
          <span class="backup-side-icon" aria-hidden="true">${ICONS.folderSpecial}</span>
          <h3 class="h3-headline">What's Included</h3>
        </div>
        <p class="helper-caption">These essential business directories are continuously mirrored into your protected snapshot vault:</p>
        <div class="backup-included-list">
          ${includedItemsHtml}
        </div>
        <div class="backup-included-foot">
          <span class="helper-caption">Need to add another folder?</span>
          <button type="button" class="btn-text-link" data-action="go-tab" data-target="settings">Settings ${ICONS.arrowRight}</button>
        </div>
      </section>
    `;


    root.innerHTML = `
      <div class="view-stack">
        ${renderBackupLockBanner()}
        ${bannerHtml}
        ${storageHtml}
        <div class="backup-grid">
          <div class="backup-grid-main">
            ${savedCopiesHtml}
          </div>
          <aside class="backup-grid-side">
            ${includedHtml}
          </aside>
        </div>
      </div>
    `;
  }

  function renderNetwork() {
    const root = $('#network-content');
    if (!root) return;

    const isolation = networkIsolationState();
    const effectiveIsolated = isolation.isolated;
    const realMode = appState.networkMode === 'live';
    const isBusy = appState.busyAction === 'disconnect'
      || appState.busyAction === 'reconnect'
      || appState.busyAction === 'network-mode';
    const adminReady = Boolean(appState.isAdmin);
    const canControl = adminReady || !realMode;

    const modeBadge = realMode
      ? '<span class="badge-pill pill-danger-solid">LIVE ADAPTER ENFORCEMENT</span>'
      : '<span class="badge-pill pill-warn">SIMULATED (DRY-RUN)</span>';

    const adminBadge = adminReady
      ? '<span class="badge-pill pill-safe-soft">Admin Ready</span>'
      : realMode
        ? '<span class="badge-pill pill-warn">Administrator privileges required</span>'
        : '<span class="badge-pill pill-neutral">No elevation needed in dry-run</span>';

    const modeDesc = realMode
      ? 'Live containment disables the selected Windows adapters with netsh, blocking shared-folder and internet traffic immediately.'
      : 'Dry-run logs every isolation request without changing Windows adapters — safe for training and demos.';

    const adminNotice = (!adminReady && realMode)
      ? `
      <div class="network-admin-notice" role="alert" data-testid="network-admin-notice">
        <span class="badge-pill pill-warn">${adminBadge}</span>
        <p class="network-mode-desc">Administrator privileges required to modify network adapters. Restart CyberGuard as administrator for live enforcement, or switch to <strong>Simulated (Dry-Run)</strong> to test safely without changing adapters.</p>
      </div>
    `
      : '';

    const adapters = appState.adapters || [];
    const adapterSelectHtml = adapters.length > 0 ? `
      <div class="adapter-select-row">
        <label for="network-adapter-select">Target network adapter</label>
        <select class="cg-select" id="network-adapter-select">
          ${adapters.map((a) => `<option value="${esc(a.name)}">${esc(a.name)} (${a.active ? 'connected' : 'disconnected'})</option>`).join('')}
        </select>
      </div>
    ` : '';

    const adapterStatusHtml = adapters.length > 0 ? `
      <div class="adapter-status-list" aria-label="Detected dedicated adapters">
        ${adapters.map((a) => `
          <span class="adapter-status-pill ${a.active ? 'is-active' : 'is-inactive'}">
            <strong>${esc(a.name)}</strong>
            <span>${a.active ? 'connected' : (String(a.admin_state || '').toLowerCase() === 'disabled' ? 'disabled' : 'not connected')}</span>
          </span>
        `).join('')}
      </div>
    ` : '<p class="helper-caption">No Dedicated network adapters detected yet. The command worker publishes them at startup.</p>';

    const disabledNames = isolation.affected;
    const disabledHtml = disabledNames.length
      ? `<p class="helper-caption cg-num">Disabled / disconnected: <span class="cg-mono">${esc(disabledNames.join(', '))}</span></p>`
      : '';

    const modeToggleHtml = `
      <div class="network-mode-toggle" role="group" aria-label="Network isolation enforcement mode">
        <button type="button" class="network-mode-option ${realMode ? 'is-active is-live' : ''}"
          data-action="set-network-mode" data-mode="live" aria-pressed="${realMode ? 'true' : 'false'}"
          data-testid="network-mode-live" ${appState.busyAction === 'network-mode' ? 'disabled' : ''}>
          <span class="network-mode-option-title">Live Enforcement</span>
          <span class="network-mode-option-desc">Disable real Dedicated adapters with Windows netsh (requires Administrator).</span>
        </button>
        <button type="button" class="network-mode-option ${!realMode ? 'is-active is-simulated' : ''}"
          data-action="set-network-mode" data-mode="simulated" aria-pressed="${!realMode ? 'true' : 'false'}"
          data-testid="network-mode-simulated" ${appState.busyAction === 'network-mode' ? 'disabled' : ''}>
          <span class="network-mode-option-title">Simulated (Dry-Run)</span>
          <span class="network-mode-option-desc">Log isolation requests without changing any adapter. Safe for demos.</span>
        </button>
      </div>
    `;

    const actionTitle = canControl ? '' : 'Administrator privileges required to modify network adapters';
    const spinnerHidden = isBusy ? '' : 'style="display:none;"';
    const reconnectTitle = canControl ? '' : actionTitle;
    const isolatedTitle = canControl
      ? 'Network isolation is already active. Use Reconnect to restore network access.'
      : actionTitle;
    const heroButtonHtml = effectiveIsolated
      ? `<button type="button" class="btn btn-primary" data-action="open-reconnect" ${!canControl || isBusy ? 'aria-busy="true" disabled' : ''} title="${esc(reconnectTitle)}">
           <span class="btn-spinner" aria-hidden="true" ${spinnerHidden}></span>${isBusy ? 'Reconnecting...' : 'Reconnect to network'}
         </button>`
      : `<button type="button" class="btn btn-danger" data-action="open-disconnect" ${!canControl || isBusy ? 'aria-busy="true" disabled' : ''} title="${esc(actionTitle)}">
           <span class="btn-spinner" aria-hidden="true" ${spinnerHidden}></span>${isBusy ? 'Disconnecting...' : 'Disconnect this computer from network'}
         </button>`;
    const isolatedActionHtml = effectiveIsolated
      ? `<button type="button" class="btn btn-danger" disabled title="${esc(isolatedTitle)}">Network Isolated</button>`
      : '';

    const heroHtml = `
      <section class="cg-card network-hero-card ${effectiveIsolated ? 'is-isolated' : ''}" aria-label="Network containment status">
        <div class="network-hero-top">
          <div class="network-status-wrap">
            <span class="network-icon-box ${effectiveIsolated ? 'row-icon-danger' : 'row-icon-safe'}" aria-hidden="true">
              ${effectiveIsolated ? ICONS.shieldOff : ICONS.networkPlug}
            </span>
            <div class="row-text">
              <span class="status-pill ${effectiveIsolated ? 'pill-danger' : 'pill-safe-soft'}">
                ${effectiveIsolated ? 'Isolated / Disconnected' : 'Connected Normally'}
              </span>
              <h1 class="h1-headline" style="margin-top: 8px;">
                ${effectiveIsolated ? 'This computer is isolated from the network' : 'Your computer is connected normally'}
              </h1>
              <p class="lead-copy" style="margin-top: 4px;">
                ${effectiveIsolated
                  ? 'Shared network drives and outbound network spread are blocked while your local files and backups remain safe.'
                  : 'Use emergency network isolation if ransomware activity appears so it cannot spread to shared business folders or other PCs.'}
              </p>
            </div>
          </div>
          <div>
            ${heroButtonHtml}
            ${isolatedActionHtml}
          </div>
        </div>
        <div class="network-mode-strip">
          ${modeBadge}
          <span class="network-mode-desc">${esc(modeDesc)}</span>
        </div>
        ${adminNotice}
        ${modeToggleHtml}
        ${adapterSelectHtml}
        ${adapterStatusHtml}
        ${disabledHtml}
      </section>
    `;

    const explainHtml = `
      <section class="cg-card network-note-card" aria-label="What isolation does">
        <div class="network-note-head">
          <h2 class="h3-headline">What Network Isolation Does</h2>
          <p class="network-note-sub">Containment stops lateral spread while keeping local recovery tools available.</p>
        </div>
        <div class="network-note-list">
          <div class="network-note-item is-blocked">
            <span class="network-note-icon row-icon-danger" aria-hidden="true">${ICONS.shieldOff}</span>
            <div class="network-note-copy">
              <span class="network-note-title">Blocked during isolation</span>
              <span class="network-note-desc">Cuts access to office shared folders, network printers, and outbound internet connections so threats cannot spread.</span>
            </div>
          </div>
          <div class="network-note-item is-safe">
            <span class="network-note-icon row-icon-safe" aria-hidden="true">${ICONS.lockShield}</span>
            <div class="network-note-copy">
              <span class="network-note-title">Preserved locally</span>
              <span class="network-note-desc">Your local documents, CyberGuard snapshot vault, and this desktop dashboard keep working normally.</span>
            </div>
          </div>
          <div class="network-note-item is-reconnect">
            <span class="network-note-icon row-icon-neutral" aria-hidden="true">${ICONS.networkPlug}</span>
            <div class="network-note-copy">
              <span class="network-note-title">One-click reconnect</span>
              <span class="network-note-desc">After restoring a clean backup and clearing the alert, click Reconnect above to restore normal network access.</span>
            </div>
          </div>
        </div>
      </section>
    `;

    root.innerHTML = `<div class="view-stack">${heroHtml}${explainHtml}</div>`;
    enhanceCustomSelects(root);
  }

  function renderActivity() {
    const root = $('#activity-content');
    if (!root) return;

    const filters = [
      { id: 'all', label: 'All' },
      { id: 'backups', label: 'Backups' },
      { id: 'alerts', label: 'Alerts' },
      { id: 'network', label: 'Network' },
      { id: 'system', label: 'System' },
    ];

    const items = appState.commands.filter((c) => {
      if (appState.activityFilter === 'all') return true;
      return commandCategory(c) === appState.activityFilter;
    });
    const totalPages = Math.max(1, Math.ceil(items.length / ACTIVITY_PER_PAGE));
    const currentPage = Math.min(Math.max(1, Number(appState.activityPage) || 1), totalPages);
    appState.activityPage = currentPage;
    const startIdx = (currentPage - 1) * ACTIVITY_PER_PAGE;
    const shownItems = items.slice(startIdx, startIdx + ACTIVITY_PER_PAGE);

    const filterHtml = `
      <div class="filter-bar" role="group" aria-label="Filter activity log">
        ${filters.map((f) => `
          <button type="button" class="filter-chip" data-filter="${esc(f.id)}" aria-pressed="${appState.activityFilter === f.id ? 'true' : 'false'}">
            ${esc(f.label)}
          </button>
        `).join('')}
      </div>
    `;

    const listHtml = `
      <div class="cg-card list-card">
        ${shownItems.length ? shownItems.map((c) => {
          const isFailed = c.status === 'failed';
          const isDone = c.status === 'done';
          const rowTone = isFailed ? 'is-failed' : isDone ? 'is-done' : 'is-queued';
          const iconTone = isFailed ? 'row-icon-danger' : isDone ? 'row-icon-safe' : 'row-icon-warn';
          const iconSvg = isFailed ? ICONS.alertTriangle : isDone ? ICONS.checkCircle : ICONS.clock;
          const cat = commandCategory(c);
          const catLabel = cat.charAt(0).toUpperCase() + cat.slice(1);
          const status = isDone
            ? '<span class="status-pill pill-safe-soft">Completed</span>'
            : isFailed
              ? '<span class="status-pill pill-danger">Failed</span>'
              : '<span class="status-pill pill-warn">Queued</span>';
          const payload = parsePayload(c);
          const payloadJson = JSON.stringify({ id: c.id, type: c.type, payload, result: c.result_message || '' });

          return `
            <div class="activity-row ${rowTone}">
              <div class="activity-row-left">
                <span class="activity-icon-box ${iconTone}" aria-hidden="true">
                  ${iconSvg}
                </span>
                <div class="activity-row-body">
                  <div class="activity-title-line">
                    <span class="row-title">${esc(commandTitle(c))}</span>
                    <span class="activity-cat-tag">${esc(catLabel)}</span>
                  </div>
                  <div class="row-sub activity-detail">${esc(c.result_message || 'Action processed by CyberGuard worker.')}</div>
                  <details class="tech-details">
                    <summary>Technical details</summary>
                    <div class="tech-payload cg-mono">${esc(payloadJson)}</div>
                  </details>
                </div>
              </div>
              <div class="list-row-right">
                <span class="timestamp-text cg-num">${esc(formatClock(c.created_at))}</span>
                ${status}
              </div>
            </div>
          `;
        }).join('') : `
          <div class="activity-row">
            <div class="activity-row-body">
              <div class="row-sub">No activity entries match this filter yet.</div>
            </div>
          </div>
        `}
      </div>
    `;

    const paginationHtml = renderPaginationHtml({
      totalItems: items.length,
      currentPage,
      perPage: ACTIVITY_PER_PAGE,
      shownCount: shownItems.length,
      actionName: 'activity-page',
      ariaLabel: 'Activity log pages',
    });

    root.innerHTML = `
      <div class="view-stack">
        <div class="section-heading-group">
          <h1 class="h1-headline">Activity</h1>
          <p class="lead-copy">Plain-language audit trail of protection actions, backup snapshots, and containment requests.</p>
        </div>
        ${filterHtml}
        ${listHtml}
        ${paginationHtml}
      </div>
    `;
  }

  function getSavedSettingsSnapshot() {
    const s = appState.status || {};
    return {
      paused: Boolean(appState.paused),
      toastOnAlert: Boolean(appState.prefs.toastOnAlert),
      pollMs: Number(s.poll_ms || appState.prefs.pollMs) || 3000,
      defaultRestoreTarget: s.default_restore_target || appState.prefs.defaultRestoreTarget || 'safe',
      customRestoreFolder: (typeof s.custom_restore_folder === 'string' ? s.custom_restore_folder : appState.prefs.customRestoreFolder) || '',
      backupIntervalMinutes: Number(s.backup_interval_minutes || 5),
      maxFileSizeMb: Number(s.max_file_size_mb ?? 250),
      storageSoftCapGb: Math.max(0, Number(s.storage_soft_cap_mb ?? 5120) / 1024),
    };
  }

  function isSettingsDirty() {
    if (!appState.settingsDraft) return false;
    const saved = getSavedSettingsSnapshot();
    const d = appState.settingsDraft;
    return d.paused !== saved.paused
      || d.toastOnAlert !== saved.toastOnAlert
      || Number(d.pollMs) !== saved.pollMs
      || d.defaultRestoreTarget !== saved.defaultRestoreTarget
      || (d.customRestoreFolder || '').trim() !== (saved.customRestoreFolder || '').trim()
      || Number(d.backupIntervalMinutes) !== saved.backupIntervalMinutes
      || Number(d.maxFileSizeMb) !== saved.maxFileSizeMb
      || Number(d.storageSoftCapGb) !== saved.storageSoftCapGb;
  }

  function updateSettingsSaveUi() {
    const dirty = isSettingsDirty();
    const saveBtn = $('#btn-save-settings');
    const syncText = $('#settings-sync-text');
    const syncDot = $('#settings-sync-dot');
    const liveBadge = $('#setting-live-badge');
    const liveChk = $('#setting-live-polling');
    const customBox = $('#setting-custom-folder-box');
    const targetSel = $('#setting-restore-target');
    if (saveBtn) {
      saveBtn.disabled = appState.settingsSaving || !dirty;
    }
    if (syncDot) {
      syncDot.classList.toggle('is-dirty', dirty);
    }
    if (syncText) {
      syncText.textContent = dirty
        ? 'Unsaved changes'
        : (appState.demoMode ? 'Demo preferences saved' : 'Connected to local service • Saved');
    }
    if (liveBadge && liveChk) {
      liveBadge.className = `badge-pill ${liveChk.checked ? 'pill-safe-soft' : 'pill-warn'}`;
      liveBadge.textContent = liveChk.checked ? 'Active' : 'Paused';
    }
    if (customBox && targetSel) {
      customBox.hidden = targetSel.value !== 'custom';
    }
  }

async function changeWatchedFolder() {
    let selected = null;
    try {
      if (window.pywebview && window.pywebview.api && typeof window.pywebview.api.pickWatchedFolder === 'function') {
        selected = await window.pywebview.api.pickWatchedFolder();
      }
    } catch (e) {
      selected = null;
    }
    if (!selected) {
      selected = window.prompt('Enter the full path of the folder to watch:', appState.status && appState.status.watched_folder);
    }
    if (!selected) return;
    try {
      const res = await fetchJson('/api/settings/watched-folder', {
        method: 'POST',
        body: { folder: selected },
      });
      if (res && res.watched_folder) {
        applyWatchedFoldersResponse(res);
        showToast('safe', 'Watched folder updated', res.watched_folder);
        await refreshAfterSettingsMutation();
      }
    } catch (e) {
      showToast('danger', 'Failed to update watched folder', backendErrorMessage(e, 'The backend rejected the new watched folder.'));
    }
  }

  async function addWatchedFolder() {
    let selected = null;
    try {
      if (window.pywebview && window.pywebview.api) {
        if (typeof window.pywebview.api.pick_watched_folder === 'function') {
          selected = await window.pywebview.api.pick_watched_folder();
        } else if (typeof window.pywebview.api.pickWatchedFolder === 'function') {
          selected = await window.pywebview.api.pickWatchedFolder();
        }
      }
    } catch (e) {
      selected = null;
    }
    if (!selected) {
      selected = window.prompt('Enter the full path of the business folder to monitor:', '');
    }
    if (!selected) return;
    try {
      const res = await fetchJson('/api/settings/watched-folders', {
        method: 'POST',
        body: { action: 'add', path: selected },
      });
      applyWatchedFoldersResponse(res);
      showToast('safe', 'Watched folder added', selected);
      await refreshAfterSettingsMutation();
    } catch (e) {
      showToast('danger', 'Could not add watched folder', backendErrorMessage(e, 'The backend rejected this folder.'));
    }
  }

  async function removeWatchedFolder(folderPath) {
    if (!folderPath) return;
    try {
      const res = await fetchJson('/api/settings/watched-folders', {
        method: 'POST',
        body: { action: 'remove', path: folderPath },
      });
      applyWatchedFoldersResponse(res);
      showToast('safe', 'Watched folder removed', folderPath);
      await refreshAfterSettingsMutation();
    } catch (e) {
      showToast('danger', 'Could not remove watched folder', backendErrorMessage(e, 'The backend rejected this change.'));
    }
  }

  function applyWatchedFoldersResponse(res) {
    if (!appState.status) appState.status = {};
    if (res && Array.isArray(res.watched_folders)) {
      appState.status.watched_folders = res.watched_folders;
      appState.status.watched_folder_details = res.watched_folder_details || [];
      appState.status.watched_folder = res.watched_folder || res.watched_folders[0] || '';
    }
    // Both views read watchedFolder(s) from appState.status: refresh the
    // Overview hero/engine summary immediately, not just the Settings pane,
    // so add/remove never leaves stale folder text on screen while the next
    // telemetry poll is in flight.
    renderOverview();
    settingsRenderedSig = '';
    renderSettings({ force: true });
  }

  // Turn "HTTP 400: path is nested inside itself" into the backend's own
  // sentence so Settings can show *why* a mutation was rejected instead of a
  // generic failure message.
  function backendErrorMessage(err, fallback) {
    const raw = String((err && err.message) || err || '').trim();
    if (!raw) return fallback;
    const match = raw.match(/^HTTP\s+\d{3}\s*:\s*(.*)$/i);
    const detail = (match ? match[1] : raw).trim();
    return detail || fallback;
  }

  // Re-read Settings + /api/status after every successful mutation so the
  // form, watched-folder lists and Overview all reflect the persisted state
  // even if the periodic poll is paused or currently in flight.
  async function refreshAfterSettingsMutation() {
    try {
      await pollLiveBackend({ force: true });
    } catch (e) {
      // A transient poll failure must not turn a successful mutation into an
      // error toast; the next scheduled poll will retry.
    }
    appState.settingsDraft = null;
    settingsRenderedSig = '';
    renderAll();
  }

  async function pickRestoreFolder() {
    let selected = null;
    try {
      const apiAny = window.pywebview && window.pywebview.api;
      if (apiAny) {
        const candidate =
          typeof apiAny.pick_restore_folder === 'function'
            ? apiAny.pick_restore_folder.bind(apiAny)
            : (typeof apiAny.pickRestoreFolder === 'function'
                ? apiAny.pickRestoreFolder.bind(apiAny)
                : null);
        if (candidate) {
          selected = await candidate();
        } else {
          const fallback =
            typeof apiAny.pick_watched_folder === 'function'
              ? apiAny.pick_watched_folder.bind(apiAny)
              : (typeof apiAny.pickWatchedFolder === 'function'
                  ? apiAny.pickWatchedFolder.bind(apiAny)
                  : null);
          if (fallback) selected = await fallback();
        }
      }
    } catch (e) {
      selected = null;
    }
    if (typeof selected === 'string') {
      const trimmed = selected.trim();
      return trimmed || null;
    }
    if (selected && typeof selected === 'object' && typeof selected[0] === 'string') {
      const first = selected[0];
      return first ? first.trim() : null;
    }
    if (Array.isArray(selected)) {
      const first = selected.map((v) => String(v || '')).find((v) => v.trim());
      return first ? first.trim() : null;
    }
    if (selected) return String(selected).trim() || null;
    return null;
  }

  async function browseRestoreFolder() {
    const errEl = $('#restore-target-error');
    const pathInput = $('#restore-target-path');
    const hasPywebview = Boolean(window.pywebview && window.pywebview.api);
    if (!hasPywebview) {
      if (errEl) {
        errEl.textContent = 'Folder browsing is available in the CyberGuard desktop app. Type a destination path manually.';
        errEl.hidden = false;
      }
      return;
    }
    const folder = await pickRestoreFolder();
    // Cancel is a no-op: a valid path must never be cleared on cancel.
    if (!folder) return;
    if (pathInput) pathInput.value = folder;
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
  }

  async function changeVaultFolder() {
    if (appState.status && appState.status.backup_locked) {
      showToast('danger', 'Backup vault locked', 'Backups are locked while a canary incident is active. Re-arm the canary tripwire before moving the vault.');
      return;
    }
    let selected = null;
    try {
      const apiAny = window.pywebview && window.pywebview.api;
      if (apiAny) {
        const candidate =
          typeof apiAny.pick_backup_vault_folder === 'function'
            ? apiAny.pick_backup_vault_folder.bind(apiAny)
            : (typeof apiAny.pickBackupVaultFolder === 'function'
                ? apiAny.pickBackupVaultFolder.bind(apiAny)
                : null);
        if (candidate) {
          selected = await candidate();
        } else {
          const fallback =
            typeof apiAny.pick_watched_folder === 'function'
              ? apiAny.pick_watched_folder.bind(apiAny)
              : (typeof apiAny.pickWatchedFolder === 'function'
                  ? apiAny.pickWatchedFolder.bind(apiAny)
                  : null);
          if (fallback) selected = await fallback();
        }
      }
    } catch (e) {
      selected = null;
    }
    if (!selected) return;
    try {
      const res = await fetchJson('/api/settings/vault', {
        method: 'POST',
        body: { backup_vault_dir: selected },
      });
      if (res && res.backup_vault_dir) {
        appState.status.backup_vault_dir = res.backup_vault_dir;
        appState.status.backup_locked = false;
        if (appState.snapshots[0]) appState.snapshots[0].backup_root = res.backup_vault_dir;
        showToast('safe', 'Backup vault updated', `Snapshots now stored in ${res.backup_vault_dir}.`);
        await refreshAfterSettingsMutation();
      }
    } catch (e) {
      const message = backendErrorMessage(e, 'The backup vault could not be moved.');
      const locked = /locked/i.test(message);
      showToast(
        'danger',
        locked ? 'Backup vault locked' : 'Could not update backup vault',
        locked
          ? 'Backups are locked while a canary incident is active; re-arm the canary tripwire before moving the vault.'
          : message
      );
    }
  }

  async function saveSettingsChanges() {
    const d = appState.settingsDraft || getSavedSettingsSnapshot();
    const intervalMin = Math.min(1440, Math.max(1, Math.round(Number(d.backupIntervalMinutes) || 5)));
    const pollMs = Number(d.pollMs) || 3000;
    const targetMode = d.defaultRestoreTarget || 'safe';
    const customFolder = (d.customRestoreFolder || '').trim();
    const maxFileSizeMb = Math.max(0, Math.round(Number(d.maxFileSizeMb) || 0));
    const storageSoftCapMb = Math.max(0, Math.round((Number(d.storageSoftCapGb) || 0) * 1024));

    if (targetMode === 'custom' && !customFolder) {
      showToast('danger', 'Custom folder required', 'Enter a folder path inside the workspace or choose another restore destination.');
      return;
    }

    appState.settingsSaving = true;
    updateSettingsSaveUi();

    try {
      savePrefs({
        toastOnAlert: Boolean(d.toastOnAlert),
        pollMs,
        defaultRestoreTarget: targetMode,
        customRestoreFolder: customFolder,
      });
      restartPollingTimer();

      if (Boolean(d.paused) !== Boolean(appState.paused)) {
        togglePaused(Boolean(d.paused));
      }

      if (appState.demoMode) {
        if (!appState.status) appState.status = {};
        appState.status.backup_interval_minutes = intervalMin;
        appState.status.poll_ms = pollMs;
        appState.status.default_restore_target = targetMode;
        appState.status.custom_restore_folder = customFolder;
        appState.status.max_file_size_mb = maxFileSizeMb;
        appState.status.storage_soft_cap_mb = storageSoftCapMb;
      } else {
        const res = await fetchJson('/api/settings', {
          method: 'POST',
          body: {
            backup_interval_minutes: intervalMin,
            poll_ms: pollMs,
            default_restore_target: targetMode,
            custom_restore_folder: customFolder,
            max_file_size_mb: maxFileSizeMb,
            storage_soft_cap_mb: storageSoftCapMb,
          },
        });
        if (!appState.status) appState.status = {};
        appState.status.backup_interval_minutes = Number(res.backup_interval_minutes || intervalMin);
        appState.status.poll_ms = Number(res.poll_ms || pollMs);
        appState.status.default_restore_target = res.default_restore_target || targetMode;
        appState.status.custom_restore_folder = res.custom_restore_folder || '';
        appState.status.max_file_size_mb = Number(res.max_file_size_mb ?? maxFileSizeMb);
        appState.status.storage_soft_cap_mb = Number(res.storage_soft_cap_mb ?? storageSoftCapMb);
        await refreshAfterSettingsMutation();
      }

      appState.settingsDraft = null;
      settingsRenderedSig = null;
      renderAll();
      showToast('safe', 'Settings saved', 'Your dashboard and backup preferences have been updated.');
    } catch (err) {
      showToast('danger', 'Could not save settings', backendErrorMessage(err, 'Unable to reach the local CyberGuard API.'));
    } finally {
      appState.settingsSaving = false;
      updateSettingsSaveUi();
    }
  }

  function renderSettings({ force = false } = {}) {
    const root = $('#settings-content');
    if (!root) return;
    if (appState.activeTab !== 'settings') return;
    if (root.contains(document.activeElement)) return;

    const components = computeComponentCards();
    const healthyCount = components.filter((c) => c.status === 'Healthy').length;
    const firstSnap = appState.snapshots[0] || null;
    if (!appState.settingsDraft) {
      appState.settingsDraft = getSavedSettingsSnapshot();
    }
    const draft = appState.settingsDraft;
    const dirty = isSettingsDirty();

    const sig = JSON.stringify({
      paused: appState.paused,
      toastOnAlert: appState.prefs.toastOnAlert,
      pollMs: appState.prefs.pollMs,
      defaultRestoreTarget: appState.prefs.defaultRestoreTarget,
      draft,
      saving: appState.settingsSaving,
      demoMode: appState.demoMode,
      networkMode: appState.networkMode,
      networkIsolated: appState.networkIsolated,
      bootState: appState.bootState,
      watchedFolder: appState.status && appState.status.watched_folder,
      watchedFolders: (appState.status && appState.status.watched_folders) || [],
      interval: appState.status && appState.status.backup_interval_minutes,
      canaryArmed: appState.status && appState.status.canary_armed,
      snapFolder: firstSnap && firstSnap.source_folder,
      snapVault: firstSnap && firstSnap.backup_root,
      adapterCount: (appState.adapters || []).length,
      healthyCount,
      componentCount: components.length,
    });
    if (!force && sig === settingsRenderedSig && root.childElementCount > 0) return;
    settingsRenderedSig = sig;

    const s = appState.status || {};
    const watchedFolder = s.watched_folder || (appState.snapshots[0] && appState.snapshots[0].source_folder) || DEFAULT_FOLDER;
    const watchedFolders = (Array.isArray(s.watched_folders) && s.watched_folders.length)
      ? s.watched_folders
      : [watchedFolder];
    const folderDetails = new Map(
      (Array.isArray(s.watched_folder_details) ? s.watched_folder_details : [])
        .map((detail) => [detail.path, detail])
    );
    const watchedFoldersHtml = watchedFolders.map((folderPath) => {
      const detail = folderDetails.get(folderPath);
      const found = detail ? Boolean(detail.exists) : true;
      return `
        <div class="settings-path-item watched-folder-row">
          <span class="diag-kv-val path-text cg-mono" title="${esc(folderPath)}">${esc(folderPath)}</span>
          <span class="badge-pill ${found ? 'pill-safe-soft' : 'pill-warn'}">${found ? 'Active' : 'Folder not found'}</span>
          ${watchedFolders.length > 1 ? `<button type="button" class="btn btn-outline btn-sm" data-action="remove-watched-folder" data-path="${esc(folderPath)}">Remove</button>` : ''}
        </div>`;
    }).join('');
    const backupVault = (appState.status && appState.status.backup_vault_dir)
      || (appState.snapshots[0] && appState.snapshots[0].backup_root)
      || (appState.demoMode ? 'D:\\CyberGuardVault\\Backups' : 'backups');
    const backupLocked = Boolean((appState.status && appState.status.backup_locked)
      || (appState.backupsMeta && appState.backupsMeta.backup_locked));
    const interval = Number(draft.backupIntervalMinutes || s.backup_interval_minutes || 5);
    const intervalPresets = [1, 2, 5, 10, 15, 30, 60];
    const intervalOptions = intervalPresets.includes(interval)
      ? intervalPresets
      : [interval, ...intervalPresets].sort((a, b) => a - b);
    const canaryArmed = Boolean(s.canary_armed);
    const liveFirewall = appState.networkMode === 'live';
    const serviceHost = appState.demoMode ? 'Standalone Demo' : (window.location.host || '127.0.0.1:5000');

    root.innerHTML = `
      <div class="view-stack">
        <div class="settings-head">
          <div>
            <h1 class="h1-headline">Settings</h1>
            <p class="lead-copy">
              Configure dashboard monitoring preferences, automatic backup schedule, and inspect live CyberGuard engine settings.
            </p>
          </div>
          <div class="settings-head-actions">
            <div class="settings-sync-pill">
              <span class="settings-sync-dot ${dirty ? 'is-dirty' : ''}" id="settings-sync-dot" aria-hidden="true"></span>
              <span id="settings-sync-text">${dirty ? 'Unsaved changes' : (appState.demoMode ? 'Demo preferences saved' : 'Connected to local service • Saved')}</span>
            </div>
            <button type="button" class="btn btn-primary" id="btn-save-settings" data-action="save-settings" ${appState.settingsSaving || !dirty ? 'disabled' : ''}>
              ${appState.settingsSaving ? '<span class="btn-spinner" aria-hidden="true"></span>Saving...' : 'Save Changes'}
            </button>
          </div>
        </div>

        <div class="settings-grid">
          <div class="settings-col">
            <section class="cg-card settings-card" aria-label="Dashboard and recovery preferences">
              <div class="settings-card-head">
                <div class="settings-card-title-wrap">
                  <span class="settings-card-icon" aria-hidden="true">${ICONS.shield}</span>
                  <div>
                    <h2 class="settings-card-title">Dashboard &amp; Recovery Preferences</h2>
                    <p class="settings-card-sub">Click Save Changes above to apply and persist your updates</p>
                  </div>
                </div>
              </div>

              <div class="settings-row-box">
                <div class="settings-row-info">
                  <div class="settings-row-title-line">
                    <span class="settings-row-title">Live Telemetry Auto-Refresh</span>
                    <span class="badge-pill ${draft.paused ? 'pill-warn' : 'pill-safe-soft'}" id="setting-live-badge">${draft.paused ? 'Paused' : 'Active'}</span>
                  </div>
                  <p class="settings-row-desc">
                    Continuously polls the local CyberGuard service for new alerts, snapshot status, and engine heartbeats.
                  </p>
                </div>
                <label class="cg-switch" aria-label="Toggle live telemetry auto-refresh">
                  <input type="checkbox" id="setting-live-polling" ${draft.paused ? '' : 'checked'}>
                  <span class="cg-switch-track"></span>
                </label>
              </div>

              <div class="settings-row-box">
                <div class="settings-row-info">
                  <div class="settings-row-title-line">
                    <span class="settings-row-title">In-App Threat Toast Notifications</span>
                  </div>
                  <p class="settings-row-desc">
                    Displays an immediate alert notification inside CyberGuard SME whenever a new threat is detected.
                  </p>
                </div>
                <label class="cg-switch" aria-label="Toggle in-app threat toast notifications">
                  <input type="checkbox" id="setting-toast-alerts" ${draft.toastOnAlert ? 'checked' : ''}>
                  <span class="cg-switch-track"></span>
                </label>
              </div>

              <div class="settings-select-row">
                <label for="setting-poll-interval">Dashboard refresh cadence</label>
                <select class="cg-select cg-num" id="setting-poll-interval">
                  <option value="3000" ${Number(draft.pollMs) === 3000 ? 'selected' : ''}>Every 3 seconds (Default)</option>
                  <option value="5000" ${Number(draft.pollMs) === 5000 ? 'selected' : ''}>Every 5 seconds</option>
                  <option value="10000" ${Number(draft.pollMs) === 10000 ? 'selected' : ''}>Every 10 seconds</option>
                </select>
              </div>

              <div class="settings-select-row">
                <label for="setting-restore-target">Default restore destination</label>
                <select class="cg-select" id="setting-restore-target">
                  <option value="safe" ${draft.defaultRestoreTarget === 'safe' ? 'selected' : ''}>Separate safe folder (Recommended)</option>
                  <option value="original" ${draft.defaultRestoreTarget === 'original' ? 'selected' : ''}>Original watched folder</option>
                  <option value="custom" ${draft.defaultRestoreTarget === 'custom' ? 'selected' : ''}>Custom folder (inside workspace)</option>
                </select>
              </div>

              <div class="settings-custom-folder-box" id="setting-custom-folder-box" ${draft.defaultRestoreTarget === 'custom' ? '' : 'hidden'}>
                <label for="setting-custom-restore-folder">Custom restore folder path</label>
                <input type="text" class="cg-input cg-mono" id="setting-custom-restore-folder" value="${esc(draft.customRestoreFolder || '')}" placeholder="restored/custom_recovery">
                <span class="helper-caption">Must stay inside the allowed restore root (<span class="cg-mono">${esc((s && s.restore_root) || 'workspace')}</span>) for path-traversal protection.</span>
              </div>
            </section>

            <section class="cg-card settings-card" aria-label="Active protection policies">
              <div class="settings-card-head">
                <div class="settings-card-title-wrap">
                  <span class="settings-card-icon" aria-hidden="true">${ICONS.lockShield}</span>
                  <div>
                    <h2 class="settings-card-title">Active Protection Policies</h2>
                    <p class="settings-card-sub">Runtime defenses enforced by the background services</p>
                  </div>
                </div>
              </div>

              <div class="settings-row-box">
                <div class="settings-row-info">
                  <div class="settings-row-title-line">
                    <span class="settings-row-title">Canary Decoy Tripwires</span>
                    <span class="badge-pill ${canaryArmed ? 'pill-safe-soft' : 'pill-neutral'}">${canaryArmed ? 'Armed' : 'Standby'}</span>
                  </div>
                  <p class="settings-row-desc">
                    Places hidden decoy documents inside watched folders to catch ransomware encryption instantly. Controlled via <code>--enable-canary</code> on startup.
                  </p>
                </div>
              </div>

              <div class="settings-row-box">
                <div class="settings-row-info">
                  <div class="settings-row-title-line">
                    <span class="settings-row-title">Network Containment Mode</span>
                    <span class="badge-pill ${liveFirewall ? 'pill-danger' : 'pill-warn'}">${liveFirewall ? 'Live Adapter Control' : 'Simulated (Dry-Run)'}</span>
                  </div>
                  <p class="settings-row-desc">
                    ${liveFirewall
                      ? (appState.isAdmin
                        ? 'Emergency disconnect disables the selected Windows network adapter directly. Live enforcement is active.'
                        : 'Live enforcement is selected, but CyberGuard needs Administrator privileges to modify network adapters. Restart as administrator or switch to Simulated (Dry-Run).')
                      : 'Safety practice mode is active — isolation requests are logged without cutting real network connections.'}
                  </p>
                </div>
                <div class="settings-row-actions">
                  <button type="button" class="btn btn-outline btn-sm" data-action="set-network-mode" data-mode="${liveFirewall ? 'simulated' : 'live'}" ${appState.busyAction === 'network-mode' ? 'disabled' : ''}>${liveFirewall ? 'Switch to Dry-Run' : 'Enable Live Enforcement'}</button>
                  <button type="button" class="btn btn-outline btn-sm" data-action="go-tab" data-target="network">Open Network</button>
                </div>
              </div>
            </section>
          </div>

          <div class="settings-col">
            <section class="cg-card settings-card" aria-label="Monitored paths and backup schedule">
              <div class="settings-card-head">
                <div class="settings-card-title-wrap">
                  <span class="settings-card-icon" aria-hidden="true">${ICONS.folderSpecial}</span>
                  <div>
                    <h2 class="settings-card-title">Folders &amp; Backup Cadence</h2>
                    <p class="settings-card-sub">Monitored paths and automatic snapshot schedule</p>
                  </div>
                </div>
              </div>

              <div class="settings-path-list">
                <div class="settings-path-item">
                  <div class="watched-folders-head">
                    <span class="diag-kv-label">Watched Business Folders</span>
                    <button type="button" class="btn btn-outline btn-sm" data-action="add-watched-folder">+ Add Folder</button>
                  </div>
                  ${watchedFoldersHtml}
                </div>
                <div class="settings-path-item">
                  <span class="diag-kv-label">Backup Snapshot Vault</span>
                  <span class="diag-kv-val path-text cg-mono">${esc(backupVault)}</span>
                  <div class="settings-path-actions">
                    <button type="button" class="btn btn-outline btn-sm" data-action="change-vault-folder" ${backupLocked ? 'disabled' : ''} title="${esc(backupLocked ? 'Backups are locked while a canary incident is active; re-arm the canary tripwire before moving the vault.' : '')}">Change Folder...</button>
                  </div>
                </div>
                <div class="settings-select-row">
                  <label for="setting-backup-interval">Automatic snapshot interval</label>
                  <select class="cg-select cg-num" id="setting-backup-interval">
                    ${intervalOptions.map((mins) => `
                      <option value="${mins}" ${interval === mins ? 'selected' : ''}>Every ${mins} ${mins === 1 ? 'minute' : 'minutes'}</option>
                    `).join('')}
                  </select>
                </div>
                <div class="settings-select-row">
                  <label for="setting-max-file-size">Max File Size per File (MB)</label>
                  <input type="number" min="0" step="1" class="cg-input cg-num" id="setting-max-file-size" value="${esc(draft.maxFileSizeMb)}">
                </div>
                <div class="settings-select-row">
                  <label for="setting-storage-cap">Storage Warning Threshold (GB)</label>
                  <input type="number" min="0" step="0.5" class="cg-input cg-num" id="setting-storage-cap" value="${esc(draft.storageSoftCapGb)}">
                </div>
                <p class="helper-caption">
                  Files larger than the limit are skipped and listed in each snapshot's metadata. Storage warnings are non-destructive — snapshots are only removed after you review and approve them.
                </p>
              </div>
            </section>

            <section class="cg-card settings-card" aria-label="Desktop app and engine diagnostics">
              <div class="settings-card-head">
                <div class="settings-card-title-wrap">
                  <span class="settings-card-icon" aria-hidden="true">${ICONS.verified}</span>
                  <div>
                    <h2 class="settings-card-title">Desktop App &amp; Engine</h2>
                    <p class="settings-card-sub">Local runtime diagnostics</p>
                  </div>
                </div>
                <span class="badge-pill ${healthyCount === components.length ? 'pill-safe-soft' : 'pill-warn'} cg-num">${esc(healthyCount)} / ${esc(components.length)} Healthy</span>
              </div>

              <div class="diag-kv-grid">
                <div class="diag-kv-box">
                  <span class="diag-kv-label">Local Endpoint</span>
                  <span class="diag-kv-val cg-mono">${esc(serviceHost)}</span>
                  <span class="diag-kv-sub">Loopback only</span>
                </div>
                <div class="diag-kv-box">
                  <span class="diag-kv-label">Detected Adapters</span>
                  <span class="diag-kv-val cg-num">${esc((appState.adapters || []).length)} interface(s)</span>
                  <span class="diag-kv-sub">${networkIsolationState().isolated ? 'Isolated / Disconnected' : 'Connected'}</span>
                </div>
              </div>

              <div class="settings-btn-pair">
                <button type="button" class="btn btn-outline btn-sm" data-action="refresh-now">Refresh Telemetry</button>
                <button type="button" class="btn btn-outline btn-sm" data-action="go-tab" data-target="activity">View Activity Log</button>
              </div>
            </section>
          </div>
        </div>
      </div>
    `;
    enhanceCustomSelects(root);
  }

  function applyPanelVisibility() {
    const booting = appState.bootState !== 'ready';
    $$('.view-panel').forEach((panel) => {
      panel.hidden = booting || panel.id !== `panel-${appState.activeTab}`;
    });
  }

  function renderBootState() {
    const boot = $('#boot-state');
    if (!boot) return;
    const booting = appState.bootState !== 'ready';
    const isError = appState.bootState === 'error';

    boot.hidden = !booting;
    boot.classList.toggle('is-error', isError);

    const title = $('#boot-title');
    const copy = $('#boot-copy');
    const actions = $('#boot-actions');
    if (title && copy && actions) {
      if (isError) {
        title.textContent = 'Cannot reach the CyberGuard protection service';
        copy.textContent = 'The local service is not responding. Make sure CyberGuard is running on this computer, then retry the connection.';
        actions.hidden = false;
      } else {
        title.textContent = 'Connecting to CyberGuard protection service…';
        copy.textContent = 'Checking the local service on this computer.';
        actions.hidden = true;
      }
    }

    applyPanelVisibility();
  }

  function renderAll() {
    renderHeaderAndChrome();
    renderBootState();
    renderOverview();
    renderAlerts();
    renderBackups();
    renderNetwork();
    renderActivity();
    renderSettings();
  }

  /* ------------------------------------------------------------------------
     Tab Navigation
     ------------------------------------------------------------------------ */
  function renderCanaryCard() {
    const card = $('#canary-card');
    if (!card) return;
    const c = appState.canary || {};
    const state = ['armed', 'tripped', 'disabled'].includes(c.state) ? c.state : 'disabled';
    const pill = $('#canary-pill');
    if (pill) {
      pill.textContent = state.charAt(0).toUpperCase() + state.slice(1);
      pill.dataset.state = state;
    }
    const count = $('#canary-count');
    if (count) count.textContent = String(Number(c.decoy_count) || 0);
    const lock = $('#canary-lock');
    if (lock) lock.hidden = !c.backup_locked;
    const toggle = $('#canary-auto-isolate');
    if (toggle) toggle.checked = Boolean(c.auto_isolate_on_canary);
    const list = $('#canary-decoy-list');
    if (list) {
      list.innerHTML = (c.decoys || []).map((p) => `<li>${esc(p)}</li>`).join('');
    }
  }

  async function handleCanaryRearm() {
    const btn = $('#canary-rearm');
    const fb = $('#canary-feedback');
    if (btn) { btn.disabled = true; btn.textContent = 'Re-arming…'; }
    if (fb) fb.textContent = '';
    try {
      const data = await fetchJson('/api/canary/rearm', { method: 'POST' });
      appState.canary = data;
      renderCanaryCard();
      if (fb) {
        fb.textContent = 'Decoys re-armed; backups unlocked.';
      } else {
        showToast('safe', 'Decoys re-armed', 'Backups are unlocked and the tripwire is watching again.');
      }
      // Refresh every dependent surface (banners, Overview card, nav counter)
      // from the same backend state so the lock clears without a reload.
      if (!appState.demoMode) {
        await pollLiveBackend({ force: true });
      } else {
        renderAll();
      }
    } catch (e) {
      if (fb) fb.textContent = 'Re-arm failed. Try again.';
      else showToast('danger', 'Re-arm failed', 'Could not reach the CyberGuard API. Try again.');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Re-arm Decoys'; }
    }
  }

  function promptCanaryRearmFromBanner() {
    openConfirmationModal({
      variant: 'safe',
      title: 'Re-arm decoy tripwires?',
      bodyHtml: '<p>Only re-arm after you have reviewed the incident and confirmed your clean recovery points. Re-arming unlocks backup deletion and starts watching the decoy files again.</p>',
      confirmLabel: 'Re-arm Decoys & Unlock',
      onConfirm: () => handleCanaryRearm(),
    });
  }

  async function setNetworkMode(mode) {
    const target = mode === 'simulated' ? 'simulated' : 'live';
    if (target === appState.networkMode) return;
    if (appState.demoMode) {
      appState.networkMode = target;
      renderAll();
      showToast(
        'safe',
        target === 'live' ? 'Live enforcement selected' : 'Simulated (Dry-Run) selected',
        target === 'live'
          ? 'Demo mode: no real adapters will be changed.'
          : 'Demo mode: isolation requests are logged only.'
      );
      return;
    }
    appState.busyAction = 'network-mode';
    renderNetwork();
    try {
      const res = await fetchJson('/api/network/mode', {
        method: 'PATCH',
        body: { network_isolation_mode: target },
      });
      appState.networkMode = res.network_isolation_mode === 'simulated' ? 'simulated' : 'live';
      appState.autoIsolateNetwork = Boolean(res.auto_isolate_network);
      appState.isAdmin = Boolean(res.is_admin);
      if (Array.isArray(res.adapters) && res.adapters.length) appState.adapters = res.adapters;
      appState.disabledAdapters = Array.isArray(res.disabled_adapters) ? res.disabled_adapters : [];
      appState.adminDisabledAdapters = Array.isArray(res.admin_disabled_adapters)
        ? res.admin_disabled_adapters : [];
      appState.affectedAdapters = Array.isArray(res.affected_adapters)
        ? res.affected_adapters : [];
      appState.networkIsolated = typeof res.isolated === 'boolean'
        ? res.isolated
        : (appState.disabledAdapters.length > 0
          || appState.adminDisabledAdapters.length > 0);
      showToast(
        'safe',
        target === 'live' ? 'Live enforcement enabled' : 'Simulated (Dry-Run) enabled',
        target === 'live'
          ? (appState.isAdmin
            ? 'Isolation commands will now disable real Dedicated adapters.'
            : 'Administrator privileges required to modify network adapters. Restart CyberGuard as administrator.')
          : 'Isolation commands are logged without changing Windows adapters.'
      );
      await pollLiveBackend({ force: true });
    } catch (err) {
      showToast('danger', 'Could not change enforcement mode', err && err.message ? err.message : 'Unable to reach local CyberGuard API.');
    } finally {
      appState.busyAction = null;
      renderAll();
    }
  }

  const CANARY_SAVE_STATUS_TIMEOUT_MS = 2000;
  let canarySaveStatusTimer = null;

  function setCanarySaveStatus(text, kind = '') {
    const el = $('#canary-save-status');
    if (!el) return;
    if (canarySaveStatusTimer) { clearTimeout(canarySaveStatusTimer); canarySaveStatusTimer = null; }
    el.textContent = text || '';
    el.dataset.kind = kind || '';
    if (el.textContent) {
      canarySaveStatusTimer = setTimeout(() => {
        el.textContent = '';
        el.dataset.kind = '';
        canarySaveStatusTimer = null;
      }, CANARY_SAVE_STATUS_TIMEOUT_MS);
    }
  }

  async function saveCanaryAutoIsolate(checked, input) {
    if (input) input.disabled = true;
    // Optimistic local state so a background poll cannot snap the box back
    // before the POST completes.
    appState.canary = { ...(appState.canary || {}), auto_isolate_on_canary: checked };
    try {
      const data = await fetchJson('/api/canary/settings', {
        method: 'POST',
        body: { auto_isolate_on_canary: checked },
      });
      appState.canary = data;
      renderCanaryCard();
      setCanarySaveStatus('Saved');
    } catch (e) {
      appState.canary = { ...(appState.canary || {}), auto_isolate_on_canary: !checked };
      renderCanaryCard();
      setCanarySaveStatus('Save failed', 'error');
    } finally {
      if (input) input.disabled = false;
    }
  }

  function handleCanaryToggle(ev) {
    const input = ev.target;
    const checked = Boolean(input && input.checked);
    if (!checked) {
      // Toggling OFF saves immediately, no confirmation needed.
      void saveCanaryAutoIsolate(false, input);
      return;
    }
    // Turning auto-isolation ON requires an explicit confirmation first.
    // Keep the checkbox off until the user confirms so a cancel cannot leave
    // a half-saved preference behind.
    if (input) input.checked = false;
    openConfirmationModal({
      variant: 'danger',
      title: 'Enable automatic network isolation?',
      bodyHtml: '<p>If a canary decoy file is tampered with, CyberGuard will automatically disconnect this computer from the network to stop a suspected ransomware spread.</p><p>Local files and existing backups stay intact.</p>',
      confirmLabel: 'Yes, enable auto-isolate',
      onConfirm: () => { if (input) input.checked = true; void saveCanaryAutoIsolate(true, input); },
    });
  }

  $('#canary-rearm')?.addEventListener('click', handleCanaryRearm);
  $('#canary-auto-isolate')?.addEventListener('change', handleCanaryToggle);

  function setActiveTab(tabName, { focusTab = false } = {}) {
    const normalized = TAB_ALIASES[tabName] || tabName;
    const target = TABS.includes(normalized) ? normalized : 'overview';
    appState.activeTab = target;

    $$('.nav-tab').forEach((tabEl) => {
      const selected = tabEl.dataset.tab === target;
      tabEl.setAttribute('aria-selected', selected ? 'true' : 'false');
      tabEl.setAttribute('tabindex', selected ? '0' : '-1');
      if (selected && focusTab) tabEl.focus();
    });

    applyPanelVisibility();

    if (appState.bootState === 'ready' && target === 'settings') {
      renderSettings({ force: true });
    }

    if (window.location.hash !== `#${target}`) {
      try {
        history.replaceState(null, '', `#${target}`);
      } catch {
        window.location.hash = target;
      }
    }

    announceScreenReader(`${target.charAt(0).toUpperCase() + target.slice(1)} view selected`);
  }

  // Deep-link entry point used by toast buttons / native focus hand-offs:
  // the launcher calls back into the loaded webview with
  // `window.cyberguardFocusTab('<tab>')`.
  window.cyberguardFocusTab = function (tabName) {
    const normalized = TAB_ALIASES && TAB_ALIASES[tabName] ? TAB_ALIASES[tabName] : tabName;
    const target = TABS.includes(normalized) ? normalized : 'overview';
    setActiveTab(target, { focusTab: true });
    return Promise.resolve();
  };

  /* ------------------------------------------------------------------------
     Accessible Modal Dialog with Focus Trap & Restoration
     ------------------------------------------------------------------------ */
  function getFocusableElements(container) {
    return $$(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      container
    );
  }

  function openConfirmationModal({ variant = 'safe', title, bodyHtml, extraHtml = '', confirmLabel, onConfirm }) {
    closeConfirmationModal({ restoreFocus: false });
    lastFocusedElement = document.activeElement;

    const backdrop = $('#modal-backdrop');
    const dialog = $('#modal-dialog');
    const badge = $('#modal-badge');
    const titleEl = $('#modal-title');
    const descEl = $('#modal-desc');
    const extraEl = $('#modal-extra');
    const cancelBtn = $('#modal-cancel');
    const confirmBtn = $('#modal-confirm');

    badge.className = `modal-badge ${variant === 'danger' ? 'is-danger' : 'is-safe'}`;
    badge.innerHTML = variant === 'danger' ? ICONS.alertTriangle : ICONS.restoreClock;
    titleEl.textContent = title;
    descEl.innerHTML = bodyHtml;
    extraEl.innerHTML = extraHtml;
    enhanceCustomSelects(extraEl);

    confirmBtn.textContent = confirmLabel;
    confirmBtn.className = `btn ${variant === 'danger' ? 'btn-danger' : 'btn-primary'}`;
    confirmBtn.disabled = false;

    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeConfirmationModal();
        return;
      }
      if (e.key === 'Tab') {
        const focusables = getFocusableElements(dialog);
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    const handleBackdropClick = (e) => {
      if (e.target === backdrop) closeConfirmationModal();
    };

    const handleCancel = () => closeConfirmationModal();

    const handleConfirm = () => {
      confirmBtn.disabled = true;
      let keepOpen = false;
      try {
        if (onConfirm) {
          keepOpen = onConfirm() === false;
        }
      } finally {
        if (keepOpen) {
          confirmBtn.disabled = false;
          return;
        }
        closeConfirmationModal();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    backdrop.addEventListener('click', handleBackdropClick);
    cancelBtn.addEventListener('click', handleCancel);
    confirmBtn.addEventListener('click', handleConfirm);

    modalContext = {
      handleKeyDown,
      handleBackdropClick,
      handleCancel,
      handleConfirm,
    };

    document.body.classList.add('modal-open');
    document.documentElement.classList.add('modal-open');
    backdrop.hidden = false;
    cancelBtn.focus();
  }

  function closeConfirmationModal({ restoreFocus = true } = {}) {
    if (!modalContext) return;
    const backdrop = $('#modal-backdrop');
    const cancelBtn = $('#modal-cancel');
    const confirmBtn = $('#modal-confirm');

    document.removeEventListener('keydown', modalContext.handleKeyDown);
    backdrop.removeEventListener('click', modalContext.handleBackdropClick);
    cancelBtn.removeEventListener('click', modalContext.handleCancel);
    confirmBtn.removeEventListener('click', modalContext.handleConfirm);

    backdrop.hidden = true;
    document.body.classList.remove('modal-open');
    document.documentElement.classList.remove('modal-open');
    modalContext = null;

    if (restoreFocus && lastFocusedElement && lastFocusedElement.isConnected) {
      lastFocusedElement.focus();
    }
    lastFocusedElement = null;
  }

  /* ------------------------------------------------------------------------
     Modal Triggers
     ------------------------------------------------------------------------ */
  function promptDisconnectModal() {
    if (networkIsolationState().isolated) {
      showToast(
        'warn',
        'Network is already isolated',
        'Disconnect is disabled while adapters are disabled. Use Reconnect to restore network access.'
      );
      return;
    }
    const realMode = appState.networkMode === 'live';
    if (realMode && !appState.isAdmin) {
      showToast('danger', 'Administrator privileges required to modify network adapters', 'Restart CyberGuard as administrator, or switch Network Isolation to Simulated (Dry-Run).');
      return;
    }
    const adapterSelect = $('#network-adapter-select');
    const selectedIface = (adapterSelect && adapterSelect.value)
      || (appState.adapters[0] && appState.adapters[0].name)
      || '';

    const modeNote = realMode
      ? '<p>Live containment is enabled: this will immediately disable the selected Dedicated network adapter and block shared-folder and internet traffic.</p>'
      : '<p>Simulated (Dry-Run) mode is active: this logs an emergency isolation request safely without cutting your Windows network adapter.</p>';

    openConfirmationModal({
      variant: 'danger',
      title: 'Disconnect this computer?',
      bodyHtml: `<p>Disconnecting stops any suspected ransomware from spreading to shared drives or other shop computers. Your local files and CyberGuard backups stay completely intact.</p>${modeNote}`,
      confirmLabel: 'Yes, disconnect now',
      onConfirm: () => executeAction('disconnect_computer', { reason: 'dashboard', ...(selectedIface ? { interface: selectedIface } : {}) }, 'disconnect'),
    });
  }

  function promptReconnectModal() {
    const realMode = appState.networkMode === 'live';
    if (realMode && !appState.isAdmin) {
      showToast('danger', 'Administrator privileges required to modify network adapters', 'Restart CyberGuard as administrator, or switch Network Isolation to Simulated (Dry-Run).');
      return;
    }
    const isolation = networkIsolationState();
    const adapterSelect = $('#network-adapter-select');
    // When isolated, reconnect every affected adapter: omit the interface for
    // multi-adapter isolation so the worker enables the whole persisted set
    // instead of only whichever adapter happens to be first in the dropdown.
    const selectedIface = isolation.isolated
      ? (isolation.affected.length === 1 ? isolation.affected[0] : '')
      : ((adapterSelect && adapterSelect.value)
        || (appState.adapters[0] && appState.adapters[0].name)
        || '');

    openConfirmationModal({
      variant: 'safe',
      title: 'Reconnect this computer to the network?',
      bodyHtml: '<p>Make sure you have reviewed any active alerts or restored a clean backup before restoring network access.</p>',
      confirmLabel: 'Yes, reconnect now',
      onConfirm: () => executeAction('reconnect_computer', { reason: 'dashboard', ...(selectedIface ? { interface: selectedIface } : {}) }, 'reconnect'),
    });
  }

  function setRestoreTargetMode(value) {
    const next = ['safe', 'original', 'custom'].includes(value) ? value : 'safe';
    const pathInput = $('#restore-target-path');
    const map = restoreModalPaths || {};
    if (pathInput) {
      if (next === 'safe') pathInput.value = map.safe || '';
      else if (next === 'original') pathInput.value = map.original || '';
      else pathInput.value = map.custom || '';
    }
    const errEl = $('#restore-target-error');
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
  }

  function promptRestoreModal(snapshotName) {
    const snap = appState.snapshots.find((s) => s.name === snapshotName);
    if (!snap) return;

    const labelTime = formatClock(snap.created_at);
    const isSuspect = Boolean(snap.suspect);
    const defaultFolder = snap.source_folder || DEFAULT_FOLDER;
    const copied = Number(snap.files_copied) || 0;

    const bodyHtml = isSuspect
      ? `<p><strong>Extra caution advised:</strong> The snapshot <span class="cg-mono">${esc(snap.name)}</span> from <strong>${esc(labelTime)}</strong> was taken while an alert was active and may contain scrambled files.</p>
         <p>We strongly recommend choosing the <strong>Recommended clean copy</strong> instead, unless you are certain this copy is safe.</p>`
      : copied > 0
        ? `<p>The complete folder state from <strong>${esc(labelTime)}</strong> (<span class="cg-mono">${esc(snap.name)}</span>, ${esc(copied.toLocaleString())} changed ${copied === 1 ? 'file' : 'files'}) will be restored cleanly without touching your other backups.</p>`
        : `<p>The complete folder state as of <strong>${esc(labelTime)}</strong> (<span class="cg-mono">${esc(snap.name)}</span>) will be restored cleanly without touching your other backups.</p>`;

    const targetPref = appState.prefs.defaultRestoreTarget;
    const customFolder = (appState.prefs.customRestoreFolder || '').trim();
    const hasCustom = Boolean(customFolder);

    // Dynamic per-user safe restore default: <Desktop>\CyberGuard_Restored_Backup_<snapshot>
    const safeRoot = (appState.status && appState.status.default_restore_root) || '';
    const safeFolder = safeRoot
      ? `${safeRoot.replace(/\\/g, '/')}/CyberGuard_Restored_Backup_${snap.name}`
      : `restored/${snap.name}`;
    const mode = targetPref === 'original'
      ? 'original'
      : (targetPref === 'custom' && hasCustom ? 'custom' : 'safe');
    const initialPath = mode === 'safe'
      ? safeFolder
      : mode === 'original'
        ? defaultFolder
        : customFolder;

    restoreModalPaths = { safe: safeFolder, original: defaultFolder, custom: customFolder };
    const clearRestoreTargetError = () => {
      const errEl = $('#restore-target-error');
      if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    };

    const extraHtml = `
      <div class="cg-field">
        <label for="restore-target-path">Where should CyberGuard restore these files?</label>
        <div class="restore-target-row">
          <input type="text" class="cg-input cg-mono" id="restore-target-path" value="${esc(initialPath)}" placeholder="${esc('C:\\Users\\You\\CyberGuard_Restored_Backup_backup_xxx')}">
          <button type="button" class="btn btn-outline btn-sm" data-action="browse-restore-folder">Browse...</button>
        </div>
        <div class="restore-target-modes" role="radiogroup" aria-label="Restore destination mode">
          <label><input type="radio" name="restore-mode" value="safe" ${mode === 'safe' ? 'checked' : ''}> Separate safe folder (recommended)</label>
          <label><input type="radio" name="restore-mode" value="original" ${mode === 'original' ? 'checked' : ''}> Original folder</label>
          <label><input type="radio" name="restore-mode" value="custom" ${mode === 'custom' ? 'checked' : ''}> Custom folder</label>
        </div>
        <p class="helper-caption" id="restore-target-error" hidden></p>
      </div>
    `;

    restoreModalSnapshot = snapshotName;
    clearRestoreTargetError();

    openConfirmationModal({
      variant: isSuspect ? 'danger' : 'safe',
      title: isSuspect
        ? `Restore flagged backup from ${labelTime}?`
        : `Restore clean backup from ${labelTime}?`,
      bodyHtml,
      extraHtml,
      confirmLabel: isSuspect ? 'Restore flagged copy' : 'Restore files now',
      onConfirm: () => {
        const modeEl = document.querySelector('#modal-extra input[name="restore-mode"]:checked');
        const modeValue = modeEl ? modeEl.value : 'safe';
        const pathInput = $('#restore-target-path');
        const targetFolder = ((pathInput && pathInput.value) || safeFolder).trim();
        if ((modeValue === 'safe' || modeValue === 'custom') && !targetFolder) {
          const errEl = $('#restore-target-error');
          if (errEl) {
            errEl.textContent = 'Choose a restore destination before continuing.';
            errEl.hidden = false;
          }
          if (pathInput) pathInput.focus();
          return false;
        }
        executeAction(
          'restore_snapshot',
          { snapshot_name: snap.name, target_folder: targetFolder, mode: modeValue },
          `restore:${snap.name}`
        );
        return undefined;
      },
    });
  }

  async function requestBackupNow() {
    if (appState.busyAction) {
      showToast('warn', 'Action in progress', 'Please wait for the current operation to finish.');
      return;
    }
    if (threatSnapshot().backupsLocked) {
      showToast(
        'danger',
        'Backups are locked',
        'A canary incident is active. Review the incident in Alerts and re-arm the decoys to unlock backups.'
      );
      return;
    }

    const beforeName = (appState.snapshots[0] && appState.snapshots[0].name) || '';
    appState.busyAction = 'backup-now';
    renderBackups();
    try {
      await fetchJson('/api/backup/now', { method: 'POST' });
      showToast('safe', 'Backup requested', 'CyberGuard is saving a new recovery point now.');

      // The agent notices the nonce on its next poll; poll a few times so the
      // button reports completion and the recovery-point list refreshes.
      for (let attempt = 0; attempt < 20; attempt += 1) {
        await sleep(1000);
        await pollLiveBackend({ force: true });
        const afterName = (appState.snapshots[0] && appState.snapshots[0].name) || '';
        if (afterName && afterName !== beforeName) {
          showToast('safe', 'Backup complete', 'A new recovery point was saved.');
          return;
        }
      }
      showToast(
        'warn',
        'Backup still running',
        'The backup agent is still working. Use Refresh list in a moment to see the new recovery point.'
      );
    } catch (err) {
      const message = backendErrorMessage(err, 'Could not request a backup.');
      const locked = /HTTP\s+423/i.test(String((err && err.message) || ''));
      showToast(
        'danger',
        locked ? 'Backups are locked' : 'Backup request failed',
        message
      );
      if (locked) {
        try {
          const canaryData = await fetchJson('/api/canary/status', {});
          appState.canary = canaryData;
        } catch (e) { /* banner will refresh on the next poll */ }
      }
    } finally {
      appState.busyAction = null;
      renderBackups();
    }
  }

  function promptDeleteSnapshotModal(snapshotName) {
    const snap = appState.snapshots.find((s) => s.name === snapshotName);
    if (!snap) return;
    openConfirmationModal({
      variant: 'danger',
      title: `Delete backup from ${formatClock(snap.created_at)}?`,
      bodyHtml: `<p>The snapshot <span class="cg-mono">${esc(snap.name)}</span> will be permanently removed to free space. This cannot be undone.</p>`,
      confirmLabel: 'Delete backup',
      onConfirm: () => {
        deleteSnapshotViaApi(snap.name);
      },
    });
  }

  async function deleteSnapshotViaApi(snapshotName) {
    appState.busyAction = `delete:${snapshotName}`;
    renderBackups();
    try {
      await fetchJson(`/api/backups/${encodeURIComponent(snapshotName)}`, { method: 'DELETE' });
      showToast('safe', 'Backup deleted', `Snapshot ${snapshotName} was removed.`);
      await pollLiveBackend({ force: true });
    } catch (err) {
      showToast('danger', 'Could not delete backup', err && err.message ? err.message : 'Unable to reach local CyberGuard API.');
    } finally {
      appState.busyAction = null;
      renderBackups();
    }
  }

  async function toggleSnapshotPin(snapshotName) {
    const snap = appState.snapshots.find((s) => s.name === snapshotName);
    if (!snap) return;
    appState.busyAction = `pin:${snapshotName}`;
    renderBackups();
    try {
      const res = await fetchJson(`/api/backups/${encodeURIComponent(snapshotName)}/pin`, { method: 'POST' });
      showToast(
        'safe',
        res && res.pinned ? 'Snapshot pinned' : 'Snapshot unpinned',
        res && res.pinned
          ? 'Pinned snapshots are protected from cleanup and deletion.'
          : 'This snapshot can now be removed during a cleanup.'
      );
      await pollLiveBackend({ force: true });
    } catch (err) {
      showToast('danger', 'Could not update snapshot', err && err.message ? err.message : 'Unable to reach local CyberGuard API.');
    } finally {
      appState.busyAction = null;
      renderBackups();
    }
  }

  async function cleanupSnapshots(snapshotIds) {
    appState.busyAction = 'cleanup';
    renderBackups();
    try {
      const res = await fetchJson('/api/backups/cleanup', {
        method: 'POST',
        body: { snapshot_ids: snapshotIds },
      });
      const count = (res && res.deleted ? res.deleted.length : 0);
      showToast(
        'safe',
        'Old snapshots removed',
        `${count} ${count === 1 ? 'snapshot was' : 'snapshots were'} deleted. Your remaining recovery points are intact.`
      );
      await pollLiveBackend({ force: true });
    } catch (err) {
      showToast('danger', 'Could not clean up snapshots', err && err.message ? err.message : 'Unable to reach local CyberGuard API.');
    } finally {
      appState.busyAction = null;
      renderBackups();
    }
  }

  function promptCleanupModal() {
    const meta = appState.backupsMeta || {};
    const locked = Boolean((appState.canary && appState.canary.backup_locked) || meta.backup_locked);
    if (locked) {
      showToast('warn', 'Backups are locked', 'Re-arm the canary tripwire before cleaning up snapshots.');
      return;
    }
    const unpinned = (appState.snapshots || []).filter((snap) => !snap.pinned);
    if (unpinned.length <= 1) {
      showToast('warn', 'Nothing to clean up', 'At least one recovery point must always remain.');
      return;
    }
    const oldestFirst = unpinned.slice().sort(
      (a, b) => String(a.created_at || '').localeCompare(String(b.created_at || ''))
    );
    // Always keep the newest unpinned snapshot so a recovery point remains.
    const candidates = oldestFirst.slice(0, -1);
    const rowsHtml = candidates.map((snap) => {
      const size = Number(snap.logical_bytes ?? snap.total_bytes) || 0;
      return `
        <label class="cleanup-row">
          <input type="checkbox" name="cleanup-snapshot" value="${esc(snap.name)}">
          <span class="cleanup-row-main">
            <span class="cleanup-row-title cg-num">${esc(formatClock(snap.created_at))} • ${esc(formatBytes(size))}</span>
            <span class="helper-caption cg-mono">${esc(snap.name)}</span>
          </span>
        </label>`;
    }).join('');
    openConfirmationModal({
      variant: 'danger',
      title: 'Review and remove old snapshots',
      bodyHtml: '<p>Select only the snapshots you want to permanently remove. Nothing is deleted until you approve. The newest and pinned snapshots are protected, and at least one recovery point is always kept.</p>',
      extraHtml: `<div class="cleanup-list">${rowsHtml}</div>`,
      confirmLabel: 'Delete selected snapshots',
      onConfirm: () => {
        const selected = $$('input[name="cleanup-snapshot"]:checked', $('#modal-extra'))
          .map((el) => el.value);
        if (!selected.length) {
          showToast('warn', 'No snapshots selected', 'Choose at least one snapshot to remove.');
          return;
        }
        cleanupSnapshots(selected);
      },
    });
  }

  function promptDismissAlertModal(alertId) {
    openConfirmationModal({
      variant: 'safe',
      title: 'Mark this alert as a false alarm?',
      bodyHtml: '<p>Clearing this alert tells CyberGuard that the file changes were expected. None of your files or backups will be modified.</p>',
      confirmLabel: 'Yes, mark false alarm',
      onConfirm: () => executeAction('dismiss_alert', { alert_id: alertId }, `dismiss:${alertId}`),
    });
  }

  /* ------------------------------------------------------------------------
     Toasts, Announcer & Polling Controls
     ------------------------------------------------------------------------ */
  function showToast(kind, title, message, durationMs = 4500, focusTab = null) {
    const region = $('#toast-region');
    if (!region) return;

    // Toast deep-links: threat alerts hand off to the Alerts tab, network
    // containment toasts hand off to the Network tab (both via the
    // cyberguardsme://open?tab=... protocol / focus bridge).
    if (focusTab) {
      try {
        if (window.cyberguardFocusTab) window.cyberguardFocusTab(focusTab);
      } catch (e) { /* deep-link is best-effort */ }
    }

    const el = document.createElement('div');
    el.className = `toast-item is-${kind === 'danger' ? 'danger' : kind === 'warn' ? 'warn' : 'safe'}`;
    el.setAttribute('role', kind === 'danger' ? 'alert' : 'status');
    el.setAttribute('aria-live', kind === 'danger' ? 'assertive' : 'polite');

    const body = document.createElement('div');
    body.className = 'toast-body';
    const h = document.createElement('div');
    h.className = 'toast-title';
    h.textContent = title;
    const p = document.createElement('div');
    p.className = 'toast-msg';
    p.textContent = message;
    body.append(h, p);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', () => el.remove());

    el.append(body, closeBtn);
    region.append(el);
    while (region.children.length > 4) region.firstChild.remove();
    setTimeout(() => {
      if (el.parentNode) el.remove();
    }, durationMs);
  }

  function announceScreenReader(text) {
    const el = $('#sr-announce');
    if (el) el.textContent = text;
  }

  function setRefreshSpinning(active) {
    const btn = $('#btn-manual-refresh');
    if (btn) btn.classList.toggle('is-spinning', Boolean(active));
  }

  function togglePaused(forceValue) {
    appState.paused = typeof forceValue === 'boolean' ? forceValue : !appState.paused;
    if (appState.demoMode) {
      appState.demoScenario = appState.paused
        ? 'paused'
        : (appState.alerts.some((a) => a.status === 'active') ? 'threat' : 'protected');
    }
    renderAll();
    announceScreenReader(appState.paused ? 'Live updates paused' : 'Live updates resumed');
    if (!appState.paused && !appState.demoMode) {
      pollLiveBackend();
    }
  }

  async function resumeProtection() {
    try {
      if (appState.demoMode) {
        appState.protectionPaused = false;
        appState.protectionPausedUntil = null;
      } else {
        const res = await fetchJson('/api/protection/resume', { method: 'POST', body: {} });
        appState.protectionPaused = Boolean(res.paused);
        appState.protectionPausedUntil = res.paused_until || null;
        appState.protectionPauseReason = res.reason || '';
      }
      showToast('safe', 'Protection resumed', 'Real-time monitoring and scheduled backups are active again.');
    } catch (err) {
      showToast('danger', 'Resume failed', err.message || 'Could not resume protection.');
    } finally {
      await pollLiveBackend({ force: true });
      renderAll();
    }
  }

  function openPauseProtectionModal() {
    const bodyHtml = `
      <p>Pausing protection temporarily stops real-time file monitoring and scheduled backups. Manual scans, restores, and controls remain available.</p>
      <div class="pause-duration-options" role="radiogroup" aria-label="Pause duration">
        <label><input type="radio" name="pause-duration" value="15" checked> 15 minutes</label>
        <label><input type="radio" name="pause-duration" value="60"> 1 hour</label>
        <label><input type="radio" name="pause-duration" value="null"> Until resumed</label>
      </div>
    `;
    openConfirmationModal({
      variant: 'warn',
      title: 'Pause protection (Standby)?',
      bodyHtml,
      confirmLabel: 'Pause protection',
      onConfirm: async () => {
        const sel = document.querySelector('input[name="pause-duration"]:checked');
        const raw = sel ? sel.value : '15';
        const minutes = raw === 'null' ? null : Number(raw);
        try {
          if (appState.demoMode) {
            appState.protectionPaused = true;
            appState.protectionPausedUntil = minutes ? new Date(Date.now() + minutes * 60000).toISOString() : null;
          } else {
            const res = await fetchJson('/api/protection/pause', { method: 'POST', body: { minutes } });
            appState.protectionPaused = Boolean(res.paused);
            appState.protectionPausedUntil = res.paused_until || null;
            appState.protectionPauseReason = res.reason || '';
          }
          showToast('warn', 'Protection paused', 'Real-time monitoring and scheduled backups are paused.');
        } catch (err) {
          showToast('danger', 'Pause failed', err.message || 'Could not pause protection.');
        } finally {
          await pollLiveBackend({ force: true });
          renderAll();
        }
      },
    });
  }

  function runSecurityCheck() {
    if (appState.busyAction) return;
    if (appState.demoMode) {
      appState.busyAction = 'security-check';
      renderOverview();
      setTimeout(() => {
        appState.busyAction = null;
        appState.lastVerifiedAt = new Date().toISOString();
        renderOverview();
        showToast('safe', 'Integrity Confirmed', 'Protected business folders scanned. 0 issues detected.');
      }, 900);
      return;
    }
    appState.busyAction = 'security-check';
    renderOverview();
    pollLiveBackend({ initialBoot: false, manualCheck: true }).finally(() => {
      appState.busyAction = null;
      renderOverview();
    });
  }

  function goToRecommendedBackup() {
    const recIdx = appState.snapshots.findIndex((s) => !s.suspect);
    const recommended = recIdx >= 0 ? appState.snapshots[recIdx] : null;
    if (recIdx >= 0) {
      appState.backupsPage = Math.floor(recIdx / BACKUPS_PER_PAGE) + 1;
    }
    appState.highlightedSnapshot = recommended ? recommended.name : null;
    setActiveTab('backups');
    renderBackups();
    if (recommended) {
      const row = $(`[data-snapshot-row="${CSS.escape(recommended.name)}"]`);
      if (row) row.scrollIntoView({ behavior: 'smooth', block: 'center' });
      setTimeout(() => {
        appState.highlightedSnapshot = null;
        renderBackups();
      }, 2600);
    }
  }

  function closeAllCustomDropdowns(exceptWrap = null) {
    $$('.cg-dropdown.is-open').forEach((wrap) => {
      if (wrap === exceptWrap) return;
      wrap.classList.remove('is-open');
      const trig = wrap.querySelector('.cg-dropdown-trigger');
      const menu = wrap._menu || wrap.querySelector('.cg-dropdown-menu');
      if (trig) trig.setAttribute('aria-expanded', 'false');
      if (menu) {
        menu.hidden = true;
        menu.style.top = '';
        menu.style.bottom = '';
        menu.style.left = '';
        menu.style.width = '';
        if (menu.parentNode === document.body) {
          wrap.appendChild(menu);
        }
      }
    });
    // Clean up any orphaned portaled menus after re-renders
    document.querySelectorAll('body > .cg-dropdown-menu').forEach((menu) => {
      const owner = menu._ownerWrap;
      if (!owner || !document.body.contains(owner) || owner !== exceptWrap) {
        if (owner && document.body.contains(owner)) {
          menu.hidden = true;
          owner.appendChild(menu);
        } else {
          menu.remove();
        }
      }
    });
  }

  function positionCustomDropdownMenu(trigger, menu) {
    const rect = trigger.getBoundingClientRect();
    menu.style.left = `${Math.round(rect.left)}px`;
    menu.style.width = `${Math.round(rect.width)}px`;
    menu.style.top = `${Math.round(rect.bottom + 6)}px`;
    menu.style.bottom = 'auto';
    const menuRect = menu.getBoundingClientRect();
    if (menuRect.bottom > window.innerHeight - 12 && rect.top > menuRect.height + 18) {
      menu.style.top = 'auto';
      menu.style.bottom = `${Math.round(window.innerHeight - rect.top + 6)}px`;
    }
  }

  function enhanceCustomSelects(container) {
    if (!container) return;
    container.querySelectorAll('select.cg-select').forEach((selectEl) => {
      if (selectEl.dataset.cgEnhanced === '1') return;
      selectEl.dataset.cgEnhanced = '1';

      const wrap = document.createElement('div');
      wrap.className = 'cg-dropdown';
      selectEl.parentNode.insertBefore(wrap, selectEl);
      wrap.appendChild(selectEl);
      selectEl.classList.add('cg-dropdown-native');
      selectEl.tabIndex = -1;

      const selectedOpt = selectEl.options[selectEl.selectedIndex] || selectEl.options[0];
      const trigger = document.createElement('button');
      trigger.type = 'button';
      trigger.className = `cg-dropdown-trigger${selectEl.classList.contains('cg-num') ? ' cg-num' : ''}`;
      trigger.setAttribute('aria-haspopup', 'listbox');
      trigger.setAttribute('aria-expanded', 'false');
      trigger.disabled = Boolean(selectEl.disabled);
      trigger.innerHTML = `
        <span class="cg-dropdown-trigger-label">${esc(selectedOpt ? selectedOpt.textContent : '')}</span>
        <svg class="cg-dropdown-chevron" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
      `;

      const menu = document.createElement('div');
      menu.className = 'cg-dropdown-menu';
      menu.setAttribute('role', 'listbox');
      menu.hidden = true;
      menu._ownerWrap = wrap;
      wrap._menu = menu;

      const renderOptions = () => {
        menu.innerHTML = Array.from(selectEl.options).map((opt) => {
          const isSel = opt.value === selectEl.value;
          return `
            <button type="button" class="cg-dropdown-option${isSel ? ' is-selected' : ''}${selectEl.classList.contains('cg-num') ? ' cg-num' : ''}" role="option" aria-selected="${isSel ? 'true' : 'false'}" data-value="${esc(opt.value)}">
              <span>${esc(opt.textContent)}</span>
              <span class="cg-dropdown-check" aria-hidden="true">${ICONS.checkSmall}</span>
            </button>
          `;
        }).join('');
      };
      renderOptions();

      trigger.addEventListener('click', (e) => {
        e.stopPropagation();
        const willOpen = !wrap.classList.contains('is-open');
        closeAllCustomDropdowns(wrap);
        if (!willOpen) {
          closeAllCustomDropdowns();
          return;
        }
        wrap.classList.add('is-open');
        trigger.setAttribute('aria-expanded', 'true');
        document.body.appendChild(menu);
        menu.hidden = false;
        positionCustomDropdownMenu(trigger, menu);
      });

      menu.addEventListener('click', (e) => {
        const optBtn = e.target.closest('.cg-dropdown-option');
        if (!optBtn) return;
        e.stopPropagation();
        const val = optBtn.dataset.value;
        if (selectEl.value !== val) {
          selectEl.value = val;
          selectEl.dispatchEvent(new Event('change', { bubbles: true }));
        }
        const chosen = selectEl.options[selectEl.selectedIndex];
        const labelEl = trigger.querySelector('.cg-dropdown-trigger-label');
        if (labelEl && chosen) labelEl.textContent = chosen.textContent;
        renderOptions();
        closeAllCustomDropdowns();
        trigger.focus();
      });

      wrap.appendChild(trigger);
      wrap.appendChild(menu);
    });
  }

  /* ------------------------------------------------------------------------
     Event Delegation & Lifecycle Wiring
     ------------------------------------------------------------------------ */
  function bindEvents() {
    $$('.nav-tab').forEach((tabEl, idx, allTabs) => {
      tabEl.addEventListener('click', () => setActiveTab(tabEl.dataset.tab));
      tabEl.addEventListener('keydown', (e) => {
        let nextIdx = null;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % allTabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + allTabs.length) % allTabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = allTabs.length - 1;
        if (nextIdx !== null) {
          e.preventDefault();
          setActiveTab(allTabs[nextIdx].dataset.tab, { focusTab: true });
        }
      });
    });

    $('#btn-resume-protection-inline')?.addEventListener('click', () => resumeProtection());

    $('#btn-toggle-live')?.addEventListener('click', () => {
      if (appState.protectionPaused) {
        resumeProtection();
      } else {
        openPauseProtectionModal();
      }
    });
    $('#btn-banner-resume')?.addEventListener('click', () => togglePaused(false));
    $('#btn-error-retry')?.addEventListener('click', () => {
      appState.errorMsg = null;
      if (appState.demoMode) renderAll();
      else pollLiveBackend({ force: true });
    });
    $('#btn-toggle-theme')?.addEventListener('click', () => toggleTheme());

    $('#btn-manual-refresh')?.addEventListener('click', () => {
      if (appState.demoMode) {
        setRefreshSpinning(true);
        setTimeout(() => {
          setRefreshSpinning(false);
          appState.lastVerifiedAt = new Date().toISOString();
          renderAll();
          showToast('safe', 'Refreshed', 'Dashboard telemetry is up to date.');
        }, 320);
      } else {
        pollLiveBackend({ initialBoot: false, manualCheck: true });
      }
    });

    $('#demo-switcher')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-demo-state]');
      if (!btn || !appState.demoMode) return;
      applyDemoScenario(btn.dataset.demoState);
    });

    document.addEventListener('click', (e) => {
      if (!e.target.closest('.cg-dropdown') && !e.target.closest('.cg-dropdown-menu')) {
        closeAllCustomDropdowns();
      }
      const alertsFilterBtn = e.target.closest('[data-alerts-filter]');
      if (alertsFilterBtn) {
        appState.alertsFilter = alertsFilterBtn.dataset.alertsFilter;
        renderAlerts();
        return;
      }

      const filterBtn = e.target.closest('[data-filter]');
      if (filterBtn) {
        appState.activityFilter = filterBtn.dataset.filter;
        appState.activityPage = 1;
        renderActivity();
        return;
      }

      const actionBtn = e.target.closest('[data-action]');
      if (!actionBtn) return;

      switch (actionBtn.dataset.action) {
        case 'go-tab':
          setActiveTab(actionBtn.dataset.target);
          break;
        case 'refresh-now':
          $('#btn-manual-refresh')?.click();
          break;
        case 'run-security-check':
          runSecurityCheck();
          break;
        case 'resume-live':
          togglePaused(false);
          break;
        case 'review-threat':
          setActiveTab('alerts');
          break;
        case 'review-threat-unlock':
          setActiveTab('alerts');
          break;
        case 'rearm-canary-unlock':
          promptCanaryRearmFromBanner();
          break;
        case 'set-network-mode':
          setNetworkMode(actionBtn.dataset.mode);
          break;
        case 'open-disconnect':
          promptDisconnectModal();
          break;
        case 'open-reconnect':
          promptReconnectModal();
          break;
        case 'go-clean-backup':
          goToRecommendedBackup();
          break;
        case 'open-dismiss':
          promptDismissAlertModal(Number(actionBtn.dataset.alertId));
          break;
        case 'open-restore':
          promptRestoreModal(actionBtn.dataset.snapshot);
          break;
        case 'open-delete':
          promptDeleteSnapshotModal(actionBtn.dataset.snapshot);
          break;
        case 'toggle-pin':
          toggleSnapshotPin(actionBtn.dataset.snapshot);
          break;
        case 'open-cleanup':
          promptCleanupModal();
          break;
        case 'backup-now':
          if (appState.demoMode) executeAction('backup_now', {}, 'backup-now');
          else requestBackupNow();
          break;
        case 'backups-page': {
          const nextPage = Number(actionBtn.dataset.page);
          if (Number.isFinite(nextPage) && nextPage >= 1) {
            appState.backupsPage = nextPage;
            renderBackups();
            const savedSection = $('.backup-saved');
            if (savedSection) savedSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          }
          break;
        }
        case 'activity-page': {
          const nextPage = Number(actionBtn.dataset.page);
          if (Number.isFinite(nextPage) && nextPage >= 1) {
            appState.activityPage = nextPage;
            renderActivity();
            const listCard = $('#activity-content .list-card');
            if (listCard) listCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          }
          break;
        }
        case 'refresh-backups':
          if (appState.demoMode) {
            renderBackups();
            showToast('safe', 'Backup list refreshed', 'Showing the latest demo recovery points.');
          } else {
            pollLiveBackend({ force: true }).then(() => {
              if (appState.errorMsg) {
                showToast('danger', 'Refresh failed', appState.errorMsg);
              } else {
                showToast('safe', 'Backup list refreshed', 'Showing the latest snapshots from CyberGuard.');
              }
            });
          }
          break;
        case 'change-watched-folder':
          changeWatchedFolder();
          break;
        case 'add-watched-folder':
          addWatchedFolder();
          break;
        case 'remove-watched-folder':
          removeWatchedFolder(actionBtn.dataset.path);
          break;
        case 'change-vault-folder':
          changeVaultFolder();
          break;
        case 'browse-restore-folder':
          void browseRestoreFolder();
          break;
        case 'save-settings':
          saveSettingsChanges();
          break;
        case 'retry-connection':
          if (appState.demoMode) {
            appState.bootState = 'ready';
            renderAll();
          } else {
            appState.bootState = 'loading';
            appState.errorMsg = null;
            renderAll();
            pollLiveBackend({ initialBoot: true });
          }
          break;
      }
    });

    document.addEventListener('change', (e) => {
      if (e.target.id === 'setting-live-polling') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.paused = !e.target.checked;
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-toast-alerts') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.toastOnAlert = e.target.checked;
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-poll-interval') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.pollMs = Number(e.target.value);
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-restore-target') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.defaultRestoreTarget = e.target.value;
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-custom-restore-folder') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.customRestoreFolder = e.target.value;
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-backup-interval') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.backupIntervalMinutes = Number(e.target.value);
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-max-file-size') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.maxFileSizeMb = Number(e.target.value);
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-storage-cap') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.storageSoftCapGb = Number(e.target.value);
        updateSettingsSaveUi();
      }
      if (e.target && e.target.name === 'restore-mode') {
        setRestoreTargetMode(e.target.value);
      }
    });

    document.addEventListener('input', (e) => {
      if (e.target.id === 'setting-custom-restore-folder') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.customRestoreFolder = e.target.value;
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-max-file-size') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.maxFileSizeMb = Number(e.target.value);
        updateSettingsSaveUi();
        return;
      }
      if (e.target.id === 'setting-storage-cap') {
        if (!appState.settingsDraft) appState.settingsDraft = getSavedSettingsSnapshot();
        appState.settingsDraft.storageSoftCapGb = Number(e.target.value);
        updateSettingsSaveUi();
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeAllCustomDropdowns();
      }
    });

    window.addEventListener('resize', () => closeAllCustomDropdowns());
    window.addEventListener('scroll', (e) => {
      if (e.target && e.target.closest && e.target.closest('.cg-dropdown-menu')) return;
      closeAllCustomDropdowns();
    }, true);

    window.addEventListener('hashchange', () => {
      setActiveTab(window.location.hash.slice(1));
    });
  }

  function restartPollingTimer() {
    if (pollTimerId) clearInterval(pollTimerId);
    pollTimerId = setInterval(() => {
      if (!appState.paused && !appState.demoMode) {
        pollLiveBackend();
      }
    }, appState.prefs.pollMs);
  }

  /* ------------------------------------------------------------------------
     Light / Dark theme toggle
     ------------------------------------------------------------------------ */
  const THEME_KEY = 'cg_theme';

  function currentTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }

  function applyTheme(theme) {
    var t = (theme === 'dark') ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem(THEME_KEY, t); } catch (e) { /* ignore */ }
    updateThemeToggleUI();
  }

  function updateThemeToggleUI() {
    var btn = $('#btn-toggle-theme');
    if (!btn) return;
    var dark = currentTheme() === 'dark';
    btn.setAttribute('aria-pressed', dark ? 'true' : 'false');
    btn.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
    btn.setAttribute('data-tip', dark ? 'Switch to light mode' : 'Switch to dark mode');
  }

  function toggleTheme() {
    applyTheme(currentTheme() === 'dark' ? 'light' : 'dark');
  }

  /* ------------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------------ */
  function init() {
    try {
      var t = localStorage.getItem(THEME_KEY);
      if (t !== 'dark' && t !== 'light') {
        t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
      }
      document.documentElement.setAttribute('data-theme', t);
    } catch (e) {
      document.documentElement.setAttribute('data-theme', 'light');
    }
    bindEvents();
    updateThemeToggleUI();
    const initialHash = window.location.hash.slice(1) || 'overview';
    setActiveTab(initialHash);

    const demoRequested = new URLSearchParams(window.location.search).get('demo') === '1';
    if (demoRequested) {
      applyDemoScenario('protected');
    } else {
      appState.bootState = 'loading';
      appState.paused = false;
      renderAll();
      pollLiveBackend({ initialBoot: true });
    }
    restartPollingTimer();

    window.addEventListener('beforeunload', () => {
      if (pollTimerId) clearInterval(pollTimerId);
      if (activePollController) activePollController.abort();
    });
  }

  init();
})();
