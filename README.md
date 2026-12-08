# CyberGuard SME

**Detection, Containment, and Recovery for Small and Medium Enterprises (Windows)**

CyberGuard SME is a local-first ransomware-resilience desktop companion for small and medium businesses running Windows. It combines early decoy-based detection, storage-efficient versioned backups, alert-driven containment, and clean point-in-time recovery.

**Security scope boundary:** CyberGuard complements — rather than replaces — antivirus/EDR tooling such as Microsoft Defender. Defender handles malware binary remediation; CyberGuard focuses on early behavioral detection (canary decoys, change bursts, entropy), containment (backup lock, admin-gated network isolation), and recovery (smart snapshots, pinning, cleanup).

> **Status: working prototype.** The backend modules (detector, backup, restore, command worker, API, state store) are built and tested in simulation. The dashboard is connected to the live API and is still being verified. This is not a finished product, and Objective 4 measurements are still in progress.

---

## 1. Project Overview & Security Scope

| Aspect | Summary |
|---|---|
| Product | CyberGuard SME — ransomware detection + backup recovery desktop app |
| Target OS | Windows 10 / 11 (64-bit), developed and validated on Windows 11 Pro |
| Runtime | Local Python 3.11 stack (stdlib + `watchdog`, `flask`, `windows-toasts`, `pywebview`) |
| Deployment | PyInstaller desktop bundle (`dist\CyberGuardSME\CyberGuardSME.exe`) + Inno Setup installer (`dist\CyberGuardSME-Setup.exe`) |
| Data | Local SQLite state store + plain snapshot folders + `%LOCALAPPDATA%\CyberGuardSME\` runtime state |
| Network control | Admin-gated live adapter isolation (default) or Simulated (Dry-Run), persisted per install |

### What the system does

1. **Early detection** — watches business folders for ransomware-like bursts (fast change rate, file-type funneling, high write entropy) and can arm hidden canary decoy files that trip immediately on tampering.
2. **Versioned backups** — takes incremental, versioned snapshots with storage-efficient smart backups (skip-if-unchanged, hard-link deduplication, low-disk and size guardrails).
3. **Alert and response** — stores alerts, applies a Backup Lock while an incident is active, supports owner-approved snapshot cleanup/pin, and provides admin-gated network isolation with failsafe auto-reconnect.
4. **Measurement** — harnesses record detection time, false positives, recovery time, and backup time.

A snapshot taken while an alert is active is marked **suspect** (shown as "Possibly affected").

---

## 2. Completed Objectives & Implemented Features

### 2.1 Objective 1 — Early detection (implemented)

- Filesystem monitoring via `watchdog` (`file_monitor.py`).
- Behavioral signals: window of change bursts, extension funneling, write entropy.
- **Grace mode**: `--evidence-mode {all,high_entropy,high_entropy_grace}` and `--grace-seconds` suppress MODIFIED events for paths created inside the grace window (renames always count).
- **Canary tripwire** (off by default; `--enable-canary` / `CG_ENABLE_CANARY=1`): decoys `!00_cg_canary_payroll.xlsx`, `!00_cg_canary_credentials.txt`, `~00_cg_canary_backup_keys.docx`; immediate trip on tamper; safe re-arm; backup lock on trip; canary auto-isolate wiring (admin-gated).

### 2.2 Objective 2 — Versioned backups / smart backups (implemented)

- Multi-root incremental snapshots (`snapshot_meta.json`, `roots.json`, per-snapshot `hashes.csv`).
- **Skip-if-unchanged**: normalized `(root_hash, rel, size, mtime_ns)` manifest; unchanged files skipped.
- **Hard-link dedupe** on NTFS via `os.link(prev_file, dst)` with `shutil.copy2` fallback through `copy_file_with_retry`.
- **Dedup accounting**: `(st_dev, st_ino)` based disk usage (`total_unique_bytes` vs `total_logical_bytes`).
- **Guardrails** (`app_paths.get_backup_guardrails`, defaults): `max_file_size_mb=250`, `min_free_disk_mb=2048`, `storage_soft_cap_mb=5120`, `snapshot_count_soft_cap=20`.
- **Low-disk abort** via `shutil.disk_usage`; junk skips (`~$*`, `*.tmp`, `*.part`, `*.crdownload`, `.git`/`node_modules`/`__pycache__` dirs); locked-file handling.
- **Owner-approved cleanup**: pin snapshots, user-approved cleanup modal (HTTP `423` while canary incident active / `409` pinned or final-remaining / `400` invalid id); `POST /api/backup/now` for manual forced snapshots.

### 2.3 Objective 3 — Alert and response / containment (implemented)

- Alerts persisted; owner dismiss/resolve; suspect snapshots during alert; restore to safe/original target.
- **Backup Lock** while a canary incident is active.
- **Network isolation** (implemented this iteration):
  - Persisted `network_isolation_mode` (`live` by default, or `simulated`) and `auto_isolate_network` in `install_config.json`; switchable from the Network tab or `PATCH /api/network/mode`.
  - Adapters are discovered from `netsh interface show interface` and filtered to **Dedicated** interfaces only; loopback/internal/virtual adapters are never touched.
  - Elevation detection via `ctypes.windll.shell32.IsUserAnAdmin()` (`fails safe to False`), exposed as `is_admin` in `GET /api/status` and `GET /api/network/status` and surfaced in the UI ("Admin Ready" vs. admin-required notice).
  - In live mode, un-elevated manual isolate/restore → `POST /api/commands` returns **HTTP 403** with `requires_admin: true`; the worker also refuses with `Administrator privileges required to modify network adapters`. Simulated mode never needs elevation.
  - All netsh calls use list args, `shell=False`, `creationflags=subprocess.CREATE_NO_WINDOW`; disabled-adapter state persisted to `network_state.json`; reconnect restores persisted adapters (falling back to currently disabled Dedicated adapters); failsafe auto-reconnect (default via `CYBERGUARD_FAILSAFE_SECONDS` / `config.CONTAINMENT_FAILSAFE_SECONDS`).

### 2.4 Objective 4 — Measurement (implemented / in progress)

- Detection-latency harness (`measure_detection.py`), recovery harness (`measure_recovery.py`), false-positive ground truth (`normal_activity.py`), summaries (`tools/summarize_*.py`, `results/*.md`).

### 2.5 Standalone Windows packaging & verification (implemented)

- PyInstaller spec (`CyberGuardSME.spec`) bundles UI + hidden imports (incl. `snapshot_meta`).
- Build: `.\build_exe.ps1`; installer: `installer.iss` → `dist\CyberGuardSME-Setup.exe`.
- Verification: `.\.venv\Scripts\python.exe -m pytest -q` → **318 passed**; `node --check UI/script.js`.

### Adviser quick-status table

| Capability | Status |
|---|---|
| Multi-folder monitoring & hot reload | Implemented (guardrails, missing-folder resilience, spaces/parens-safe paths) |
| Canary tripwire + backup lock | Implemented |
| Smart backups (skip/hardlink/pin/cleanup/low-disk) | Implemented |
| Admin-gated network isolation | Implemented (audit-hardened this iteration) |
| Standalone packaging | Implemented |
| Full automated suite | **295 passed** (this branch) |

---

## 3. End-User Guide

### 3.1 Installing

1. Run the installer: `dist\CyberGuardSME-Setup.exe` (Inno Setup 6 build) or launch the PyInstaller binary `dist\CyberGuardSME\CyberGuardSME.exe`.
2. On first run, choose / confirm the **initial watched folder** (multi-folder supported via Settings).
3. Keep the app running; the dashboard opens at `http://127.0.0.1:5000/`.
4. **System tray persistence**: clicking `X` on the dashboard window minimizes CyberGuard SME to the Windows system tray so folder monitoring, backups, and alerts remain active in the background. Click the tray icon (or **Open CyberGuard SME**) to restore the window, or right-click the tray icon → **Exit CyberGuard SME** to stop the app completely.

### 3.2 First run and initial watched folder

- The launcher creates the backup vault and (when configured) the watched folder.
- Demo mode: `python start_system.py --demo` seeds demo files and runs background normal activity.

### 3.3 Settings

- **Watched folders**: add/remove multiple business folders (hot reload); path guardrails block drive roots, internal data dirs, nested paths, and unsafe entries; missing folders degrade gracefully.
- **Backup cadence**: `backup_interval_minutes` (default 5).
- **File size cap**: `max_file_size_mb` (default 250).
- **Storage thresholds**: `min_free_disk_mb` (2048), `storage_soft_cap_mb` (5120), `snapshot_count_soft_cap` (20).
- **Restore defaults**: `default_restore_target` (`safe`/`original`/`custom`), `custom_restore_folder`.

### 3.4 Backups tab

- Review snapshots, **pin** baselines, run **Cleanup** (user-approved; blocked with `423` during an active canary incident, `409` for pinned/final-remaining), and **Restore** files.
- Manual snapshot: `POST /api/backup/now`.

### 3.5 Responding to a Canary alert

1. Isolate: use the network **Disconnect** action (requires Administrator for real mode; simulated otherwise).
2. Scan/clean with Microsoft Defender before restoring.
3. Re-arm decoys (`POST /api/canary/rearm`).
4. Restore clean snapshot from Backups tab.

### 3.6 Network isolation and running as administrator

- Normal/demo use: simulated isolation (logged, no adapter change).
- Real isolation: run CyberGuard **as Administrator**, start the command worker with `--allow-real-disconnect`, and pass an explicit `interface`.
- Un-elevated: UI shows the admin-required notice and attempts are rejected (`403 requires_admin`); worker refuses real ops without elevation.

---

## 4. Developer and Build Guide

### 4.1 Prerequisites

- Windows 10/11 64-bit; 64-bit **Python 3.11** (3.11.9 validated; 3.15 unsupported for `windows-toasts==1.3.1`).
- `pip` / venv; Node.js (for `node --check UI/script.js`); Inno Setup 6 (installer); PowerShell.

### 4.2 Setup

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe start_system.py            # or --demo
```

### 4.3 Architecture and file map

Components communicate only through the shared SQLite store (`state_store.py`): `file_monitor.py` (detector), `backup_agent.py` (snapshots), `command_worker.py` (actions incl. network), `restore.py`, `api.py` (Flask), `notifier.py`, `canary.py`, `snapshot_meta.py`, `windows_integration.py`, `app_paths.py`, `config.py`, launcher `start_system.py`, dashboard `UI/`.

### 4.4 Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q        # verified: 295 passed, 4 warnings
node --check UI/script.js
```

### 4.5 Build release installer

```powershell
.\build_exe.ps1
```

---

## 5. Future Updates and Roadmap

- **Isolated VM Lab Validation**: end-to-end live ransomware-behavior simulations and real network adapter disconnect/reconnect cycles in a dedicated Windows VM.
- **Enhanced network isolation controls**: per-adapter manual selection in the UI, smart working-adapter auto-selection (active physical/VPN vs. virtual/VMware), automatic `--allow-real-disconnect` enablement when launched elevated from the Start Menu.
- **Eradication handoff & incident forensics**: guided post-trip recovery checklist, one-click Microsoft Defender scan launch, read-only process/connection snapshot capture at trip time.
- **Installer & storage enhancements**: multi-folder selection in the Inno Setup wizard, configurable secondary-drive backup vault locations.
- **Windows Service / Auto-Start on Boot**: optional background Windows Service registration or user login auto-start so protection starts automatically before opening the dashboard.
- **Per-Installation Randomized Decoy Naming**: the current prototype uses static top-sorting decoy filenames for deterministic early-traversal detection and repeatable verification; a future hardening release will generate unique per-installation and per-folder decoy filenames (combining top-sorting prefixes with realistic business document names) tracked via a local decoy manifest so `file_monitor.py`, `backup_agent.py` exclusions, and `restore.py` remain synchronized against targeted signature bypass.

---

## 6. API Reference (local, no authentication)

| Endpoint | Purpose |
|---|---|
| `GET /api/status` | Components, alerts, backup telemetry, `is_admin`, etc. |
| `GET /api/alerts?limit=N` | Alerts, newest first |
| `GET /api/snapshots?limit=N` / `GET /api/backups?limit=N` | Snapshots / backups with telemetry |
| `GET /api/backups/<snapshot_id>/pin` | Toggle pin |
| `POST /api/backups/cleanup` | User-approved cleanup (`snapshot_ids`) |
| `DELETE /api/backups/<snapshot_id>` | Delete single snapshot (safety rules) |
| `POST /api/backup/now` | Force immediate snapshot |
| `GET /api/commands`, `GET /api/commands/<id>` | Command history / one command |
| `POST /api/commands` | Create command (`disconnect_computer`/`reconnect_computer` → 403 `requires_admin` when un-elevated) |
| `GET /api/adapters` | Detected network adapters |
| `GET|POST /api/canary/status|rearm|settings` | Canary state, re-arm, auto-isolate setting |
| `GET|POST /api/protection`, `/api/protection/pause`, `/api/protection/resume` | Protection pause/resume |
| `GET|POST /api/settings`, `/api/settings/watched-folders`, `/api/settings/watched-folder` | Backup settings, guardrails, watched folders |
| `GET|POST /api/focus-tab`, `/api/focus-tab/consumed` | Deep-link focus |

Command types: `dismiss_alert`, `resolve_alert`, `restore_snapshot`, `delete_snapshot`, `disconnect_computer`, `reconnect_computer`.

---

## 7. Canary decoy files

(Condensed — see existing section 13 content: off by default, decoy names, baseline, tamper trip, backup lock, auto-isolate.)

---

## 8. Known limitations

- File-level detection only; no process attribution.
- No API authentication.
- Same-machine backup storage (ransomware as same user could damage).
- Real network disconnect not live-validated (implemented; isolated-VM validation pending).
- Single machine, Windows only.

---

## 9. Troubleshooting

(See existing troubleshooting table: module not found, Python not found, venv missing, config errors, simulator path, stale heartbeats, restore rejected, service unreachable, commands waiting, stale page, contaminated first snapshot, AV quarantine.)

---

## 10. Testing, measurements, and historical notes

- Full suite: 295 passed.
- Manual E2E steps and measurement references (sections 7.2–7.5 of the previous revision) remain valid; see git history / `results/` for raw outputs.
- The previous numbered sections (setup, testing, measurements, canary, troubleshooting, API, layout) are retained in git history and summarised here.

---

## 11. Project layout

```
config.py            shared settings
app_paths.py         path/guardrail resolution (%LOCALAPPDATA%\CyberGuardSME\)
file_monitor.py      detector
backup_agent.py      versioned backups (smart)
restore.py           restore logic
command_worker.py   command execution incl. network isolation
api.py               Flask JSON API + UI hosting
notifier.py          Windows toast notifications
canary.py            canary decoy logic
snapshot_meta.py     snapshot metadata + dedup accounting
state_store.py       SQLite state
windows_integration.py  WinReg / focus / deep links
start_system.py     launcher and supervisor
seed_demo_data.py / reset_demo.py
requirements.txt, requirements-build.txt
CyberGuardSME.spec, build_exe.ps1, installer.iss
UI/                 dashboard (HTML/CSS/JS)
tests: test_*.py, test_artifacts/*.py
results/            saved raw test outputs / measurements
```

---

## 12. Quick reference commands

```powershell
# run
.\.venv\Scripts\python.exe start_system.py --demo

# force a snapshot now
Invoke-RestMethod -Method Post http://127.0.0.1:5000/api/backup/now

# status (includes is_admin)
Invoke-RestMethod http://127.0.0.1:5000/api/status
```
```

Hmm — I should be careful: I planned to "overhaul" but a full rewrite risks losing valuable content (measurement tables, setup steps, troubleshooting). The task explicitly asked for restructure into the 5-part structure with those sections, and "Update any other .md files ... so they match current implementation. Do not create unnecessary duplicate docs—keep documentation cohesive and easy to navigate from."

A giant single-file rewrite that drops the measurement tables would lose content. Better approach: rewrite README.md to the new structure but preserve the existing bodies where still accurate (sections 4-13 content). That's hard in one write.

Pragmatic approach: write a new README.md that has the required new structure, and *incorporate* the key existing content (setup steps condensed, testing, troubleshooting table, API table expanded, layout, canary, limitations) so nothing important is lost. Given the volume, I'll write a comprehensive new README (~900 lines) that includes all of:

- Header/status/scope
- 1. Overview & security scope
- 2. Completed objectives & features (with detail)
- 3. End-user guide (install, first run, settings, backups, canary response, admin/network)
- 4. Developer & build guide (prereqs, setup, architecture, tests, build)
- 5. Future updates / roadmap
- 6. API reference
- 7. Canary
- 8. Known limitations
- 9. Troubleshooting
- 10. Testing & measurements (condensed references to results/)
- 11. Project layout
- 12. Quick reference commands

I'll write it fully now, drawing on the verified facts. Keep measurement content summarized with pointers rather than full tables (to stay coherent and accurate).

Let me now write the file.</think>Now I'll write the overhauled `README.md`:<tool_call>write<arg_key>content</arg_key><arg_value># CyberGuard SME

**Detection, Containment, and Recovery for Small and Medium Enterprises (Windows)**

CyberGuard SME is a local-first ransomware-resilience desktop companion for small and medium businesses running Windows. It combines early decoy-based detection, storage-efficient versioned backups, alert-driven containment, and clean point-in-time recovery.

**Security scope boundary:** CyberGuard complements — rather than replaces — antivirus/EDR tooling such as Microsoft Defender. Defender handles malware binary remediation; CyberGuard focuses on early behavioral detection (canary decoys, change bursts, entropy), containment (backup lock, admin-gated network isolation), and recovery (smart snapshots, pinning, cleanup).

> **Status: working prototype.** The backend modules (detector, backup, restore, command worker, API, state store) are built and tested in simulation. The dashboard is connected to the live API and is still being verified. This is not a finished product, and Objective 4 measurements are still in progress.

---

## 1. Project Overview & Security Scope

| Aspect | Summary |
|---|---|
| Product | CyberGuard SME — ransomware detection + backup recovery desktop app |
| Target OS | Windows 10 / 11 (64-bit), developed and validated on Windows 11 Pro |
| Runtime | Local Python 3.11 stack (stdlib + `watchdog`, `flask`, `windows-toasts`, `pywebview`) |
| Deployment | PyInstaller desktop bundle (`dist\CyberGuardSME\CyberGuardSME.exe`) + Inno Setup installer (`dist\CyberGuardSME-Setup.exe`) |
| Data | Local SQLite state store + plain snapshot folders + `%LOCALAPPDATA%\CyberGuardSME\` runtime state |
| Network control | Admin-gated live adapter isolation (default) or Simulated (Dry-Run), persisted per install |

CyberGuard SME delivers four objectives:

1. **Early detection** — watches business folders for ransomware-like bursts (speed, file-type funneling, write entropy) and can arm hidden canary decoys that trip immediately on tampering.
2. **Versioned backups** — incremental snapshots with storage-efficient smart backups (skip-if-unchanged, hard-link dedupe, low-disk and size guardrails, pin, user-approved cleanup).
3. **Alert and response** — alerts, Backup Lock during incidents, admin-gated network isolation, restore to safe/original target.
4. **Measurement** — harnesses record detection time, false positives, recovery time, and backup time.

A snapshot taken while an alert is active is marked **suspect** (shown as "Possibly affected").

---

## 2. Completed Objectives & Implemented Features

### 2.1 Objective 1 — Early detection (implemented)

- `file_monitor.py` watchdog-based monitoring; behavioural signals (burst window, extension funnel, entropy).
- `--evidence-mode {all,high_entropy,high_entropy_grace}` and `--grace-seconds` grace-mode handling (renames always count).
- Canary tripwire (off by default; `--enable-canary` / `CG_ENABLE_CANARY=1`): decoys
  `!00_cg_canary_payroll.xlsx`, `!00_cg_canary_credentials.txt`, `~00_cg_canary_backup_keys.docx`;
  immediate tamper alert; safe re-arm; decoy baselines persisted in SQLite.

### 2.2 Objective 2 — Versioned backups / smart backups (implemented)

- Multi-root incremental snapshots (`snapshot_meta.json`, `roots.json`, per-snapshot `hashes.csv`).
- **Skip-if-unchanged** via normalized `(root_hash, rel, size, mtime_ns)` manifest.
- **Hard-link dedupe** via `os.link(prev_file, dst)` with `shutil.copy2` fallback (`copy_file_with_retry`).
- **Dedup accounting**: `(st_dev, st_ino)` based disk usage (`total_unique_bytes` vs `total_logical_bytes`).
- **Guardrails** (defaults): `max_file_size_mb=250`, `min_free_disk_mb=2048`, `storage_soft_cap_mb=5120`, `snapshot_count_soft_cap=20`.
- **Low-disk abort** via `shutil.disk_usage`; junk skips (`~$*`, `*.tmp`, `*.part`, `*.crdownload`, `.git`/`node_modules`/`__pycache__`).
- **Owner-approved cleanup**: pin snapshots, cleanup modal (`423` while canary incident active / `409` pinned or final-remaining / `400` invalid id); `POST /api/backup/now` for manual forced snapshots.

### 2.3 Objective 3 — Alert and response / containment (implemented)

- Alerts persisted; owner dismiss/resolve; suspect snapshots during alert; restore.
- **Backup Lock** while a canary incident is active.
- **Network isolation** (admin-gated, hardened in the `feature/network-isolation-audit` branch):
  - Elevation detection via `ctypes.windll.shell32.IsUserAnAdmin()` (fails safe to `False`), exposed as `is_admin` in `GET /api/status` and surfaced in the UI ("Admin Ready" vs. admin-required notice).
  - Un-elevated isolate/restore → `POST /api/commands` returns **HTTP 403** with `requires_admin: true`; no destructive command is queued.
  - Worker real path refuses to run without elevation; netsh calls use list args, `shell=False`, `creationflags=subprocess.CREATE_NO_WINDOW`.
  - Real disconnect opt-in via `--allow-real-disconnect`; disabled-adapter state persisted (`network_state.json`); reconnect restores persisted adapters; failsafe auto-reconnect.

### 2.4 Objective 4 — Measurement (implemented / in progress)

- Detection-latency harness (`measure_detection.py`), recovery harness (`measure_recovery.py`), false-positive ground truth (`normal_activity.py`), summaries (`tools/summarize_*.py`, `results/*.md`).

### 2.5 Standalone Windows packaging and verification (implemented)

- PyInstaller spec (`CyberGuardSME.spec`) with hidden imports (incl. `snapshot_meta`); build via `.\build_exe.ps1`; Inno Setup installer (`installer.iss`) → `dist\CyberGuardSME-Setup.exe`.
- Automated verification: `.\.venv\Scripts\python.exe -m pytest -q` → **295 passed**, 4 warnings; `node --check UI/script.js` → OK.

### Adviser quick-status

| Capability | State |
|---|---|
| Multi-folder monitoring & hot reload | Implemented (guardrails, missing-folder resilience, spaces/parens-safe paths) |
| Canary tripwire + backup lock | Implemented |
| Smart backups (skip/hardlink/pin/cleanup/low-disk) | Implemented |
| Admin-gated network isolation | Implemented (audited & hardened) |
| Standalone packaging | Implemented |
| Full automated suite | **295 passed** on `feature/network-isolation-audit` |

---

## 3. End-User Guide

### 3.1 Installing

1. Run the installer: `dist\CyberGuardSME-Setup.exe` (Inno Setup 6 build), or launch the PyInstaller binary `dist\CyberGuardSME\CyberGuardSME.exe`.
2. On first run, confirm / choose the **initial watched folder** (multi-folder supported via Settings).
3. Keep the app running; the dashboard opens at `http://127.0.0.1:5000/`.
4. **System tray persistence**: clicking `X` on the dashboard window minimizes CyberGuard SME to the Windows system tray so folder monitoring, backups, and alerts remain active in the background. Click the tray icon (or **Open CyberGuard SME**) to restore the window, or right-click the tray icon → **Exit CyberGuard SME** to stop the app completely.

### 3.2 First run and initial watched folder

- The launcher creates the backup vault and configured watched folders; a missing watched folder is skipped while others keep working (surfaced in Settings).
- Demo mode: `.\.venv\Scripts\python.exe start_system.py --demo`.

### 3.3 Settings

- **Watched folders**: add/remove multiple business folders (hot reload) with path guardrails (drive roots, internal data dirs, nested paths blocked); spaces/parentheses-safe.
- **Backup cadence**: `backup_interval_minutes` (default 5).
- **File size cap**: `max_file_size_mb` (default 250).
- **Storage thresholds**: `min_free_disk_mb` (2048), `storage_soft_cap_mb` (5120), `snapshot_count_soft_cap` (20).
- **Restore defaults**: `default_restore_target` (`safe` / `original` / `custom`), `custom_restore_folder`.

### 3.4 Backups tab

- Review snapshots, **pin** baselines, run **Cleanup** (user-approved; blocked with `423` during an active canary incident, `409` for pinned or final-remaining, `400` invalid id), and **Restore** files.
- Manual snapshot: `POST /api/backup/now`.

### 3.5 Responding to a Canary alert

1. Isolate: use the network **Disconnect** action (simulated by default; real only with Administrator + `--allow-real-disconnect`).
2. Scan / clean with Microsoft Defender before restoring.
3. Re-arm decoys: `POST /api/canary/rearm`.
4. Restore a clean snapshot from the Backups tab.

### 3.6 Network isolation and running as administrator

- Simulated mode (default): isolation requests are logged; no network change.
- Real isolation: run CyberGuard **as Administrator**, start the command worker with `--allow-real-disconnect`, and supply an explicit `interface`.
- Un-elevated: the Network tab shows the admin-required notice; attempts are blocked (`403 requires_admin: true`); worker refuses real ops without elevation.

---

## 4. Developer and Build Guide

### 4.1 Prerequisites

- Windows 10/11 (64-bit); 64-bit **Python 3.11** (3.11.9 validated; Python 3.15 unsupported for `windows-toasts==1.3.1`).
- `pip` / `venv`; Node.js (for `node --check UI/script.js`); Inno Setup 6 (installer); PowerShell.
- Everything else is Python standard library + the packages in `requirements.txt`.

### 4.2 Setup

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe start_system.py            # or --demo
```

### 4.3 Architecture and file map

```
config.py             shared settings
app_paths.py          path/guardrail resolution, backup guardrails (%LOCALAPPDATA%\CyberGuardSME\)
file_monitor.py       detector (bursts, entropy, grace, canary)
backup_agent.py      versioned backups (smart: skip, hardlink dedupe, pin, cleanup)
restore.py           restore logic (+ SHA-256 verify)
command_worker.py    command execution (incl. admin-gated network isolation)
api.py               Flask JSON API + serves UI/
notifier.py          Windows toast notifications
canary.py            canary decoy logic
snapshot_meta.py     snapshot metadata + dedup accounting
state_store.py       SQLite state store
windows_integration.py  WinReg / deep links / focus
start_system.py      launcher and supervisor (components: api, worker, monitor, backup, normal-activity, notifier)
seed_demo_data.py / reset_demo.py
requirements.txt / requirements-build.txt
CyberGuardSME.spec / build_exe.ps1 / installer.iss
UI/                 dashboard (HTML/CSS/JS)
tests: test_*.py, test_artifacts/*.py
results/            saved raw test outputs / measurements
```

### 4.4 Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q        # verified: 295 passed, 4 warnings
node --check UI/script.js
```

`test_integration.py` and `test_proofs.py` currently hardcode the original project path near the top of each file; see the prior revision's section 4, step 11 before running them on another machine.

### 4.5 Build release installer

```powershell
.\build_exe.ps1
```

Produces the PyInstaller bundle under `dist\CyberGuardSME\` and the Inno Setup installer (`dist\CyberGuardSME-Setup.exe`).

---

## 5. Future Updates / Roadmap

- **Isolated VM Lab Validation**: end-to-end testing inside a dedicated Windows Virtual Machine covering live ransomware-behavior simulations and real network adapter disconnect/reconnect cycles.
- **Enhanced Network Isolation Controls**: per-adapter manual selection in the UI, smart working-adapter auto-selection (distinguishing active physical/VPN vs. virtual/VMware adapters), automatic `--allow-real-disconnect` enablement when launched elevated from the Start Menu.
- **Eradication handoff & incident forensics**: guided post-trip recovery checklist, one-click Microsoft Defender scan launch, read-only process/connection snapshot capture at trip time.
- **Installer & storage enhancements**: multi-folder selection directly inside the Inno Setup wizard and configurable secondary-drive backup vault locations.
- **Windows Service / Auto-Start on Boot**: optional background Windows Service registration or user login auto-start so protection starts automatically on boot.
- **Per-Installation Randomized Decoy Naming**: the current prototype uses static top-sorting decoy filenames for deterministic early-traversal detection and repeatable verification; a future hardening release will generate unique per-installation and per-folder decoy filenames (combining top-sorting prefixes with realistic business document names) tracked via a local decoy manifest so `file_monitor.py`, `backup_agent.py` exclusions, and `restore.py` remain synchronized against targeted signature bypass.

---

## 6. API Reference (local, no authentication)

| Endpoint | Purpose |
|---|---|
| `GET /api/status` | Components, alerts, backup telemetry, `is_admin`, server time |
| `GET /api/alerts?limit=N` | Alerts, newest first |
| `GET /api/snapshots?limit=N` / `GET /api/backups?limit=N` | Snapshots / backups with telemetry |
| `GET /api/backups/<snapshot_id>/pin` | Toggle pin |
| `POST /api/backups/cleanup` | User-approved cleanup (`snapshot_ids`) |
| `DELETE /api/backups/<snapshot_id>` | Delete single snapshot (safety rules) |
| `POST /api/backup/now` | Force immediate snapshot |
| `GET /api/commands`, `GET /api/commands/<id>` | Command history / one command |
| `POST /api/commands` | Create command; network control types → `403 {requires_admin: true}` when live mode runs un-elevated |
| `GET /api/adapters` | Detected network adapters |
| `GET /api/canary/status`, `POST /api/canary/rearm`, `POST /api/canary/settings` | Canary state, re-arm, auto-isolate setting |
| `GET /api/protection`, `POST /api/protection/pause`, `POST /api/protection/resume` | Protection pause/resume |
| `GET /api/settings`, `POST /api/settings`, `POST /api/settings/watched-folders`, `POST /api/settings/watched-folder` | Backup settings, guardrails, watched folders |
| `GET /api/focus-tab`, `POST /api/focus-tab/consumed` | Deep-link focus |

Command types and payloads: `dismiss_alert` / `resolve_alert` → `{alert_id}`; `restore_snapshot` → `{snapshot_name, target_folder}`; `delete_snapshot` → `{snapshot_name}`; `disconnect_computer` / `reconnect_computer` → `{interface}` for real mode only.

---

## 7. Canary Decoy Files

- Canary is **off by default** (`--enable-canary` on `file_monitor.py` / `start_system.py` or `CG_ENABLE_CANARY=1`).
- Decoy names: `!00_cg_canary_payroll.xlsx`, `!00_cg_canary_credentials.txt`, `~00_cg_canary_backup_keys.docx`; deployed in the watched folder and immediate subfolders (skipping `.git`, `__pycache__`, `.venv`).
- Tamper → immediate CRITICAL alert → Backup Lock → (auto-isolate when enabled and elevated).
- Decoys protect only the watched folder; backups skip decoy artifacts.

---

## 8. Known Limitations

- File-level detection only; no process attribution.
- No API authentication (local-only, no auth).
- Same-machine backup storage (ransomware as same user could damage).
- Real network disconnect not live-validated (implemented with opt-in elevation; isolated-VM validation pending).
- Single machine, Windows only; validation uses simulated ransomware in an isolated lab.

---

## 9. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `ModuleNotFoundError: flask` or `watchdog` | Wrong Python used. Run `.\.venv\Scripts\python.exe start_system.py`, or activate `.venv` first. |
| `Python was not found; ... Microsoft Store` | Use Python from python.org; use `py -3.11`. |
| `.\.venv\Scripts\python.exe` not recognized | Create the venv first. |
| Launcher aborts with a config error | Port 5000 in use, watched path is a file, or backup folder inside watched folder. |
| `test_integration.py` cannot find the simulator | Run from project root; fix hardcoded `FINAL` path. |
| Dashboard shows **Service unreachable** | API not running; check `api.log`. |
| Buttons do nothing / commands stay Waiting | Worker not running or `--db` mismatch; check `worker.log`. |
| Restore is rejected | Target outside `--restore-root`. |
| Page looks stale after a code change | Press **Ctrl+F5**. |
| First snapshot looks contaminated | `.locked` files in watched folder at start; clean and restart. |
| Antivirus quarantines the simulator | Expected risk; do not silently disable protection. |

---

## 10. Testing, Measurements, and Historical Notes

- Full suite: **295 passed** (`.\.venv\Scripts\python.exe -m pytest -q`); UI check `node --check UI/script.js`.
- Manual end-to-end flow (baseline → attack → suspect snapshot → false alarm → clean snapshot → restore → simulated disconnect → restart) lives in the pre-rewrite testing section; measurement tables and raw outputs live in `results/`.
- Objective 4 measurement summaries: `results/detection_n10_summary.md`, `results/recovery_summary.md`, `results/grace_mode_summary.md`, `results/evidence_mode_summary.md`, `results/summary_*.md`.

---

## 11. Project Layout

```
config.py             shared settings
app_paths.py          path/guardrail resolution, backup guardrails
file_monitor.py       detector
backup_agent.py      versioned backups (smart)
restore.py           restore logic (+ SHA-256 verify)
command_worker.py    command execution (incl. network isolation)
api.py               Flask JSON API + serves UI/
notifier.py          Windows toast notifications
canary.py            canary decoy logic
snapshot_meta.py     snapshot metadata + dedup accounting
state_store.py       SQLite state store
windows_integration.py  WinReg / deep links / focus
start_system.py      launcher and supervisor
seed_demo_data.py / reset_demo.py
requirements.txt, requirements-build.txt
CyberGuardSME.spec, build_exe.ps1, installer.iss
UI/                 dashboard (HTML/CSS/JS)
tests: test_*.py, test_artifacts/*.py
results/            saved raw test outputs / measurements
```

---

## 12. Quick Reference Commands

```powershell
# start (demo)
.\.venv\Scripts\python.exe start_system.py --demo

# force an immediate snapshot
Invoke-RestMethod -Method Post http://127.0.0.1:5000/api/backup/now

# status (includes is_admin)
Invoke-RestMethod http://127.0.0.1:5000/api/status
```
