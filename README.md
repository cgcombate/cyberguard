# CyberGuard SME

**Detection, Containment, and Recovery for Small and Medium Enterprises (Windows)**

CyberGuard SME is a local-first ransomware-resilience desktop companion for small and medium businesses running Windows. It combines early decoy-based detection, storage-efficient versioned backups, alert-driven containment, and clean point-in-time recovery.

**Security scope boundary:** CyberGuard complements — rather than replaces — antivirus/EDR tooling such as Microsoft Defender. Defender handles malware binary remediation; CyberGuard focuses on early behavioral detection (canary decoys, change bursts, entropy), containment (backup lock, admin-gated `netsh` network isolation), and recovery (smart snapshots, pinning, cleanup). It is **not** a process-killing AV/EDR and does not attempt to terminate malicious processes.

> **Status: v1.0 demo.** The backend modules (detector, backup, restore, command worker, API, state store) and the signed-off Windows packaging flow are implemented and tested. The dashboard is connected to the live API. Validation is performed with reversible sandbox simulations on Windows 11; treat this as a demonstration build, not a finished enterprise product.

---

## Download & Install (Windows 10/11 64-bit)

Download the latest verified build from GitHub Releases:

**https://github.com/cgcombate/cyberguard/releases/latest**

| Artifact | Size | SHA-256 |
|---|---|---|
| `CyberGuardSME-Setup.exe` | 28,358,504 bytes | `40C252ACCE1115098FBE2B0F9C1B547CC49AD6978A48A092BCD21830E20557F9` |

Verify the download before running it (PowerShell):

```powershell
$expected = '40C252ACCE1115098FBE2B0F9C1B547CC49AD6978A48A092BCD21830E20557F9'
$actual   = (Get-FileHash .\CyberGuardSME-Setup.exe -Algorithm SHA256).Hash
if ($actual -eq $expected) { "OK: installer hash matches" }
else { "MISMATCH: $actual" }
```

### Install

1. Run `CyberGuardSME-Setup.exe`.
2. **Windows SmartScreen:** if prompted, choose **More info → Run anyway**. The build is a demo artifact and is not code-signed with a commercial certificate.
3. **UAC:** accept the Administrator prompt. The installer needs elevation to install machine-wide into `C:\Program Files\CyberGuardSME`, register the `cyberguard://` and `cyberguardsme://` protocol handlers under `HKLM`, and allow live `netsh` adapter isolation.
4. Launch **CyberGuard SME** from the Start Menu or desktop shortcut. The dashboard opens at `http://127.0.0.1:5000/`.
5. Standard Users can run the installed app without a second UAC prompt. Real network isolation and the uninstaller still require an elevated process.

### Live-demo tip

While projecting or screen-sharing, turn off Windows **Do Not Disturb** (Settings → System → Notifications → turn off Do Not Disturb / automatic rules, or set Focus to **Off**). Otherwise Windows can suppress the toast alerts that demonstrate detection and deep-link recovery during the presentation.

### Security Scope (read before a demo)

CyberGuard SME is a **detection, network containment, and backup recovery layer** designed to sit alongside Microsoft Defender. It detects ransomware-like behavior with canaries and change/entropy signals, can isolate the machine at the adapter level (`netsh`), and restores clean snapshots. It does not scan for or remove malware binaries, does not kill processes, and is not a replacement for Defender or an enterprise EDR. Keep Defender enabled.

---

## Demo Attack Script & Operational Toolkit

> **SANDBOX ONLY.** Run the simulator only on a disposable VM or a test account with replaceable data. It intentionally modifies files in `%USERPROFILE%\CG_Test_A` and `%USERPROFILE%\CG_Test_B`. Never point it at business data, a drive root, `C:\Windows`, or `C:\Program Files`. The XOR transform is reversible, but you are responsible for the test machine.

No `simulate_all.ps1` or `simulate.ps1` is currently checked into this repository. Use the self-contained simulator below.

### Reversible sandbox attack simulator (XOR `0x5A`)

The script writes a small set of benign documents into two test folders and XOR-obfuscates every file. Running it again with `-Restore` applies the same XOR and restores the original bytes (XOR is symmetric). It refuses protected roots.

```powershell
# =====================================================================
# CyberGuard SME sandbox attack simulator -- SANDBOX ONLY
# Writes/XORs files under %USERPROFILE%\CG_Test_A and CG_Test_B.
# Re-run with -Restore to reverse the XOR. Never targets system paths.
# =====================================================================
[CmdletBinding()]
param(
    [switch]$Restore
)

$ErrorActionPreference = 'Stop'

function Test-ProtectedPath {
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $roots = @(
        "$env:SystemDrive\",
        "$env:SystemRoot\",
        "${env:ProgramFiles}\",
        "${env:ProgramFiles(x86)}\"
    )
    foreach ($root in $roots) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        $normalized = [System.IO.Path]::GetFullPath($root)
        if ($full -eq $normalized.TrimEnd('\') -or
            $full.StartsWith($normalized, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

$targets = @(
    (Join-Path $env:USERPROFILE 'CG_Test_A'),
    (Join-Path $env:USERPROFILE 'CG_Test_B')
)

foreach ($target in $targets) {
    if (Test-ProtectedPath -Path $target) {
        throw "Refusing to operate on protected path: $target"
    }
}

$files = 0
foreach ($target in $targets) {
    if (-not (Test-Path -LiteralPath $target)) {
        New-Item -ItemType Directory -Path $target -Force | Out-Null
    }
    if (-not $Restore) {
        for ($i = 1; $i -le 40; $i++) {
            $path = Join-Path $target ('document_{0:D3}.txt' -f $i)
            if (-not (Test-Path -LiteralPath $path)) {
                Set-Content -LiteralPath $path -Encoding UTF8 -Value (
                    'CyberGuard SME sandbox payload {0:D3}' -f $i)
            }
        }
    }
    Get-ChildItem -LiteralPath $target -File | ForEach-Object {
        $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
        for ($j = 0; $j -lt $bytes.Length; $j++) {
            $bytes[$j] = $bytes[$j] -bxor 0x5A
        }
        [System.IO.File]::WriteAllBytes($_.FullName, $bytes)
        $files++
    }
}

$action = if ($Restore) { 'restored (XOR re-applied)' } else { 'simulated' }
Write-Host "CyberGuard SME: $action $files file(s) under $($targets -join ', ')."
```

Save the block above as `simulate_attack.ps1` in a sandbox folder, then run it from an elevated PowerShell for a realistic containment demo:

```powershell
# simulate the attack
.\simulate_attack.ps1

# reverse it afterwards
.\simulate_attack.ps1 -Restore

# optional cleanup
Remove-Item "$env:USERPROFILE\CG_Test_A", "$env:USERPROFILE\CG_Test_B" -Recurse -Force
```

### Post-install health check

Run these in PowerShell after installation and app startup:

```powershell
# 1. Machine-wide protocol registration (both schemes -> the focus helper)
(Get-ItemProperty 'HKLM:\Software\Classes\cyberguard\shell\open\command').'(default)'
(Get-ItemProperty 'HKLM:\Software\Classes\cyberguardsme\shell\open\command').'(default)'
# Expect: "C:\Program Files\CyberGuardSME\CyberGuardFocus.exe" "%1"

# 2. No stale per-user override (HKCU would win over HKLM)
Test-Path 'HKCU:\Software\Classes\cyberguard'       # expect False
Test-Path 'HKCU:\Software\Classes\cyberguardsme'    # expect False

# 3. Shared cross-account focus token ACL
icacls "$env:PROGRAMDATA\CyberGuardSME\focus_token"
# Expect BUILTIN\Users:(R) and Administrators/SYSTEM:(F); recreated each run.

# 4. Process model: launcher + 5 workers = 6 processes in a normal run
(Get-Process -Name CyberGuardSME -ErrorAction SilentlyContinue).Count
# Expect 6 (non-demo). Demo mode adds normal-activity for 7.

# 5. Recent component logs
Get-Content "$env:LOCALAPPDATA\CyberGuardSME\notifier.log" -Tail 5
Get-Content "$env:LOCALAPPDATA\CyberGuardSME\worker.log" -Tail 5
```

`focus_token` exists only while the app is running; a clean shutdown removes it. `notifier.console.log` holds the notifier's captured stdout/stderr so `notifier.log` stays a single-writer log.

### Toast / deep-link wake test

With the app running, trigger the registered protocol and confirm the elevated window is restored and the API accepted the focus request:

```powershell
Start-Process explorer.exe 'cyberguard://alerts'
Start-Sleep -Seconds 2
Select-String -Path "$env:LOCALAPPDATA\CyberGuardSME\api.log" `
  -Pattern 'POST /api/window/focus HTTP/1.1" 200' | Select-Object -Last 1
```

Use `cyberguardsme://open?tab=alerts` (or `cyberguard://open?tab=alerts`) to open a specific tab; the short `cyberguard://alerts` form still wakes the window and opens the default tab.

### Clean reset between demos

```powershell
# Stop every component (launcher included)
Get-Process -Name CyberGuardSME -ErrorAction SilentlyContinue | Stop-Process -Force

# Silent uninstall (removes Program Files + HKLM protocol keys)
Start-Process -FilePath 'C:\Program Files\CyberGuardSME\unins000.exe' `
  -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait

# Clear the first-run configuration so the wizard appears next time
Remove-Item "$env:LOCALAPPDATA\CyberGuardSME\install_config.json" `
  -Force -ErrorAction SilentlyContinue
```

### Emergency manual reconnect

If a live isolation demo leaves an adapter disabled, re-enable it from an elevated PowerShell:

```powershell
Get-NetAdapter | Format-Table Name, Status, InterfaceDescription -AutoSize
netsh interface set interface name="Ethernet0" admin=enabled
```

Replace `Ethernet0` with the disabled adapter's `Name` (often `Ethernet` or `Wi-Fi`). CyberGuard's failsafe auto-reconnect should normally restore adapters on its own; this is the manual fallback.

---

## 1. Project Overview & Security Scope

| Aspect | Summary |
|---|---|
| Product | CyberGuard SME — ransomware detection + backup recovery desktop app |
| Target OS | Windows 10 / 11 (64-bit), developed and validated on Windows 11 Pro |
| Runtime | Local Python 3.11 stack (stdlib + `watchdog`, `flask`, `windows-toasts`, `pywebview`) |
| Deployment | PyInstaller 6 onedir bundle (`dist\CyberGuardSME\CyberGuardSME.exe` + `CyberGuardFocus.exe`) + Inno Setup installer (`dist\CyberGuardSME-Setup.exe`) |
| Data | Local SQLite state store + plain snapshot folders + `%LOCALAPPDATA%\CyberGuardSME\` runtime state |
| Network control | Admin-gated live adapter isolation via `netsh` (default) or Simulated (Dry-Run), persisted per install |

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
- **Network isolation** (live by default, or simulated):
  - Persisted `network_isolation_mode` (`live` by default) and `auto_isolate_network` in `install_config.json`; switchable from the Network tab or `PATCH /api/network/mode`.
  - Adapters are discovered from `netsh interface show interface` and filtered to **Dedicated** interfaces only; loopback/internal/virtual adapters are never touched.
  - Elevation detection via `ctypes.windll.shell32.IsUserAnAdmin()` (fails safe to `False`), exposed as `is_admin` in `GET /api/status` and `GET /api/network/status` and surfaced in the UI ("Admin Ready" vs. admin-required notice).
  - In live mode, un-elevated manual isolate/restore → `POST /api/commands` returns **HTTP 403** with `requires_admin: true`; the worker also refuses with `Administrator privileges required to modify network adapters`. Simulated mode never needs elevation.
  - All `netsh` calls use list args, `shell=False`, `creationflags=subprocess.CREATE_NO_WINDOW`; disabled-adapter state persisted to `network_state.json`; reconnect restores persisted adapters (falling back to currently disabled Dedicated adapters); failsafe auto-reconnect (default via `CYBERGUARD_FAILSAFE_SECONDS` / `config.CONTAINMENT_FAILSAFE_SECONDS`).
- **Cross-account focus authentication**: the helper reads a machine-shared per-session token from `%PROGRAMDATA%\CyberGuardSME\focus_token` (ACL: `BUILTIN\Users` read, Administrators/SYSTEM full control), so a Standard User's protocol activation can wake the elevated dashboard. Failed focus requests are logged with exact status to `%LOCALAPPDATA%\CyberGuardSME\focus.log`.

### 2.4 Objective 4 — Measurement (implemented / in progress)

- Detection-latency harness (`measure_detection.py`), recovery harness (`measure_recovery.py`), false-positive ground truth (`normal_activity.py`), summaries (`tools/summarize_*.py`, `results/*.md`).

### 2.5 Standalone Windows packaging & verification (implemented)

- PyInstaller spec (`CyberGuardSME.spec`) bundles UI + hidden imports (incl. `snapshot_meta`, `windows_integration`); helper built from `CyberGuardFocus.spec` with `asInvoker`.
- Build: `.\build_exe.ps1`; installer: `installer.iss` → `dist\CyberGuardSME-Setup.exe`.
- Machine-wide registration: `HKLM\Software\Classes\cyberguard` and `cyberguardsme` point at `{app}\CyberGuardFocus.exe`; stale overriding `HKCU` keys are removed. The registered command never contains a PyInstaller `_internal\` path.
- Verification: `.\.venv\Scripts\python.exe -m pytest -q` → **378 passed**; `python test_proofs.py` → **ALL 5 PROOFS PASSED**; `node --check UI/script.js`.

### Adviser quick-status table

| Capability | Status |
|---|---|
| Multi-folder monitoring & hot reload | Implemented (guardrails, missing-folder resilience, spaces/parens-safe paths) |
| Canary tripwire + backup lock | Implemented |
| Smart backups (skip/hardlink/pin/cleanup/low-disk) | Implemented |
| Admin-gated live network isolation (`netsh`) | Implemented and VM-validated |
| Cross-account protocol focus (shared token) | Implemented |
| Machine-wide HKLM installer + helper | Implemented (PyInstaller 6 onedir) |
| Full automated suite | **378 passed**, 4 warnings |

---

## 3. End-User Guide

### 3.1 Installing

See **Download & Install (Windows 10/11 64-bit)** above. After installation, launch from the Start Menu; the dashboard opens at `http://127.0.0.1:5000/`.

**System tray persistence**: clicking `X` on the dashboard window minimizes CyberGuard SME to the Windows system tray so folder monitoring, backups, and alerts remain active in the background. Click the tray icon (or **Open CyberGuard SME**) to restore the window, or right-click the tray icon → **Exit CyberGuard SME** to stop the app completely.

### 3.2 First run and initial watched folder

- The launcher creates the backup vault and (when configured) the watched folder; a missing watched folder is skipped while others keep working (surfaced in Settings).
- Demo mode: `.\.venv\Scripts\python.exe start_system.py --demo`.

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

1. Isolate: use the network **Disconnect** action (live mode requires Administrator; simulated mode logs only).
2. Scan/clean with Microsoft Defender before restoring.
3. Re-arm decoys (`POST /api/canary/rearm`).
4. Restore a clean snapshot from the Backups tab.

### 3.6 Network isolation and running as administrator

- Most demos can use Simulated isolation (logged, no adapter change), but the installed build defaults to **live**.
- Real isolation: run CyberGuard **as Administrator** and keep the elevated launcher running; the bundled worker is started with real-disconnect permission by the launcher in the packaged build.
- Un-elevated: the UI shows the admin-required notice and attempts are rejected (`403 requires_admin`); the worker refuses real operations without elevation.
- Press **X** to keep monitoring in the tray; use the emergency reconnect steps in the toolkit if a demo adapter stays disabled.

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

Components communicate only through the shared SQLite store (`state_store.py`): `file_monitor.py` (detector), `backup_agent.py` (snapshots), `command_worker.py` (actions incl. network), `restore.py`, `api.py` (Flask), `notifier.py`, `canary.py`, `snapshot_meta.py`, `windows_integration.py`, `app_paths.py`, `focus_protocol.py` (helper), `config.py`, launcher `start_system.py`, dashboard `UI/`.

### 4.4 Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q        # verified: 378 passed, 4 warnings
.\.venv\Scripts\python.exe test_proofs.py      # ALL 5 PROOFS PASSED
node --check UI/script.js
```

### 4.5 Build release installer

```powershell
.\build_exe.ps1
```

Produces the PyInstaller 6 onedir bundle under `dist\CyberGuardSME\` (launcher `CyberGuardSME.exe` with `requireAdministrator`, helper `CyberGuardFocus.exe` with `asInvoker`, modules under `_internal\`) and the Inno Setup installer `dist\CyberGuardSME-Setup.exe`. The installer registers both URL schemes machine-wide under `HKLM` and deletes stale per-user handlers.

---

## 5. Future Updates and Roadmap

- **Broader VM lab validation**: additional live ransomware-behavior runs and adapter disconnect/reconnect cycles across Windows editions.
- **Enhanced network isolation controls**: per-adapter manual selection in the UI, smart working-adapter auto-selection (active physical/VPN vs. virtual/VMware), automatic real-disconnect enablement when launched elevated from the Start Menu.
- **Eradication handoff & incident forensics**: guided post-trip recovery checklist, one-click Microsoft Defender scan launch, read-only process/connection snapshot capture at trip time.
- **Installer & storage enhancements**: multi-folder selection in the Inno Setup wizard, configurable secondary-drive backup vault locations.
- **Windows Service / Auto-Start on Boot**: optional background Windows Service registration or user login auto-start so protection starts automatically before opening the dashboard.
- **Per-Installation Randomized Decoy Naming**: the current prototype uses static top-sorting decoy filenames for deterministic early-traversal detection and repeatable verification; a future hardening release will generate unique per-installation and per-folder decoy filenames (combining top-sorting prefixes with realistic business document names) tracked via a local decoy manifest so `file_monitor.py`, `backup_agent.py` exclusions, and `restore.py` remain synchronized against targeted signature bypass.

---

## 6. API Reference (local, no general authentication)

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
| `POST /api/window/focus`, `GET|POST /api/focus-tab` | Token-authenticated protocol focus / deep-link wake |

Focus routes require the per-session token written to `%PROGRAMDATA%\CyberGuardSME\focus_token` (ACL-restricted) and reject untrusted origins; the rest of the local API remains unauthenticated by design.

Command types: `dismiss_alert`, `resolve_alert`, `restore_snapshot`, `delete_snapshot`, `disconnect_computer`, `reconnect_computer`.

---

## 7. Canary decoy files

- Canary is **off by default** (`--enable-canary` on `file_monitor.py` / `start_system.py` or `CG_ENABLE_CANARY=1`).
- Decoy names: `!00_cg_canary_payroll.xlsx`, `!00_cg_canary_credentials.txt`, `~00_cg_canary_backup_keys.docx`; deployed in the watched folder and immediate subfolders (skipping `.git`, `__pycache__`, `.venv`).
- Tamper → immediate CRITICAL alert → Backup Lock → (auto-isolate when enabled and elevated).
- Decoys protect only the watched folder; backups skip decoy artifacts.

---

## 8. Known limitations

- File-level detection only; no process attribution.
- The general local API is unauthenticated (loopback-only); only the focus routes carry the per-session token.
- Same-machine backup storage (ransomware running as the same user could damage it).
- Live network isolation is admin-gated and validated in the lab; always keep the manual reconnect command available during a demo.
- Single machine, Windows only.
- The demo build is not code-signed; SmartScreen will warn.

---

## 9. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `ModuleNotFoundError: flask` or `watchdog` | Wrong Python used. Run `.\.venv\Scripts\python.exe start_system.py`, or activate `.venv` first. |
| `Python was not found; ... Microsoft Store` | Use Python from python.org; use `py -3.11`. |
| `.\.venv\Scripts\python.exe` not recognized | Create the venv first. |
| Launcher aborts with a config error | Port 5000 in use, watched path is a file, or backup folder inside watched folder. |
| `test_integration.py` cannot find the simulator | Run from project root; fix the hardcoded `FINAL` path. |
| Dashboard shows **Service unreachable** | API not running; check `api.log`. |
| Buttons do nothing / commands stay Waiting | Worker not running or `--db` mismatch; check `worker.log`. |
| Restore is rejected | Target outside `--restore-root`. |
| Page looks stale after a code change | Press **Ctrl+F5**. |
| First snapshot looks contaminated | `.locked` files in watched folder at start; clean and restart. |
| Toast does not appear during a demo | Windows Do Not Disturb is on; disable it (see the live-demo tip). |
| Deep link opens a browser instead of the app | Check `HKLM` protocol commands and remove stale `HKCU` keys (health check above); verify `focus.log`. |
| Focus returns 403 | Shared `focus_token` missing/stale or wrong origin; restart the app and re-run the health check. |
| Adapter stays disabled after a demo | Use the emergency manual reconnect command in the toolkit. |
| Antivirus quarantines the simulator | Expected risk; do not silently disable protection. |

---

## 10. Testing, measurements, and historical notes

- Full suite: **378 passed, 4 warnings** (`.\.venv\Scripts\python.exe -m pytest -q`); the warnings are pre-existing `PytestReturnNotNoneWarning` entries in `test_artifacts/`.
- Proof harness: **ALL 5 PROOFS PASSED** (`python test_proofs.py`).
- UI syntax: `node --check UI/script.js`.
- Manual end-to-end flow (baseline → attack → suspect snapshot → false alarm → clean snapshot → restore → live disconnect/reconnect → restart) is covered by the demo toolkit above; measurement tables and raw outputs live in `results/`.
- Objective 4 measurement summaries: `results/detection_n10_summary.md`, `results/recovery_summary.md`, `results/grace_mode_summary.md`, `results/evidence_mode_summary.md`, `results/summary_*.md`.

---

## 11. Project layout

```
config.py             shared settings
app_paths.py          path/guardrail resolution, focus token helpers (%LOCALAPPDATA%\CyberGuardSME\)
file_monitor.py       detector
backup_agent.py       versioned backups (smart)
restore.py            restore logic
command_worker.py     command execution incl. network isolation
api.py                Flask JSON API + UI hosting
notifier.py           Windows toast notifications
canary.py             canary decoy logic
snapshot_meta.py      snapshot metadata + dedup accounting
state_store.py        SQLite state
windows_integration.py  WinReg / focus / deep links
focus_protocol.py     non-elevated CyberGuardFocus.exe helper
start_system.py       launcher and supervisor
seed_demo_data.py / reset_demo.py
requirements.txt, requirements-build.txt
CyberGuardSME.spec, CyberGuardFocus.spec, build_exe.ps1, installer.iss
UI/                   dashboard (HTML/CSS/JS)
tests: test_*.py, test_artifacts/*.py
results/              saved raw test outputs / measurements
```

---

## 12. Quick reference commands

```powershell
# start (demo)
.\.venv\Scripts\python.exe start_system.py --demo

# force a snapshot now
Invoke-RestMethod -Method Post http://127.0.0.1:5000/api/backup/now

# status (includes is_admin)
Invoke-RestMethod http://127.0.0.1:5000/api/status

# verify the release installer
(Get-FileHash .\CyberGuardSME-Setup.exe -Algorithm SHA256).Hash
```
