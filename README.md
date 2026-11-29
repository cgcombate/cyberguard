# CyberGuard SME

**A Ransomware Detection and Automated Backup-Recovery System for Small and Medium Enterprises**
IAS101 capstone project. Windows target. Validated with *simulated* ransomware in an isolated lab.

> **Status: working prototype.** The backend modules (detector, backup, restore, command worker, API, state store) are built and tested in simulation. The dashboard is connected to the live API and is still being verified. This is not a finished product, and Objective 4 measurements are still in progress.

---

## 1. What it does

| Objective | What the system does |
|---|---|
| 1. Early detection | Watches a folder and flags ransomware-like bursts using **speed** (many file changes in a 10 s window by default), **file-type funneling** (changes concentrated in few extensions), and **write entropy** (encrypted data looks random). |
| 2. Versioned backups | Takes incremental, versioned snapshots on an interval. Each snapshot has an `index.csv`; a restore rebuilds the full file set from it. |
| 3. Alert and response | Stores alerts, shows them on the dashboard, and lets the owner dismiss a false alarm, restore files, or request a network disconnect (simulated by default). |
| 4. Measurement | Test tools record detection time, false-positive behavior, and recovery time. See section 7. |

A snapshot taken while an alert is active is marked **suspect** (shown as "Possibly affected"), so you know it may contain damaged files.

## 2. How it fits together

Everything runs **locally on one machine**. The dashboard is only a web page served by the local API; closing the browser does not stop detection or backups.

```
file_monitor.py ──┐                       ┌── api.py (Flask, 127.0.0.1:5000) ── Dashboard (UI/)
backup_agent.py ──┼──►  SQLite state  ◄───┤
command_worker.py ┘   (state_store.py)    └── reads/writes only the database
```

- The components never call each other directly. They read and write one shared SQLite database (WAL mode, retry on locks).
- The dashboard sends commands through `POST /api/commands`; `command_worker.py` carries them out.
- Backups are **plain folders on local disk** (`backups/backup_YYYYMMDD_HHMMSS`). The database stores only metadata about them.

## 3. Requirements

### 3.1 Machine and operating system

| Item | Requirement |
|---|---|
| OS | Windows 10 or Windows 11, 64-bit. Developed and validated on Windows 11 Pro (build 26200). |
| Python | 64-bit **Python 3.11**; validated on **3.11.9**. Python 3.15 fails while installing `windows-toasts==1.3.1`, so use 3.11. |
| pip and venv | Included with the python.org installer. |
| Browser | Current Edge, Chrome, or Firefox. The dashboard is served locally; no internet is needed at runtime. |
| Disk | Free space for the project, the watched folder, and backups. The first snapshot copies the whole watched folder; later snapshots copy only changed files. Allow at least 2× the watched-folder size plus room for history. |
| Path | A short local NTFS path such as `C:\cyberguard`. Avoid OneDrive-synced folders, network shares, and very long paths. Spaces in the path are fine. |
| Port | `5000` free on `127.0.0.1`. If it is taken, change `API_PORT` in `config.py`. |
| Permissions | Normal user write access to the project folder. Administrator rights are only needed for real network disconnect; normal and demo use do not need them. |
| Antivirus | May quarantine the attack simulator because it writes random data and renames files. Use an isolated lab machine; do not silently disable protection. |

- Install 64-bit **Python 3.11+** from the standard [python.org](https://www.python.org/downloads/windows/) installer on Windows. Do not use Microsoft Store (MSIX) Python: its MSIX package identity overrides custom taskbar icons with the default Python logo and can interfere with PyInstaller builds.

### 3.2 Python packages

`requirements.txt` is the authoritative list:

| Package | Version | Used by | Notes |
|---|---|---|---|
| `watchdog` | `>=4.0.0` (tested `7.1.0`) | `file_monitor.py` | Filesystem events. |
| `flask` | `>=3.0` (tested `3.1.3`) | `api.py` | JSON API and dashboard hosting. |
| `pytest` | `>=8.0` (tested `9.2.0`) | Test suite only | Not needed to run the system. |
| `windows-toasts` | `==1.3.1` (pinned) | `notifier.py` | Native Windows desktop notifications. |

Versions verified in a fresh clone on 17 Nov 2026.

Everything else is the Python standard library (`sqlite3`, `subprocess`, `urllib`, etc.). Windows' built-in `netsh` is used to list network adapters. No Node.js, database server, or cloud service is required.

### 3.3 What a fresh clone does not contain

The repository intentionally excludes generated and local files (see `.gitignore`): `.venv/`, `*.db`, `*.log`, `backups/`, `restored*/`, `test folder/`, `activity_log.csv`, `backup_log.csv`, `adapters.json`, and the generated fixture folders under `test_artifacts/`. The small test scripts in `test_artifacts/*.py` are tracked.

- `test folder/` is the watched demo folder. `start_system.py` creates it on first run; `seed_demo_data.py` creates and fills it with demo files.
- `backups/` is created by the backup agent.
- `adapters.json` is written by the command worker.
- `test_artifacts/` contains the detector, backup, evidence-mode, grace-mode, recovery, and SHA-256 unit tests and the analysis/simulation scripts. The `.py` scripts are tracked in git, so a fresh clone runs all 63 tests and all pass (`63 passed`). The large generated fixture folders (`stress_test*/`, `test_workspace*/`, about 244 MB) are ignored and are recreated by the stress scripts when needed. The manual attack simulator is tracked at the project root as `simulate_attack.py` (section 7.5).

Do not copy `.venv/`, `*.db`, or logs between machines. Rebuild the environment and start with a clean database.

## 4. Setup on another machine

These steps assume PowerShell and the project at `C:\cyberguard`. Replace the path if yours differs, and run every command from the project folder. The examples call the virtual environment's Python directly, so activating the environment is optional.

1. **Install Python 3.11.** Install 64-bit Python 3.11 from [python.org](https://www.python.org/downloads/windows/) and tick **Add python.exe to PATH**. This project is tested on **3.11.9**; Python 3.15 fails while installing `windows-toasts==1.3.1`, so use 3.11. Verify:

   ```powershell
   py --version
   py -m pip --version
   ```

   On a fresh Windows machine, typing `python` often runs a Microsoft Store shortcut instead of a real Python. The symptom is: `Python was not found; run without arguments to install from the Microsoft Store, or disable this shortcut from Settings > Apps > Advanced app settings > App execution aliases.` Install Python from python.org (tick Add python.exe to PATH), then use `py -3.11`, or turn off the `python.exe` and `python3.exe` app execution aliases in Settings. If creating the virtual environment fails, every later command that starts with `.\.venv\Scripts\python.exe` fails with 'The term ... is not recognized'. That is a follow-on error; fix the first failure.

2. **Clone the repository.** `master` includes the tracked attack simulator `simulate_attack.py` and the `test_artifacts/*.py` test scripts:

   ```powershell
   git clone https://github.com/cgcombate/cyberguard.git C:\cyberguard
   cd C:\cyberguard
   ```

   The large generated fixture folders under `test_artifacts/` are not in the clone and are not needed for the demo or the 32 unit tests.

3. **Create the virtual environment.**

   ```powershell
   py -3.11 -m venv .venv
   ```

   Do not create the venv with Python 3.15, and do not copy `.venv` from another machine.

4. **Activate the environment (optional).**

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, skip it and call `.\.venv\Scripts\python.exe` directly in every later command.

5. **Install the dependencies.**

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   python -m pip check
   ```

6. **Run the tests.**

   ```powershell
   python -m pytest -q
   ```

   A fresh clone collects **63 tests** and all 63 pass (`63 passed`): detection, evidence modes, grace mode, recovery, SHA-256 verification, and the API/integration/notifier tests in `test_artifacts\`. The large generated fixture folders under `test_artifacts\` (about 244 MB) are not in git; the stress scripts recreate them if needed.

7. **Start the system.**

   ```powershell
   python start_system.py
   ```

   On first run the launcher creates `test folder\` (the watched folder) and `backups\`, then passes config validation, starts `api`, `worker`, `monitor`, `backup`, and `notifier`, waits for **API is ready**, and opens **http://127.0.0.1:5000/**. Press **Ctrl+C** to stop everything. Demo mode (seeds demo files and starts background normal activity) is:

   ```powershell
   python start_system.py --demo
   ```

   All default paths in `config.py` are relative to the project folder, so moving the project does not require path edits. To use a different watched folder, backup destination, restore folder, database, interval, or port, edit `config.py` (section 5.1).

8. **Confirm it works.** From a second PowerShell window:

   ```powershell
   Invoke-RestMethod http://127.0.0.1:5000/api/status | ConvertTo-Json -Depth 5
   ```

   Expect `active_alerts` to be `0`, the components to have recent `last_seen` values, and the dashboard to show **Protected**. The first backup runs immediately and appears in `backups/` within a few seconds; later snapshots run every `BACKUP_INTERVAL_MINUTES` (5 minutes by default). Each component writes its own log in the project folder: `api.log`, `worker.log`, `monitor.log`, `backup.log`, and `notifier.log`.

   To stop cleanly, press **Ctrl+C** once and wait for **All components stopped**. Then confirm port 5000 is free:

   ```powershell
   Get-NetTCPConnection -LocalPort 5000 -State Listen -ErrorAction SilentlyContinue
   ```

   No output means the port is free.

9. **Pass `--db` when running tools by hand.** The launcher uses `cyberguard_demo.db` (`config.DATABASE_PATH`), but standalone tools default to `cyberguard.db` (`state_store.DEFAULT_DB`). Without `--db`, a hand-run tool reads or writes a different database than the launcher. For example:

   ```powershell
   python simulate_attack.py "test folder" --yes --db cyberguard_demo.db
   python api.py --db cyberguard_demo.db
   python command_worker.py --db cyberguard_demo.db --restore-root .
   python file_monitor.py "test folder" --db cyberguard_demo.db
   ```

10. **Respect the restore boundary and the destructive scripts.** Restores are limited to `--restore-root`: the launcher passes the project folder, and `command_worker.py` rejects any restore target outside it. The attack and seed/reset scripts are destructive and must only be run against a demo folder: `seed_demo_data.py` and `reset_demo.py` delete every file in the watched folder, and `simulate_attack.py` creates and renames files there. Never point them at real data.

    After an attack test, reset the watched folder to a clean seeded baseline:

    ```powershell
    python reset_demo.py
    ```

    For a completely fresh start, stop the system and delete the generated state:

    ```powershell
    Remove-Item -Force cyberguard_demo.db* -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force backups, restored, "test folder" -ErrorAction SilentlyContinue
    python seed_demo_data.py
    ```

    `restored_backup_*` folders are optional copies from earlier restore tests and can be removed too if you do not need them.

11. **Optional: run the scripted tests.** `test_integration.py` needs `test_artifacts/simulate_test_activity.py`, which is tracked in git. `test_integration.py` and `test_proofs.py` currently hardcode the original project path near the top of each file:

    ```python
    FINAL = r"C:\Users\caitl\Documents\Diko UB\26-27 1st\IAS101\final"
    ```

    On another machine, change that line to your project folder, for example:

    ```python
    from pathlib import Path
    FINAL = str(Path(__file__).resolve().parent)
    ```

    The main system (`start_system.py` and all components) has no hardcoded absolute paths.

## 5. Running the system

From the project folder, with the virtual environment created (section 4):

```powershell
.\.venv\Scripts\python.exe start_system.py          # API, command worker, file monitor, backup agent, notifier
.\.venv\Scripts\python.exe start_system.py --demo   # also seeds demo files and runs background "normal activity"
```

If the venv is activated, plain `python start_system.py` works too. Do not run the system with a different system-wide Python unless it has the packages from `requirements.txt`.

The launcher validates `config.py`, starts the components, opens the dashboard at **http://127.0.0.1:5000/**, and restarts a crashed component up to 5 times. Each component writes its own log (`api.log`, `worker.log`, `monitor.log`, `backup.log`, `notifier.log`). Press **Ctrl+C** to stop everything.

The launcher creates the watched folder (`test folder`) and the backup destination (`backups`) before config validation if they do not exist. `--demo` then seeds files into the watched folder.

`--demo` will ask before starting backups if the watched folder already contains `.locked` or high-entropy files (a contaminated baseline). Answer `n`, run `reset_demo.py`, and restart.

### 5.1 Settings (`config.py`)

| Setting | Default | Meaning |
|---|---|---|
| `WATCHED_FOLDER` | `test folder` | Folder monitored for ransomware-like activity |
| `BACKUP_DESTINATION` | `backups` | Where snapshots are written (must be outside the watched folder) |
| `RESTORE_TARGET` | `restored` | Default safe restore location |
| `RESTORE_ROOT` | project folder | Restores may only write inside this folder |
| `DATABASE_PATH` | `cyberguard_demo.db` | Shared SQLite state store |
| `BACKUP_INTERVAL_MINUTES` | `5` | Minutes between backup runs |
| `API_PORT` | `5000` | Dashboard and API port |
| `MONITOR_STALE_SECONDS` | `15` | Heartbeat age after which protection shows as off |

The detector's shipped defaults come from `file_monitor.py`; `start_system.py` passes only the watched folder and `--db`, so these defaults apply unless they are overridden. Some measurements used a tuned configuration instead.

| Detector setting | Shipped default | Tuned config used in some measurements |
|---|---|---|
| Window | 10 s | 2 s |
| Event threshold | 15 events | 10 events |
| Max extensions | 3 | 3 |
| Entropy threshold | 7.5 | 7.5 |

## 6. Dashboard

| Page | Shows |
|---|---|
| Home | Overall status (Protected / Active alert / Protection off / Service unreachable), last backup, next backup due, active alerts, recent activity |
| Alerts | Active alerts with **false alarm**, **recover files**, and **disconnect** actions; alert history |
| Backups | Total, last, and possibly-affected counts; list of snapshots with **Restore this backup** |
| Notifications | History of commands and their results (Waiting / Running / Done / Failed) |

Status rules: an active alert is red; a file-monitor heartbeat older than 15 seconds (compared against server time) shows **Protection is off**; an unreachable API shows an error state and keeps retrying every 3 seconds.

**Disconnect is simulated by default.** Real network disconnection needs `--allow-real-disconnect` on the command worker, an `interface` in the payload, and Administrator rights. Keep it simulated unless you have a safe way to recover.

## 7. Testing guide

Run these from the project folder with the venv Python. Paste or save the **raw output**; do not rely on summaries. If the venv is not activated, replace `python` with `.\.venv\Scripts\python.exe`.

### 7.1 Automated tests

```powershell
python -m pytest -q
python test_integration.py 2>&1 | Tee-Object results\integration_run.txt
python test_proofs.py       2>&1 | Tee-Object results\proofs_run.txt
```

No `pytest.ini` is required; the tests add the project folder to `sys.path` themselves. Run pytest from the project root and check the printed pass count yourself. A fresh clone runs **63 tests** and all 63 pass (`63 passed`): detection, evidence modes, grace mode, recovery, SHA-256 verification, plus the API/integration/notifier tests.

`test_integration.py` requires the tracked `test_artifacts/simulate_test_activity.py`, and both scripted test files currently hardcode the original project path. See section 4, step 11, before running them on another machine.

`test_integration.py` runs the full loop: attack → exactly one alert → suspect snapshot during the alert → dismiss via the API → clean snapshot → restore → simulated disconnect → standalone tests still pass without `--db`. `test_proofs.py` covers database lock handling, alert dedupe, detection latency impact of DB writes, and restore-path validation.

### 7.2 Manual end-to-end test on the dashboard

1. Start with a clean watched folder (no `.locked` files). Run `python start_system.py`.
2. **Baseline.** Open the dashboard, press **Ctrl+F5**, open **F12 → Console**. Expect **Protected** and no red errors. Leave Backups open for a minute: no flicker, no duplicate rows.
3. **Attack.** In a second terminal:
   ```powershell
   .\.venv\Scripts\python.exe simulate_attack.py "test folder" --yes --db cyberguard_demo.db
   ```
   Expect a red **Active alert** within about 3 seconds and a toast. The script prints `ALERT CONFIRMED` when the monitor has recorded the alert. It creates 20 files and renames them to `.locked`, so clean the folder afterwards with `--cleanup-only` (or `python reset_demo.py`).
4. **Suspect snapshot.** Wait for the next backup (up to 5 minutes). Expect it marked **Possibly affected**.
5. **False alarm.** On Alerts, click **This is a false alarm**, confirm. Notifications should show **Done**; active alerts return to 0. If it shows **Failed**, the worker's message explains why.
6. **Clean snapshot.** After dismissal, the next backup should not be marked possibly affected.
7. **Restore.** On Backups, click **Restore this backup** on a clean snapshot, choose the safe folder, and click **Restore**. Compare the restored files against the snapshot. Pressing Esc or Cancel must send nothing.
8. **Disconnect (simulated).** Use Disconnect on an alert. The result must say it was simulated and no network change should occur.
9. **Process restart.** Kill the monitor and watch the launcher restart it:
   ```powershell
   Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*file_monitor.py*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
   ```
10. **Stale-heartbeat rule.** The launcher restarts the monitor within seconds, so to see **Protection is off** run the components yourself (three terminals), then close the monitor and wait about 15 seconds:
    ```powershell
    python api.py --db cyberguard_demo.db
    python command_worker.py --db cyberguard_demo.db --restore-root .
    python file_monitor.py "test folder" --db cyberguard_demo.db
    ```

### 7.3 Objective 4 measurements

Repeat each measurement about 10 times and report the **median and range**, not a single run. Record the machine's CPU, RAM, disk type (SSD/HDD), Windows and Python versions, and antivirus for every set.

| Measurement | How | Where the numbers come from |
|---|---|---|
| Detection time | Run a simulated attack with `--db`, from a clean folder, with the monitor running; or use `measure_detection.py` (section 7.4) | Attack start time vs. `detected_at` in `GET /api/alerts`; also `activity_log.csv` and `analyze_log.py` |
| False-positive rate | Run `normal_activity.py` (try `--benign-heavy`) with no attack, then repeat with an attack running | Ground-truth CSV from `normal_activity.py` vs. the alerts table |
| Recovery time | Restore snapshots of different data sizes | `Restored N file(s) ... MB` line from the worker, plus measured wall-clock time |
| Backup time | Snapshots of different data sizes | `duration_sec` on each snapshot (`GET /api/snapshots`) |

Detection results, N=10 per scenario and config (recovery results are in section 7.3.1). Measured 9-16 Nov 2026; summarized 20 Nov 2026 by `tools/summarize_detection_n10.py`. The full source inventory and notes are in `results/detection_n10_summary.md`.

**MISS definition:** no alert within 15 s after the attack ends (the harness `--timeout` default). `latency_s` is `t_start` to `detected_at`; latency medians and ranges are over HIT rows only. Control rows have blank latency by design. `files_affected_at_detection` medians are over HIT rows for attacks and over FALSE_ALARM rows for controls.

**Attack scenarios.** Sources: `results/n10/detection_smoke_20261109_094105.csv` (tuned 2s/10; git `7310ec1`); `results/n10/detection_smoke_20261109_100550.csv` (launcher defaults; git `a55d69e`); `results/n10_bcopy/detection_smoke_20261116_173039.csv` (tuned 2s/10; git `178d02c`); `results/n10_bcopy/detection_smoke_20261116_183120.csv` (launcher defaults; git `178d02c`); `results/n10_bcopy/detection_smoke_20261116_192734.csv` (tuned 2s/10; git `178d02c`); `results/n10_bcopy/detection_smoke_20261116_194412.csv` (launcher defaults; git `178d02c`).

| Scenario | Tuned hits | Tuned misses | Tuned latency median (range), s | Tuned files affected (median) | Launcher hits | Launcher misses | Launcher latency median (range), s | Launcher files affected (median) |
|---|---|---|---|---|---|---|---|---|
| `naive` | 10/10 (100.0%) | 0/10 (0.0%) | 0.236 (0.212-0.290) | 3 | 10/10 (100.0%) | 0/10 (0.0%) | 0.388 (0.328-0.467) | 4 |
| `slow_250ms` | 10/10 (100.0%) | 0/10 (0.0%) | 0.623 (0.611-0.688) | 3 | 10/10 (100.0%) | 0/10 (0.0%) | 0.988 (0.937-1.220) | 4 |
| `slow_500ms` | 10/10 (100.0%) | 0/10 (0.0%) | 1.114 (1.033-1.137) | 3 | 10/10 (100.0%) | 0/10 (0.0%) | 1.738 (1.668-1.744) | 4 |
| `slow_1000ms` | 0/10 (0.0%) | 10/10 (100.0%) | - | - | 10/10 (100.0%) | 0/10 (0.0%) | 3.242 (3.189-3.246) | 4 |
| `few_files` | 10/10 (100.0%) | 0/10 (0.0%) | 0.214 (0.172-0.238) | 3 | 8/10 (80.0%) | 2/10 (20.0%) | 0.389 (0.341-0.408) | 4 |
| `no_rename` | 10/10 (100.0%) | 0/10 (0.0%) | 0.211 (0.209-0.225) | 5 | 10/10 (100.0%) | 0/10 (0.0%) | 0.367 (0.313-0.385) | 8 |
| `mixed_types` | 0/10 (0.0%) | 10/10 (100.0%) | - | - | 0/10 (0.0%) | 10/10 (100.0%) | - | - |
| `with_noise` | 0/10 (0.0%) | 10/10 (100.0%) | - | - | 0/10 (0.0%) | 10/10 (100.0%) | - | - |
| `bcopy_gap0` | 2/10 (20.0%) | 8/10 (80.0%) | 3.283 (3.104-3.463) | 20 | 0/10 (0.0%) | 10/10 (100.0%) | - | - |
| `bcopy_gap2` | 10/10 (100.0%) | 0/10 (0.0%) | 0.224 (0.213-0.967) | 3 | 1/10 (10.0%) | 9/10 (90.0%) | 10.837 (10.837-10.837) | 20 |
| `bcopy_gap5` | 10/10 (100.0%) | 0/10 (0.0%) | 0.214 (0.163-0.914) | 3 | 5/10 (50.0%) | 5/10 (50.0%) | 10.454 (7.867-11.388) | 20 |
| `bcopy_gap12` | 10/10 (100.0%) | 0/10 (0.0%) | 0.214 (0.162-0.236) | 3 | 8/10 (80.0%) | 2/10 (20.0%) | 1.542 (0.243-6.918) | 16.5 |
| `bcopy_long_gap0` | 10/10 (100.0%) | 0/10 (0.0%) | 2.004 (1.987-2.064) | 22.5 | 9/10 (90.0%) | 1/10 (10.0%) | 13.669 (10.004-18.662) | 149 |
| `bcopy_long_gap5` | 10/10 (100.0%) | 0/10 (0.0%) | 0.213 (0.211-0.965) | 3 | 10/10 (100.0%) | 0/10 (0.0%) | 8.857 (5.029-18.596) | 97 |

**Control scenarios.** Sources: `results/n10/detection_smoke_20261109_103710.csv` (tuned 2s/10; git `a55d69e`); `results/n10/detection_smoke_20261109_105511.csv` (launcher defaults; git `a55d69e`); `results/n10/detection_smoke_20261111_105944.csv` (tuned 2s/10; git `6802fbd`); `results/n10/detection_smoke_20261111_110431.csv` (launcher defaults; git `6802fbd`); `results/n10_bcopy/detection_smoke_20261116_173039.csv` (tuned 2s/10; git `178d02c`); `results/n10_bcopy/detection_smoke_20261116_183120.csv` (launcher defaults; git `178d02c`).

| Scenario | Tuned false alarms | Tuned correct none | Tuned files affected on false alarm (median) | Launcher false alarms | Launcher correct none | Launcher files affected on false alarm (median) |
|---|---|---|---|---|---|---|
| `idle` | 0/10 (0.0%) | 10/10 (100.0%) | - | 0/10 (0.0%) | 10/10 (100.0%) | - |
| `normal_only` | 0/10 (0.0%) | 10/10 (100.0%) | - | 0/10 (0.0%) | 10/10 (100.0%) | - |
| `compressed_bulk` | 10/10 (100.0%) | 0/10 (0.0%) | 5 | 10/10 (100.0%) | 0/10 (0.0%) | 8 |
| `benign_heavy_only` | 0/10 (0.0%) | 10/10 (100.0%) | - | 0/10 (0.0%) | 10/10 (100.0%) | - |
| `copy_jpg` | 10/10 (100.0%) | 0/10 (0.0%) | 4 | 10/10 (100.0%) | 0/10 (0.0%) | 5 |
| `copy_mixed` | 0/10 (0.0%) | 10/10 (100.0%) | - | 0/10 (0.0%) | 10/10 (100.0%) | - |

`copy_jpg` and `copy_mixed` are the 11 Nov N=10 controls. They are included because they are final N=10 data; section 7.4 does not currently describe these two scenario names.

**Observed weak spots (from the CSV outcomes only):**
- `slow_1000ms`: tuned 2s/10: 0/10 (0.0%) HIT; launcher defaults: 10/10 (100.0%) HIT.
- `few_files`: tuned 2s/10: 10/10 (100.0%) HIT; launcher defaults: 8/10 (80.0%) HIT.
- `mixed_types`: tuned 2s/10: 0/10 (0.0%) HIT; launcher defaults: 0/10 (0.0%) HIT.
- `with_noise`: tuned 2s/10: 0/10 (0.0%) HIT; launcher defaults: 0/10 (0.0%) HIT.
- `bcopy_gap0`: tuned 2s/10: 2/10 (20.0%) HIT; launcher defaults: 0/10 (0.0%) HIT.
- `bcopy_gap2`: tuned 2s/10: 10/10 (100.0%) HIT; launcher defaults: 1/10 (10.0%) HIT.
- `bcopy_gap5`: tuned 2s/10: 10/10 (100.0%) HIT; launcher defaults: 5/10 (50.0%) HIT.
- `bcopy_gap12`: tuned 2s/10: 10/10 (100.0%) HIT; launcher defaults: 8/10 (80.0%) HIT.
- `bcopy_long_gap0`: tuned 2s/10: 10/10 (100.0%) HIT; launcher defaults: 9/10 (90.0%) HIT.
- `compressed_bulk`: tuned 2s/10: 10/10 (100.0%) false alarms; launcher defaults: 10/10 (100.0%) false alarms.
- `copy_jpg`: tuned 2s/10: 10/10 (100.0%) false alarms; launcher defaults: 10/10 (100.0%) false alarms.
- Not re-tested here: a 30-second alert cooldown can suppress a second attack soon after the first.

**Superseded claims.** The earlier 0.2 s figure was a pre-`--db` naive-attack measurement and is not the final result; the N=10 medians above replace it. The final N=10 set does not include a 5 s window, so the old claim that 5 s "diluted the signal and missed the attack" is not confirmed by these runs; the shipped 10 s window hit `slow_1000ms` 10/10, while tuned 2 s/10 missed it 10/10.

### 7.3.1 Recovery results (RQ2)

Measured on 20 Nov 2026 with `measure_recovery.py`: 10 runs per scenario, each against a fresh temporary watched folder, snapshot store, and database. The machine was the same one described in section 3.1 (AMD Ryzen 5 4600G, 15.37 GB RAM, Windows 11 build 26200, Python 3.11.9). Other applications were running during the measurement. Every number below is regenerated from the named CSVs by `tools/summarize_recovery.py`; the same tables are written to `results/recovery_summary.md`.

**Baseline note:** These 20 Nov results use `backup_agent.py` `82017694c846` and reflect the **pre-SHA-256 baseline**. The harness did its own SHA-256 comparison of source and restored files; neither the optional snapshot hash manifest nor the flag-gated restore verification existed in that build. The SHA-256 feature is documented in section 7.3.2.

**Main scenarios** — source `results/recovery_20261120_101210.csv` (`backup_agent.py` `82017694c846`)

| Scenario | Files | File size | Runs | Snapshot median (range), s | Restore median (range), s |
|---|---|---|---|---|---|
| `files10` | 10 | 10 KB | 10 | 0.073 (0.062-0.096) | 0.080 (0.053-0.102) |
| `files100` | 100 | 10 KB | 10 | 0.603 (0.512-0.757) | 0.763 (0.685-0.926) |
| `files1000` | 1000 | 10 KB | 10 | 7.110 (6.681-7.685) | 7.931 (6.934-8.814) |
| `big100` | 100 | 1 MB | 10 | 0.824 (0.733-0.936) | 0.970 (0.908-1.272) |

Integrity counters, constant across the 10 runs — source `results/recovery_20261120_101210.csv`

| Scenario | Restored hash match | Lost vs pre-attack | Size-only match | `.locked` left after restore | Copy warnings |
|---|---|---|---|---|---|
| `files10` | 10/10 | 1 (expected 1) | 9/10 | 10 | 0 |
| `files100` | 100/100 | 10 (expected 10) | 95/100 | 100 | 0 |
| `files1000` | 1000/1000 | 100 (expected 100) | 950/1000 | 1000 | 0 |
| `big100` | 100/100 | 10 (expected 10) | 95/100 | 100 | 0 |

Restore was correct in every run: each restored file's SHA-256 equalled the snapshot-time SHA-256. "Lost vs pre-attack" is the number of files edited after the snapshot; the restore reverts them to snapshot content by design, so it equals the expected post-snapshot edits. "Size-only match" is lower than the file count because some in-place edits kept the original size; a size-only check would have accepted 5 of the 100 `files100` and `big100` files and 50 of the 1000 `files1000` files even though their content changed.

**Incremental chain** — source `results/recovery_extra_20261120_111328.csv` (chain100 rows, `backup_agent.py` `82017694c846`)

| Runs | Copies (backup 1/2/3) | Snapshots | Latest restore matched state 2 | Point-in-time restore matched state 1 | Snapshot 2 only changed files |
|---|---|---|---|---|---|
| 10 | 100/10/10 | 3 | 100/100 | 100/100 | true |

The first backup copied all 100 files; backups 2 and 3 copied only the 10 changed files each. The latest restore reproduced state 2 for 100/100 files, and restoring snapshot 2 reproduced state 1 for 100/100. Median backup wall times were 1.317 s (1.206-1.832) / 0.704 s (0.572-1.025) / 0.691 s (0.632-0.947); the latest restore took 0.722 s median (0.670-0.970) and the point-in-time restore 0.774 s (0.695-1.075). The extra CSV has no `snapshot_duration_s` column, so backup wall times are reported instead.

**Locked files during backup 2** — baseline source `results/recovery_extra_20261120_111328.csv` (lock100 rows, `backup_agent.py` `82017694c846`); post-fix source `results/recovery_extra_20261120_114640.csv` (`backup_agent.py` `bcb2ab771d21`)

| Build | `backup_agent.py` | Runs | Copies (backup 1/2) | Snapshots | Backup 2 copy warnings | Restored (failed) | Locked edited restored old / current | Locked new in snapshot / restored | Restore reported warning |
|---|---|---|---|---|---|---|---|---|---|
| Baseline (pre-fix) | `82017694c846` | 10 | 100/5 | 2 | 10 | 100 (failed 0) | 5 / 0 | false / 0 | false |
| Post-fix | `bcb2ab771d21` | 10 | 100/5 | 2 | 10 | 100 (failed 0) | 5 / 0 | false / 0 | false |

The counters are identical before and after the fix; only the `backup_agent.py` build and the wall times differ. Backup 2 copied 5 files and logged 10 copy warnings in both builds. Five edited files that were locked during backup 2 were restored as their older snapshot-1 version (old/current = 5/0); the five new locked files were in no snapshot and were not restored. The fix makes the failed copies visible (`files_failed`, `failed_files.txt`, dashboard badge) and `restore.py` prints an incomplete-snapshot warning, but it does not recover the locked bytes. The `Restore reported warning` column stays `false` because the harness counts only `MISSING`, `FAILED`, and `SIZE MISMATCH` lines, not that incomplete-snapshot warning. The extra CSV has no `snapshot_duration_s` or `restore_wall_s` column for lock100; backup 2 wall time is reported instead. Restore wall time was printed only to stdout, and the post-fix stdout was not saved, so no lock100 restore time is reported.

**Known limitations (RQ2):**
- Files held open with a Windows share-mode lock cannot be copied without Volume Shadow Copy (VSS). The current build only makes those failures visible; it does not back up the locked version.
- Size-only comparison cannot detect same-size content changes. The harness records `size_only_matching` to show exactly what such a check would miss.
- Restore leaves `.locked` files in place. It writes snapshot content but does not delete the ransomware's renamed files.
- Snapshots are never pruned. There is no retention policy, so the backup folder grows until it is cleaned manually.
- Backups were written to the same drive as the watched folder, with no background load from `normal_activity.py`. The times are a quiet-machine baseline, not a concurrent-workload result.
- All runs used one machine and Python 3.11.9.
- Other applications were running during the measurement, so the times include normal desktop load.

### 7.3.2 Grace mode and SHA-256 restore verification

**Detection grace mode (merge `570ccb3`).** `file_monitor.py` accepts `--evidence-mode` with values `all` (default), `high_entropy`, and `high_entropy_grace`, plus `--grace-seconds` (default `2.0`). `CG_EVIDENCE_MODE` is an alternative to the flag. Grace mode suppresses MODIFIED events on paths created within the grace window (renames always count as evidence). It is **off by default**: `start_system.py` starts the monitor without these flags, so the live stack runs `evidence_mode="all"`. The frozen N=10 screening in `results/grace_mode_summary.md` (git `8673918`, grace `2.0 s`) found: criterion (a) **PASS** — 0/10 false alarms for all six controls under `+hg` in both configs; criterion (b) **FAIL** — `slow_500ms` 0/10 vs 10/10 baseline (tuned) and `few_files` 0/10 vs 10/10 tuned / 8/10 launcher; criterion (c) **PASS** — `no_rename`, `mixed_types`, `with_noise` and all six `bcopy_*` scenarios at 10/10 under `+hg`.

**SHA-256 snapshot hashing and restore verification (commit `f5ab4e8`).** `backup_agent.py --sha256` or `CG_ENABLE_SHA256` writes a per-snapshot `hashes.csv` manifest (header `["rel_path","sha256"]`, sorted, atomic via `hashes.tmp`). `restore.py --verify-sha256` or `CG_VERIFY_SHA256` verifies each restored file against that manifest after the size check; mismatches print `HASH MISMATCH: <path>` and are counted as failures. Both are **OFF by default** (`write_hashes=False`, `verify_hashes=False`), and neither the launcher nor the dashboard/command-worker path enables them. `index.csv` is unchanged: its header remains exactly `["rel_path","size","mtime"]`.

**N=10 SHA-256 benchmark (branch `measure-sha256`, commit `89477b3`, 25 Nov 2026).** Measured on the same machine with `measure_recovery.py --hash` / `--verify`; the CSVs and MD reports are `results/recovery_sha_20261125_*.csv` and `results/recovery_20261125_*.csv` on that branch. Median, with min–max range in parentheses:

| Scenario | Snapshot OFF | Snapshot ON | Restore OFF | Restore ON |
|---|---|---|---|---|
| `files100` | 0.3085 s (0.3000-0.3320) | 0.3120 s (0.3010-0.3410), 1.01x | 0.2942 s (0.2821-0.3214) | 0.3227 s (0.3147-0.3347), 1.10x |
| `files1000` | 3.0705 s (2.9880-3.3980) | 3.0965 s (2.9690-3.2090), 1.01x | 2.9167 s (2.8636-2.9714) | 3.3232 s (3.2389-3.6689), 1.14x |
| `big100` | 0.4885 s (0.4790-0.5110) | 0.4905 s (0.4780-0.5110), 1.00x | 0.3798 s (0.3708-0.4069) | 0.5049 s (0.4946-0.5200), 1.33x (n=9 valid) |

`big100` ON had one synthetic `attack_folder` `Errno 22` harness error in 10 runs; the 9 valid runs are used. `corrupt100` (N=10, 5 same-size byte-flipped files in a 100-file snapshot): verification OFF silently restored all 100 files (`failed=0`, `wrong_files=5`); verification ON reported all 5 `HASH MISMATCH` files in every run (`failed=5`, `restored=95`), at 1.12x wall time (off 0.3104 s vs on 0.3479 s median).

### 7.4 Detection-latency harness (`measure_detection.py`)

`measure_detection.py` runs `file_monitor.py` against a fresh temporary watched folder, temporary database, and fresh monitor process for each run, so the alert latch and cooldown do not carry over. It does not touch the repository's `test folder` or `cyberguard_demo.db`. It writes `results/detection_smoke_<timestamp>.csv` and a matching `.md` file.

The benign-heavy and bulk-copy families also leave evidence behind before the temporary folder is deleted:

| Output | When | Contents |
|---|---|---|
| `results/ground_truth/<scenario>_<config>_<run>.csv` | Rows where `normal_activity.py` ran | A copy of the simulator's `activity_ground_truth.csv`. Quiet variants (`bcopyq_gap0`, `bcopy1q_gap0`) have none. |
| `results/monitor_logs/<scenario>_<config>_<run>.log` | `benign_heavy_attack*`, `bcopy*`, `bcopy_long_gap*` | The monitor's stdout for that run. |

`<config>` is `tuned_2s_10` or `launcher_defaults`. Existing files are never overwritten: a numeric suffix (`_2`, `_3`, …) is added when the name is taken.

The harness's default tuned configuration is `--window 2 --event-threshold 10 --entropy-threshold 7.5 --max-extensions 3`; this is not the shipped detector default. `--launcher-defaults` omits those four detection flags so `file_monitor.py` uses its own argparse defaults (`window=10`, `event_threshold=15`, `entropy_threshold=7.5`, `max_extensions=3`), matching `start_system.py`; the harness still adds a temporary `--log` path so the repository's `activity_log.csv` is not written.

Attack scenarios (`expected_alert=yes`; outcome `HIT` or `MISS`):

| Scenario | What it does |
|---|---|
| `naive` | 20 files, 0.05 s apart, overwritten with `os.urandom(4096)`, then renamed to `<name>.locked`. |
| `slow_250ms` / `slow_500ms` / `slow_1000ms` | Same attack with 0.25 s / 0.5 s / 1.0 s between files. |
| `few_files` | Only 4 files, 0.05 s apart. |
| `no_rename` | 20 files, 0.05 s apart, overwritten in place with no rename. |
| `mixed_types` | 20 files whose extensions cycle `.txt`, `.docx`, `.xlsx`, `.pdf`, `.jpg`; then renamed to `.locked`. |
| `with_noise` | `naive` attack while a background thread edits 10 separate noise files every 0.1 s with low-entropy data, starting 2 s before `t_start` and stopping when the attack ends. |
| `benign_heavy_attack`, `benign_heavy_attack_gap0` / `_gap2` / `_gap5` / `_gap12` | `normal_activity.py --benign-heavy` (seed `42 + run_no`, delays 3–12 s) runs as background noise, and the naive 20-file attack starts 0 / 2 / 5 / 12 s after the simulator's first `BULK_COPY` row, with the simulator still running. `benign_heavy_attack` is an alias for `gap0`. |
| `bcopy_gap0` / `_gap2` / `_gap5` / `_gap12` | Harness-controlled benign bulk copy with no `BULK_COPY` row required: with the simulator running, the harness waits 10 s, then copies 30 deterministic low-entropy 4 KB files (`.csv`, `.txt`, `.json` cycling, `random.Random(1000 + run_no)`) into `watch/bulk_copy_<run>/` 0.01 s apart. The naive 20-file attack starts 0 / 2 / 5 / 12 s after `copy_end`. |
| `bcopy1_gap0` | Copy of `bcopy_gap0` with one change: all 30 staged files use `.csv` (one extension instead of three). The note records `copy_extensions=.csv background=on`. |
| `bcopyq_gap0` | Copy of `bcopy_gap0` with one change: `normal_activity.py` is not started, so the background is quiet. The note records `copy_extensions=.csv,.txt,.json background=off`; no ground-truth CSV is copied. |
| `bcopy1q_gap0` | Both changes: `.csv`-only staging and a quiet background. The note records `copy_extensions=.csv background=off`. |
| `bcopy_long_gap0` / `_gap5` | Same bulk copy and flow, but the naive attack is 200 files at 0.05 s apart (`total_attack_files=200`), and the row also fills `alert_at_attack_end` and the `files_lost_*` columns. |

The `benign_heavy_*` and `bcopy_*` attacks are deliberately hard: a `MISS` is a valid detector result there, not a harness failure.

Control scenarios (`expected_alert=no`; outcome `CORRECT_NONE` or `FALSE_ALARM`):

| Scenario | What it does |
|---|---|
| `idle` | No activity for 10 s. |
| `normal_only` | 60 s of benign edits: one of the 10 benign notes is rewritten every 1.0–3.0 s with low-entropy text, using `random.Random(42 + run_no)`, then a 5 s wait. |
| `compressed_bulk` | After the precreate wait, creates 20 new `photo_01.jpg` … `photo_20.jpg` files, 0.05 s apart, each filled with `os.urandom(8192)` and written directly with no rename. This is a stand-in for already-compressed data; the note says `stand-in: random bytes`. |
| `benign_heavy_only` | 90 s of `normal_activity.py --benign-heavy` (seed `42 + run_no`), then the simulator is stopped and a 5 s wait follows. Needs at least 5 logged actions and no `SKIPPED` row, otherwise the row is a `HARNESS_ERROR`. |

Outcome meanings:

| Outcome | Meaning |
|---|---|
| `HIT` | An attack scenario produced an alert. |
| `MISS` | An attack scenario did not produce an alert. |
| `CORRECT_NONE` | A control scenario produced no alert. |
| `FALSE_ALARM` | A control scenario produced an alert. This is a finding, not a harness error. |
| `HARNESS_ERROR` | The harness or monitor failed to run correctly; do not report it as a detector result. |

For attack rows, `latency_s` is the time from `t_start` to `detected_at`. For control rows, `latency_s` and `latency_excl_retry_s` are deliberately blank. On a control `FALSE_ALARM`, the note contains `false_alarm_after_s=<seconds>` and `files_affected_at_detection` is the number of distinct new/edited files completed before `detected_at`. `compressed_bulk` notes always include `stand-in: random bytes`.

CSV columns:

| Group | Columns | Notes |
|---|---|---|
| Run identity | `scenario`, `run`, `expected_alert`, `config_label`, `window_s`, `event_threshold`, `precreate_wait_s` | `expected_alert` is `yes` for attacks and `no` for controls. |
| Timing | `t_start`, `detected_at`, `latency_s`, `latency_excl_retry_s`, `attack_interval_s` | `attack_interval_s` is blank for controls. Control latency columns are blank. |
| Detection | `outcome`, `event_count`, `avg_entropy`, `distinct_extensions`, `files_affected_at_detection`, `total_attack_files` | `event_count`, `avg_entropy`, `distinct_extensions`, and `files_affected_at_detection` are blank when no alert occurs. `total_attack_files` is the planned attack file count (0 for controls). |
| Retry accounting | `retries`, `retries_before_t_start`, `retries_before_detection`, `retry_sleep_before_detection_s` | `retries_before_t_start` counts retries before the measured interval; `retries_before_detection` and the sleep total cover `t_start` → `detected_at`. |
| Notes | `note` | Includes outcome details, `false_alarm_after_s`, `stand-in: random bytes`, the gap and evidence paths for the benign-heavy/bulk-copy families, and any negative-latency warning. |

`latency_excl_retry_s` subtracts retry sleeps that occurred between `t_start` and `detected_at`. If that subtraction would produce a negative value, the column is left blank and the note records `NEGATIVE excl-retry latency: harness bug`.

Notes in the bulk-copy and benign-heavy families also carry:

| Field | Meaning |
|---|---|
| `copy_extensions=<list>` | Extension set used for the 30 staged files: `.csv,.txt,.json` (default) or `.csv`. Present on `bcopy1_gap0`, `bcopyq_gap0`, `bcopy1q_gap0`. |
| `background=on` / `background=off` | Whether `normal_activity.py` was started. `off` rows also say `normal_activity not started (quiet background)` and have no `ground_truth=` entry. |
| `gap_target_s` / `gap_after_copy_s` / `gap_after_bulk_copy_s` | Planned gap and the measured `copy_end` (or first `BULK_COPY` row) → `t_start` delay. |
| `normal_activity actions before t_start=<n>` | Ground-truth rows logged before the attack (omitted on quiet variants). |
| `ground_truth=<path> rows=<n>` | Copied ground-truth CSV and its data-row count. |
| `monitor_log=<path> bytes=<n>` | Copied monitor stdout log. |

A `PRE_ATTACK_ALERT` outcome means an alert already existed at `t_start`; the row keeps `detected_at`, leaves `latency_s` blank, and says so in the note.

Usage examples:

```powershell
# Fast control smoke: one run per control
python measure_detection.py --runs 1 --scenarios idle,normal_only,compressed_bulk

# Core attack shapes, three runs each
python measure_detection.py --runs 3 --scenarios naive,slow_250ms,slow_500ms,slow_1000ms,few_files,no_rename,mixed_types,with_noise

# Compare with file_monitor.py's own defaults (what start_system.py uses)
python measure_detection.py --runs 1 --launcher-defaults --scenarios naive,normal_only,compressed_bulk

# Bulk-copy variants: extension count and quiet background, two runs each
python measure_detection.py --runs 2 --scenarios bcopy1_gap0,bcopyq_gap0,bcopy1q_gap0

# Same variants with the launcher's detector defaults
python measure_detection.py --runs 2 --launcher-defaults --scenarios bcopy1_gap0,bcopyq_gap0,bcopy1q_gap0

# Tune the window and threshold, and allow more time for ready/alert polling
python measure_detection.py --runs 3 --scenarios naive,slow_500ms --window 2 --event-threshold 10 --timeout 20
```

Use `--keep-temp` to keep each run's temporary folder and database for debugging. The default `--scenarios` is `naive,idle`; pass a comma-separated list to select others.

### 7.5 Other test tools

`simulate_attack.py` (project root, tracked in git) is the attack simulator for demos and manual detection tests. It writes random, high-entropy files at a chosen rate and renames them to `.locked`, with defaults aimed at the tuned detector (`--window 2 --event-threshold 10`): 20 files, 0.04 s apart, 4 KiB each. It only creates and deletes its own `attack_*` files, prints whether the shape can reach the preset thresholds, and can confirm the alert in the database:

```powershell
# tuned detector (2 s / 10 events); waits for the alert and prints it
.\.venv\Scripts\python.exe simulate_attack.py "test folder" --yes --db cyberguard_demo.db

# shipped detector defaults (10 s / 15 events)
.\.venv\Scripts\python.exe simulate_attack.py "test folder" --yes --preset defaults

# remove the junk files afterwards
.\.venv\Scripts\python.exe simulate_attack.py "test folder" --cleanup-only
```

Use `--files`, `--interval`, `--size`, `--extensions`, and `--no-rename` to change the attack shape. With `--db`, the script exits 0 when a new alert appears and 2 when it does not, which makes it usable in scripts.

`test_artifacts\simulate_backup_test.py`, `test_artifacts\simulate_backup_stress.py` (use `--test-copy-delay` to hit the copy-race window), `normal_activity.py`, `seed_demo_data.py`, `reset_demo.py`. Run any of them with `--help` for options. The `test_artifacts/*.py` scripts are tracked in git.

## 8. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `ModuleNotFoundError: flask` or `watchdog` | The wrong Python was used. Run `.\.venv\Scripts\python.exe start_system.py`, or activate `.venv` first. |
| `Python was not found; run without arguments to install from the Microsoft Store...` | `python` is the Windows Store shortcut, so no venv is created. Install Python from python.org, run `py -0p` to see what is installed, and use `py -3.11 -m venv .venv`. |
| `The term '.\.venv\Scripts\python.exe' is not recognized` | The virtual environment was not created (see the row above). Fix the `venv` step first, then repeat the install and test commands. |
| `Activate.ps1 cannot be loaded` | PowerShell execution policy. Call `.\.venv\Scripts\python.exe` directly, or run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first. |
| Launcher aborts with a config error | Port 5000 in use, the watched-folder path is a file, or the backup folder is inside the watched folder. The launcher creates a missing `test folder` and `backups` itself; fix `config.py` for the other cases. |
| `test_integration.py` cannot find the simulator | Run it from the project root so it can find the tracked `test_artifacts/simulate_test_activity.py`, and fix the hardcoded `FINAL` path (section 4, step 11). |
| Tests fail with a path from another computer | `test_integration.py` and `test_proofs.py` hardcode the original `FINAL` path. See section 4, step 11. |
| Dashboard shows **Service unreachable** | API not running. Check `api.log`. |
| Buttons do nothing / commands stay Waiting | Command worker not running or using a different database. Check `worker.log` and that `--db` matches. |
| Restore is rejected | Target outside `--restore-root`. The safe folder `restored/<snapshot>` is relative to the worker's working folder, so start the worker from the project folder (the launcher does). |
| Page looks stale after a code change | Press **Ctrl+F5**. |
| First snapshot looks contaminated | `.locked` files were in the watched folder when backups started. Clean the folder and restart. |
| Antivirus quarantines the simulator | It rewrites files with random data and renames them. Do not disable protection silently; note it in your results. |

## 9. API reference (local, no authentication)

| Endpoint | Purpose |
|---|---|
| `GET /api/status` | Component heartbeats, active alert count, last backup time, total snapshots, backup interval, server time |
| `GET /api/alerts?limit=N` | Alerts, newest first |
| `GET /api/snapshots?limit=N` | Snapshots, newest first |
| `GET /api/commands?limit=N` / `GET /api/commands/<id>` | Command history / one command |
| `POST /api/commands` | Create a command: `{type, payload}` |

Command types and payloads: `dismiss_alert` / `resolve_alert` → `{alert_id}`; `restore_snapshot` → `{snapshot_name, target_folder}`; `disconnect_computer` / `reconnect_computer` → `{interface}` for real mode only.

## 10. Project layout

```
config.py            shared settings          start_system.py   launcher and supervisor
file_monitor.py      detector                 api.py            Flask JSON API + serves UI/
backup_agent.py      versioned backups        command_worker.py executes dashboard commands
restore.py           restore logic            state_store.py    all SQLite code
seed_demo_data.py    demo folder seeder       reset_demo.py     clean baseline reset
requirements.txt     Python dependencies      UI/               dashboard (HTML/CSS/JS)
test_integration.py  end-to-end test          test_proofs.py    focused acceptance proofs
measure_detection.py detection-latency harness
tools/summarize_recovery.py  RQ2 recovery summary generator
simulate_attack.py   manual attack simulator (tracked; section 7.5)
normal_activity.py   demo background activity  notifier.py       Windows toast notifications
summarize_detection.py  summary generator      run_rename_cases.py  rename-case test harness
test_api.py          API tests                test_notifier.py  notifier tests
README.md            project documentation    .gitignore        ignored local/generated files
results.txt          saved raw test summary
results/             saved raw test outputs (recovery tables: results/recovery_summary.md)
test_artifacts/      tracked test scripts (63 tests in a fresh clone); generated fixture folders ignored
```

A fresh clone runs **63 tests** and all 63 pass (`63 passed`): detection, evidence modes, grace mode, recovery, and SHA-256 verification tests plus the API/integration/notifier tests.

## 11. Known limitations

- File-level detection only; ransomware-style behavior only (no trojans, spyware, miners, or fileless malware).
- No process attribution: the system cannot tell which program changed the files.
- Entropy flags compressed file types; a 30s cooldown can suppress a second attack.
- No API authentication. Malware on the same machine could reach the local API and database.
- Backups are stored on the same machine, so ransomware running as the same user could damage them. A real deployment needs an external, offline, or off-site copy.
- Real network disconnection is not verified (simulated only).
- Single machine, Windows only.
- Validation uses simulated ransomware in an isolated lab, not real ransomware. **Do not run any test against real malware or on a machine with data you cannot lose.**

## 12. Future work

Complete UI verification; optimized modules (tuned thresholds, harder-attack testing); Windows desktop notifications; process attribution; a trained classifier; shadow-copy deletion check; authentication; off-machine backup storage; real network isolation with failsafes.

## 13. Canary decoy files (experimental, off by default)

- The canary feature is **off by default**. It is turned on only via
  `--enable-canary` on `file_monitor.py` / `start_system.py` or by setting
  `CG_ENABLE_CANARY=1`. No decoy file is created and no canary path is watched
  when the feature is off; with the flag off, launcher and monitor output is
  identical to the pre-canary build.
- The three decoy names are: `!00_cg_canary_payroll.xlsx`,
  `!00_cg_canary_credentials.txt`, and `~00_cg_canary_backup_keys.docx`.
  They are placed in the watched folder and, at startup, in each immediate
  first-level subfolder (skipping `.git`, `__pycache__`, `.venv`). Subfolders
  created later are not armed.
- The baseline (size, mtime) is recorded at startup; an existing decoy whose
  bytes were tampered with while the monitor was off is silently overwritten
  with the expected payload on the next startup.
- Decoys are left in place at shutdown.
- Canary events do not feed the behaviour suspicion tracker (the tripwire
  alerts immediately) and the backup agent skips decoy artifacts (including
  renamed/encrypted variants such as `*.locked`).
- A canary alert is stored and displayed like an ordinary behaviour alert: the
  alerts table has no alert-kind column and the dashboard/notifier show the
  same wording; the canary is visible only in the monitor stdout, e.g. lines
  starting with `[HH:MM:SS] [CANARY]`.
- Canaries protect only the watched folder; they do not cover files outside
  it, and they only help when the tripwire is enabled.
- Before running any measurement, unset `CG_ENABLE_CANARY` (the measurement
  harness inherits the environment) so canaries stay off.
