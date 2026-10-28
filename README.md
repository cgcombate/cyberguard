# CyberGuard SME

**A Ransomware Detection and Automated Backup-Recovery System for Small and Medium Enterprises**
IAS101 capstone project. Windows target. Validated with *simulated* ransomware in an isolated lab.

> **Status: working prototype.** The backend modules (detector, backup, restore, command worker, API, state store) are built and tested in simulation. The dashboard is connected to the live API and is still being verified. This is not a finished product, and Objective 4 measurements are still in progress.

---

## 1. What it does

| Objective | What the system does |
|---|---|
| 1. Early detection | Watches a folder and flags ransomware-like bursts using **speed** (many file changes in a 2s window), **file-type funneling** (changes concentrated in few extensions), and **write entropy** (encrypted data looks random). |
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

- Windows 10/11, **Python 3.9 or newer** (tested on 3.11.9)
- Dependencies in `requirements.txt` (includes `flask>=3.0` and `watchdog`)
- A modern browser for the dashboard
- Recommended: a short local path such as `C:\cyberguard` (long paths and OneDrive-synced folders cause problems)

## 4. Setup

```powershell
git clone <repo-url> C:\cyberguard
cd C:\cyberguard
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If PowerShell blocks `Activate.ps1`, skip activation and call `.venv\Scripts\python.exe` directly, or run `Set-ExecutionPolicy -Scope Process Bypass` first.

Do not copy a `.venv` folder between machines; rebuild it.

## 5. Running the system

```powershell
python start_system.py          # API, command worker, file monitor, backup agent
python start_system.py --demo   # also seeds demo files and runs background "normal activity"
```

The launcher validates `config.py`, starts the components, opens the dashboard at **http://127.0.0.1:5000/**, and restarts a crashed component up to 5 times. Each component writes its own log (`api.log`, `worker.log`, `monitor.log`, `backup.log`). Press **Ctrl+C** to stop everything.

`--demo` will ask before starting backups if the watched folder already contains `.locked` or high-entropy files (a contaminated baseline). Answer `n`, clean the folder, and restart.

### Settings (`config.py`)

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

Run these from the project folder with the venv Python. Paste or save the **raw output**; do not rely on summaries.

### 7.1 Automated tests

```powershell
python -m pytest -q
python test_integration.py 2>&1 | Tee-Object results\integration_run.txt
python test_proofs.py       2>&1 | Tee-Object results\proofs_run.txt
```

(`pytest.ini` must contain `pythonpath = .`. Check the printed pass count yourself.)

`test_integration.py` runs the full loop: attack → exactly one alert → suspect snapshot during the alert → dismiss via the API → clean snapshot → restore → simulated disconnect → standalone tests still pass without `--db`. `test_proofs.py` covers database lock handling, alert dedupe, detection latency impact of DB writes, and restore-path validation.

### 7.2 Manual end-to-end test on the dashboard

1. Start with a clean watched folder (no `.locked` files). Run `python start_system.py`.
2. **Baseline.** Open the dashboard, press **Ctrl+F5**, open **F12 → Console**. Expect **Protected** and no red errors. Leave Backups open for a minute: no flicker, no duplicate rows.
3. **Attack.** In a second terminal:
   ```powershell
   python test_artifacts\simulate_test_activity.py "test folder" --yes --delay 0.05
   ```
   Expect a red **Active alert** within about 3 seconds and a toast. This script creates 20 files and renames them to `.locked`, so clean the folder afterwards.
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
| Detection time | Run a simulated attack with `--db`, from a clean folder, with the monitor running | Attack start time vs. `detected_at` in `GET /api/alerts`; also `activity_log.csv` and `analyze_log.py` |
| False-positive rate | Run `normal_activity.py` (try `--benign-heavy`) with no attack, then repeat with an attack running | Ground-truth CSV from `normal_activity.py` vs. the alerts table |
| Recovery time | Restore snapshots of different data sizes | `Restored N file(s) ... MB` line from the worker, plus measured wall-clock time |
| Backup time | Snapshots of different data sizes | `duration_sec` on each snapshot (`GET /api/snapshots`) |

Results table to fill in:

| Machine | Test | Runs | Median | Min–Max | Notes |
|---|---|---|---|---|---|
|  |  |  |  |  |  |

**Known weak spots to test honestly:**
- The earlier 0.2s detection latency was measured on a naive attack *before* `--db` existed. Re-measure with `--db` and harder attacks (slower rewrites, mixed file types).
- Entropy can flag legitimately compressed files (zip, jpg, xlsx, pdf).
- A 30-second alert cooldown can suppress a second attack soon after the first.
- A 2-second window worked; 5 seconds diluted the signal and missed the attack.

### 7.4 Other test tools

`simulate_backup_test.py`, `simulate_backup_stress.py` (use `--test-copy-delay` to hit the copy-race window), `normal_activity.py`, `seed_demo_data.py`, `reset_demo.py`. Run any of them with `--help` for options.

## 8. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Launcher aborts with a config error | Watched folder missing, port 5000 in use, or backup folder inside the watched folder. Fix `config.py`. |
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
UI/                  dashboard (HTML/CSS/JS)  test_artifacts/   unit tests and simulators
test_integration.py  end-to-end test          test_proofs.py    focused acceptance proofs
results/             saved raw test outputs
```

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
