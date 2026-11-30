"""
CyberGuard SME - System Launcher (with config)
==============================================
Starts all five components in one command, supervised with auto-restart:

  1. Flask API        (api.py)          - dashboard + JSON API, same origin
  2. Command worker   (command_worker.py)- processes dismiss/restore/disconnect
  3. File monitor     (file_monitor.py) - watches folder, sends heartbeats
  4. Backup agent     (backup_agent.py) - versioned snapshots on interval
  5. Notifier         (notifier.py)     - native Windows toast notifications

All settings come from config.py (single shared config). No core modules
are modified. One log file per component. Live status line (no mixed output).

Usage:
    python start_system.py

Press Ctrl+C to stop all components cleanly.
"""

import argparse
import math
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

# Import shared config (no hardcoded paths).
from config import (
    BASE_DIR,
    WATCHED_FOLDER,
    BACKUP_DESTINATION,
    BACKUP_INTERVAL_MINUTES,
    DATABASE_PATH,
    RESTORE_ROOT,
    API_PORT,
    RESTORE_TARGET,
    MONITOR_STALE_SECONDS,
    BACKUP_HEALTH_SLACK_SECONDS,
    MAX_RESTARTS,
    RESTART_DELAY_SECONDS,
    ENTROPY_HIGH_THRESHOLD,
)

import windows_integration

PY = sys.executable
FINAL = BASE_DIR  # alias for clarity in this launcher

# Set in main() from --enable-canary / CG_ENABLE_CANARY; the monitor's args
# lambda reads it when the component is started.
CANARY_ENABLED = True

# Component definitions: (name, script, args_builder, auto_start)
COMPONENTS = [
    {
        "name": "api",
        "script": "api.py",
        "args": lambda: ["--db", str(DATABASE_PATH), "--port", str(API_PORT)],
        "auto": True,
    },
    {
        "name": "worker",
        "script": "command_worker.py",
        "args": lambda: [
            "--db", str(DATABASE_PATH),
            "--poll-interval", "1",
            "--backups-root", str(BACKUP_DESTINATION),
            "--restore-root", str(RESTORE_ROOT),
        ],
        "auto": True,
    },
    {
        "name": "monitor",
        "script": "file_monitor.py",
        "args": lambda: (
            [str(WATCHED_FOLDER), "--db", str(DATABASE_PATH)]
            + (["--enable-canary"] if CANARY_ENABLED else [])
        ),
        "auto": True,
    },
    {
        "name": "backup",
        "script": "backup_agent.py",
        "args": lambda: [
            str(WATCHED_FOLDER),
            "--dest", str(BACKUP_DESTINATION),
            "--interval", str(BACKUP_INTERVAL_MINUTES),
            "--runs", "0",  # run forever
            "--db", str(DATABASE_PATH),
        ],
        "auto": True,
    },
    {
        "name": "normal-activity",
        "script": "normal_activity.py",
        "args": lambda: [
            "--folder", str(WATCHED_FOLDER),
            "--seed", "7",
            "--min-delay", "3",
            "--max-delay", "12",
        ],
        "auto": False,  # only with --demo
    },
    {
        "name": "notifier",
        "script": "notifier.py",
        "args": lambda: ["--db", str(DATABASE_PATH)],
        "auto": True,
    },
]

# Global state for supervision.
procs = {}          # name -> subprocess.Popen
restart_counts = {} # name -> int
log_files = {}      # name -> file handle
started_order = []  # list of names in start order
shutting_down = False

# Live desktop window handle (set in main()).
_WINDOW = None


def _persist_live_window(win, db_path=DATABASE_PATH):
    """Persist the live desktop window's hwnd/pid to the store."""
    try:
        native = getattr(win, "_window", None)
        hwnd = None
        if native is not None:
            for attr in ("hWnd", "hwnd", "_hWnd", "handle"):
                val = getattr(native, attr, None)
                if val:
                    hwnd = int(val)
                    break
        if not hwnd:
            for attr in ("_hWnd", "hWnd", "hwnd", "handle"):
                val = getattr(win, attr, None)
                if val:
                    hwnd = int(val)
                    break
        if not hwnd:
            return
        windows_integration.save_window_handle(db_path, hwnd, os.getpid())
    except Exception:
        pass


def _on_window_shown(*args, **kwargs):
    """pywebview 'shown' handler; tolerates being called with no args."""
    try:
        win = kwargs.get("window") or kwargs.get("win")
        if win is None and args:
            win = args[0]
        if win is None:
            win = _WINDOW
        if win is None:
            return
        db_path = kwargs.get("db_path", DATABASE_PATH)
        _persist_live_window(win, db_path)
    except Exception as exc:
        try:
            print(f"[launcher] _on_window_shown error: {exc}", flush=True)
        except Exception:
            pass


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------

def is_path_inside(child: Path, parent: Path) -> bool:
    """True if child resolves to parent or a descendant of parent."""
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def port_free(port: int, host: str = "127.0.0.1") -> bool:
    """True if nothing is listening on host:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex((host, port)) != 0


def api_base() -> str:
    return f"http://127.0.0.1:{API_PORT}"


def http_get(path: str, timeout: float = 2.0):
    return urllib.request.urlopen(f"{api_base()}{path}", timeout=timeout)


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of a byte string (0 = uniform, 8 = random)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    entropy = 0.0
    length = len(data)
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def status_line() -> str:
    """Short single-line status summary (overwritten with \r)."""
    parts = []
    for name in started_order:
        p = procs.get(name)
        if p is None:
            parts.append(f"{name}=pending")
        elif p.poll() is None:
            parts.append(f"{name}=up")
        else:
            parts.append(f"{name}=down(code={p.returncode})")
    rc = ", ".join(f"{n}={restart_counts.get(n, 0)}" for n in started_order)
    return f"[launcher] {' | '.join(parts)} | restarts: {rc}"


def print_status(force_newline: bool = False):
    """Print the live status line, overwriting the previous line."""
    line = status_line()
    if force_newline:
        print(line)
    else:
        print("\r" + line, end="", flush=True)


# ----------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------

def validate_config() -> list[str]:
    """Return list of error messages (empty = valid)."""
    errors = []

    # Watched folder must exist.
    if not WATCHED_FOLDER.exists():
        errors.append(f"Watched folder does not exist: {WATCHED_FOLDER}")
    elif not WATCHED_FOLDER.is_dir():
        errors.append(f"Watched folder is not a directory: {WATCHED_FOLDER}")

    # Backup destination must NOT be inside watched folder.
    if BACKUP_DESTINATION.exists() or True:  # check regardless of existence
        if is_path_inside(BACKUP_DESTINATION, WATCHED_FOLDER):
            errors.append(
                f"Backup destination ({BACKUP_DESTINATION}) is inside the "
                f"watched folder ({WATCHED_FOLDER}). Refusing: backups would "
                f"recursively include their own output and the monitor would "
                f"see backup writes as file activity."
            )

    # Port must be free.
    if not port_free(API_PORT):
        errors.append(f"Port {API_PORT} is already in use.")

    # Restore root must cover backup destination and restore target.
    for label, path in (("backup destination", BACKUP_DESTINATION),
                        ("restore target", RESTORE_TARGET)):
        if not is_path_inside(path, RESTORE_ROOT):
            errors.append(
                f"Restore root ({RESTORE_ROOT}) does not cover {label} "
                f"({path}). Refusing: restore target must be inside restore root."
            )

    return errors


def baseline_check() -> tuple[bool, list[str]]:
    """
    Check the watched folder for signs of an already-attacked state:
    - any .locked files
    - any high-entropy files (>= ENTROPY_HIGH_THRESHOLD)

    Returns (ok, messages). If ok is False, the caller should warn and ask.
    """
    messages = []
    if not WATCHED_FOLDER.exists():
        return True, ["watched folder does not exist yet; baseline skipped"]

    for path in sorted(WATCHED_FOLDER.iterdir()):
        if not path.is_file():
            continue
        name = path.name

        # .locked files = ransomware rename artifact.
        if name.endswith(".locked"):
            messages.append(f".locked file present: {name}")
            continue

        # High-entropy file = possible encryption artifact.
        try:
            data = path.read_bytes()[:4096]
            ent = shannon_entropy(data)
            if ent >= ENTROPY_HIGH_THRESHOLD:
                messages.append(
                    f"high-entropy file ({ent}): {name}"
                )
        except OSError:
            messages.append(f"unreadable file: {name}")

    return (len(messages) == 0), messages


# ----------------------------------------------------------------------
# Component lifecycle
# ----------------------------------------------------------------------

def start_component(comp: dict) -> bool:
    """Start one component. Returns True if launched."""
    name = comp["name"]
    script = FINAL / comp["script"]
    cmd = [PY, str(script)] + comp["args"]()

    log_path = BASE_DIR / f"{name}.log"
    log_fh = open(log_path, "ab")
    log_files[name] = log_fh

    try:
        p = subprocess.Popen(
            cmd, cwd=BASE_DIR, stdout=log_fh, stderr=log_fh,
        )
    except Exception as exc:
        print(f"\n[launcher] FAILED to start {name}: {exc}")
        return False

    procs[name] = p
    if name not in restart_counts:
        restart_counts[name] = 0
    if name not in started_order:
        started_order.append(name)
    print(f"\n[launcher] Started {name} (PID {p.pid}) -> {log_path.name}")
    return True


def is_component_healthy(name: str) -> bool:
    """
    Health check using heartbeat age from GET /api/status.

    - file_monitor: stale if heartbeat older than MONITOR_STALE_SECONDS.
    - backup_agent: stale if heartbeat older than interval + slack
      (NOT the 15-second monitor rule).
    - api / command_worker: healthy if process is running.
    """
    p = procs.get(name)
    if p is None or p.poll() is not None:
        return False

    # API and worker: process alive = healthy.
    if name in ("api", "worker"):
        return True

    # For monitor and backup, check the heartbeat via the API.
    try:
        resp = http_get("/api/status")
        import json
        data = json.loads(resp.read())
    except Exception:
        # API not responding yet — assume healthy if process alive.
        return True

    components = data.get("components", [])
    comp = next((c for c in components if c.get("component") == name), None)
    if comp is None:
        return True  # no heartbeat yet; give it time

    last_seen = comp.get("last_seen")
    if not last_seen:
        return True

    try:
        from datetime import datetime, timezone
        seen = datetime.fromisoformat(last_seen)
        age = (datetime.now(timezone.utc) - seen).total_seconds()
    except Exception:
        return True

    if name == "monitor":
        return age <= MONITOR_STALE_SECONDS
    elif name == "backup":
        interval_min = state_store.get_backup_interval_minutes(DATABASE_PATH, BACKUP_INTERVAL_MINUTES)
        threshold = interval_min * 60 + BACKUP_HEALTH_SLACK_SECONDS
        return age <= threshold

    return True


def restart_component(name: str) -> bool:
    """Restart a crashed component. Returns True if restart attempted."""
    count = restart_counts.get(name, 0)
    if count >= MAX_RESTARTS:
        print(f"\n[launcher] {name} has exceeded {MAX_RESTARTS} restarts; "
              f"giving up (crash-loop cap).")
        return False

    comp = next(c for c in COMPONENTS if c["name"] == name)
    print(f"\n[launcher] {name} died (code={procs[name].returncode}), "
          f"restart #{count + 1}/{MAX_RESTARTS} in {RESTART_DELAY_SECONDS}s...")
    time.sleep(RESTART_DELAY_SECONDS)
    restart_counts[name] = count + 1
    return start_component(comp)


# ----------------------------------------------------------------------
# API readiness
# ----------------------------------------------------------------------

def wait_for_api(timeout: float = 30.0) -> bool:
    """Wait until GET /api/status returns HTTP 200."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            http_get("/api/status", timeout=2)
            return True
        except Exception:
            time.sleep(0.5)
    return False


# ----------------------------------------------------------------------
# Shutdown
# ----------------------------------------------------------------------

def stop_all() -> dict[str, int]:
    """Terminate all components. Returns {name: exit_code}."""
    global shutting_down
    shutting_down = True
    print("\n[launcher] Stopping all components...")

    exit_codes = {}
    for name in reversed(started_order):
        p = procs.get(name)
        if p is None:
            continue
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=5)
            exit_codes[name] = p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)
            exit_codes[name] = p.returncode
        # Close log file.
        lf = log_files.get(name)
        if lf and not lf.closed:
            lf.close()

    # Confirm port is free.
    port_ok = port_free(API_PORT)
    status = "free" if port_ok else "STILL IN USE"
    print(f"[launcher] Port {API_PORT}: {status}")

    # Confirm no leftover processes we started.
    leftover = [n for n, p in procs.items() if p.poll() is None]
    if leftover:
        print(f"[launcher] WARNING: leftover processes: {leftover}")
    else:
        print(f"[launcher] All {len(started_order)} components stopped cleanly.")

    return exit_codes


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main(argv=None):
    global shutting_down, CANARY_ENABLED, _WINDOW

    argv = list(sys.argv[1:] if argv is None else argv)

    # Fast path for the cyberguard:// protocol handler: focus the existing
    # window (or open the browser fallback) and exit before any service,
    # port check, or stop-flag handling runs.
    if "--focus" in argv:
        return windows_integration.handle_focus_request(argv)

    parser = argparse.ArgumentParser(
        description="CyberGuard SME - System Launcher"
    )
    parser.add_argument(
        "--demo", action="store_true", default=False,
        help="Also seed demo data and start the normal_activity simulator"
    )
    parser.add_argument(
        "--enable-canary", action="store_true", default=False,
        help="Arm canary decoy files in the watched folder and alert "
             "immediately on tampering (default on; also CG_ENABLE_CANARY=1)"
    )
    parser.add_argument(
        "--disable-canary", action="store_true", default=False,
        help="Disable the canary tripwire (also CG_ENABLE_CANARY=0)"
    )
    parser.add_argument(
        "--browser", "--no-window", dest="browser", action="store_true", default=False,
        help="Open the dashboard in the default browser instead of a native window"
    )
    parser.add_argument(
        "--focus", nargs="?", const=windows_integration.PROTOCOL_URI, default=None,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)

    _canary_env = os.environ.get("CG_ENABLE_CANARY", "").strip().lower()
    _canary_off = _canary_env in {"0", "false", "no", "off"}
    CANARY_ENABLED = (not args.disable_canary) and (not _canary_off)

    print("=" * 60)
    print("CyberGuard SME - System Launcher")
    print("=" * 60)
    print(f"Config:           config.py")
    print(f"Database:         {DATABASE_PATH}")
    print(f"Watched folder:   {WATCHED_FOLDER}")
    print(f"Backup dest:      {BACKUP_DESTINATION}")
    print(f"Backup interval:  {BACKUP_INTERVAL_MINUTES} min")
    print(f"Restore root:     {RESTORE_ROOT}")
    print(f"API port:         {API_PORT}")
    if CANARY_ENABLED:
        print("Canary tripwire:  enabled")
    print(f"Demo mode:        {args.demo}")
    print(f"Dashboard:        {'browser' if args.browser else 'native window'}")
    print("=" * 60)

    # ---- Python version check (non-blocking warning only) ----
    if sys.version_info < (3, 11) or sys.version_info >= (3, 14):
        print(
            f"[launcher] WARNING: Python {sys.version_info.major}.{sys.version_info.minor} "
            "is outside the tested range. This project was tested on Python 3.11 "
            "(3.11.9), and windows-toasts==1.3.1 needs wheels that are not available "
            "on every Python version. Continuing anyway."
        )

    # ---- Create required runtime folders on first run ----
    for label, folder in (
        ("watched folder", WATCHED_FOLDER),
        ("backup destination", BACKUP_DESTINATION),
    ):
        if not folder.exists():
            folder.mkdir(parents=True, exist_ok=True)
            print(f"[launcher] Created {label}: {folder}")

    # ---- Validate config ----
    errors = validate_config()
    if errors:
        print("\n[launcher] CONFIG VALIDATION FAILED:")
        for e in errors:
            print(f"  - {e}")
        print("[launcher] Aborting. Fix config.py and retry.")
        return 1

    print("[launcher] Config validation passed.")

    # Per-user Windows branding: AUMID (toast header + shield icon) and the
    # cyberguard:// protocol used by the toast's Open Dashboard button.
    if sys.platform == "win32":
        try:
            registered = windows_integration.register_all()
            if registered.get("aumid") or registered.get("protocol"):
                print("[launcher] Windows toast branding + cyberguard:// "
                      "protocol registered for this user.")
        except Exception as exc:
            print(f"[launcher] Windows branding registration skipped: {exc}")

    # ---- Demo mode: seed data + baseline check ----
    start_backup = True
    start_normal_activity = args.demo

    if args.demo:
        print("[launcher] Demo mode: seeding demo data...")
        seed_cmd = [PY, str(FINAL / "seed_demo_data.py"),
                    "--seed", "42", "--folder", str(WATCHED_FOLDER)]
        seed = subprocess.run(seed_cmd, cwd=BASE_DIR, capture_output=True, text=True)
        print(seed.stdout)
        if seed.stderr:
            print("STDERR:", seed.stderr)
        if seed.returncode != 0:
            print("[launcher] ERROR: seed_demo_data.py failed.")
            return 1

        # Baseline check
        ok, messages = baseline_check()
        if not ok:
            print("\n[launcher] BASELINE CHECK WARNING:")
            for m in messages:
                print(f"  - {m}")
            print("  The watched folder may already be in an attacked state.")
            print("  The first backup snapshot would capture that state.")
            try:
                ans = input("  Start backup agent anyway? [y/N]: ").strip().lower()
            except EOFError:
                ans = "n"
            if ans != "y":
                print("[launcher] Skipping backup agent start per user choice.")
                start_backup = False
            else:
                print("[launcher] Proceeding with backup agent.")
        else:
            print("[launcher] Baseline check passed — no attack artifacts detected.")

    # Fail-safe: always boot into protected mode (clear stale pause flag).
    try:
        import state_store as _ss
        _ss.set_protection_state(DATABASE_PATH, False, minutes=None, reason="boot reset")
    except Exception:
        pass

    # ---- Start components in order: api, worker, monitor, backup ----
    for comp in COMPONENTS:
        if not comp["auto"]:
            continue
        if comp["name"] == "backup" and not start_backup:
            continue
        if comp["name"] == "normal-activity" and not start_normal_activity:
            continue
        if not start_component(comp):
            print(f"[launcher] Aborting due to failure starting {comp['name']}.")
            stop_all()
            return 1

    # Start normal-activity simulator if demo mode
    if start_normal_activity:
        # Look the component up by name instead of relying on its list index.
        normal_activity = next(
            comp for comp in COMPONENTS if comp["name"] == "normal-activity"
        )
        if not start_component(normal_activity):
            print("[launcher] WARNING: normal_activity.py failed to start.")

    # Wait for API readiness.
    print("[launcher] Waiting for API to become ready...")
    if not wait_for_api():
        print("[launcher] ERROR: API did not become ready. Check api.log.")
        stop_all()
        return 1
    print("[launcher] API is ready (GET /api/status -> 200).")

    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CyberGuard.SME.Desktop")
        except Exception:
            pass

    dashboard_url = f"http://127.0.0.1:{API_PORT}/"
    icon_path = BASE_DIR / "assets" / "cyberguard.ico"
    window = None
    webview = None
    if not args.browser:
        try:
            import webview as _webview
            webview = _webview
            window = webview.create_window(
                "CyberGuard SME", dashboard_url,
                width=1440, height=880, min_size=(960, 640),
                background_color="#112F26")
            print(f"[launcher] Opening dashboard window: {dashboard_url}")

            global _WINDOW
            _WINDOW = window

            if hasattr(window.events, "shown"):
                def _on_window_shown(*args, **kwargs):
                    try:
                        win = kwargs.get("window") or kwargs.get("win")
                        if win is None and args:
                            win = args[0]
                        if win is None:
                            win = _WINDOW
                        if win is None:
                            return
                        _persist_live_window(win, DATABASE_PATH)
                        # In-process wake-up (WinForms STA thread when available).
                        try:
                            hwnd = int(getattr(win, "hwnd", 0) or 0)
                        except Exception:
                            hwnd = 0
                        try:
                            windows_integration.wake_webview_window(win, hwnd or None)
                        except Exception:
                            pass
                    except Exception as exc:
                        try:
                            print(f"[launcher] _on_window_shown error: {exc}", flush=True)
                        except Exception:
                            pass
                window.events.shown += _on_window_shown

            if hasattr(window.events, "restored"):
                def _on_window_restored(*_a, **_k):
                    try:
                        if window is not None:
                            window.evaluate_js(
                                "window.dispatchEvent(new Event('resize'));"
                            )
                            windows_integration.wake_webview_window(window, None)
                    except Exception:
                        pass
                window.events.restored += _on_window_restored
        except Exception as exc:
            print(f"[launcher] Could not start dashboard window ({exc}); using browser instead.")
            window = None
            webview = None

    if window is None:
        print(f"[launcher] Opening dashboard: {dashboard_url}")
        try:
            webbrowser.open(dashboard_url)
        except Exception as exc:
            print(f"[launcher] Could not open browser: {exc}")

    stop_flag = Path(os.environ.get("CG_STOP_FLAG", str(BASE_DIR / "stop.flag")))

    def destroy_window():
        if window is not None:
            try:
                window.destroy()
            except Exception:
                pass
        # The desktop window is going away: drop the persisted handle so a
        # later --focus never tries to raise a dead window.
        try:
            windows_integration.clear_window_handle(DATABASE_PATH)
        except Exception:
            pass

    def request_shutdown():
        global shutting_down
        if shutting_down:
            return
        shutting_down = True
        destroy_window()

    def on_window_closed():
        request_shutdown()

    if window is not None:
        window.events.closed += on_window_closed

    def supervision_loop():
        while not shutting_down:
            print_status()
            time.sleep(1)

            for comp in COMPONENTS:
                name = comp["name"]
                if comp["name"] == "backup" and not start_backup:
                    continue
                if comp["name"] == "normal-activity" and not start_normal_activity:
                    continue
                p = procs.get(name)
                if p is None:
                    continue
                if p.poll() is not None:
                    print_status(force_newline=True)
                    if not restart_component(name):
                        print(f"[launcher] {name} will not be restarted.")

            if stop_flag.exists():
                print("\n[launcher] Stop flag found; shutting down.")
                request_shutdown()
                break

    def handle_signal(signum, frame):
        request_shutdown()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    supervisor = threading.Thread(target=supervision_loop, name="supervisor", daemon=True)
    supervisor.start()
    print("\n[launcher] All components running. Supervising...")
    print("[launcher] Press Ctrl+C, use a stop flag, or close the window to stop everything.\n")

    try:
        if window is not None:
            try:
                start_kwargs = {}
                if icon_path.is_file():
                    start_kwargs["icon"] = str(icon_path)

                def _startup():
                    # Wait for main window to load, then create toast_window
                    # sequentially to avoid WebView2 environment race.
                    try:
                        if window is not None and hasattr(window, "events") and hasattr(window.events, "loaded"):
                            window.events.loaded.wait(timeout=5.0) if hasattr(window.events.loaded, "wait") else None
                    except Exception:
                        pass
                    time.sleep(1.0)

                start_kwargs["func"] = _startup
                webview.start(**start_kwargs)
            except Exception as exc:
                print(f"\n[launcher] Dashboard window failed ({exc}); opening browser instead.")
                try:
                    webbrowser.open(dashboard_url)
                except Exception as exc2:
                    print(f"[launcher] Could not open browser: {exc2}")
                while not shutting_down:
                    time.sleep(0.5)
        else:
            while not shutting_down:
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        request_shutdown()
        supervisor.join(timeout=3)
        stop_all()
        print("[launcher] All components stopped. Goodbye.")


if __name__ == "__main__":
    # Handle the protocol fast-path before importing/starting anything else.
    if "--focus" in sys.argv[1:]:
        sys.exit(windows_integration.handle_focus_request(sys.argv[1:]))
    sys.exit(main())
