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
import importlib
import io
import json
import math
import multiprocessing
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

from app_paths import (  # noqa: E402
    FINAL_DIR,
    get_backup_destination,
    get_data_dir,
    get_database_path,
    get_default_watched_folders,
    get_resource_path,
    existing_watched_folders,
    get_restore_root,
    get_watched_folders,
    get_watched_folder,
    has_configured_watched_folders,
)
from config import (  # noqa: E402
    BASE_DIR,
    BACKUP_DESTINATION,
    BACKUP_INTERVAL_MINUTES,
    BACKUP_HEALTH_SLACK_SECONDS,
    DATABASE_PATH,
    ENTROPY_HIGH_THRESHOLD,
    MONITOR_STALE_SECONDS,
    RESTORE_ROOT,
    RESTORE_TARGET,
    MAX_RESTARTS,
    RESTART_DELAY_SECONDS,
    API_PORT,
    WATCHED_FOLDER,
)

import canary
import windows_integration

try:
    multiprocessing.freeze_support()
except Exception:
    pass


def _install_frozen_streams():
    """PyInstaller ``--windowed`` builds run with console=False, which leaves
    ``sys.stdout`` / ``sys.stderr`` as ``None``.  Any ``print``/logging use then
    raises ``AttributeError`` and silently kills API/workers.  Route diagnostics
    to an append-only log file in the writable data dir instead.
    """
    if not getattr(sys, "frozen", False):
        return False
    if sys.stdout is not None and sys.stderr is not None:
        return False
    try:
        log_dir = get_data_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_fh = open(log_dir / "cyberguard.log", "ab")
        sys.stdout = io.TextIOWrapper(log_fh, encoding="utf-8", line_buffering=True)
        sys.stderr = io.TextIOWrapper(log_fh, encoding="utf-8", line_buffering=True)
        return True
    except Exception:
        return False


_FROZEN_STREAMS_INSTALLED = _install_frozen_streams()

PY = sys.executable
FINAL = FINAL_DIR  # bundled root when frozen, project root in dev
# Frozen-aware writable/runtime path overrides (identical to config values
# in development so dev workflows and the pytest suite are untouched).
WATCHED_FOLDER = get_watched_folder()
WATCHED_FOLDERS = get_watched_folders()
BACKUP_DESTINATION = get_backup_destination()
DATABASE_PATH = get_database_path()
RESTORE_ROOT = get_restore_root()
RESTORE_TARGET = get_restore_root() / "restored"


def _refresh_runtime_globals() -> None:
    """Re-read persisted paths from install_config.json (vault / watched).

    Called after a backup-vault or watched-folder reload nonce is observed so
    the supervised component processes pick up the latest configuration.
    """
    global BACKUP_DESTINATION, WATCHED_FOLDERS, WATCHED_FOLDER
    BACKUP_DESTINATION = get_backup_destination()
    WATCHED_FOLDERS = get_watched_folders()
    WATCHED_FOLDER = WATCHED_FOLDERS[0] if WATCHED_FOLDERS else WATCHED_FOLDER

# Set in main() from --enable-canary / CG_ENABLE_CANARY; the monitor's args
# lambda reads it when the component is started.
CANARY_ENABLED = True


def _watched_cli_args(flag: str = "--watched") -> list:
    """Repeat *flag* once per configured watched folder."""
    args = []
    for folder in WATCHED_FOLDERS:
        args.extend([flag, str(folder)])
    return args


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
            _watched_cli_args() + ["--db", str(DATABASE_PATH)]
            + (["--enable-canary"] if CANARY_ENABLED else [])
        ),
        "auto": True,
    },
    {
        "name": "backup",
        "script": "backup_agent.py",
        "args": lambda: _watched_cli_args() + [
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
        "args": lambda: _watched_cli_args() + [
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

# Managed worker roles.  Dashboard-facing component names are shorter than the
# process roles, so every spawned subprocess is registered under exactly one
# stable role (never two API/worker/monitor/backup/notifier instances).
COMPONENT_ROLES = {
    "api": "api",
    "worker": "command_worker",
    "monitor": "file_monitor",
    "backup": "backup_agent",
    "normal-activity": "normal_activity",
    "notifier": "notifier",
}
ROLE_ORDER = (
    "api", "command_worker", "file_monitor", "backup_agent", "notifier",
    "normal_activity",
)

# Global state for supervision.
procs = {}          # name -> subprocess.Popen
role_procs = {}     # role -> subprocess.Popen (strictly one per role)
restart_counts = {} # name -> int
log_files = {}      # name -> file handle
started_order = []  # list of names in start order
shutting_down = False


def component_role(name: str) -> str:
    """Return the single process role for a component name."""
    return COMPONENT_ROLES.get(name, name)

class _WatchedFolderPicker:
    def pick_watched_folder(self):
        """Open the native folder picker and return the selected path.

        Persisting the new folder is the API's job (``POST
        /api/settings/watched-folders``) so the picker never overwrites the
        multi-folder list with a single legacy value.
        """
        try:
            import webview as _wv
            win = _WINDOW
            if win is not None and hasattr(win, "create_file_dialog"):
                result = win.create_file_dialog(_wv.FOLDER_DIALOG)
                if result:
                    folder = result[0] if isinstance(result, (list, tuple)) else result
                    if folder:
                        return os.path.expandvars(os.path.expanduser(str(folder)))
        except Exception:
            pass
        return None

    def pick_restore_folder(self):
        """Open the native folder picker for a restore destination.

        Uses the same GUI-thread ``create_file_dialog`` bridge as the watched
        folder / backup vault pickers, so the dialog always runs on the window's
        thread.
        """
        try:
            import webview as _wv
            win = _WINDOW
            if win is not None and hasattr(win, "create_file_dialog"):
                result = win.create_file_dialog(_wv.FOLDER_DIALOG)
                if result:
                    folder = result[0] if isinstance(result, (list, tuple)) else result
                    if folder:
                        return os.path.expandvars(os.path.expanduser(str(folder)))
        except Exception:
            pass
        return None

    def pick_backup_vault_folder(self):
        """Open the native folder picker for the snapshot vault location."""
        return self.pick_restore_folder()

    # Backward-compatible camelCase aliases used by the dashboard.
    def pickWatchedFolder(self):
        return self.pick_watched_folder()

    # camelCase alias for the restore picker.
    def pickRestoreFolder(self):
        return self.pick_restore_folder()

    # camelCase alias for the backup-vault picker (the dashboard probes this
    # first; without it the picker silently fell back to the watched-folder
    # dialog and could select the wrong folder type).
    def pickBackupVaultFolder(self):
        return self.pick_backup_vault_folder()

_api = _WatchedFolderPicker()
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
# System tray controller
# ----------------------------------------------------------------------

TRAY_MINIMIZE_NOTICE = "CyberGuard SME is still protecting your folders in the system tray"


def _build_fallback_tray_icon(size: int = 64):
    """Generate a CyberGuard shield/badge PIL.Image when the .ico is missing."""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(2, size // 16)
    shield = [
        (size // 2, pad),
        (size - pad, size // 4),
        (size - pad, int(size * 0.58)),
        (size // 2, size - pad),
        (pad, int(size * 0.58)),
        (pad, size // 4),
    ]
    draw.polygon(shield, fill=(17, 47, 38, 255), outline=(52, 211, 153, 255))
    draw.line(
        [
            (int(size * 0.30), int(size * 0.52)),
            (int(size * 0.45), int(size * 0.67)),
            (int(size * 0.72), int(size * 0.36)),
        ],
        fill=(52, 211, 153, 255),
        width=max(2, size // 12),
    )
    return img


def load_tray_icon_image(icon_path: Path = None):
    """Load the CyberGuard .ico as a PIL.Image, falling back to a generated shield."""
    from PIL import Image

    if icon_path is None:
        icon_path = get_resource_path("assets") / "cyberguard.ico"
    try:
        if Path(icon_path).is_file():
            with Image.open(icon_path) as im:
                return im.convert("RGBA")
    except Exception:
        pass
    return _build_fallback_tray_icon()


class TrayController:
    """Manages the pystray system tray icon and close-to-tray lifecycle."""

    def __init__(
        self,
        *,
        on_open,
        on_exit,
        icon_path: Path = None,
        status_text: str = "Protection Active",
        pystray_module=None,
    ):
        self._on_open = on_open
        self._on_exit = on_exit
        self._icon_path = icon_path
        self._status_text = status_text
        self._pystray = pystray_module
        self._icon = None
        self.active = False
        self.allow_quit = False
        self._notified_minimize = False

    def start(self) -> bool:
        """Start the detached tray icon. Returns False on failure (graceful fallback)."""
        try:
            pystray_mod = self._pystray
            if pystray_mod is None:
                import pystray as pystray_mod
            image = load_tray_icon_image(self._icon_path)
            menu = pystray_mod.Menu(
                pystray_mod.MenuItem(
                    "Open CyberGuard SME",
                    lambda icon, item: self._handle_open(),
                    default=True,
                ),
                pystray_mod.MenuItem(self._status_text, None, enabled=False),
                pystray_mod.Menu.SEPARATOR,
                pystray_mod.MenuItem(
                    "Exit CyberGuard SME",
                    lambda icon, item: self._handle_exit(),
                ),
            )
            self._icon = pystray_mod.Icon(
                "CyberGuardSME",
                image,
                "CyberGuard SME",
                menu,
            )
            self._icon.run_detached()
            self.active = True
            return True
        except Exception as exc:
            self._icon = None
            self.active = False
            print(f"[launcher] System tray unavailable ({exc}); using standard close.", flush=True)
            return False

    def stop(self) -> None:
        """Stop and remove the tray icon if running."""
        self.active = False
        icon = self._icon
        self._icon = None
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                pass

    def _notify_minimize(self) -> None:
        print(f"[launcher] {TRAY_MINIMIZE_NOTICE}", flush=True)
        icon = self._icon
        if icon is not None and hasattr(icon, "notify"):
            try:
                if getattr(icon, "HAS_NOTIFICATION", True):
                    icon.notify(TRAY_MINIMIZE_NOTICE, "CyberGuard SME")
            except Exception:
                pass

    def handle_window_closing(self, window=None) -> bool:
        """pywebview closing handler: hide to tray unless allow_quit is True."""
        if self.allow_quit or not self.active:
            return True
        if window is not None:
            try:
                window.hide()
            except Exception:
                pass
        if not self._notified_minimize:
            self._notified_minimize = True
            self._notify_minimize()
        return False

    def _handle_open(self) -> None:
        try:
            if callable(self._on_open):
                self._on_open()
        except Exception as exc:
            print(f"[launcher] Tray open error: {exc}", flush=True)

    def _handle_exit(self) -> None:
        self.allow_quit = True
        self.stop()
        try:
            if callable(self._on_exit):
                self._on_exit()
        except Exception as exc:
            print(f"[launcher] Tray exit error: {exc}", flush=True)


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


def running_instance_port() -> int:
    """Return the loopback port of a live CyberGuard instance, or ``0``.

    ``runtime.json`` is only a hint (it can be stale after a crash), so the
    loopback API must also answer with the dashboard status payload before a
    second launch forwards to it instead of starting a duplicate stack.
    """
    try:
        import focus_protocol
        runtime = focus_protocol.read_runtime()
        port = int(runtime.get("port") or API_PORT)
    except Exception:
        port = int(API_PORT)
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/api/status", timeout=1.0
        ) as response:
            if not (200 <= int(getattr(response, "status", 200)) < 500):
                return 0
            payload = json.loads(response.read().decode("utf-8") or "{}")
    except Exception:
        return 0
    return port if isinstance(payload, dict) and "active_alerts" in payload else 0


def activate_running_instance(port: int) -> bool:
    """Raise an already-running dashboard instead of starting a second copy.

    Uses the same ``/api/window/focus`` hand-off as the non-elevated
    ``CyberGuardFocus.exe`` helper, falling back to the HWND restore path.  A
    live instance exists either way, so the caller never starts a duplicate.
    """
    try:
        import focus_protocol
        runtime = focus_protocol.read_runtime()
        token = str(runtime.get("token") or "")
        result = focus_protocol.request_focus(port, token, "overview")
        if result is not None:
            if result.get("native") is False:
                focus_protocol.open_browser_fallback(port, "overview")
            return True
    except Exception:
        pass
    try:
        windows_integration.handle_focus_request(["--focus"])
    except Exception:
        pass
    return False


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

    # A missing watched folder is not fatal: other roots must keep running and
    # Settings must be able to show the missing one. It is reported as a
    # warning during startup instead (see main()). The backup vault must not
    # overlap any configured root, present or missing.
    for folder in WATCHED_FOLDERS:
        if is_path_inside(BACKUP_DESTINATION, folder):
            errors.append(
                f"Backup destination ({BACKUP_DESTINATION}) is inside the "
                f"watched folder ({folder}). Refusing: backups would "
                f"recursively include their own output and the monitor would "
                f"see backup writes as file activity."
            )
        elif is_path_inside(folder, BACKUP_DESTINATION):
            errors.append(
                f"Watched folder ({folder}) is inside the backup destination "
                f"({BACKUP_DESTINATION}). Refusing: the monitor would see "
                f"backup writes as file activity and backups could recurse "
                f"into their own snapshots."
            )

    # Port must be free.
    if not port_free(API_PORT):
        errors.append(f"Port {API_PORT} is already in use.")

    # Restore root must cover the restore target. The backup destination is a
    # user-chosen vault and may legitimately live anywhere (for example on the
    # Desktop or another drive), so it is not constrained by RESTORE_ROOT.
    if not is_path_inside(RESTORE_TARGET, RESTORE_ROOT):
        errors.append(
            f"Restore root ({RESTORE_ROOT}) does not cover restore target "
            f"({RESTORE_TARGET}). Refusing: restore target must be inside "
            f"restore root."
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
        # Canary decoy artifacts are expected tripwire content (they are the
        # bait itself), never signs of an already-attacked state: skip them so a
        # healthy deployment's decoy set does not read as an infection.
        if canary.is_canary_artifact(path):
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

def _worker_module_name(script: str) -> str:
    """Strip a ``.py`` suffix: ``api.py`` -> ``api``."""
    return script[:-3] if script.endswith(".py") else script


def run_worker(worker_script: str, worker_args: list) -> int:
    """Dispatch an internal worker module in-process.

    Frozen builds spawn ``CyberGuardSME.exe --run-worker <module> <args...>``
    and the launcher executes the named worker's ``main()`` here, so supervised
    components never re-enter the launcher loop.
    """
    module_name = _worker_module_name(worker_script)
    module = importlib.import_module(module_name)
    main = getattr(module, "main", None)
    if main is None:
        print(f"[launcher] Worker module {module_name} has no main().")
        return 1
    previous_argv = list(sys.argv)
    # argv[0] is the program name; worker args must start at argv[1] so the
    # worker's argparse sees exactly the forwarded options.
    sys.argv = [sys.argv[0] if sys.argv else module_name] + list(worker_args)
    try:
        result = main()
    finally:
        sys.argv = previous_argv
    return int(result) if isinstance(result, int) else 0


def component_output_log_path(name: str) -> Path:
    """Console/stdout capture file for one component.

    ``notifier.py`` already attaches its own ``FileHandler`` to
    ``notifier.log``.  Capturing the subprocess stdout/stderr to the same file
    made every record appear twice (once from logging, once from the console
    handler).  Route the notifier's stream copy to a distinct file so
    ``notifier.log`` has a single writer.
    """
    filename = "notifier.console.log" if name == "notifier" else f"{name}.log"
    return get_data_dir() / filename


def start_component(comp: dict) -> bool:
    """Start one component, replacing any existing instance of its role."""
    name = comp["name"]
    # Vault/config migrations restart a role in place.  Never spawn a second
    # worker while the previous handle is still alive: terminate + wait (force
    # kill after the timeout) and drop its old log before opening a new one.
    _stop_component_process(name)

    if getattr(sys, "frozen", False):
        # Frozen build: same executable, internal worker dispatch flag.
        cmd = [sys.executable, "--run-worker", comp["script"]] + comp["args"]()
    else:
        script = FINAL / comp["script"]
        cmd = [PY, str(script)] + comp["args"]()

    log_path = component_output_log_path(name)
    log_fh = open(log_path, "ab")

    try:
        p = subprocess.Popen(
            cmd, cwd=str(FINAL_DIR),
            stdin=subprocess.DEVNULL,
            stdout=log_fh, stderr=log_fh,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            ),
        )
    except Exception as exc:
        try:
            log_fh.close()
        except Exception:
            pass
        print(f"\n[launcher] FAILED to start {name}: {exc}")
        return False

    log_files[name] = log_fh
    procs[name] = p
    role_procs[component_role(name)] = p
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


def _terminate_process(p, timeout: float = 5.0) -> bool:
    """Terminate *p*, wait for exit, then force-kill after *timeout*.

    The wait is mandatory: returning before the OS reaps the child is what
    used to let a replacement worker race its predecessor for the same log and
    state-store rows.
    """
    if p is None:
        return False
    try:
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=timeout)
    except Exception:
        try:
            p.kill()
        except Exception:
            pass
        try:
            p.wait(timeout=timeout)
        except Exception:
            pass
    return True


def _stop_component_process(name: str) -> bool:
    """Stop a running component quietly (no shutdown flag). Returns True if any.

    Both the component-name and the role registry are consulted so a handle
    can never be orphaned by an earlier spawn that overwrote ``procs[name]``.
    """
    role = component_role(name)
    handles = []
    for proc in (procs.pop(name, None), role_procs.pop(role, None)):
        if proc is not None and all(proc is not seen for seen in handles):
            handles.append(proc)
    for proc in handles:
        _terminate_process(proc)

    log_fh = log_files.pop(name, None)
    if log_fh is not None and not log_fh.closed:
        try:
            log_fh.close()
        except Exception:
            pass
    return bool(handles)


def reload_watched_folders() -> list:
    """Re-read watched folders and restart monitor/backup/normal-activity.

    Called when the API persists a change to the watched-folder list.  The
    desktop window and the API process stay up; only the folder-dependent
    workers are restarted with the new ``--watched`` arguments.
    """
    global WATCHED_FOLDERS, WATCHED_FOLDER
    WATCHED_FOLDERS = get_watched_folders()
    WATCHED_FOLDER = WATCHED_FOLDERS[0]

    for name in ("monitor", "backup", "normal-activity"):
        if name not in procs and name not in started_order:
            continue
        was_running = name in procs
        _stop_component_process(name)
        if not was_running:
            continue
        if name == "normal-activity" and name not in started_order:
            continue
        comp = next((c for c in COMPONENTS if c["name"] == name), None)
        if comp is not None:
            start_component(comp)
    print(f"\n[launcher] Watched folders reloaded: "
          f"{', '.join(str(p) for p in WATCHED_FOLDERS)}")
    return WATCHED_FOLDERS


def restart_component(name: str) -> bool:
    """Restart a crashed component. Returns True if restart attempted."""
    count = restart_counts.get(name, 0)
    if count >= MAX_RESTARTS:
        print(f"\n[launcher] {name} has exceeded {MAX_RESTARTS} restarts; "
              f"giving up (crash-loop cap).")
        return False

    comp = next(c for c in COMPONENTS if c["name"] == name)
    old = procs.get(name)
    code = old.returncode if old is not None else None
    print(f"\n[launcher] {name} died (code={code}), "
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
    """Terminate every component and every registered role. Returns exit codes."""
    global shutting_down
    shutting_down = True
    print("\n[launcher] Stopping all components...")

    exit_codes = {}
    handles = []
    seen = set()

    names = list(reversed(started_order))
    for name in list(procs):
        if name not in names:
            names.append(name)
    for name in names:
        p = procs.pop(name, None)
        if p is not None and id(p) not in seen:
            seen.add(id(p))
            handles.append((name, p))
    # A handle that was replaced before this stop pass may only be present in
    # the role registry; terminate it too rather than leaking a child.
    for role in ROLE_ORDER + tuple(r for r in role_procs if r not in ROLE_ORDER):
        p = role_procs.pop(role, None)
        if p is not None and id(p) not in seen:
            seen.add(id(p))
            handles.append((role, p))

    for name, p in handles:
        _terminate_process(p)
        exit_codes[name] = getattr(p, "returncode", None)
        lf = log_files.pop(name, None)
        if lf and not lf.closed:
            try:
                lf.close()
            except Exception:
                pass

    # Close any log handles whose component was not in the registry.
    for name, lf in list(log_files.items()):
        if lf and not lf.closed:
            try:
                lf.close()
            except Exception:
                pass
        log_files.pop(name, None)

    procs.clear()
    role_procs.clear()
    started_order.clear()

    # Confirm port is free.
    port_ok = port_free(API_PORT)
    status = "free" if port_ok else "STILL IN USE"
    print(f"[launcher] Port {API_PORT}: {status}")

    # Confirm no leftover processes we started.
    leftover = [n for n, p in handles if getattr(p, "poll", lambda: 0)() is None]
    if leftover:
        print(f"[launcher] WARNING: leftover processes: {leftover}")
    else:
        print(f"[launcher] All {len(handles)} components stopped cleanly.")

    return exit_codes


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main(argv=None):
    global shutting_down, CANARY_ENABLED, _WINDOW

    argv = list(sys.argv[1:] if argv is None else argv)

    # Frozen-build internal worker dispatch: CyberGuardSME.exe --run-worker
    # <module> <args...> runs the named worker in-process before any
    # launcher/GUI logic.
    if "--run-worker" in argv:
        idx = argv.index("--run-worker")
        return run_worker(argv[idx + 1], argv[idx + 2:])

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
        "--no-tray", dest="no_tray", action="store_true", default=False,
        help="Disable system tray icon and close-to-tray persistence"
    )
    parser.add_argument(
        "--focus", nargs="?", const=windows_integration.PROTOCOL_URI, default=None,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)

    # Single-instance activation: opening CyberGuardSME.exe while the elevated
    # dashboard is already running (even minimized or hidden in the tray) must
    # raise that window rather than fail the port check or start a duplicate
    # stack.  ``--browser`` deliberately requests a separate browser dashboard
    # and keeps the legacy startup path.
    if not args.browser:
        running_port = running_instance_port()
        if running_port:
            focused = activate_running_instance(running_port)
            if focused:
                print(f"[launcher] CyberGuard is already running on port "
                      f"{running_port}; focused the existing dashboard.")
            else:
                print(f"[launcher] CyberGuard is already running on port "
                      f"{running_port}; open http://127.0.0.1:{running_port}/ "
                      "to view it.")
            return 0

    _canary_env = os.environ.get("CG_ENABLE_CANARY", "").strip().lower()
    _canary_off = _canary_env in {"0", "false", "no", "off"}
    CANARY_ENABLED = (not args.disable_canary) and (not _canary_off)

    print("=" * 60)
    print("CyberGuard SME - System Launcher")
    print("=" * 60)
    print(f"Config:           config.py")
    print(f"Database:         {DATABASE_PATH}")
    print(f"Watched folders:  {', '.join(str(p) for p in WATCHED_FOLDERS)}")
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

    # ---- Required runtime folders on first run ----
    # Configured watched folders are NOT auto-created: if one is missing (for
    # example an unplugged drive), the workers skip it while the rest keep
    # working, and /api/status surfaces it for the Settings "Folder not found"
    # pill. The backup vault is ours to create.
    #
    # The *default fallback* folder is different: on a first run with no
    # install_config.json the monitor (and therefore the canary tripwire) has
    # nowhere to bind, which surfaced as an offline "4 / 5 Healthy" dashboard.
    # Create only that fallback so an unconfigured install still arms.
    if not has_configured_watched_folders():
        defaults = get_default_watched_folders()
        current = [os.path.normcase(str(p)) for p in WATCHED_FOLDERS]
        if current == [os.path.normcase(str(p)) for p in defaults]:
            try:
                for folder in defaults:
                    folder.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                print(f"[launcher] Could not create default watched folder: {exc}")
    existing_watched_folders(WATCHED_FOLDERS)
    if not BACKUP_DESTINATION.exists():
        BACKUP_DESTINATION.mkdir(parents=True, exist_ok=True)
        print(f"[launcher] Created backup destination: {BACKUP_DESTINATION}")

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
    # cyberguardsme:// protocol used by the toast's Open Dashboard button.
    # The frozen build registers the non-elevated CyberGuardFocus.exe helper;
    # source checkouts fall back to the pythonw launcher beside the interpreter.
    if sys.platform == "win32":
        try:
            helper_exe = None
            if getattr(sys, "frozen", False):
                # ``FINAL_DIR`` is ``<install>\\_internal`` in PyInstaller 6+;
                # the real helper lives beside sys.executable in <install>.
                helper_exe = str(
                    Path(sys.executable).resolve().parent
                    / "CyberGuardFocus.exe"
                )
            registered = windows_integration.register_all(
                helper_executable=helper_exe,
                elevated=windows_integration.is_admin(),
            )
            if registered.get("aumid") or registered.get("protocol"):
                print("[launcher] Windows toast branding + cyberguardsme:// "
                      "protocol registered for this user.")
        except Exception as exc:
            print(f"[launcher] Windows branding registration skipped: {exc}")

    # ---- Demo mode: seed data + baseline check ----
    start_backup = True
    start_normal_activity = args.demo

    if args.demo:
        print("[launcher] Demo mode: seeding demo data...")
        if getattr(sys, "frozen", False):
            seed_cmd = [sys.executable, "--run-worker", "seed_demo_data.py",
                        "--seed", "42", "--folder", str(WATCHED_FOLDER)]
        else:
            seed_cmd = [PY, str(FINAL / "seed_demo_data.py"),
                        "--seed", "42", "--folder", str(WATCHED_FOLDER)]
        seed = subprocess.run(seed_cmd, cwd=str(FINAL_DIR), capture_output=True, text=True, stdin=subprocess.DEVNULL)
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
    icon_path = get_resource_path("assets") / "cyberguard.ico"
    window = None
    webview = None
    if not args.browser:
        try:
            import webview as _webview
            webview = _webview
            window = webview.create_window(
                "CyberGuard SME", dashboard_url,
                width=1440, height=880, min_size=(960, 640),
                background_color="#112F26", js_api=_api)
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

    stop_flag = Path(
        os.environ.get("CG_STOP_FLAG", str(get_data_dir() / "stop.flag"))
    )

    tray = None

    def restore_window():
        if window is None:
            return
        try:
            window.show()
        except Exception:
            pass
        # Restore the pywebview Form state (minimized -> normal) so a
        # tray-hidden / minimized window wakes correctly from a toast deep-link.
        try:
            restore_fn = getattr(window, "restore", None)
            if callable(restore_fn):
                restore_fn()
        except Exception:
            pass
        try:
            hwnd = int(getattr(window, "hwnd", 0) or 0)
        except Exception:
            hwnd = 0
        if not hwnd:
            try:
                hwnd = windows_integration.load_window_handle(DATABASE_PATH) or 0
            except Exception:
                hwnd = 0
        try:
            windows_integration.wake_webview_window(window, hwnd or None)
        except Exception:
            pass
        if hwnd:
            try:
                windows_integration.bring_to_front(hwnd)
            except Exception:
                pass
        # Brief "on top" toggle to win the foreground race for a toast-driven
        # activation; reverts immediately so the window keeps normal focus.
        try:
            window.on_top = True
        except Exception:
            pass
        try:
            window.on_top = False
        except Exception:
            pass

    def invoke_focus_tab(win, tab: str) -> None:
        """Ask the loaded pywebview frontend to switch to *tab*."""
        try:
            if win is None or not hasattr(win, "evaluate_js"):
                return
            win.evaluate_js(
                "window.cyberguardFocusTab && window.cyberguardFocusTab("
                + json.dumps(tab) + ")"
            )
        except Exception:
            pass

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
        if tray is not None:
            tray.allow_quit = True
            tray.stop()
        destroy_window()

    def on_window_closed():
        request_shutdown()

    if window is not None:
        if not args.no_tray:
            tray = TrayController(
                on_open=restore_window,
                on_exit=request_shutdown,
                icon_path=icon_path,
            )
            if tray.start():
                if hasattr(window.events, "closing"):
                    window.events.closing += lambda *a, **kw: tray.handle_window_closing(window)
            else:
                tray = None
        window.events.closed += on_window_closed

    def supervision_loop():
        reload_nonce = {"seen": ""}
        vault_nonce = {"seen": ""}
        try:
            import state_store as _ss
            reload_nonce["seen"] = _ss.get_setting(
                DATABASE_PATH, "watched_folders_reload_nonce", "") or ""
            vault_nonce["seen"] = _ss.get_setting(
                DATABASE_PATH, "backup_vault_reload_nonce", "") or ""
        except Exception:
            pass

        while not shutting_down:
            print_status()
            time.sleep(1)

            # The API process cannot touch our child processes directly, so it
            # publishes a nonce in the shared store; pick it up and restart
            # only the folder-dependent workers.
            try:
                import state_store as _ss
                nonce = _ss.get_setting(
                    DATABASE_PATH, "watched_folders_reload_nonce", "") or ""
            except Exception:
                nonce = ""
            if nonce and nonce != reload_nonce["seen"]:
                reload_nonce["seen"] = nonce
                try:
                    reload_watched_folders()
                except Exception as exc:
                    print(f"\n[launcher] Watched-folder reload failed: {exc}")

            # A backup-vault move publishes its own nonce so the supervised
            # backup agent + command worker pick up the new location.
            try:
                import state_store as _ss
                vault_nonce_now = _ss.get_setting(
                    DATABASE_PATH, "backup_vault_reload_nonce", "") or ""
            except Exception:
                vault_nonce_now = ""
            if vault_nonce_now and vault_nonce_now != vault_nonce["seen"]:
                vault_nonce["seen"] = vault_nonce_now
                _refresh_runtime_globals()
                try:
                    restart_component("backup")
                except Exception as exc:
                    print(f"\n[launcher] Backup vault restart failed: {exc}")
                try:
                    restart_component("worker")
                except Exception as exc:
                    print(f"\n[launcher] Worker vault restart failed: {exc}")

            # Restore a tray-hidden window when a toast deep-link (--focus) arrives.
            pending_focus_tab = ""
            try:
                import state_store as _ss
                if (_ss.get_setting(DATABASE_PATH, "pending_window_show", "") or "") == "1":
                    _ss.set_setting(DATABASE_PATH, "pending_window_show", "")
                    restore_window()
                pending_focus_tab = _ss.get_setting(
                    DATABASE_PATH, "pending_focus_tab", "") or ""
                if pending_focus_tab:
                    _ss.set_setting(DATABASE_PATH, "pending_focus_tab", "")
            except Exception:
                pending_focus_tab = ""

            if pending_focus_tab and window is not None and pending_focus_tab in (
                    "alerts", "overview", "backups", "network", "activity", "settings"):
                invoke_focus_tab(window, pending_focus_tab)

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
    # Internal worker dispatch for frozen builds: CyberGuardSME.exe
    # --run-worker <module> <args...> -> runs the worker in-process.
    if "--run-worker" in sys.argv[1:]:
        idx = sys.argv[1:].index("--run-worker")
        sys.exit(run_worker(sys.argv[1:][idx + 1], sys.argv[1:][idx + 2:]))
    # Handle the protocol fast-path before importing/starting anything else.
    if "--focus" in sys.argv[1:]:
        sys.exit(windows_integration.handle_focus_request(sys.argv[1:]))
    sys.exit(main())
