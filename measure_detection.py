#!/usr/bin/env python3
"""Detection-latency smoke harness for file_monitor.py.

Scenarios:
  naive       - 20 files, 0.05 s apart, overwritten with os.urandom(4096)
                and renamed to <name>.locked. Expect one alert (HIT/MISS).
  slow_250ms  - same attack at 0.25 s between files.
  slow_500ms  - same attack at 0.5 s between files.
  slow_1000ms - same attack at 1.0 s between files.
  few_files   - only 4 files, 0.05 s apart.
  no_rename   - 20 files, 0.05 s apart, overwrite in place, no rename.
  mixed_types - 20 files, 0.05 s apart, original extensions cycle
                .txt/.docx/.xlsx/.pdf/.jpg, then rename to .locked.
  with_noise  - naive attack while a background thread makes low-entropy
                edits to 10 separate noise files every 0.1 s, starting 2 s
                before t_start and stopping when the attack ends.
  idle        - no attack for 10 s. Expect no alert
                (CORRECT_NONE/FALSE_ALARM).
  normal_only - benign note edits for 60 s, then a 5 s wait. Expect no alert.
  compressed_bulk - 20 new high-entropy .jpg files, 0.05 s apart. Expect no
                alert; a FALSE_ALARM is a finding, not a harness error.
  copy_jpg    - copies the first 20 files from --jpg-dir into the watched
                folder, --copy-interval apart. Expect no alert.
  copy_mixed  - same, using --mixed-dir. Expect no alert.

Every run gets its own temp folder, temp SQLite DB, and fresh monitor
process so the detector's alert latch and cooldown never carry over.

This script never touches the repository's "test folder" or
cyberguard_demo.db. It writes only:
  results/detection_smoke_<timestamp>.csv
  results/detection_smoke_<timestamp>.md
"""

from __future__ import annotations

import argparse
import ast
import csv
import ctypes
import hashlib
import math
import os
import platform
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
MONITOR_PATH = BASE_DIR / "file_monitor.py"

sys.path.insert(0, str(BASE_DIR))
import state_store  # noqa: E402

# Tuned configuration used by this harness by default. These mirror
# run_rename_cases.py, which starts file_monitor.py with
# --window 2 --event-threshold 10.
DEFAULT_WINDOW_SECONDS = 2
DEFAULT_EVENT_THRESHOLD = 10
ENTROPY_THRESHOLD = 7.5
MAX_EXTENSIONS = 3

BENIGN_FILES = 10
ATTACK_FILES = 20
ATTACK_INTERVAL = 0.05

NOISE_FILES = 10
NOISE_INTERVAL = 0.1
NOISE_PRE_SECONDS = 2.0

NORMAL_ONLY_SECONDS = 60.0
NORMAL_ONLY_WAIT_SECONDS = 5.0
NORMAL_ONLY_EDIT_MIN = 1.0
NORMAL_ONLY_EDIT_MAX = 3.0

COMPRESSED_BULK_FILES = 20
COMPRESSED_BULK_INTERVAL = 0.05
COMPRESSED_BULK_BYTES = 8192

PAYLOAD_FILES = 20
DEFAULT_COPY_INTERVAL = 0.05
PAYLOAD_SAMPLE_BYTES = 4096
PAYLOAD_READ_RETRIES = 3
PAYLOAD_READ_RETRY_DELAY = 0.02

MIXED_EXTENSIONS = (".txt", ".docx", ".xlsx", ".pdf", ".jpg")

ATTACK_SPECS = {
    "naive": {
        "files": ATTACK_FILES,
        "interval": ATTACK_INTERVAL,
        "rename": True,
    },
    "slow_250ms": {"files": 20, "interval": 0.25, "rename": True},
    "slow_500ms": {"files": 20, "interval": 0.5, "rename": True},
    "slow_1000ms": {"files": 20, "interval": 1.0, "rename": True},
    "few_files": {"files": 4, "interval": 0.05, "rename": True},
    "no_rename": {"files": 20, "interval": 0.05, "rename": False},
    "mixed_types": {
        "files": 20,
        "interval": 0.05,
        "rename": True,
        "extensions": MIXED_EXTENSIONS,
    },
    "with_noise": {
        "files": ATTACK_FILES,
        "interval": ATTACK_INTERVAL,
        "rename": True,
    },
}

ATTACK_SCENARIOS = (
    "naive",
    "slow_250ms",
    "slow_500ms",
    "slow_1000ms",
    "few_files",
    "no_rename",
    "mixed_types",
    "with_noise",
)
CONTROL_SCENARIOS = (
    "idle",
    "normal_only",
    "compressed_bulk",
    "copy_jpg",
    "copy_mixed",
)
SCENARIO_NAMES = ATTACK_SCENARIOS + CONTROL_SCENARIOS
EXPECTED_ALERT = {name: "yes" for name in ATTACK_SCENARIOS}
EXPECTED_ALERT.update({name: "no" for name in CONTROL_SCENARIOS})

SETTLE_SECONDS = 1.0
IDLE_SECONDS = 10.0

READY_POLL_INTERVAL = 0.05
ALERT_POLL_INTERVAL = 0.02

MAX_WINERROR32_RETRIES = 5
WINERROR32_DELAY = 0.05

CSV_FIELDS = [
    "scenario",
    "run",
    "expected_alert",
    "config_label",
    "window_s",
    "event_threshold",
    "precreate_wait_s",
    "t_start",
    "detected_at",
    "latency_s",
    "latency_excl_retry_s",
    "attack_interval_s",
    "outcome",
    "event_count",
    "avg_entropy",
    "distinct_extensions",
    "files_affected_at_detection",
    "total_attack_files",
    "retries",
    "retries_before_t_start",
    "retries_before_detection",
    "retry_sleep_before_detection_s",
    "note",
    "payload_label",
    "payload_mean_entropy",
]


class HarnessError(RuntimeError):
    """A harness-side failure (not a detector MISS)."""


# ---------------------------------------------------------------------------
# Metadata for the report header
# ---------------------------------------------------------------------------

def run_git(args) -> str:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        return (proc.stdout or "").strip()
    except Exception as exc:  # pragma: no cover - environment dependent
        return f"<git failed: {exc}>"


def cpu_name() -> str:
    if os.name == "nt":
        try:
            import winreg

            key_path = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                return str(value).strip()
        except Exception:
            pass
    return platform.processor() or "unknown"


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def total_ram_gb():
    if os.name != "nt":
        return None
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return status.ullTotalPhys / (1024 ** 3)
    except Exception:
        pass
    return None


def windows_version() -> str:
    try:
        v = sys.getwindowsversion()
        return (
            f"{platform.platform()} "
            f"(sys.getwindowsversion: {v.major}.{v.minor}.{v.build})"
        )
    except Exception:
        return platform.platform()


def sha256_short(path: Path, length: int = 12) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:length]


MONITOR_ARG_KEYS = {
    "--window": "window",
    "--event-threshold": "event_threshold",
    "--entropy-threshold": "entropy_threshold",
    "--max-extensions": "max_extensions",
}


def read_monitor_argparse_defaults(path: Path) -> dict:
    """Read the actual argparse defaults from file_monitor.py's source."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    defaults = {}
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
            and node.args
        ):
            continue
        first = node.args[0]
        if not (
            isinstance(first, ast.Constant)
            and first.value in MONITOR_ARG_KEYS
        ):
            continue
        for keyword in node.keywords:
            if keyword.arg == "default" and isinstance(
                keyword.value, ast.Constant
            ):
                defaults[MONITOR_ARG_KEYS[first.value]] = keyword.value.value
    missing = [
        key for key in MONITOR_ARG_KEYS.values() if key not in defaults
    ]
    if missing:
        raise HarnessError(
            f"could not read argparse defaults from {path.name}: "
            f"missing {', '.join(missing)}"
        )
    return defaults


def resolve_settings(args, parser) -> dict:
    try:
        monitor_defaults = read_monitor_argparse_defaults(MONITOR_PATH)
    except Exception as exc:
        parser.error(f"could not read file_monitor.py argparse defaults: {exc}")

    if args.launcher_defaults:
        config_label = "launcher defaults"
        window_s = int(monitor_defaults["window"])
        event_threshold = int(monitor_defaults["event_threshold"])
    else:
        window_s = int(args.window)
        event_threshold = int(args.event_threshold)
        config_label = f"tuned {window_s}s/{event_threshold}"

    return {
        "config_label": config_label,
        "window_s": window_s,
        "event_threshold": event_threshold,
        "precreate_wait_s": float(window_s) + 1.0,
        "monitor_defaults": monitor_defaults,
        "launcher_defaults": bool(args.launcher_defaults),
        "jpg_dir": args.jpg_dir,
        "mixed_dir": args.mixed_dir,
        "copy_interval": float(args.copy_interval),
    }


def build_header_lines(settings: dict) -> list:
    git_hash = run_git(["rev-parse", "--short", "HEAD"])
    git_status = run_git(["status", "--short"])
    status_lines = git_status.splitlines() if git_status else ["(empty)"]

    ram = total_ram_gb()
    ram_text = f"{ram:.2f} GB" if ram is not None else "unknown"

    monitor_defaults = settings["monitor_defaults"]
    lines = [
        f"git short hash: {git_hash}",
        f"sha256(measure_detection.py)[:12]: "
        f"{sha256_short(Path(__file__).resolve())}",
        f"sha256(file_monitor.py)[:12]: {sha256_short(MONITOR_PATH)}",
        "git status --short:",
        *(f"  {line}" for line in status_lines),
        f"Python: {sys.version.replace(os.linesep, ' ').strip()}",
        f"Python executable: {sys.executable}",
        f"Windows: {windows_version()}",
        f"CPU: {cpu_name()} ({os.cpu_count()} logical cores)",
        f"RAM: {ram_text}",
        (
            "file_monitor.py argparse defaults: "
            f"window={monitor_defaults['window']} s, "
            f"event_threshold={monitor_defaults['event_threshold']}, "
            f"entropy_threshold={monitor_defaults['entropy_threshold']}, "
            f"max_extensions={monitor_defaults['max_extensions']}"
        ),
        (
            "Configuration used: "
            f"{settings['config_label']} "
            f"(window_s={settings['window_s']}, "
            f"event_threshold={settings['event_threshold']}, "
            f"precreate_wait_s={settings['precreate_wait_s']:g})"
        ),
    ]
    if settings["launcher_defaults"]:
        lines.append(
            "Launcher note: start_system.py passes folder + --db only; "
            "this harness adds --log <temp> for isolation and omits "
            "--window/--event-threshold/--entropy-threshold/"
            "--max-extensions"
        )
    lines.append("Antivirus: record manually")
    return lines


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def format_command(cmd) -> str:
    return " ".join(f'"{part}"' if " " in part else part for part in cmd)


def log_tail(path: Path, line_count: int = 30) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
        return "".join(lines[-line_count:]).rstrip()
    except Exception as exc:
        return f"<could not read monitor log: {exc}>"


def stop_process(proc) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass


def rmtree_with_retries(path: Path, attempts: int = 10,
                        delay: float = 0.2) -> bool:
    target = str(path)
    for attempt in range(attempts):
        try:
            shutil.rmtree(target)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            if attempt == attempts - 1:
                return False
            time.sleep(delay)
    return False


def _is_winerror32(exc: OSError) -> bool:
    return getattr(exc, "winerror", None) == 32


def retry_winerror32(action, counter: dict, description: str,
                     retry_log: list = None):
    """Run action(); retry WinError 32 up to MAX_WINERROR32_RETRIES times.

    Raises HarnessError if the sharing violation never clears. Every retry
    is counted in counter["n"]. When retry_log is given, each retry appends
    {description, start, end} with wall-clock epoch seconds so the caller
    can work out how many retries and how much sleep happened before a
    detection timestamp.
    """
    for attempt in range(MAX_WINERROR32_RETRIES + 1):
        try:
            return action()
        except OSError as exc:
            if not _is_winerror32(exc):
                raise
            if attempt >= MAX_WINERROR32_RETRIES:
                raise HarnessError(
                    f"{description}: WinError 32 still present after "
                    f"{MAX_WINERROR32_RETRIES} retries"
                ) from exc
            counter["n"] += 1
            start = time.time()
            time.sleep(WINERROR32_DELAY)
            end = time.time()
            if retry_log is not None:
                retry_log.append({
                    "description": description,
                    "start": start,
                    "end": end,
                })
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# Monitor lifecycle
# ---------------------------------------------------------------------------

def read_heartbeat_state(db_path: Path):
    """Read the file_monitor heartbeat state without creating the DB."""
    uri = f"file:{db_path.as_posix()}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
    except sqlite3.Error:
        return None
    try:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT state FROM component_status WHERE component='file_monitor'"
        ).fetchone()
        return row["state"] if row is not None else None
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def wait_for_ready(db_path: Path, timeout: float, proc, log_path: Path) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise HarnessError(
                f"monitor exited before becoming ready "
                f"(return code {proc.returncode})"
            )
        if read_heartbeat_state(db_path) == "monitoring":
            return
        time.sleep(READY_POLL_INTERVAL)
    raise HarnessError(
        f"monitor never sent the 'monitoring' heartbeat within {timeout:g} s"
    )


def precreate_benign(folder: Path, counter: dict,
                     retry_log: list) -> None:
    for index in range(1, BENIGN_FILES + 1):
        path = folder / f"note_{index:02d}.txt"
        text = "\n".join([f"Sample note {index}"] * 20)

        def write_note(path=path, text=text):
            path.write_text(text, encoding="utf-8")

        retry_winerror32(
            write_note, counter, f"precreate {path.name}",
            retry_log=retry_log,
        )


def write_and_rename(folder: Path, index: int, counter: dict,
                     retry_log: list) -> datetime:
    src = folder / f"naive_{index:02d}.txt"
    dst = folder / f"naive_{index:02d}.txt.locked"
    data = os.urandom(4096)

    def do_write():
        with open(src, "wb") as handle:
            handle.write(data)

    def do_rename():
        os.replace(str(src), str(dst))

    retry_winerror32(
        do_write, counter, f"write {src.name}", retry_log=retry_log,
    )
    overwrite_completed_at = datetime.now(timezone.utc)
    retry_winerror32(
        do_rename, counter, f"rename {src.name}", retry_log=retry_log,
    )
    return overwrite_completed_at


def write_payload(folder: Path, filename: str, counter: dict,
                  retry_log: list) -> datetime:
    src = folder / filename
    data = os.urandom(4096)

    def do_write():
        with open(src, "wb") as handle:
            handle.write(data)

    retry_winerror32(
        do_write, counter, f"write {src.name}", retry_log=retry_log,
    )
    return datetime.now(timezone.utc)


def write_random_file(folder: Path, filename: str, size: int,
                      counter: dict, retry_log: list) -> datetime:
    src = folder / filename
    data = os.urandom(size)

    def do_write():
        with open(src, "wb") as handle:
            handle.write(data)

    retry_winerror32(
        do_write, counter, f"write {src.name}", retry_log=retry_log,
    )
    return datetime.now(timezone.utc)


def calculate_entropy(data: bytes) -> float:
    """Shannon entropy matching file_monitor.py."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    entropy = 0.0
    length = len(data)
    for count in freq:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def read_sample(path: Path, sample_size: int = PAYLOAD_SAMPLE_BYTES,
                retries: int = PAYLOAD_READ_RETRIES,
                retry_delay: float = PAYLOAD_READ_RETRY_DELAY) -> bytes:
    """Read from the start, matching file_monitor.read_sample()."""
    for attempt in range(retries):
        try:
            with open(path, "rb") as handle:
                return handle.read(sample_size)
        except FileNotFoundError:
            return b""
        except OSError:
            if attempt < retries - 1:
                time.sleep(retry_delay)
            else:
                return b""
    return b""


def payload_file_entropy(path: Path) -> float:
    return calculate_entropy(read_sample(path))


def copy_payload_file(src: Path, folder: Path, counter: dict,
                      retry_log: list) -> datetime:
    dst = folder / src.name

    def do_copy():
        shutil.copy2(str(src), str(dst))

    retry_winerror32(
        do_copy, counter, f"copy {src.name}", retry_log=retry_log,
    )
    return datetime.now(timezone.utc)


def rename_payload(folder: Path, filename: str, counter: dict,
                   retry_log: list) -> None:
    src = folder / filename
    dst = folder / f"{filename}.locked"

    def do_rename():
        os.replace(str(src), str(dst))

    retry_winerror32(
        do_rename, counter, f"rename {src.name}", retry_log=retry_log,
    )


def run_attack_scenario(scenario: str, folder: Path, spec: dict,
                        counter: dict, retry_log: list) -> list:
    overwrite_times = []
    extensions = spec.get("extensions")
    for index in range(1, spec["files"] + 1):
        if index > 1:
            time.sleep(spec["interval"])
        if extensions:
            ext = extensions[(index - 1) % len(extensions)]
        else:
            ext = ".txt"
        filename = f"{scenario}_{index:02d}{ext}"
        completed_at = write_payload(
            folder, filename, counter, retry_log
        )
        overwrite_times.append((index, completed_at))
        if spec["rename"]:
            rename_payload(folder, filename, counter, retry_log)
    return overwrite_times


def precreate_noise(folder: Path, counter: dict, retry_log: list) -> None:
    for index in range(1, NOISE_FILES + 1):
        path = folder / f"noise_{index:02d}.txt"
        text = "\n".join([f"Noise baseline {index}"] * 10)

        def write_noise(path=path, text=text):
            path.write_text(text, encoding="utf-8")

        retry_winerror32(
            write_noise, counter, f"precreate noise {path.name}",
            retry_log=retry_log,
        )


def precreate_no_rename(folder: Path, counter: dict,
                        retry_log: list) -> None:
    for index in range(1, ATTACK_FILES + 1):
        path = folder / f"no_rename_{index:02d}.txt"
        text = "\n".join([f"No-rename target {index}"] * 20)

        def write_target(path=path, text=text):
            path.write_text(text, encoding="utf-8")

        retry_winerror32(
            write_target, counter, f"precreate {path.name}",
            retry_log=retry_log,
        )


def noise_loop(folder: Path, stop_event, counter: dict, retry_log: list,
               errors: list) -> None:
    """Low-entropy edits to the noise files every NOISE_INTERVAL seconds."""
    index = 1
    next_write = time.monotonic()
    try:
        while not stop_event.is_set():
            path = folder / f"noise_{index:02d}.txt"
            text = "".join(
                f"noise edit {index} {time.time():.6f}\n" for _ in range(4)
            )

            def append_noise(path=path, text=text):
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write(text)

            retry_winerror32(
                append_noise, counter,
                f"noise write {path.name}", retry_log=retry_log,
            )
            index = index % NOISE_FILES + 1
            next_write += NOISE_INTERVAL
            delay = next_write - time.monotonic()
            if delay > 0:
                stop_event.wait(delay)
    except Exception as exc:  # noqa: BLE001 - main thread reports it
        errors.append(exc)


def poll_for_alert(db_path: Path, timeout: float, proc):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            alerts = state_store.get_alerts(str(db_path))
        except Exception:
            alerts = []
        if alerts:
            return alerts[0]
        if proc is not None and proc.poll() is not None:
            raise HarnessError(
                f"monitor exited while waiting for an alert "
                f"(return code {proc.returncode})"
            )
        time.sleep(ALERT_POLL_INTERVAL)
    return None


def apply_alert(row: dict, alert: dict, t_start: datetime,
                notes: list):
    detected_at = datetime.fromisoformat(alert["detected_at"])
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    latency = (detected_at - t_start).total_seconds()

    row["detected_at"] = alert["detected_at"]
    row["latency_s"] = f"{latency:.6f}"
    row["event_count"] = alert["event_count"]
    row["avg_entropy"] = alert["avg_entropy"]
    row["distinct_extensions"] = alert["distinct_extensions"]

    if latency < 0:
        notes.append(
            "SUSPECTED HARNESS BUG: negative latency "
            f"({latency:.6f} s) - do not report as a result"
        )
    elif latency < 0.01:
        notes.append(
            "SUSPECTED HARNESS BUG: latency under 0.01 s "
            f"({latency:.6f} s) - do not report as a result"
        )
    return latency, detected_at


def apply_control_alert(row: dict, alert: dict, t_start: datetime,
                        notes: list, edit_times: list):
    """Record a control-scenario alert without setting latency_s."""
    detected_at = datetime.fromisoformat(alert["detected_at"])
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    false_alarm_after = (detected_at - t_start).total_seconds()

    row["detected_at"] = alert["detected_at"]
    row["event_count"] = alert["event_count"]
    row["avg_entropy"] = alert["avg_entropy"]
    row["distinct_extensions"] = alert["distinct_extensions"]
    row["files_affected_at_detection"] = len({
        index for index, completed_at in edit_times
        if completed_at < detected_at
    })
    notes.append(f"false_alarm_after_s={false_alarm_after:.6f}")
    return detected_at


def detection_counters(overwrite_times: list, retry_log: list,
                       t_start: datetime, detected_at: datetime):
    """Distinct attack files and retries between t_start and detection.

    overwrite_times holds (file_index, first_overwrite_completed_at).
    A retry counts only if t_start <= its sleep start < detection; its
    sleep counts only the portion that elapsed before detection. Retries
    during precreate or the noise warm-up are therefore excluded.
    """
    t_start_epoch = t_start.timestamp()
    detection_epoch = detected_at.timestamp()
    files_affected = len({
        index for index, completed_at in overwrite_times
        if completed_at < detected_at
    })
    retries_before = 0
    sleep_before = 0.0
    for entry in retry_log:
        if t_start_epoch <= entry["start"] < detection_epoch:
            retries_before += 1
            sleep_before += max(
                0.0,
                min(entry["end"], detection_epoch) - entry["start"],
            )
    return files_affected, retries_before, sleep_before


# ---------------------------------------------------------------------------
# One isolated run
# ---------------------------------------------------------------------------

def run_once(scenario: str, run_no: int, timeout: float,
             keep_temp: bool, settings: dict) -> dict:
    row = {
        "scenario": scenario,
        "run": run_no,
        "expected_alert": EXPECTED_ALERT[scenario],
        "config_label": settings["config_label"],
        "window_s": settings["window_s"],
        "event_threshold": settings["event_threshold"],
        "precreate_wait_s": f"{settings['precreate_wait_s']:.1f}",
        "t_start": "",
        "detected_at": "",
        "latency_s": "",
        "latency_excl_retry_s": "",
        "attack_interval_s": (
            str(ATTACK_SPECS[scenario]["interval"])
            if scenario in ATTACK_SPECS else ""
        ),
        "outcome": "",
        "event_count": "",
        "avg_entropy": "",
        "distinct_extensions": "",
        "files_affected_at_detection": "",
        "total_attack_files": (
            ATTACK_SPECS[scenario]["files"]
            if scenario in ATTACK_SPECS else 0
        ),
        "retries": 0,
        "retries_before_t_start": "",
        "retries_before_detection": 0,
        "retry_sleep_before_detection_s": 0.0,
        "note": "",
        "payload_label": "",
        "payload_mean_entropy": "",
    }

    temp_root = Path(tempfile.mkdtemp(prefix="cg_detect_"))
    watched = temp_root / "watch"
    db_path = temp_root / "detect.db"
    log_path = temp_root / "monitor_stdout.log"
    watched.mkdir(parents=True, exist_ok=True)

    proc = None
    log_handle = None
    t_start = None
    counter = {"n": 0}
    retry_log = []
    overwrite_times = []
    notes = []
    noise_stop = None
    noise_thread = None
    noise_counter = {"n": 0}
    noise_retry_log = []
    noise_errors = []
    noise_merged = False
    noise_thread_stuck = False
    keep_temp_due_to_noise = False

    try:
        cmd = [
            sys.executable,
            "-u",
            str(MONITOR_PATH),
            str(watched),
            "--db",
            str(db_path),
            "--log",
            str(log_path),
        ]
        if not settings["launcher_defaults"]:
            cmd += [
                "--window",
                str(settings["window_s"]),
                "--event-threshold",
                str(settings["event_threshold"]),
                "--entropy-threshold",
                str(ENTROPY_THRESHOLD),
                "--max-extensions",
                str(MAX_EXTENSIONS),
            ]
        else:
            print(
                f"[{scenario} run {run_no}] launcher defaults: all four "
                "detection flags omitted; --log is added only so the "
                "monitor does not write the repo activity_log.csv"
            )

        print(f"\n[{scenario} run {run_no}] {format_command(cmd)}")
        print(f"[{scenario} run {run_no}] temp dir: {temp_root}")

        log_handle = open(log_path, "wb")
        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=log_handle,
            stderr=subprocess.STDOUT,
        )

        wait_for_ready(db_path, timeout, proc, log_path)
        time.sleep(SETTLE_SECONDS)

        precreate_benign(watched, counter, retry_log)
        if scenario == "with_noise":
            precreate_noise(watched, counter, retry_log)
        elif scenario == "no_rename":
            precreate_no_rename(watched, counter, retry_log)
        time.sleep(settings["precreate_wait_s"])

        if scenario == "idle":
            t_start = datetime.now(timezone.utc)
            row["t_start"] = t_start.isoformat()

            # Step 5: do nothing for 10 s.
            time.sleep(IDLE_SECONDS)

            if proc.poll() is not None:
                raise HarnessError(
                    f"monitor exited during idle wait "
                    f"(return code {proc.returncode})"
                )

            # Step 6: keep polling for up to the timeout.
            alert = poll_for_alert(db_path, timeout, proc)
            if alert is None:
                row["outcome"] = "CORRECT_NONE"
                notes.append(
                    f"no alert during {IDLE_SECONDS:g} s idle "
                    f"+ {timeout:g} s poll"
                )
            else:
                row["outcome"] = "FALSE_ALARM"
                apply_alert(row, alert, t_start, notes)
                notes.append(
                    "unexpected alert on idle control - "
                    "SUSPECTED HARNESS BUG or monitor false positive; "
                    "do not report as a result"
                )
        elif scenario == "normal_only":
            t_start = datetime.now(timezone.utc)
            row["t_start"] = t_start.isoformat()

            rng = random.Random(42 + run_no)
            edit_times = []
            edit_counter = 0
            deadline = time.monotonic() + NORMAL_ONLY_SECONDS
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                delay = rng.uniform(
                    NORMAL_ONLY_EDIT_MIN, NORMAL_ONLY_EDIT_MAX
                )
                time.sleep(min(delay, remaining))
                if time.monotonic() >= deadline:
                    break

                edit_counter += 1
                note_index = rng.randint(1, BENIGN_FILES)
                path = watched / f"note_{note_index:02d}.txt"
                text = "\n".join(
                    [f"Sample note {note_index}"] * 20
                    + [f"edit counter {edit_counter}"]
                )

                def rewrite_note(path=path, text=text):
                    path.write_text(text, encoding="utf-8")

                retry_winerror32(
                    rewrite_note, counter, f"rewrite {path.name}",
                    retry_log=retry_log,
                )
                edit_times.append(
                    (note_index, datetime.now(timezone.utc))
                )

            time.sleep(NORMAL_ONLY_WAIT_SECONDS)
            if proc.poll() is not None:
                raise HarnessError(
                    f"monitor exited during normal_only "
                    f"(return code {proc.returncode})"
                )
            try:
                alerts = state_store.get_alerts(str(db_path))
            except Exception:
                alerts = []
            if not alerts:
                row["outcome"] = "CORRECT_NONE"
                notes.append(
                    f"no alert during {NORMAL_ONLY_SECONDS:g} s edits "
                    f"+ {NORMAL_ONLY_WAIT_SECONDS:g} s wait"
                )
            else:
                row["outcome"] = "FALSE_ALARM"
                apply_control_alert(
                    row, alerts[0], t_start, notes, edit_times
                )
                notes.append("unexpected alert on normal_only control")
        elif scenario == "compressed_bulk":
            t_start = datetime.now(timezone.utc)
            row["t_start"] = t_start.isoformat()

            edit_times = []
            for index in range(1, COMPRESSED_BULK_FILES + 1):
                if index > 1:
                    time.sleep(COMPRESSED_BULK_INTERVAL)
                completed_at = write_random_file(
                    watched,
                    f"photo_{index:02d}.jpg",
                    COMPRESSED_BULK_BYTES,
                    counter,
                    retry_log,
                )
                edit_times.append((index, completed_at))

            notes.append("stand-in: random bytes")
            alert = poll_for_alert(db_path, timeout, proc)
            if alert is None:
                row["outcome"] = "CORRECT_NONE"
                notes.append(f"no alert within {timeout:g} s")
            else:
                row["outcome"] = "FALSE_ALARM"
                apply_control_alert(
                    row, alert, t_start, notes, edit_times
                )
                notes.append("unexpected alert on compressed_bulk control")
        elif scenario in ("copy_jpg", "copy_mixed"):
            setting_key = "jpg_dir" if scenario == "copy_jpg" else "mixed_dir"
            flag_name = (
                "--jpg-dir" if scenario == "copy_jpg" else "--mixed-dir"
            )
            payload_value = settings.get(setting_key)
            if not payload_value:
                raise HarnessError(
                    f"{flag_name} was not provided; cannot run {scenario}"
                )
            payload_dir = Path(payload_value)
            row["payload_label"] = payload_dir.name
            if not payload_dir.is_dir():
                raise HarnessError(
                    f"payload dir missing or not a directory: {payload_dir}"
                )

            payload_files = sorted(
                (path for path in payload_dir.iterdir() if path.is_file()),
                key=lambda path: path.name,
            )
            if len(payload_files) < PAYLOAD_FILES:
                raise HarnessError(
                    f"payload dir {payload_dir} has {len(payload_files)} "
                    f"files; need at least {PAYLOAD_FILES}"
                )
            payload_files = payload_files[:PAYLOAD_FILES]
            entropies = [
                payload_file_entropy(path) for path in payload_files
            ]
            row["payload_mean_entropy"] = (
                f"{sum(entropies) / len(entropies):.3f}"
            )

            t_start = datetime.now(timezone.utc)
            row["t_start"] = t_start.isoformat()
            edit_times = []
            for index, src in enumerate(payload_files, 1):
                if index > 1:
                    time.sleep(settings["copy_interval"])
                completed_at = copy_payload_file(
                    src, watched, counter, retry_log
                )
                edit_times.append((index, completed_at))

            notes.append(
                f"payload_dir={payload_dir}; files={len(payload_files)}; "
                f"copy_interval_s={settings['copy_interval']:g}"
            )
            alert = poll_for_alert(db_path, timeout, proc)
            if alert is None:
                row["outcome"] = "CORRECT_NONE"
                notes.append(f"no alert within {timeout:g} s")
            else:
                row["outcome"] = "FALSE_ALARM"
                apply_control_alert(
                    row, alert, t_start, notes, edit_times
                )
                notes.append(f"unexpected alert on {scenario} control")
        else:
            if scenario == "naive":
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()

                for index in range(1, ATTACK_FILES + 1):
                    if index > 1:
                        time.sleep(ATTACK_INTERVAL)
                    completed_at = write_and_rename(
                        watched, index, counter, retry_log
                    )
                    overwrite_times.append((index, completed_at))
            elif scenario == "with_noise":
                noise_stop = threading.Event()
                noise_thread = threading.Thread(
                    target=noise_loop,
                    args=(
                        watched,
                        noise_stop,
                        noise_counter,
                        noise_retry_log,
                        noise_errors,
                    ),
                    daemon=True,
                )
                noise_thread.start()
                time.sleep(NOISE_PRE_SECONDS)

                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()

                for index in range(1, ATTACK_FILES + 1):
                    if index > 1:
                        time.sleep(ATTACK_INTERVAL)
                    completed_at = write_and_rename(
                        watched, index, counter, retry_log
                    )
                    overwrite_times.append((index, completed_at))

                noise_stop.set()
                noise_thread.join(timeout=5)
                if noise_thread.is_alive():
                    noise_thread_stuck = True
                    keep_temp_due_to_noise = True
                    raise HarnessError(
                        "noise thread still alive after 5 s"
                    )
                counter["n"] += noise_counter["n"]
                retry_log.extend(noise_retry_log)
                noise_merged = True
                if noise_errors:
                    raise HarnessError(
                        f"noise thread failed: {noise_errors[0]}"
                    )
                notes.append(f"noise_interval_s={NOISE_INTERVAL}")
            else:
                spec = ATTACK_SPECS[scenario]
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                overwrite_times = run_attack_scenario(
                    scenario, watched, spec, counter, retry_log
                )

            alert = poll_for_alert(db_path, timeout, proc)
            if alert is None:
                row["outcome"] = "MISS"
                notes.append(f"no alert within {timeout:g} s")
            else:
                row["outcome"] = "HIT"
                _latency, detected_at = apply_alert(
                    row, alert, t_start, notes
                )
                (
                    files_affected,
                    retries_before,
                    sleep_before,
                ) = detection_counters(
                    overwrite_times, retry_log, t_start, detected_at
                )
                row["files_affected_at_detection"] = files_affected
                row["retries_before_detection"] = retries_before
                row["retry_sleep_before_detection_s"] = (
                    f"{sleep_before:.6f}"
                )
                excl_retry = float(row["latency_s"]) - sleep_before
                if excl_retry < 0:
                    row["latency_excl_retry_s"] = ""
                    notes.append(
                        "NEGATIVE excl-retry latency: harness bug"
                    )
                else:
                    row["latency_excl_retry_s"] = f"{excl_retry:.6f}"
                notes.append(f"alert id={alert['id']}")

    except HarnessError as exc:
        row["outcome"] = "HARNESS_ERROR"
        notes.append(str(exc).replace("\n", " | ")[:800])
        print(f"[{scenario} run {run_no}] HARNESS_ERROR: {exc}")
        if log_handle is not None:
            try:
                log_handle.flush()
            except Exception:
                pass
        tail = log_tail(log_path)
        if tail:
            print(f"[{scenario} run {run_no}] monitor log tail:")
            print(tail)
    except Exception as exc:  # noqa: BLE001 - harness must always record a row
        row["outcome"] = "HARNESS_ERROR"
        notes.append(f"{type(exc).__name__}: {exc}"[:800])
        print(
            f"[{scenario} run {run_no}] HARNESS_ERROR "
            f"({type(exc).__name__}): {exc}"
        )
    finally:
        # Stop the noise writer before touching the watched folder.
        if noise_stop is not None:
            noise_stop.set()
        if (noise_thread is not None and not noise_thread_stuck
                and noise_thread.is_alive()):
            noise_thread.join(timeout=5)
            if noise_thread.is_alive():
                noise_thread_stuck = True
                keep_temp_due_to_noise = True
                if row["outcome"] != "HARNESS_ERROR":
                    row["outcome"] = "HARNESS_ERROR"
                stuck_note = "noise thread still alive after 5 s"
                if stuck_note not in notes:
                    notes.append(stuck_note)
        if not noise_merged:
            counter["n"] += noise_counter["n"]
            if not noise_thread_stuck:
                retry_log.extend(noise_retry_log)
            noise_merged = True

        # Terminate first, then close every handle we own, then delete.
        stop_process(proc)
        if log_handle is not None:
            try:
                log_handle.flush()
            except Exception:
                pass
            try:
                log_handle.close()
            except Exception:
                pass

        row["retries"] = counter["n"]
        if counter["n"]:
            notes.append(f"WinError 32 retries={counter['n']}")

        if t_start is not None:
            t_start_epoch = t_start.timestamp()
            row["retries_before_t_start"] = sum(
                1 for entry in retry_log
                if entry["start"] < t_start_epoch
            )

        if keep_temp or keep_temp_due_to_noise:
            notes.append(f"kept temp dir: {temp_root}")
            if keep_temp_due_to_noise:
                print(
                    f"[{scenario} run {run_no}] noise thread still alive; "
                    f"kept temp dir: {temp_root}"
                )
            else:
                print(f"[{scenario} run {run_no}] --keep-temp: {temp_root}")
        else:
            if rmtree_with_retries(temp_root):
                pass
            else:
                notes.append(f"WARNING: could not delete temp dir {temp_root}")
                print(
                    f"[{scenario} run {run_no}] WARNING: could not delete "
                    f"temp dir {temp_root}"
                )

        row["note"] = "; ".join(part for part in notes if part)

    print(
        f"[{scenario} run {run_no}] outcome={row['outcome']} "
        f"latency_s={row['latency_s'] or 'n/a'} "
        f"event_count={row['event_count'] or 'n/a'} "
        f"files_affected_at_detection="
        f"{row['files_affected_at_detection'] or 'n/a'} "
        f"retries={row['retries']}"
    )
    return row


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def read_csv(path: Path) -> list:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def markdown_table(rows: list) -> str:
    columns = CSV_FIELDS
    out = [
        "| " + " | ".join(columns) + " |",
        "|" + "|".join("---" for _ in columns) + "|",
    ]
    for row in rows:
        values = []
        for column in columns:
            value = str(row.get(column, "") or "").replace("|", "\\|")
            values.append(value)
        out.append("| " + " | ".join(values) + " |")
    return "\n".join(out)


def print_warnings(rows: list) -> None:
    for row in rows:
        scenario = row.get("scenario", "")
        run_no = row.get("run", "")
        outcome = row.get("outcome", "")
        if outcome == "FALSE_ALARM" and scenario == "idle":
            print(
                f"SUSPECTED HARNESS BUG: FALSE_ALARM on idle control "
                f"(scenario={scenario}, run={run_no}); do not report as a result"
            )
        latency = row.get("latency_s", "")
        if latency:
            try:
                value = float(latency)
            except ValueError:
                continue
            if value < 0:
                print(
                    f"SUSPECTED HARNESS BUG: negative latency_s={value} "
                    f"(scenario={scenario}, run={run_no}); "
                    "do not report as a result"
                )
            elif value < 0.01:
                print(
                    f"SUSPECTED HARNESS BUG: latency_s={value} is under 0.01 s "
                    f"(scenario={scenario}, run={run_no}); "
                    "do not report as a result"
                )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Detection-latency harness for file_monitor.py "
            f"(scenarios: {', '.join(SCENARIO_NAMES)})"
        )
    )
    parser.add_argument("--runs", type=int, default=1,
                        help="Runs per scenario (default: 1)")
    parser.add_argument("--scenarios", default="naive,idle",
                        help="Comma-separated scenarios (default: naive,idle)")
    parser.add_argument("--timeout", type=float, default=15,
                        help="Ready/alert timeout in seconds (default: 15)")
    parser.add_argument(
        "--window", type=int, default=DEFAULT_WINDOW_SECONDS,
        help=(
            "Passed to file_monitor.py --window in tuned mode "
            f"(default: {DEFAULT_WINDOW_SECONDS})"
        ),
    )
    parser.add_argument(
        "--event-threshold", type=int, default=DEFAULT_EVENT_THRESHOLD,
        help=(
            "Passed to file_monitor.py --event-threshold in tuned mode "
            f"(default: {DEFAULT_EVENT_THRESHOLD})"
        ),
    )
    parser.add_argument(
        "--launcher-defaults", action="store_true",
        help=(
            "Launch file_monitor.py with its own argparse defaults "
            "(omit --window/--event-threshold/--entropy-threshold/"
            "--max-extensions), as start_system.py does"
        ),
    )
    parser.add_argument(
        "--jpg-dir", default=None,
        help="Payload directory for the copy_jpg control scenario",
    )
    parser.add_argument(
        "--mixed-dir", default=None,
        help="Payload directory for the copy_mixed control scenario",
    )
    parser.add_argument(
        "--copy-interval", type=float, default=DEFAULT_COPY_INTERVAL,
        help=(
            "Seconds between payload file copies in copy_jpg/copy_mixed "
            f"(default: {DEFAULT_COPY_INTERVAL})"
        ),
    )
    parser.add_argument("--keep-temp", action="store_true",
                        help="Keep each run's temp directory for debugging")
    args = parser.parse_args()

    if args.runs < 1:
        parser.error("--runs must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.copy_interval < 0:
        parser.error("--copy-interval must be non-negative")
    if not args.launcher_defaults:
        if args.window < 1:
            parser.error("--window must be at least 1")
        if args.event_threshold < 1:
            parser.error("--event-threshold must be at least 1")

    requested = [part.strip() for part in args.scenarios.split(",")
                 if part.strip()]
    if not requested:
        parser.error("--scenarios must not be empty")
    invalid = [name for name in requested if name not in SCENARIO_NAMES]
    if invalid:
        parser.error(
            f"unknown scenario(s): {', '.join(invalid)}; "
            f"allowed: {', '.join(SCENARIO_NAMES)}"
        )
    scenarios = list(dict.fromkeys(requested))

    settings = resolve_settings(args, parser)
    monitor_defaults = settings["monitor_defaults"]

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = RESULTS_DIR / f"detection_smoke_{timestamp}.csv"
    md_path = RESULTS_DIR / f"detection_smoke_{timestamp}.md"

    header_lines = build_header_lines(settings)
    print("=" * 78)
    for line in header_lines:
        print(line)
    print(
        "file_monitor.py argparse defaults (read from source): "
        f"window={monitor_defaults['window']} s, "
        f"event_threshold={monitor_defaults['event_threshold']}, "
        f"entropy_threshold={monitor_defaults['entropy_threshold']}, "
        f"max_extensions={monitor_defaults['max_extensions']}"
    )
    print(
        f"configuration used: {settings['config_label']} "
        f"(window_s={settings['window_s']}, "
        f"event_threshold={settings['event_threshold']}, "
        f"precreate_wait_s={settings['precreate_wait_s']:g})"
    )
    print("=" * 78)

    with open(md_path, "w", encoding="utf-8", newline="") as handle:
        handle.write(f"# Detection smoke test - {timestamp}\n\n")
        handle.write("\n".join(header_lines))
        handle.write("\n\n## Runs\n\n")

    print(f"CSV: {csv_path}")
    print(f"MD:  {md_path}")
    print(
        f"scenarios={','.join(scenarios)} runs_per_scenario={args.runs} "
        f"timeout={args.timeout:g}s"
    )

    rows = []
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        handle.flush()
        for scenario in scenarios:
            for run_no in range(1, args.runs + 1):
                row = run_once(
                    scenario, run_no, args.timeout, args.keep_temp,
                    settings,
                )
                writer.writerow(row)
                handle.flush()
                rows.append(row)

    # Print the table from the CSV on disk, not from the in-memory rows.
    csv_rows = read_csv(csv_path)
    table = markdown_table(csv_rows)

    print("\n" + "=" * 78)
    print("RUNS (read back from CSV)")
    print("=" * 78)
    print(table)
    print()

    with open(md_path, "a", encoding="utf-8", newline="") as handle:
        handle.write(table)
        handle.write("\n")

    print_warnings(csv_rows)
    print(f"\nCSV written to: {csv_path}")
    print(f"MD written to:  {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
