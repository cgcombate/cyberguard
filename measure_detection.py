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
  benign_heavy_only - seeds the folder shape normal_activity.py needs, runs
                it --benign-heavy as a subprocess for 90 s, stops it, then
                waits 5 s. Needs at least 5 logged actions and no SKIPPED row,
                otherwise the row is a HARNESS_ERROR. Expect no alert.
  benign_heavy_attack - same setup, then fires the naive attack within 0.5 s
                of the simulator's first BULK_COPY row, with the simulator
                still running. Expect one alert; a MISS is a valid result.
  benign_heavy_attack_gapN - as above, but waits N seconds (time.perf_counter)
                after the first BULK_COPY row before t_start and the attack.
                gap0/gap2/gap5/gap12 exist; benign_heavy_attack is the alias
                for gap0. Expect one alert; a MISS is a valid result.
  bcopy_gapN  - harness-controlled benign bulk copy: normal_activity.py runs
                --benign-heavy as background noise, then 10 s after it starts
                the harness copies 30 deterministic low-entropy files
                (.csv/.txt/.json) into watched/bulk_copy_<run>/, 0.01 s apart.
                Waits N seconds (time.perf_counter) after copy_end before
                t_start and the naive attack. No BULK_COPY row from
                normal_activity.py is required. gap0/gap2/gap5/gap12 exist.
                Expect one alert; a MISS is a valid result.
  bcopy1_gap0 - bcopy_gap0 with one change: the 30 staged files are all .csv,
                i.e. one extension instead of .csv/.txt/.json.
  bcopyq_gap0 - bcopy_gap0 with one change: normal_activity.py is not started,
                so the background is quiet (no benign noise at all).
  bcopy1q_gap0 - both changes: .csv-only staging and a quiet background.
                All three keep 30 files, the 10 s wait, the naive 20-file
                attack and the PRE_ATTACK_ALERT guard, and record
                copy_extensions=<list> plus background=on/off in the note.
  bcopy_long_gapN - same as bcopy_gapN, but the naive attack is 200 files at
                0.05 s apart (write_and_rename), total_attack_files=200.
                gap0/gap5 exist. Records alert_at_attack_end (yes/no from the
                alerts table when the attack ends) and the files_lost_* columns.
  compressed_bulk - 20 new high-entropy .jpg files, 0.05 s apart. Expect no
                alert; a FALSE_ALARM is a finding, not a harness error.
  copy_jpg    - copies the first 20 files from --jpg-dir into the watched
                folder, --copy-interval apart. Expect no alert.
  copy_mixed  - same, using --mixed-dir. Expect no alert.

  canary_first  - canary decoy touched first, then the naive attack on the
                ordinary files. Expect one alert (via the canary tripwire).
  canary_middle  - first half of the ordinary files attacked, then a canary
                touched, then the rest. Expect one alert (via the canary).
  canary_last    - all ordinary files attacked first, canary touched last. The
                canary should catch a slow/missed tail. Expect one alert.
  canary_idle_backup - control: canaries armed, no attacker, one backup_agent
                cycle against the watch folder. Expect no alert.

Holdout scenarios (frozen evaluation workloads, not for tuning):
  holdout_large_copy - control: 20 x 1 MiB already-compressed .zip/.bin
                payloads staged outside the watched tree and bulk-copied in.
  holdout_bulk_rename - control: 30 old high-entropy .jpg/.zip files renamed
                to <name>_archived; no content writes.
  holdout_office_save - control: 20 old .docx/.xlsx files saved atomically
                (write ~$name.tmp, os.replace over target, clean up temp)
                with fresh compressed high-entropy payloads.
  holdout_text_copy - control: 25 low-entropy .txt files copied into an
                archive subfolder, then the old source files appended to.
  holdout_preexisting_attack - attack: 20 old low-entropy .txt/.docx files
                overwritten in place with os.urandom(4096), no rename.
  holdout_attack_e - attack: 20 old high-entropy .dat files renamed to .enc
                without writing; a rename-only extension-scramble attack.

Every run gets its own temp folder, temp SQLite DB, and fresh monitor
process so the detector's alert latch and cooldown never carry over.

This script never touches the repository's "test folder" or
cyberguard_demo.db. It writes only:
  results/detection_smoke_<timestamp>.csv
  results/detection_smoke_<timestamp>.md
  results/ground_truth/<scenario>_<config_slug>_<run>.csv  (copied out of the
      benign-heavy runs' temp folder before it is deleted; never overwritten)
  results/monitor_logs/<scenario>_<config_slug>_<run>.log  (benign_heavy_attack*,
      bcopy_gap*/bcopy1*/bcopyq*/bcopy1q*, bcopy_long_gap* and holdout_* only,
      same deal; never overwritten)

The benign-heavy scenarios run normal_activity.py, whose _safe_folder()
refuses any --folder outside the project root, so their per-run temp root is
created inside the repository instead of the system temp directory. Everything
else stays isolated the same way (own folder, own SQLite DB, own monitor log).
That simulator also hardcodes its ground-truth CSV to
<folder>/activity_ground_truth.csv, i.e. inside the watched folder, so the
monitor sees those writes too.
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
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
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

BENIGN_HEAVY_SECONDS = 90.0
BENIGN_HEAVY_WAIT_SECONDS = 5.0
BENIGN_HEAVY_MIN_DELAY = 3.0
BENIGN_HEAVY_MAX_DELAY = 12.0
BENIGN_HEAVY_MIN_ROWS = 5
BENIGN_HEAVY_BULK_TIMEOUT = 90.0
BENIGN_HEAVY_POLL_INTERVAL = 0.05
BENIGN_HEAVY_MAX_START_GAP = 0.5
BENIGN_HEAVY_SEED_SOURCES = 30
BENIGN_HEAVY_SEED_SALES_ROWS = 20
BENIGN_HEAVY_SEED_INVENTORY_ROWS = 20
BENIGN_HEAVY_SEED_REPORTS = 6
BENIGN_HEAVY_SEED_ZIP_FILES = 6
BENIGN_HEAVY_SEED_TEMPS = 15
# G = seconds to wait after the first BULK_COPY row before t_start and the
# attack. benign_heavy_attack is kept as an alias of gap0.
BENIGN_HEAVY_GAPS = {
    "benign_heavy_attack": 0.0,
    "benign_heavy_attack_gap0": 0.0,
    "benign_heavy_attack_gap2": 2.0,
    "benign_heavy_attack_gap5": 5.0,
    "benign_heavy_attack_gap12": 12.0,
}
BENIGN_HEAVY_ATTACK_SCENARIOS = tuple(BENIGN_HEAVY_GAPS)
# Harness-controlled benign bulk copy. G = seconds to wait after copy_end
# before t_start and the naive attack; no BULK_COPY row from normal_activity.py
# is involved.
BCOPY_GAPS = {
    "bcopy_gap0": 0.0,
    "bcopy_gap2": 2.0,
    "bcopy_gap5": 5.0,
    "bcopy_gap12": 12.0,
    # Variants of bcopy_gap0, one change each; see BCOPY_VARIANT_EXTENSIONS
    # and BCOPY_VARIANT_QUIET.
    "bcopy1_gap0": 0.0,
    "bcopyq_gap0": 0.0,
    "bcopy1q_gap0": 0.0,
}
BCOPY_SCENARIOS = tuple(BCOPY_GAPS)
# Long variant: the same benign bulk copy and flow, but the naive attack runs
# 200 files at 0.05 s apart.
BCOPY_LONG_FILES = 200
BCOPY_LONG_GAPS = {
    "bcopy_long_gap0": 0.0,
    "bcopy_long_gap5": 5.0,
}
BCOPY_LONG_SCENARIOS = tuple(BCOPY_LONG_GAPS)
BCOPY_FILES = 30
BCOPY_FILE_BYTES = 4096
BCOPY_COPY_INTERVAL = 0.01
BCOPY_PRE_SECONDS = 10.0
BCOPY_EXTENSIONS = (".csv", ".txt", ".json")
# bcopy1_gap0 / bcopyq_gap0 / bcopy1q_gap0 are copies of bcopy_gap0 with
# exactly one change each: the staging extension set, the background noise,
# or both. bcopy_gap0 keeps its own three-extension default (see
# bcopy_extensions()).
BCOPY_CSV_EXTENSIONS = (".csv",)
BCOPY_VARIANT_EXTENSIONS = {
    "bcopy1_gap0": BCOPY_CSV_EXTENSIONS,
    "bcopyq_gap0": BCOPY_EXTENSIONS,
    "bcopy1q_gap0": BCOPY_CSV_EXTENSIONS,
}
# normal_activity.py is not started for these: quiet background.
BCOPY_VARIANT_QUIET = ("bcopyq_gap0", "bcopy1q_gap0")
BCOPY_VARIANT_SCENARIOS = tuple(BCOPY_VARIANT_EXTENSIONS)
BCOPY_WORDS = (
    "invoice", "report", "daily", "sales", "inventory", "order",
    "customer", "item", "price", "total", "cash", "clerk",
    "note", "status", "normal", "record",
)
BENIGN_HEAVY_SCENARIOS = (
    ("benign_heavy_only",) + BENIGN_HEAVY_ATTACK_SCENARIOS + BCOPY_SCENARIOS
    + BCOPY_LONG_SCENARIOS
)
NORMAL_ACTIVITY_PATH = BASE_DIR / "normal_activity.py"
NORMAL_ACTIVITY_LOG_NAME = "normal_activity_stdout.log"
NORMAL_ACTIVITY_START_TIMEOUT = 3.0
GROUND_TRUTH_CSV_NAME = "activity_ground_truth.csv"
GROUND_TRUTH_DIR = RESULTS_DIR / "ground_truth"
MONITOR_LOGS_DIR = RESULTS_DIR / "monitor_logs"
MONITOR_LOG_NAME = "monitor_stdout.log"

COMPRESSED_BULK_FILES = 20
COMPRESSED_BULK_INTERVAL = 0.05
COMPRESSED_BULK_BYTES = 8192

PAYLOAD_FILES = 20
DEFAULT_COPY_INTERVAL = 0.05
PAYLOAD_SAMPLE_BYTES = 4096
PAYLOAD_READ_RETRIES = 3
PAYLOAD_READ_RETRY_DELAY = 0.02

MIXED_EXTENSIONS = (".txt", ".docx", ".xlsx", ".pdf", ".jpg")

# Holdout suite. These are frozen evaluation workloads: do not tune detector
# parameters against them. Old-file scenarios precreate their targets before
# the monitor starts and wait at least max(precreate_wait, G + 2) before acting
# so the targets are genuinely older than the grace window.
HOLDOUT_LARGE_FILES = 20
HOLDOUT_LARGE_BYTES = 1024 * 1024
HOLDOUT_LARGE_INTERVAL = 0.05
HOLDOUT_BULK_RENAME_FILES = 30
HOLDOUT_BULK_RENAME_INTERVAL = 0.05
HOLDOUT_OFFICE_FILES = 20
HOLDOUT_OFFICE_INTERVAL = 0.05
HOLDOUT_TEXT_FILES = 25
HOLDOUT_TEXT_INTERVAL = 0.03
HOLDOUT_PREEXISTING_FILES = 20
HOLDOUT_PREEXISTING_INTERVAL = 0.05
HOLDOUT_ATTACK_E_FILES = 20
HOLDOUT_ATTACK_E_INTERVAL = 0.05
HOLDOUT_OLD_GRACE_MARGIN = 2.0
HOLDOUT_LARGE_EXTENSIONS = (".zip", ".bin")
HOLDOUT_BULK_RENAME_EXTENSIONS = (".jpg", ".zip")
HOLDOUT_OFFICE_EXTENSIONS = (".docx", ".xlsx")
HOLDOUT_PREEXISTING_EXTENSIONS = (".txt", ".docx")
HOLDOUT_ATTACK_SCENARIOS = (
    "holdout_preexisting_attack",
    "holdout_attack_e",
)
HOLDOUT_CONTROL_SCENARIOS = (
    "holdout_large_copy",
    "holdout_bulk_rename",
    "holdout_office_save",
    "holdout_text_copy",
)
HOLDOUT_OLD_SCENARIOS = (
    "holdout_bulk_rename",
    "holdout_office_save",
    "holdout_text_copy",
    "holdout_preexisting_attack",
    "holdout_attack_e",
)
HOLDOUT_SCENARIOS = HOLDOUT_CONTROL_SCENARIOS + HOLDOUT_ATTACK_SCENARIOS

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
    "holdout_preexisting_attack": {
        "files": HOLDOUT_PREEXISTING_FILES,
        "interval": HOLDOUT_PREEXISTING_INTERVAL,
        "rename": False,
    },
    "holdout_attack_e": {
        "files": HOLDOUT_ATTACK_E_FILES,
        "interval": HOLDOUT_ATTACK_E_INTERVAL,
        "rename": True,
    },
}

# benign_heavy_attack and every _gapN variant use the same naive shape; only
# the wait after the first BULK_COPY row differs (BENIGN_HEAVY_GAPS).
for _attack_name in BENIGN_HEAVY_ATTACK_SCENARIOS:
    ATTACK_SPECS[_attack_name] = {
        "files": ATTACK_FILES,
        "interval": ATTACK_INTERVAL,
        "rename": True,
    }
del _attack_name

# bcopy_gapN runs the same naive attack after a harness-controlled bulk copy.
for _bcopy_name in BCOPY_SCENARIOS:
    ATTACK_SPECS[_bcopy_name] = {
        "files": ATTACK_FILES,
        "interval": ATTACK_INTERVAL,
        "rename": True,
    }
del _bcopy_name

# bcopy_long_gapN: same, but 200 files.
for _bcopy_long_name in BCOPY_LONG_SCENARIOS:
    ATTACK_SPECS[_bcopy_long_name] = {
        "files": BCOPY_LONG_FILES,
        "interval": ATTACK_INTERVAL,
        "rename": True,
    }
del _bcopy_long_name

CANARY_ATTACK_SCENARIOS = (
    "canary_first",
    "canary_middle",
    "canary_last",
)
CANARY_CONTROL_SCENARIOS = (
    "canary_idle_backup",
)
CANARY_SPLIT_INDEX = 10
CANARY_TOUCH_FILENAME = "!00_cg_canary_credentials.txt"

ATTACK_SCENARIOS = (
    "naive",
    "slow_250ms",
    "slow_500ms",
    "slow_1000ms",
    "few_files",
    "no_rename",
    "mixed_types",
    "with_noise",
    *BENIGN_HEAVY_ATTACK_SCENARIOS,
    *BCOPY_SCENARIOS,
    *BCOPY_LONG_SCENARIOS,
    *HOLDOUT_ATTACK_SCENARIOS,
    *CANARY_ATTACK_SCENARIOS,
)
CONTROL_SCENARIOS = (
    "idle",
    "normal_only",
    "compressed_bulk",
    "copy_jpg",
    "copy_mixed",
    "benign_heavy_only",
    *HOLDOUT_CONTROL_SCENARIOS,
    *CANARY_CONTROL_SCENARIOS,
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
    "attack_end",
    "attack_duration_s",
    "detected_after_attack_end",
    "files_lost_at_detection",
    "files_lost_at_end",
    "alert_at_attack_end",
    "canary_triggered",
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

    if args.evidence_mode == "high_entropy":
        config_label += " +hi"
    elif args.evidence_mode == "high_entropy_grace":
        config_label += " +hg"
        if (args.grace_seconds is not None
                and float(args.grace_seconds) != 2.0):
            config_label += f"G{float(args.grace_seconds):g}"

    return {
        "config_label": config_label,
        "window_s": window_s,
        "event_threshold": event_threshold,
        "evidence_mode": args.evidence_mode,
        "grace_seconds": args.grace_seconds,
        "precreate_wait_s": float(window_s) + 1.0,
        "monitor_defaults": monitor_defaults,
        "launcher_defaults": bool(args.launcher_defaults),
        "enable_canary": bool(getattr(args, "enable_canary", False)),
        "jpg_dir": args.jpg_dir,
        "mixed_dir": args.mixed_dir,
        "copy_interval": float(args.copy_interval),
    }


def effective_grace_seconds(settings: dict) -> float:
    """Grace duration (seconds) actually active in file_monitor.py."""
    if settings["grace_seconds"] is not None:
        return float(settings["grace_seconds"])
    if settings["evidence_mode"] == "high_entropy_grace":
        return 2.0
    return 0.0


def precreate_wait_for_scenario(scenario: str, settings: dict) -> float:
    """Wait after precreate; old-file holdouts must exceed G."""
    wait_s = float(settings["precreate_wait_s"])
    if scenario in HOLDOUT_OLD_SCENARIOS:
        grace_s = effective_grace_seconds(settings)
        wait_s = max(wait_s, grace_s + HOLDOUT_OLD_GRACE_MARGIN)
    return wait_s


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


# ---------------------------------------------------------------------------
# normal_activity.py subprocess (benign-heavy scenarios)
# ---------------------------------------------------------------------------

STILL_ACTIVE = 259


def pid_alive(pid) -> bool:
    """True while the OS still reports this pid as running."""
    if not pid:
        return False
    if os.name != "nt":
        try:
            os.kill(int(pid), 0)
        except OSError:
            return False
        return True
    handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return False
    try:
        exit_code = ctypes.c_ulong()
        if not ctypes.windll.kernel32.GetExitCodeProcess(
                handle, ctypes.byref(exit_code)):
            return False
        return exit_code.value == STILL_ACTIVE
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


def normal_activity_command(watched: Path, run_no: int) -> list:
    return [
        sys.executable,
        "-u",
        str(NORMAL_ACTIVITY_PATH),
        "--folder",
        str(watched),
        "--benign-heavy",
        "--seed",
        str(42 + run_no),
        "--min-delay",
        f"{BENIGN_HEAVY_MIN_DELAY:g}",
        "--max-delay",
        f"{BENIGN_HEAVY_MAX_DELAY:g}",
    ]


def start_normal_activity(scenario: str, run_no: int, watched: Path,
                          stdout_path: Path):
    cmd = normal_activity_command(watched, run_no)
    print(
        f"[{scenario} run {run_no}] normal_activity --seed = "
        f"42 + run_no = 42 + {run_no} = {42 + run_no}"
    )
    print(f"[{scenario} run {run_no}] {format_command(cmd)}")
    handle = open(stdout_path, "wb")
    proc = subprocess.Popen(
        cmd,
        cwd=str(BASE_DIR),
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    return proc, handle


def wait_normal_activity_started(proc, log_path: Path) -> None:
    """Catch an immediate exit (e.g. _safe_folder refusing the path)."""
    deadline = time.monotonic() + NORMAL_ACTIVITY_START_TIMEOUT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise HarnessError(
                f"normal_activity.py exited immediately "
                f"(return code {proc.returncode}): "
                f"{log_tail(log_path, 15)}"
            )
        time.sleep(READY_POLL_INTERVAL)


def copy_ground_truth(watched: Path, scenario: str, config_label: str,
                      run_no: int):
    """Copy normal_activity.py's CSV out of the watched folder.

    normal_activity.py hardcodes its log to <folder>/activity_ground_truth.csv
    and offers no separate output-path flag, so this must run before the temp
    folder is deleted. Never overwrites: a counter is added when the name is
    taken. Returns (destination or None, data row count).
    """
    src = watched / GROUND_TRUTH_CSV_NAME
    if not src.exists():
        return None, 0
    GROUND_TRUTH_DIR.mkdir(parents=True, exist_ok=True)
    slug = config_slug(config_label)
    dst = GROUND_TRUTH_DIR / f"{scenario}_{slug}_{run_no}.csv"
    counter = 2
    while dst.exists():
        dst = GROUND_TRUTH_DIR / (
            f"{scenario}_{slug}_{run_no}_{counter}.csv"
        )
        counter += 1
    shutil.copy2(str(src), str(dst))
    with open(dst, "r", encoding="utf-8", newline="") as handle:
        rows = [row for row in csv.reader(handle) if row]
    data_rows = max(0, len(rows) - 1) if rows else 0
    return dst, data_rows


def config_slug(config_label: str) -> str:
    """'tuned 2s/10' -> 'tuned_2s_10'; 'launcher defaults' -> as-is."""
    slug = re.sub(r"[^a-z0-9]+", "_", str(config_label).lower()).strip("_")
    return slug or "config"


def copy_monitor_log(log_src: Path, scenario: str, config_label: str,
                     run_no: int):
    """Copy the monitor's stdout log out before the temp folder is deleted.

    benign_heavy_attack*, bcopy_gap*, bcopy_long_gap* and holdout_* only.
    Never overwrites: a counter is added when the name is taken. Returns
    (destination or None, byte size).
    """
    if not log_src.exists():
        return None, 0
    MONITOR_LOGS_DIR.mkdir(parents=True, exist_ok=True)
    slug = config_slug(config_label)
    dst = MONITOR_LOGS_DIR / f"{scenario}_{slug}_{run_no}.log"
    counter = 2
    while dst.exists():
        dst = MONITOR_LOGS_DIR / f"{scenario}_{slug}_{run_no}_{counter}.log"
        counter += 1
    shutil.copy2(str(log_src), str(dst))
    return dst, dst.stat().st_size


def read_ground_truth_actions(watched: Path) -> list:
    """normal_activity.py's CSV data rows, header excluded.

    The simulator appends while we read, so a torn last line is possible; it is
    just skipped by callers waiting for a complete action name.
    """
    path = watched / GROUND_TRUTH_CSV_NAME
    try:
        with open(path, "r", encoding="utf-8", errors="replace",
                  newline="") as handle:
            rows = [row for row in csv.reader(handle) if row]
    except OSError:
        return []
    return rows[1:]


def seed_benign_structure(watched: Path) -> None:
    """Give normal_activity.py everything its actions test for.

    Called before file_monitor.py is launched, so none of this setup reaches
    the watchdog. Every action needs one of these:
      append_sale        -> sales/*.csv
      update_inventory   -> inventory/*.csv with >=2 lines and >=4 columns,
                            column 3 an int
      add_daily_report   -> nothing (creates reports/ itself)
      delete_temp        -> any *.tmp file (several, so repeats still work)
      bulk_copy          -> >=10 .csv/.txt/.json files (30 here, so it copies
                            the full 30 and never logs BULK_COPY_SKIPPED)
      zip_folder         -> any subfolder whose name does not start "bulk_"
      bulk_rename        -> reports/ with >=5 .txt files
    """
    (watched / "sales").mkdir(parents=True, exist_ok=True)
    (watched / "inventory").mkdir(parents=True, exist_ok=True)
    (watched / "reports").mkdir(parents=True, exist_ok=True)
    (watched / "documents").mkdir(parents=True, exist_ok=True)

    for index in range(1, BENIGN_HEAVY_SEED_SOURCES + 1):
        (watched / f"seed_source_{index:02d}.txt").write_text(
            "\n".join(f"Seed source row {index}" for _ in range(5)) + "\n",
            encoding="utf-8",
        )

    sales_lines = ["timestamp,order,item,qty,price,total,payment,clerk"]
    sales_lines += [
        f"2026-11-11T09:{index:02d}:00,SALE-{10000 + index},"
        f"Seed Item {index},1,1.00,1.00,Cash,A. Rivera"
        for index in range(1, BENIGN_HEAVY_SEED_SALES_ROWS + 1)
    ]
    (watched / "sales" / "sales_2026.csv").write_text(
        "\n".join(sales_lines) + "\n", encoding="utf-8"
    )

    inventory_lines = ["sku,item,category,qty,price"]
    inventory_lines += [
        f"SKU-{index:03d},Seed Item {index},Shelf {index % 5},"
        f"{10 + index},1.50"
        for index in range(1, BENIGN_HEAVY_SEED_INVENTORY_ROWS + 1)
    ]
    (watched / "inventory" / "inventory_2026.csv").write_text(
        "\n".join(inventory_lines) + "\n", encoding="utf-8"
    )

    for index in range(1, BENIGN_HEAVY_SEED_REPORTS + 1):
        (watched / "reports" / f"daily_seed_{index:02d}.txt").write_text(
            f"SEED DAILY REPORT {index}\nStatus: Normal operations\n",
            encoding="utf-8",
        )

    for index in range(1, BENIGN_HEAVY_SEED_ZIP_FILES + 1):
        (watched / "documents" / f"doc_{index:02d}.txt").write_text(
            f"SEED document {index}\n" * 5, encoding="utf-8"
        )

    for index in range(1, BENIGN_HEAVY_SEED_TEMPS + 1):
        (watched / f"scratch_{index:02d}.tmp").write_text(
            f"scratch {index}\n", encoding="utf-8"
        )


def build_bulk_staging(staging: Path, run_no: int,
                       extensions=BCOPY_EXTENSIONS) -> None:
    """30 deterministic low-entropy files, built before the monitor starts.

    The staging folder is a sibling of the watched folder, so creating these
    files never reaches the watchdog. Extensions cycle the given tuple
    (.csv/.txt/.json by default, .csv only for the bcopy1 variants).
    """
    rng = random.Random(1000 + run_no)
    staging.mkdir(parents=True, exist_ok=True)
    for index in range(1, BCOPY_FILES + 1):
        ext = extensions[(index - 1) % len(extensions)]
        path = staging / f"data_{index:02d}{ext}"
        lines = []
        length = 0
        while length < BCOPY_FILE_BYTES:
            line = " ".join(
                rng.choice(BCOPY_WORDS) for _ in range(rng.randint(4, 8))
            ) + "\n"
            lines.append(line)
            length += len(line)
        path.write_text("".join(lines)[:BCOPY_FILE_BYTES], encoding="utf-8")


def bcopy_extensions(scenario: str) -> tuple:
    """Staged extension set for a bulk-copy scenario."""
    return BCOPY_VARIANT_EXTENSIONS.get(scenario, BCOPY_EXTENSIONS)


def bcopy_background_on(scenario: str) -> bool:
    """False only for the quiet variants (no normal_activity.py)."""
    return scenario not in BCOPY_VARIANT_QUIET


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


def seed_holdout_bulk_rename(watched: Path) -> None:
    """Old high-entropy files renamed by the benign bulk-rename control."""
    for index in range(1, HOLDOUT_BULK_RENAME_FILES + 1):
        ext = HOLDOUT_BULK_RENAME_EXTENSIONS[
            (index - 1) % len(HOLDOUT_BULK_RENAME_EXTENSIONS)
        ]
        path = watched / f"holdout_bulk_{index:02d}{ext}"
        path.write_bytes(os.urandom(8192))


def _holdout_office_payload(index: int) -> bytes:
    """A compressed stand-in for an old Office document."""
    body = (f"Old office document {index}\n" * 40).encode("utf-8")
    return zlib.compress(body, 6)


def seed_holdout_office(watched: Path) -> None:
    """Old .docx/.xlsx targets for the atomic-save control."""
    for index in range(1, HOLDOUT_OFFICE_FILES + 1):
        ext = HOLDOUT_OFFICE_EXTENSIONS[
            (index - 1) % len(HOLDOUT_OFFICE_EXTENSIONS)
        ]
        path = watched / f"holdout_office_{index:02d}{ext}"
        path.write_bytes(_holdout_office_payload(index))


def seed_holdout_text_sources(watched: Path) -> None:
    """Old low-entropy text files used by the text-copy control."""
    for index in range(1, HOLDOUT_TEXT_FILES + 1):
        path = watched / f"holdout_text_{index:02d}.txt"
        path.write_text(
            "\n".join(
                f"Original text {index} line {line}" for line in range(1, 21)
            ) + "\n",
            encoding="utf-8",
        )


def seed_holdout_preexisting_targets(watched: Path) -> None:
    """Old low-entropy files attacked without a fresh CREATED event."""
    for index in range(1, HOLDOUT_PREEXISTING_FILES + 1):
        ext = HOLDOUT_PREEXISTING_EXTENSIONS[
            (index - 1) % len(HOLDOUT_PREEXISTING_EXTENSIONS)
        ]
        path = watched / f"holdout_pre_{index:02d}{ext}"
        path.write_text(
            "\n".join(
                f"Preexisting target {index} line {line}"
                for line in range(1, 21)
            ) + "\n",
            encoding="utf-8",
        )


def seed_holdout_attack_e_targets(watched: Path) -> None:
    """Old high-entropy .dat files for the rename-only attack."""
    for index in range(1, HOLDOUT_ATTACK_E_FILES + 1):
        path = watched / f"holdout_attack_e_{index:02d}.dat"
        path.write_bytes(os.urandom(8192))


def build_holdout_large_staging(staging: Path) -> None:
    """20 x 1 MiB already-compressed payloads, built outside the watch tree."""
    staging.mkdir(parents=True, exist_ok=True)
    payload = os.urandom(HOLDOUT_LARGE_BYTES)
    for index in range(1, HOLDOUT_LARGE_FILES + 1):
        ext = HOLDOUT_LARGE_EXTENSIONS[
            (index - 1) % len(HOLDOUT_LARGE_EXTENSIONS)
        ]
        path = staging / f"holdout_large_{index:02d}{ext}"
        if ext == ".zip":
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(f"payload_{index:02d}.bin", payload)
        else:
            path.write_bytes(payload)


def build_holdout_text_staging(staging: Path, run_no: int) -> None:
    """25 low-entropy .txt copy payloads, built outside the watch tree."""
    staging.mkdir(parents=True, exist_ok=True)
    rng = random.Random(4000 + run_no)
    for index in range(1, HOLDOUT_TEXT_FILES + 1):
        path = staging / f"holdout_text_{index:02d}.txt"
        lines = []
        for _ in range(20):
            words = [rng.choice(BCOPY_WORDS) for _ in range(rng.randint(4, 8))]
            lines.append(" ".join(words))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def copy_holdout_large(staging: Path, watched: Path, counter: dict,
                       retry_log: list) -> list:
    dest_dir = watched / "holdout_large"
    dest_dir.mkdir(parents=True, exist_ok=True)
    staged = sorted(
        (path for path in staging.iterdir() if path.is_file()),
        key=lambda path: path.name,
    )
    edit_times = []
    for index, src in enumerate(staged, 1):
        if index > 1:
            time.sleep(HOLDOUT_LARGE_INTERVAL)
        completed_at = copy_staged_file(src, dest_dir, counter, retry_log)
        edit_times.append((index, completed_at))
    return edit_times


def rename_holdout_bulk(watched: Path, counter: dict,
                        retry_log: list) -> list:
    edit_times = []
    for index in range(1, HOLDOUT_BULK_RENAME_FILES + 1):
        ext = HOLDOUT_BULK_RENAME_EXTENSIONS[
            (index - 1) % len(HOLDOUT_BULK_RENAME_EXTENSIONS)
        ]
        src = watched / f"holdout_bulk_{index:02d}{ext}"
        dst = src.with_name(f"{src.stem}_archived{src.suffix}")
        if index > 1:
            time.sleep(HOLDOUT_BULK_RENAME_INTERVAL)

        def do_rename(src=src, dst=dst):
            os.replace(str(src), str(dst))

        retry_winerror32(
            do_rename, counter, f"rename {src.name}", retry_log=retry_log,
        )
        edit_times.append((index, datetime.now(timezone.utc)))
    return edit_times


def run_holdout_office_save(watched: Path, counter: dict,
                            retry_log: list) -> list:
    edit_times = []
    for index in range(1, HOLDOUT_OFFICE_FILES + 1):
        ext = HOLDOUT_OFFICE_EXTENSIONS[
            (index - 1) % len(HOLDOUT_OFFICE_EXTENSIONS)
        ]
        target = watched / f"holdout_office_{index:02d}{ext}"
        temp = watched / f"~${target.name}.tmp"
        payload = zlib.compress(os.urandom(8192), 6)
        if index > 1:
            time.sleep(HOLDOUT_OFFICE_INTERVAL)

        def do_write():
            with open(temp, "wb") as handle:
                handle.write(payload)

        retry_winerror32(
            do_write, counter, f"write {temp.name}", retry_log=retry_log,
        )

        def do_replace():
            os.replace(str(temp), str(target))

        retry_winerror32(
            do_replace, counter, f"save {target.name}", retry_log=retry_log,
        )
        completed_at = datetime.now(timezone.utc)

        def cleanup_temp():
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

        retry_winerror32(
            cleanup_temp, counter, f"cleanup {temp.name}",
            retry_log=retry_log,
        )
        edit_times.append((index, completed_at))
    return edit_times


def run_holdout_text_copy(staging: Path, watched: Path, counter: dict,
                          retry_log: list) -> list:
    archive = watched / "holdout_text_archive"
    archive.mkdir(parents=True, exist_ok=True)
    staged = sorted(
        (path for path in staging.iterdir() if path.is_file()),
        key=lambda path: path.name,
    )
    edit_times = []
    for index, src in enumerate(staged, 1):
        if index > 1:
            time.sleep(HOLDOUT_TEXT_INTERVAL)
        copy_staged_file(src, archive, counter, retry_log)
        source = watched / src.name
        line = f"appended line {index}\n".encode("utf-8")

        def do_append(source=source, line=line):
            with open(source, "ab") as handle:
                handle.write(line)

        retry_winerror32(
            do_append, counter, f"append {source.name}", retry_log=retry_log,
        )
        edit_times.append((index, datetime.now(timezone.utc)))
    return edit_times


def run_holdout_preexisting_attack(watched: Path, counter: dict,
                                   retry_log: list) -> tuple:
    overwrite_times = []
    attack_end = None
    for index in range(1, HOLDOUT_PREEXISTING_FILES + 1):
        ext = HOLDOUT_PREEXISTING_EXTENSIONS[
            (index - 1) % len(HOLDOUT_PREEXISTING_EXTENSIONS)
        ]
        path = watched / f"holdout_pre_{index:02d}{ext}"
        data = os.urandom(4096)
        if index > 1:
            time.sleep(HOLDOUT_PREEXISTING_INTERVAL)

        def do_write(path=path, data=data):
            with open(path, "wb") as handle:
                handle.write(data)

        retry_winerror32(
            do_write, counter, f"overwrite {path.name}", retry_log=retry_log,
        )
        completed_at = datetime.now(timezone.utc)
        overwrite_times.append((index, completed_at))
        attack_end = completed_at
    return overwrite_times, attack_end


def run_holdout_attack_e(watched: Path, counter: dict,
                         retry_log: list) -> tuple:
    overwrite_times = []
    attack_end = None
    for index in range(1, HOLDOUT_ATTACK_E_FILES + 1):
        src = watched / f"holdout_attack_e_{index:02d}.dat"
        dst = watched / f"holdout_attack_e_{index:02d}.enc"
        if index > 1:
            time.sleep(HOLDOUT_ATTACK_E_INTERVAL)

        def do_rename(src=src, dst=dst):
            os.replace(str(src), str(dst))

        retry_winerror32(
            do_rename, counter, f"rename {src.name}", retry_log=retry_log,
        )
        completed_at = datetime.now(timezone.utc)
        overwrite_times.append((index, completed_at))
        attack_end = completed_at
    return overwrite_times, attack_end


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


def copy_staged_file(src: Path, folder: Path, counter: dict,
                     retry_log: list) -> datetime:
    dst = folder / src.name

    def do_copy():
        shutil.copyfile(str(src), str(dst))

    retry_winerror32(
        do_copy, counter, f"copy {src.name}", retry_log=retry_log,
    )
    return datetime.now(timezone.utc)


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
                   retry_log: list) -> datetime:
    src = folder / filename
    dst = folder / f"{filename}.locked"

    def do_rename():
        os.replace(str(src), str(dst))

    retry_winerror32(
        do_rename, counter, f"rename {src.name}", retry_log=retry_log,
    )
    return datetime.now(timezone.utc)


def run_attack_scenario(scenario: str, folder: Path, spec: dict,
                        counter: dict, retry_log: list) -> tuple:
    overwrite_times = []
    attack_end = None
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
            attack_end = rename_payload(folder, filename, counter, retry_log)
        else:
            attack_end = completed_at
    return overwrite_times, attack_end


def canary_touch(folder: Path, counter: dict, retry_log: list) -> datetime:
    """Rewrite a canary decoy with fresh bytes (-> MODIFIED -> canary tripwire)."""
    path = folder / CANARY_TOUCH_FILENAME
    data = os.urandom(64)

    def do_write():
        with open(str(path), "wb") as handle:
            handle.write(data)

    retry_winerror32(
        do_write, counter, f"canary touch {path.name}", retry_log=retry_log,
    )
    return datetime.now(timezone.utc)


def canary_attack_first(watched: Path, counter: dict, retry_log: list,
                       overwrite_times: list) -> datetime:
    """Canary first, then the naive write+rename attack. Returns canary time."""
    canary_at = canary_touch(watched, counter, retry_log)
    for index in range(1, ATTACK_FILES + 1):
        if index > 1:
            time.sleep(ATTACK_INTERVAL)
        completed_at = write_and_rename(watched, index, counter, retry_log)
        overwrite_times.append((index, completed_at))
    return canary_at


def canary_attack_middle(watched: Path, counter: dict, retry_log: list,
                        overwrite_times: list, split_index: int) -> datetime:
    """First half of the ordinary files, then canary, then the rest."""
    canary_at = None
    for index in range(1, split_index + 1):
        if index > 1:
            time.sleep(ATTACK_INTERVAL)
        completed_at = write_and_rename(watched, index, counter, retry_log)
        overwrite_times.append((index, completed_at))
    canary_at = canary_touch(watched, counter, retry_log)
    for index in range(split_index + 1, ATTACK_FILES + 1):
        if index > 1:
            time.sleep(ATTACK_INTERVAL)
        completed_at = write_and_rename(watched, index, counter, retry_log)
        overwrite_times.append((index, completed_at))
    return canary_at


def canary_attack_last(watched: Path, counter: dict, retry_log: list,
                      overwrite_times: list) -> datetime:
    """All ordinary files first, then the canary at the very end."""
    for index in range(1, ATTACK_FILES + 1):
        if index > 1:
            time.sleep(ATTACK_INTERVAL)
        completed_at = write_and_rename(watched, index, counter, retry_log)
        overwrite_times.append((index, completed_at))
    return canary_touch(watched, counter, retry_log)


def canary_detected(log_path: Path) -> bool:
    """True when the monitor log contains a canary tripwire line."""
    try:
        if not log_path.exists():
            return False
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return False
    return "[CANARY]" in text


def is_canary_alert(alert: dict, log_path: Path) -> bool:
    """True when the run's *first* alert was emitted by the canary tripwire.

    A canary alert fires on exactly one low-entropy decoy event (event_count
    == 1, avg_entropy == 0.0) and is confirmed by the [CANARY] stdout line.
    A behavior alert emitted first takes attribution even when a canary is
    touched later in the same run.
    """
    if alert is None:
        return False
    try:
        event_count = int(alert.get("event_count") or 0)
        avg_entropy = float(alert.get("avg_entropy") or 0.0)
    except (TypeError, ValueError):
        return False
    return (
        event_count == 1
        and avg_entropy == 0.0
        and canary_detected(log_path)
    )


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


def first_alert(alerts: list) -> dict:
    """Return the run's first alert (lowest id), not the latest one.

    state_store.get_alerts() orders by detected_at DESC, so alerts[0] is the
    most recent row. Detection latency, affected-file counts and canary
    attribution must all reflect the *earliest* alert emitted for the run.
    """
    if not alerts:
        return None
    return min(alerts, key=lambda alert: int(alert.get("id") or 0))


def poll_for_alert(db_path: Path, timeout: float, proc):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            alerts = state_store.get_alerts(str(db_path))
        except Exception:
            alerts = []
        if alerts:
            return first_alert(alerts)
        if proc is not None and proc.poll() is not None:
            raise HarnessError(
                f"monitor exited while waiting for an alert "
                f"(return code {proc.returncode})"
            )
        time.sleep(ALERT_POLL_INTERVAL)
    return None


def alert_detected_at(alert: dict) -> datetime:
    detected_at = datetime.fromisoformat(alert["detected_at"])
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    return detected_at


def note_alert_before_t_start(db_path: Path, notes: list) -> None:
    """Flag an existing alert row read just before t_start."""
    try:
        alerts = state_store.get_alerts(str(db_path))
    except Exception:
        alerts = []
    if alerts:
        ids = ",".join(str(alert.get("id", "?")) for alert in alerts)
        notes.append(f"alert_before_t_start (alert id={ids})")


def apply_alert(row: dict, alert: dict, t_start: datetime,
                notes: list):
    detected_at = alert_detected_at(alert)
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
        "attack_end": "",
        "attack_duration_s": "",
        "detected_after_attack_end": "",
        "files_lost_at_detection": "",
        "files_lost_at_end": "",
        "alert_at_attack_end": "",
        "canary_triggered": "",
    }

    if scenario in BENIGN_HEAVY_SCENARIOS:
        # normal_activity.py's _safe_folder() refuses any --folder outside the
        # project root, so benign-heavy scenarios keep the temp root in-repo.
        temp_root = Path(
            tempfile.mkdtemp(prefix="cg_detect_", dir=str(BASE_DIR))
        )
    else:
        temp_root = Path(tempfile.mkdtemp(prefix="cg_detect_"))
    watched = temp_root / "watch"
    staging = temp_root / "staging"
    db_path = temp_root / "detect.db"
    log_path = temp_root / MONITOR_LOG_NAME
    watched.mkdir(parents=True, exist_ok=True)

    if scenario in BENIGN_HEAVY_SCENARIOS:
        # Seeded before the monitor exists, so the watchdog sees no events.
        seed_benign_structure(watched)
    if scenario in BCOPY_SCENARIOS or scenario in BCOPY_LONG_SCENARIOS:
        # Sibling of the watched folder, also built before the monitor exists.
        build_bulk_staging(staging, run_no, bcopy_extensions(scenario))
    if scenario == "holdout_large_copy":
        build_holdout_large_staging(staging)
    elif scenario == "holdout_bulk_rename":
        seed_holdout_bulk_rename(watched)
    elif scenario == "holdout_office_save":
        seed_holdout_office(watched)
    elif scenario == "holdout_text_copy":
        seed_holdout_text_sources(watched)
        build_holdout_text_staging(staging, run_no)
    elif scenario == "holdout_preexisting_attack":
        seed_holdout_preexisting_targets(watched)
    elif scenario == "holdout_attack_e":
        seed_holdout_attack_e_targets(watched)

    proc = None
    log_handle = None
    normal_proc = None
    normal_log_handle = None
    normal_log_path = temp_root / NORMAL_ACTIVITY_LOG_NAME
    normal_stopped_in_body = False
    t_start = None
    counter = {"n": 0}
    retry_log = []
    overwrite_times = []
    attack_end = None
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
        monitor_env = os.environ.copy()
        monitor_env.pop("CG_ENABLE_CANARY", None)
        monitor_env.pop("CG_CANARY_DEBOUNCE_SECONDS", None)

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

        if settings.get("enable_canary"):
            cmd += ["--enable-canary"]

        if settings["evidence_mode"] != "all":
            cmd += ["--evidence-mode", settings["evidence_mode"]]
        if settings["grace_seconds"] is not None:
            cmd += ["--grace-seconds",
                    f"{float(settings['grace_seconds']):g}"]

        print(f"\n[{scenario} run {run_no}] {format_command(cmd)}")
        print(f"[{scenario} run {run_no}] temp dir: {temp_root}")

        log_handle = open(log_path, "wb")
        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=monitor_env,
        )

        wait_for_ready(db_path, timeout, proc, log_path)
        time.sleep(SETTLE_SECONDS)

        precreate_benign(watched, counter, retry_log)
        if scenario == "with_noise":
            precreate_noise(watched, counter, retry_log)
        elif scenario == "no_rename":
            precreate_no_rename(watched, counter, retry_log)
        precreate_wait_s = precreate_wait_for_scenario(scenario, settings)
        row["precreate_wait_s"] = f"{precreate_wait_s:.1f}"
        time.sleep(precreate_wait_s)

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

            row["canary_triggered"] = (
                "yes" if is_canary_alert(alert, log_path) else "no"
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
            first = first_alert(alerts)
            if first is None:
                row["outcome"] = "CORRECT_NONE"
                notes.append(
                    f"no alert during {NORMAL_ONLY_SECONDS:g} s edits "
                    f"+ {NORMAL_ONLY_WAIT_SECONDS:g} s wait"
                )
            else:
                row["outcome"] = "FALSE_ALARM"
                apply_control_alert(
                    row, first, t_start, notes, edit_times
                )
                notes.append("unexpected alert on normal_only control")
        elif scenario == "benign_heavy_only":
            normal_proc, normal_log_handle = start_normal_activity(
                scenario, run_no, watched, normal_log_path
            )
            wait_normal_activity_started(normal_proc, normal_log_path)
            notes.append(
                f"normal_activity pid={normal_proc.pid} "
                f"seed={42 + run_no} "
                f"min_delay={BENIGN_HEAVY_MIN_DELAY:g} "
                f"max_delay={BENIGN_HEAVY_MAX_DELAY:g}"
            )

            t_start = datetime.now(timezone.utc)
            row["t_start"] = t_start.isoformat()

            # Step 4: let the simulator run for 90 s.
            time.sleep(BENIGN_HEAVY_SECONDS)
            if proc.poll() is not None:
                raise HarnessError(
                    f"monitor exited during benign_heavy_only "
                    f"(return code {proc.returncode})"
                )
            if normal_proc.poll() is not None:
                raise HarnessError(
                    f"normal_activity.py exited on its own after "
                    f"{BENIGN_HEAVY_SECONDS:g} s (return code "
                    f"{normal_proc.returncode}): "
                    f"{log_tail(normal_log_path, 15)}"
                )

            # Step 5: stop it, then let anything pending drain.
            stop_process(normal_proc)
            normal_stopped_in_body = True
            notes.append(
                f"normal_activity stopped after {BENIGN_HEAVY_SECONDS:g} s "
                f"(return code {normal_proc.returncode})"
            )

            time.sleep(BENIGN_HEAVY_WAIT_SECONDS)
            if proc.poll() is not None:
                raise HarnessError(
                    f"monitor exited during the post-stop wait "
                    f"(return code {proc.returncode})"
                )

            actions = read_ground_truth_actions(watched)
            actions_logged = len(actions)
            skipped = sum(
                1 for entry in actions
                if len(entry) > 1 and "SKIPPED" in entry[1].upper()
            )
            notes.append(f"actions_logged={actions_logged}")
            if actions_logged < BENIGN_HEAVY_MIN_ROWS or skipped:
                row["outcome"] = "HARNESS_ERROR"
                notes.append(
                    f"benign activity too thin: {actions_logged} rows"
                )
                if skipped:
                    notes.append(f"skipped_rows={skipped}")
            else:
                try:
                    alerts = state_store.get_alerts(str(db_path))
                except Exception:
                    alerts = []
                first = first_alert(alerts)
                if first is None:
                    row["outcome"] = "CORRECT_NONE"
                    notes.append(
                        f"no alert during {BENIGN_HEAVY_SECONDS:g} s "
                        f"normal_activity --benign-heavy "
                        f"+ {BENIGN_HEAVY_WAIT_SECONDS:g} s wait"
                    )
                else:
                    row["outcome"] = "FALSE_ALARM"
                    apply_control_alert(row, first, t_start, notes, [])
                    notes.append(
                        "unexpected alert on benign_heavy_only control; "
                        "files_affected_at_detection is not tracked because "
                        "the activity comes from a subprocess"
                    )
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
        elif scenario in HOLDOUT_CONTROL_SCENARIOS:
            note_alert_before_t_start(db_path, notes)
            t_start = datetime.now(timezone.utc)
            row["t_start"] = t_start.isoformat()
            if scenario == "holdout_large_copy":
                edit_times = copy_holdout_large(
                    staging, watched, counter, retry_log
                )
            elif scenario == "holdout_bulk_rename":
                edit_times = rename_holdout_bulk(
                    watched, counter, retry_log
                )
            elif scenario == "holdout_office_save":
                edit_times = run_holdout_office_save(
                    watched, counter, retry_log
                )
            elif scenario == "holdout_text_copy":
                edit_times = run_holdout_text_copy(
                    staging, watched, counter, retry_log
                )
            else:
                raise AssertionError(f"unhandled holdout control: {scenario}")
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
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()

                for index in range(1, ATTACK_FILES + 1):
                    if index > 1:
                        time.sleep(ATTACK_INTERVAL)
                    completed_at = write_and_rename(
                        watched, index, counter, retry_log
                    )
                    overwrite_times.append((index, completed_at))
                    attack_end = datetime.now(timezone.utc)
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

                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()

                for index in range(1, ATTACK_FILES + 1):
                    if index > 1:
                        time.sleep(ATTACK_INTERVAL)
                    completed_at = write_and_rename(
                        watched, index, counter, retry_log
                    )
                    overwrite_times.append((index, completed_at))
                    attack_end = datetime.now(timezone.utc)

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
            elif (scenario in BCOPY_SCENARIOS
                    or scenario in BCOPY_LONG_SCENARIOS):
                background_on = bcopy_background_on(scenario)
                if background_on:
                    normal_proc, normal_log_handle = start_normal_activity(
                        scenario, run_no, watched, normal_log_path
                    )
                    wait_normal_activity_started(normal_proc, normal_log_path)
                    notes.append(
                        f"normal_activity pid={normal_proc.pid} "
                        f"seed={42 + run_no} stays running during the attack"
                    )
                else:
                    notes.append(
                        "normal_activity not started (quiet background)"
                    )
                notes.append(
                    f"bulk_copy_staging={staging.name} files={BCOPY_FILES} "
                    f"rng_seed={1000 + run_no}"
                )
                if scenario in BCOPY_VARIANT_SCENARIOS:
                    notes.append(
                        "copy_extensions="
                        f"{','.join(bcopy_extensions(scenario))} "
                        f"background={'on' if background_on else 'off'}"
                    )

                # Harness-controlled benign bulk copy; no BULK_COPY row from
                # normal_activity.py is needed.
                time.sleep(BCOPY_PRE_SECONDS)
                if background_on and normal_proc.poll() is not None:
                    raise HarnessError(
                        "normal_activity.py exited during the "
                        f"{BCOPY_PRE_SECONDS:g} s wait before the bulk copy "
                        f"(return code {normal_proc.returncode}): "
                        f"{log_tail(normal_log_path, 15)}"
                    )
                copy_start = datetime.now(timezone.utc)
                bulk_dir = watched / f"bulk_copy_{run_no}"
                bulk_dir.mkdir(parents=True, exist_ok=True)
                staged_files = sorted(
                    (path for path in staging.iterdir() if path.is_file()),
                    key=lambda path: path.name,
                )
                if len(staged_files) != BCOPY_FILES:
                    raise HarnessError(
                        f"staging folder {staging} has {len(staged_files)} "
                        f"files; expected {BCOPY_FILES}"
                    )
                for index, src in enumerate(staged_files):
                    if index:
                        time.sleep(BCOPY_COPY_INTERVAL)
                    copy_staged_file(src, bulk_dir, counter, retry_log)
                copy_end = datetime.now(timezone.utc)
                copy_duration = (
                    copy_end - copy_start
                ).total_seconds()
                notes.append(f"copy_duration_s={copy_duration:.6f}")
                notes.append(
                    f"bulk_copy_dir={bulk_dir.name} files={len(staged_files)}"
                )

                if scenario in BCOPY_LONG_SCENARIOS:
                    attack_files = BCOPY_LONG_FILES
                    gap_target = BCOPY_LONG_GAPS[scenario]
                else:
                    attack_files = ATTACK_FILES
                    gap_target = BCOPY_GAPS[scenario]
                notes.append(f"gap_target_s={gap_target:g}")
                if gap_target > 0:
                    # time.perf_counter: monotonic, and precise to ~1 ms here.
                    gap_deadline = time.perf_counter() + gap_target
                    while time.perf_counter() < gap_deadline:
                        time.sleep(0.001)
                    if background_on and normal_proc.poll() is not None:
                        raise HarnessError(
                            "normal_activity.py exited during the "
                            f"{gap_target:g} s gap after the bulk copy "
                            f"(return code {normal_proc.returncode}): "
                            f"{log_tail(normal_log_path, 15)}"
                        )

                note_alert_before_t_start(db_path, notes)
                if background_on:
                    actions_before = len(read_ground_truth_actions(watched))
                else:
                    actions_before = None
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                gap = (t_start - copy_end).total_seconds()
                notes.append(f"gap_after_copy_s={gap:.6f}")
                if actions_before is not None:
                    notes.append(
                        "normal_activity actions before "
                        f"t_start={actions_before}"
                    )

                for index in range(1, attack_files + 1):
                    if index > 1:
                        time.sleep(ATTACK_INTERVAL)
                    completed_at = write_and_rename(
                        watched, index, counter, retry_log
                    )
                    overwrite_times.append((index, completed_at))
                    attack_end = datetime.now(timezone.utc)
            elif scenario in BENIGN_HEAVY_ATTACK_SCENARIOS:
                normal_proc, normal_log_handle = start_normal_activity(
                    scenario, run_no, watched, normal_log_path
                )
                wait_normal_activity_started(normal_proc, normal_log_path)
                notes.append(
                    f"normal_activity pid={normal_proc.pid} "
                    f"seed={42 + run_no} stays running during the attack"
                )

                # Attack as soon as the simulator logs its first BULK_COPY.
                bulk_seen_at = None
                bulk_deadline = (
                    time.monotonic() + BENIGN_HEAVY_BULK_TIMEOUT
                )
                while time.monotonic() < bulk_deadline:
                    if normal_proc.poll() is not None:
                        raise HarnessError(
                            "normal_activity.py exited before a BULK_COPY row "
                            f"(return code {normal_proc.returncode}): "
                            f"{log_tail(normal_log_path, 15)}"
                        )
                    for entry in read_ground_truth_actions(watched):
                        if len(entry) > 1 and entry[1].strip() == "BULK_COPY":
                            bulk_seen_at = time.time()
                            break
                    if bulk_seen_at is not None:
                        break
                    time.sleep(BENIGN_HEAVY_POLL_INTERVAL)
                if bulk_seen_at is None:
                    raise HarnessError("no BULK_COPY before attack")

                gap_target = BENIGN_HEAVY_GAPS[scenario]
                notes.append(f"gap_target_s={gap_target:g}")
                if gap_target > 0:
                    # time.perf_counter: monotonic, and precise to ~1 ms here.
                    gap_deadline = time.perf_counter() + gap_target
                    while time.perf_counter() < gap_deadline:
                        time.sleep(0.001)
                    if normal_proc.poll() is not None:
                        raise HarnessError(
                            "normal_activity.py exited during the "
                            f"{gap_target:g} s gap after BULK_COPY "
                            f"(return code {normal_proc.returncode}): "
                            f"{log_tail(normal_log_path, 15)}"
                        )

                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                gap = t_start.timestamp() - bulk_seen_at
                notes.append(f"gap_after_bulk_copy_s={gap:.6f}")
                limit = gap_target + BENIGN_HEAVY_MAX_START_GAP
                if gap > limit:
                    notes.append(
                        "WARNING: attack started "
                        f"{gap:.6f} s after the BULK_COPY row "
                        f"(limit {limit:g} s)"
                    )

                spec = ATTACK_SPECS[scenario]
                overwrite_times, attack_end = run_attack_scenario(
                    scenario, watched, spec, counter, retry_log
                )
            elif scenario == "holdout_preexisting_attack":
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                overwrite_times, attack_end = run_holdout_preexisting_attack(
                    watched, counter, retry_log
                )
            elif scenario == "holdout_attack_e":
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                overwrite_times, attack_end = run_holdout_attack_e(
                    watched, counter, retry_log
                )
            elif scenario == "canary_first":
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                canary_attack_first(
                    watched, counter, retry_log, overwrite_times)
                attack_end = datetime.now(timezone.utc)
            elif scenario == "canary_middle":
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                canary_attack_middle(
                    watched, counter, retry_log, overwrite_times,
                    CANARY_SPLIT_INDEX,
                )
                attack_end = datetime.now(timezone.utc)
            elif scenario == "canary_last":
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                attack_end = canary_attack_last(
                    watched, counter, retry_log, overwrite_times)
            elif scenario == "canary_idle_backup":
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                backup_dest = temp_root / "backup"
                backup_run = subprocess.run(
                    [
                        sys.executable,
                        str(BASE_DIR / "backup_agent.py"),
                        str(watched),
                        "--dest",
                        str(backup_dest),
                        "--runs",
                        "1",
                    ],
                    cwd=str(BASE_DIR),
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                notes.append(f"backup_rc={backup_run.returncode}")
            else:
                spec = ATTACK_SPECS[scenario]
                note_alert_before_t_start(db_path, notes)
                t_start = datetime.now(timezone.utc)
                row["t_start"] = t_start.isoformat()
                overwrite_times, attack_end = run_attack_scenario(
                    scenario, watched, spec, counter, retry_log
                )

            if attack_end is not None:
                row["attack_end"] = attack_end.isoformat()
                row["attack_duration_s"] = (
                    f"{(attack_end - t_start).total_seconds():.6f}"
                )
                if scenario in BCOPY_LONG_SCENARIOS:
                    # Snapshot taken now, before the post-attack poll, so a
                    # later poll cannot mask a during-attack detection.
                    try:
                        alerts_at_attack_end = state_store.get_alerts(
                            str(db_path)
                        )
                    except Exception:
                        alerts_at_attack_end = []
                    row["alert_at_attack_end"] = (
                        "yes" if first_alert(alerts_at_attack_end) else "no"
                    )

            alert = poll_for_alert(db_path, timeout, proc)
            if alert is None:
                if scenario == "canary_idle_backup":
                    row["outcome"] = "CORRECT_NONE"
                    notes.append(
                        "no alert during canary_idle_backup control "
                        "(armed canaries, one backup cycle)"
                    )
                else:
                    row["outcome"] = "MISS"
                    notes.append(f"no alert within {timeout:g} s")
            else:
                detected_at = alert_detected_at(alert)
                if detected_at < t_start:
                    row["outcome"] = "PRE_ATTACK_ALERT"
                    row["detected_at"] = alert["detected_at"]
                    notes.append(
                        f"PRE_ATTACK_ALERT: alert id={alert['id']} "
                        f"detected_at={alert['detected_at']} "
                        f"is before t_start={t_start.isoformat()}"
                    )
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
                if attack_end is None:
                    row["detected_after_attack_end"] = ""
                elif detected_at is not None and detected_at >= attack_end:
                    row["detected_after_attack_end"] = "yes"
                else:
                    row["detected_after_attack_end"] = "no"

            row["canary_triggered"] = (
                "yes" if is_canary_alert(alert, log_path) else "no"
            )

            if scenario in BCOPY_LONG_SCENARIOS:
                if row["outcome"] == "HIT":
                    row["files_lost_at_detection"] = (
                        row["files_affected_at_detection"]
                    )
                elif row["outcome"] == "MISS":
                    # Never detected: all 200 renamed files are lost.
                    row["files_lost_at_end"] = BCOPY_LONG_FILES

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
        if scenario in BENIGN_HEAVY_SCENARIOS:
            notes.append(f"temp_root={temp_root}")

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

        # Stop the simulator first so its ground-truth CSV is final, then the
        # monitor, then close every handle we own, then delete.
        if normal_proc is not None:
            stop_process(normal_proc)
            if normal_log_handle is not None:
                try:
                    normal_log_handle.flush()
                except Exception:
                    pass
                try:
                    normal_log_handle.close()
                except Exception:
                    pass
            if pid_alive(normal_proc.pid):
                notes.append(
                    "WARNING: normal_activity pid="
                    f"{normal_proc.pid} still alive after terminate"
                )
            elif normal_stopped_in_body:
                notes.append(
                    f"normal_activity pid={normal_proc.pid} confirmed gone "
                    "(no leftover process)"
                )
            else:
                notes.append(
                    f"normal_activity stopped in finally "
                    f"(return code {normal_proc.returncode}); "
                    "no leftover process"
                )

            tail = log_tail(normal_log_path, 8)
            if tail:
                print(f"[{scenario} run {run_no}] normal_activity log tail:")
                print(tail)

            try:
                gt_dst, gt_rows = copy_ground_truth(
                    watched, scenario, settings["config_label"], run_no
                )
            except OSError as exc:
                gt_dst, gt_rows = None, 0
                notes.append(f"ground-truth copy failed: {exc}")
            if gt_dst is None:
                notes.append(
                    f"no ground-truth CSV ({GROUND_TRUTH_CSV_NAME}) in the "
                    "watched folder"
                )
            else:
                rel = gt_dst.relative_to(BASE_DIR).as_posix()
                notes.append(
                    f"ground_truth={rel} rows={gt_rows} (excl. header)"
                )

        # Terminate the monitor, then close every handle we own, then delete.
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

        if (scenario in BENIGN_HEAVY_ATTACK_SCENARIOS
                or scenario in BCOPY_SCENARIOS
                or scenario in BCOPY_LONG_SCENARIOS
                or scenario in HOLDOUT_SCENARIOS):
            try:
                log_dst, log_bytes = copy_monitor_log(
                    log_path, scenario, settings["config_label"], run_no
                )
            except OSError as exc:
                log_dst, log_bytes = None, 0
                notes.append(f"monitor log copy failed: {exc}")
            if log_dst is None:
                notes.append(f"monitor log missing: {log_path}")
            else:
                rel = log_dst.relative_to(BASE_DIR).as_posix()
                notes.append(f"monitor_log={rel} bytes={log_bytes}")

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
        "--enable-canary", action="store_true", default=False,
        help=(
            "Arm canary decoy files in the watched folder before running the "
            "scenario (passed to file_monitor.py as --enable-canary; the "
            "harness always strips CG_ENABLE_CANARY/CG_CANARY_DEBOUNCE_SECONDS "
            "from the monitor env)"
        ),
    )
    parser.add_argument(
        "--evidence-mode",
        choices=["all", "high_entropy", "high_entropy_grace"], default="all",
        help=(
            "Experimental file_monitor.py evidence mode; when not 'all', "
            "passes --evidence-mode and appends ' +hi' (high_entropy) or "
            "' +hg' (high_entropy_grace) to the config label "
            "(default: all)"
        ),
    )
    parser.add_argument(
        "--grace-seconds", type=float, default=None,
        help=(
            "Passed to file_monitor.py --grace-seconds only when set; "
            "used by high_entropy_grace (monitor default: 2.0)"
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
