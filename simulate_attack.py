#!/usr/bin/env python3
"""CyberGuard SME - ransomware-like attack simulator (repo-tracked).

Replacement for the copy that used to live only in test_artifacts/
(and was therefore missing from a fresh clone during presentations).
It creates junk files filled with os.urandom() bytes - a stand-in for
"encrypted" content - and optionally renames each one to <name>.locked.
That is exactly the signal file_monitor.py scores: many fast writes, few
distinct extensions, high average entropy.

Defaults are aimed at the tuned detector used in the report
(window=2 s, event_threshold=10, entropy_threshold=7.5,
max_extensions=3 - see measure_detection.py):

    20 files, 0.04 s apart, 4 KiB each, .txt -> .txt.locked
    ~3 events per file, 2 distinct extensions, ~7.95 average entropy
    -> 10 events are reached after about 0.13 s

The shipped detector defaults (window=10 s, event_threshold=15) are also
covered: use --preset defaults. The preset only changes the advice the
script prints; the thresholds themselves live in file_monitor.py.

Safety:
  - Only creates and deletes files named
    <prefix>_<yyyymmdd>_<hhmmss>_<NN>.<ext>[.locked] inside the folder you
    pass. Other files are never read, rewritten, renamed, or deleted.
  - No real malware, no encryption of existing data, no network access.
  - Point it at a dedicated demo/test folder, never at real data.

Examples:
    # Tuned detector (2 s / 10 events) + confirm the alert in the demo DB
    python simulate_attack.py "test folder" --yes --db cyberguard_demo.db

    # Shipped detector defaults (10 s / 15 events)
    python simulate_attack.py "test folder" --yes --preset defaults

    # Rewrite in place, no rename (the "no_rename" scenario shape)
    python simulate_attack.py "test folder" --yes --no-rename

    # Clean up the junk files this script leaves behind
    python simulate_attack.py "test folder" --cleanup-only

Run with .\\.venv\\Scripts\\python.exe like the rest of the project. Exit code
is 0 when the attack ran, 2 when --db was given but no new alert appeared
within --wait seconds (useful in scripts/CI).
"""

from __future__ import annotations

import argparse
import math
import os
import re
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_FILES = 20
DEFAULT_INTERVAL = 0.04
DEFAULT_SIZE = 4096
DEFAULT_PREFIX = "attack"
RENAME_SUFFIX = ".locked"

RETRY_ATTEMPTS = 8
RETRY_DELAY = 0.05

ALERT_POLL_INTERVAL = 0.2

# Advisory detector presets. These do not configure the monitor; they only
# decide which "will this reach the threshold" advice is printed.
PRESETS = {
    "tuned": {"window": 2, "threshold": 10, "entropy": 7.5, "max_ext": 3},
    "defaults": {"window": 10, "threshold": 15, "entropy": 7.5, "max_ext": 3},
}


def calculate_entropy(data: bytes) -> float:
    """Shannon entropy, matching file_monitor.calculate_entropy()."""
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


def parse_extensions(value: str) -> tuple:
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("give at least one extension")
    normalized = []
    for part in parts:
        if not part.startswith("."):
            part = f".{part}"
        if not re.fullmatch(r"\.[A-Za-z0-9_+-]+", part):
            raise argparse.ArgumentTypeError(f"bad extension: {part!r}")
        normalized.append(part.lower())
    return tuple(dict.fromkeys(normalized))


def leftover_pattern(prefix: str) -> re.Pattern:
    """Matches only this script's own file names, including .locked copies."""
    return re.compile(
        rf"^{re.escape(prefix)}_\d{{8}}_\d{{6}}_\d{{2}}\.[A-Za-z0-9_+-]+"
        rf"({re.escape(RENAME_SUFFIX)})?$"
    )


def remove_with_retry(path: Path) -> bool:
    for _ in range(RETRY_ATTEMPTS):
        try:
            os.remove(path)
            return True
        except FileNotFoundError:
            return True
        except PermissionError:
            # The monitor or antivirus may still hold the file open.
            time.sleep(RETRY_DELAY)
    return False


def reset_leftovers(folder: Path, prefix: str) -> int:
    pattern = leftover_pattern(prefix)
    removed = 0
    for entry in folder.iterdir():
        if entry.is_file() and pattern.match(entry.name):
            if remove_with_retry(entry):
                removed += 1
    return removed


def rename_with_retry(src: Path, dst: Path) -> bool:
    for _ in range(RETRY_ATTEMPTS):
        try:
            os.replace(src, dst)
            return True
        except FileNotFoundError:
            return False
        except PermissionError:
            # WinError 32: the monitor is reading the file for entropy.
            time.sleep(RETRY_DELAY)
    return False


def write_with_retry(path: Path, data: bytes) -> bool:
    for _ in range(RETRY_ATTEMPTS):
        try:
            with open(path, "wb") as handle:
                handle.write(data)
            return True
        except PermissionError:
            time.sleep(RETRY_DELAY)
    return False


def run_attack(folder: Path, files: int, interval: float, size: int,
               extensions: tuple, rename: bool, prefix: str,
               quiet: bool) -> dict:
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    created = []
    failed = 0
    started = time.perf_counter()

    for index in range(1, files + 1):
        if index > 1:
            time.sleep(interval)
        ext = extensions[(index - 1) % len(extensions)]
        name = f"{prefix}_{run_id}_{index:02d}{ext}"
        path = folder / name
        payload = os.urandom(size)

        if not write_with_retry(path, payload):
            failed += 1
            print(f"  WARNING: could not write {name} (kept busy too long)")
            continue
        created.append(path)

        target = path
        if rename:
            locked = path.with_name(f"{path.name}{RENAME_SUFFIX}")
            if rename_with_retry(path, locked):
                target = locked
                created[-1] = locked
            else:
                failed += 1
                print(f"  WARNING: could not rename {name} (kept busy too long)")
                continue

        if not quiet:
            elapsed = time.perf_counter() - started
            print(
                f"  [{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] "
                f"{index:02d}/{files:02d} {name} -> {target.name} "
                f"({elapsed:.3f} s)"
            )

    duration = time.perf_counter() - started
    return {
        "run_id": run_id,
        "created": created,
        "failed": failed,
        "duration": duration,
    }


def print_signal_advice(files: int, interval: float, size: int,
                        extensions: tuple, rename: bool, preset_name: str,
                        entropy: float) -> None:
    preset = PRESETS[preset_name]
    events_per_file = 3 if rename else 2
    distinct = len(extensions) + (1 if rename else 0)
    rate = events_per_file / interval if interval > 0 else float("inf")
    seconds_to_threshold = (
        preset["threshold"] / rate if rate else float("inf")
    )
    window_events = rate * preset["window"]

    print("Attack shape:")
    print(
        f"  {files} files, {interval:g} s apart, {size} B each, "
        f"{' -> '.join(extensions)}"
        + (f" -> *{RENAME_SUFFIX}" if rename else " (no rename)")
    )
    print(
        f"  events per file : {events_per_file} "
        f"(created, modified{', renamed' if rename else ''})"
    )
    print(f"  distinct types  : {distinct}")
    print(f"  payload entropy : {entropy:.3f} (sampled payload)")
    print(
        f"  preset '{preset_name}': window={preset['window']} s, "
        f"threshold={preset['threshold']}, "
        f"max_extensions={preset['max_ext']}, "
        f"entropy>={preset['entropy']}"
    )
    print(
        f"  expected        : up to {rate:.0f} events/s -> "
        f"threshold reached after ~{seconds_to_threshold:.2f} s "
        f"({window_events:.0f} events per {preset['window']} s window)"
    )

    warnings = []
    if preset_name == "tuned" and files < preset["threshold"] // events_per_file:
        warnings.append(
            f"{files} files give at most {files * events_per_file} events; "
            f"the tuned threshold is {preset['threshold']}"
        )
    if window_events < preset["threshold"]:
        warnings.append(
            "at this interval fewer than "
            f"{preset['threshold']} events fit in the {preset['window']} s "
            "window - lower --interval or raise --files"
        )
    if distinct > preset["max_ext"]:
        warnings.append(
            f"{distinct} distinct types exceed --max-extensions "
            f"{preset['max_ext']}; the funneling gate will block the alert"
        )
    if entropy < preset["entropy"]:
        warnings.append(
            f"payload entropy {entropy:.3f} is below the "
            f"{preset['entropy']} threshold - use random payloads "
            "(--size 4096 writes os.urandom bytes)"
        )
    if warnings:
        print("Warnings:")
        for warning in warnings:
            print(f"  ! {warning}")
    else:
        print("  -> shape matches the preset; an alert is expected.")


def open_db(db_path: Path):
    """Open the state store for reading, read-only if possible.

    A read-only opener cannot join a WAL database while no other process
    holds a connection (it would have to create the -shm file), so fall
    back to a normal connection. Neither path writes any rows.
    """
    uri = f"file:{db_path.as_posix()}?mode=ro"
    try:
        return sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error:
        pass
    return sqlite3.connect(str(db_path), timeout=2.0)


def max_alert_id(db_path: Path) -> int:
    conn = open_db(db_path)
    try:
        row = conn.execute("SELECT MAX(id) FROM alerts").fetchone()
        return row[0] or 0
    finally:
        conn.close()


def wait_for_alert(db_path: Path, after_id: int, wait_seconds: float):
    """Poll for an alert newer than after_id. Returns (row, last_error)."""
    conn = open_db(db_path)
    last_error = None
    try:
        conn.row_factory = sqlite3.Row
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            try:
                row = conn.execute(
                    "SELECT * FROM alerts WHERE id > ? ORDER BY id LIMIT 1",
                    (after_id,),
                ).fetchone()
                last_error = None
            except sqlite3.Error as exc:
                # Another process may be writing; retry until the deadline.
                row = None
                last_error = exc
            if row is not None:
                return row, None
            time.sleep(ALERT_POLL_INTERVAL)
        return None, last_error
    finally:
        conn.close()


def print_alert(alert) -> None:
    print("\nALERT CONFIRMED in the database:")
    print(f"  id                  : {alert['id']}")
    print(f"  detected_at         : {alert['detected_at']}")
    print(f"  folder              : {alert['folder']}")
    print(f"  event_count         : {alert['event_count']}")
    print(f"  window_seconds      : {alert['window_seconds']}")
    print(f"  distinct_extensions : {alert['distinct_extensions']}")
    print(f"  avg_entropy         : {alert['avg_entropy']}")
    print(f"  status              : {alert['status']}")


def print_no_alert(db_path: Path, wait_seconds: float) -> None:
    print(f"\nNO NEW ALERT in {db_path} within {wait_seconds:g} s.")
    print("  Check, in this order:")
    print("  1. Is file_monitor.py running on the same folder?")
    print("  2. Does the monitor use the thresholds this preset describes?")
    print("     Tuned: --window 2 --event-threshold 10 "
          "--entropy-threshold 7.5 --max-extensions 3")
    print("     Shipped defaults: window=10 s, event_threshold=15")
    print("  3. Recent benign writes into the folder can still sit in the")
    print("     window and drag avg_entropy below 7.5. Wait one window")
    print("     (or attack a fresh folder) and try again.")
    print("  4. A previous alert in the last 30 s sets the cooldown and")
    print("     suppresses a second alert.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Simulate ransomware-like activity (fast, high-entropy writes "
            "plus .locked renames) against a folder watched by "
            "file_monitor.py"
        ),
        epilog=(
            "Without a folder argument the script targets <repo>/test folder. "
            "Run seed_demo_data.py first if that folder does not exist."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "folder", nargs="?",
        help="Dedicated demo/test folder to fill with junk files",
    )
    parser.add_argument("--files", type=int, default=DEFAULT_FILES,
                        help="Number of files to write")
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                        help="Seconds between files")
    parser.add_argument("--size", type=int, default=DEFAULT_SIZE,
                        help="Bytes per file (random payload)")
    parser.add_argument(
        "--extensions", type=parse_extensions, default=".txt",
        help="Comma-separated source extensions, e.g. .txt or .txt,.docx",
    )
    parser.add_argument("--no-rename", action="store_true",
                        help="Rewrite in place without .locked renames")
    parser.add_argument("--prefix", default=DEFAULT_PREFIX,
                        help="File name prefix; leftovers are matched by it")
    parser.add_argument("--preset", choices=sorted(PRESETS),
                        default="tuned",
                        help="Detector thresholds used for the advice only")
    parser.add_argument("--cleanup", action="store_true",
                        help="Delete this run's files when the attack ends")
    parser.add_argument("--cleanup-only", action="store_true",
                        help=("Remove leftovers from earlier runs and exit "
                              "without attacking"))
    parser.add_argument("--no-reset", action="store_true",
                        help="Keep files from earlier runs of this script")
    parser.add_argument("--db", default=None,
                        help="Optional state-store DB to confirm the alert in")
    parser.add_argument("--wait", type=float, default=10.0,
                        help="Seconds to wait for the alert when --db is used")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Skip the confirmation prompt")
    parser.add_argument("--quiet", action="store_true",
                        help="Only print the summary, not every file")
    args = parser.parse_args()

    if args.files < 1:
        parser.error("--files must be at least 1")
    if args.interval < 0:
        parser.error("--interval must not be negative")
    if args.size < 1:
        parser.error("--size must be at least 1")
    if args.wait < 0:
        parser.error("--wait must not be negative")

    folder = Path(args.folder) if args.folder else BASE_DIR / "test folder"
    if not folder.is_dir():
        parser.error(
            f"folder not found: {folder} (run seed_demo_data.py, or pass "
            "an existing demo folder)"
        )

    db_path = Path(args.db) if args.db else None
    if db_path is not None and not db_path.exists():
        print(f"WARNING: database not found: {db_path}; skipping the "
              "post-attack alert check.")
        db_path = None

    print(f"Target folder : {folder.resolve()}")
    print(f"Detector preset: {args.preset} (advisory only)")

    if args.cleanup_only:
        removed = reset_leftovers(folder, args.prefix)
        print(f"Removed {removed} leftover file(s); no attack was run.")
        return 0

    if not args.yes:
        confirm = input(
            f"This writes {args.files} junk files (plus .locked copies) "
            f"into the folder above.\nContinue? [y/N] "
        )
        if confirm.strip().lower() != "y":
            print("Cancelled.")
            return 0

    if not args.no_reset:
        removed = reset_leftovers(folder, args.prefix)
        if removed:
            print(f"Removed {removed} leftover file(s) from earlier runs.")

    sample_entropy = calculate_entropy(os.urandom(min(args.size, DEFAULT_SIZE)))
    print_signal_advice(
        args.files, args.interval, args.size,
        tuple(args.extensions), not args.no_rename, args.preset,
        sample_entropy,
    )

    before_id = 0
    if db_path is not None:
        try:
            before_id = max_alert_id(db_path)
        except sqlite3.Error as exc:
            print(
                f"WARNING: could not read the alerts table in {db_path}: "
                f"{exc}\n         Skipping the post-attack alert check."
            )
            db_path = None

    print(f"\nStarting attack at {datetime.now().isoformat(timespec='seconds')}")
    result = run_attack(
        folder, args.files, args.interval, args.size,
        tuple(args.extensions), not args.no_rename, args.prefix,
        args.quiet,
    )
    print(
        f"\nAttack finished: {len(result['created'])} file(s) in "
        f"{result['duration']:.3f} s"
        + (f", {result['failed']} failed" if result["failed"] else "")
    )

    if db_path is not None:
        print(f"Waiting up to {args.wait:g} s for the monitor to log an alert...")
        alert, last_error = wait_for_alert(db_path, before_id, args.wait)
        if alert is None:
            print_no_alert(db_path, args.wait)
            if last_error is not None:
                print(f"  Last database error: {last_error}")
            exit_code = 2
        else:
            print_alert(alert)
            exit_code = 0
    else:
        exit_code = 0

    if args.cleanup:
        removed = reset_leftovers(folder, args.prefix)
        print(f"Cleanup: removed {removed} file(s) created by this run.")
    elif result["created"]:
        print(
            "Leftover files are in the folder; remove them with "
            f"`python simulate_attack.py \"{folder}\" --cleanup-only` "
            "or reset_demo.py before the next backup test."
        )

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
