"""
CyberGuard SME - Normal Activity Simulator
==========================================
Simulates ordinary store work in the watched demo folder: slow, irregular
edits (append a sale row, update an inventory count, add a daily report,
occasionally delete an old temp file).

Writes a ground-truth log (CSV: timestamp, action, file) so later
false-positive testing can compare it against the detector's alerts.

Usage:
    python normal_activity.py [--seed N] [--folder PATH] [--duration SEC]
                              [--min-delay SEC] [--max-delay SEC]
                              [--benign-heavy]

Safety:
    Only touches the demo folder. Refuses any path outside the project.

Options:
    --seed        Random seed for reproducibility
    --folder      Folder to operate in (default: configured demo folder)
    --duration    Stop automatically after N seconds (0 = run forever)
    --min-delay   Minimum seconds between actions (default: 3)
    --max-delay   Maximum seconds between actions (default: 12)
    --benign-heavy|--no-benign-heavy
                  Optional legitimate bursts (bulk copy 30+ files, zip a
                  folder, bulk rename) clearly marked in the log. Off by
                  default.

Exit:
    Ctrl+C or --duration expiry. Exit code 0.
"""

import argparse
import csv
import os
import random
import shutil
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app_paths import (  # noqa: E402
    existing_watched_folders,
    get_data_dir,
    get_watched_folder,
    get_watched_folders,
)
from config import BASE_DIR, WATCHED_FOLDER  # noqa: E402

WATCHED_FOLDER = get_watched_folder()
BASE_DIR = get_data_dir()

try:
    from canary import is_canary_artifact
except ImportError:  # keep the simulator runnable standalone without canaries
    def is_canary_artifact(path):
        return False

PROJECT_ROOT = BASE_DIR.resolve()

STORE_NAME = "Mercado General Store"

LOG_HEADER = ["timestamp", "action", "file", "details"]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe_folder(folder: str, allow_external: bool = False) -> Path:
    """Resolve a configured watched folder.

    Explicitly configured watched folders may live anywhere on disk (for
    example ``D:\\My Business (2026)\\Docs``), so they are trusted when
    ``allow_external`` is set.  Path strings are never shell-quoted or split;
    argparse receives them as single ``--watched`` arguments and Path keeps
    spaces/parentheses intact.
    """
    p = Path(folder).resolve()
    if allow_external:
        return p
    try:
        p.relative_to(PROJECT_ROOT)
    except ValueError:
        print(f"ERROR: Folder '{folder}' is outside project root '{PROJECT_ROOT}'. Refusing.")
        sys.exit(1)
    return p


def log_action(log_path: Path, action: str, file_path: Path, details: str = ""):
    ts = datetime.now().isoformat(timespec="seconds")
    rel = file_path.relative_to(Path(log_path).parent.parent) if file_path.is_absolute() else file_path
    need_header = not log_path.exists() or log_path.stat().st_size == 0
    with open(log_path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if need_header:
            w.writerow(LOG_HEADER)
        w.writerow([ts, action, str(rel), details])
    print(f"  [{ts}] {action}: {rel}" + (f" ({details})" if details else ""))


def pick_random_file(folder: Path, rng: random.Random) -> Path | None:
    files = [p for p in folder.rglob("*") if p.is_file()]
    return rng.choice(files) if files else None


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

def action_append_sale(rng: random.Random, folder: Path, log_path: Path):
    """Append a sale row to a random sales CSV."""
    sales_dir = folder / "sales"
    if not sales_dir.exists():
        return
    csvs = [p for p in sales_dir.glob("*.csv") if not is_canary_artifact(p)]
    if not csvs:
        return
    target = rng.choice(csvs)
    items = ["Fresh Baguette", "Whole Milk 1L", "Free Range Eggs 12",
             "Sourdough Loaf", "Organic Apples 1kg", "Fairtrade Coffee 250g"]
    item = rng.choice(items)
    qty = rng.randint(1, 3)
    price = round(rng.uniform(1.0, 12.0), 2)
    total = round(price * qty, 2)
    ts = datetime.now().isoformat(timespec="seconds")
    row = f"{ts},SALE-{rng.randint(10000,99999)},{item},{qty},{price:.2f},{total:.2f},Card,A. Rivera\n"
    with open(target, "a", encoding="utf-8") as f:
        f.write(row)
    log_action(log_path, "APPEND_SALE", target, f"{item} x{qty}")


def action_update_inventory(rng: random.Random, folder: Path, log_path: Path):
    """Update a quantity in a random inventory CSV."""
    inv_dir = folder / "inventory"
    if not inv_dir.exists():
        return
    csvs = [p for p in inv_dir.glob("*.csv") if not is_canary_artifact(p)]
    if not csvs:
        return
    target = rng.choice(csvs)
    lines = target.read_text(encoding="utf-8").splitlines()
    if len(lines) < 2:
        return
    # Pick a data row (skip header)
    row_idx = rng.randint(1, len(lines) - 1)
    parts = lines[row_idx].split(",")
    if len(parts) < 4:
        return
    old_qty = parts[3]
    new_qty = str(max(0, int(old_qty) + rng.randint(-3, 3)))
    parts[3] = new_qty
    lines[row_idx] = ",".join(parts)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log_action(log_path, "UPDATE_INVENTORY", target, f"qty {old_qty}->{new_qty}")


def action_add_daily_report(rng: random.Random, folder: Path, log_path: Path):
    """Add a new daily report file."""
    reports_dir = folder / "reports"
    if not reports_dir.exists():
        reports_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.now().strftime("%Y_%m_%d")
    target = reports_dir / f"daily_sim_{today}_{rng.randint(1000,9999)}.txt"
    content = (
        f"DAILY SALES REPORT - {today}\n"
        f"Store: {STORE_NAME if 'STORE_NAME' in dir() else 'Mercado General Store'}\n"
        f"Type: Simulated normal activity\n"
        f"Status: Normal operations\n"
        f"Generated: {datetime.now().isoformat()}\n"
    )
    target.write_text(content, encoding="utf-8")
    log_action(log_path, "ADD_REPORT", target)


def action_delete_temp(rng: random.Random, folder: Path, log_path: Path):
    """Delete an old temp file if one exists."""
    # Look for .tmp or temp files
    temps = [
        p for p in folder.rglob("*.tmp") if not is_canary_artifact(p)
    ] + [
        p for p in folder.rglob("*temp*")
        if p.is_file() and not is_canary_artifact(p)
    ]
    if not temps:
        return
    target = rng.choice(temps)
    target.unlink()
    log_action(log_path, "DELETE_TEMP", target)


# ---------------------------------------------------------------------------
# Benign-heavy bursts (false-positive test material)
# ---------------------------------------------------------------------------

def action_bulk_copy(rng: random.Random, folder: Path, log_path: Path):
    """Copy 30+ small files into a new subfolder - legitimate bulk operation."""
    src_files = [
        p for p in folder.rglob("*")
        if p.is_file() and p.suffix in (".csv", ".txt", ".json")
        and not is_canary_artifact(p)
    ]
    if len(src_files) < 10:
        log_action(log_path, "BULK_COPY_SKIPPED", folder, "not enough source files")
        return
    dst = folder / f"bulk_copy_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    dst.mkdir(exist_ok=True)
    chosen = rng.sample(src_files, min(30, len(src_files)))
    for f in chosen:
        shutil.copy2(f, dst / f.name)
    log_action(log_path, "BULK_COPY", dst, f"{len(chosen)} files copied")


def action_zip_folder(rng: random.Random, folder: Path, log_path: Path):
    """Zip a folder - legitimate operation that creates high-entropy output."""
    subdirs = [d for d in folder.iterdir() if d.is_dir() and not d.name.startswith("bulk_")]
    if not subdirs:
        log_action(log_path, "ZIP_SKIPPED", folder, "no subfolder to zip")
        return
    target = rng.choice(subdirs)
    zip_path = folder / f"archive_{target.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in target.rglob("*"):
            if f.is_file() and not is_canary_artifact(f):
                zf.write(f, f.relative_to(folder))
    log_action(log_path, "ZIP_FOLDER", zip_path, f"zipped {target.name}")


def action_bulk_rename(rng: random.Random, folder: Path, log_path: Path):
    """Bulk rename a set of report files - legitimate housekeeping."""
    reports_dir = folder / "reports"
    if not reports_dir.exists():
        return
    txts = [p for p in reports_dir.glob("*.txt") if not is_canary_artifact(p)]
    if len(txts) < 5:
        return
    chosen = rng.sample(txts, min(5, len(txts)))
    for f in chosen:
        new_name = f.stem + "_archived" + f.suffix
        f.rename(f.parent / new_name)
    log_action(log_path, "BULK_RENAME", reports_dir, f"{len(chosen)} files renamed")


BENIGN_ACTIONS = [action_bulk_copy, action_zip_folder, action_bulk_rename]

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Simulate ordinary store work in the watched demo folder."
    )
    parser.add_argument("--seed", type=int, default=7,
                        help="Random seed for reproducibility (default: 7)")
    parser.add_argument("--folder", default=None,
                        help=f"Folder to operate in (default: configured "
                             f"watched folders, currently {WATCHED_FOLDER})")
    parser.add_argument("--watched", action="append", default=None,
                        metavar="FOLDER",
                        help="Folder to operate in. Repeat to simulate activity "
                             "across multiple watched folders.")
    parser.add_argument("--duration", type=float, default=0,
                        help="Stop automatically after N seconds (0 = run forever)")
    parser.add_argument("--min-delay", type=float, default=3.0,
                        help="Minimum seconds between actions (default: 3)")
    parser.add_argument("--max-delay", type=float, default=12.0,
                        help="Maximum seconds between seconds between actions (default: 12)")
    parser.add_argument("--benign-heavy", action="store_true", default=False,
                        help="Include legitimate bursts (bulk copy, zip, rename) for false-positive testing")
    args = parser.parse_args(argv)

    rng = random.Random(args.seed)
    if args.watched:
        raw_folders = list(args.watched)
    elif args.folder:
        raw_folders = [args.folder]
    else:
        raw_folders = [str(p) for p in get_watched_folders()]
    folders = existing_watched_folders(
        _safe_folder(raw, allow_external=True) for raw in raw_folders)
    if not folders:
        print("WARNING: no configured watched folder exists; nothing to simulate.")
        return
    folder = folders[0]

    log_path = folder / "activity_ground_truth.csv"

    print(f"Normal activity simulator starting")
    print(f"  Folder(s): {', '.join(str(p) for p in folders)}")
    print(f"  Seed: {args.seed}")
    print(f"  Duration: {args.duration}s (0=forever)")
    print(f"  Delay: {args.min_delay}-{args.max_delay}s")
    print(f"  Benign-heavy: {args.benign_heavy}")
    print("Press Ctrl+C to stop.\n")

    actions = [action_append_sale, action_update_inventory,
               action_add_daily_report, action_delete_temp]
    if args.benign_heavy:
        actions = actions + BENIGN_ACTIONS

    t0 = time.time()
    count = 0
    try:
        while True:
            if args.duration > 0 and (time.time() - t0) >= args.duration:
                print(f"\nDuration reached ({args.duration}s). Stopping.")
                break

            action = rng.choice(actions)
            target_folder = folder if len(folders) == 1 else rng.choice(folders)
            action(rng, target_folder, log_path)
            count += 1

            delay = rng.uniform(args.min_delay, args.max_delay)
            time.sleep(delay)
    except KeyboardInterrupt:
        print("\nInterrupted by user.")

    print(f"\nDone. {count} action(s) logged to {log_path}")


if __name__ == "__main__":
    main()
