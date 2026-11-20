"""
CyberGuard SME - Backup Agent (Prototype)
------------------------------------------
Watches a source folder and creates versioned, incremental snapshots on a
configurable schedule. Each backup run produces its own timestamped folder
so multiple historical versions coexist - this is the "Versioned backup
storage" box in the architecture diagram.

DESIGN CHOICE - Timestamped snapshot folders (not overwrite):
  - Overwrite (single latest copy) loses history; if ransomware encrypts
    files and we back up AFTER encryption, the only copy is encrypted.
  - Timestamped folders let us "go back in time" to a clean version.
  - Alternative considered: git-style content-addressable store (dedup by
    hash). Rejected for prototype - adds complexity; timestamp folders are
    simpler to explain to a thesis panel and debug from Explorer/terminal.

DESIGN CHOICE - Incremental via mtime+size (not full hash):
  - Full SHA-256 of every file each run is slow on large datasets.
  - mtime+size is fast, built-in, and catches the vast majority of changes.
  - Trade-off: if a file is modified but keeps same size+mtime (rare, requires
    deliberate timestamp manipulation), we miss it. Acceptable for prototype.
  - For production: add periodic full-hash verification pass.

DESIGN CHOICE - CSV log mirrors activity_log.csv style:
  - Same timestamp format (ISO with milliseconds) so logs can be merged/
    analyzed together in the paper's results section.
  - Columns: timestamp, snapshot_name, files_copied, total_bytes, duration_sec

How to use:
    python backup_agent.py "C:\\Data\\Important" --dest "D:\\Backups" --interval 60
    python backup_agent.py "C:\\Data" --dest "E:\\Backups" --interval 5 --runs 3  # test mode
"""

import argparse
import csv
import hashlib
import os
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Optional shared state store. Imported lazily in main() only when --db is
# given, so importing this module (e.g. from the test harnesses) pulls in no
# new dependencies and behaves exactly as before.
state_store = None

# Import shared config for default paths.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import WATCHED_FOLDER, BACKUP_DESTINATION, DATABASE_PATH  # noqa: E402


def _console_ts() -> str:
    """HH:MM:SS prefix for console lines - backup times readable in screenshots."""
    return datetime.now().strftime("%H:%M:%S")


def _iso_ts() -> str:
    """ISO timestamp with milliseconds for CSV logs - matches activity_log.csv."""
    return datetime.now().isoformat(timespec="milliseconds")


def _snapshot_name(dest_root: Path) -> str:
    """Generates a sortable, human-readable snapshot folder name.
    Format: backup_YYYYMMDD_HHMMSS[_NN] where _NN is a zero-padded counter
    appended only if a collision occurs (e.g., backup_20260107_143000_01).
    Sortable lexicographically = chronologically. Guarantees uniqueness by
    checking existing folders in dest_root."""
    base = datetime.now().strftime("backup_%Y%m%d_%H%M%S")
    candidate = base
    counter = 1
    while (dest_root / candidate).exists():
        candidate = f"{base}_{counter:02d}"
        counter += 1
    return candidate


class FileIndex:
    """
    Lightweight index of source files: path -> (size, mtime).
    Used to detect changes between backup runs without re-hashing everything.

    Stored as a simple CSV inside each snapshot folder (index.csv) so:
    - We can resume after a crash (read last snapshot's index)
    - Restore.py can verify integrity without re-scanning source
    - Human-readable for debugging / paper screenshots
    """

    def __init__(self, snapshot_dir: Path):
        self.snapshot_dir = snapshot_dir
        self.index_path = snapshot_dir / "index.csv"
        self.entries: Dict[str, Tuple[int, float]] = {}  # rel_path -> (size, mtime)

    def load(self) -> bool:
        """Loads index from CSV. Returns True if loaded, False if missing/empty."""
        if not self.index_path.exists():
            return False
        try:
            with open(self.index_path, "r", newline="") as f:
                reader = csv.reader(f)
                header = next(reader, None)
                if header != ["rel_path", "size", "mtime"]:
                    return False
                for row in reader:
                    if len(row) == 3:
                        rel_path, size_str, mtime_str = row
                        self.entries[rel_path] = (int(size_str), float(mtime_str))
            return True
        except (OSError, ValueError, StopIteration):
            return False

    def save(self):
        """Writes index to CSV. Atomic write via temp file to avoid corruption."""
        tmp = self.index_path.with_suffix(".tmp")
        with open(tmp, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["rel_path", "size", "mtime"])
            for rel_path in sorted(self.entries.keys()):
                size, mtime = self.entries[rel_path]
                writer.writerow([rel_path, size, mtime])
        tmp.replace(self.index_path)

    def get_file_info(self, rel_path: str) -> Optional[Tuple[int, float]]:
        return self.entries.get(rel_path)

    def set_file_info(self, rel_path: str, size: int, mtime: float):
        self.entries[rel_path] = (size, mtime)

    def remove(self, rel_path: str):
        self.entries.pop(rel_path, None)


class BackupLogger:
    """
    Logs each backup run to a CSV for later analysis (Objective 4 metrics:
    backup duration, data volume, frequency). Mirrors ActivityLogger style.
    """

    def __init__(self, log_path: Path):
        self.log_path = log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        is_new = not log_path.exists()
        self.file = open(log_path, "a", newline="")
        self.writer = csv.writer(self.file)
        if is_new:
            self.writer.writerow(
                ["timestamp", "snapshot_name", "files_copied", "total_bytes", "duration_sec"]
            )

    def log(self, snapshot_name: str, files_copied: int, total_bytes: int, duration_sec: float):
        self.writer.writerow([_iso_ts(), snapshot_name, files_copied, total_bytes, round(duration_sec, 3)])
        self.file.flush()

    def close(self):
        self.file.close()


def scan_source(source_root: Path) -> List[Path]:
    """Returns all regular files under source_root (recursive), as relative paths."""
    files = []
    for root, _, filenames in os.walk(source_root):
        for name in filenames:
            full = Path(root) / name
            try:
                rel = full.relative_to(source_root)
                files.append(rel)
            except ValueError:
                pass  # shouldn't happen
    return files


def copy_file_with_retry(src: Path, dst: Path, max_attempts: int = 3, delay: float = 0.1) -> bool:
    """
    Copies a file with brief retries on Windows sharing violations.
    The source file may be locked by another process (editor, AV, etc.)
    exactly when we try to read it - same issue file_monitor.py handles.

    Also verifies post-copy size matches pre-copy source size to catch
    silent truncation/expansion mid-copy (no exception raised by shutil.copy2).
    If source size changed during copy, treats as concurrent modification
    and fails (don't retry - the original data is gone).
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(max_attempts):
        try:
            # Capture source size BEFORE copy to detect mid-copy modification
            src_size_before = src.stat().st_size
            shutil.copy2(src, dst)  # copy2 preserves mtime
            # Verify destination size matches what we read
            dst_size = dst.stat().st_size
            if dst_size != src_size_before:
                # Size mismatch - check if source also changed (concurrent modification)
                try:
                    src_size_after = src.stat().st_size
                except OSError:
                    src_size_after = -1
                
                if src_size_after != src_size_before:
                    # Source size changed during copy = concurrent modification
                    # Original data is gone, retrying won't help
                    return False
                else:
                    # Source size stable but dest differs = copy error, retry
                    if attempt < max_attempts - 1:
                        time.sleep(delay)
                        continue
                    else:
                        return False
            return True
        except (OSError, PermissionError):
            if attempt < max_attempts - 1:
                time.sleep(delay)
            else:
                return False
    return False


def run_backup_cycle(
    source_root: Path,
    dest_root: Path,
    prev_index: Optional[FileIndex],
    logger: BackupLogger,
    run_number: int,
    db_path: str = None,  # optional shared state store (additive)
) -> Tuple[FileIndex, int, int, float]:
    """
    Performs one incremental backup cycle.
    Returns: (new_index, files_copied, total_bytes, duration_sec)
    """
    start = time.time()
    snapshot_name = _snapshot_name(dest_root)
    snapshot_dir = dest_root / snapshot_name
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    new_index = FileIndex(snapshot_dir)
    if prev_index:
        # Start from previous index to carry forward unchanged files' metadata
        new_index.entries = prev_index.entries.copy()

    source_files = scan_source(source_root)
    files_copied = 0
    total_bytes = 0
    failed_files: List[str] = []

    for rel_path in source_files:
        src = source_root / rel_path
        dst = snapshot_dir / rel_path

        try:
            stat = src.stat()
            size = stat.st_size
            mtime = stat.st_mtime
        except OSError:
            continue  # file vanished between scan and stat

        prev_info = prev_index.get_file_info(str(rel_path)) if prev_index else None
        changed = prev_info is None or prev_info != (size, mtime)

        if changed:
            if copy_file_with_retry(src, dst):
                new_index.set_file_info(str(rel_path), size, mtime)
                files_copied += 1
                total_bytes += size
            else:
                failed_files.append(str(rel_path))
                print(f"  [{_console_ts()}] WARNING: failed to copy {rel_path} (locked?)")
        else:
            # Unchanged: still record in index so restore knows it exists
            new_index.set_file_info(str(rel_path), size, mtime)

    # Handle deletions: files in prev_index but not in current scan
    if prev_index:
        for old_rel in list(prev_index.entries.keys()):
            if old_rel not in [str(p) for p in source_files]:
                new_index.remove(old_rel)

    new_index.save()
    duration = time.time() - start
    logger.log(snapshot_name, files_copied, total_bytes, duration)

    # Make failed copies explicit: list them inside the snapshot folder and
    # print one summary line. The snapshot is incomplete when this happens.
    if failed_files:
        (snapshot_dir / "failed_files.txt").write_text(
            "\n".join(failed_files) + "\n", encoding="utf-8"
        )
        print(
            f"WARNING: {len(failed_files)} file(s) failed to copy; "
            "this snapshot is incomplete"
        )

    # Optional: register this snapshot in the shared state store so the
    # dashboard and command worker can see it.  Never skip the backup
    # itself because of an alert - instead we flag the snapshot suspect=1.
    if db_path:
        try:
            import state_store  # noqa: WPS433 (optional, only used with --db)
            suspect = 1 if state_store.count_active_alerts(db_path) > 0 else 0
            state_store.insert_snapshot(
                db_path,
                name=snapshot_name,
                files_copied=files_copied,
                total_bytes=total_bytes,
                duration_sec=duration,
                suspect=suspect,
                source_folder=str(source_root),
                backup_root=str(dest_root),
                files_failed=len(failed_files),
            )
        except Exception as exc:
            # A database problem must never abort a backup.
            print(f"  [!] Failed to register snapshot in state store: {exc}")

    return new_index, files_copied, total_bytes, duration


def main():
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - scheduled incremental backup agent"
    )
    parser.add_argument("source", nargs="?", default=str(WATCHED_FOLDER),
                        help=f"Source folder to back up (default: {WATCHED_FOLDER})")
    parser.add_argument("--dest", default=str(BACKUP_DESTINATION),
                        help=f"Destination root for snapshots (default: {BACKUP_DESTINATION})")
    parser.add_argument("--interval", type=int, default=60,
                        help="Minutes between backups (default 60; use small value for testing)")
    parser.add_argument("--runs", type=int, default=0,
                        help="Number of backup runs to perform (0 = run forever)")
    parser.add_argument("--log", default=str(BACKUP_DESTINATION.parent / "backup_log.csv"),
                        help=f"CSV file to write backup run logs to (default: {BACKUP_DESTINATION.parent / 'backup_log.csv'})")
    parser.add_argument("--db", default=str(DATABASE_PATH),
                        help=f"SQLite state store path (default: {DATABASE_PATH})")
    args = parser.parse_args()

    if args.db:
        import state_store  # noqa: WPS433 (optional, only used with --db)
        state_store.init_db(args.db)
        state_store.heartbeat(args.db, "backup_agent", "idle")

    source_root = Path(args.source).resolve()
    dest_root = Path(args.dest).resolve()

    if not source_root.is_dir():
        raise SystemExit(f"Source folder not found: {source_root}")

    dest_root.mkdir(parents=True, exist_ok=True)

    logger = BackupLogger(Path(args.log).resolve())

    # Load the most recent snapshot's index to continue incrementally
    prev_index = None
    existing = sorted(dest_root.glob("backup_*"))
    if existing:
        last_snapshot = existing[-1]
        prev_index = FileIndex(last_snapshot)
        if prev_index.load():
            print(f"Resuming from previous snapshot: {last_snapshot.name}")
        else:
            prev_index = None
            print("No valid previous index found; starting fresh.")

    print(f"Source:      {source_root}")
    print(f"Destination: {dest_root}")
    print(f"Interval:    {args.interval} minute(s)")
    print(f"Log:         {args.log}")
    if args.runs:
        print(f"Runs:        {args.runs} (then exit)")
    else:
        print("Runs:        continuous (Ctrl+C to stop)")
    print()

    run_count = 0
    try:
        while True:
            run_count += 1
            if args.db and state_store is not None:
                state_store.heartbeat(args.db, "backup_agent", "running")
            print(f"[{_console_ts()}] Starting backup run #{run_count}...")
            prev_index, copied, bytes_copied, duration = run_backup_cycle(
                source_root, dest_root, prev_index, logger, run_count,
                db_path=args.db,
            )
            if copied:
                mb = bytes_copied / (1024 * 1024)
                print(f"  Copied {copied} file(s), {mb:.2f} MB in {duration:.1f}s")
            else:
                print(f"  No changes detected ({duration:.1f}s)")

            if args.runs and run_count >= args.runs:
                print(f"\nCompleted {args.runs} run(s). Exiting.")
                break

            # Sleep until next interval
            sleep_sec = args.interval * 60
            print(f"  Next run in {args.interval} minute(s)...")
            time.sleep(sleep_sec)

    except KeyboardInterrupt:
        print("\nStopping backup agent...")
    finally:
        if args.db and state_store is not None:
            try:
                state_store.heartbeat(args.db, "backup_agent", "stopped")
            except Exception:
                pass
        logger.close()


if __name__ == "__main__":
    main()