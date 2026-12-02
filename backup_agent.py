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
import json
import os
import re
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
from app_paths import (  # noqa: E402
    existing_watched_folders,
    get_backup_destination,
    get_database_path,
    get_watched_folder,
    get_watched_folders,
)
WATCHED_FOLDER = get_watched_folder()
BACKUP_DESTINATION = get_backup_destination()
DATABASE_PATH = get_database_path()
from canary import is_canary_artifact  # noqa: E402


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


def snapshot_namespace(source_root) -> str:
    """Deterministic per-root subdirectory name inside a snapshot folder.

    Format: ``<sanitized_name>_<short_sha1_of_resolved_root>``.  Using both a
    readable name and a hash of the fully resolved path means two watched
    roots with the same folder name (or identical relative file names) can
    never overwrite each other's snapshots.
    """
    resolved = Path(source_root).resolve()
    readable = re.sub(r"[^A-Za-z0-9._-]+", "_", resolved.name or "root")
    readable = readable.strip("._") or "root"
    digest = hashlib.sha1(str(resolved).encode("utf-8")).hexdigest()[:8]
    return f"{readable}_{digest}"


ROOTS_MANIFEST = "roots.json"


def read_roots_manifest(snapshot_dir) -> Dict[str, str]:
    """Return ``{namespace: source_root}`` for a multi-root snapshot.

    Returns an empty dict for legacy/flat snapshots (no roots.json).
    """
    path = Path(snapshot_dir) / ROOTS_MANIFEST
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    mapping: Dict[str, str] = {}
    for key, value in payload.items():
        if isinstance(value, str):
            mapping[str(key)] = value
        elif isinstance(value, dict) and isinstance(value.get("source_root"), str):
            mapping[str(key)] = value["source_root"]
    return mapping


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


HASHES_FILENAME = "hashes.csv"


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    """Streaming SHA-256 hex digest (lowercase) of a file on disk."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_hashes(snapshot_dir: Path) -> Optional[Dict[str, str]]:
    """Loads the SHA-256 hash manifest (hashes.csv) from a snapshot folder.

    Returns a dict of rel_path -> sha256 hex digest, or None when the
    manifest is missing / malformed (bad header or bad digest).
    """
    hashes_path = Path(snapshot_dir) / HASHES_FILENAME
    if not hashes_path.exists():
        return None
    hashes: Dict[str, str] = {}
    try:
        with open(hashes_path, "r", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, None)
            if header != ["rel_path", "sha256"]:
                return None
            for row in reader:
                if len(row) == 2:
                    rel_path, digest = row
                    if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                        hashes[rel_path] = digest
    except (OSError, ValueError, StopIteration):
        return None
    return hashes


def save_hashes(snapshot_dir: Path, hashes: Dict[str, str]) -> None:
    """Writes the SHA-256 hash manifest (hashes.csv) into a snapshot folder.

    Atomic write via a `hashes.tmp` sibling -> replace, sorted by rel_path.
    """
    hashes_path = Path(snapshot_dir) / HASHES_FILENAME
    tmp_path = Path(snapshot_dir) / "hashes.tmp"
    with open(tmp_path, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["rel_path", "sha256"])
        for rel_path in sorted(hashes.keys()):
            writer.writerow([rel_path, hashes[rel_path]])
    tmp_path.replace(hashes_path)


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
    """Returns all regular files under source_root (recursive), as relative paths.

    Canary decoy files and their renamed/encrypted variants are excluded:
    they are tripwires, not user data, so they must never enter a snapshot
    or its index.csv.
    """
    files = []
    for root, _, filenames in os.walk(source_root):
        for name in filenames:
            full = Path(root) / name
            if is_canary_artifact(full):
                continue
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


def _backup_locked(db_path) -> bool:
    """True when a canary trip has engaged the backup lock."""
    if not db_path:
        return False
    try:
        import state_store  # noqa: WPS433
        lock = state_store.get_backup_lock(db_path)
        if lock.get("backup_locked"):
            print(
                f"  [{_console_ts()}] BACKUP LOCKED "
                f"({lock.get('backup_lock_reason') or 'locked'}): "
                "skipping snapshot to protect clean recovery points"
            )
            return True
    except Exception as exc:
        print(f"  [!] Could not read backup lock: {exc}")
    return False


def _run_backup_into(
    source_root: Path,
    snapshot_dir: Path,
    prev_index: Optional[FileIndex],
    logger: BackupLogger,
    run_number: int,
    snapshot_name: str,
    db_path: str = None,
    write_hashes: bool = False,
    register_db: bool = True,
    log_run: bool = True,
) -> Tuple[FileIndex, int, int, float, List[str]]:
    """Copy one source root into a concrete snapshot directory.

    Shared by the single-root (:func:`run_backup_cycle`) and multi-root
    (:func:`run_multi_backup_cycle`) paths.  The caller chooses the snapshot
    directory, which lets multi-root runs place each root under its own
    deterministic namespace subdirectory.
    """
    start = time.time()
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    new_index = FileIndex(snapshot_dir)
    if prev_index:
        # Start from previous index to carry forward unchanged files' metadata
        new_index.entries = prev_index.entries.copy()

    source_files = scan_source(source_root)
    files_copied = 0
    total_bytes = 0
    failed_files: List[str] = []
    copied_hashes: Dict[str, str] = {}
    source_rel_set = {str(p) for p in source_files}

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
                copied_hashes[str(rel_path)] = sha256_file(dst)
            else:
                failed_files.append(str(rel_path))
                print(f"  [{_console_ts()}] WARNING: failed to copy {rel_path} (locked?)")
        else:
            # Unchanged: still record in index so restore knows it exists
            new_index.set_file_info(str(rel_path), size, mtime)

    # Handle deletions: files in prev_index but not in current scan
    if prev_index:
        for old_rel in list(prev_index.entries.keys()):
            if old_rel not in source_rel_set:
                new_index.remove(old_rel)

    new_index.save()
    duration = time.time() - start
    if log_run:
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
    if register_db and db_path:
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
                backup_root=str(snapshot_dir.parent),
                files_failed=len(failed_files),
            )
        except Exception as exc:
            # A database problem must never abort a backup.
            print(f"  [!] Failed to register snapshot in state store: {exc}")

    # Optional: write the SHA-256 hash manifest (hashes.csv) for this snapshot.
    # Strictly OFF by default. When enabled: load the previous snapshot's
    # manifest if available, hash newly copied files, carry forward unchanged
    # files' hashes, skip failed copies, and save the manifest atomically.
    if write_hashes:
        hashes: Dict[str, str] = {}
        if prev_index is not None:
            prev_hashes = load_hashes(prev_index.snapshot_dir)
            if prev_hashes is not None:
                hashes = dict(prev_hashes)
        failed_set = set(failed_files)
        for rel_str in sorted(new_index.entries):
            if rel_str in failed_set:
                # Never write hashes for files that failed to copy; drop any
                # carried-forward or fallback hash for them.
                hashes.pop(rel_str, None)
                continue
            if rel_str in copied_hashes:
                hashes[rel_str] = copied_hashes[rel_str]
            elif rel_str in hashes:
                # Unchanged file: hash was carried forward from the previous
                # snapshot's manifest.
                continue
            else:
                src_path = source_root / rel_str
                if src_path.is_file():
                    hashes[rel_str] = sha256_file(src_path)
        save_hashes(snapshot_dir, hashes)

    return new_index, files_copied, total_bytes, duration, failed_files


def run_backup_cycle(
    source_root: Path,
    dest_root: Path,
    prev_index: Optional[FileIndex],
    logger: BackupLogger,
    run_number: int,
    db_path: str = None,  # optional shared state store (additive)
    write_hashes: bool = False,  # optional SHA-256 manifest (off by default)
    namespace: str = None,  # optional per-root subdirectory inside snapshot
) -> Tuple[FileIndex, int, int, float]:
    """
    Performs one incremental backup cycle.
    Returns: (new_index, files_copied, total_bytes, duration_sec)

    ``namespace`` is optional and keeps the legacy flat layout by default;
    the multi-root launcher uses :func:`run_multi_backup_cycle` so every
    watched root is isolated under its own deterministic subdirectory.
    """
    start = time.time()
    # Canary protection: never create a snapshot while the backup lock is
    # engaged, so encrypted files cannot poison clean recovery points.
    if _backup_locked(db_path):
        return prev_index, 0, 0, 0.0
    snapshot_name = _snapshot_name(dest_root)
    snapshot_dir = dest_root / snapshot_name
    if namespace:
        snapshot_dir = snapshot_dir / namespace

    new_index, files_copied, total_bytes, duration, _ = _run_backup_into(
        source_root, snapshot_dir, prev_index, logger, run_number,
        snapshot_name, db_path=db_path, write_hashes=write_hashes,
        register_db=True, log_run=True,
    )
    return new_index, files_copied, total_bytes, time.time() - start


def run_multi_backup_cycle(
    source_roots: List[Path],
    dest_root: Path,
    prev_indexes: Optional[Dict[str, FileIndex]],
    logger: BackupLogger,
    run_number: int,
    db_path: str = None,
    write_hashes: bool = False,
) -> Tuple[Dict[str, FileIndex], int, int, float]:
    """Back up every watched root into one snapshot with per-root namespaces.

    Each root writes into ``<snapshot>/<sanitized_name>_<sha1>`` so identical
    relative file names in two roots can never collide.  A ``roots.json``
    manifest records the namespace -> source-root mapping so restore can send
    each file back to the matching root.
    """
    start = time.time()
    source_roots = [Path(root) for root in source_roots]
    if _backup_locked(db_path):
        return prev_indexes or {}, 0, 0, 0.0

    snapshot_name = _snapshot_name(dest_root)
    snapshot_dir = dest_root / snapshot_name
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    prev_indexes = prev_indexes or {}
    new_indexes: Dict[str, FileIndex] = {}
    manifest: Dict[str, Dict[str, str]] = {}
    total_copied = 0
    total_bytes = 0
    failed_all: List[str] = []

    for root in source_roots:
        namespace = snapshot_namespace(root)
        prev_key = str(root)
        prev_index = (prev_indexes.get(prev_key)
                      or prev_indexes.get(namespace))
        root_snapshot = snapshot_dir / namespace
        new_index, copied, byte_count, _duration, failed = _run_backup_into(
            root, root_snapshot, prev_index, logger, run_number,
            snapshot_name, db_path=db_path, write_hashes=write_hashes,
            register_db=False, log_run=False,
        )
        new_indexes[prev_key] = new_index
        manifest[namespace] = {
            "source_root": str(root),
            "index": f"{namespace}/index.csv",
        }
        total_copied += copied
        total_bytes += byte_count
        failed_all.extend(
            f"{namespace}/{rel}" for rel in failed
        )

    try:
        (snapshot_dir / ROOTS_MANIFEST).write_text(
            json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    except OSError as exc:
        print(f"  [!] Failed to write roots manifest: {exc}")

    if failed_all:
        try:
            (snapshot_dir / "failed_files.txt").write_text(
                "\n".join(failed_all) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"  [!] Failed to write failed-files marker: {exc}")
        print(
            f"WARNING: {len(failed_all)} file(s) failed to copy; "
            "this snapshot is incomplete"
        )

    duration = time.time() - start
    logger.log(snapshot_name, total_copied, total_bytes, duration)

    if db_path:
        try:
            import state_store  # noqa: WPS433
            suspect = 1 if state_store.count_active_alerts(db_path) > 0 else 0
            state_store.insert_snapshot(
                db_path,
                name=snapshot_name,
                files_copied=total_copied,
                total_bytes=total_bytes,
                duration_sec=duration,
                suspect=suspect,
                # "Original folder" in the restore dialog can only show one
                # path; restore still maps every namespace back to its own
                # source root via roots.json.
                source_folder=str(source_roots[0]),
                backup_root=str(dest_root),
                files_failed=len(failed_all),
            )
        except Exception as exc:
            print(f"  [!] Failed to register snapshot in state store: {exc}")

    return new_indexes, total_copied, total_bytes, duration


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - scheduled incremental backup agent"
    )
    parser.add_argument("source", nargs="*", default=None,
                        help=f"Source folder(s) to back up (default: configured "
                             f"watched folders, currently {WATCHED_FOLDER})")
    parser.add_argument("--watched", action="append", default=None,
                        metavar="FOLDER",
                        help="Source folder to back up. Repeat for multiple "
                             "folders (default: all configured watched folders).")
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
    parser.add_argument("--sha256", action="store_true", default=False,
                        help="Write a SHA-256 hash manifest (hashes.csv) into each snapshot")
    args = parser.parse_args(argv)

    sha256_enabled = (
        args.sha256
        or os.environ.get("CG_ENABLE_SHA256") in {"1", "true", "TRUE", "yes"}
    )

    if args.db:
        import state_store  # noqa: WPS433 (optional, only used with --db)
        state_store.init_db(args.db)
        state_store.heartbeat(args.db, "backup_agent", "idle")

    if args.watched:
        source_roots = [Path(p).resolve() for p in args.watched if str(p).strip()]
    elif args.source:
        source_roots = [Path(p).resolve() for p in args.source if str(p).strip()]
    else:
        source_roots = [Path(p).resolve() for p in get_watched_folders()]
    source_roots = list(dict.fromkeys(source_roots))
    if not source_roots:
        source_roots = [Path(p).resolve() for p in get_watched_folders()]

    # Back up every root that is actually available. A folder that is offline
    # at boot must not take the whole backup agent down: the remaining roots
    # keep producing clean recovery points, and the missing one is still
    # listed by /api/status so Settings can flag it.
    source_roots = existing_watched_folders(source_roots)
    if not source_roots:
        print("WARNING: no configured watched folder exists; no backup run.")
        return 0

    source_root = source_roots[0]
    multi_root = len(source_roots) > 1
    dest_root = Path(args.dest).resolve()

    dest_root.mkdir(parents=True, exist_ok=True)

    logger = BackupLogger(Path(args.log).resolve())

    # Load the most recent snapshot's index to continue incrementally.
    prev_index = None
    prev_indexes: Dict[str, FileIndex] = {}
    existing = sorted(dest_root.glob("backup_*"))
    if existing:
        last_snapshot = existing[-1]
        if multi_root:
            manifest = read_roots_manifest(last_snapshot)
            for root in source_roots:
                namespace = snapshot_namespace(root)
                if namespace not in manifest:
                    continue
                index = FileIndex(last_snapshot / namespace)
                if index.load():
                    prev_indexes[str(root)] = index
            if prev_indexes:
                print(f"Resuming from previous snapshot: {last_snapshot.name}")
            else:
                print("No valid previous index found; starting fresh.")
        else:
            prev_index = FileIndex(last_snapshot)
            if prev_index.load():
                print(f"Resuming from previous snapshot: {last_snapshot.name}")
            else:
                prev_index = None
                print("No valid previous index found; starting fresh.")

    print(f"Source(s):   {', '.join(str(root) for root in source_roots)}")
    print(f"Destination: {dest_root}")
    print(f"Interval:    {args.interval} minute(s)")
    print(f"Log:         {args.log}")
    if args.runs:
        print(f"Runs:        {args.runs} (then exit)")
    else:
        print("Runs:        continuous (Ctrl+C to stop)")
    print()

    def _backup_nonce() -> str:
        """Return the shared 'backup now' nonce, or '' when unavailable."""
        if not (args.db and state_store is not None):
            return ""
        try:
            return state_store.get_setting(
                args.db, "backup_now_nonce", "") or ""
        except Exception:
            return ""

    run_count = 0
    last_backup_nonce = _backup_nonce()
    try:
        while True:
            run_count += 1
            if args.db and state_store is not None:
                try:
                    if state_store.get_protection_state(args.db).get("paused"):
                        print(f"[{_console_ts()}] Protection paused - skipping backup run.")
                        time.sleep(2.0)
                        continue
                except Exception:
                    pass
                state_store.heartbeat(args.db, "backup_agent", "running")
            print(f"[{_console_ts()}] Starting backup run #{run_count}...")
            if multi_root:
                prev_indexes, copied, bytes_copied, duration = (
                    run_multi_backup_cycle(
                        source_roots, dest_root, prev_indexes, logger,
                        run_count, db_path=args.db,
                        write_hashes=sha256_enabled,
                    ))
            else:
                prev_index, copied, bytes_copied, duration = run_backup_cycle(
                    source_root, dest_root, prev_index, logger, run_count,
                    db_path=args.db,
                    write_hashes=sha256_enabled,
                )
            if copied:
                mb = bytes_copied / (1024 * 1024)
                print(f"  Copied {copied} file(s), {mb:.2f} MB in {duration:.1f}s")
            else:
                print(f"  No changes detected ({duration:.1f}s)")

            if args.runs and run_count >= args.runs:
                print(f"\nCompleted {args.runs} run(s). Exiting.")
                break

            # Sleep until next interval, checking DB for live interval updates
            current_interval = (
                state_store.get_backup_interval_minutes(args.db, args.interval)
                if (args.db and state_store is not None)
                else args.interval
            )
            print(f"  Next run in {current_interval} minute(s)...")
            waited_sec = 0.0
            while True:
                if args.db and state_store is not None:
                    current_interval = state_store.get_backup_interval_minutes(args.db, args.interval)
                target_sec = current_interval * 60
                if waited_sec >= target_sec:
                    break
                # "Backup now": the API writes a fresh nonce; run immediately
                # instead of waiting out the rest of the interval.
                new_nonce = _backup_nonce()
                if new_nonce and new_nonce != last_backup_nonce:
                    last_backup_nonce = new_nonce
                    print("  Backup requested via API - running now.")
                    break
                step = min(1.0, target_sec - waited_sec)
                time.sleep(step)
                waited_sec += step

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