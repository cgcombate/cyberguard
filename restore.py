"""
CyberGuard SME - Restore Tool (Prototype)
------------------------------------------
Lists available backup snapshots and restores a chosen one to the original
location (or a specified target). Implements the "Restore to computer" box
in the architecture diagram.

DESIGN CHOICE - Confirmation prompt (not --force by default):
  - Mirrors the Figma dashboard mockup's "Restore this backup?" dialog.
  - Prevents accidental overwrites during demos / thesis defense.
  - --yes flag skips prompt for scripted tests (like simulate_backup_test.py).

DESIGN CHOICE - Restore to target folder (not forced to original):
  - Default target = source folder (original location) for real recovery.
  - --target option lets tests restore elsewhere to avoid destroying the
    "corrupted" source that we want to show as "before/after" evidence.
  - This is a safety feature: you can verify restore works without losing
    the damaged files you're demonstrating recovery FROM.

DESIGN CHOICE - Verify against snapshot index.csv:
  - Each snapshot has an index.csv (written by backup_agent.py) listing
    every file's expected size and mtime.
  - Restore verifies each copied file matches the index - catches partial
    copies or disk errors during restore.
  - If index.csv is missing (manual copy / older snapshot), falls back to
    copying everything and warns the user.

How to use:
    python restore.py "D:\\Backups"                    # list snapshots
    python restore.py "D:\\Backups" --snapshot backup_20260107_143000
    python restore.py "D:\\Backups" --snapshot backup_20260107_143000 --target "C:\\Restored"
    python restore.py "D:\\Backups" --snapshot backup_20260107_143000 --yes  # no prompt
"""

import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Import shared config for default paths.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import BACKUP_DESTINATION, RESTORE_TARGET  # noqa: E402

try:
    from canary import is_canary_artifact
except ImportError:  # keep restore.py runnable standalone without canaries
    def is_canary_artifact(path):
        return False


def _console_ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _is_safe_rel_path(rel_path: str) -> bool:
    """Return True when rel_path is a safe relative snapshot path.

    Rejects empty paths, absolute paths, Windows drive-letter paths
    (e.g. 'C:\\...'), UNC paths, and any '..' traversal segments.
    """
    if not rel_path:
        return False
    normalized = rel_path.replace("\\", "/")
    if normalized.startswith("/"):
        # Absolute path (POSIX leading '/' or Windows UNC '//server/share').
        return False
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        # Only separators / '.' segments -> effectively an empty path.
        return False
    for part in parts:
        if len(part) >= 2 and part[0].isalpha() and part[1] == ":":
            # Windows drive-letter path (e.g. 'C:' or 'C:/x').
            return False
        if part == "..":
            # Path traversal segment.
            return False
    return True


def _has_symlink(path: Path) -> bool:
    """Return True if `path` itself or any of its ancestors is a symlink."""
    current = Path(path)
    if current.is_symlink():
        return True
    for parent in current.parents:
        if parent.is_symlink():
            return True
    return False


def _resolve_within(path: Path, root: Path) -> bool:
    """Return True if path resolves to root or a descendant of root."""
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def list_snapshots(dest_root: Path) -> List[Path]:
    """Returns snapshot folders sorted oldest->newest (lexicographic = chronological)."""
    return sorted(dest_root.glob("backup_*"))


def read_roots_manifest(snapshot_dir: Path) -> Dict[str, str]:
    """Return ``{namespace: source_root}`` for a multi-root snapshot.

    Legacy flat snapshots have no ``roots.json`` and return an empty dict.
    """
    path = Path(snapshot_dir) / "roots.json"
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


def resolve_source_root(snapshot_dir: Path, namespace: str) -> Optional[Path]:
    """Map a snapshot namespace back to the watched root it came from."""
    source = read_roots_manifest(snapshot_dir).get(namespace)
    return Path(source) if source else None


def load_index(snapshot_dir: Path) -> Optional[Dict[str, Tuple[int, float]]]:
    """Loads index.csv from a snapshot. Returns dict rel_path -> (size, mtime) or None."""
    index_path = snapshot_dir / "index.csv"
    if not index_path.exists():
        return None
    entries = {}
    try:
        with open(index_path, "r", newline="") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if header != ["rel_path", "size", "mtime"]:
                return None
            for row in reader:
                if len(row) == 3:
                    rel_path, size_str, mtime_str = row
                    entries[rel_path] = (int(size_str), float(mtime_str))
        return entries
    except (OSError, ValueError, StopIteration):
        return None


def read_failed_files(snapshot_dir: Path) -> List[str]:
    """Return the relative paths listed in the target snapshot's failed_files.txt.

    backup_agent.py writes this file only when a copy failed, so an empty list
    means the snapshot is complete or predates the marker. Only the target
    snapshot is consulted: a later backup retries failed files, so its list
    would not describe this snapshot.
    """
    marker = Path(snapshot_dir) / "failed_files.txt"
    if not marker.exists():
        return []
    try:
        with open(marker, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except OSError:
        return []


def failed_files_warning(failed_files: List[str]) -> str:
    """One-line warning for an incomplete snapshot ('' when nothing failed)."""
    if not failed_files:
        return ""
    first_ten = ", ".join(failed_files[:10])
    more = (f" (+{len(failed_files) - 10} more)"
            if len(failed_files) > 10 else "")
    return (f"WARNING: this snapshot is incomplete; {len(failed_files)} "
            f"file(s) may have been restored from an older backup or may be "
            f"missing: {first_ten}{more}")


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
    manifest is missing or malformed (bad header or bad digest).
    """
    hashes_path = Path(snapshot_dir) / "hashes.csv"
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


def copy_with_retry(src: Path, dst: Path, max_attempts: int = 3, delay: float = 0.1) -> bool:
    """Copies file with retries for Windows sharing violations (same as backup_agent)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(max_attempts):
        try:
            shutil.copy2(src, dst)
            return True
        except (OSError, PermissionError):
            if attempt < max_attempts - 1:
                time.sleep(delay)
            else:
                return False
    return False


def find_file_in_snapshots(
    snapshots: List[Path],
    target_snapshot_name: str,
    rel_path: str,
) -> Optional[Path]:
    """
    Searches backwards from target_snapshot to oldest for a file.
    Returns the Path to the file in the snapshot where it exists, or None.
    """
    try:
        target_idx = next(i for i, s in enumerate(snapshots) if s.name == target_snapshot_name)
    except StopIteration:
        return None

    # Search backwards: target snapshot, then previous, etc.
    for i in range(target_idx, -1, -1):
        candidate = snapshots[i] / rel_path
        if candidate.exists():
            # Security: the candidate must resolve strictly inside its own
            # snapshot directory (rejects traversal/symlink escapes).
            if not _resolve_within(candidate, snapshots[i]):
                return None
            if _has_symlink(candidate):
                return None
            return candidate
    return None


def restore_snapshot(
    snapshot_dir: Path,
    target_root: Path,
    index: Optional[Dict[str, Tuple[int, float]]],
    dry_run: bool = False,
    all_snapshots: Optional[List[Path]] = None,
    target_snapshot_name: Optional[str] = None,
    verify_hashes: bool = False,
) -> Tuple[int, int, int]:
    """
    Restores all files from snapshot_dir to target_root.
    For incremental backups, searches backwards through all_snapshots to find each file.
    Returns: (files_restored, files_failed, bytes_restored)
    If index provided, verifies each file after copy.
    If verify_hashes is True, verifies each restored file against the
    snapshot's SHA-256 manifest (hashes.csv) after the copy + size check.
    """
    restored = 0
    failed = 0
    total_bytes = 0

    # Multi-root snapshots keep each watched root under a deterministic
    # namespace subdirectory.  Restore each namespace separately so identical
    # relative file names in two roots never overwrite each other, and use the
    # roots.json mapping to label the matching source root.
    manifest = read_roots_manifest(snapshot_dir)
    if manifest:
        resolved_target = Path(target_root).resolve()

        def _resolved(path: Path) -> Path:
            try:
                return Path(path).resolve()
            except OSError:
                return Path(path)

        # When the requested target is one of the snapshot's original roots,
        # every namespace is restored straight back to *its own* source root.
        # That is what "Original folder" means for a multi-root snapshot: the
        # UI can only show one path, but each file must go back to the root it
        # came from.  Any other target gets one labelled subfolder per root so
        # identical relative names never overwrite each other.
        restore_to_sources = any(
            _resolved(source) == resolved_target
            for source in manifest.values()
        )
        labels_used = set()
        for namespace in sorted(manifest):
            sub_snapshot = snapshot_dir / namespace
            if not sub_snapshot.is_dir():
                continue
            source_root = resolve_source_root(snapshot_dir, namespace)
            label = (source_root.name if source_root else namespace) or namespace
            # Collision-safe per-namespace labels: identical source folder
            # names in different roots must never overwrite each other.
            base_label = label
            candidate_label = label
            suffix = 2
            while candidate_label in labels_used:
                candidate_label = f"{base_label}_{suffix}"
                suffix += 1
            labels_used.add(candidate_label)
            if restore_to_sources and source_root is not None:
                sub_target = source_root
            else:
                sub_target = target_root / candidate_label
            sub_index = load_index(sub_snapshot)
            r, f, b = restore_snapshot(
                sub_snapshot, sub_target, sub_index, dry_run=dry_run,
                all_snapshots=None, target_snapshot_name=None,
                verify_hashes=verify_hashes,
            )
            restored += r
            failed += f
            total_bytes += b
        return restored, failed, total_bytes

    # Determine file list: from index if available, else walk snapshot dir.
    # Canary decoys are never user data: skip them defensively even if an
    # older snapshot (created before backup exclusion) contains one.
    if index:
        file_list = sorted(
            rel for rel in index.keys()
            if not is_canary_artifact(rel)
        )
    else:
        file_list = []
        for root, _, files in os.walk(snapshot_dir):
            for name in files:
                if name in {
                    "index.csv", "hashes.csv", "hashes.tmp",
                    "failed_files.txt", "snapshot_meta.json", "roots.json",
                }:
                    continue
                if is_canary_artifact(name):
                    continue
                full = Path(root) / name
                rel = full.relative_to(snapshot_dir)
                file_list.append(str(rel))
        file_list.sort()

    expected_hashes: Optional[Dict[str, str]] = None
    if verify_hashes:
        expected_hashes = load_hashes(snapshot_dir)
        if expected_hashes is None:
            print(f"  [{_console_ts()}] HASH MANIFEST MISSING: {snapshot_dir / 'hashes.csv'}")
            return (0, max(len(file_list), 1), 0)

    for rel_path in file_list:
        # Security: only safe relative paths may be restored.
        if not _is_safe_rel_path(rel_path):
            print(f"  [{_console_ts()}] REJECTED unsafe path: {rel_path}")
            failed += 1
            continue

        # Find the file in the snapshot chain (for incremental backups)
        incremental = bool(all_snapshots and target_snapshot_name)
        src = (find_file_in_snapshots(all_snapshots, target_snapshot_name, rel_path)
               if incremental else snapshot_dir / rel_path)
        source_root = None if incremental else snapshot_dir

        dst = target_root / rel_path

        if src is None or not src.exists():
            print(f"  [{_console_ts()}] MISSING in snapshot chain: {rel_path}")
            failed += 1
            continue

        # Security: reject symlinked source files/ancestors.
        if _has_symlink(src):
            print(f"  [{_console_ts()}] REJECTED symlinked source: {rel_path} (from {src})")
            failed += 1
            continue

        # Security: source must stay inside its snapshot (validated per
        # candidate for incremental chains); destination strictly inside
        # the target root.
        if source_root is not None and not _resolve_within(src, source_root):
            print(f"  [{_console_ts()}] REJECTED source outside snapshot: {rel_path}")
            failed += 1
            continue
        if not _resolve_within(dst, target_root):
            print(f"  [{_console_ts()}] REJECTED destination outside target root: {rel_path}")
            failed += 1
            continue

        if dry_run:
            print(f"  [DRY RUN] Would restore: {rel_path} (from {src.parent.name})")
            restored += 1
            try:
                total_bytes += src.stat().st_size
            except OSError:
                pass
            continue

        if copy_with_retry(src, dst):
            # Verify against index if we have it
            if index and rel_path in index:
                expected_size, expected_mtime = index[rel_path]
                try:
                    actual = dst.stat()
                    if actual.st_size != expected_size:
                        print(f"  [{_console_ts()}] SIZE MISMATCH: {rel_path} "
                              f"(expected {expected_size}, got {actual.st_size})")
                        failed += 1
                        continue
                    # mtime check is best-effort (filesystem precision varies)
                except OSError:
                    pass
            # Optional SHA-256 verification against the snapshot manifest
            if verify_hashes and expected_hashes is not None:
                if rel_path not in expected_hashes:
                    print(f"  [{_console_ts()}] HASH MISSING: {rel_path}")
                    failed += 1
                    continue
                if sha256_file(dst) != expected_hashes[rel_path]:
                    print(f"  [{_console_ts()}] HASH MISMATCH: {rel_path}")
                    failed += 1
                    continue
            restored += 1
            total_bytes += src.stat().st_size
        else:
            print(f"  [{_console_ts()}] FAILED to copy: {rel_path}")
            failed += 1

    return restored, failed, total_bytes


def main():
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - restore files from a versioned backup snapshot"
    )
    parser.add_argument("backup_root", nargs="?", default=str(BACKUP_DESTINATION),
                        help=f"Root folder containing backup_* snapshots (default: {BACKUP_DESTINATION})")
    parser.add_argument("--snapshot", help="Snapshot folder name to restore (e.g., backup_20260107_143000)")
    parser.add_argument("--target", default=str(RESTORE_TARGET),
                        help=f"Target folder to restore to (default: {RESTORE_TARGET})")
    parser.add_argument("--list", action="store_true", help="List available snapshots and exit")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be restored without copying")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Skip confirmation prompt (for scripted runs)")
    parser.add_argument("--verify-sha256", action="store_true", default=False,
                        help="Verify restored files against the snapshot's SHA-256 manifest (hashes.csv)")
    args = parser.parse_args()

    verify_enabled = (
        args.verify_sha256
        or os.environ.get("CG_VERIFY_SHA256") in {"1", "true", "TRUE", "yes"}
    )

    backup_root = Path(args.backup_root).resolve()
    if not backup_root.is_dir():
        raise SystemExit(f"Backup root not found: {backup_root}")

    snapshots = list_snapshots(backup_root)
    if not snapshots:
        raise SystemExit(f"No snapshots found in {backup_root} (expected folders like backup_YYYYMMDD_HHMMSS)")

    if args.list or not args.snapshot:
        print(f"Available snapshots in {backup_root}:")
        for i, snap in enumerate(snapshots):
            # Try to read index for file count
            idx = load_index(snap)
            count = len(idx) if idx else "?"
            # Get folder mtime as fallback timestamp
            try:
                mtime = datetime.fromtimestamp(snap.stat().st_mtime)
                mtime_str = mtime.strftime("%Y-%m-%d %H:%M:%S")
            except OSError:
                mtime_str = "unknown time"
            marker = "  *" if i == len(snapshots) - 1 else "   "
            print(f"{marker} {snap.name}  ({count} files, {mtime_str})")
        if not args.snapshot:
            print("\nUse --snapshot <name> to restore a specific snapshot.")
            return

    # Validate snapshot exists
    snapshot_dir = backup_root / args.snapshot
    if not snapshot_dir.is_dir():
        raise SystemExit(f"Snapshot not found: {snapshot_dir}")

    # Determine target
    if args.target:
        target_root = Path(args.target).resolve()
    else:
        # Default: we don't know original source from backup alone.
        # User must specify --target or we restore to a subfolder of cwd.
        target_root = Path.cwd() / f"restored_{args.snapshot}"
        print(f"No --target specified. Restoring to: {target_root}")

    # Load index for verification
    index = load_index(snapshot_dir)
    if index is None:
        print(f"  [{_console_ts()}] WARNING: No index.csv in snapshot; "
              f"restoring all files without verification.")

    # Get all snapshots for incremental restore (search backwards for files)
    all_snapshots = list_snapshots(backup_root)

    # Confirmation prompt (matches Figma mockup dialog)
    if not args.yes and not args.dry_run:
        print(f"\n{'='*60}")
        print(f"RESTORE CONFIRMATION")
        print(f"{'='*60}")
        print(f"Snapshot: {args.snapshot}")
        print(f"Source:   {snapshot_dir}")
        print(f"Target:   {target_root}")
        print(f"Files:    {len(index) if index else 'unknown (no index)'}")
        print(f"{'='*60}")
        confirm = input("This will OVERWRITE files in the target folder. Continue? [y/N] ")
        if confirm.lower() != "y":
            print("Cancelled.")
            return

    print(f"\n[{_console_ts()}] Starting restore{' (dry run)' if args.dry_run else ''}...")
    start = time.time()
    restored, failed, total_bytes = restore_snapshot(
        snapshot_dir, target_root, index, args.dry_run,
        all_snapshots=all_snapshots, target_snapshot_name=args.snapshot,
        verify_hashes=verify_enabled,
    )
    duration = time.time() - start

    mb = total_bytes / (1024 * 1024) if total_bytes else 0
    print(f"\n[{_console_ts()}] Restore {'simulation ' if args.dry_run else ''}complete:")
    print(f"  Restored: {restored} file(s), {mb:.2f} MB")
    if failed:
        print(f"  Failed:   {failed} file(s)")
    print(f"  Duration: {duration:.1f}s")

    if verify_enabled:
        print(
            f"  [{_console_ts()}] SHA-256 verification summary: "
            f"restored={restored} failed={failed} total_bytes={total_bytes}"
        )
        if failed > 0:
            sys.exit(1)

    failed_files = read_failed_files(snapshot_dir)
    if failed_files:
        print(f"  {failed_files_warning(failed_files)}")


if __name__ == "__main__":
    main()