"""Snapshot metadata and deduplicated storage accounting helpers.

Each snapshot folder gets a ``snapshot_meta.json`` written by
``backup_agent.py``.  This module owns the on-disk format plus the
deduplicated size calculations used by the API/UI.

Hard links are counted once: two snapshots that share the same inode are
reported as one allocation in ``total_unique_bytes`` while still reporting
the full logical size for each snapshot.  This keeps "Actual Disk Used"
honest on NTFS (and on any POSIX filesystem with hard-link support).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

SNAPSHOT_META_NAME = "snapshot_meta.json"

# Files that describe a snapshot rather than contain user data.  They must
# never appear in manifests, deduplicated size totals, or restore fallback
# walks.
METADATA_FILENAMES = {
    SNAPSHOT_META_NAME,
    "index.csv",
    "hashes.csv",
    "hashes.tmp",
    "roots.json",
    "failed_files.txt",
}

# Optional shared state store.  Imported lazily inside the migration helper so
# importing this module stays dependency-free for storage-only callers.
state_store = None


def is_metadata_file(name: str) -> bool:
    return str(name) in METADATA_FILENAMES


def safe_snapshot_name(name) -> bool:
    """True when *name* is a single, traversal-safe snapshot basename."""
    if not isinstance(name, str):
        return False
    candidate = name.replace("\\", "/")
    if not candidate or candidate in (".", ".."):
        return False
    parts = [part for part in candidate.split("/") if part not in ("", ".")]
    if len(parts) != 1 or parts[0] == "..":
        return False
    return not any(":" in part for part in parts)


def _read_roots(snapshot_dir: Path) -> dict:
    path = snapshot_dir / "roots.json"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


def _snapshot_tree_stats(root: Path) -> tuple[int, int]:
    """Return ``(file_count, total_bytes)`` for every file under *root*."""
    files = 0
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            total += (Path(dirpath) / filename).stat().st_size
            files += 1
    return files, total


def _verify_snapshot_copy(src: Path, dst: Path) -> str | None:
    """Return an error string when *dst* is not a faithful copy of *src*.

    Supports both snapshot layouts:

    * multi-folder snapshots (``roots.json`` present) store an ``index.csv``
      inside every ``<namespace>/`` directory and have no top-level index.
    * legacy single-folder snapshots store ``index.csv`` at the snapshot root.

    Every copy must also contain a valid, non-empty ``snapshot_meta.json`` and
    the same number of files / total bytes as its source.
    """
    if not read_snapshot_meta(dst):
        return f"{SNAPSHOT_META_NAME} missing or invalid"

    try:
        src_stats = _snapshot_tree_stats(src)
        dst_stats = _snapshot_tree_stats(dst)
    except OSError as exc:
        return f"could not measure snapshot copy: {exc}"
    if src_stats != dst_stats:
        return (
            f"copied tree mismatch: {dst_stats[0]} files / {dst_stats[1]} bytes "
            f"vs source {src_stats[0]} files / {src_stats[1]} bytes"
        )

    if (src / "roots.json").exists():
        roots = _read_roots(dst)
        if not roots:
            return "roots.json missing or invalid"
        try:
            present = {child.name for child in dst.iterdir() if child.is_dir()}
        except OSError as exc:
            return f"could not enumerate snapshot copy: {exc}"
        for namespace in sorted(set(roots) | present):
            base = dst / namespace
            if not base.is_dir():
                return f"missing root namespace '{namespace}'"
            if not (base / "index.csv").is_file():
                return f"missing {namespace}/index.csv"
    elif not (dst / "index.csv").is_file():
        return "index.csv missing"

    return None


def read_snapshot_meta(snapshot_dir) -> dict:
    """Read ``snapshot_meta.json``; return an empty dict when missing/bad."""
    path = Path(snapshot_dir) / SNAPSHOT_META_NAME
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


def write_snapshot_meta(snapshot_dir, meta: dict) -> None:
    """Atomically write ``snapshot_meta.json`` inside a snapshot folder."""
    snapshot_dir = Path(snapshot_dir)
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    target = snapshot_dir / SNAPSHOT_META_NAME
    tmp = snapshot_dir / (SNAPSHOT_META_NAME + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2, sort_keys=True)
    tmp.replace(target)


def iter_snapshot_data_files(snapshot_dir):
    """Yield ``(root_hash, relative_path, full_path)`` for data files.

    Multi-root snapshots store each watched root under a namespace directory
    and record the mapping in ``roots.json``; ``root_hash`` is that namespace.
    Legacy flat snapshots yield an empty root hash and paths relative to the
    snapshot root.
    """
    snapshot_dir = Path(snapshot_dir)
    roots = _read_roots(snapshot_dir)
    if roots:
        for namespace in sorted(roots):
            base = snapshot_dir / namespace
            if not base.is_dir():
                continue
            for root, _dirs, files in os.walk(base):
                for name in files:
                    if is_metadata_file(name):
                        continue
                    full = Path(root) / name
                    try:
                        rel = full.relative_to(base).as_posix()
                    except ValueError:
                        continue
                    yield namespace, rel, full
        return

    for root, _dirs, files in os.walk(snapshot_dir):
        for name in files:
            if is_metadata_file(name):
                continue
            full = Path(root) / name
            try:
                rel = full.relative_to(snapshot_dir).as_posix()
            except ValueError:
                continue
            yield "", rel, full


def compute_snapshot_usage(snapshot_dir) -> dict:
    """Return logical/unique byte counts and file count for one snapshot."""
    seen = set()
    logical_bytes = 0
    unique_bytes = 0
    file_count = 0
    hardlinked_files = 0
    for _root_hash, _rel, full in iter_snapshot_data_files(snapshot_dir):
        try:
            stat = full.stat()
        except OSError:
            continue
        size = int(stat.st_size)
        key = (stat.st_dev, stat.st_ino)
        logical_bytes += size
        file_count += 1
        if key not in seen:
            seen.add(key)
            unique_bytes += size
        if getattr(stat, "st_nlink", 1) > 1:
            hardlinked_files += 1
    return {
        "logical_bytes": logical_bytes,
        "unique_bytes": unique_bytes,
        "file_count": file_count,
        "hardlinked_files": hardlinked_files,
    }


def compute_backup_storage(dest_root) -> dict:
    """Compute deduplicated storage across every snapshot in *dest_root*.

    Returns ``total_unique_bytes`` (each inode counted once globally),
    ``total_logical_bytes``, and a per-snapshot usage map.
    """
    dest_root = Path(dest_root)
    global_seen = set()
    total_unique = 0
    total_logical = 0
    per_snapshot = {}

    for snapshot in sorted(dest_root.glob("backup_*")):
        if not snapshot.is_dir():
            continue
        snap_seen = set()
        snap_logical = 0
        snap_unique = 0
        snap_count = 0
        snap_hardlinked = 0
        for _root_hash, _rel, full in iter_snapshot_data_files(snapshot):
            try:
                stat = full.stat()
            except OSError:
                continue
            size = int(stat.st_size)
            key = (stat.st_dev, stat.st_ino)
            snap_logical += size
            snap_count += 1
            if key not in snap_seen:
                snap_seen.add(key)
                snap_unique += size
            if key not in global_seen:
                global_seen.add(key)
                total_unique += size
            if getattr(stat, "st_nlink", 1) > 1:
                snap_hardlinked += 1
        total_logical += snap_logical
        per_snapshot[snapshot.name] = {
            "logical_bytes": snap_logical,
            "unique_bytes": snap_unique,
            "file_count": snap_count,
            "hardlinked_files": snap_hardlinked,
        }

    return {
        "total_unique_bytes": total_unique,
        "total_logical_bytes": total_logical,
        "snapshots": per_snapshot,
    }


def migrate_backup_vault(old_root, new_root, db_path=None) -> dict:
    """Move every snapshot from *old_root* into the new *new_root*.

    The move is verified before it is committed: snapshot folders are copied
    and then checked for a valid ``snapshot_meta.json`` and matching file count
    / byte sizes against the source.  Multi-folder snapshots must carry
    ``roots.json`` plus an ``index.csv`` inside every root namespace; legacy
    single-folder snapshots must carry a top-level ``index.csv``.  Only when
    every copy verifies is the database retargeted and the old vault cleaned.
    On any failure the new vault is rolled back and the source is left
    untouched, so a migration error can never destroy snapshots.
    """
    import shutil

    old = Path(old_root).resolve()
    new = Path(new_root).resolve()
    result = {"ok": True, "migrated": 0, "source": str(old), "target": str(new)}
    if old == new:
        return result
    if not old.is_dir():
        result["ok"] = True
        result["migrated"] = 0
        return result

    names = sorted(
        p.name for p in old.glob("backup_*")
        if p.is_dir() and safe_snapshot_name(p.name)
    )
    if not names:
        return result

    created_new_root = not new.exists()
    try:
        new.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "error": f"Could not create new vault: {exc}"}

    def _rollback(names_to_drop):
        # Only remove directories this migration created.  Never wipe an
        # existing destination folder the user chose (it may hold other files).
        for drop in names_to_drop:
            shutil.rmtree(new / drop, ignore_errors=True)
        if created_new_root:
            try:
                new.rmdir()
            except OSError:
                pass

    copied: list[str] = []
    for name in names:
        src = old / name
        dst = new / name
        if dst.exists():
            continue
        try:
            shutil.copytree(src, dst)
            copied.append(name)
        except OSError as exc:
            shutil.rmtree(dst, ignore_errors=True)
            _rollback(copied)
            return {"ok": False, "error": f"Could not copy snapshot {name}: {exc}"}

    failed: list[str] = []
    for name in copied:
        reason = _verify_snapshot_copy(old / name, new / name)
        if reason is not None:
            failed.append(name)
    if failed:
        _rollback(copied + failed)
        return {
            "ok": False,
            "error": "Migration verification failed for: " + ", ".join(sorted(failed)),
        }

    if db_path:
        try:
            import state_store  # noqa: WPS433 (optional, only used with --db)
            state_store.retarget_snapshot_backup_roots(db_path, str(old), str(new))
        except Exception as exc:
            _rollback(copied)
            return {"ok": False, "error": f"Could not retarget snapshot database rows: {exc}"}

    for name in copied:
        try:
            shutil.rmtree(old / name, ignore_errors=True)
        except OSError:
            pass

    result["migrated"] = len(copied)
    return result
