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
