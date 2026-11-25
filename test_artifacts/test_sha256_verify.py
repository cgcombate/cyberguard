"""Tests for flag-gated SHA-256 snapshot hashing and restore verification.

Covers (see task spec):
  1. Default OFF: run_backup_cycle(write_hashes=False) writes no hashes.csv and
     index.csv keeps its strict ["rel_path", "size", "mtime"] header.
  2. Full backup + verified restore: failed == 0, exact restored count.
  3. Incremental carry-forward across 2 snapshots (1 modified + 1 unchanged
     file) + verified restore.
  4. Same-size 1-byte corruption caught: HASH MISMATCH, failed == 1, corrupted
     file excluded from restored.
  5. Missing hashes.csv: passes when verify_hashes=False, fails (HASH MANIFEST
     MISSING) when verify_hashes=True.
  6. Fallback walk (index=None) does not copy hashes.csv / failed_files.txt.
"""

import contextlib
import csv
import io
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import backup_agent  # noqa: E402
import restore  # noqa: E402


HASHES_FILENAME = "hashes.csv"
INDEX_HEADER = ["rel_path", "size", "mtime"]


def _write_source(source: Path, files: list) -> None:
    source.mkdir(parents=True, exist_ok=True)
    for name, content in files:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))


def _new_backup_dir(tmp_path: Path) -> tuple:
    source = tmp_path / "source"
    dest = tmp_path / "backups"
    dest.mkdir(parents=True, exist_ok=True)
    _write_source(source, [("file_a.dat", b"A" * 64), ("file_b.dat", b"B" * 64)])
    return source, dest


def _backup(source: Path, dest: Path, run_number: int = 1, write_hashes: bool = True):
    logger = backup_agent.BackupLogger(dest.parent / "backup_log.csv")
    try:
        return backup_agent.run_backup_cycle(
            source, dest, None, logger, run_number, write_hashes=write_hashes
        )
    finally:
        logger.close()


def _latest_snapshot(dest: Path) -> Path:
    snaps = sorted(dest.glob("backup_*"))
    assert snaps, "no snapshot folders were created"
    return snaps[-1]


def _index_header(snapshot_dir: Path) -> list:
    with open(snapshot_dir / "index.csv", "r", newline="") as handle:
        reader = csv.reader(handle)
        return next(reader, None)


def test_default_off_does_not_write_hashes_manifest(tmp_path):
    source, dest = _new_backup_dir(tmp_path)
    prev_index, copied, _, _ = _backup(source, dest, write_hashes=False)
    assert copied == 2
    snap = _latest_snapshot(dest)
    assert not (snap / HASHES_FILENAME).exists()
    assert _index_header(snap) == INDEX_HEADER


def test_full_backup_and_verified_restore(tmp_path):
    source, dest = _new_backup_dir(tmp_path)
    prev_index, copied, _, _ = _backup(source, dest, write_hashes=True)
    assert copied == 2
    snap = _latest_snapshot(dest)
    assert (snap / HASHES_FILENAME).exists()
    hashes = restore.load_hashes(snap)
    assert hashes is not None
    assert set(hashes.keys()) == {"file_a.dat", "file_b.dat"}

    target = tmp_path / "restored"
    target.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        restored, failed, total_bytes = restore.restore_snapshot(
            snap, target, prev_index.entries, verify_hashes=True,
        )
    assert failed == 0
    assert restored == 2
    assert (target / "file_a.dat").read_bytes() == b"A" * 64
    assert (target / "file_b.dat").read_bytes() == b"B" * 64


def test_incremental_carry_forward_and_verified_restore(tmp_path):
    source, dest = _new_backup_dir(tmp_path)
    prev_index, _, _, _ = _backup(source, dest, run_number=1, write_hashes=True)
    snap1 = _latest_snapshot(dest)
    hashes_before = restore.load_hashes(snap1)
    assert hashes_before is not None

    # Modify one file, keep the other unchanged, then run an incremental cycle.
    (source / "file_a.dat").write_bytes(b"X" * 64)
    logger = backup_agent.BackupLogger(dest.parent / "backup_log.csv")
    try:
        prev_index, copied, _, _ = backup_agent.run_backup_cycle(
            source, dest, prev_index, logger, 2, write_hashes=True,
        )
    finally:
        logger.close()
    snap2 = _latest_snapshot(dest)
    hashes_after = restore.load_hashes(snap2)
    assert hashes_after is not None
    assert hashes_after["file_b.dat"] == hashes_before["file_b.dat"]
    assert hashes_after["file_a.dat"] != hashes_before["file_a.dat"]

    target = tmp_path / "restored_incremental"
    target.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        restored, failed, _ = restore.restore_snapshot(
            snap2, target, prev_index.entries, verify_hashes=True,
            all_snapshots=[snap1, snap2], target_snapshot_name=snap2.name,
        )
    assert failed == 0
    assert restored == 2
    assert (target / "file_b.dat").read_bytes() == b"B" * 64


def test_same_size_corruption_caught_as_hash_mismatch(tmp_path):
    source, dest = _new_backup_dir(tmp_path)
    _backup(source, dest, write_hashes=True)
    snap = _latest_snapshot(dest)

    # Same-size in-place corruption of one snapshot file.
    victim = snap / "file_a.dat"
    data = bytearray(victim.read_bytes())
    data[0] = ord("Z") if data[0] != ord("Z") else ord("Y")
    victim.write_bytes(bytes(data))

    target = tmp_path / "restored_corrupt"
    target.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        restored, failed, _ = restore.restore_snapshot(
            snap, target, restore.load_index(snap), verify_hashes=True,
        )
    out = buf.getvalue()
    assert "HASH MISMATCH" in out
    assert "file_a.dat" in out
    assert failed == 1
    assert restored == 1  # corrupted file excluded from restored


def test_missing_hashes_manifest_passes_when_off_and_fails_when_on(tmp_path):
    source, dest = _new_backup_dir(tmp_path)
    _backup(source, dest, write_hashes=False)
    snap = _latest_snapshot(dest)
    assert not (snap / HASHES_FILENAME).exists()
    index = restore.load_index(snap)

    target_ok = tmp_path / "restored_ok"
    target_ok.mkdir(parents=True, exist_ok=True)
    restored, failed, _ = restore.restore_snapshot(snap, target_ok, index, verify_hashes=False)
    assert failed == 0
    assert restored == 2

    target_bad = tmp_path / "restored_bad"
    target_bad.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        restored, failed, _ = restore.restore_snapshot(snap, target_bad, index, verify_hashes=True)
    out = buf.getvalue()
    assert "HASH MANIFEST MISSING" in out
    assert "hashes.csv" in out
    assert failed > 0
    assert restored == 0


def test_fallback_walk_skips_hash_and_failure_markers(tmp_path):
    source, dest = _new_backup_dir(tmp_path)
    _backup(source, dest, write_hashes=True)
    snap = _latest_snapshot(dest)
    assert (snap / HASHES_FILENAME).exists()

    target = tmp_path / "restored_walk"
    target.mkdir(parents=True, exist_ok=True)
    restored, failed, _ = restore.restore_snapshot(snap, target, None, verify_hashes=False)
    assert failed == 0
    assert restored == 2
    assert not (target / HASHES_FILENAME).exists()
    assert not (target / "failed_files.txt").exists()


def test_failed_files_excluded_from_hashes_when_write_hashes(tmp_path, monkeypatch):
    source, dest = _new_backup_dir(tmp_path)
    prev_index, _, _, _ = _backup(source, dest, run_number=1, write_hashes=True)
    snap1 = _latest_snapshot(dest)
    hashes_before = restore.load_hashes(snap1)
    assert hashes_before is not None

    # Modify one file (will copy fine) and one (will fail -> monkeypatched).
    (source / "file_a.dat").write_bytes(b"Y" * 64)
    (source / "file_b.dat").write_bytes(b"Z" * 64)

    real_copy = backup_agent.copy_file_with_retry

    def flaky_copy(src, dst, max_attempts=3, delay=0.1):
        if dst.name == "file_b.dat":
            return False
        return real_copy(src, dst, max_attempts=max_attempts, delay=delay)

    monkeypatch.setattr(backup_agent, "copy_file_with_retry", flaky_copy)

    logger = backup_agent.BackupLogger(dest.parent / "backup_log.csv")
    try:
        prev_index, copied, _, _ = backup_agent.run_backup_cycle(
            source, dest, prev_index, logger, 2, write_hashes=True,
        )
    finally:
        logger.close()
    snap2 = _latest_snapshot(dest)
    hashes_after = restore.load_hashes(snap2)
    assert hashes_after is not None
    # file_b.dat failed to copy -> must be excluded from the new manifest.
    assert "file_b.dat" not in hashes_after
    # file_a.dat was copied -> must be present with its new hash.
    assert "file_a.dat" in hashes_after
