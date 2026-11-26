"""Tests for the canary (decoy) file tripwire and backup exclusion.

Covered:
  - is_canary_file() positive/negative cases (single source of truth).
  - deploy_canaries() idempotent creation in the root and immediate
    subfolders, skipping .git / __pycache__ / .venv.
  - Immediate alert on a single canary modification, rename/move, deletion.
  - No false positive while the monitor writes its own decoys at startup.
  - backup_agent excludes canary files from snapshots and index.csv.
"""

import csv
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import backup_agent as ba  # noqa: E402
import canary  # noqa: E402
import file_monitor as fm  # noqa: E402


class _Event:
    """Minimal stand-in for a watchdog FileSystemEvent."""

    def __init__(self, src_path, dest_path=None, is_directory=False):
        self.src_path = str(src_path)
        self.dest_path = str(dest_path) if dest_path is not None else None
        self.is_directory = is_directory


@pytest.fixture
def handler(tmp_path):
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    tracker = fm.SuspicionTracker()
    h = fm.WatchedFolderHandler(
        logger, tracker, folder=str(tmp_path), enable_canary=True)
    h.alerts = []
    # Capture alerts instead of printing banners / touching a DB.
    def _capture(alert, force=False):
        if alert:
            h.alerts.append(alert)

    h._maybe_alert = _capture
    try:
        yield h
    finally:
        logger.close()


def _deployed(tmp_path):
    """Return the canary paths currently present under tmp_path."""
    return canary.deploy_canaries(tmp_path)


# ---------------------------------------------------------------------------
# is_canary_file
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", canary.CANARY_FILENAMES)
def test_is_canary_file_positive(name):
    assert canary.is_canary_file(name)
    assert canary.is_canary_file(Path("sub") / name)
    assert canary.is_canary_file(name.upper())
    assert canary.is_canary_file(Path("C:/data") / name)


@pytest.mark.parametrize("name", [
    "payroll.xlsx",
    "credentials.txt",
    "backup_keys.docx",
    "!00_cg_canary_payroll.xlsx.locked",
    "notes.txt",
    "",
])
def test_is_canary_file_negative(name):
    assert not canary.is_canary_file(name)


def test_is_canary_file_none():
    assert not canary.is_canary_file(None)


# ---------------------------------------------------------------------------
# deploy_canaries
# ---------------------------------------------------------------------------

def test_deploy_canaries_root_and_immediate_subfolders(tmp_path):
    sub = tmp_path / "finance"
    sub.mkdir()
    for skipped in (".git", "__pycache__", ".venv"):
        (tmp_path / skipped).mkdir()

    deployed = canary.deploy_canaries(tmp_path)

    # Root + one real subfolder, three decoys each.
    assert len(deployed) == 2 * len(canary.CANARY_FILENAMES)
    for name in canary.CANARY_FILENAMES:
        root_file = tmp_path / name
        sub_file = sub / name
        assert root_file.is_file()
        assert sub_file.is_file()
        assert root_file.stat().st_size > 0
        assert sub_file.stat().st_size > 0
        for skipped in (".git", "__pycache__", ".venv"):
            assert not (tmp_path / skipped / name).exists()


def test_deploy_canaries_is_idempotent(tmp_path):
    first = canary.deploy_canaries(tmp_path, include_subfolders=False)
    mtimes = {path: path.stat().st_mtime_ns for path in first}
    time.sleep(0.02)
    second = canary.deploy_canaries(tmp_path, include_subfolders=False)

    assert {str(p) for p in first} == {str(p) for p in second}
    for path in first:
        # Untouched canaries are not rewritten, so their mtime is stable.
        assert path.stat().st_mtime_ns == mtimes[path]


def test_deploy_canaries_missing_root_returns_empty(tmp_path):
    assert canary.deploy_canaries(tmp_path / "does-not-exist") == []


# ---------------------------------------------------------------------------
# Immediate tripwire (no burst required)
# ---------------------------------------------------------------------------

def test_no_false_positive_during_initial_deployment(handler, tmp_path):
    assert handler.alerts == []
    paths = _deployed(tmp_path)
    assert paths

    # The monitor's own deployment produces created + modified events; these
    # must be suppressed because the file still matches the deployed baseline.
    for path in paths:
        handler.on_created(_Event(path))
        handler.on_modified(_Event(path))

    assert handler.alerts == []

    # A real change to a single decoy trips the wire immediately.
    target = paths[0]
    target.write_bytes(os.urandom(128))
    handler.on_modified(_Event(target))
    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"


def test_single_canary_modification_trips(handler, tmp_path):
    target = next(p for p in _deployed(tmp_path)
                  if p.suffix == ".txt")
    target.write_bytes(os.urandom(128))
    handler.on_modified(_Event(target))
    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"


def test_canary_rename_trips(handler, tmp_path):
    src = next(p for p in _deployed(tmp_path) if p.suffix == ".docx")
    dest = src.with_name(src.name + ".locked")
    os.replace(src, dest)

    handler.on_moved(_Event(src, dest))
    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"


def test_canary_move_onto_new_folder_trips(handler, tmp_path):
    src = next(p for p in _deployed(tmp_path) if p.suffix == ".xlsx")
    moved_dir = tmp_path / "moved"
    moved_dir.mkdir()
    dest = moved_dir / src.name
    os.replace(src, dest)

    handler.on_moved(_Event(src, dest))
    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"


def test_canary_deletion_trips(handler, tmp_path):
    target = _deployed(tmp_path)[0]
    target.unlink()

    handler.on_deleted(_Event(target))
    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"


def test_normal_file_does_not_trip(handler, tmp_path):
    normal = tmp_path / "notes.txt"
    normal.write_text("ordinary edit", encoding="utf-8")
    handler.on_modified(_Event(normal))
    assert handler.alerts == []


def test_canary_disabled_by_default(tmp_path):
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    tracker = fm.SuspicionTracker()
    try:
        h = fm.WatchedFolderHandler(logger, tracker, folder=str(tmp_path))
        assert h.enable_canary is False
        assert h._canary_baseline == {}
        # No decoys are written unless explicitly enabled.
        assert not any((tmp_path / n).exists()
                       for n in canary.CANARY_FILENAMES)
    finally:
        logger.close()


# ---------------------------------------------------------------------------
# Backup exclusion
# ---------------------------------------------------------------------------

def test_backup_excludes_canaries_from_snapshot_and_index(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "normal.txt").write_text("hello", encoding="utf-8")
    sub = source / "sub"
    sub.mkdir()
    (sub / "normal2.txt").write_text("world", encoding="utf-8")

    canary.deploy_canaries(source)

    dest = tmp_path / "backups"
    logger = ba.BackupLogger(tmp_path / "backup_log.csv")
    try:
        _, copied, _, _ = ba.run_backup_cycle(source, dest, None, logger, 1)
    finally:
        logger.close()

    snapshots = sorted(dest.glob("backup_*"))
    assert len(snapshots) == 1
    snapshot = snapshots[0]

    for name in canary.CANARY_FILENAMES:
        assert not (snapshot / name).exists()
        assert not (snapshot / "sub" / name).exists()

    with open(snapshot / "index.csv", newline="") as handle:
        rows = list(csv.reader(handle))

    assert rows[0] == ["rel_path", "size", "mtime"]
    rel_paths = [row[0] for row in rows[1:]]
    assert not any(canary.is_canary_file(rel) for rel in rel_paths)
    assert set(rel_paths) == {
        "normal.txt", os.path.join("sub", "normal2.txt")
    }
    assert copied == 2
