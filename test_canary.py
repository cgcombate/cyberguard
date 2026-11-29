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
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import api  # noqa: E402
import backup_agent as ba  # noqa: E402
import canary  # noqa: E402
import file_monitor as fm  # noqa: E402
import normal_activity  # noqa: E402
import notifier  # noqa: E402
import state_store  # noqa: E402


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


# ---------------------------------------------------------------------------
# SHA-256 baseline persisted in the shared state store
# ---------------------------------------------------------------------------

@pytest.fixture
def db_handler(tmp_path, monkeypatch):
    """Handler wired to a real temporary SQLite store and alert writer."""
    monkeypatch.setattr(fm, "state_store", state_store)
    db = tmp_path / "state.db"
    state_store.init_db(str(db))
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    writer = fm._AlertWriter(str(db))
    handler = fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(tmp_path),
        db_path=str(db), alert_cooldown=0.0, alert_writer=writer,
        enable_canary=True, canary_debounce_seconds=0.0,
    )
    try:
        yield handler, db, writer
    finally:
        writer.close()
        logger.close()


def _canary_paths(folder):
    return [p for p in Path(folder).iterdir() if canary.is_canary_file(p)]


def test_deploy_records_sha256_baseline_idempotently(db_handler):
    handler, db, _writer = db_handler
    rows = state_store.get_canary_baselines(str(db))
    assert rows
    by_path = {row["path"]: row["sha256"] for row in rows}
    for path in _canary_paths(handler.folder):
        key = handler._norm_path(str(path))
        assert by_path[key] == canary.sha256_file(path)
        assert by_path[key] == canary.expected_sha256(path.name)

    # Re-arming on restart must refresh, not duplicate, the baseline rows.
    handler._deploy_canaries()
    rows_again = state_store.get_canary_baselines(str(db))
    assert len(rows_again) == len(rows)
    assert {row["path"]: row["sha256"] for row in rows_again} == by_path


def test_missing_canary_is_reseeded_and_baseline_refreshed(db_handler):
    handler, db, _writer = db_handler
    target = _canary_paths(handler.folder)[0]
    key = handler._norm_path(str(target))
    target.unlink()

    handler._deploy_canaries()

    assert target.is_file()
    row = state_store.get_canary_baseline(str(db), key)
    assert row is not None
    assert row["sha256"] == canary.sha256_file(target)


# ---------------------------------------------------------------------------
# CRITICAL alert detail: event type, path, before/after hash
# ---------------------------------------------------------------------------

def test_modified_canary_emits_critical_with_hash_mismatch(db_handler):
    handler, db, writer = db_handler
    target = next(p for p in _canary_paths(handler.folder)
                  if p.suffix == ".txt")
    key = handler._norm_path(str(target))
    before = state_store.get_canary_baseline(str(db), key)["sha256"]

    target.write_bytes(b"tampered by the test")
    handler.on_modified(_Event(target))
    writer.close()

    alerts = state_store.get_alerts(str(db))
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source"] == "canary"
    assert alert["severity"] == "CRITICAL"
    assert alert["event_type"] == "modified"
    assert alert["file_path"] == str(target)
    assert alert["before_hash"] == before
    assert alert["after_hash"] == canary.sha256_file(target)
    assert alert["before_hash"] != alert["after_hash"]


def test_metadata_only_touch_does_not_trip(db_handler):
    handler, db, writer = db_handler
    target = _canary_paths(handler.folder)[0]

    # mtime changes, bytes do not: a metadata/read touch must stay quiet.
    os.utime(target, None)
    handler.on_modified(_Event(target))
    writer.close()

    assert state_store.get_alerts(str(db)) == []


def test_renamed_canary_emits_critical_with_before_and_after_hash(db_handler):
    handler, db, writer = db_handler
    src = next(p for p in _canary_paths(handler.folder)
               if p.suffix == ".docx")
    key = handler._norm_path(str(src))
    before = state_store.get_canary_baseline(str(db), key)["sha256"]
    dest = src.with_name(src.name + ".locked")
    os.replace(src, dest)

    handler.on_moved(_Event(src, dest))
    writer.close()

    alert = state_store.get_alerts(str(db))[0]
    assert alert["source"] == "canary"
    assert alert["severity"] == "CRITICAL"
    assert alert["event_type"] == "renamed"
    assert alert["file_path"] == str(src)
    assert alert["before_hash"] == before
    assert alert["after_hash"] == canary.sha256_file(dest)


def test_deleted_canary_emits_critical_with_before_hash(db_handler):
    handler, db, writer = db_handler
    target = _canary_paths(handler.folder)[0]
    key = handler._norm_path(str(target))
    before = state_store.get_canary_baseline(str(db), key)["sha256"]
    target.unlink()

    handler.on_deleted(_Event(target))
    writer.close()

    alert = state_store.get_alerts(str(db))[0]
    assert alert["source"] == "canary"
    assert alert["severity"] == "CRITICAL"
    assert alert["event_type"] == "deleted"
    assert alert["file_path"] == str(target)
    assert alert["before_hash"] == before
    assert alert["after_hash"] is None


# ---------------------------------------------------------------------------
# Pause Protection consistency
# ---------------------------------------------------------------------------

def test_canary_events_are_ignored_while_paused_and_resume_trips(handler, tmp_path):
    target = _canary_paths(tmp_path)[0]

    handler.set_paused(True)
    target.write_bytes(os.urandom(64))
    handler.on_modified(_Event(target))
    assert handler.alerts == []

    handler.set_paused(False)
    target.write_bytes(os.urandom(128))
    handler.on_modified(_Event(target))
    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"
    assert handler.alerts[0]["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# API + notifier visibility
# ---------------------------------------------------------------------------

def test_api_alerts_exposes_canary_critical_details(db_handler, monkeypatch):
    handler, db, writer = db_handler
    target = _canary_paths(handler.folder)[0]
    target.write_bytes(b"tampered for the API")
    handler.on_modified(_Event(target))
    writer.close()

    monkeypatch.setattr(api, "DB_PATH", str(db))
    api.app.config.update(TESTING=True)
    data = api.app.test_client().get("/api/alerts").get_json()

    alert = data["alerts"][0]
    assert alert["source"] == "canary"
    assert alert["severity"] == "CRITICAL"
    assert alert["event_type"] == "modified"
    assert alert["file_path"] == str(target)
    assert alert["before_hash"]
    assert alert["after_hash"]


def test_notifier_uses_canary_specific_toast(db_handler):
    handler, db, writer = db_handler
    target = _canary_paths(handler.folder)[0]
    target.write_bytes(b"tampered for the notifier")
    handler.on_modified(_Event(target))
    writer.close()

    calls = []

    def sender(title, body, url, kind):
        calls.append((title, body, url, kind))

    n = notifier.Notifier(
        db_path=str(db),
        poll_interval=0.01,
        toast_sender=sender,
        now_fn=lambda: datetime.now(timezone.utc),
        monotonic_fn=lambda: 1e9,
    )
    n.poll_once()

    assert len(calls) == 1
    title, body, _url, kind = calls[0]
    assert "canary" in title.lower()
    assert "CRITICAL" in title
    assert "modified" in body
    assert str(target) in body
    assert kind == "alert_canary"


# ---------------------------------------------------------------------------
# Exclusion from backup and normal-activity simulations
# ---------------------------------------------------------------------------

def test_launcher_wires_enable_canary_to_monitor(monkeypatch):
    import start_system

    monitor = next(
        comp for comp in start_system.COMPONENTS if comp["name"] == "monitor"
    )
    monkeypatch.setattr(start_system, "CANARY_ENABLED", True)
    assert "--enable-canary" in monitor["args"]()
    monkeypatch.setattr(start_system, "CANARY_ENABLED", False)
    assert "--enable-canary" not in monitor["args"]()


def test_backup_and_normal_activity_exclude_canaries(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    canary.deploy_canaries(source, include_subfolders=False)
    for index in range(12):
        (source / f"ordinary_{index}.txt").write_text(
            "ordinary", encoding="utf-8")

    scanned = {p.as_posix() for p in ba.scan_source(source)}
    assert not any(canary.is_canary_artifact(p) for p in scanned)
    assert len(scanned) == 12

    normal_activity.action_bulk_copy(
        __import__("random").Random(3), source,
        tmp_path / "normal_activity.csv")
    copied = [p for p in source.rglob("*")
              if p.is_file() and p.parent.name.startswith("bulk_copy_")]
    assert copied
    assert not any(canary.is_canary_artifact(p) for p in copied)
    for name in canary.CANARY_FILENAMES:
        assert (source / name).exists()
