"""Tests for storage-efficient smart backups and cleanup guardrails."""

import json
import os
import shutil
from collections import namedtuple
from pathlib import Path

import pytest

import api
import backup_agent
import snapshot_meta
import state_store

DiskUsage = namedtuple("DiskUsage", "total used free")

DEFAULT_GUARDRAILS = {
    "max_file_size_mb": 250,
    "min_free_disk_mb": 2048,
    "storage_soft_cap_mb": 5120,
    "snapshot_count_soft_cap": 20,
}


def _fresh_db(tmp_path):
    db = tmp_path / "test.db"
    state_store.init_db(str(db))
    return db


def _logger(tmp_path):
    return backup_agent.BackupLogger(tmp_path / "backup_log.csv")


def _run(source, dest, prev_index, logger, run=1, force=False, **kwargs):
    return backup_agent.run_backup_cycle(
        source, dest, prev_index, logger, run, force=force, **kwargs)


def _snapshots(dest):
    return sorted(Path(dest).glob("backup_*"))


def _guardrails(monkeypatch, **overrides):
    values = dict(DEFAULT_GUARDRAILS)
    values.update(overrides)
    monkeypatch.setattr(backup_agent, "get_backup_guardrails",
                        lambda: dict(values))
    return values


# ---------------------------------------------------------------------------
# Skip-if-unchanged
# ---------------------------------------------------------------------------

def test_unchanged_cycle_skips_snapshot_and_records_status(tmp_path, monkeypatch):
    _guardrails(monkeypatch)
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.txt").write_text("hello", encoding="utf-8")
    dest = tmp_path / "backups"
    db = _fresh_db(tmp_path)
    logger = _logger(tmp_path)
    try:
        prev, copied, _, _ = _run(source, dest, None, logger, db_path=str(db))
        assert copied == 1
        assert len(_snapshots(dest)) == 1
        first = _snapshots(dest)[0]

        prev, copied, _, _ = _run(source, dest, prev, logger, 2,
                                  db_path=str(db))
        assert copied == 0
        assert len(_snapshots(dest)) == 1
        assert state_store.get_setting(
            str(db), "backup_last_check_result") == "no_changes"
        assert state_store.get_setting(str(db), "backup_last_checked_at")
    finally:
        logger.close()
    assert first.exists()


def test_multi_root_unchanged_cycle_skips(tmp_path, monkeypatch):
    _guardrails(monkeypatch)
    root_a = tmp_path / "root_a"
    root_b = tmp_path / "root_b"
    root_a.mkdir()
    root_b.mkdir()
    (root_a / "a.txt").write_text("alpha", encoding="utf-8")
    (root_b / "b.txt").write_text("beta", encoding="utf-8")
    dest = tmp_path / "backups"
    logger = _logger(tmp_path)
    try:
        indexes, copied, _, _ = backup_agent.run_multi_backup_cycle(
            [root_a, root_b], dest, None, logger, 1)
        assert copied == 2
        assert len(_snapshots(dest)) == 1
        indexes, copied, _, _ = backup_agent.run_multi_backup_cycle(
            [root_a, root_b], dest, indexes, logger, 2)
        assert copied == 0
        assert len(_snapshots(dest)) == 1
    finally:
        logger.close()


# ---------------------------------------------------------------------------
# Hard-link dedupe
# ---------------------------------------------------------------------------

def _hardlinks_supported(tmp_path):
    a = tmp_path / "link_a"
    b = tmp_path / "link_b"
    a.write_text("x", encoding="utf-8")
    try:
        os.link(a, b)
    except OSError:
        return False
    finally:
        for path in (a, b):
            try:
                path.unlink()
            except OSError:
                pass
    return True


def test_unchanged_file_hardlinked_and_survives_older_delete(tmp_path, monkeypatch):
    if not _hardlinks_supported(tmp_path):
        pytest.skip("hard links are not supported on this filesystem")
    _guardrails(monkeypatch)
    source = tmp_path / "source"
    source.mkdir()
    stable = source / "stable.txt"
    changing = source / "changing.txt"
    stable.write_text("stable-content", encoding="utf-8")
    changing.write_text("first", encoding="utf-8")
    dest = tmp_path / "backups"
    logger = _logger(tmp_path)
    try:
        prev, _, _, _ = _run(source, dest, None, logger)
        snap1 = _snapshots(dest)[0]
        stable1 = snap1 / "stable.txt"
        inode1 = stable1.stat().st_ino

        changing.write_text("second-version", encoding="utf-8")
        prev, _, _, _ = _run(source, dest, prev, logger, 2)
        snap2 = _snapshots(dest)[1]
        stable2 = snap2 / "stable.txt"
        assert stable2.stat().st_ino == inode1

        meta = snapshot_meta.read_snapshot_meta(snap2)
        assert meta["hardlinked_files"] == 1
        assert meta["copied_files"] == 1

        # Deleting the older snapshot must not destroy the newer data.
        shutil.rmtree(snap1)
        assert stable2.read_text(encoding="utf-8") == "stable-content"
        assert (snap2 / "changing.txt").read_text(encoding="utf-8") == "second-version"
    finally:
        logger.close()


# ---------------------------------------------------------------------------
# Guardrail skips (large / junk / locked)
# ---------------------------------------------------------------------------

def test_oversized_and_junk_files_are_skipped_and_counted(tmp_path, monkeypatch):
    _guardrails(monkeypatch, max_file_size_mb=1)
    source = tmp_path / "source"
    source.mkdir()
    (source / "keep.txt").write_text("keep", encoding="utf-8")
    (source / "big.bin").write_bytes(b"x" * (2 * 1024 * 1024))
    (source / "draft.tmp").write_text("tmp", encoding="utf-8")
    (source / "~$lock.docx").write_text("lock", encoding="utf-8")
    (source / "partial.part").write_text("part", encoding="utf-8")
    nested = source / "node_modules" / "pkg"
    nested.mkdir(parents=True)
    (nested / "index.js").write_text("junk", encoding="utf-8")
    pycache = source / "__pycache__"
    pycache.mkdir()
    (pycache / "mod.pyc").write_bytes(b"junk")

    dest = tmp_path / "backups"
    logger = _logger(tmp_path)
    try:
        _run(source, dest, None, logger)
    finally:
        logger.close()

    snap = _snapshots(dest)[0]
    meta = snapshot_meta.read_snapshot_meta(snap)
    assert meta["skipped_large_files"] == 1
    assert meta["skipped_large_paths"] == ["big.bin"]
    assert meta["skipped_excluded_files"] >= 3
    assert not (snap / "big.bin").exists()
    assert not (snap / "draft.tmp").exists()
    assert not (snap / "node_modules").exists()
    assert (snap / "keep.txt").exists()
    assert meta["file_count"] == 1


def test_low_disk_aborts_without_crashing(tmp_path, monkeypatch):
    _guardrails(monkeypatch, min_free_disk_mb=1024)
    monkeypatch.setattr(
        backup_agent.shutil, "disk_usage",
        lambda _path: DiskUsage(10 ** 9, 10 ** 9, 1024),
    )
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.txt").write_text("hello", encoding="utf-8")
    dest = tmp_path / "backups"
    db = _fresh_db(tmp_path)
    logger = _logger(tmp_path)
    try:
        prev, copied, _, _ = _run(source, dest, None, logger, db_path=str(db))
    finally:
        logger.close()
    assert copied == 0
    assert _snapshots(dest) == []
    assert state_store.get_setting(
        str(db), "backup_last_check_result") == "low_disk"


# ---------------------------------------------------------------------------
# API: listing, pin, cleanup, delete
# ---------------------------------------------------------------------------

def _api_client(tmp_path, monkeypatch, guardrails=None):
    db = _fresh_db(tmp_path)
    dest = tmp_path / "vault"
    dest.mkdir()
    monkeypatch.setattr(api, "DB_PATH", str(db))
    monkeypatch.setattr(api, "get_backup_destination", lambda: dest)
    monkeypatch.setattr(api, "get_backup_guardrails",
                        lambda: dict(guardrails or DEFAULT_GUARDRAILS))
    api.app.config.update(TESTING=True)
    return api.app.test_client(), db, dest


def _make_snapshot(dest, name, content=b"data", pinned=False):
    snap = dest / name
    snap.mkdir()
    (snap / "file.txt").write_bytes(content)
    snapshot_meta.write_snapshot_meta(snap, {
        "created_at": "2026-01-01T00:00:00+00:00",
        "file_count": 1,
        "logical_bytes": len(content),
        "copied_bytes": len(content),
        "hardlinked_files": 0,
        "copied_files": 1,
        "skipped_large_files": 0,
        "skipped_excluded_files": 0,
        "skipped_locked_files": 0,
        "pinned": pinned,
    })
    return snap


def test_api_backups_reports_storage_and_skips(tmp_path, monkeypatch):
    client, _db, dest = _api_client(tmp_path, monkeypatch)
    _make_snapshot(dest, "backup_20260101_000000", b"abcd")
    _make_snapshot(dest, "backup_20260102_000000", b"abcdef")

    data = client.get("/api/backups").get_json()
    assert len(data["backups"]) == 2
    assert data["total_unique_bytes"] == 10
    assert data["total_logical_bytes"] == 10
    assert data["storage_soft_cap_mb"] == 5120
    assert data["over_storage_cap"] is False
    assert "last_checked_at" in data and "last_check_result" in data
    first = data["backups"][0]
    assert "logical_bytes" in first
    assert "unique_bytes" in first
    assert "hardlinked_files" in first
    assert "skipped_large_files" in first
    assert "pinned" in first


def test_api_pin_and_cleanup_rules(tmp_path, monkeypatch):
    client, db, dest = _api_client(tmp_path, monkeypatch)
    _make_snapshot(dest, "backup_20260101_000000")
    _make_snapshot(dest, "backup_20260102_000000")
    _make_snapshot(dest, "backup_20260103_000000")

    res = client.post("/api/backups/backup_20260101_000000/pin")
    assert res.status_code == 200
    assert res.get_json()["pinned"] is True

    # Pinned snapshots cannot be deleted or cleaned up.
    assert client.delete(
        "/api/backups/backup_20260101_000000").status_code == 409
    res = client.post("/api/backups/cleanup",
                      json={"snapshot_ids": ["backup_20260101_000000"]})
    assert res.status_code == 409

    # Unpin then clean up one snapshot explicitly.
    res = client.post("/api/backups/backup_20260101_000000/pin")
    assert res.get_json()["pinned"] is False
    res = client.post("/api/backups/cleanup",
                      json={"snapshot_ids": ["backup_20260101_000000"]})
    assert res.status_code == 200
    assert res.get_json()["deleted"] == ["backup_20260101_000000"]
    assert not (dest / "backup_20260101_000000").exists()

    # The final remaining snapshot must not be deleted.
    client.post("/api/backups/cleanup",
                json={"snapshot_ids": ["backup_20260102_000000"]})
    assert client.delete(
        "/api/backups/backup_20260103_000000").status_code == 409
    assert (dest / "backup_20260103_000000").exists()


def test_api_cleanup_blocked_by_backup_lock(tmp_path, monkeypatch):
    client, db, dest = _api_client(tmp_path, monkeypatch)
    _make_snapshot(dest, "backup_20260101_000000")
    _make_snapshot(dest, "backup_20260102_000000")
    state_store.set_backup_lock(str(db), True, "canary")

    assert client.delete(
        "/api/backups/backup_20260101_000000").status_code == 423
    res = client.post("/api/backups/cleanup",
                      json={"snapshot_ids": ["backup_20260101_000000"]})
    assert res.status_code == 423
    assert (dest / "backup_20260101_000000").exists()


def test_api_delete_rejects_path_traversal(tmp_path, monkeypatch):
    client, _db, dest = _api_client(tmp_path, monkeypatch)
    _make_snapshot(dest, "backup_20260101_000000")
    res = client.delete("/api/backups/..%5C..%5Cescape")
    assert res.status_code in (400, 404)
