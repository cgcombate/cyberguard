"""Tests for persistent canary alert attribution and canary-armed status.

Additive feature tests: alerts gain a ``source`` column ("behavioral" /
"canary"), the monitor heartbeats a ``canary_tripwire`` component only when
canaries are enabled, and /api/status exposes a ``canary_armed`` flag while
keeping the public components list unchanged.
"""

import os
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

import api
import file_monitor as fm
import state_store
from config import BACKUP_INTERVAL_MINUTES, MONITOR_STALE_SECONDS


@pytest.fixture(autouse=True)
def _wire_state_store(monkeypatch):
    # file_monitor's writer/heartbeat helpers use the module-level state_store.
    monkeypatch.setattr(fm, "state_store", state_store)


def _fresh_db(tmp_path):
    db = tmp_path / "cg.db"
    state_store.init_db(str(db))
    return db


def _component_rows(db):
    return {row["component"]: row for row in
            state_store.get_component_statuses(str(db))}


def _set_component(db, component, state, last_seen):
    conn = state_store.connect(str(db))
    try:
        conn.execute(
            "INSERT INTO component_status (component, last_seen, state) "
            "VALUES (?, ?, ?) "
            "ON CONFLICT(component) DO UPDATE SET "
            "last_seen=excluded.last_seen, state=excluded.state",
            (component, last_seen, state),
        )
        conn.commit()
    finally:
        conn.close()


def _make_handler(tmp_path, db, enable_canary=False, writer=None):
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    tracker = fm.SuspicionTracker()
    return fm.WatchedFolderHandler(
        logger, tracker,
        folder=str(tmp_path),
        db_path=str(db),
        alert_cooldown=0.0,
        alert_writer=writer,
        enable_canary=enable_canary,
    )


CANARY_ALERT = {
    "event_count": 1,
    "window_seconds": 0,
    "distinct_extensions": 1,
    "avg_entropy": 0.0,
    "reason": "canary_tripwire",
}
BEHAVIOR_ALERT = {
    "event_count": 10,
    "window_seconds": 10,
    "distinct_extensions": 1,
    "avg_entropy": 7.9,
}


# ---------------------------------------------------------------------------
# (a) migration on a legacy database
# ---------------------------------------------------------------------------

def test_legacy_db_without_source_migrates_idempotently(tmp_path):
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        """
        CREATE TABLE alerts (
            id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at        TEXT NOT NULL,
            folder             TEXT NOT NULL,
            event_count        INTEGER NOT NULL,
            window_seconds     INTEGER NOT NULL,
            distinct_extensions INTEGER NOT NULL,
            avg_entropy        REAL NOT NULL,
            status             TEXT NOT NULL DEFAULT 'active',
            resolved_at        TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO alerts "
        "(detected_at, folder, event_count, window_seconds, "
        " distinct_extensions, avg_entropy, status) "
        "VALUES ('2026-01-01T00:00:00.000+00:00', 'legacy', 10, 10, 1, 7.9, 'active')"
    )
    conn.commit()
    conn.close()

    state_store.init_db(str(db))
    state_store.init_db(str(db))  # idempotent: must not add a second column

    conn = state_store.connect(str(db))
    try:
        columns = [row["name"] for row in
                   conn.execute("PRAGMA table_info(alerts)").fetchall()]
    finally:
        conn.close()
    assert columns.count("source") == 1

    alerts = state_store.get_alerts(str(db))
    assert len(alerts) == 1
    assert alerts[0]["source"] == "behavioral"

    # The pre-existing positional call style still works and defaults.
    row_id, _retries = state_store.insert_alert(
        str(db), "new", 10, 10, 1, 7.9)
    assert row_id == 2
    assert state_store.get_alerts(str(db))[0]["source"] == "behavioral"


# ---------------------------------------------------------------------------
# (b) insert_alert source handling
# ---------------------------------------------------------------------------

def test_insert_alert_source_default_explicit_and_invalid(tmp_path):
    db = _fresh_db(tmp_path)

    state_store.insert_alert(str(db), "default", 10, 10, 1, 7.9)
    state_store.insert_alert(str(db), "canary", 1, 0, 1, 0.0, source="canary")

    by_folder = {a["folder"]: a for a in state_store.get_alerts(str(db))}
    assert by_folder["default"]["source"] == "behavioral"
    assert by_folder["canary"]["source"] == "canary"

    with pytest.raises(ValueError):
        state_store.insert_alert(
            str(db), "bad", 1, 0, 1, 0.0, source="bogus")


# ---------------------------------------------------------------------------
# (c) real _maybe_alert + _AlertWriter path persists the right sources
# ---------------------------------------------------------------------------

def test_maybe_alert_persists_canary_then_behavioral(tmp_path):
    db = _fresh_db(tmp_path)
    writer = fm._AlertWriter(str(db))
    handler = _make_handler(tmp_path, db, writer=writer)
    try:
        handler._maybe_alert(CANARY_ALERT, force=True)
        handler._maybe_alert(BEHAVIOR_ALERT, force=False)
    finally:
        writer.close()

    alerts = state_store.get_alerts(str(db))
    assert {(a["event_count"], a["source"]) for a in alerts} == {
        (1, "canary"), (10, "behavioral")}


def test_maybe_alert_persists_behavioral_then_canary(tmp_path):
    db = _fresh_db(tmp_path)
    writer = fm._AlertWriter(str(db))
    handler = _make_handler(tmp_path, db, writer=writer)
    try:
        handler._maybe_alert(BEHAVIOR_ALERT, force=False)
        handler._maybe_alert(CANARY_ALERT, force=True)
    finally:
        writer.close()

    alerts = state_store.get_alerts(str(db))
    assert {(a["event_count"], a["source"]) for a in alerts} == {
        (1, "canary"), (10, "behavioral")}


# ---------------------------------------------------------------------------
# (d) / (f) canary heartbeat: armed, disabled, and nothing when off
# ---------------------------------------------------------------------------

def test_canary_heartbeat_armed_then_disabled(tmp_path):
    db = _fresh_db(tmp_path)
    watch = tmp_path / "watch"
    watch.mkdir()
    handler = _make_handler(watch, db, enable_canary=True)
    try:
        fm.write_canary_heartbeat(str(db), handler)
        rows = _component_rows(db)
        assert rows["canary_tripwire"]["state"] == "armed"

        # Remove every deployed decoy from disk: next heartbeat is disabled.
        for path in list(handler._canary_baseline):
            os.remove(path)
        fm.write_canary_heartbeat(str(db), handler)
        rows = _component_rows(db)
        assert rows["canary_tripwire"]["state"] == "disabled"
    finally:
        handler.logger.close()


def test_canary_heartbeat_writes_nothing_when_off(tmp_path):
    db = _fresh_db(tmp_path)
    watch = tmp_path / "watch"
    watch.mkdir()
    handler = _make_handler(watch, db, enable_canary=False)
    try:
        fm.write_canary_heartbeat(str(db), handler)
    finally:
        handler.logger.close()

    assert "canary_tripwire" not in _component_rows(db)
    assert state_store.get_alerts(str(db)) == []


# ---------------------------------------------------------------------------
# (e) API surface
# ---------------------------------------------------------------------------

def _client(db, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(db))
    api.app.config.update(TESTING=True)
    return api.app.test_client()


def test_api_alerts_exposes_source(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    state_store.insert_alert(str(db), "default", 10, 10, 1, 7.9)
    state_store.insert_alert(str(db), "canary", 1, 0, 1, 0.0, source="canary")

    data = _client(db, monkeypatch).get("/api/alerts").get_json()
    assert data["alerts"]
    assert all("source" in alert for alert in data["alerts"])
    assert {a["folder"]: a["source"] for a in data["alerts"]} == {
        "default": "behavioral", "canary": "canary"}


def test_api_status_armed_true_and_components_unchanged(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    state_store.heartbeat(str(db), "canary_tripwire", "armed")
    state_store.heartbeat(str(db), "file_monitor", "monitoring")

    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["canary_armed"] is True
    components = [c["component"] for c in data["components"]]
    assert "canary_tripwire" not in components
    assert "file_monitor" in components
    assert set(data.keys()) == {
        "components",
        "active_alerts",
        "last_backup",
        "total_snapshots",
        "backup_interval_minutes",
        "server_time",
        "canary_armed",
        "trigger_sources",
        "watched_folder",
        "watched_folders",
        "watched_folder_details",
        "total_unique_bytes",
        "total_logical_bytes",
        "storage_soft_cap_mb",
        "snapshot_count_soft_cap",
        "over_storage_cap",
        "last_checked_at",
        "last_check_result",
        "is_admin",
        "backup_vault_dir",
        "default_restore_root",
    }
    assert data["backup_interval_minutes"] == BACKUP_INTERVAL_MINUTES
    assert data["active_alerts"] == 0
    assert set(data["trigger_sources"]) == {
        "canary_decoy", "hash_heartbeat", "rename_burst", "entropy_burst",
    }


def test_api_status_armed_false_when_disabled(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    state_store.heartbeat(str(db), "canary_tripwire", "disabled")
    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["canary_armed"] is False


def test_api_status_armed_false_when_missing(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["canary_armed"] is False


def test_api_status_armed_false_when_stale(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    stale = (
        datetime.now(timezone.utc)
        - timedelta(seconds=MONITOR_STALE_SECONDS + 5)
    ).isoformat(timespec="milliseconds")
    _set_component(db, "canary_tripwire", "armed", stale)
    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["canary_armed"] is False


def test_api_status_armed_true_at_fresh_boundary(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    fresh = (
        datetime.now(timezone.utc)
        - timedelta(seconds=MONITOR_STALE_SECONDS - 5)
    ).isoformat(timespec="milliseconds")
    _set_component(db, "canary_tripwire", "armed", fresh)
    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["canary_armed"] is True
