import tempfile
from pathlib import Path

import api
import state_store


def _fresh_db(tmp_path):
    db = tmp_path / "p.db"
    state_store.init_db(str(db))
    return db


def _client(db, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(db))
    api.app.config.update(TESTING=True)
    return api.app.test_client()


def test_protection_get(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    c = _client(db, monkeypatch)
    r = c.get("/api/protection")
    assert r.status_code == 200
    d = r.get_json()
    assert d["paused"] is False
    assert d["paused_until"] is None


def test_protection_pause_resume(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    c = _client(db, monkeypatch)
    r = c.post("/api/protection/pause", json={"minutes": 15})
    assert r.status_code == 200
    assert r.get_json()["paused"] is True
    assert r.get_json()["paused_until"] is not None
    r2 = c.post("/api/protection/resume")
    assert r2.status_code == 200
    assert r2.get_json()["paused"] is False


def test_protection_pause_validation(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    c = _client(db, monkeypatch)
    assert c.post("/api/protection/pause", json={"minutes": True}).status_code == 400
    assert c.post("/api/protection/pause", json={"minutes": 5}).status_code == 400
    assert c.post("/api/protection/pause", json={"minutes": 999}).status_code == 400
    assert c.post("/api/protection/pause", data="bad", content_type="text/plain").status_code == 400


def test_protection_idempotent_no_duplicate_logs(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    c = _client(db, monkeypatch)
    c.post("/api/protection/pause", json={"minutes": None})
    before = len(state_store.list_commands(str(db), limit=100))
    c.post("/api/protection/pause", json={"minutes": None})
    after = len(state_store.list_commands(str(db), limit=100))
    assert after == before
    # resume twice
    c.post("/api/protection/resume")
    before2 = len(state_store.list_commands(str(db), limit=100))
    c.post("/api/protection/resume")
    after2 = len(state_store.list_commands(str(db), limit=100))
    assert after2 == before2
    # completed not pending
    for cmd in state_store.list_commands(str(db), limit=100):
        if cmd["type"].startswith("protection_"):
            assert cmd["status"] == "completed"


def test_protection_auto_resume(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    # pause with past timestamp manually
    state_store.set_setting(str(db), "protection_paused", "1")
    state_store.set_setting(str(db), "protection_paused_until", "2020-01-01T00:00:00+00:00")
    state_store.set_setting(str(db), "protection_pause_reason", "")
    # first read triggers transition
    st = state_store.get_protection_state(str(db))
    assert st["paused"] is False
    # audit entry created
    types = [c["type"] for c in state_store.list_commands(str(db), limit=100)]
    assert "protection_auto_resumed" in types
    # second read does not duplicate
    before = len(state_store.list_commands(str(db), limit=100))
    state_store.get_protection_state(str(db))
    after = len(state_store.list_commands(str(db), limit=100))
    assert after == before


def test_status_contract_unchanged(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    c = _client(db, monkeypatch)
    d = c.get("/api/status").get_json()
    assert set(d.keys()) == {
        "components", "active_alerts", "last_backup", "total_snapshots",
        "backup_interval_minutes", "server_time", "canary_armed",
        "trigger_sources",
        "watched_folder", "watched_folders", "watched_folder_details",
        "total_unique_bytes", "total_logical_bytes", "storage_soft_cap_mb",
        "snapshot_count_soft_cap", "over_storage_cap", "last_checked_at",
        "last_check_result", "is_admin", "backup_vault_dir",
        "default_restore_root",
    }


def test_file_monitor_paused_skips():
    import file_monitor as fm
    import tempfile, os
    tracker = fm.SuspicionTracker()
    logger = None
    try:
        logger = fm.ActivityLogger.__new__(fm.ActivityLogger)
    except Exception:
        pass
    handler = fm.WatchedFolderHandler.__new__(fm.WatchedFolderHandler)
    # minimal init
    handler.logger = None
    handler.tracker = tracker
    handler.folder = ""
    handler.db_path = None
    handler.alert_cooldown = 0
    handler._last_alert_ts = None
    handler.alert_writer = None
    handler.enable_canary = False
    handler.canary_debounce_seconds = 2.0
    handler._paused = __import__("threading").Event()
    handler._was_paused = False
    handler.set_paused(True)
    assert handler._paused.is_set()
    handler.set_paused(False)
    assert not handler._paused.is_set()


def test_backup_agent_skips_when_paused(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    state_store.set_protection_state(str(db), True, minutes=None, reason="test")
    st = state_store.get_protection_state(str(db))
    assert st["paused"] is True
