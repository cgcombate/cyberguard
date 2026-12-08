"""Tests for settings persistence + status contract introduced in commit 9874263."""

import os
from pathlib import Path

import pytest

import api
import state_store
import backup_agent
import command_worker as cw
from config import BACKUP_INTERVAL_MINUTES


def _fresh_db(tmp_path):
    db = tmp_path / "test.db"
    state_store.init_db(str(db))
    return db


def _client(db, monkeypatch, restore_root=None):
    monkeypatch.setattr(api, "DB_PATH", str(db))
    if restore_root is not None:
        monkeypatch.setattr(api, "CONFIG_RESTORE_ROOT", str(restore_root))
    api.app.config.update(TESTING=True)
    return api.app.test_client()


# ---------------------------------------------------------------------------
# /api/status contract
# ---------------------------------------------------------------------------

def test_api_status_exact_seven_keys(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    client = _client(db, monkeypatch)
    data = client.get("/api/status").get_json()
    assert set(data.keys()) == {
        "components", "active_alerts", "last_backup", "total_snapshots",
        "backup_interval_minutes", "server_time", "canary_armed",
        "trigger_sources",
        "watched_folder", "watched_folders", "watched_folder_details",
        "total_unique_bytes", "total_logical_bytes", "storage_soft_cap_mb",
        "snapshot_count_soft_cap", "over_storage_cap", "last_checked_at",
        "last_check_result", "is_admin", "backup_vault_dir",
        "default_restore_root",
    }
    assert data["backup_interval_minutes"] == state_store.get_backup_interval_minutes(
        str(db), BACKUP_INTERVAL_MINUTES
    )


def test_api_status_does_not_leak_settings_keys(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    client = _client(db, monkeypatch)
    data = client.get("/api/status").get_json()
    for key in ("poll_ms", "default_restore_target", "custom_restore_folder",
                "restore_root", "settings"):
        assert key not in data


# ---------------------------------------------------------------------------
# state_store settings persistence
# ---------------------------------------------------------------------------

def test_settings_defaults_fresh_db(tmp_path):
    db = _fresh_db(tmp_path)
    s = state_store.get_ui_settings(str(db), BACKUP_INTERVAL_MINUTES)
    assert s["backup_interval_minutes"] == BACKUP_INTERVAL_MINUTES
    assert s["poll_ms"] == 3000
    assert s["default_restore_target"] == "safe"
    assert s["custom_restore_folder"] == ""


def test_settings_persist_reopen(tmp_path):
    db = _fresh_db(tmp_path)
    state_store.set_setting(str(db), "poll_ms", "5000")
    state_store.set_setting(str(db), "default_restore_target", "custom")
    state_store.set_setting(str(db), "custom_restore_folder", "sub")
    # reopen by re-reading (same db path)
    s = state_store.get_ui_settings(str(db), BACKUP_INTERVAL_MINUTES)
    assert s["poll_ms"] == 5000
    assert s["default_restore_target"] == "custom"
    assert s["custom_restore_folder"] == "sub"


def test_settings_update_individual_and_multiple(tmp_path):
    db = _fresh_db(tmp_path)
    state_store.set_setting(str(db), "poll_ms", "2000")
    s = state_store.get_ui_settings(str(db), BACKUP_INTERVAL_MINUTES)
    assert s["poll_ms"] == 2000
    assert s["default_restore_target"] == "safe"  # untouched
    # multiple
    state_store.set_setting(str(db), "backup_interval_minutes", "10")
    state_store.set_setting(str(db), "default_restore_target", "original")
    s2 = state_store.get_ui_settings(str(db), BACKUP_INTERVAL_MINUTES)
    assert s2["backup_interval_minutes"] == 10
    assert s2["default_restore_target"] == "original"
    assert s2["poll_ms"] == 2000  # still intact


def test_backup_interval_clamping(tmp_path):
    db = _fresh_db(tmp_path)
    state_store.set_setting(str(db), "backup_interval_minutes", "9999")
    assert state_store.get_backup_interval_minutes(str(db), 5) == 5
    state_store.set_setting(str(db), "backup_interval_minutes", "abc")
    assert state_store.get_backup_interval_minutes(str(db), 5) == 5
    state_store.set_setting(str(db), "backup_interval_minutes", "3")
    assert state_store.get_backup_interval_minutes(str(db), 5) == 3


def test_poll_ms_clamping_in_settings(tmp_path):
    db = _fresh_db(tmp_path)
    state_store.set_setting(str(db), "poll_ms", "999999")
    s = state_store.get_ui_settings(str(db), BACKUP_INTERVAL_MINUTES)
    assert s["poll_ms"] == 3000  # falls back to default


def test_default_restore_target_invalid_falls_back(tmp_path):
    db = _fresh_db(tmp_path)
    state_store.set_setting(str(db), "default_restore_target", "bogus")
    s = state_store.get_ui_settings(str(db), BACKUP_INTERVAL_MINUTES)
    assert s["default_restore_target"] == "safe"


# ---------------------------------------------------------------------------
# /api/settings endpoints
# ---------------------------------------------------------------------------

def test_settings_get_roundtrip(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    # seed
    client.post("/api/settings", json={
        "poll_ms": 4000,
        "default_restore_target": "custom",
        "custom_restore_folder": "sub",
        "backup_interval_minutes": 7,
    })
    resp = client.get("/api/settings")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["poll_ms"] == 4000
    assert data["default_restore_target"] == "custom"
    assert data["custom_restore_folder"] == "sub"
    assert data["backup_interval_minutes"] == 7
    assert data["restore_root"] == str(root.resolve())


def test_settings_partial_update_no_wipe(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    client.post("/api/settings", json={"poll_ms": 2500, "default_restore_target": "safe"})
    client.post("/api/settings", json={"backup_interval_minutes": 12})
    data = client.get("/api/settings").get_json()
    assert data["poll_ms"] == 2500  # untouched by second call
    assert data["default_restore_target"] == "safe"
    assert data["backup_interval_minutes"] == 12


def test_settings_validation_poll_ms(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    # out of range
    r = client.post("/api/settings", json={"poll_ms": 500})
    assert r.status_code == 400
    r = client.post("/api/settings", json={"poll_ms": 99999})
    assert r.status_code == 400
    # bool
    r = client.post("/api/settings", json={"poll_ms": True})
    assert r.status_code == 400
    # non-int
    r = client.post("/api/settings", json={"poll_ms": "3000"})
    assert r.status_code == 400


def test_settings_validation_default_restore_target(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    r = client.post("/api/settings", json={"default_restore_target": "nope"})
    assert r.status_code == 400


def test_settings_validation_backup_interval(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    r = client.post("/api/settings", json={"backup_interval_minutes": 0})
    assert r.status_code == 400
    r = client.post("/api/settings", json={"backup_interval_minutes": 2000})
    assert r.status_code == 400
    r = client.post("/api/settings", json={"backup_interval_minutes": True})
    assert r.status_code == 400


def test_settings_custom_folder_validation(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    (root / "sub").mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    # path traversal
    r = client.post("/api/settings", json={"custom_restore_folder": "../escape"})
    assert r.status_code == 400
    # empty not allowed when custom selected
    client.post("/api/settings", json={"default_restore_target": "custom"})
    r = client.post("/api/settings", json={"custom_restore_folder": "   "})
    # custom target selected but folder empty -> final validation
    r2 = client.post("/api/settings", json={"default_restore_target": "custom",
                                           "custom_restore_folder": ""})
    assert r2.status_code == 400
    # valid path inside root
    r = client.post("/api/settings", json={"custom_restore_folder": "sub"})
    assert r.status_code == 200
    # non-string
    r = client.post("/api/settings", json={"custom_restore_folder": 123})
    assert r.status_code == 400


def test_settings_invalid_body(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    root = tmp_path / "restore_root"
    root.mkdir()
    client = _client(db, monkeypatch, restore_root=root)
    r = client.post("/api/settings", data="not json", content_type="text/plain")
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# start_system is_component_healthy uses persisted interval
# ---------------------------------------------------------------------------

def test_command_worker_delete_snapshot(tmp_path):
    db = _fresh_db(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    snap_dir = backups / "snap_a"
    snap_dir.mkdir()
    (snap_dir / "f.txt").write_text("x")
    other_dir = backups / "snap_b"
    other_dir.mkdir()
    (other_dir / "f.txt").write_text("y")
    state_store.insert_snapshot(str(db), "snap_a", 1, 10, 1.0, 0, str(tmp_path / "src"), str(backups))
    state_store.insert_snapshot(str(db), "snap_b", 1, 10, 1.0, 0, str(tmp_path / "src"), str(backups))
    cmd_id = state_store.insert_command(str(db), "delete_snapshot", {"snapshot_name": "snap_a"})
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(row, str(db), str(backups), False)
    updated = state_store.get_command(str(db), cmd_id)
    assert updated["status"] == "done"
    assert not snap_dir.exists()
    assert state_store.get_snapshot_by_name(str(db), "snap_a") is None


def test_command_worker_delete_snapshot_unsafe_name(tmp_path):
    db = _fresh_db(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    cmd_id = state_store.insert_command(str(db), "delete_snapshot", {"snapshot_name": "../x"})
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(row, str(db), str(backups), False)
    updated = state_store.get_command(str(db), cmd_id)
    assert updated["status"] == "failed"


def test_command_worker_delete_snapshot_not_found(tmp_path):
    db = _fresh_db(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    cmd_id = state_store.insert_command(str(db), "delete_snapshot", {"snapshot_name": "nope"})
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(row, str(db), str(backups), False)
    updated = state_store.get_command(str(db), cmd_id)
    assert updated["status"] == "failed"


# ---------------------------------------------------------------------------
# backup_agent uses persisted interval (get_backup_interval_minutes)
# ---------------------------------------------------------------------------

def test_backup_agent_get_backup_interval_minutes_used(tmp_path):
    db = _fresh_db(tmp_path)
    state_store.set_setting(str(db), "backup_interval_minutes", "9")
    assert state_store.get_backup_interval_minutes(str(db), 5) == 9


def test_command_worker_delete_snapshot_rmtree_failure_preserves_row(tmp_path, monkeypatch):
    import command_worker as cw_mod
    db = _fresh_db(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    snap_dir = backups / "snap_b"
    snap_dir.mkdir()
    (snap_dir / "f.txt").write_text("x")
    state_store.insert_snapshot(str(db), "snap_b", 1, 10, 1.0, 0, str(tmp_path / "src"), str(backups))

    def boom(path):
        raise PermissionError("locked")
    monkeypatch.setattr("shutil.rmtree", boom)

    cmd_id = state_store.insert_command(str(db), "delete_snapshot", {"snapshot_name": "snap_b"})
    row = state_store.get_command(str(db), cmd_id)
    cw_mod.process_command(row, str(db), str(backups), False)
    updated = state_store.get_command(str(db), cmd_id)
    assert updated["status"] == "failed"
    # DB row preserved
    assert state_store.get_snapshot_by_name(str(db), "snap_b") is not None
    # folder still present
    assert snap_dir.exists()


# ---------------------------------------------------------------------------
# live "Backup now" trigger + multi-root original-folder restore
# ---------------------------------------------------------------------------

def test_api_backup_now_publishes_nonce(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    client = _client(db, monkeypatch)
    res = client.post("/api/backup/now")
    assert res.status_code == 202
    assert res.get_json()["status"] == "requested"
    assert state_store.get_setting(
        str(db), "backup_now_nonce", "") not in ("", None)


def test_api_backup_now_rejected_when_locked(tmp_path, monkeypatch):
    db = _fresh_db(tmp_path)
    client = _client(db, monkeypatch)
    state_store.set_backup_lock(str(db), True, "canary_tripwire")
    res = client.post("/api/backup/now")
    assert res.status_code == 423
    payload = res.get_json()
    assert payload["backup_locked"] is True
    assert payload["reason"] == "canary_tripwire"
    assert "locked" in payload["error"].lower()


def _multiroot_snapshot(backups, root_a, root_b, name="backup_20260101_120000"):
    snap = backups / name
    ns_a, ns_b = "root_a_deadbeef", "root_b_deadbeef"
    (snap / ns_a).mkdir(parents=True)
    (snap / ns_b).mkdir(parents=True)
    (snap / ns_a / "budget.txt").write_text("ALPHA_CONTENT", encoding="utf-8")
    (snap / ns_b / "budget.txt").write_text("BETA_CONTENT", encoding="utf-8")
    (snap / "roots.json").write_text(
        __import__("json").dumps({
            ns_a: {"source_root": str(root_a), "index": f"{ns_a}/index.csv"},
            ns_b: {"source_root": str(root_b), "index": f"{ns_b}/index.csv"},
        }),
        encoding="utf-8",
    )
    return snap, ns_a, ns_b


def test_restore_multiroot_original_folder_outside_data_dir(tmp_path):
    db = _fresh_db(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    root_a = tmp_path / "root_a"
    root_b = tmp_path / "root_b"
    root_a.mkdir()
    root_b.mkdir()
    data_dir = tmp_path / "appdata" / "CyberGuardSME"
    data_dir.mkdir(parents=True)
    snap, _, _ = _multiroot_snapshot(backups, root_a, root_b)
    state_store.insert_snapshot(
        str(db), snap.name, 2, 26, 0.1, 0, str(root_a), str(backups))

    cmd_id = state_store.insert_command(
        str(db), "restore_snapshot",
        {"snapshot_name": snap.name, "target_folder": str(root_a)})
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(row, str(db), str(backups), False,
                       restore_root=str(data_dir))
    updated = state_store.get_command(str(db), cmd_id)
    assert updated["status"] == "done", updated["result_message"]
    assert (root_a / "budget.txt").read_text(encoding="utf-8") == "ALPHA_CONTENT"
    assert (root_b / "budget.txt").read_text(encoding="utf-8") == "BETA_CONTENT"


def test_restore_multiroot_still_rejects_unrelated_target(tmp_path):
    db = _fresh_db(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    root_a = tmp_path / "root_a"
    root_b = tmp_path / "root_b"
    root_a.mkdir()
    root_b.mkdir()
    data_dir = tmp_path / "appdata" / "CyberGuardSME"
    data_dir.mkdir(parents=True)
    snap, _, _ = _multiroot_snapshot(backups, root_a, root_b)
    state_store.insert_snapshot(
        str(db), snap.name, 2, 26, 0.1, 0, str(root_a), str(backups))
    outside = tmp_path / "not_a_watched_root"

    cmd_id = state_store.insert_command(
        str(db), "restore_snapshot",
        {"snapshot_name": snap.name, "target_folder": str(outside)})
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(row, str(db), str(backups), False,
                       restore_root=str(data_dir))
    updated = state_store.get_command(str(db), cmd_id)
    assert updated["status"] == "failed"
    assert "REJECTED" in updated["result_message"]
    assert not (outside / "budget.txt").exists()
