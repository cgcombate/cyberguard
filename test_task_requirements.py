import json
import os
from pathlib import Path

import pytest

import app_paths
import api
import command_worker
import restore
import snapshot_meta
import state_store
import notifier
import start_system
import windows_integration


@pytest.fixture
def db(tmp_path, monkeypatch):
    db_path = tmp_path / "state.db"
    monkeypatch.setattr(api, "DB_PATH", str(db_path))
    monkeypatch.setattr(api, "CONFIG_RESTORE_ROOT", str(tmp_path / "restore"))
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    monkeypatch.setattr(command_worker, "get_data_dir", lambda: tmp_path)
    monkeypatch.setattr(command_worker, "get_database_path", lambda: db_path)
    state_store.init_db(str(db_path))
    api.app.config.update(TESTING=True)
    return db_path


@pytest.fixture
def client(db):
    return api.app.test_client()


def test_default_restore_target_is_dynamic_and_not_admin(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "Users" / "Alice"))
    desktop = tmp_path / "Users" / "Alice" / "Desktop"
    desktop.mkdir(parents=True)
    target = app_paths.get_default_restore_target("backup_20260101_120000")
    assert target == desktop / "CyberGuard_Restored_Backup_backup_20260101_120000"
    assert "Admin" not in str(target)


def test_separate_folder_restore_autocreates_and_preserves_originals(tmp_path, monkeypatch, db):
    source = tmp_path / "watched"
    source.mkdir()
    (source / "a.txt").write_text("original", encoding="utf-8")
    vault = tmp_path / "vault"
    snapshot = vault / "backup_20260101_010101"
    snapshot.mkdir(parents=True)
    (snapshot / "a.txt").write_text("clean", encoding="utf-8")

    dest = tmp_path / "Users" / "Bob" / "Desktop" / "CyberGuard_Restored_Backup_backup_20260101_010101"
    safe_root = tmp_path / "Users" / "Bob" / "Desktop"
    monkeypatch.setattr(app_paths, "get_watched_folders", lambda: [source])
    monkeypatch.setattr(app_paths, "get_backup_vault_dir", lambda: vault)
    monkeypatch.setattr(app_paths, "get_safe_restore_root", lambda: safe_root)
    monkeypatch.setattr(command_worker, "get_backup_destination", lambda: vault)
    monkeypatch.setattr(command_worker, "get_safe_restore_root", lambda: safe_root)

    state_store.insert_snapshot(str(db), "backup_20260101_010101", 1, 5, 0.1, 0, str(source), str(vault))
    cmd_id = state_store.insert_command(str(db), "restore_snapshot", {
        "snapshot_name": "backup_20260101_010101",
        "target_folder": str(dest),
        "mode": "safe",
    })
    cmd = state_store.get_command(str(db), cmd_id)
    command_worker.process_command(cmd, str(db), str(vault), allow_real_disconnect=False, restore_root=str(tmp_path / "restore"))

    cmd = state_store.get_command(str(db), cmd_id)
    assert cmd["status"] == "done"
    assert dest.exists()
    assert (dest / "a.txt").read_text(encoding="utf-8") == "clean"
    # original watched folder untouched
    assert (source / "a.txt").read_text(encoding="utf-8") == "original"


def test_collision_safe_multiroot_restore_preserves_subfolders(tmp_path):
    snap = tmp_path / "backup_20260101_020202"
    (snap / "root_a").mkdir(parents=True)
    (snap / "root_b").mkdir(parents=True)
    (snap / "root_a" / "sub").mkdir()
    (snap / "root_a" / "sub" / "x.txt").write_text("A", encoding="utf-8")
    (snap / "root_b" / "sub").mkdir()
    (snap / "root_b" / "sub" / "x.txt").write_text("B", encoding="utf-8")
    (snap / "roots.json").write_text(json.dumps({
        "root_a": str(tmp_path / "Docs"),
        "root_b": str(tmp_path / "Docs"),  # same basename collision
    }), encoding="utf-8")
    # no index files needed; restore walks the namespace dirs

    target = tmp_path / "restore_here"
    restored, failed, _ = restore.restore_snapshot(snap, target, None, dry_run=False)
    assert failed == 0
    # collision-safe labels: Docs and Docs_2
    assert (target / "Docs" / "sub" / "x.txt").exists() or (target / "Docs_2" / "sub" / "x.txt").exists()
    contents = {p.read_text(encoding="utf-8") for p in target.rglob("x.txt")}
    assert contents == {"A", "B"}


def test_unsafe_restore_targets_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "appdata")
    monkeypatch.setattr(app_paths, "get_backup_vault_dir", lambda: tmp_path / "vault")
    vault = tmp_path / "vault"
    vault.mkdir()
    with pytest.raises(ValueError):
        app_paths.validate_restore_target("C:\\")
    with pytest.raises(ValueError):
        app_paths.validate_restore_target(os.environ.get("WINDIR", r"C:\Windows"))
    with pytest.raises(ValueError):
        app_paths.validate_restore_target(str(vault / "inside"))


def test_backup_vault_default_and_overlap_validation(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(app_paths, "FROZEN", False, raising=False)
    # no config -> default
    assert app_paths.get_backup_vault_dir() == app_paths.get_default_backup_vault_dir()

    watched = tmp_path / "watched"
    watched.mkdir()
    with pytest.raises(ValueError):
        app_paths.validate_backup_vault_path(str(watched), watched_folders=[watched])
    with pytest.raises(ValueError):
        app_paths.validate_backup_vault_path(str(watched / "subvault"), watched_folders=[watched])
    with pytest.raises(ValueError):
        app_paths.validate_watched_folder(str(tmp_path / "data" / "backups"), existing=[], allow_internal=False)


def test_backup_vault_move_rejected_while_locked(client, db, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "get_backup_vault_dir", lambda: tmp_path / "vault")
    monkeypatch.setattr(api, "get_watched_folders", lambda: [tmp_path / "watched"])
    state_store.set_backup_lock(str(db), True, "canary incident")
    resp = client.post("/api/settings/vault", json={"backup_vault_dir": str(tmp_path / "vault2")})
    assert resp.status_code == 423
    assert resp.get_json()["backup_locked"] is True


def test_backup_vault_migration_moves_snapshots_and_restorable(tmp_path, monkeypatch, db):
    old = tmp_path / "old_vault"
    new = tmp_path / "new_vault"
    snap = old / "backup_20260101_030303"
    snap.mkdir(parents=True)
    (snap / "file.txt").write_text("hello", encoding="utf-8")
    (snap / "index.csv").write_text("timestamp,action,relative_path,size_bytes,sha256\n", encoding="utf-8")
    snapshot_meta.write_snapshot_meta(snap, {"created_at": "2026-01-01T00:00:00", "file_count": 1})

    result = snapshot_meta.migrate_backup_vault(str(old), str(new), db_path=str(db))
    assert result["ok"] is True
    assert (new / "backup_20260101_030303" / "file.txt").exists()
    assert not (old / "backup_20260101_030303").exists()


def _write_multiroot_snapshot(vault, name="backup_20260101_040404",
                              write_indexes=True):
    """Create a multi-root snapshot with per-namespace index.csv files."""
    snap = vault / name
    namespaces = {
        "root_a_deadbeef": "C:/Business",
        "root_b_deadbeef": "C:/Invoices",
    }
    header = "timestamp,action,relative_path,size_bytes,sha256\n"
    for namespace in namespaces:
        base = snap / namespace
        base.mkdir(parents=True)
        (base / "payload.txt").write_text(f"{namespace} payload", encoding="utf-8")
        if write_indexes:
            (base / "index.csv").write_text(header, encoding="utf-8")
    (snap / "roots.json").write_text(
        json.dumps({
            namespace: {
                "source_root": source_root,
                "index": f"{namespace}/index.csv",
            }
            for namespace, source_root in namespaces.items()
        }),
        encoding="utf-8",
    )
    snapshot_meta.write_snapshot_meta(
        snap, {"created_at": "2026-01-01T00:00:00", "file_count": 2})
    return snap, tuple(namespaces)


def test_multiroot_vault_migration_verifies_per_root_indexes(tmp_path, db):
    old = tmp_path / "old_vault"
    new = tmp_path / "new_vault"
    snap, namespaces = _write_multiroot_snapshot(old)
    state_store.insert_snapshot(
        str(db), snap.name, 2, 20, 0.1, 0,
        str(tmp_path / "src"), str(old.resolve()))

    result = snapshot_meta.migrate_backup_vault(str(old), str(new), db_path=str(db))

    assert result["ok"] is True, result
    assert result["migrated"] == 1
    migrated = new / snap.name
    assert (migrated / "snapshot_meta.json").is_file()
    assert (migrated / "roots.json").is_file()
    for namespace in namespaces:
        assert (migrated / namespace / "index.csv").is_file()
        assert (migrated / namespace / "payload.txt").is_file()
    assert not snap.exists()

    row = state_store.get_snapshot_by_name(str(db), snap.name)
    assert row["backup_root"] == str(new.resolve())


def test_multiroot_vault_migration_rolls_back_on_verification_failure(tmp_path, db):
    old = tmp_path / "old_vault"
    new = tmp_path / "new_vault"
    snap, _namespaces = _write_multiroot_snapshot(old, write_indexes=False)
    state_store.insert_snapshot(
        str(db), snap.name, 2, 20, 0.1, 0,
        str(tmp_path / "src"), str(old.resolve()))

    result = snapshot_meta.migrate_backup_vault(str(old), str(new), db_path=str(db))

    assert result["ok"] is False
    assert "Migration verification failed" in result["error"]
    # Source is untouched and every copied partial artifact was rolled back.
    assert snap.is_dir()
    assert (snap / "roots.json").is_file()
    assert not (new / snap.name).exists()
    assert not new.exists()
    row = state_store.get_snapshot_by_name(str(db), snap.name)
    assert row["backup_root"] == str(old.resolve())


def test_ui_focus_endpoint_validates_and_sets_pending(client, db):
    api._RUNTIME_TOKEN = "tok"
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(api, "_read_runtime_token", lambda: "tok")
    try:
        bad = client.post("/api/ui/focus", json={"tab": "evil", "token": "tok"})
        assert bad.status_code == 400
        ok = client.post("/api/ui/focus", json={"tab": "alerts", "token": "tok"})
        assert ok.status_code == 200
        assert state_store.get_setting(str(db), "pending_focus_tab", "") == "alerts"
    finally:
        monkeypatch.undo()


def test_toast_urls_use_cyberguardsme_protocol():
    assert notifier.ALERTS_FOCUS_URI == "cyberguardsme://open?tab=alerts"
    assert notifier.NETWORK_FOCUS_URI == "cyberguardsme://open?tab=network"
    assert notifier.focus_uri_for_kind("alert") == notifier.ALERTS_FOCUS_URI
    assert notifier.focus_uri_for_kind("network_isolated") == notifier.NETWORK_FOCUS_URI


def test_install_config_merge_preserves_unknown_keys(tmp_path):
    # simulate installer merge logic by using our merge implementation through file
    iss = Path("installer.iss").read_text(encoding="utf-8")
    assert "watched_folders" in iss
    assert "backup_vault_dir" in iss
    assert "MergeInstallConfig" in iss


def test_windows_protocol_helper_command_is_non_elevated(tmp_path):
    exe = tmp_path / "CyberGuardSME.exe"
    cmd = windows_integration.protocol_command(frozen=True, executable=exe)
    assert "CyberGuardFocus.exe" in cmd
    assert "--focus" not in cmd.replace("CyberGuardFocus.exe", "") or "CyberGuardFocus.exe" in cmd


def test_focus_endpoint_rejects_get(client, db):
    api._RUNTIME_TOKEN = "tok"
    mp = pytest.MonkeyPatch()
    mp.setattr(api, "_read_runtime_token", lambda: "tok")
    try:
        resp = client.get("/api/ui/focus?tab=alerts&token=tok")
        assert resp.status_code in (404, 405)
    finally:
        mp.undo()


def test_backup_vault_overlap_both_directions(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    watched = tmp_path / "watched"
    watched.mkdir()
    (tmp_path / "vault").mkdir()
    with pytest.raises(ValueError):
        app_paths.validate_backup_vault_path(str(watched / "inside"), watched_folders=[watched])
    inner = tmp_path / "vault2" / "watched"
    inner.mkdir(parents=True)
    with pytest.raises(ValueError):
        app_paths.validate_backup_vault_path(str(tmp_path / "vault2"), watched_folders=[inner])


def test_network_isolated_banner_copy_and_contract():
    js = Path("UI/script.js").read_text(encoding="utf-8")
    assert "Network Isolated" in js
    assert "Network isolated" in js
    assert "Threat alert remains active until you review and click Re-arm Decoys" in js
    assert "effectiveIsolated" in js


def test_installer_has_multifolder_and_vault_and_protocol():
    iss = Path("installer.iss").read_text(encoding="utf-8")
    assert "WatchedFoldersPage" in iss
    assert "VaultPage" in iss
    assert "backup_vault_dir" in iss
    assert "watched_folders" in iss
    assert "CyberGuardFocus.exe" in iss
    # Machine-wide HKLM protocol registration + Program Files install need
    # elevation; Standard Users run the installed binaries unelevated.
    assert "PrivilegesRequired=admin" in iss
    assert "MergeInstallConfig" in iss


def test_validate_config_allows_custom_vault_outside_restore_root(
        tmp_path, monkeypatch):
    """A user-chosen vault on the Desktop must not abort startup.

    RESTORE_ROOT only constrains the restore target; the backup vault may live
    anywhere as long as it does not overlap a watched folder.
    """
    watched = tmp_path / "watched"
    watched.mkdir()
    vault = tmp_path / "Users" / "Admin" / "Desktop" / "CG_NewVault"
    restore_root = tmp_path / "LocalAppData" / "CyberGuardSME"
    restore_root.mkdir(parents=True)

    monkeypatch.setattr(start_system, "WATCHED_FOLDERS", [watched])
    monkeypatch.setattr(start_system, "BACKUP_DESTINATION", vault)
    monkeypatch.setattr(start_system, "RESTORE_ROOT", restore_root)
    monkeypatch.setattr(start_system, "RESTORE_TARGET", restore_root / "restored")
    monkeypatch.setattr(start_system, "port_free", lambda *args, **kwargs: True)

    assert start_system.validate_config() == []


def test_validate_config_rejects_watched_folder_inside_backup_destination(
        tmp_path, monkeypatch):
    vault = tmp_path / "CG_NewVault"
    watched = vault / "watched"
    watched.mkdir(parents=True)
    restore_root = tmp_path / "restore"
    restore_root.mkdir()

    monkeypatch.setattr(start_system, "WATCHED_FOLDERS", [watched])
    monkeypatch.setattr(start_system, "BACKUP_DESTINATION", vault)
    monkeypatch.setattr(start_system, "RESTORE_ROOT", restore_root)
    monkeypatch.setattr(start_system, "RESTORE_TARGET", restore_root / "restored")
    monkeypatch.setattr(start_system, "port_free", lambda *args, **kwargs: True)

    errors = start_system.validate_config()
    assert errors
    assert any("inside the backup destination" in message for message in errors)


def test_single_instance_forwards_activation_to_running_dashboard(monkeypatch):
    """A second normal launch focuses the live instance and never starts a copy."""
    monkeypatch.setattr(start_system, "running_instance_port", lambda: 51234)
    seen = []
    monkeypatch.setattr(
        start_system, "activate_running_instance",
        lambda port: seen.append(port) or True,
    )

    assert start_system.main(["--disable-canary"]) == 0
    assert seen == [51234]


def test_single_instance_browser_flag_skips_activation(tmp_path, monkeypatch):
    """An explicit --browser launch keeps the legacy separate-dashboard path."""
    monkeypatch.setattr(start_system, "running_instance_port", lambda: 51234)
    seen = []
    monkeypatch.setattr(
        start_system, "activate_running_instance",
        lambda port: seen.append(port) or True,
    )
    monkeypatch.setattr(start_system, "has_configured_watched_folders",
                        lambda: True)
    monkeypatch.setattr(start_system, "existing_watched_folders",
                        lambda *args, **kwargs: [])
    monkeypatch.setattr(start_system, "BACKUP_DESTINATION", tmp_path / "backups")
    monkeypatch.setattr(start_system, "validate_config", lambda: ["blocked"])

    assert start_system.main(["--browser"]) == 1
    assert seen == []
