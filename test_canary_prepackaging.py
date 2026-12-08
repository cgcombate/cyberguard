import json
import os, sys, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import state_store, canary, windows_integration
import file_monitor as fm
import app_paths
from app_paths import get_watched_folder
from file_monitor import WatchedFolderHandler, ActivityLogger, SuspicionTracker


def _db(tmp_path):
    p = str(tmp_path / "cg.db")
    state_store.init_db(p)
    return p


def test_default_on():
    import start_system
    assert start_system.CANARY_ENABLED is True


def test_backup_lock_and_unlock(tmp_path):
    db = _db(tmp_path)
    assert state_store.get_backup_lock(db)["backup_locked"] is False
    state_store.set_backup_lock(db, True, "canary_tripwire")
    assert state_store.get_backup_lock(db)["backup_locked"] is True
    state_store.set_backup_lock(db, False, "")
    assert state_store.get_backup_lock(db)["backup_locked"] is False


def test_rearm_clears_baselines(tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    db = _db(tmp_path)
    state_store.upsert_canary_baseline(db, str(watch / "old"), "a" * 64)
    assert len(state_store.get_canary_baselines(db)) == 1
    baselines = canary.rearm_canaries(watch, db_path=db)
    assert baselines
    assert len(state_store.get_canary_baselines(db)) == len(baselines)


def test_focus_tab_parse():
    assert windows_integration.parse_focus_tab(
        ["--focus", "cyberguardsme://open?tab=alerts"]) == "alerts"
    assert windows_integration.parse_focus_tab(
        ["--focus", "cyberguardsme://open?tab=network"]) == "network"
    # A deep link without an explicit tab falls back to the Alerts default.
    assert windows_integration.parse_focus_tab(
        ["--focus", "cyberguardsme://open"]) == "alerts"
    assert windows_integration.parse_focus_tab(
        ["--focus", "cyberguardsme://open?tab=bogus"]) is None


def test_canary_settings_http_round_trip(tmp_path, monkeypatch):
    import api
    db = _db(tmp_path)
    monkeypatch.setattr(api, "DB_PATH", db)
    # Keep the mirrored auto_isolate_network setting inside the test sandbox.
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    api.app.config.update(TESTING=True)
    client = api.app.test_client()

    res = client.post("/api/canary/settings",
                      json={"auto_isolate_on_canary": True})
    assert res.status_code == 200
    assert res.get_json()["auto_isolate_on_canary"] is True
    assert client.get("/api/canary/status").get_json()[
        "auto_isolate_on_canary"] is True

    res = client.post("/api/canary/settings",
                      json={"auto_isolate_on_canary": False})
    assert res.status_code == 200
    assert res.get_json()["auto_isolate_on_canary"] is False
    assert client.get("/api/canary/status").get_json()[
        "auto_isolate_on_canary"] is False


def test_canary_settings_rejects_double_encoded_body(tmp_path, monkeypatch):
    # Regression guard for the snap-back bug: the UI must send an object
    # (fetchJson stringifies it once), never a pre-stringified string.
    import api
    db = _db(tmp_path)
    monkeypatch.setattr(api, "DB_PATH", db)
    api.app.config.update(TESTING=True)
    client = api.app.test_client()

    import json
    res = client.post(
        "/api/canary/settings", data=json.dumps(
            json.dumps({"auto_isolate_on_canary": True})),
        content_type="application/json")
    assert res.status_code == 400


def test_canary_rearm_never_doubles_decoy_count(tmp_path, monkeypatch):
    import api

    watch = tmp_path / "watch"
    watch.mkdir()
    db = _db(tmp_path)
    monkeypatch.setattr(api, "DB_PATH", db)
    monkeypatch.setattr(api, "CONFIG_WATCHED_FOLDERS", [watch])
    monkeypatch.setattr(api, "CONFIG_WATCHED_FOLDER", str(watch))
    monkeypatch.setattr(fm, "state_store", state_store)
    api.app.config.update(TESTING=True)
    client = api.app.test_client()

    logger = ActivityLogger(str(tmp_path / "activity.csv"))
    handler = WatchedFolderHandler(
        logger, SuspicionTracker(), folder=str(watch), db_path=str(db),
        enable_canary=True, canary_debounce_seconds=0.0)
    try:
        resp = client.post("/api/canary/rearm")
        assert resp.status_code == 200
        first = resp.get_json()
        assert first["decoy_count"] == 3, first

        # Mixed-case / relative spellings must resolve to one canonical key.
        mixed_key = handler._norm_path("!00_CG_Canary_Payroll.XLSX")
        digest = canary.expected_sha256("!00_CG_Canary_Payroll.XLSX")
        state_store.upsert_canary_baseline(db, mixed_key, digest)
        assert state_store.get_canary_baseline(db, mixed_key)["sha256"] == digest
        state_store.delete_canary_baseline(db, mixed_key)

        # The monitor's re-arm nonce reload must not deploy again (which used
        # to insert a second, differently-keyed set of baseline rows).
        handler._canary_rearm_nonce = "1"
        handler.reload_canary_baselines()
        second = client.get("/api/canary/status").get_json()
        assert second["decoy_count"] == first["decoy_count"], second
        assert len(second["decoys"]) == first["decoy_count"]
        assert len(set(second["decoys"])) == len(second["decoys"])

        # Repeated re-arms must keep the count constant, never doubling.
        client.post("/api/canary/rearm")
        handler._canary_rearm_nonce = "2"
        handler.reload_canary_baselines()
        third = client.get("/api/canary/status").get_json()
        assert third["decoy_count"] == first["decoy_count"], third
        assert len(state_store.get_canary_baselines(db)) == first["decoy_count"]
    finally:
        logger.close()


def test_watched_folder_install_config_override(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    config_path = tmp_path / "install_config.json"
    custom = tmp_path / "custom_watched"
    config_path.write_text(
        json.dumps({"watched_folder": str(custom)}), encoding="utf-8")
    assert get_watched_folder() == custom


def test_watched_folder_install_config_missing_falls_back(tmp_path, monkeypatch):
    from pathlib import Path as _Path
    import config as _config
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    assert get_watched_folder() == _Path(_config.WATCHED_FOLDER)


def test_watched_folder_install_config_malformed_falls_back(tmp_path, monkeypatch):
    from pathlib import Path as _Path
    import config as _config
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    (tmp_path / "install_config.json").write_text("{not json", encoding="utf-8")
    assert get_watched_folder() == _Path(_config.WATCHED_FOLDER)


def test_legacy_watched_folder_migrates_to_get_watched_folders(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    legacy = tmp_path / "legacy_business"
    legacy.mkdir()
    (tmp_path / "install_config.json").write_text(
        json.dumps({"watched_folder": str(legacy)}), encoding="utf-8")
    assert app_paths.get_watched_folders() == [legacy]
    # The singular accessor remains the first entry.
    assert app_paths.get_watched_folder() == legacy


def test_watched_folders_list_round_trip(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    first = tmp_path / "one"
    second = tmp_path / "two"
    first.mkdir()
    second.mkdir()
    saved = app_paths.set_watched_folders([first, second])
    assert saved == [first, second]
    assert app_paths.get_watched_folders() == [first, second]
    raw = (tmp_path / "data" / "install_config.json").read_text(
        encoding="utf-8-sig")
    assert json.loads(raw)["watched_folders"] == [str(first), str(second)]


def test_watched_folder_validation_rejects_unsafe_paths(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setattr(app_paths, "FROZEN", False)
    data_dir = tmp_path / "data"
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: data_dir)
    good = tmp_path / "business"
    good.mkdir()

    with pytest.raises(ValueError):
        app_paths.set_watched_folders([Path("C:\\")])
    with pytest.raises(ValueError):
        app_paths.set_watched_folders([data_dir / "backups"])
    with pytest.raises(ValueError):
        app_paths.set_watched_folders([data_dir])

    app_paths.set_watched_folders([good])
    with pytest.raises(ValueError):
        app_paths.set_watched_folders([good, good / "nested"])
    with pytest.raises(ValueError):
        app_paths.set_watched_folders([good / "nested", good])


def test_api_watched_folders_add_remove_and_last_folder_guard(tmp_path, monkeypatch):
    import api
    monkeypatch.setattr(app_paths, "FROZEN", False)
    data_dir = tmp_path / "data"
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: data_dir)
    seed = tmp_path / "seed"
    seed.mkdir()
    monkeypatch.setattr(
        app_paths, "_default_watched_folders", lambda: [seed])
    db = _db(tmp_path)
    monkeypatch.setattr(api, "DB_PATH", db)
    api.app.config.update(TESTING=True)
    client = api.app.test_client()

    first = tmp_path / "first"
    second = tmp_path / "second"
    res = client.post("/api/settings/watched-folders",
                      json={"action": "add", "path": str(first)})
    assert res.status_code == 200, res.get_json()
    assert str(first) in res.get_json()["watched_folders"]
    # Newly added folders get fresh decoys.
    assert any(canary.is_canary_file(p) for p in first.iterdir())

    res = client.post("/api/settings/watched-folders",
                      json={"action": "add", "path": str(second)})
    assert res.status_code == 200, res.get_json()
    assert {str(first), str(second)}.issubset(
        set(res.get_json()["watched_folders"]))

    res = client.post("/api/settings/watched-folders",
                      json={"action": "remove", "path": str(second)})
    assert res.status_code == 200
    data = client.get("/api/status").get_json()
    assert data["watched_folders"] == [str(seed), str(first)]
    assert data["watched_folder"] == str(seed)

    # Removing down to the final folder is refused.
    assert client.post("/api/settings/watched-folders",
                       json={"action": "remove", "path": str(first)}).status_code == 200
    res = client.post("/api/settings/watched-folders",
                      json={"action": "remove", "path": str(seed)})
    assert res.status_code == 400
    assert "At least one" in res.get_json()["error"]

    # Invalid internal/nested paths are surfaced as clean 400s.
    res = client.post("/api/settings/watched-folders",
                      json={"action": "add", "path": str(data_dir / "logs")})
    assert res.status_code == 400


def test_backup_snapshot_namespace_isolation(tmp_path):
    import backup_agent as ba
    root_one = (tmp_path / "One").resolve()
    root_two = (tmp_path / "Two").resolve()
    root_one.mkdir()
    root_two.mkdir()
    (root_one / "same.txt").write_text("from-one", encoding="utf-8")
    (root_two / "same.txt").write_text("from-two", encoding="utf-8")

    dest = tmp_path / "backups"
    logger = ba.BackupLogger(tmp_path / "backup_log.csv")
    try:
        indexes, copied, _bytes, _duration = ba.run_multi_backup_cycle(
            [root_one, root_two], dest, {}, logger, 1)
    finally:
        logger.close()

    snapshot = sorted(dest.glob("backup_*"))[-1]
    ns_one = ba.snapshot_namespace(root_one)
    ns_two = ba.snapshot_namespace(root_two)
    assert ns_one != ns_two
    assert (snapshot / ns_one / "same.txt").read_text(encoding="utf-8") == "from-one"
    assert (snapshot / ns_two / "same.txt").read_text(encoding="utf-8") == "from-two"
    assert copied == 2
    manifest = ba.read_roots_manifest(snapshot)
    assert manifest[ns_one] == str(root_one)
    assert manifest[ns_two] == str(root_two)
    assert set(indexes) == {str(root_one), str(root_two)}

    # Restore resolves each namespace back to a matching source root label.
    import restore
    assert restore.resolve_source_root(snapshot, ns_one) == root_one

    # Restoring to a different folder keeps one labelled subfolder per root.
    safe_target = tmp_path / "restored"
    restored, failed, _ = restore.restore_snapshot(
        snapshot, safe_target, None, all_snapshots=None,
        target_snapshot_name=None)
    assert (restored, failed) == (2, 0)
    assert (safe_target / "One" / "same.txt").read_text(encoding="utf-8") == "from-one"
    assert (safe_target / "Two" / "same.txt").read_text(encoding="utf-8") == "from-two"

    # "Original folder" restores each namespace to the root it came from,
    # even though the dialog can only name one of them.
    (root_one / "same.txt").write_text("damaged-one", encoding="utf-8")
    (root_two / "same.txt").write_text("damaged-two", encoding="utf-8")
    restored, failed, _ = restore.restore_snapshot(
        snapshot, root_one, None, all_snapshots=None,
        target_snapshot_name=None)
    assert (restored, failed) == (2, 0)
    assert (root_one / "same.txt").read_text(encoding="utf-8") == "from-one"
    assert (root_two / "same.txt").read_text(encoding="utf-8") == "from-two"


def test_watched_folder_install_config_bom(tmp_path, monkeypatch):
    from pathlib import Path as _Path
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    (tmp_path / "install_config.json").write_bytes(
        b'\xef\xbb\xbf' + b'{"watched_folder": "D:\\\\Games"}')
    assert get_watched_folder() == _Path("D:\\Games")
    db = _db(tmp_path)
    watch = tmp_path / "watch"
    watch.mkdir()
    logger = ActivityLogger(str(tmp_path / "activity.csv"))
    tracker = SuspicionTracker(window_seconds=10, event_threshold=15,
                               entropy_threshold=7.5, max_extensions=3)
    handler = WatchedFolderHandler(
        logger, tracker, folder=str(watch), db_path=db,
        enable_canary=False, canary_global_cooldown=60.0)
    p1 = watch / canary.CANARY_FILENAMES[0]
    p2 = watch / canary.CANARY_FILENAMES[1]
    handler._canary_tripwire("modified", str(p1))
    first = state_store.get_alerts(db, limit=5)
    assert len(first) == 1
    handler._canary_tripwire("modified", str(p2))
    second = state_store.get_alerts(db, limit=5)
    assert len(second) == 1
    import json
    affected = json.loads(second[0]["affected_files"] or "[]")
    assert len(affected) >= 2
    logger.close()


# ---------------------------------------------------------------------------
# Multi-folder edge cases: quoted paths, missing folders, UI state sync
# ---------------------------------------------------------------------------

class _FakeProc:
    pid = 4242


def _interrupt(_seconds):
    raise KeyboardInterrupt


def _install_fake_monitor(monkeypatch):
    """Replace the monitor's observer/workers so main() can be run in tests."""
    class FakeObserver:
        def __init__(self):
            self.scheduled = []

        def schedule(self, handler, path, recursive=False):
            self.scheduled.append(str(path))

        def start(self):
            pass

        def stop(self):
            pass

        def join(self):
            pass

    class FakeHandler:
        enable_canary = False

        def __init__(self, *args, **kwargs):
            pass

        def start_canary_heartbeat(self) -> bool:
            # Not armed in these tests; mirror the real no-op contract.
            return False

        def stop_canary_heartbeat(self, timeout: float = 2.0) -> None:
            pass

    class FakeLogger:
        def __init__(self, *args, **kwargs):
            pass

        def close(self):
            pass

    observer = FakeObserver()
    monkeypatch.setattr(fm, "Observer", lambda: observer)
    monkeypatch.setattr(fm, "WatchedFolderHandler", FakeHandler)
    monkeypatch.setattr(fm, "SuspicionTracker", lambda **kwargs: object())
    monkeypatch.setattr(fm, "ActivityLogger", FakeLogger)
    monkeypatch.setattr(fm.time, "sleep", _interrupt)
    return observer


def test_watched_paths_with_spaces_and_parentheses_survive_cli_and_restore(
        tmp_path, monkeypatch):
    import backup_agent as ba
    import normal_activity
    import restore
    import start_system

    spaced = (tmp_path / "My Business (2026)" / "Docs").resolve()
    spaced.mkdir(parents=True)
    plain = (tmp_path / "Second Folder").resolve()
    plain.mkdir()
    (spaced / "same.txt").write_text("from-spaced", encoding="utf-8")
    (plain / "same.txt").write_text("from-plain", encoding="utf-8")

    # 1) Launcher forwards each path as ONE argv element, never a shell string.
    captured = {}

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["kwargs"] = kwargs
        return _FakeProc()

    monkeypatch.setattr(start_system, "WATCHED_FOLDERS", [spaced, plain])
    monkeypatch.setattr(start_system, "get_data_dir", lambda: tmp_path)
    monkeypatch.setattr(start_system, "procs", {})
    monkeypatch.setattr(start_system, "started_order", [])
    monkeypatch.setattr(start_system, "restart_counts", {})
    monkeypatch.setattr(start_system, "log_files", {})
    monkeypatch.setattr(start_system.subprocess, "Popen", fake_popen)
    assert start_system.start_component({
        "name": "monitor", "script": "file_monitor.py",
        "args": lambda: start_system._watched_cli_args(),
    })
    cmd = captured["cmd"]
    assert isinstance(cmd, list)
    assert cmd.count("--watched") == 2
    assert cmd.count(str(spaced)) == 1
    assert cmd.count(str(plain)) == 1
    assert not captured["kwargs"].get("shell")

    # 2) The monitor schedules the exact path (spaces/parentheses intact).
    observer = _install_fake_monitor(monkeypatch)
    fm.main(["--watched", str(spaced), "--db", "",
             "--log", str(tmp_path / "activity.csv")])
    assert observer.scheduled == [str(spaced)]

    # 3) The activity simulator accepts a configured external path verbatim.
    seen = []

    def fake_action(rng, target_folder, log_path, details=""):
        seen.append(target_folder)

    for name in ("action_append_sale", "action_update_inventory",
                 "action_add_daily_report", "action_delete_temp"):
        monkeypatch.setattr(normal_activity, name, fake_action)
    monkeypatch.setattr(normal_activity.time, "sleep", _interrupt)
    normal_activity.main(["--watched", str(spaced), "--seed", "7"])
    assert seen and seen[0] == spaced

    # 4) roots.json keeps the full path and restore maps the namespace back.
    dest = tmp_path / "backups"
    logger = ba.BackupLogger(tmp_path / "backup_log.csv")
    try:
        ba.run_multi_backup_cycle([spaced, plain], dest, {}, logger, 1)
    finally:
        logger.close()
    snapshot = sorted(dest.glob("backup_*"))[-1]
    ns_spaced = ba.snapshot_namespace(spaced)
    manifest = ba.read_roots_manifest(snapshot)
    assert manifest[ns_spaced] == str(spaced)
    assert restore.resolve_source_root(snapshot, ns_spaced) == spaced
    (spaced / "same.txt").write_text("damaged", encoding="utf-8")
    restored, failed, _bytes = restore.restore_snapshot(
        snapshot, spaced, None, all_snapshots=None,
        target_snapshot_name=None)
    assert (restored, failed) == (2, 0)
    assert (spaced / "same.txt").read_text(encoding="utf-8") == "from-spaced"


def test_missing_watched_folder_at_boot_is_skipped_and_reported(
        tmp_path, monkeypatch, capsys):
    import api
    import backup_agent as ba
    import start_system

    existing = (tmp_path / "Business").resolve()
    existing.mkdir()
    missing = (tmp_path / "Offline (2026)").resolve()
    (existing / "keep.txt").write_text("ok", encoding="utf-8")

    # Shared helper: keep the missing path out of worker roots, but in config.
    assert app_paths.existing_watched_folders([existing, missing]) == [existing]
    assert "does not exist" in capsys.readouterr().out

    # Launcher: no fatal validation error and no silent re-creation at boot.
    monkeypatch.setattr(start_system, "WATCHED_FOLDERS", [existing, missing])
    monkeypatch.setattr(start_system, "WATCHED_FOLDER", existing)
    monkeypatch.setattr(start_system, "BACKUP_DESTINATION",
                        tmp_path / "data" / "backups")
    monkeypatch.setattr(start_system, "DATABASE_PATH",
                        tmp_path / "data" / "cg.db")
    monkeypatch.setattr(start_system, "RESTORE_ROOT", tmp_path / "data")
    monkeypatch.setattr(start_system, "RESTORE_TARGET",
                        tmp_path / "data" / "restored")
    monkeypatch.setattr(start_system, "API_PORT", 5000)
    monkeypatch.setattr(start_system, "port_free", lambda port: True)
    monkeypatch.setattr(start_system, "start_component", lambda comp: False)
    monkeypatch.setattr(start_system, "stop_all", lambda: None)
    assert not any("does not exist" in error
                   for error in start_system.validate_config())
    start_system.main(["--disable-canary", "--browser"])
    assert not missing.exists()
    assert "skipping" in capsys.readouterr().out

    # Monitor: only the existing root is scheduled; missing staying missing is
    # what lets Settings show "Folder not found".
    observer = _install_fake_monitor(monkeypatch)
    fm.main(["--watched", str(existing), "--watched", str(missing),
             "--db", "", "--log", str(tmp_path / "activity.csv")])
    assert observer.scheduled == [str(existing)]
    assert not missing.exists()

    # Backup agent: the remaining root still produces a clean snapshot.
    dest = tmp_path / "data" / "backups"
    ba.main(["--watched", str(existing), "--watched", str(missing),
             "--dest", str(dest),
             "--log", str(tmp_path / "backup_log.csv"),
             "--db", "", "--runs", "1"])
    assert not missing.exists()
    snapshot = sorted(dest.glob("backup_*"))[-1]
    assert (snapshot / "keep.txt").read_text(encoding="utf-8") == "ok"

    # API status: both folders are listed, with health surfaced per folder.
    monkeypatch.setattr(app_paths, "FROZEN", False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(app_paths, "_default_watched_folders",
                        lambda: [existing, missing])
    monkeypatch.setattr(api, "DB_PATH", _db(tmp_path))
    api.app.config.update(TESTING=True)
    data = api.app.test_client().get("/api/status").get_json()
    assert data["watched_folders"] == [str(existing), str(missing)]
    details = {item["path"]: item for item in data["watched_folder_details"]}
    assert details[str(existing)]["healthy"] is True
    assert details[str(missing)]["exists"] is False
    assert details[str(missing)]["healthy"] is False


def test_ui_refreshes_overview_and_settings_after_watched_folder_change():
    script = Path(__file__).resolve().parent / "UI" / "script.js"
    text = script.read_text(encoding="utf-8")
    start = text.index("function applyWatchedFoldersResponse")
    body = text[start:text.index("\n  }", start)]
    assert "renderOverview()" in body
    assert "renderSettings({ force: true })" in body
