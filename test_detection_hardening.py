"""Regression tests for the live-vault, focus, and detector hardening work.

Every test runs inside a temporary sandbox.  No built executable is launched
and the host's real ``%LOCALAPPDATA%\\CyberGuardSME`` tree is never touched.
"""

import json
import mmap
import shutil
import tempfile
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

import api
import app_paths
import canary
import file_monitor as fm
import snapshot_meta
import state_store


@pytest.fixture
def sandbox():
    root = Path(tempfile.mkdtemp(prefix="cg_detection_"))
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _write_install_config(data_dir: Path, folders, vault: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "watched_folders": [str(folder) for folder in folders],
        "backup_vault_dir": str(vault),
    }
    (data_dir / "install_config.json").write_text(
        json.dumps(payload), encoding="utf-8")


@pytest.fixture
def app_env(sandbox, monkeypatch):
    data_dir = sandbox / "data"
    watched = sandbox / "Business"
    watched.mkdir(parents=True, exist_ok=True)
    vault = sandbox / "OldVault"
    _write_install_config(data_dir, [watched], vault)

    monkeypatch.setattr(app_paths, "FROZEN", True, raising=False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: data_dir)

    db_path = data_dir / "cyberguard.db"
    state_store.init_db(str(db_path))
    monkeypatch.setattr(api, "DB_PATH", str(db_path))
    api.app.config.update(TESTING=True)
    api._refresh_watched_globals()

    return SimpleNamespace(
        root=sandbox,
        data_dir=data_dir,
        watched=watched,
        vault=vault,
        db_path=db_path,
        client=api.app.test_client(),
    )


def _snapshot(vault: Path) -> str:
    name = "backup_20260101_030303"
    snap = vault / name
    snap.mkdir(parents=True, exist_ok=True)
    (snap / "file.txt").write_text("hello", encoding="utf-8")
    (snap / "index.csv").write_text(
        "timestamp,action,relative_path,size_bytes,sha256\n", encoding="utf-8")
    snapshot_meta.write_snapshot_meta(
        snap, {"created_at": "2026-01-01T00:00:00", "file_count": 1})
    return name


# ---------------------------------------------------------------------------
# Live vault migration: prepare -> migrate -> persist
# ---------------------------------------------------------------------------

def test_live_vault_migration_from_empty_vault(app_env):
    new_vault = app_env.root / "NewVault"
    resp = app_env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(new_vault)})
    body = resp.get_json()

    assert resp.status_code == 200, body
    assert body["migrated"] == 0
    assert new_vault.is_dir()
    assert app_paths.get_backup_vault_dir() == new_vault.resolve()
    assert Path(api.BACKUP_DESTINATION) == new_vault.resolve()


def test_live_vault_migration_moves_populated_vault(app_env):
    name = _snapshot(app_env.vault)
    new_vault = app_env.root / "NewVault"

    resp = app_env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(new_vault)})
    body = resp.get_json()

    assert resp.status_code == 200, body
    assert body["migrated"] == 1
    assert (new_vault / name / "file.txt").exists()
    assert not (app_env.vault / name).exists()
    assert app_paths.get_backup_vault_dir() == new_vault.resolve()


def test_live_vault_rejects_self_nested_path(app_env):
    nested = app_env.vault / "nested"
    resp = app_env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(nested)})

    assert resp.status_code == 400
    assert "inside the active vault" in resp.get_json()["error"]
    assert not nested.exists()
    assert app_paths.get_backup_vault_dir() == app_env.vault.resolve()


# ---------------------------------------------------------------------------
# Localhost focus endpoint + helper fallback
# ---------------------------------------------------------------------------

def test_window_focus_restores_native_window_and_routes_alerts(
        app_env, monkeypatch):
    monkeypatch.setattr(api, "_read_runtime_token", lambda: "tok")
    restored = []
    monkeypatch.setattr(
        api, "_restore_native_window_from_api",
        lambda: restored.append(True) or True)

    resp = app_env.client.post(
        "/api/window/focus", json={"tab": "alerts", "token": "tok"})
    body = resp.get_json()

    assert resp.status_code == 200
    assert body["ok"] is True
    assert body["tab"] == "alerts"
    assert body["native"] is True
    assert restored == [True]
    assert state_store.get_setting(
        str(app_env.db_path), "pending_focus_tab", "") == "alerts"
    assert state_store.get_setting(
        str(app_env.db_path), "pending_window_show", "") == "1"


def test_window_focus_validates_tab_and_token(app_env, monkeypatch):
    monkeypatch.setattr(api, "_read_runtime_token", lambda: "tok")
    monkeypatch.setattr(api, "_restore_native_window_from_api", lambda: True)

    assert app_env.client.post(
        "/api/window/focus",
        json={"tab": "../evil", "token": "tok"}).status_code == 400
    assert app_env.client.post(
        "/api/window/focus",
        json={"tab": "alerts", "token": "wrong"}).status_code == 403


def test_focus_helper_never_opens_browser_when_api_responds(monkeypatch):
    import focus_protocol

    monkeypatch.setattr(
        focus_protocol, "read_runtime",
        lambda: {"port": 5060, "token": "tok"})
    monkeypatch.setattr(focus_protocol, "_api_alive", lambda port: True)
    monkeypatch.setattr(
        focus_protocol, "allow_set_foreground_window", lambda: True)
    monkeypatch.setattr(
        focus_protocol, "launch_elevated_app",
        lambda: pytest.fail("must not launch the elevated app"))

    opened = []
    monkeypatch.setattr(
        focus_protocol, "open_browser_fallback",
        lambda port, tab: opened.append((port, tab)))
    monkeypatch.setattr(
        focus_protocol, "request_focus",
        lambda port, token, tab, timeout=2.0: {"ok": True, "native": True})
    assert focus_protocol.main(["cyberguardsme://open?tab=alerts"]) == 0
    assert opened == []

    # Even when the API reports there is no native window, the local API owns
    # the decision: the helper must not open a second browser surface.
    monkeypatch.setattr(
        focus_protocol, "request_focus",
        lambda port, token, tab, timeout=2.0: {"ok": True, "native": False})
    assert focus_protocol.main(["cyberguardsme://open?tab=alerts"]) == 0
    assert opened == []


# ---------------------------------------------------------------------------
# Padded decoys (names must stay identical for exclusion logic)
# ---------------------------------------------------------------------------

def test_decoys_are_padded_but_names_and_magic_are_preserved(sandbox):
    root = sandbox / "Business"
    root.mkdir()
    baselines = canary.deploy_canaries_with_baselines(root)

    assert {Path(p).name for p in baselines} == set(canary.CANARY_FILENAMES)

    for name, minimum in (
            ("!00_cg_canary_payroll.xlsx", 16 * 1024),
            ("~00_cg_canary_backup_keys.docx", 64 * 1024),
            ("!00_cg_canary_credentials.txt", 16 * 1024)):
        path = root / name
        data = path.read_bytes()
        assert len(data) >= minimum, (name, len(data))
        if path.suffix in (".xlsx", ".docx"):
            assert data.startswith(b"PK\x03\x04")
            assert zipfile.is_zipfile(path)
        else:
            assert data[:1] not in (b"\x00", b"\xff")
            assert b"\n" in data


# ---------------------------------------------------------------------------
# Silent hash heartbeat vs. event-driven watchdog
# ---------------------------------------------------------------------------

def _handler(root: Path, db_path: Path, **kwargs) -> fm.WatchedFolderHandler:
    logger = fm.ActivityLogger(str(root / "activity.csv"))
    return fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(root), db_path=str(db_path),
        alert_cooldown=0.0, alert_writer=fm._AlertWriter(str(db_path)),
        **kwargs)


def test_silent_mmap_overwrite_triggers_hash_heartbeat(sandbox):
    root = sandbox / "Watched"
    root.mkdir()
    db_path = sandbox / "state.db"
    state_store.init_db(str(db_path))
    handler = _handler(
        root, db_path, enable_canary=True,
        canary_heartbeat_seconds=2.0, canary_global_cooldown=0.0)
    # Deployment leaves a 2 s re-arm suppression window; production is long past
    # it when an attack starts.
    handler._canary_rearm_until = 0.0
    handler.start_canary_heartbeat()
    try:
        victim = next(p for p in root.iterdir() if p.suffix == ".docx")
        with open(victim, "r+b") as handle:
            with mmap.mmap(handle.fileno(), 0) as mapping:
                mapping[0:8] = b"SILENT!!"
                mapping.flush()

        started = time.monotonic()
        alerts = []
        while time.monotonic() - started < 3.5:
            alerts = state_store.get_alerts(str(db_path))
            if alerts:
                break
            time.sleep(0.05)
        elapsed = time.monotonic() - started
    finally:
        handler.stop_canary_heartbeat()
        handler.alert_writer.close()
        handler.logger.close()

    assert alerts, "hash heartbeat missed a silent mmap overwrite"
    assert elapsed < 3.5
    assert alerts[0]["trigger_source"] == "hash_heartbeat"
    assert alerts[0]["source"] == "canary"
    assert alerts[0]["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# Rename burst vs. Office atomic saves
# ---------------------------------------------------------------------------

def _moved(src: Path, dest: Path):
    return SimpleNamespace(
        src_path=str(src), dest_path=str(dest), is_directory=False)


def test_five_rapid_locked_renames_trigger_rename_burst(sandbox):
    root = sandbox / "Watched"
    root.mkdir()
    db_path = sandbox / "state.db"
    state_store.init_db(str(db_path))
    handler = _handler(root, db_path, enable_canary=False)
    handler._rename_burst_last_alert = 0.0
    try:
        started = time.monotonic()
        for index in range(5):
            src = root / f"invoice_{index}.docx"
            handler.on_moved(_moved(src, src.with_suffix(".locked")))
        elapsed = time.monotonic() - started
    finally:
        handler.alert_writer.close()
        handler.logger.close()

    assert elapsed < 1.0
    alerts = state_store.get_alerts(str(db_path))
    assert len(alerts) == 1, alerts
    assert alerts[0]["trigger_source"] == "rename_burst"
    assert alerts[0]["source"] == "behavioral"
    assert alerts[0]["severity"] == "CRITICAL"
    assert state_store.get_backup_lock(str(db_path))["backup_locked"] is True


def test_twenty_office_atomic_saves_produce_zero_alerts(sandbox):
    root = sandbox / "Watched"
    root.mkdir()
    db_path = sandbox / "state.db"
    state_store.init_db(str(db_path))
    handler = _handler(root, db_path, enable_canary=False)
    handler._rename_burst_last_alert = 0.0
    try:
        for index in range(20):
            final = root / f"report_{index}.docx"
            temp = root / f"~${final.name}.tmp"
            final.write_bytes(b"word document")
            handler.on_moved(_moved(temp, final))
    finally:
        handler.alert_writer.close()
        handler.logger.close()

    assert state_store.get_alerts(str(db_path)) == []
    assert state_store.get_backup_lock(str(db_path))["backup_locked"] is False


# ---------------------------------------------------------------------------
# Heartbeat configuration contract
# ---------------------------------------------------------------------------

def test_heartbeat_interval_is_validated_to_2_5_seconds():
    assert fm.resolve_canary_heartbeat(None, None) == 3.0
    assert fm.resolve_canary_heartbeat("4.5", None) == 4.5
    assert fm.resolve_canary_heartbeat(None, "2.0") == 2.0
    with pytest.raises(ValueError):
        fm.resolve_canary_heartbeat("1.0", None)
    with pytest.raises(ValueError):
        fm.resolve_canary_heartbeat("9", None)
