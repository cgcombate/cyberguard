"""Isolated end-to-end smoke tests for the VMware-discovered setup bugs.

These tests never launch the built executable or the installer and never touch
this host's real ``%LOCALAPPDATA%\\CyberGuardSME`` tree.  Every path lives in a
``tempfile.mkdtemp()`` sandbox and the app is driven through its real modules
(``app_paths`` -> ``api`` -> ``file_monitor`` -> ``snapshot_meta``).

Covered regressions:
  * first-run installer config with two watched folders + a custom vault,
  * decoys/observer bound to *both* folders and Canary reporting healthy,
  * a tampered decoy in the second folder raising a CRITICAL alert and
    locking backups,
  * migrating the vault to a brand-new folder without ``Errno 2`` and
    rejecting the active vault / nested folders,
  * the non-elevated ``cyberguardsme://`` focus helper.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

import api
import app_paths
import canary
import file_monitor as fm
import focus_protocol
import snapshot_meta
import state_store


@pytest.fixture
def sandbox():
    root = Path(tempfile.mkdtemp(prefix="cg_setup_smoke_"))
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _write_config(data_dir: Path, folders, vault, encoding="utf-8") -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    config = {
        "watched_folders": [str(folder) for folder in folders],
        "backup_vault_dir": str(vault),
    }
    path = data_dir / "install_config.json"
    path.write_text(json.dumps(config, indent=2), encoding=encoding)
    return path


def _heartbeat_core_components(db_path):
    state_store.heartbeat(str(db_path), "file_monitor", "monitoring")
    state_store.heartbeat(str(db_path), "backup_agent", "idle")
    state_store.heartbeat(str(db_path), "command_worker", "idle")
    state_store.heartbeat(str(db_path), "api", "running")


def _healthy_count(client) -> tuple[int, dict]:
    data = client.get("/api/status").get_json()
    by_name = {row["component"]: row for row in data.get("components", [])}
    healthy = 0
    for name in ("file_monitor", "backup_agent", "command_worker", "api"):
        row = by_name.get(name)
        if row is not None and row.get("state") != "stopped":
            healthy += 1
    if "canary_tripwire" not in by_name and data.get("canary_armed"):
        healthy += 1
    return healthy, data


def _boot(sandbox: Path, monkeypatch, *, folder_names=("Invoices", "Contracts"),
          encoding="utf-8") -> SimpleNamespace:
    """Create a sandbox install and boot the real API + monitor handlers."""
    data_dir = sandbox / "data"
    vaults = sandbox / "Vaults"
    old_vault = vaults / "OldVault"
    new_vault = vaults / "NewVault"
    folders = []
    for name in folder_names:
        folder = sandbox / "Business" / name
        folder.mkdir(parents=True, exist_ok=True)
        folders.append(folder.resolve())

    config_path = _write_config(data_dir, folders, old_vault, encoding=encoding)

    # Freeze the module onto the sandbox data directory before touching API
    # globals, exactly like the installed build resolves %LOCALAPPDATA%.
    monkeypatch.setattr(app_paths, "FROZEN", True, raising=False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: data_dir)
    monkeypatch.setattr(fm, "state_store", state_store)

    db_path = data_dir / "cyberguard.db"
    state_store.init_db(str(db_path))
    monkeypatch.setattr(api, "DB_PATH", str(db_path))
    api.app.config.update(TESTING=True)
    api._refresh_watched_globals()
    client = api.app.test_client()

    handlers = []
    writers = []
    for folder in folders:
        writer = fm._AlertWriter(str(db_path))
        writers.append(writer)
        logger = fm.ActivityLogger(str(sandbox / f"activity_{folder.name}.csv"))
        handler = fm.WatchedFolderHandler(
            logger, fm.SuspicionTracker(),
            folder=str(folder),
            db_path=str(db_path),
            alert_cooldown=0.0,
            alert_writer=writer,
            enable_canary=True,
        )
        handlers.append(handler)

    # Bind the Canary observer/heartbeat to every configured folder, as the
    # real monitor does once its watcher schedules each root.
    fm.write_canary_heartbeat(str(db_path), handlers)
    _heartbeat_core_components(db_path)

    env = SimpleNamespace(
        root=sandbox,
        data_dir=data_dir,
        config_path=config_path,
        db_path=db_path,
        folders=folders,
        old_vault=old_vault.resolve(),
        new_vault=new_vault.resolve(),
        client=client,
        handlers=handlers,
        writers=writers,
    )
    return env


def _shutdown(env) -> None:
    for handler in env.handlers:
        try:
            handler.logger.close()
        except Exception:
            pass
    for writer in env.writers:
        try:
            writer.close()
        except Exception:
            pass


@pytest.fixture
def env(sandbox, monkeypatch):
    env = _boot(sandbox, monkeypatch)
    try:
        yield env
    finally:
        _shutdown(env)


# ---------------------------------------------------------------------------
# 3a: first-run config -> both folders + healthy Canary
# ---------------------------------------------------------------------------

def test_first_run_installer_config_boots_both_folders_and_canary(env):
    assert app_paths.get_watched_folders() == env.folders
    # The default AppData fallback must not sneak in.
    default = app_paths.get_default_watched_folders()
    assert all(folder not in env.folders for folder in default)

    for folder in env.folders:
        decoys = [p for p in folder.iterdir() if canary.is_canary_file(p)]
        assert len(decoys) == 3, (folder, decoys)
        assert not any(p.name == ".cg_write_test" for p in folder.iterdir())

    healthy, data = _healthy_count(env.client)
    assert data["watched_folders"] == [str(f) for f in env.folders]
    assert data["watched_folder"] == str(env.folders[0])
    assert data["canary_armed"] is True
    assert healthy == 5, healthy


def test_installer_written_utf16_config_is_still_honoured(sandbox, monkeypatch):
    data_dir = sandbox / "data"
    first = (sandbox / "One").resolve()
    second = (sandbox / "Two").resolve()
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    _write_config(data_dir, [first, second], sandbox / "Vault", encoding="utf-16")

    monkeypatch.setattr(app_paths, "FROZEN", True, raising=False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: data_dir)
    assert app_paths.get_watched_folders() == [first, second]
    assert app_paths.get_backup_vault_dir() == (sandbox / "Vault").resolve()


def test_legacy_single_folder_never_overrides_multi_list(sandbox, monkeypatch):
    data_dir = sandbox / "data"
    first = (sandbox / "One").resolve()
    second = (sandbox / "Two").resolve()
    legacy = (sandbox / "Legacy").resolve()
    for folder in (first, second, legacy):
        folder.mkdir(parents=True)
    data_dir.mkdir(parents=True)
    (data_dir / "install_config.json").write_text(json.dumps({
        "watched_folders": [str(first), str(second)],
        "watched_folder": str(legacy),  # old installer key, must be ignored
    }), encoding="utf-8")

    monkeypatch.setattr(app_paths, "FROZEN", True, raising=False)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: data_dir)
    assert app_paths.get_watched_folders() == [first, second]


def test_installer_config_contract():
    iss = Path("installer.iss").read_text(encoding="utf-8")
    # Exact file the backend reads on first launch.
    assert "{localappdata}\\CyberGuardSME\\install_config.json" in iss
    # Exact JSON shape the backend parses.
    assert '"watched_folders": [' in iss
    assert '"backup_vault_dir": "' in iss
    # Backslashes must be JSON-escaped (Windows paths otherwise break parsing).
    assert "JsonEscape" in iss
    assert "StringChangeEx(Result, '\\', '\\\\', True)" in iss
    # The wizard's default fallback is explicitly allowed and created.
    assert "IsDefaultWatchedFolder" in iss
    assert "Name: \"{localappdata}\\CyberGuardSME\\watched\"" in iss


# ---------------------------------------------------------------------------
# 3b: tampering with the SECOND folder's decoy trips CRITICAL + locks backups
# ---------------------------------------------------------------------------

def test_second_folder_decoy_tamper_alerts_and_locks_backups(env):
    second = env.folders[1]
    decoy = next(p for p in second.iterdir() if canary.is_canary_file(p))
    decoy.write_bytes(b"ransomware overwrote the canary\x00\x01\x02")

    env.handlers[1]._handle("modified", str(decoy))

    alerts = state_store.get_alerts(str(env.db_path))
    assert len(alerts) == 1, alerts
    alert = alerts[0]
    assert alert["source"] == "canary"
    assert alert["severity"] == "CRITICAL"
    assert alert["folder"] == str(second)
    assert alert["file_path"] == str(decoy)

    lock = state_store.get_backup_lock(str(env.db_path))
    assert lock["backup_locked"] is True
    resp = env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(env.new_vault)})
    assert resp.status_code == 423
    assert resp.get_json()["backup_locked"] is True


# ---------------------------------------------------------------------------
# 3c: re-arm, snapshot, migrate to a brand-new vault, reject same/nested
# ---------------------------------------------------------------------------

def test_vault_migration_to_brand_new_folder_and_same_nested_rejection(env):
    # Re-arm after any earlier test state and create a baseline snapshot in the
    # currently configured vault.
    canary.rearm_canaries_many(env.folders, db_path=str(env.db_path))
    state_store.set_backup_lock(str(env.db_path), False, "")

    snapshot_name = "backup_20260101_010101"
    snapshot_dir = env.old_vault / snapshot_name
    snapshot_dir.mkdir(parents=True)
    (snapshot_dir / "invoice.txt").write_text("clean", encoding="utf-8")
    (snapshot_dir / "index.csv").write_text(
        "timestamp,action,relative_path,size_bytes,sha256\n", encoding="utf-8")
    snapshot_meta.write_snapshot_meta(
        snapshot_dir, {"created_at": "2026-01-01T01:01:01",
                       "file_count": 1, "source_folder": str(env.folders[0])})
    state_store.insert_snapshot(
        str(env.db_path), snapshot_name, 1, 5, 0.1, 0,
        str(env.folders[0]), str(env.old_vault))

    assert not env.new_vault.exists()  # genuinely brand new / empty

    resp = env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(env.new_vault)})
    body = resp.get_json()
    assert resp.status_code == 200, body
    assert body["migrated"] == 1

    migrated = env.new_vault / snapshot_name
    assert (migrated / "invoice.txt").read_text(encoding="utf-8") == "clean"
    assert (migrated / "index.csv").is_file()
    assert snapshot_meta.read_snapshot_meta(migrated)["file_count"] == 1
    assert not (env.old_vault / snapshot_name).exists()
    # The write probe must never survive a successful move.
    assert not list(env.root.rglob(".cg_write_test"))
    assert state_store.get_snapshots(str(env.db_path))[0]["backup_root"] == str(
        env.new_vault)

    # Re-selecting the now-active vault is a clean 400 before any probe.
    same = env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(env.new_vault)})
    assert same.status_code == 400
    assert "already located" in same.get_json()["error"]

    # A subfolder inside the active vault is rejected and is not created.
    inside = env.new_vault / "nested"
    nested = env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(inside)})
    assert nested.status_code == 400
    assert "inside the active vault" in nested.get_json()["error"]
    assert not inside.exists()

    # An ancestor of the active vault is rejected too.
    ancestor = env.client.post(
        "/api/settings/vault", json={"backup_vault_dir": str(env.new_vault.parent)})
    assert ancestor.status_code == 400
    assert ("contains the active vault" in ancestor.get_json()["error"]
            or "watched folder" in ancestor.get_json()["error"])


def test_prepare_vault_creates_folder_and_cleans_probe(env):
    target = env.root / "BrandNewVault"
    prepared = app_paths.prepare_backup_vault_dir(
        str(target),
        watched_folders=env.folders,
        current_vault=env.old_vault,
    )
    assert prepared == target.resolve()
    assert prepared.is_dir()
    assert not (prepared / ".cg_write_test").exists()


def test_settings_add_remove_rebinds_canary_without_restart(env):
    added = (env.root / "Business" / "AddedFolder").resolve()

    resp = env.client.post(
        "/api/settings/watched-folders",
        json={"action": "add", "path": str(added)})
    assert resp.status_code == 200, resp.get_json()
    assert str(added) in resp.get_json()["watched_folders"]
    assert any(canary.is_canary_file(p) for p in added.iterdir())
    assert env.client.get("/api/status").get_json()["canary_armed"] is True

    resp = env.client.post(
        "/api/settings/watched-folders",
        json={"action": "remove", "path": str(added)})
    assert resp.status_code == 200, resp.get_json()
    assert str(added) not in resp.get_json()["watched_folders"]
    # Baselines for the removed folder are forgotten; the remaining decoys
    # keep the tripwire armed without restarting the launcher/monitor.
    rows = state_store.get_canary_baselines(str(env.db_path))
    assert rows
    assert not any(str(added).lower() in row["path"].lower() for row in rows)
    assert env.client.get("/api/status").get_json()["canary_armed"] is True


def test_monitor_binds_every_configured_folder_and_arms_canary(env, monkeypatch):
    """The real monitor loop must schedule ALL folders, not only the first."""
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

    observer = FakeObserver()
    monkeypatch.setattr(fm, "Observer", lambda: observer)

    def _interrupt(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(fm.time, "sleep", _interrupt)

    fm.main([
        "--watched", str(env.folders[0]),
        "--watched", str(env.folders[1]),
        "--db", str(env.db_path),
        "--log", str(env.root / "activity.csv"),
        "--enable-canary",
    ])

    assert sorted(observer.scheduled) == sorted(str(f) for f in env.folders)
    for folder in env.folders:
        assert any(canary.is_canary_file(p) for p in folder.iterdir())
    rows = {row["component"]: row for row in
            state_store.get_component_statuses(str(env.db_path))}
    assert rows["canary_tripwire"]["state"] == "armed"


# ---------------------------------------------------------------------------
# 3d: protocol focus helper against a local HTTP server
# ---------------------------------------------------------------------------

class _FocusHandler(BaseHTTPRequestHandler):
    requests = []

    def do_GET(self):  # noqa: N802 - http.server API
        if self.path == "/api/status":
            payload = b'{"ok": true}'
            self.send_response(200)
        else:
            payload = b"{}"
            self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        _FocusHandler.requests.append((self.path, body))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):  # silence test-server logging
        return


def test_focus_protocol_posts_allowed_tab_to_local_api(monkeypatch):
    _FocusHandler.requests = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FocusHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(
            focus_protocol, "read_runtime",
            lambda: {"port": server.server_address[1], "token": "tok"})
        monkeypatch.setattr(
            focus_protocol, "launch_elevated_app",
            lambda: pytest.fail("must not launch the elevated app"))

        rc = focus_protocol.main(["cyberguardsme://open?tab=alerts"])
        assert rc == 0
    finally:
        server.shutdown()
        server.server_close()

    assert _FocusHandler.requests
    path, body = _FocusHandler.requests[0]
    assert path == "/api/window/focus"
    assert json.loads(body) == {"tab": "alerts", "token": "tok"}


def test_focus_protocol_rejects_unknown_tab(monkeypatch):
    assert focus_protocol.resolve_tab(
        ["cyberguardsme://open?tab=../../evil"]) == "alerts"
    assert focus_protocol.resolve_tab(
        ["cyberguardsme://open?tab=backups"]) == "backups"


def test_focus_spec_is_windowed_and_not_elevated():
    spec = Path("CyberGuardFocus.spec").read_text(encoding="utf-8")
    main_spec = Path("CyberGuardSME.spec").read_text(encoding="utf-8")
    assert "console=False" in spec
    assert "uac_admin=False" in spec
    assert "uac_admin=True" in main_spec
