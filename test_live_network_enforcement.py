"""Tests for live/simulated network enforcement and the backups-lock UI wiring.

Every network call is mocked: these tests never disable a real adapter.
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import api
import app_paths
import command_worker as cw
import file_monitor as fm
import state_store


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _adapter(name="Ethernet0", admin="enabled", conn="connected",
             iface_type="dedicated"):
    return {
        "name": name,
        "admin_state": admin,
        "connection_state": conn,
        "type": iface_type,
        "active": conn == "connected",
    }


def _init_db(tmp_path):
    db = tmp_path / "live_network.db"
    state_store.init_db(str(db))
    return db


def _client(db, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(db))
    api.app.config.update(TESTING=True)
    return api.app.test_client()


def _seq_detect(monkeypatch, *snapshots):
    calls = {"n": 0}

    def fake():
        index = min(calls["n"], len(snapshots) - 1)
        calls["n"] += 1
        return [dict(a) for a in snapshots[index]]

    monkeypatch.setattr(cw, "_detect_adapters", fake)
    return calls


def _fake_netsh(monkeypatch, result=None):
    calls = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        return result or SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(cw.subprocess, "run", fake_run)
    return calls


def _forbid_run(monkeypatch):
    def fake_run(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(cw.subprocess, "run", fake_run)


# ---------------------------------------------------------------------------
# Adapter discovery: Dedicated only, never loopback/internal
# ---------------------------------------------------------------------------

NETSH_OUTPUT = """
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Connected      Dedicated        Ethernet0
Enabled        Connected      Dedicated        Wi-Fi
Enabled        Disconnected   Dedicated        Ethernet 1
Enabled        Connected      Loopback         Loopback Pseudo-Interface 1
Enabled        Connected      Internal         vEthernet (Default Switch)
"""


def test_detect_adapters_keeps_dedicated_and_ignores_loopback(monkeypatch):
    monkeypatch.setattr(
        cw, "_netsh_run",
        lambda args: SimpleNamespace(stdout=NETSH_OUTPUT, stderr="",
                                     returncode=0),
    )
    names = [a["name"] for a in cw._detect_adapters()]
    assert names == ["Ethernet0", "Wi-Fi", "Ethernet 1"]
    assert all(a["type"] == "dedicated" for a in cw._detect_adapters())


# ---------------------------------------------------------------------------
# Live vs simulated branching
# ---------------------------------------------------------------------------

def test_live_isolate_targets_every_active_dedicated_adapter(monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    _seq_detect(
        monkeypatch,
        [_adapter("Ethernet0"), _adapter("Wi-Fi")],
        [_adapter("Ethernet0", "disabled", "disconnected"),
         _adapter("Wi-Fi", "disabled", "disconnected")],
    )
    calls = _fake_netsh(monkeypatch)
    persisted = []
    monkeypatch.setattr(cw, "persist_disabled_adapters",
                        lambda names: persisted.append(sorted(names)) or list(names))
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: [])

    ok, msg = cw.isolate_network({"reason": "canary_tripwire"}, mode="live")

    assert ok is True
    assert msg == "Network isolated: disabled Ethernet0, Wi-Fi"
    disabled_calls = [c[0][0] for c in calls if "admin=disabled" in c[0][0]]
    assert len(disabled_calls) == 2
    assert persisted == [["Ethernet0", "Wi-Fi"]]


def test_live_isolate_requires_admin_without_touching_netsh(monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    _forbid_run(monkeypatch)

    ok, msg = cw.isolate_network({"reason": "dashboard"}, mode="live")

    assert ok is False
    assert msg == "Administrator privileges required to modify network adapters"


def test_simulated_isolate_and_reconnect_never_touch_adapters(monkeypatch):
    _forbid_run(monkeypatch)

    ok, msg = cw.isolate_network({"reason": "dashboard"}, mode="simulated")
    assert ok is True
    assert msg.startswith("SIMULATED:")

    ok, msg = cw.reconnect_network({"interface": "Wi-Fi"}, mode="simulated")
    assert ok is True
    assert msg.startswith("SIMULATED:")


def test_live_reconnect_uses_persisted_adapters_and_clears_state(monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    _seq_detect(
        monkeypatch,
        [_adapter("Ethernet0", "disabled", "disconnected")],
        [_adapter("Ethernet0", "enabled", "connected")],
    )
    calls = _fake_netsh(monkeypatch)
    cleared = []
    monkeypatch.setattr(cw, "persist_disabled_adapters",
                        lambda names: cleared.append(list(names)) or list(names))
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: ["Ethernet0"])

    ok, msg = cw.reconnect_network({}, mode="live")

    assert ok is True
    assert "Network restored: enabled Ethernet0" in msg
    assert any("admin=enabled" in c[0][0] for c in calls)
    assert cleared == [[]]


# ---------------------------------------------------------------------------
# network_state.json persistence / cleanup
# ---------------------------------------------------------------------------

def test_network_state_file_persists_and_clears(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "get_data_dir", lambda: tmp_path)

    assert cw.get_disabled_adapters() == []
    cw.persist_disabled_adapters(["Wi-Fi", "Ethernet0", "Wi-Fi"])
    assert cw.get_disabled_adapters() == ["Ethernet0", "Wi-Fi"]
    assert (tmp_path / cw.NETWORK_STATE_FILENAME).exists()

    cw.persist_disabled_adapters([])
    assert cw.get_disabled_adapters() == []


# ---------------------------------------------------------------------------
# install_config.json network settings (merge-preserving)
# ---------------------------------------------------------------------------

def test_network_config_defaults_live_and_auto(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    assert app_paths.get_network_config() == {
        "network_isolation_mode": "live",
        "auto_isolate_network": True,
    }


def test_network_config_merges_without_erasing_other_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    (tmp_path / "install_config.json").write_text(
        '{"watched_folder": "C:/Docs", "network_isolation_mode": "simulated",'
        ' "auto_isolate_network": false}',
        encoding="utf-8-sig",
    )
    assert app_paths.get_network_config()["network_isolation_mode"] == "simulated"
    assert app_paths.get_network_config()["auto_isolate_network"] is False

    app_paths.set_network_config({"network_isolation_mode": "live"})
    payload = app_paths._read_install_config()
    assert payload["network_isolation_mode"] == "live"
    assert payload["watched_folder"] == "C:/Docs"
    assert payload["auto_isolate_network"] is False


def test_network_config_rejects_unknown_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path)
    with pytest.raises(ValueError):
        app_paths.set_network_config({"network_isolation_mode": "turbo"})


# ---------------------------------------------------------------------------
# API surface
# ---------------------------------------------------------------------------

def test_network_status_defaults_and_mode_switch(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    client = _client(db, monkeypatch)

    status = client.get("/api/network/status").get_json()
    assert status["network_isolation_mode"] == "live"
    assert status["auto_isolate_network"] is True
    assert status["is_admin"] is True

    res = client.patch("/api/network/mode",
                       json={"network_isolation_mode": "simulated"})
    assert res.status_code == 200
    assert res.get_json()["network_isolation_mode"] == "simulated"

    settings = client.get("/api/settings").get_json()
    assert settings["network_isolation_mode"] == "simulated"
    assert app_paths.get_network_config()["network_isolation_mode"] == "simulated"

    bad = client.post("/api/network",
                      json={"network_isolation_mode": "turbo"})
    assert bad.status_code == 400


def test_manual_network_command_allowed_without_admin_in_simulated_mode(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    app_paths.set_network_config({"network_isolation_mode": "simulated"})
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    client = _client(db, monkeypatch)

    res = client.post("/api/commands", json={
        "type": "disconnect_computer",
        "payload": {"reason": "manual"},
    })
    assert res.status_code == 201
    assert res.get_json()["status"] == "pending"


def test_manual_network_command_blocked_without_admin_in_live_mode(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    app_paths.set_network_config({"network_isolation_mode": "live"})
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    client = _client(db, monkeypatch)

    res = client.post("/api/commands", json={
        "type": "disconnect_computer",
        "payload": {"reason": "manual"},
    })
    assert res.status_code == 403
    assert res.get_json()["requires_admin"] is True


# ---------------------------------------------------------------------------
# Canary auto-isolate honours the persisted mode / auto flag
# ---------------------------------------------------------------------------

def _canary_handler(tmp_path, monkeypatch):
    monkeypatch.setattr(fm, "state_store", state_store)
    db = tmp_path / "canary_mode.db"
    state_store.init_db(str(db))
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    writer = fm._AlertWriter(str(db))
    handler = fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(tmp_path),
        db_path=str(db), alert_cooldown=0.0, alert_writer=writer,
        enable_canary=True, canary_debounce_seconds=0.0,
    )
    handler.alerts = []
    inserted = []

    monkeypatch.setattr(state_store, "insert_command",
                        lambda dbp, ctype, payload: inserted.append((ctype, payload)) or (1, 0))
    monkeypatch.setattr(state_store, "get_auto_isolate_on_canary", lambda dbp: True)
    monkeypatch.setattr(state_store, "set_backup_lock", lambda *a, **k: None)
    monkeypatch.setattr(state_store, "heartbeat", lambda *a, **k: None)
    monkeypatch.setattr(state_store, "append_alert_affected_files", lambda *a, **k: 0)
    monkeypatch.setattr(state_store, "insert_alert", lambda *a, **k: (1, 0))
    monkeypatch.setattr(state_store, "set_setting", lambda *a, **k: None)
    handler._maybe_alert = lambda alert, force=False: handler.alerts.append(alert)
    return handler, inserted, writer, logger


def _trip(handler, tmp_path):
    handler._canary_tripwire(
        "modified", str(tmp_path / "decoy_canary.txt"),
        before_hash="a", after_hash="b")


def test_canary_auto_isolate_queues_dry_run_without_admin(tmp_path, monkeypatch):
    handler, inserted, writer, logger = _canary_handler(tmp_path, monkeypatch)
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    monkeypatch.setattr(fm, "get_network_config", lambda: {
        "network_isolation_mode": "simulated",
        "auto_isolate_network": True,
    })

    _trip(handler, tmp_path)

    assert inserted and inserted[0][0] == "disconnect_computer"
    assert inserted[0][1]["reason"] == "canary_tripwire"
    writer.close()
    logger.close()


def test_canary_auto_isolate_respects_auto_flag_off(tmp_path, monkeypatch):
    handler, inserted, writer, logger = _canary_handler(tmp_path, monkeypatch)
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    monkeypatch.setattr(fm, "get_network_config", lambda: {
        "network_isolation_mode": "live",
        "auto_isolate_network": False,
    })

    _trip(handler, tmp_path)

    assert inserted == []
    writer.close()
    logger.close()


# ---------------------------------------------------------------------------
# UI contract: locked banner + unified threat state
# ---------------------------------------------------------------------------

def test_ui_has_lock_banner_and_mode_toggle():
    script = Path(__file__).resolve().parent / "UI" / "script.js"
    text = script.read_text(encoding="utf-8")

    assert 'role="alert"' in text
    assert "backups-locked-banner" in text
    assert "renderBackupLockBanner" in text
    assert "Review Threat &amp; Unlock" in text
    assert "Re-arm Decoys to Unlock" in text
    assert "threatSnapshot()" in text
    assert "network-mode-live" in text
    assert "network-mode-simulated" in text
    assert "set-network-mode" in text
    assert "/api/network/mode" in text


# ---------------------------------------------------------------------------
# Isolated / admin-disabled adapter state
# ---------------------------------------------------------------------------

def _write_adapters(tmp_path, adapters):
    path = tmp_path / "adapters.json"
    path.write_text(json.dumps(adapters), encoding="utf-8")
    return path


def test_network_status_detects_admin_disabled_adapter(tmp_path, monkeypatch):
    """A disabled adapter must report isolated even when it is not persisted.

    Windows can drop a disabled interface from active-IP enumeration, so the
    status payload merges the snapshot's admin state with the persisted list.
    """
    db = _init_db(tmp_path)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    adapters_file = _write_adapters(tmp_path, [
        _adapter("Ethernet0", admin="disabled", conn="disconnected"),
        _adapter("Wi-Fi", admin="enabled", conn="disconnected"),
    ])
    monkeypatch.setattr(api, "ADAPTERS_FILE", str(adapters_file))
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: [])
    client = _client(db, monkeypatch)

    status = client.get("/api/network/status").get_json()

    assert status["disabled_adapters"] == []
    assert status["admin_disabled_adapters"] == ["Ethernet0"]
    assert "Ethernet0" in status["affected_adapters"]
    assert status["isolated"] is True


def test_network_status_uses_persisted_list_when_snapshot_omits_adapter(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(app_paths, "get_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    adapters_file = _write_adapters(tmp_path, [])
    monkeypatch.setattr(api, "ADAPTERS_FILE", str(adapters_file))
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: ["Ethernet0"])
    client = _client(db, monkeypatch)

    status = client.get("/api/network/status").get_json()

    assert status["isolated"] is True
    assert status["affected_adapters"] == ["Ethernet0"]


def test_ui_isolated_adapter_suppresses_disconnect_and_offers_reconnect():
    script = Path(__file__).resolve().parent / "UI" / "script.js"
    text = script.read_text(encoding="utf-8")

    assert "Isolated / Disconnected" in text
    assert "networkIsolationState()" in text
    assert "data-action=\"open-reconnect\"" in text
    assert "Disconnect is disabled while adapters are disabled" in text
    assert "admin_disabled_adapters" in text
    assert "affected_adapters" in text


def test_ui_backup_now_button_and_locked_423_handling():
    script = Path(__file__).resolve().parent / "UI" / "script.js"
    text = script.read_text(encoding="utf-8")

    assert "requestBackupNow" in text
    assert "/api/backup/now" in text
    assert "Backup Now" in text
    assert "data-testid=\"backup-now\"" in text
    assert "Backups are locked" in text
    assert "HTTP\\s+423" in text
