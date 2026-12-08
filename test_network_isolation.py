"""Tests for Windows network isolation hardening.

Covers the admin elevation gate, safe netsh subprocess invocation, persisted
disabled-adapter state, un-elevated 403 handling, and canary auto-isolate
wiring. These tests never touch a real network adapter: every subprocess call
and elevation check is mocked.
"""

import subprocess
import sys
from types import SimpleNamespace

import command_worker as cw
import state_store
import api


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _init_db(tmp_path):
    db = tmp_path / "network.db"
    state_store.init_db(str(db))
    return db


def _client(db, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(db))
    api.app.config.update(TESTING=True)
    return api.app.test_client()


def _adapter(name="Ethernet", admin="enabled", conn="connected"):
    return {
        "name": name,
        "admin_state": admin,
        "connection_state": conn,
        "active": conn == "connected",
    }


def _seq_detect(monkeypatch, *snapshots):
    """Make _detect_adapters return each snapshot in turn (last one repeats)."""
    calls = {"n": 0}

    def fake():
        index = min(calls["n"], len(snapshots) - 1)
        calls["n"] += 1
        return [dict(a) for a in snapshots[index]]

    monkeypatch.setattr(cw, "_detect_adapters", fake)
    return calls


def _fake_netsh_run(monkeypatch, result=None, exc=None):
    calls = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        if exc is not None:
            raise exc
        return result

    monkeypatch.setattr(cw.subprocess, "run", fake_run)
    return calls


def _ok_result():
    return SimpleNamespace(returncode=0, stdout="", stderr="")


def _forbid_run(monkeypatch):
    def fake_run(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(cw.subprocess, "run", fake_run)


# ---------------------------------------------------------------------------
# Admin elevation detection (fails safe to False)
# ---------------------------------------------------------------------------

def test_admin_detection_fails_safe_to_false(monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    assert cw.is_admin() is False


def test_admin_detection_true_when_elevated(monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    assert cw.is_admin() is True


# ---------------------------------------------------------------------------
# /api/status exposes the admin gate
# ---------------------------------------------------------------------------

def test_status_exposes_is_admin_false_when_not_elevated(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["is_admin"] is False


def test_status_exposes_is_admin_true_when_elevated(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    data = _client(db, monkeypatch).get("/api/status").get_json()
    assert data["is_admin"] is True


# ---------------------------------------------------------------------------
# API rejects un-elevated manual network commands with 403 requires_admin
# ---------------------------------------------------------------------------

def test_un_elevated_manual_isolate_rejected_403_requires_admin(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    client = _client(db, monkeypatch)
    before = len(state_store.list_commands(str(db), limit=100))

    res = client.post("/api/commands", json={
        "type": "disconnect_computer",
        "payload": {"reason": "manual", "interface": "Ethernet"},
    })
    assert res.status_code == 403
    body = res.get_json()
    assert body["requires_admin"] is True
    assert "administrator" in str(body.get("error", "")).lower()
    assert len(state_store.list_commands(str(db), limit=100)) == before


def test_un_elevated_manual_reconnect_rejected_403_requires_admin(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    client = _client(db, monkeypatch)
    before = len(state_store.list_commands(str(db), limit=100))

    res = client.post("/api/commands", json={
        "type": "reconnect_computer",
        "payload": {"reason": "manual", "interface": "Ethernet"},
    })
    assert res.status_code == 403
    assert res.get_json()["requires_admin"] is True
    assert len(state_store.list_commands(str(db), limit=100)) == before


def test_elevated_manual_network_command_accepted(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    client = _client(db, monkeypatch)

    res = client.post("/api/commands", json={
        "type": "disconnect_computer",
        "payload": {"reason": "manual", "interface": "Ethernet"},
    })
    assert res.status_code == 201
    assert res.get_json()["status"] == "pending"

    res = client.post("/api/commands", json={
        "type": "reconnect_computer",
        "payload": {"reason": "manual", "interface": "Ethernet"},
    })
    assert res.status_code == 201


# ---------------------------------------------------------------------------
# Worker: un-elevated real network operations refuse to run
# ---------------------------------------------------------------------------

def test_un_elevated_real_disconnect_refuses_without_netsh(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    _forbid_run(monkeypatch)

    ok, msg = cw._real_disconnect({"interface": "Ethernet"}, allow_real=True)
    assert ok is False
    assert "administrator" in msg.lower()


def test_un_elevated_real_reconnect_refuses_without_netsh(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)
    _forbid_run(monkeypatch)

    ok, msg = cw._real_reconnect({"interface": "Ethernet"}, allow_real=True)
    assert ok is False
    assert "administrator" in msg.lower()


# ---------------------------------------------------------------------------
# Worker: safe netsh invocation + admin-gated real disconnect persistence
# ---------------------------------------------------------------------------

def test_netsh_uses_list_args_no_shell_and_no_window(monkeypatch):
    calls = _fake_netsh_run(monkeypatch, result=_ok_result())
    cw._netsh_run(["interface", "show", "interface"])
    args, kwargs = calls[0]
    assert args[0] == ["netsh", "interface", "show", "interface"]
    assert kwargs.get("shell") is False
    expected_flags = (
        subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    )
    assert kwargs.get("creationflags") == expected_flags


def test_real_disconnect_admin_persists_disabled_adapter(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    _seq_detect(
        monkeypatch,
        [_adapter()],
        [_adapter(admin="disabled", conn="disconnected")],
    )
    calls = _fake_netsh_run(monkeypatch, result=_ok_result())

    persisted = []

    def _persist(names):
        persisted.append(list(names))
        return list(names)

    monkeypatch.setattr(cw, "persist_disabled_adapters", _persist)
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: [])

    ok, msg = cw._real_disconnect({"interface": "Ethernet"}, allow_real=True)

    assert ok is True
    assert calls, "netsh must be invoked for a real disconnect"
    netsh_args = calls[0][0][0]
    assert netsh_args[:2] == ["netsh", "interface"]
    assert netsh_args[-1] == "admin=disabled"
    assert persisted, "successful real disconnect must persist the disabled adapter"


def test_real_disconnect_failure_does_not_persist_disabled_state(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    _seq_detect(monkeypatch, [_adapter()], [_adapter()])  # still enabled -> post-check fails
    _fake_netsh_run(monkeypatch, result=SimpleNamespace(returncode=0, stdout="", stderr=""))

    persisted = []

    def _persist(names):
        persisted.append(list(names))
        return list(names)

    monkeypatch.setattr(cw, "persist_disabled_adapters", _persist)
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: [])

    ok, msg = cw._real_disconnect({"interface": "Ethernet"}, allow_real=True)

    assert ok is False
    assert persisted == []


def test_real_reconnect_clears_persisted_disabled_adapter(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    _seq_detect(
        monkeypatch,
        [_adapter(admin="disabled", conn="disconnected")],
        [_adapter(admin="enabled", conn="connected")],
    )
    _fake_netsh_run(monkeypatch, result=_ok_result())

    cleared = []

    def _persist(names):
        cleared.append(list(names))
        return list(names)

    monkeypatch.setattr(cw, "persist_disabled_adapters", _persist)
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: ["Ethernet"])

    ok, msg = cw._real_reconnect({"interface": "Ethernet"}, allow_real=True)

    assert ok is True
    assert "reconnected" in msg
    assert cleared == [[]]


# ---------------------------------------------------------------------------
# Canary auto-isolate wiring
# ---------------------------------------------------------------------------

def _build_canary_handler(tmp_path, monkeypatch):
    import file_monitor as fm
    monkeypatch.setattr(fm, "state_store", state_store)
    db = tmp_path / "canary_state.db"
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

    def fake_insert(dbp, ctype, payload):
        inserted.append((ctype, payload))
        return 1, 0

    monkeypatch.setattr(state_store, "insert_command", fake_insert)
    monkeypatch.setattr(state_store, "get_auto_isolate_on_canary",
                        lambda dbp: True)
    monkeypatch.setattr(state_store, "set_backup_lock", lambda dbp, locked, reason="": None)
    monkeypatch.setattr(state_store, "heartbeat", lambda dbp, comp, state: None)
    monkeypatch.setattr(state_store, "append_alert_affected_files", lambda dbp, aid, paths: 0)
    monkeypatch.setattr(state_store, "insert_alert", lambda *a, **k: (1, 0))
    admin_warnings = {}

    def _set_setting(dbp, key, value):
        if key == "canary_admin_required_warning":
            admin_warnings[key] = value
        return None

    monkeypatch.setattr(state_store, "set_setting", _set_setting)

    def capture(alert, force=False):
        handler.alerts.append(alert)

    handler._maybe_alert = capture

    return handler, db, inserted, writer, logger, admin_warnings


def _canary_trip(handler, path):
    handler._canary_tripwire("modified", str(path), before_hash="a", after_hash="b")


def test_canary_auto_isolate_invokes_isolation_when_elevated(tmp_path, monkeypatch):
    handler, db, inserted, writer, logger, _warnings = _build_canary_handler(tmp_path, monkeypatch)
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)

    _canary_trip(handler, tmp_path / "decoy_canary.txt")

    assert inserted, "auto-isolate must enqueue a disconnect command when elevated"
    assert inserted[0][0] == "disconnect_computer"
    assert inserted[0][1]["reason"] == "canary_tripwire"

    writer.close()
    logger.close()


def test_canary_auto_isolate_records_admin_required_warning_when_un_elevated(
        tmp_path, monkeypatch):
    handler, db, inserted, writer, logger, admin_warnings = _build_canary_handler(tmp_path, monkeypatch)
    monkeypatch.setattr(cw, "_detect_admin", lambda: False)

    _canary_trip(handler, tmp_path / "decoy_canary.txt")

    assert inserted == [], "un-elevated trips must not queue a destructive command"
    assert admin_warnings.get("canary_admin_required_warning") is not None

    writer.close()
    logger.close()
