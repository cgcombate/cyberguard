"""Unit tests for RQ3 containment: failed-disconnect status + failsafe timer.

These tests never call real netsh: subprocess.run, _detect_adapters and
_publish_adapters are all monkeypatched.
"""

import json
import time

import pytest

import command_worker as cw
import state_store


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _elevated_real_network_env(monkeypatch):
    """Tests here drive the REAL (opt-in) network path, so simulate an
    elevated operator session; isolation itself stays fully mocked."""
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    monkeypatch.setattr(cw, "persist_disabled_adapters", lambda names: list(names))
    monkeypatch.setattr(cw, "get_disabled_adapters", lambda: [])


class _Result:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _adapter(name="Ethernet", admin="enabled", conn="connected"):
    return {
        "name": name,
        "admin_state": admin,
        "connection_state": conn,
        "active": conn == "connected",
    }


def _init_db(tmp_path):
    db = tmp_path / "containment.db"
    state_store.init_db(str(db))
    return db


def _process(db, ctype, payload, *, allow_real, failsafe_seconds=0,
             deadlines=None):
    cmd_id = state_store.insert_command(str(db), ctype, payload)
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(
        row, str(db), str(db.parent / "backups"), allow_real,
        restore_root=None,
        failsafe_seconds=failsafe_seconds,
        failsafe_deadlines=deadlines,
    )
    return state_store.get_command(str(db), cmd_id)


def _seq_detect(monkeypatch, *snapshots):
    """Make _detect_adapters return each snapshot in turn (last one repeats)."""
    calls = {"n": 0}

    def fake():
        index = min(calls["n"], len(snapshots) - 1)
        calls["n"] += 1
        return [dict(a) for a in snapshots[index]]

    monkeypatch.setattr(cw, "_detect_adapters", fake)
    return calls


def _fake_run(monkeypatch, result=None, exc=None):
    calls = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        if exc is not None:
            raise exc
        return result

    monkeypatch.setattr(cw.subprocess, "run", fake_run)
    return calls


def _forbid_run(monkeypatch):
    def fake_run(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(cw.subprocess, "run", fake_run)


def _record_publish(monkeypatch):
    calls = []

    def fake_publish():
        calls.append(True)

    monkeypatch.setattr(cw, "_publish_adapters", fake_publish)
    return calls


# ---------------------------------------------------------------------------
# Simulated mode must remain unchanged (test_integration.py compatibility)
# ---------------------------------------------------------------------------

def test_simulated_disconnect_is_done_and_does_not_arm_failsafe(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    published = _record_publish(monkeypatch)
    deadlines = {}

    row = _process(db, "disconnect_computer", {"reason": "test"},
                   allow_real=False, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "done"
    assert "SIMULATED" in row["result_message"]
    assert deadlines == {}
    assert published == []


def test_simulated_reconnect_is_done_and_does_not_arm_failsafe(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    published = _record_publish(monkeypatch)
    deadlines = {}

    row = _process(db, "reconnect_computer", {"interface": "Ethernet"},
                   allow_real=False, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "done"
    assert "SIMULATED" in row["result_message"]
    assert deadlines == {}
    assert published == []


# ---------------------------------------------------------------------------
# Failed real disconnects must persist status="failed" and never arm failsafe
# ---------------------------------------------------------------------------

def test_real_disconnect_missing_interface_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    published = _record_publish(monkeypatch)
    _forbid_run(monkeypatch)
    deadlines = {}

    row = _process(db, "disconnect_computer", {}, allow_real=True,
                   failsafe_seconds=30, deadlines=deadlines)

    assert row["status"] == "failed"
    assert "no 'interface'" in row["result_message"]
    assert deadlines == {}
    assert published  # real attempt always refreshes the adapter snapshot


def test_real_disconnect_interface_not_found_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    _seq_detect(monkeypatch, [])
    _forbid_run(monkeypatch)
    deadlines = {}

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "failed"
    assert "not found" in row["result_message"]
    assert deadlines == {}


def test_real_disconnect_netsh_nonzero_exit_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    _seq_detect(monkeypatch, [_adapter()])
    _fake_run(monkeypatch, _Result(returncode=1, stderr="Access is denied.\n"))
    deadlines = {}

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "failed"
    assert "netsh exited 1" in row["result_message"]
    assert "Access is denied" in row["result_message"]
    assert deadlines == {}


def test_real_disconnect_empty_post_detection_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    _seq_detect(monkeypatch, [_adapter()], [])
    _fake_run(monkeypatch, _Result(returncode=0))
    deadlines = {}

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "failed"
    assert "missing after disable" in row["result_message"]
    assert deadlines == {}


def test_real_disconnect_still_enabled_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    _seq_detect(monkeypatch, [_adapter()], [_adapter()])
    _fake_run(monkeypatch, _Result(returncode=0))
    deadlines = {}

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "failed"
    assert "still" in row["result_message"]
    assert deadlines == {}


def test_real_disconnect_exception_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    _seq_detect(monkeypatch, [_adapter()])
    _fake_run(monkeypatch, exc=RuntimeError("boom"))
    deadlines = {}

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "failed"
    assert "boom" in row["result_message"]
    assert deadlines == {}


# ---------------------------------------------------------------------------
# Successful real disconnect arms the failsafe and refreshes adapters
# ---------------------------------------------------------------------------

def test_real_disconnect_success_arms_failsafe_and_publishes(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    published = _record_publish(monkeypatch)
    _seq_detect(monkeypatch,
                [_adapter()],
                [_adapter(admin="disabled", conn="disconnected")])
    _fake_run(monkeypatch, _Result(returncode=0))
    deadlines = {}
    before = time.monotonic()

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "done"
    assert "disabled" in row["result_message"]
    assert published
    assert "Ethernet" in deadlines
    assert deadlines["Ethernet"] >= before + 30


def test_real_disconnect_success_without_failsafe_does_not_arm(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    _seq_detect(monkeypatch,
                [_adapter()],
                [_adapter(admin="disabled", conn="disconnected")])
    _fake_run(monkeypatch, _Result(returncode=0))
    deadlines = {}

    row = _process(db, "disconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=0,
                   deadlines=deadlines)

    assert row["status"] == "done"
    assert deadlines == {}


# ---------------------------------------------------------------------------
# Manual real reconnect cancels the pending deadline
# ---------------------------------------------------------------------------

def test_manual_real_reconnect_cancels_failsafe_and_publishes(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    published = _record_publish(monkeypatch)
    _seq_detect(monkeypatch,
                [_adapter(admin="disabled", conn="disconnected")],
                [_adapter(admin="enabled", conn="connected")])
    _fake_run(monkeypatch, _Result(returncode=0))
    deadlines = {"Ethernet": time.monotonic() + 100}

    row = _process(db, "reconnect_computer", {"interface": "Ethernet"},
                   allow_real=True, failsafe_seconds=30,
                   deadlines=deadlines)

    assert row["status"] == "done"
    assert "reconnected" in row["result_message"]
    assert "Ethernet" not in deadlines
    assert published


# ---------------------------------------------------------------------------
# Expired failsafe deadlines fire exactly once and write a command row
# ---------------------------------------------------------------------------

def test_failsafe_expired_reconnect_success_records_done_once(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    published = _record_publish(monkeypatch)
    calls = []

    def fake_reconnect(payload, allow_real):
        calls.append((payload, allow_real))
        return True, f"REAL: interface '{payload['interface']}' reconnected (opt-in)"

    monkeypatch.setattr(cw, "_real_reconnect", fake_reconnect)
    deadlines = {"Ethernet": time.monotonic() - 1}

    cw._process_failsafe_reconnects(str(db), deadlines, True)

    assert calls == [({"interface": "Ethernet",
                       "reason": "failsafe_timeout"}, True)]
    assert deadlines == {}
    assert published

    rows = state_store.list_commands(str(db))
    auto = [r for r in rows if r["type"] == "reconnect_computer"]
    assert len(auto) == 1
    assert auto[0]["status"] == "done"
    assert "reconnected" in auto[0]["result_message"]
    assert json.loads(auto[0]["payload"]) == {
        "interface": "Ethernet", "reason": "failsafe_timeout"}

    # Subsequent ticks must not re-fire the same deadline.
    cw._process_failsafe_reconnects(str(db), deadlines, True)
    assert len(calls) == 1
    rows_after = state_store.list_commands(str(db))
    assert len([r for r in rows_after if r["type"] == "reconnect_computer"]) == 1


def test_failsafe_expired_reconnect_failure_records_failed_once(
        tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    calls = []

    def fake_reconnect(payload, allow_real):
        calls.append((payload, allow_real))
        return False, "REAL reconnect failed: netsh exited 5: Access is denied."

    monkeypatch.setattr(cw, "_real_reconnect", fake_reconnect)
    deadlines = {"Ethernet": time.monotonic() - 1}

    cw._process_failsafe_reconnects(str(db), deadlines, True)

    assert len(calls) == 1
    assert deadlines == {}

    rows = state_store.list_commands(str(db))
    auto = [r for r in rows if r["type"] == "reconnect_computer"]
    assert len(auto) == 1
    assert auto[0]["status"] == "failed"
    assert "Access is denied" in auto[0]["result_message"]

    cw._process_failsafe_reconnects(str(db), deadlines, True)
    assert len(calls) == 1


def test_failsafe_no_deadlines_is_noop(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    _record_publish(monkeypatch)
    calls = []
    monkeypatch.setattr(cw, "_real_reconnect",
                        lambda payload, allow_real: calls.append(payload))

    cw._process_failsafe_reconnects(str(db), {}, True)

    assert calls == []
    assert state_store.list_commands(str(db)) == []
