"""Regression tests for the four live-VM bugs.

Covered here:

  * vault/config migration replaces one worker per role (no leaked duplicates)
  * a missing canary alerts/isolerates exactly once until Re-arm Decoys
  * re-isolating an already admin-disabled adapter skips ``netsh``
  * frozen protocol registration always resolves to ``CyberGuardFocus.exe``
  * the focus helper never opens a browser when the local API answers
  * ``notifier.log`` receives one startup banner per launch

Everything runs in temporary directories.  No built executable is launched and
the host's real ``%LOCALAPPDATA%\\CyberGuardSME`` tree is never touched.
"""

import subprocess
import sys
from pathlib import Path

import pytest

import api
import canary
import command_worker
import file_monitor as fm
import focus_protocol
import notifier
import start_system
import state_store
import windows_integration


class _FakeProc:
    """Popen stand-in that records terminate/wait/kill ordering."""

    _next_pid = 4000

    def __init__(self, stubborn=False):
        type(self)._next_pid += 1
        self.pid = type(self)._next_pid
        self.returncode = None
        self.terminated = 0
        self.killed = 0
        self.waits = []
        self._stubborn = stubborn
        self._first_wait = True

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated += 1
        if not self._stubborn:
            self.returncode = -15

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if self._stubborn and self._first_wait:
            self._first_wait = False
            raise subprocess.TimeoutExpired("fake-worker", timeout)
        if self.returncode is None:
            self.returncode = -15
        return self.returncode

    def kill(self):
        self.killed += 1
        self.returncode = -9


def _start_system_sandbox(monkeypatch, tmp_path, stubborn=False):
    spawned = []

    def fake_popen(cmd, **kwargs):
        proc = _FakeProc(stubborn=stubborn)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(start_system, "get_data_dir", lambda: tmp_path)
    monkeypatch.setattr(start_system.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(start_system, "procs", {})
    monkeypatch.setattr(start_system, "role_procs", {})
    monkeypatch.setattr(start_system, "restart_counts", {})
    monkeypatch.setattr(start_system, "log_files", {})
    monkeypatch.setattr(start_system, "started_order", [])
    monkeypatch.setattr(start_system.time, "sleep", lambda _seconds: None)
    return spawned


def test_vault_migration_replaces_exactly_one_worker_per_role(
        tmp_path, monkeypatch):
    _start_system_sandbox(monkeypatch, tmp_path)
    components = {comp["name"]: comp for comp in start_system.COMPONENTS}

    assert start_system.start_component(components["worker"])
    first_worker = start_system.role_procs["command_worker"]
    assert start_system.start_component(components["backup"])
    first_backup = start_system.role_procs["backup_agent"]

    # This is the exact path the supervisor takes after a vault move.
    assert start_system.restart_component("worker")
    second_worker = start_system.role_procs["command_worker"]
    assert start_system.restart_component("backup")
    second_backup = start_system.role_procs["backup_agent"]

    assert first_worker is not second_worker
    assert first_backup is not second_backup
    assert first_worker.terminated == 1
    assert first_backup.terminated == 1
    # Strictly one live handle per process role.
    assert start_system.procs["worker"] is second_worker
    assert start_system.procs["backup"] is second_backup
    assert set(start_system.role_procs) == {
        "command_worker", "backup_agent"}
    assert len(start_system.started_order) == len(set(start_system.started_order))


def test_worker_replacement_force_kills_after_wait_timeout(
        tmp_path, monkeypatch):
    _start_system_sandbox(monkeypatch, tmp_path, stubborn=True)
    components = {comp["name"]: comp for comp in start_system.COMPONENTS}

    assert start_system.start_component(components["worker"])
    old = start_system.role_procs["command_worker"]
    assert start_system.start_component(components["worker"])

    assert old.terminated == 1
    assert old.killed == 1
    assert old.waits and old.waits[0] == 5.0
    assert start_system.role_procs["command_worker"] is not old


def _canary_handler(root: Path, db_path: Path):
    logger = fm.ActivityLogger(str(root / "activity.csv"))
    handler = fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(root), db_path=str(db_path),
        alert_cooldown=0.0, alert_writer=fm._AlertWriter(str(db_path)),
        enable_canary=True, canary_debounce_seconds=0.0,
        canary_global_cooldown=0.0)
    # Ignore the deployment suppression window; the attack starts later.
    handler._canary_rearm_until = 0.0
    return handler


def test_missing_canary_latches_one_incident_until_rearm(tmp_path):
    root = tmp_path / "Watched"
    root.mkdir()
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    handler = _canary_handler(root, db_path)
    try:
        victim = next(
            path for path in root.iterdir()
            if canary.is_canary_file(str(path)))
        victim.unlink()

        # A missing decoy is re-observed on every heartbeat poll.
        for _ in range(6):
            handler._canary_rearm_until = 0.0
            handler._scan_canary_hashes()

        alerts = state_store.get_alerts(str(db_path))
        assert len(alerts) == 1, alerts
        assert alerts[0]["event_type"] == "missing"

        # Re-arm Decoys clears the latch and allows a fresh incident.  The
        # re-arm may redeploy the missing decoy, so ensure one is missing when
        # the watchdog next runs.
        handler.reload_canary_baselines()
        missing = [
            path for path in handler._canary_baseline
            if not Path(path).exists()
        ]
        if not missing:
            next(
                path for path in root.iterdir()
                if canary.is_canary_file(str(path))
            ).unlink()
        handler._canary_rearm_until = 0.0
        handler._scan_canary_hashes()
        assert len(state_store.get_alerts(str(db_path))) == 2
    finally:
        handler.alert_writer.close()
        handler.logger.close()


def test_isolation_is_idempotent_when_adapter_already_disabled(
        tmp_path, monkeypatch):
    adapter = {
        "name": "Ethernet",
        "admin_state": "disabled",
        "connection_state": "disconnected",
        "type": "dedicated",
        "active": False,
    }
    monkeypatch.setattr(
        command_worker, "_detect_adapters", lambda: [dict(adapter)])
    monkeypatch.setattr(command_worker, "is_admin", lambda: True)
    monkeypatch.setattr(command_worker, "get_data_dir", lambda: tmp_path)

    calls = []

    def forbidden_netsh(args):
        calls.append(list(args))
        raise AssertionError("netsh must not run for an isolated adapter")

    monkeypatch.setattr(command_worker, "_netsh_run", forbidden_netsh)

    ok, message = command_worker.isolate_network(
        {"reason": "canary_tripwire"}, mode="live")
    assert ok is True
    assert "already isolated" in message
    assert calls == []


class _FakeWinreg:
    HKEY_CURRENT_USER = 1
    HKEY_LOCAL_MACHINE = 2
    KEY_SET_VALUE = 2
    KEY_READ = 4
    REG_SZ = 1

    def __init__(self):
        self.values = {}

    def CreateKeyEx(self, root, path, reserved, access):
        self.values.setdefault((root, path), {})
        return (root, path)

    def SetValueEx(self, key, name, reserved, value_type, value):
        self.values[key][name] = value

    def OpenKey(self, root, path, reserved, access):
        key = (root, path)
        if key not in self.values:
            raise FileNotFoundError(path)
        return key

    def QueryValueEx(self, key, name):
        return self.values[key][name], self.REG_SZ

    def DeleteKey(self, root, path):
        target = (root, path)
        self.values.pop(target, None)
        for key in list(self.values):
            if key[0] == root and key[1].startswith(path + "\\"):
                self.values.pop(key, None)

    def CloseKey(self, key):
        pass


def _read_command(fake, root, scheme):
    return fake.values[
        (root, rf"Software\Classes\{scheme}\shell\open\command")
    ][""]


def test_frozen_protocol_registration_always_uses_focus_helper(tmp_path):
    exe = tmp_path / "CyberGuardSME.exe"
    exe.write_bytes(b"")
    helper = tmp_path / "CyberGuardFocus.exe"
    helper.write_bytes(b"")
    fake = _FakeWinreg()

    result = windows_integration.register_all(
        winreg_module=fake, frozen=True, executable=exe,
        helper_executable=str(helper))

    assert result["protocol"] is True
    for scheme in windows_integration.PROTOCOL_SCHEMES:
        command = _read_command(fake, fake.HKEY_CURRENT_USER, scheme)
        assert command == f'"{helper}" "%1"'
        assert "CyberGuardSME.exe" not in command
        assert "--focus" not in command


def _seed_user_protocol(fake, scheme, command):
    key = fake.CreateKeyEx(
        fake.HKEY_CURRENT_USER,
        rf"Software\Classes\{scheme}\shell\open\command", 0, 2)
    fake.SetValueEx(key, "", 0, fake.REG_SZ, command)


def test_frozen_internal_helper_path_is_normalized_and_hklm_wins(
        tmp_path):
    install = tmp_path / "Program Files" / "CyberGuardSME"
    install.mkdir(parents=True)
    exe = install / "CyberGuardSME.exe"
    exe.write_bytes(b"")
    helper = install / "CyberGuardFocus.exe"
    helper.write_bytes(b"")
    internal = install / "_internal" / "CyberGuardFocus.exe"
    internal.parent.mkdir()
    internal.write_bytes(b"")

    fake = _FakeWinreg()
    for scheme in windows_integration.PROTOCOL_SCHEMES:
        _seed_user_protocol(
            fake, scheme,
            f'"{internal}" "%1"')  # stale, unelevated, and inside _internal

    result = windows_integration.register_all(
        winreg_module=fake, frozen=True, executable=exe,
        helper_executable=str(internal), elevated=True)

    assert result["protocol"] is True
    assert result["root"] == "HKLM"
    for scheme in windows_integration.PROTOCOL_SCHEMES:
        command = _read_command(
            fake, fake.HKEY_LOCAL_MACHINE, scheme)
        assert command == f'"{helper}" "%1"'
        assert "_internal\\CyberGuardFocus" not in command
        assert "CyberGuardSME.exe" not in command
        # Stale HKCU override is gone now that the machine handler is valid.
        assert (fake.HKEY_CURRENT_USER,
                rf"Software\Classes\{scheme}") not in fake.values
        assert (fake.HKEY_CURRENT_USER,
                rf"Software\Classes\{scheme}\shell\open\command") not in fake.values


def test_focus_helper_api_fallback_never_opens_browser(monkeypatch):
    monkeypatch.setattr(
        focus_protocol, "read_runtime",
        lambda: {"port": 5055, "token": "tok"})
    monkeypatch.setattr(focus_protocol, "_api_alive", lambda _port: True)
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
        lambda port, token, tab, timeout=2.0: None)

    fallback = []
    monkeypatch.setattr(
        focus_protocol, "request_focus_tab",
        lambda port, token, tab, timeout=2.0: fallback.append(tab) or {"ok": True})

    assert focus_protocol.main(["cyberguardsme://open?tab=alerts"]) == 0
    assert fallback == ["alerts"]
    assert opened == []


def test_focus_routes_accept_shared_token_and_reject_cross_origin(
        tmp_path, monkeypatch):
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    token_path = tmp_path / "focus_token"
    token = "shared-session-token"
    token_path.write_text(token, encoding="utf-8")

    monkeypatch.setattr(api, "DB_PATH", str(db_path))
    monkeypatch.setattr(
        api, "read_focus_token",
        lambda: token_path.read_text(encoding="utf-8").strip())
    monkeypatch.setattr(api, "_RUNTIME_INITIALIZED", True)
    monkeypatch.setattr(api, "_RUNTIME_TOKEN", token)
    monkeypatch.setattr(
        api, "_restore_native_window_from_api", lambda: True)

    client = api.app.test_client()
    for path in ("/api/window/focus", "/api/focus-tab"):
        ok = client.post(
            path, json={"tab": "alerts", "token": token},
            headers={"Origin": "http://127.0.0.1:5000"})
        assert ok.status_code == 200, (path, ok.get_json())
        assert ok.get_json()["ok"] is True

        wrong = client.post(
            path, json={"tab": "alerts", "token": "wrong"},
            headers={"Origin": "http://127.0.0.1:5000"})
        assert wrong.status_code == 403

        missing = client.post(
            path, json={"tab": "alerts"},
            headers={"Origin": "http://127.0.0.1:5000"})
        assert missing.status_code == 403

        # Untrusted cross-origin requests are still blocked even with the
        # correct token (CSRF / DNS-rebinding guard stays intact).
        cross = client.post(
            path, json={"tab": "alerts", "token": token},
            headers={"Origin": "http://evil.example"})
        assert cross.status_code == 403


def test_focus_helper_reads_machine_shared_token(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    monkeypatch.delenv("CG_FOCUS_TOKEN_DIR", raising=False)
    shared = tmp_path / "CyberGuardSME" / "focus_token"
    shared.parent.mkdir(parents=True)
    shared.write_text("cross-account-token", encoding="utf-8")

    monkeypatch.setattr(
        focus_protocol, "read_runtime",
        lambda: {"port": 5000, "token": ""})
    monkeypatch.setattr(focus_protocol, "_api_alive", lambda _port: True)
    monkeypatch.setattr(
        focus_protocol, "allow_set_foreground_window", lambda: True)
    seen = []
    monkeypatch.setattr(
        focus_protocol, "request_focus",
        lambda port, token, tab, timeout=2.0: (
            seen.append(token) or {"ok": True}))
    monkeypatch.setattr(
        focus_protocol, "launch_elevated_app",
        lambda: pytest.fail("must not launch the elevated app"))

    assert focus_protocol.main(["cyberguardsme://open?tab=alerts"]) == 0
    assert seen == ["cross-account-token"]


def test_notifier_stdout_capture_does_not_duplicate_notifier_log(
        tmp_path, monkeypatch):
    _start_system_sandbox(monkeypatch, tmp_path)
    components = {comp["name"]: comp for comp in start_system.COMPONENTS}

    assert start_system.start_component(components["notifier"])
    log_file = start_system.log_files["notifier"]
    try:
        assert Path(log_file.name).name == "notifier.console.log"
        assert (tmp_path / "notifier.console.log").exists()
        # The launcher must not create/write notifier.log: notifier.py's own
        # FileHandler is the only writer there.
        assert not (tmp_path / "notifier.log").exists()
    finally:
        log_file.close()


def test_notifier_logging_initializes_once(tmp_path, monkeypatch):
    log_path = tmp_path / "notifier.log"
    logger = notifier.logger
    saved_handlers = list(logger.handlers)
    for handler in saved_handlers:
        logger.removeHandler(handler)

    monkeypatch.setattr(notifier, "_logging_configured", False)
    try:
        notifier.configure_logging(str(log_path))
        notifier.configure_logging(str(log_path))
        # Simulate an importlib reload resetting the module flag while the
        # logger/handlers survive.
        monkeypatch.setattr(notifier, "_logging_configured", False)
        notifier.configure_logging(str(log_path))

        logger.info("Notifier starting (db=test, poll=1s).")
        logger.info("Protection heartbeat restored.")
        for handler in logger.handlers:
            handler.flush()

        text = log_path.read_text(encoding="utf-8").splitlines()
        starts = [line for line in text if "Notifier starting" in line]
        events = [line for line in text if "heartbeat restored" in line]
        assert len(starts) == 1
        assert len(events) == 1
        assert len(logger.handlers) == 2
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        for handler in saved_handlers:
            logger.addHandler(handler)
