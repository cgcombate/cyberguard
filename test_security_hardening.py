"""Security hardening tests for restore.py, command_worker.py and api.py."""

import csv
import json
import os
import subprocess
from pathlib import Path

import pytest

import api
import command_worker as cw
import restore
import state_store


SAFE_HOSTS = {"127.0.0.1", "localhost", "::1"}
SAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
COMMAND_TYPES = {"dismiss_alert", "resolve_alert", "restore_snapshot",
                 "disconnect_computer", "reconnect_computer"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _adapter(name="Ethernet", admin="enabled", conn="connected"):
    return {
        "name": name,
        "admin_state": admin,
        "connection_state": conn,
        "active": conn == "connected",
    }


def _write_index(snapshot_dir, entries):
    with open(snapshot_dir / "index.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rel_path", "size", "mtime"])
        for rel, (size, mtime) in entries.items():
            w.writerow([rel, size, mtime])


def _init_db(tmp_path):
    db = tmp_path / "security.db"
    state_store.init_db(str(db))
    return db


def _process(db, ctype, payload, *, allow_real, backups_root=None, restore_root=None,
            failsafe_seconds=0, deadlines=None):
    cmd_id = state_store.insert_command(str(db), ctype, payload)
    row = state_store.get_command(str(db), cmd_id)
    cw.process_command(
        row, str(db),
        str(backups_root if backups_root is not None else db.parent / "backups"),
        allow_real, restore_root=restore_root,
        failsafe_seconds=failsafe_seconds, failsafe_deadlines=deadlines,
    )
    return state_store.get_command(str(db), cmd_id)


def _raise_timeout(*args, **kwargs):
    raise subprocess.TimeoutExpired(cmd=["netsh", "interface", "show", "interface"],
                                    timeout=10)


# ---------------------------------------------------------------------------
# restore.py - malicious / unsafe paths
# ---------------------------------------------------------------------------

def test_restore_rejects_malicious_index_entries_and_restores_valid(tmp_path):
    snap = tmp_path / "backup_20260101_000000"
    snap.mkdir()
    (snap / "hello.txt").write_bytes(b"hello world\n")
    _write_index(snap, {
        "hello.txt": (12, 1000.0),
        "../evil.txt": (5, 1000.0),
        "C:\\Windows\\evil.txt": (5, 1000.0),
        "\\\\attacker\\share\\evil": (5, 1000.0),
        "": (5, 1000.0),
    })
    index = restore.load_index(snap)
    assert index is not None

    target_root = tmp_path / "restored"
    target_root.mkdir()

    restored, failed, _bytes = restore.restore_snapshot(snap, target_root, index)

    assert restored == 1
    assert failed == 4
    assert (target_root / "hello.txt").read_bytes() == b"hello world\n"
    assert not (tmp_path / "evil.txt").exists()


def test_restore_incremental_snapshot_finds_file_in_older_snapshot(tmp_path):
    backups = tmp_path / "backups"
    older = backups / "backup_20260101_000000"
    older.mkdir(parents=True)
    (older / "hello.txt").write_bytes(b"hello world\n")
    _write_index(older, {"hello.txt": (12, 1000.0)})

    newer = backups / "backup_20260102_000000"
    newer.mkdir(parents=True)
    (newer / "notes.txt").write_bytes(b"notes\n")
    _write_index(newer, {"notes.txt": (6, 1000.0)})

    target_root = tmp_path / "restored"
    target_root.mkdir()

    restored, failed, _bytes = restore.restore_snapshot(
        newer, target_root, {"hello.txt": (12, 1000.0)},
        all_snapshots=restore.list_snapshots(backups),
        target_snapshot_name="backup_20260102_000000",
    )
    assert restored == 1
    assert failed == 0
    assert (target_root / "hello.txt").read_bytes() == b"hello world\n"


def test_restore_rejects_symlinked_source(tmp_path, monkeypatch):
    snap = tmp_path / "backup_20260101_000000"
    snap.mkdir()
    (snap / "notes.txt").write_bytes(b"notes\n")

    target_root = tmp_path / "restored"
    target_root.mkdir()

    # Force the symlink guard so it always runs (symlink creation may need
    # privileges on Windows).
    monkeypatch.setattr(Path, "is_symlink", lambda self: True)
    restored, failed, _bytes = restore.restore_snapshot(
        snap, target_root, {"notes.txt": (6, 1000.0)})
    assert restored == 0
    assert failed == 1
    assert not (target_root / "notes.txt").exists()


def test_restore_rejects_symlinked_destination_without_clobber(tmp_path):
    snap = tmp_path / "backup_20260101_000000"
    snap.mkdir()
    (snap / "notes.txt").write_bytes(b"notes\n")

    target_root = tmp_path / "restored"
    target_root.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_bytes(b"do not clobber\n")
    try:
        os.symlink(str(outside), str(target_root / "notes.txt"))
    except OSError:
        pytest.skip("os.symlink requires privileges on this platform")

    restored, failed, _bytes = restore.restore_snapshot(
        snap, target_root, {"notes.txt": (6, 1000.0)})
    assert restored == 0
    assert failed == 1
    assert outside.read_bytes() == b"do not clobber\n"


# ---------------------------------------------------------------------------
# command_worker.py - restore command hardening
# ---------------------------------------------------------------------------

def test_restore_snapshot_ignores_payload_backup_root(tmp_path):
    db = _init_db(tmp_path)

    trusted = tmp_path / "backups"
    trusted_snap = trusted / "backup_20160101_000000"
    trusted_snap.mkdir(parents=True)
    (trusted_snap / "hello.txt").write_bytes(b"hello world\n")
    _write_index(trusted_snap, {"hello.txt": (12, 1000.0)})
    state_store.insert_snapshot(str(db), "backup_20160101_000000", 1, 12, 0.5, 0,
                                str(trusted), str(trusted))

    attacker = tmp_path / "attacker_backups"
    attacker_snap = attacker / "backup_20160101_000000"
    attacker_snap.mkdir(parents=True)
    (attacker_snap / "evil.txt").write_bytes(b"evil\n")
    _write_index(attacker_snap, {"evil.txt": (5, 1000.0)})

    target_root = tmp_path / "restored"
    target_root.mkdir()

    result = _process(
        db, "restore_snapshot",
        {"snapshot_name": "backup_20160101_000000", "target_folder": str(target_root),
         "backup_root": str(attacker)},
        allow_real=False, backups_root=trusted,
    )
    assert result["status"] == "done"
    assert (target_root / "hello.txt").read_bytes() == b"hello world\n"


@pytest.mark.parametrize("bad_name", ["../other", "sub/snap", "C:\\snap", ".."])
def test_restore_snapshot_rejects_unsafe_snapshot_names(tmp_path, bad_name):
    db = _init_db(tmp_path)
    result = _process(db, "restore_snapshot",
                      {"snapshot_name": bad_name, "target_folder": str(tmp_path / "restored")},
                      allow_real=False)
    assert result["status"] == "failed"


def test_detect_adapters_timeout_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(cw.subprocess, "run", _raise_timeout)
    assert cw._detect_adapters() == []


def test_real_disconnect_netsh_timeout_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_adapters", lambda: [_adapter()])
    monkeypatch.setattr(cw, "_publish_adapters", lambda: None)
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    monkeypatch.setattr(cw.subprocess, "run", _raise_timeout)
    result = _process(db, "disconnect_computer", {"interface": "Ethernet"}, allow_real=True)
    assert result["status"] == "failed"
    assert "timed out" in result["result_message"]


def test_real_reconnect_netsh_timeout_fails(tmp_path, monkeypatch):
    db = _init_db(tmp_path)
    monkeypatch.setattr(cw, "_detect_adapters", lambda: [_adapter()])
    monkeypatch.setattr(cw, "_publish_adapters", lambda: None)
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    monkeypatch.setattr(cw.subprocess, "run", _raise_timeout)
    result = _process(db, "reconnect_computer", {"interface": "Ethernet"}, allow_real=True)
    assert result["status"] == "failed"
    assert "timed out" in result["result_message"]


def test_publish_adapters_writes_json_and_refuses_symlink(tmp_path, monkeypatch):
    monkeypatch.setattr(cw, "_detect_adapters", lambda: [_adapter()])
    adapters_path = tmp_path / "adapters.json"
    monkeypatch.setattr(cw, "ADAPTERS_FILE", str(adapters_path))
    cw._publish_adapters()
    assert adapters_path.exists()
    assert json.loads(adapters_path.read_text()) == [_adapter()]

    link_path = tmp_path / "adapters_link.json"
    monkeypatch.setattr(cw, "ADAPTERS_FILE", str(link_path))
    monkeypatch.setattr(Path, "is_symlink", lambda self: True)
    cw._publish_adapters()
    assert not link_path.exists()


# ---------------------------------------------------------------------------
# api.py - request / response hardening
# ---------------------------------------------------------------------------

@pytest.fixture
def api_client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(tmp_path / "api_security.db"))
    state_store.init_db(api.DB_PATH)
    monkeypatch.setattr(api, "ADAPTERS_FILE", str(tmp_path / "adapters_security.json"))
    return api.app.test_client()


def test_api_host_guard_loopback_allowed(api_client):
    assert api_client.get("/api/status").status_code == 200
    assert api_client.get("/api/status", base_url="http://127.0.0.1:5000/").status_code == 200
    assert api_client.get("/api/status", base_url="http://localhost/").status_code == 200
    assert api_client.get("/api/status", base_url="http://[::1]:5000/").status_code == 200


def test_api_host_guard_rejects_unsafe_host(api_client):
    r = api_client.get("/api/status", base_url="http://evil.com:5000/")
    assert r.status_code == 403
    assert r.get_json() == {"error": "Forbidden host"}
    r = api_client.get("/api/status", headers={"Host": "127.0.0.1@evil.com"})
    assert r.status_code == 403
    assert r.get_json() == {"error": "Forbidden host"}


def test_api_origin_guard_on_post_commands(api_client, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    r = api_client.post("/api/commands", json={"type": "disconnect_computer"},
                       headers={"Origin": "https://evil.com"})
    assert r.status_code == 403
    assert r.get_json() == {"error": "Forbidden origin"}

    r = api_client.post("/api/commands", json={"type": "disconnect_computer"},
                       headers={"Origin": "http://127.0.0.1:5000"})
    assert r.status_code == 201

    r = api_client.post("/api/commands", json={"type": "disconnect_computer"})
    assert r.status_code == 201


def test_api_security_headers_present(api_client):
    r = api_client.get("/api/status")
    assert r.status_code == 200
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Referrer-Policy"] == "no-referrer"


def test_api_oversized_body_returns_413(api_client):
    r = api_client.post("/api/commands", json={"type": "disconnect_computer", "pad": "x" * 70000})
    assert r.status_code == 413
    assert r.get_json() == {"error": "Request body too large"}


def test_api_post_commands_validation(api_client, monkeypatch):
    monkeypatch.setattr(cw, "_detect_admin", lambda: True)
    r = api_client.post("/api/commands", json=[])
    assert r.status_code == 400

    r = api_client.post("/api/commands", json={"type": "bogus"})
    assert r.status_code == 400

    r = api_client.post("/api/commands", json={"type": "dismiss_alert", "payload": "x"})
    assert r.status_code == 400

    r = api_client.post("/api/commands", json={"type": "disconnect_computer"})
    assert r.status_code == 201

    r = api_client.post("/api/commands", json={"type": "disconnect_computer", "payload": None})
    assert r.status_code == 201


def test_api_limit_clamping_no_500s(api_client):
    assert api_client.get("/api/alerts?limit=-5").status_code == 200
    assert api_client.get("/api/alerts?limit=0").status_code == 200
    assert api_client.get("/api/alerts?limit=999999").status_code == 200
    assert api_client.get("/api/alerts?limit=abc").status_code == 200

    assert api_client.get("/api/snapshots?limit=-5").status_code == 200
    assert api_client.get("/api/snapshots?limit=0").status_code == 200
    assert api_client.get("/api/snapshots?limit=999999").status_code == 200
    assert api_client.get("/api/snapshots?limit=abc").status_code == 200

    assert api_client.get("/api/commands?limit=-5").status_code == 200
    assert api_client.get("/api/commands?limit=0").status_code == 200
    assert api_client.get("/api/commands?limit=999999").status_code == 200
    assert api_client.get("/api/commands?limit=abc").status_code == 200


def test_api_adapters_failure_returns_generic_error(api_client, tmp_path, monkeypatch):
    bad = tmp_path / "bad_adapters.json"
    bad.write_text("{not json")
    monkeypatch.setattr(api, "ADAPTERS_FILE", str(bad))
    r = api_client.get("/api/adapters")
    assert r.status_code == 500
    body = r.get_json()
    assert body == {"error": "Failed to read adapter state"}
    assert "not json" not in json.dumps(body)
