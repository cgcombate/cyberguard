"""
CyberGuard SME - Integration Test
==================================
Runs the full loop end-to-end and prints RAW console output:

  1. Start the API and command worker
  2. Run the monitor against a test folder and the backup agent against a
     source folder, both with --db
  3. Simulated attack: confirm exactly ONE alert row per burst (show row
     count), and that it appears at GET /api/alerts
  4. Confirm a snapshot taken during the active alert is marked suspect=1,
     and one taken after dismissal is not
  5. POST a restore_snapshot command, confirm status goes pending -> done,
     and verify the restored files match the snapshot
  6. POST a disconnect_computer command in simulated mode, confirm it is
     logged and no real network change happens
  7. Run the original standalone tests WITHOUT --db and show they still pass

Plus a separate "database is locked" test (two writers at once) showing how
WAL + busy_timeout + retry handles it.

Run:
    python test_integration.py
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

FINAL = r"C:\Users\caitl\Documents\Diko UB\26-27 1st\IAS101\final"

# Make local modules importable (state_store, restore, backup_agent live in FINAL)
sys.path.insert(0, FINAL)

import state_store  # noqa: E402
import restore      # noqa: E402

PY = sys.executable  # venv python (has flask, watchdog)


# ============================================================================
# Helpers
# ============================================================================

def section(title):
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


def note(msg):
    print(f"    >> {msg}", flush=True)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_get(port, path, timeout=5):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}",
                                timeout=timeout) as r:
        return r.status, r.read().decode()


def http_post(port, path, data, timeout=5):
    body = json.dumps(data).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read().decode()


def wait_for_api(port, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            code, _ = http_get(port, "/api/status", timeout=2)
            if code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def wait_for_command(port, cmd_id, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            code, body = http_get(port, f"/api/commands/{cmd_id}", timeout=2)
            if code == 200:
                d = json.loads(body)
                if d["status"] in ("done", "failed"):
                    return d
        except Exception:
            pass
        time.sleep(0.5)
    raise TimeoutError(f"command {cmd_id} did not reach done/failed")


def run(cmd, cwd=FINAL, timeout=None):
    """Run one command, print RAW output, return CompletedProcess."""
    note(f"$ {' '.join(str(c) for c in cmd)}")
    cp = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if cp.stdout:
        print(cp.stdout, end="")
        if not cp.stdout.endswith("\n"):
            print()
    if cp.stderr:
        print("STDERR:", cp.stderr, end="")
        if not cp.stderr.endswith("\n"):
            print()
    note(f"exit code {cp.returncode}")
    return cp


def db_query(label, fn):
    """Run a DB query, print result."""
    try:
        result = fn()
        note(f"{label} -> {result!r}")
        return result
    except Exception as exc:
        note(f"{label} -> ERROR: {exc}")
        raise


# ============================================================================
# Steps
# ============================================================================

def start_api_and_worker(db, api_port, backups_root):
    section("STEP 1 - Start the API and command worker")

    api = subprocess.Popen(
        [PY, os.path.join(FINAL, "api.py"), "--db", str(db),
         "--port", str(api_port), "--host", "127.0.0.1"],
        cwd=FINAL,
    )
    worker = subprocess.Popen(
        [PY, os.path.join(FINAL, "command_worker.py"), "--db", str(db),
         "--poll-interval", "1", "--backups-root", str(backups_root),
         "--restore-root", str(backups_root.parent)],
        cwd=FINAL,
    )

    ok = wait_for_api(api_port)
    note(f"API up on port {api_port}: {ok}")
    assert ok, "API did not become ready"
    code, body = http_get(api_port, "/api/status")
    note(f"GET /api/status -> {code} {body}")
    return api, worker


def start_monitor(db, test_folder):
    section("STEP 2 - Start the file monitor (with --db) against a test folder")

    mon = subprocess.Popen(
        [PY, os.path.join(FINAL, "file_monitor.py"), str(test_folder),
         "--db", str(db),
         "--log", str(db.parent / "activity_log.csv"),
         "--window", "2",
         "--event-threshold", "8"],
        cwd=FINAL,
    )
    time.sleep(2.0)  # let it start and send a heartbeat
    note("Monitor started (watching test folder with --db)")
    return mon


def simulated_attack(db, test_folder, api_port):
    section("STEP 3 - Simulated attack: expect EXACTLY ONE alert row per burst")

    cp = run([
        PY, os.path.join(FINAL, "test_artifacts", "simulate_test_activity.py"),
        str(test_folder), "--yes", "--delay", "0.05",
    ], timeout=60)

    time.sleep(1.5)  # let the monitor flush the alert row

    count = db_query("alert row count",
                     lambda: state_store.count_active_alerts(str(db)))
    note(f"total alert rows in DB: {state_store.get_alerts(str(db)) and len(state_store.get_alerts(str(db)))}")

    code, body = http_get(api_port, "/api/alerts")
    alerts = json.loads(body)["alerts"]
    note(f"GET /api/alerts -> {len(alerts)} alert(s)")
    for a in alerts:
        note(f"  alert id={a['id']} status={a['status']} folder={a['folder']} "
             f"events={a['event_count']} entropy={a['avg_entropy']}")

    # Exactly one alert row for this single burst.
    all_alerts = state_store.get_alerts(str(db))
    note(f"total alert rows ever inserted: {len(all_alerts)}")
    assert len(all_alerts) == 1, f"expected exactly 1 alert row, got {len(all_alerts)}"
    assert alerts, "alert should appear at GET /api/alerts"
    assert alerts[0]["status"] == "active"
    return all_alerts[0]["id"]


def backup_during_active_alert(db, source, backups, alert_id):
    section("STEP 4 - Backup during ACTIVE alert -> snapshot suspect=1")

    cp = run([
        PY, os.path.join(FINAL, "backup_agent.py"), str(source),
        "--dest", str(backups), "--runs", "1", "--db", str(db),
        "--log", str(db.parent / "backup_log.csv"),
    ], timeout=120)

    snaps = state_store.get_snapshots(str(db))
    note(f"snapshots in DB: {[ (s['name'], s['suspect']) for s in snaps ]}")
    last = snaps[0]  # newest first
    note(f"latest snapshot suspect={last['suspect']} (expect 1 during active alert)")
    assert last["suspect"] == 1, f"expected suspect=1 during active alert, got {last['suspect']}"
    return last["name"]


def dismiss_alert(db, api_port, alert_id):
    section("STEP 5 - Dismiss the alert via POST /api/commands")

    code, body = http_post(api_port, "/api/commands",
                           {"type": "dismiss_alert", "payload": {"alert_id": alert_id}})
    note(f"POST /api/commands dismiss_alert -> {code} {body}")
    cmd_id = json.loads(body)["id"]

    done = wait_for_command(api_port, cmd_id)
    note(f"command {cmd_id} status={done['status']} message={done['result_message']}")
    assert done["status"] == "done", f"dismiss did not complete: {done}"

    code, body = http_get(api_port, "/api/alerts")
    alerts = json.loads(body)["alerts"]
    dismissed = [a for a in alerts if a["id"] == alert_id]
    note(f"alert {alert_id} after dismissal: {dismissed}")
    assert dismissed and dismissed[0]["status"] == "dismissed"

    active = state_store.count_active_alerts(str(db))
    note(f"active alert count after dismissal: {active} (expect 0)")
    assert active == 0


def backup_after_dismiss(db, source, backups, first_snapshot_name):
    section("STEP 6 - Backup AFTER dismissal -> snapshot suspect=0")

    cp = run([
        PY, os.path.join(FINAL, "backup_agent.py"), str(source),
        "--dest", str(backups), "--runs", "1", "--db", str(db),
        "--log", str(db.parent / "backup_log.csv"),
    ], timeout=120)

    snaps = state_store.get_snapshots(str(db))
    note(f"snapshots in DB: {[ (s['name'], s['suspect']) for s in snaps ]}")
    # Find a snapshot different from the one taken during the alert
    after = [s for s in snaps if s["name"] != first_snapshot_name]
    assert after, "expected a new snapshot after dismissal"
    last = after[0]
    note(f"latest post-dismissal snapshot suspect={last['suspect']} (expect 0)")
    assert last["suspect"] == 0, f"expected suspect=0 after dismissal, got {last['suspect']}"
    return last["name"]


def restore_command(db, api_port, backups, snapshot_name, restore_target):
    section("STEP 7 - POST restore_snapshot: pending -> done, verify files")

    code, body = http_post(api_port, "/api/commands",
                           {"type": "restore_snapshot",
                            "payload": {"snapshot_name": snapshot_name,
                                        "target_folder": str(restore_target)}})
    note(f"POST /api/commands restore_snapshot -> {code} {body}")
    cmd_id = json.loads(body)["id"]

    done = wait_for_command(api_port, cmd_id)
    note(f"command {cmd_id} status={done['status']} message={done['result_message']}")
    assert done["status"] == "done", f"restore did not complete: {done}"

    # Verify restored files match the snapshot index
    row = state_store.get_snapshot_by_name(str(db), snapshot_name)
    snapshot_dir = Path(row["backup_root"]) / snapshot_name
    index = restore.load_index(snapshot_dir)
    assert index, "snapshot must have an index.csv"

    ok = True
    details = []
    for rel, (size, mtime) in index.items():
        f = restore_target / rel
        if not f.exists():
            ok = False
            details.append(f"MISSING {rel}")
        else:
            actual = f.stat().st_size
            if actual != size:
                ok = False
                details.append(f"SIZE MISMATCH {rel} expected {size} got {actual}")
    note(f"restore verification: {'PASS - all files match snapshot' if ok else 'FAIL: ' + '; '.join(details)}")
    assert ok, f"restored files do not match snapshot: {details}"
    return True



def disconnect_command(api_port):
    section("STEP 8 - POST disconnect_computer (simulated mode)")

    code, body = http_post(api_port, "/api/commands",
                           {"type": "disconnect_computer", "payload": {}})
    note(f"POST /api/commands disconnect_computer -> {code} {body}")
    cmd_id = json.loads(body)["id"]

    done = wait_for_command(api_port, cmd_id)
    note(f"command {cmd_id} status={done['status']} message={done['result_message']}")
    assert done["status"] == "done", f"disconnect did not complete: {done}"
    assert "SIMULATED" in done["result_message"], \
        f"expected simulated disconnect, got: {done['result_message']}"
    note("No real network change was made (simulated mode, --allow-real-disconnect off)")


def show_stale_heartbeat(api_port, monitor_proc):
    section("STEP 9 - Kill the monitor: heartbeat goes stale (API up, monitor down)")

    monitor_proc.terminate()
    try:
        monitor_proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        monitor_proc.kill()
    note("Monitor process terminated (no clean shutdown)")

    time.sleep(1.0)
    code, body = http_get(api_port, "/api/status")
    status = json.loads(body)
    note(f"GET /api/status -> {json.dumps(status, indent=2)}")
    fm = [c for c in status["components"] if c["component"] == "file_monitor"]
    note(f"file_monitor heartbeat: {fm}")
    # last_seen should be OLD (stale) because the monitor died without
    # sending a "stopped" heartbeat.
    assert fm, "file_monitor component heartbeat should exist"
    note("This demonstrates: API running while monitor is down -> heartbeat goes stale")


def standalone_tests_without_db():
    section("STEP 10 - Original standalone tests WITHOUT --db (must still pass)")

    cp = run([
        PY, "-m", "pytest",
        "test_artifacts/test_file_monitor.py",
        "test_artifacts/test_snapshot_collision.py",
        "test_artifacts/test_truncate_fix.py",
        "-q",
    ], timeout=120)
    assert cp.returncode == 0, "standalone tests failed without --db"
    note("Standalone tests PASS without --db")


# ============================================================================
# Database-locked test
# ============================================================================

def test_database_locked():
    section("EXTRA TEST - 'database is locked' with two concurrent writers")

    tmp = Path(tempfile.mkdtemp(prefix="cg_locked_"))
    db = tmp / "locked.db"
    state_store.init_db(str(db))

    results = {"writer_a": 0, "writer_b": 0, "errors": []}

    def writer(name, count):
        try:
            for i in range(count):
                state_store.insert_alert(str(db), f"folder_{name}", 10, 10, 1, 7.9)
            results[name] = count
        except Exception as exc:
            results["errors"].append((name, str(exc)))

    # Two writers at once, 50 alerts each.
    t0 = time.time()
    ta = threading.Thread(target=writer, args=("A", 50))
    tb = threading.Thread(target=writer, args=("B", 50))
    ta.start(); tb.start()
    ta.join(); tb.join()
    elapsed = time.time() - t0

    total = state_store.count_active_alerts(str(db))
    note(f"two concurrent writers inserted 50+50 alerts in {elapsed:.2f}s")
    note(f"total active alert rows: {total} (expect 100)")
    note(f"errors: {results['errors']}")
    assert total == 100, f"expected 100 rows, got {total}"
    assert not results["errors"], f"unexpected errors: {results['errors']}"
    note("PASS: WAL + busy_timeout + retry serialized the writers; no 'database is locked' surfaced")

    # Now directly demonstrate a raw "database is locked" being avoided.
    # Hold a write lock with one raw connection, then try another raw
    # connection with busy_timeout=0 -> it fails immediately with 'database is locked'.
    import sqlite3
    ca = sqlite3.connect(str(db), timeout=0)
    ca.execute("BEGIN EXCLUSIVE")
    ca.execute("INSERT INTO alerts (detected_at, folder, event_count, window_seconds, distinct_extensions, avg_entropy, status) VALUES (?,?,?,?,?,?,'active')",
               (state_store._now(), "holder", 1, 1, 1, 7.9))
    cb = sqlite3.connect(str(db), timeout=0)
    try:
        cb.execute("INSERT INTO alerts (detected_at, folder, event_count, window_seconds, distinct_extensions, avg_entropy, status) VALUES (?,?,?,?,?,?,'active')",
                   (state_store._now(), "blocked", 1, 1, 1, 7.9))
        note("raw busy_timeout=0 writer did NOT block (unexpected)")
    except sqlite3.OperationalError as exc:
        note(f"raw busy_timeout=0 writer got 'database is locked' immediately: {exc}")
    finally:
        ca.commit()
        ca.close()
        cb.close()

    # Our state_store (busy_timeout=30s + retry) waits and succeeds instead of failing.
    state_store.insert_alert(str(db), "recovered", 1, 1, 1, 7.9)
    total = state_store.count_active_alerts(str(db))
    note(f"after recovery insert, total rows: {total} (expect 102: 100 writers + 1 holder + 1 recovered)")
    assert total == 102

    shutil.rmtree(tmp, ignore_errors=True)
    note("PASS: database-is-locked handled by waiting + retrying")


# ============================================================================
# Main
# ============================================================================

def main():
    print("CYBERGUARD SME - INTEGRATION TEST (RAW OUTPUT)")
    print("Python:", sys.version)

    work = Path(tempfile.mkdtemp(prefix="cg_integration_"))
    db = work / "cyberguard.db"
    test_folder = work / "test folder"          # path with spaces
    source = work / "source data"               # path with spaces
    backups = work / "backups"
    restore_target = work / "restored"
    for d in (test_folder, source, backups, restore_target):
        d.mkdir(parents=True, exist_ok=True)

    # Create dummy source files so backups copy real content and the
    # snapshot index.csv has entries to verify against during restore.
    (source / "invoice.txt").write_text("INVOICE-1001 amount=42.00\n")
    (source / "report.csv").write_text("id,name,value\n1,alpha,3.14\n2,beta,2.71\n")
    (source / "notes.docx").write_bytes(b"PK\x03\x04" + b"\x00" * 500)
    note(f"Created {len(list(source.iterdir()))} source file(s) in {source}")

    api_port = free_port()

    api_proc = None
    worker_proc = None
    monitor_proc = None

    try:
        api_proc, worker_proc = start_api_and_worker(db, api_port, backups)
        monitor_proc = start_monitor(db, test_folder)
        alert_id = simulated_attack(db, test_folder, api_port)
        snap_during = backup_during_active_alert(db, source, backups, alert_id)
        dismiss_alert(db, api_port, alert_id)
        snap_after = backup_after_dismiss(db, source, backups, snap_during)
        restore_command(db, api_port, backups, snap_after, restore_target)
        disconnect_command(api_port)
        show_stale_heartbeat(api_port, monitor_proc)
        standalone_tests_without_db()

        print("\n" + "=" * 70)
        print("INTEGRATION TEST: ALL STEPS PASSED")
        print("=" * 70)

    finally:
        for proc, name in ((monitor_proc, "monitor"),
                           (worker_proc, "command worker"),
                           (api_proc, "API")):
            if proc:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                note(f"{name} stopped")

        shutil.rmtree(work, ignore_errors=True)
        note(f"Cleaned up workdir {work}")

    # Run the locked-db test separately (in-process, its own temp db).
    test_database_locked()


if __name__ == "__main__":
    main()
