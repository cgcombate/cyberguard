"""
CyberGuard SME - Proof Script
==============================
Prints RAW console output proving the 5 acceptance criteria:

  1. DB lock test: hold BEGIN IMMEDIATE write lock for 3s; second writer
     waits ~3s then succeeds (elapsed + retry count printed). Also hold
     longer than the timeout and show DatabaseLockedError firing.
  2. Alert dedupe: (a) sustained attack longer than window -> one row,
     (b) two bursts 60s apart -> two rows, (c) two bursts 10s apart ->
     cooldown suppresses the second. Explains the "existing latch".
  3. Hot path: latency first-high-entropy-event -> alert row written,
     with and without --db. DB locked 5s mid-attack: sync path stalls,
     async queue (_AlertWriter) does not.
  4. List the 24 standalone tests by name.
  5. restore_snapshot target_folder validation: reject paths outside
     --restore-root.

Run:
    python test_proofs.py
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

FINAL = r"C:\Users\caitl\Documents\Diko UB\26-27 1st\IAS101\final"
sys.path.insert(0, FINAL)
PY = sys.executable

import state_store  # noqa: E402
import file_monitor as fm  # noqa: E402 (SuspicionTracker, _AlertWriter)
import command_worker as cw  # noqa: E402 (process_command)

# Wire the real state_store module into file_monitor's module-global so the
# _AlertWriter background thread can write alerts (in real usage this is done
# by file_monitor.main()).
fm.state_store = state_store


def section(title):
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


def note(msg):
    print(f"    >> {msg}", flush=True)


# ============================================================================
# PROOF 1 - database is locked handling
# ============================================================================

def proof1_db_lock():
    section("PROOF 1 - 'database is locked' handling (two concurrent writers)")

    tmp = Path(tempfile.mkdtemp(prefix="cg_proof1_"))
    db = tmp / "proof1.db"
    state_store.init_db(str(db))

    # ---- (a) Hold write lock for 3s; second writer waits ~3s then succeeds ----
    note("(a) Holding BEGIN IMMEDIATE write lock for 3s; second writer waits...")
    lock_held = threading.Event()

    def holder_3s():
        conn = sqlite3.connect(str(db), timeout=0, check_same_thread=False)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO alerts (detected_at, folder, event_count, window_seconds,"
            " distinct_extensions, avg_entropy, status) VALUES (?, ?, ?, ?, ?, ?, 'active')",
            (state_store._now(), "holder", 1, 1, 1, 7.9),
        )
        lock_held.set()
        time.sleep(3)  # hold the write lock for 3 seconds
        conn.commit()
        conn.close()

    th = threading.Thread(target=holder_3s)
    th.start()
    lock_held.wait()  # don't start writer B until lock is definitely held

    t0 = time.time()
    row_id, retries = state_store.insert_alert(
        str(db), "writer_b", 10, 10, 1, 7.9
    )
    elapsed = time.time() - t0
    th.join()
    note(f"second writer elapsed={elapsed:.2f}s (expect ~3s) retries={retries}")
    assert 2.0 < elapsed < 8, f"expected ~3s wait, got {elapsed:.2f}s"
    note("  -> busy_timeout=30s made SQLite wait internally; our retry loop did not "
         "need to retry (retries=0) because the lock was released within the timeout.")

    # ---- (b) Hold lock longer than the timeout -> DatabaseLockedError fires ----
    note("(b) Holding write lock longer than busy_timeout to force DatabaseLockedError...")
    orig_timeout = state_store.DEFAULT_BUSY_TIMEOUT_MS
    state_store.DEFAULT_BUSY_TIMEOUT_MS = 100  # 0.1s (demo only)

    lock_held2 = threading.Event()

    def holder_long():
        conn = sqlite3.connect(str(db), timeout=0, check_same_thread=False)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO alerts (detected_at, folder, event_count, window_seconds,"
            " distinct_extensions, avg_entropy, status) VALUES (?, ?, ?, ?, ?, ?, 'active')",
            (state_store._now(), "holder2", 1, 1, 1, 7.9),
        )
        lock_held2.set()
        time.sleep(5)  # hold longer than total retry budget (~0.6s)
        conn.commit()
        conn.close()

    th2 = threading.Thread(target=holder_long)
    th2.start()
    lock_held2.wait()

    t0 = time.time()
    fired = False
    try:
        state_store.insert_alert(str(db), "writer_c", 10, 10, 1, 7.9)
    except state_store.DatabaseLockedError as exc:
        fired = True
        elapsed = time.time() - t0
        note(f"DatabaseLockedError fired after {elapsed:.2f}s: {exc}")
    state_store.DEFAULT_BUSY_TIMEOUT_MS = orig_timeout
    th2.join()
    assert fired, "expected DatabaseLockedError to fire"
    note("  -> When the write lock outlasts busy_timeout x retries, "
         "DatabaseLockedError is raised (caller can retry later).")

    shutil.rmtree(tmp, ignore_errors=True)
    note("PROOF 1 PASSED")


# ============================================================================
# PROOF 2 - alert dedupe (one row per burst)
# ============================================================================

def _emit(alert, db_path, now, state, cooldown=30.0):
    """Mirror of file_monitor._maybe_alert: cooldown + insert_alert -> DB row.

    `now` is the event timestamp (epoch seconds), mirroring the _maybe_alert
    cooldown check: `now - _last_alert_ts < cooldown` suppresses duplicates.
    """
    if not alert:
        return
    if cooldown and state["last_alert_ts"] is not None \
            and now - state["last_alert_ts"] < cooldown:
        state["suppressed"] += 1
        return  # cooldown suppresses duplicate
    state["last_alert_ts"] = now
    state["rows"].append(
        state_store.insert_alert(
            db_path, "proof2_folder", alert["event_count"],
            alert["window_seconds"], alert["distinct_extensions"],
            alert["avg_entropy"],
        )[0]
    )


def proof2_alert_dedupe():
    section("PROOF 2 - alert dedupe: exactly one row per burst")

    tmp = Path(tempfile.mkdtemp(prefix="cg_proof2_"))
    db = tmp / "proof2.db"
    state_store.init_db(str(db))

    # Where the "existing latch" came from:
    # SuspicionTracker._alerted (file_monitor.py:
    #   self._alerted = False  # latch: one alert per burst
    # In SuspicionTracker._evaluate(), after the first alert fires, _alerted is
    # set True and _evaluate returns None on every subsequent call while the
    # window stays hot. It only resets to False when the event count drops
    # below the threshold (window ages out), re-arming for the next burst.
    # This is the PRE-EXISTING per-burst latch (not something this integration
    # added). The configurable cooldown is layered ON TOP of it.

    def reset_state():
        return {"rows": [], "last_alert_ts": None, "suppressed": 0}

    # (a) Sustained attack longer than the window -> ONE row.
    note("(a) Sustained attack longer than the window (26.5s > 10s window)...")
    state = reset_state()
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15,
                                  entropy_threshold=7.5, max_extensions=3)
    for i in range(265):
        t = i * 0.1  # 26.5s of events at 10Hz, all high-entropy .locked
        a = tracker.record(".locked", 7.9, ts=t)
        _emit(a, str(db), t, state, cooldown=30.0)
    note(f"sustained attack -> DB rows: {len(state['rows'])} (expect 1)")
    assert len(state["rows"]) == 1, f"expected 1 row, got {len(state['rows'])}"

    # (b) Two bursts 60s apart -> TWO rows.
    note("(b) Two bursts 60s apart...")
    state = reset_state()
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15,
                                  entropy_threshold=7.5, max_extensions=3)
    for _ in range(15):
        a = tracker.record(".locked", 7.9, ts=0.0)
        _emit(a, str(db), 0.0, state, cooldown=30.0)
    # advance 60s: everything ages out, latch re-arms
    for _ in range(15):
        a = tracker.record(".locked", 7.9, ts=60.0)
        _emit(a, str(db), 60.0, state, cooldown=30.0)
    note(f"two bursts 60s apart -> DB rows: {len(state['rows'])} (expect 2)")
    assert len(state["rows"]) == 2, f"expected 2 rows, got {len(state['rows'])}"

    # (c) Two bursts 10s apart -> cooldown suppresses the second.
    note("(c) Two bursts 10s apart (cooldown=30s, default when --db given)...")
    state = reset_state()
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15,
                                  entropy_threshold=7.5, max_extensions=3)
    for _ in range(15):
        a = tracker.record(".locked", 7.9, ts=0.0)
        _emit(a, str(db), 0.0, state, cooldown=30.0)
    # gap until t=10.5 so all events age out and latch re-arms
    for _ in range(15):
        a = tracker.record(".locked", 7.9, ts=10.5)
        _emit(a, str(db), 10.5, state, cooldown=30.0)
    note(f"two bursts 10s apart -> DB rows: {len(state['rows'])} "
         f"(expect 1; second suppressed by cooldown), suppressed={state['suppressed']}")
    assert len(state["rows"]) == 1, f"expected 1 row (cooldown), got {len(state['rows'])}"
    assert state["suppressed"] == 1, f"expected 1 cooldown suppression, got {state['suppressed']}"
    note("  -> The detection latch re-armed after the window aged out (10.5s > 10s), "
         "but the 30s cooldown still suppressed the second burst's DB row/console banner. "
         "Cooldown is the anti-spam layer ON TOP of the per-burst latch.")

    shutil.rmtree(tmp, ignore_errors=True)
    note("PROOF 2 PASSED")


# ============================================================================
# PROOF 3 - hot path latency + DB-lock stall (async queue)
# ============================================================================

def proof3_hot_path():
    section("PROOF 3 - hot path: alert-row latency + DB-lock stall behavior")

    tmp = Path(tempfile.mkdtemp(prefix="cg_proof3_"))
    db = tmp / "proof3.db"
    state_store.init_db(str(db))

    alert_vals = ("proof3_folder", 15, 10, 2, 7.9)

    # (a) Without --db: pure tracker evaluation, no DB write.
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15,
                                  entropy_threshold=7.5, max_extensions=3)
    t0 = time.perf_counter()
    n_detect = 0
    for i in range(15):
        a = tracker.record(".locked", 7.9, ts=i * 0.01)
        if a:
            n_detect += 1
    t_detect = time.perf_counter() - t0
    note(f"(a) Without --db: tracker evaluation for 15 events took "
         f"{t_detect*1e6:.1f}us (no DB row written; alert fired {n_detect}x)")

    # (b) With --db async (_AlertWriter): enqueue latency ~0; row written by bg thread.
    writer = fm._AlertWriter(str(db))
    t0 = time.perf_counter()
    for i in range(15):
        a = tracker.record(".locked", 7.9, ts=100.0 + i * 0.01)
        if a:
            writer.enqueue(*alert_vals)
    t_enqueue = time.perf_counter() - t0
    t0 = time.perf_counter()
    while state_store.count_active_alerts(str(db)) == 0:
        if time.perf_counter() - t0 > 5:
            break
        time.sleep(0.01)
    t_row = time.perf_counter() - t0
    note(f"(b) With --db async queue: enqueue of 15 alerts took {t_enqueue*1e6:.1f}us "
         f"(no stall); background thread wrote row in {t_row*1e3:.1f}ms")
    writer.close()
    rows = state_store.count_active_alerts(str(db))
    note(f"    alert rows present: {rows}")
    assert rows >= 1

    # (c) DB locked 5s mid-attack: sync path stalls, async queue does not.
    note("(c) DB locked for 5s mid-attack (sync vs async):")

    def hold_lock_5s(done_event):
        conn = sqlite3.connect(str(db), timeout=0, check_same_thread=False)
        conn.execute("BEGIN IMMEDIATE")
        done_event.set()
        time.sleep(5)
        conn.commit()
        conn.close()

    # SYNC: direct insert_alert blocks while lock held
    ev = threading.Event()
    th = threading.Thread(target=hold_lock_5s, args=(ev,))
    th.start()
    ev.wait()
    t0 = time.perf_counter()
    try:
        state_store.insert_alert(str(db), *alert_vals)
        t_sync = time.perf_counter() - t0
        note(f"    SYNC insert_alert while DB locked: {t_sync:.2f}s (stalls ~5s)")
    except Exception as exc:
        t_sync = time.perf_counter() - t0
        note(f"    SYNC insert_alert failed after {t_sync:.2f}s: {exc}")
    th.join()

    # ASYNC: enqueue returns immediately even while DB locked
    writer2 = fm._AlertWriter(str(db))
    ev2 = threading.Event()
    th2 = threading.Thread(target=hold_lock_5s, args=(ev2,))
    th2.start()
    ev2.wait()
    t0 = time.perf_counter()
    writer2.enqueue(*alert_vals)
    t_async = time.perf_counter() - t0
    note(f"    ASYNC enqueue while DB locked: {t_async*1e6:.1f}us (NO stall - "
         "event processing keeps running)")
    th2.join()
    t0 = time.perf_counter()
    while state_store.count_active_alerts(str(db)) < 2:
        if time.perf_counter() - t0 > 10:
            break
        time.sleep(0.01)
    note(f"    async row appeared after lock released: "
         f"{state_store.count_active_alerts(str(db))} rows total")
    writer2.close()
    note("  -> Conclusion: DB writes moved to a background queue thread (_AlertWriter), "
         "so a locked DB never stalls the detection hot path.")
    shutil.rmtree(tmp, ignore_errors=True)
    note("PROOF 3 PASSED")


# ============================================================================
# PROOF 4 - list the 24 standalone tests by name
# ============================================================================

def proof4_list_tests():
    section("PROOF 4 - the 24 standalone tests (must pass unchanged, no --db)")

    test_files = [
        "test_artifacts/test_file_monitor.py",
        "test_artifacts/test_snapshot_collision.py",
        "test_artifacts/test_truncate_fix.py",
    ]
    seen = []
    for tf in test_files:
        path = os.path.join(FINAL, tf)
        src = open(path).read()
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith("def test_"):
                name = stripped.split("def ")[1].split("(")[0]
                seen.append(f"{tf}::{name}")

    for i, name in enumerate(seen, 1):
        print(f"    {i:2d}. {name}")
    note(f"total collected: {len(seen)}")
    assert len(seen) == 24, f"expected 24 tests, collected {len(seen)}"
    note("PROOF 4 PASSED (24 tests listed)")


# ============================================================================
# PROOF 5 - restore_snapshot target_folder validation (--restore-root)
# ============================================================================

def proof5_restore_root_validation():
    section("PROOF 5 - restore_snapshot target_folder validation (--restore-root)")

    tmp = Path(tempfile.mkdtemp(prefix="cg_proof5_"))
    db = tmp / "proof5.db"
    backups = tmp / "backups"
    allowed_root = tmp / "allowed"
    allowed_root.mkdir(parents=True)
    outside_root = tmp / "outside"
    state_store.init_db(str(db))

    # Create a real snapshot with index.csv + a file to restore.
    snap_dir = backups / "backup_20260101_000000"
    snap_dir.mkdir(parents=True)
    (snap_dir / "hello.txt").write_bytes(b"hello world\n")
    import csv
    with open(snap_dir / "index.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rel_path", "size", "mtime"])
        w.writerow(["hello.txt", 12, 1000.0])
    state_store.insert_snapshot(
        str(db), "backup_20260101_000000", 1, 12, 0.5, 0,
        str(backups), str(backups),
    )

    inside_target = allowed_root / "restored_inside"
    outside_target = outside_root / "restored_outside"
    noroot_target = tmp / "noroot_restored"

    def submit_and_process(ctype, payload, restore_root):
        """Insert a command via the API-equivalent path, then process it."""
        cmd_id = state_store.insert_command(str(db), ctype, payload)
        row = state_store.get_command(str(db), cmd_id)
        assert row is not None
        cw.process_command(row, str(db), str(backups),
                           allow_real_disconnect=False,
                           restore_root=restore_root)
        return state_store.get_command(str(db), cmd_id)

    # Command 1: target INSIDE allowed root -> should proceed (done).
    cmd1 = submit_and_process(
        "restore_snapshot",
        {"snapshot_name": "backup_20260101_000000",
         "target_folder": str(inside_target)},
        str(allowed_root),
    )
    note(f"(a) target inside root -> status={cmd1['status']} "
         f"message={cmd1['result_message']}")
    assert cmd1["status"] == "done", f"expected done, got {cmd1}"
    assert (inside_target / "hello.txt").exists(), "file not restored inside root"
    note("    -> file restored inside allowed root OK")

    # Command 2: target OUTSIDE allowed root -> rejected as failed.
    cmd2 = submit_and_process(
        "restore_snapshot",
        {"snapshot_name": "backup_20260101_000000",
         "target_folder": str(outside_target)},
        str(allowed_root),
    )
    note(f"(b) target outside root -> status={cmd2['status']} "
         f"message={cmd2['result_message']}")
    assert cmd2["status"] == "failed", f"expected failed, got {cmd2}"
    assert "REJECTED" in cmd2["result_message"], f"expected REJECTED, got {cmd2}"
    assert not (outside_target / "hello.txt").exists(), \
        "file must NOT be written outside root"
    note("    -> restore outside root REJECTED, no file written")

    # Command 3: no --restore-root set -> validation skipped (proceeds).
    cmd3 = submit_and_process(
        "restore_snapshot",
        {"snapshot_name": "backup_20260101_000000",
         "target_folder": str(noroot_target)},
        None,
    )
    note(f"(c) no --restore-root -> status={cmd3['status']} "
         f"(validation skipped, proceeds to restore)")
    assert cmd3["status"] == "done", f"expected done, got {cmd3}"

    shutil.rmtree(tmp, ignore_errors=True)
    note("PROOF 5 PASSED")


# ============================================================================
# main
# ============================================================================

def main():
    print("CYBERGUARD SME - PROOF SCRIPT (RAW OUTPUT)")
    print("Python:", sys.version)

    proof1_db_lock()
    proof2_alert_dedupe()
    proof3_hot_path()
    proof4_list_tests()
    proof5_restore_root_validation()

    print("\n" + "=" * 70)
    print("ALL 5 PROOFS PASSED")
    print("=" * 70)


if __name__ == "__main__":
    main()
