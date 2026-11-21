"""
CyberGuard SME - Command Worker
--------------------------------
Polls the shared SQLite store for pending commands, executes them using the
existing functions (backup_agent / restore / state_store), and records
status + result_message.

Designed to run as a separate process alongside the Flask API so the
dashboard can send commands through the commands table without touching the
core modules' logic.

Usage:
    python command_worker.py --db cyberguard.db --poll-interval 2 --backups-root backups
    python command_worker.py --db cyberguard.db --restore-root C:\\RestoreAllowed

Exit with Ctrl+C. On startup the worker sweeps stale 'running' commands
(left behind by a previous crash) into 'failed' so nothing is ever stuck.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

# Allow running from any cwd: ensure the script's own directory is on sys.path
# so `state_store`, `restore`, `backup_agent` resolve.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import state_store  # noqa: E402
import restore      # noqa: E402

# Import shared config for default paths.
from config import WATCHED_FOLDER, BACKUP_DESTINATION, DATABASE_PATH, RESTORE_TARGET  # noqa: E402

ADAPTERS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "adapters.json")


def _now_ts() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _log(msg: str) -> None:
    print(f"[{_now_ts()}] [worker] {msg}", flush=True)


def _detect_adapters() -> list:
    """Detect network adapters using netsh (Windows). Returns list of dicts
    with keys: name, status, active."""
    adapters = []
    try:
        result = subprocess.run(
            ["netsh", "interface", "show", "interface"],
            check=False, capture_output=True, text=True, timeout=15,
        )
        lines = result.stdout.splitlines()
        for line in lines:
            line = line.strip()
            # Skip header lines
            if not line or line.startswith("Admin") or line.startswith("----"):
                continue
            # Format: Admin State    State          Type             Interface Name
            # Example:  Enabled      Connected      Dedicated        Ethernet
            parts = line.split(None, 3)
            if len(parts) >= 4:
                admin_state, conn_state, _, name = parts
                adapters.append({
                    "name": name,
                    "admin_state": admin_state.lower(),
                    "connection_state": conn_state.lower(),
                    "active": conn_state.lower() == "connected",
                })
    except Exception as exc:
        _log(f"Failed to detect adapters: {exc}")
    return adapters


def _publish_adapters() -> None:
    """Write detected adapters to a JSON file for the API to serve."""
    adapters = _detect_adapters()
    try:
        with open(ADAPTERS_FILE, "w") as f:
            json.dump(adapters, f)
    except Exception as exc:
        _log(f"Failed to publish adapters: {exc}")


def _real_disconnect(payload: dict, allow_real: bool) -> str:
    """
    Handle disconnect_computer.

    SIMULATED by default: log that it would disconnect and update state; no
    real network change happens.

    Real network disconnection is only attempted when --allow-real-disconnect
    is passed AND the payload names a specific interface (we refuse to act
    blindly, because a real disconnect can lock you out of your own machine
    during a demo).
    """
    reason = payload.get("reason", "dashboard command")
    iface = payload.get("interface")

    if not allow_real:
        _log(f"SIMULATED disconnect ({reason}) - no network change made")
        return f"SIMULATED: would disconnect ({reason}); no network change made"

    # Real path: explicit opt-in + explicit interface required.
    if not iface:
        _log("REAL disconnect requested but no interface named; refusing to act blindly")
        return ("REAL disconnection refused: --allow-real-disconnect is set but "
                "no 'interface' was supplied in the payload")

    # Verify interface exists
    adapters = _detect_adapters()
    matching = [a for a in adapters if a["name"] == iface]
    if not matching:
        _log(f"REAL disconnect: interface '{iface}' not found")
        return f"REAL disconnect failed: interface '{iface}' not found"

    import subprocess
    try:
        _log(f"REALLY disabling interface '{iface}' (opt-in, dangerous)")
        subprocess.run(
            ["netsh", "interface", "set", "interface", f"name={iface}", "admin=disabled"],
            check=False, capture_output=True, text=True, timeout=15,
        )
        # Verify the interface is now disabled
        adapters_after = _detect_adapters()
        still_enabled = any(a["name"] == iface and a["connection_state"] == "connected"
                           for a in adapters_after)
        if still_enabled:
            _log(f"REAL disconnect: interface '{iface}' still connected after disable")
            return f"REAL: interface '{iface}' disable requested but still connected"
        return f"REAL: interface '{iface}' disabled (opt-in)"
    except Exception as exc:
        _log(f"REAL disconnect failed: {exc}")
        return f"REAL disconnect failed: {exc}"


def _is_within_root(path: Path, root: Path) -> bool:
    """True if path resolves to root or a descendant of root."""
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def process_command(cmd: dict, db_path: str, backups_root: str,
                    allow_real_disconnect: bool,
                    restore_root: str = None) -> None:
    """Execute a single command and record its status/result.

    restore_root (from --restore-root) bounds where restore_snapshot may
    write: target_folder must resolve to a path inside it, otherwise the
    command is rejected as failed.
    """
    cmd_id = cmd["id"]
    ctype = cmd["type"]
    payload = cmd["payload"]
    if isinstance(payload, str):
        try:
            payload = json.loads(payload or "{}")
        except json.JSONDecodeError:
            payload = {}
    elif not isinstance(payload, dict):
        payload = {}

    state_store.update_command(db_path, cmd_id, "running",
                               result_message="Executing...")

    try:
        if ctype == "dismiss_alert":
            alert_id = int(payload["alert_id"])
            rows = state_store.set_alert_status(db_path, alert_id, "dismissed")
            if rows == 0:
                result = f"Alert {alert_id} not found."
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
            else:
                result = f"Alert {alert_id} dismissed."
                state_store.update_command(db_path, cmd_id, "done",
                                           result_message=result)
            _log(result)

        elif ctype == "restore_snapshot":
            snapshot_name = payload["snapshot_name"]
            target_folder = payload["target_folder"]
            payload_backup_root = payload.get("backup_root")

            # --- target_folder validation (path traversal guard) ---
            try:
                target_resolved = Path(target_folder).resolve()
            except Exception:
                target_resolved = Path(target_folder)
            if restore_root:
                root_resolved = Path(restore_root).resolve()
                if not _is_within_root(target_resolved, root_resolved):
                    result = (f"REJECTED: target_folder '{target_folder}' is "
                              f"outside the allowed restore root '{restore_root}'")
                    state_store.update_command(db_path, cmd_id, "failed",
                                               result_message=result)
                    _log(result)
                    return

            row = state_store.get_snapshot_by_name(db_path, snapshot_name)
            if row is None:
                result = f"Snapshot '{snapshot_name}' not found in state store."
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return

            backup_root = payload_backup_root or row["backup_root"] or backups_root
            snapshot_dir = Path(backup_root) / snapshot_name
            if not snapshot_dir.is_dir():
                result = f"Snapshot folder not found: {snapshot_dir}"
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return

            index = restore.load_index(snapshot_dir)
            all_snaps = restore.list_snapshots(Path(backup_root))
            restored, failed, bytes_restored = restore.restore_snapshot(
                snapshot_dir, target_resolved, index, dry_run=False,
                all_snapshots=all_snaps, target_snapshot_name=snapshot_name,
            )
            mb = bytes_restored / (1024 * 1024) if bytes_restored else 0
            result = (f"Restored {restored} file(s), {failed} failed, "
                      f"{mb:.2f} MB to {target_resolved}")
            failed_files = restore.read_failed_files(snapshot_dir)
            if failed_files:
                result = f"{result} {restore.failed_files_warning(failed_files)}"
            status = "done" if failed == 0 else "failed"
            state_store.update_command(db_path, cmd_id, status,
                                       result_message=result)
            _log(result)

        elif ctype == "disconnect_computer":
            result = _real_disconnect(payload, allow_real_disconnect)
            state_store.update_command(db_path, cmd_id, "done",
                                       result_message=result)
            _log(result)

        elif ctype == "resolve_alert":
            alert_id = int(payload["alert_id"])
            rows = state_store.set_alert_status(db_path, alert_id, "resolved")
            if rows == 0:
                result = f"Alert {alert_id} not found."
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
            else:
                result = f"Alert {alert_id} resolved (false alarm)."
                state_store.update_command(db_path, cmd_id, "done",
                                           result_message=result)
            _log(result)

        elif ctype == "reconnect_computer":
            iface = payload.get("interface")
            if not allow_real_disconnect:
                result = f"SIMULATED: would reconnect ({iface or 'default interface'}); no network change made"
                state_store.update_command(db_path, cmd_id, "done",
                                           result_message=result)
                _log(result)
                return
            if not iface:
                result = "REAL reconnect refused: --allow-real-disconnect is set but no 'interface' was supplied"
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            try:
                _log(f"REALLY enabling interface '{iface}' (opt-in)")
                subprocess.run(
                    ["netsh", "interface", "set", "interface", f"name={iface}", "admin=enabled"],
                    check=False, capture_output=True, text=True, timeout=15,
                )
                adapters_after = _detect_adapters()
                now_connected = any(a["name"] == iface and a["connection_state"] == "connected"
                                   for a in adapters_after)
                if now_connected:
                    result = f"REAL: interface '{iface}' reconnected (opt-in)"
                    state_store.update_command(db_path, cmd_id, "done",
                                               result_message=result)
                else:
                    result = f"REAL: interface '{iface}' reconnect requested but not yet connected"
                    state_store.update_command(db_path, cmd_id, "failed",
                                               result_message=result)
                _log(result)
            except Exception as exc:
                result = f"REAL reconnect failed: {exc}"
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)

        else:
            result = f"Unknown command type: {ctype}"
            state_store.update_command(db_path, cmd_id, "failed",
                                       result_message=result)
            _log(result)

    except Exception as exc:
        result = f"Error: {exc}"
        state_store.update_command(db_path, cmd_id, "failed",
                                   result_message=result)
        _log(result)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - command worker (polls the commands table)"
    )
    parser.add_argument("--db", default=str(DATABASE_PATH),
                        help=f"Path to the shared SQLite state store (default: {DATABASE_PATH})")
    parser.add_argument("--poll-interval", type=float, default=2.0,
                        help="Seconds between polls for pending commands")
    parser.add_argument("--backups-root", default=str(BACKUP_DESTINATION),
                        help=f"Default backup root used to locate snapshots (default: {BACKUP_DESTINATION})")
    parser.add_argument("--allow-real-disconnect", action="store_true",
                        help="DANGEROUS: permit real network disconnection "
                             "(default: simulated only)")
    parser.add_argument("--stale-seconds", type=int, default=300,
                        help="Age (seconds) at which a 'running' command is "
                             "treated as abandoned on startup")
    parser.add_argument("--restore-root", default=str(RESTORE_TARGET),
                        help=f"If set, restore_snapshot target_folder must "
                             f"resolve to a path inside this root; commands "
                             f"targeting paths outside are rejected. (default: {RESTORE_TARGET})")
    args = parser.parse_args()

    state_store.init_db(args.db)

    # Publish network adapters for the dashboard dropdown
    _publish_adapters()

    # Crash recovery: sweep stale 'running' commands left by a previous
    # worker that died mid-command. Nothing is ever lost.
    reaped = state_store.reap_stale_commands(args.db,
                                             stale_seconds=args.stale_seconds)
    if reaped:
        _log(f"Reaped {reaped} stale command(s) from a previous crash")

    state_store.heartbeat(args.db, "command_worker", "idle")
    _log(f"Watching commands table (poll every {args.poll_interval}s)")

    running = True

    def handle_signal(signum, frame):
        nonlocal running
        _log("Shutdown signal received")
        running = False

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        while running:
            cmds = state_store.list_pending_commands(args.db)
            for cmd in cmds:
                if not running:
                    break
                # Atomically claim so two workers never process the same command.
                if not state_store.claim_command(args.db, cmd["id"]):
                    continue
                process_command(cmd, args.db, args.backups_root,
                                args.allow_real_disconnect,
                                restore_root=args.restore_root)
            if not cmds:
                state_store.heartbeat(args.db, "command_worker", "idle")
            time.sleep(args.poll_interval)
    finally:
        state_store.heartbeat(args.db, "command_worker", "stopped")
        _log("Stopped")

    return 0


if __name__ == "__main__":
    sys.exit(main())
