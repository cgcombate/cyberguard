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
import ctypes
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Allow running from any cwd: ensure the script's own directory is on sys.path
# so `state_store`, `restore`, `backup_agent` resolve.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import state_store  # noqa: E402
import restore      # noqa: E402
import snapshot_meta  # noqa: E402

# Import shared config for default paths and containment settings.
import config  # noqa: E402
from app_paths import (  # noqa: E402
    get_backup_destination,
    get_data_dir,
    get_database_path,
    get_resource_path,
    get_restore_root,
    get_watched_folder,
)
from config import BACKUP_DESTINATION, DATABASE_PATH, RESTORE_TARGET, WATCHED_FOLDER  # noqa: E402
WATCHED_FOLDER = get_watched_folder()
BACKUP_DESTINATION = get_backup_destination()
DATABASE_PATH = get_database_path()
RESTORE_TARGET = get_restore_root() / "restored"
ADAPTERS_FILE = str(get_resource_path("adapters.json"))
NETWORK_STATE_FILENAME = "network_state.json"


def _detect_admin() -> bool:
    """Return True only when the current process runs with admin rights.

    Uses the Windows shell elevation check (``IsUserAnAdmin``). Any failure -
    or a non-Windows platform - fails safe to ``False`` so a detection error
    can never grant network-control authority.
    """
    try:
        if sys.platform != "win32":
            return False
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_admin() -> bool:
    """Public elevation check (used by the API, worker, and UI helpers).

    Fails safe to False whenever elevation cannot be confirmed.
    """
    return _detect_admin()


def _default_failsafe_seconds() -> int:
    """Default failsafe delay: env var, then config, then 0."""
    raw = os.environ.get("CYBERGUARD_FAILSAFE_SECONDS")
    if raw is None:
        return int(config.CONTAINMENT_FAILSAFE_SECONDS)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return int(config.CONTAINMENT_FAILSAFE_SECONDS)


def _now_ts() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _log(msg: str) -> None:
    print(f"[{_now_ts()}] [worker] {msg}", flush=True)


def _netsh_run(args) -> subprocess.CompletedProcess:
    """Run a netsh subcommand safely.

    Uses an argument *list* (never a shell string) and suppresses the console
    window on Windows so containment actions never flash a terminal.
    """
    kwargs = {
        "check": False,
        "capture_output": True,
        "text": True,
        "timeout": 10,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(["netsh", *args], shell=False, **kwargs)


def _detect_adapters() -> list:
    """Detect network adapters using netsh (Windows). Returns list of dicts
    with keys: name, status, active."""
    adapters = []
    try:
        result = _netsh_run(["interface", "show", "interface"])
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
    except subprocess.TimeoutExpired:
        _log("netsh adapter detection timed out")
        return []
    except Exception as exc:
        _log(f"Failed to detect adapters: {exc}")
    return adapters


def _publish_adapters() -> None:
    """Write detected adapters to a JSON file for the API to serve."""
    adapters = _detect_adapters()
    try:
        adapters_path = Path(ADAPTERS_FILE)
        if adapters_path.is_symlink():
            _log(f"Refusing to publish adapters: {ADAPTERS_FILE} is a symlink")
            return
        adapters_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(adapters_path.parent), prefix=".adapters_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(adapters, f)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, ADAPTERS_FILE)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except Exception as exc:
        _log(f"Failed to publish adapters: {exc}")


def get_disabled_adapters() -> list:
    """Return the adapters CyberGuard disabled that are pending restore.

    Persisted as JSON under the per-user CyberGuard data directory so a
    reconnect (or a worker restart) can restore exactly what was disabled.
    Fails safe to an empty list when the state cannot be read.
    """
    path = get_data_dir() / NETWORK_STATE_FILENAME
    try:
        if path.is_symlink():
            return []
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        names = data.get("disabled_adapters") if isinstance(data, dict) else None
        if not isinstance(names, list):
            return []
        return [n for n in names if isinstance(n, str) and n]
    except Exception:
        return []


def persist_disabled_adapters(disabled) -> list:
    """Atomically persist the admin-disabled adapter list.

    Returns the newly persisted list (best effort; falls back to the current
    on-disk value when the write fails).
    """
    path = get_data_dir() / NETWORK_STATE_FILENAME
    names = sorted({n for n in (disabled or []) if isinstance(n, str) and n})
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=".network_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"disabled_adapters": names}, f)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except Exception:
        return get_disabled_adapters()
    return names


def _netsh_failure_detail(proc) -> str:
    """Return trimmed stderr (preferred) or stdout from a netsh result."""
    return (proc.stderr or "").strip() or (proc.stdout or "").strip()


def _real_disconnect(payload: dict, allow_real: bool) -> tuple[bool, str]:
    """
    Handle disconnect_computer.

    Returns (ok, message). Simulated mode is reported as ok=True so the
    command row stays 'done' and existing behaviour is preserved.

    Real network disconnection is only attempted when --allow-real-disconnect
    is passed AND the payload names a specific interface (we refuse to act
    blindly, because a real disconnect can lock you out of your own machine
    during a demo).
    """
    reason = payload.get("reason", "dashboard command")
    iface = payload.get("interface")

    if not allow_real:
        _log(f"SIMULATED disconnect ({reason}) - no network change made")
        return True, f"SIMULATED: would disconnect ({reason}); no network change made"

    # Real path: explicit opt-in + explicit interface required.
    if not iface:
        _log("REAL disconnect requested but no interface named; refusing to act blindly")
        return False, ("REAL disconnection refused: --allow-real-disconnect is set but "
                       "no 'interface' was supplied in the payload")

    # Real network changes require elevation; un-elevated processes must fail
    # safe without touching any adapter.
    if not is_admin():
        msg = ("REAL network operation refused: administrator rights are required "
               f"(interface '{iface}')")
        _log(msg)
        return False, msg

    # Verify interface exists before asking netsh to change it.
    adapters = _detect_adapters()
    if not any(a["name"] == iface for a in adapters):
        _log(f"REAL disconnect: interface '{iface}' not found")
        return False, f"REAL disconnect failed: interface '{iface}' not found"

    try:
        _log(f"REALLY disabling interface '{iface}' (opt-in, dangerous)")
        proc = _netsh_run(
            ["interface", "set", "interface", f"name={iface}", "admin=disabled"],
        )
    except subprocess.TimeoutExpired:
        _log(f"REAL disconnect timed out while disabling interface '{iface}'")
        return False, (f"REAL disconnect failed: netsh timed out while disabling "
                       f"interface '{iface}'")
    except Exception as exc:
        _log(f"REAL disconnect failed: {exc}")
        return False, f"REAL disconnect failed: {exc}"

    if proc.returncode != 0:
        detail = _netsh_failure_detail(proc)
        msg = f"REAL disconnect failed: netsh exited {proc.returncode}"
        if detail:
            msg = f"{msg}: {detail}"
        _log(msg)
        return False, msg

    # Strict post-check: the interface must still be listed AND must actually
    # be admin-disabled / not connected. Never report success by absence.
    adapters_after = _detect_adapters()
    target = next((a for a in adapters_after if a["name"] == iface), None)
    if target is None:
        msg = f"REAL disconnect failed: interface '{iface}' missing after disable"
        _log(msg)
        return False, msg
    if (target["admin_state"] != "disabled"
            or target["connection_state"] == "connected"
            or target["active"]):
        msg = (f"REAL disconnect failed: interface '{iface}' still "
               f"admin={target['admin_state']} state={target['connection_state']}")
        _log(msg)
        return False, msg

    # Persist which adapters are now disabled so a later reconnect (even after
    # a worker restart) restores exactly the set CyberGuard disabled.
    persist_disabled_adapters(
        sorted({a["name"] for a in adapters_after if a.get("admin_state") == "disabled"}))

    return True, f"REAL: interface '{iface}' disabled (opt-in)"


def _real_reconnect(payload: dict, allow_real: bool) -> tuple[bool, str]:
    """
    Handle reconnect_computer.

    Returns (ok, message). Mirrors _real_disconnect's strict validation:
    netsh must exit 0 and the interface must be found and admin-enabled.
    """
    iface = payload.get("interface")

    if not allow_real:
        return True, (f"SIMULATED: would reconnect "
                      f"({iface or 'default interface'}); no network change made")

    if not iface:
        return False, ("REAL reconnect refused: --allow-real-disconnect is set but "
                       "no 'interface' was supplied")

    # Real network changes require elevation; un-elevated processes must fail
    # safe without touching any adapter.
    if not is_admin():
        msg = ("REAL network operation refused: administrator rights are required "
               f"(interface '{iface}')")
        _log(msg)
        return False, msg

    # Verify interface exists before asking netsh to change it.
    adapters = _detect_adapters()
    if not any(a["name"] == iface for a in adapters):
        msg = f"REAL reconnect failed: interface '{iface}' not found"
        _log(msg)
        return False, msg

    try:
        _log(f"REALLY enabling interface '{iface}' (opt-in)")
        proc = _netsh_run(
            ["interface", "set", "interface", f"name={iface}", "admin=enabled"],
        )
    except subprocess.TimeoutExpired:
        msg = (f"REAL reconnect failed: netsh timed out while enabling "
               f"interface '{iface}'")
        _log(msg)
        return False, msg
    except Exception as exc:
        msg = f"REAL reconnect failed: {exc}"
        _log(msg)
        return False, msg

    if proc.returncode != 0:
        detail = _netsh_failure_detail(proc)
        msg = f"REAL reconnect failed: netsh exited {proc.returncode}"
        if detail:
            msg = f"{msg}: {detail}"
        _log(msg)
        return False, msg

    # Strict post-check: the interface must be listed and admin-enabled.
    adapters_after = _detect_adapters()
    target = next((a for a in adapters_after if a["name"] == iface), None)
    if target is None:
        msg = f"REAL reconnect failed: interface '{iface}' missing after enable"
        _log(msg)
        return False, msg
    if target["admin_state"] != "enabled":
        msg = (f"REAL reconnect failed: interface '{iface}' admin state is "
               f"'{target['admin_state']}' after enable")
        _log(msg)
        return False, msg

    # The interface we just re-enabled is no longer part of the persisted
    # disabled set, so a later reconnect only restores what is still disabled.
    persist_disabled_adapters(
        [n for n in get_disabled_adapters() if n != iface])

    return True, f"REAL: interface '{iface}' reconnected (opt-in)"


def _is_within_root(path: Path, root: Path) -> bool:
    """True if path resolves to root or a descendant of root."""
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _is_safe_snapshot_name(snapshot_name) -> bool:
    """True if snapshot_name is a single safe basename.

    Rejects anything that is not a plain file-name-safe string: no path
    separators, no drive-letter/colon components, no traversal segments.
    """
    if not isinstance(snapshot_name, str):
        return False
    name = snapshot_name.replace("\\", "/")
    if not name or name in (".", ".."):
        return False
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if len(parts) != 1 or parts[0] == "..":
        return False
    return not any(":" in p for p in parts)


def process_command(cmd: dict, db_path: str, backups_root: str,
                    allow_real_disconnect: bool,
                    restore_root: str = None,
                    failsafe_seconds: int = 0,
                    failsafe_deadlines: dict = None) -> None:
    """Execute a single command and record its status/result.

    restore_root (from --restore-root) bounds where restore_snapshot may
    write: target_folder must resolve to a path inside it, otherwise the
    command is rejected as failed.

    failsafe_seconds/failsafe_deadlines implement the optional poll-loop
    auto-reconnect: a successful real disconnect arms one deadline keyed by
    interface name, and a successful manual reconnect cancels it.
    """
    if failsafe_deadlines is None:
        failsafe_deadlines = {}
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

            try:
                target_resolved = Path(target_folder).resolve()
            except Exception:
                target_resolved = Path(target_folder)

            row = state_store.get_snapshot_by_name(db_path, snapshot_name)
            if row is None:
                result = f"Snapshot '{snapshot_name}' not found in state store."
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return

            # Security: only the DB row's backup_root (or the worker's own
            # backups_root) may be used; payload-supplied backup roots are
            # ignored entirely.
            backup_root = row["backup_root"] or backups_root
            backup_root_resolved = Path(backup_root).resolve()

            # Security: snapshot_name must be a single safe basename and the
            # snapshot dir must resolve strictly inside the backup root.
            if not _is_safe_snapshot_name(snapshot_name):
                result = f"REJECTED: unsafe snapshot name: {snapshot_name}"
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            snapshot_dir = backup_root_resolved / snapshot_name
            if not snapshot_dir.resolve().is_relative_to(backup_root_resolved):
                result = (f"REJECTED: snapshot directory '{snapshot_dir}' is "
                          f"outside the allowed backup root '{backup_root}'")
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return

            if not snapshot_dir.is_dir():
                result = f"Snapshot folder not found: {snapshot_dir}"
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return

            # --- target_folder validation (path traversal guard) ---
            # The allowed targets are the worker's restore root and, for a
            # multi-root snapshot, each original source root recorded in
            # roots.json.  The latter makes "Original folder" restore work
            # when the watched folders live outside the app data directory
            # (the frozen build's restore root is the private data dir).
            if restore_root:
                root_resolved = Path(restore_root).resolve()
                target_allowed = _is_within_root(target_resolved, root_resolved)
                if not target_allowed:
                    for source in restore.read_roots_manifest(snapshot_dir).values():
                        try:
                            if Path(source).resolve() == target_resolved:
                                target_allowed = True
                                break
                        except (OSError, ValueError):
                            continue
                if not target_allowed:
                    result = (f"REJECTED: target_folder '{target_folder}' is "
                              f"outside the allowed restore root '{restore_root}'")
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

        elif ctype == "delete_snapshot":
            snapshot_name = payload.get("snapshot_name")
            if not snapshot_name or not _is_safe_snapshot_name(snapshot_name):
                result = f"REJECTED: unsafe snapshot name: {snapshot_name}"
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
            backup_root = row["backup_root"] or backups_root
            backup_root_resolved = Path(backup_root).resolve()
            snapshot_dir = backup_root_resolved / snapshot_name
            if not snapshot_dir.resolve().is_relative_to(backup_root_resolved):
                result = (f"REJECTED: snapshot directory '{snapshot_dir}' is "
                          f"outside the allowed backup root '{backup_root}'")
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            lock = state_store.get_backup_lock(db_path)
            if lock.get("backup_locked"):
                result = ("REJECTED: backups are locked while a canary incident "
                          "is active; re-arm the canary tripwire first.")
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            meta = snapshot_meta.read_snapshot_meta(snapshot_dir)
            if bool(meta.get("pinned", False)):
                result = (f"REJECTED: snapshot '{snapshot_name}' is pinned. "
                          "Unpin it before deleting.")
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            remaining = [
                candidate.name
                for candidate in backup_root_resolved.iterdir()
                if candidate.is_dir()
                and candidate.name != snapshot_name
                and not bool(snapshot_meta.read_snapshot_meta(candidate)
                             .get("pinned", False))
            ]
            if not remaining:
                result = ("REJECTED: cannot delete the final remaining "
                          "snapshot.")
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            import shutil
            if snapshot_dir.is_dir():
                try:
                    shutil.rmtree(snapshot_dir)
                except Exception as exc:
                    result = f"Could not delete snapshot folder '{snapshot_dir}': {exc}"
                    state_store.update_command(db_path, cmd_id, "failed",
                                               result_message=result)
                    _log(result)
                    return
            if snapshot_dir.exists():
                result = f"Snapshot folder still exists after deletion attempt: {snapshot_dir}"
                state_store.update_command(db_path, cmd_id, "failed",
                                           result_message=result)
                _log(result)
                return
            deleted = state_store.delete_snapshot(db_path, snapshot_name)
            result = f"Deleted snapshot '{snapshot_name}' ({deleted} record(s))."
            state_store.update_command(db_path, cmd_id, "done",
                                       result_message=result)
            _log(result)

        elif ctype == "disconnect_computer":
            ok, result = _real_disconnect(payload, allow_real_disconnect)
            if allow_real_disconnect:
                _publish_adapters()
                iface = payload.get("interface")
                if ok and failsafe_seconds > 0 and iface:
                    failsafe_deadlines[iface] = time.monotonic() + failsafe_seconds
            state_store.update_command(db_path, cmd_id,
                                       "done" if ok else "failed",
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
            ok, result = _real_reconnect(payload, allow_real_disconnect)
            if allow_real_disconnect:
                _publish_adapters()
            if ok and iface:
                failsafe_deadlines.pop(iface, None)
            state_store.update_command(db_path, cmd_id,
                                       "done" if ok else "failed",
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


def _process_failsafe_reconnects(db_path: str, deadlines: dict,
                                 allow_real_disconnect: bool) -> None:
    """Fire any expired failsafe auto-reconnect deadlines exactly once.

    The deadline is removed before the reconnect attempt so a failed
    reconnect cannot cause a tight retry loop on subsequent poll ticks.
    """
    if not deadlines:
        return

    now = time.monotonic()
    expired = [iface for iface, deadline in list(deadlines.items())
               if now >= deadline]
    for iface in expired:
        deadlines.pop(iface, None)
        payload = {"interface": iface, "reason": "failsafe_timeout"}
        ok, message = _real_reconnect(payload, allow_real_disconnect)
        _publish_adapters()

        # Surface the automatic reconnect in the normal command/activity feed
        # without any API or UI changes.
        cmd_id = state_store.insert_command(db_path, "reconnect_computer", payload)
        state_store.update_command(db_path, cmd_id,
                                   "done" if ok else "failed",
                                   result_message=message)
        _log(f"Failsafe auto-reconnect {'succeeded' if ok else 'failed'} "
             f"for '{iface}': {message}")


def main(argv=None) -> int:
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
    parser.add_argument("--failsafe-seconds", type=int,
                        default=_default_failsafe_seconds(),
                        help="Seconds after a successful real disconnect before "
                             "the worker automatically reconnects the interface "
                             "(0 disables). Default: CYBERGUARD_FAILSAFE_SECONDS "
                             "env var or config.CONTAINMENT_FAILSAFE_SECONDS.")
    args = parser.parse_args(argv)

    if args.failsafe_seconds < 0:
        parser.error("--failsafe-seconds must be >= 0")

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

    failsafe_deadlines = {}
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
                                restore_root=args.restore_root,
                                failsafe_seconds=args.failsafe_seconds,
                                failsafe_deadlines=failsafe_deadlines)
            _process_failsafe_reconnects(args.db, failsafe_deadlines,
                                         args.allow_real_disconnect)
            if not cmds:
                state_store.heartbeat(args.db, "command_worker", "idle")
            time.sleep(args.poll_interval)
    finally:
        state_store.heartbeat(args.db, "command_worker", "stopped")
        if failsafe_deadlines:
            pending = ", ".join(sorted(failsafe_deadlines))
            _log(f"WARNING: failsafe auto-reconnect still pending for: {pending}")
        _log("Stopped")

    return 0


if __name__ == "__main__":
    sys.exit(main())
