"""
CyberGuard SME - Thin Read/Command API (Flask)
-----------------------------------------------
JSON-only API (no HTML). Reads and writes the shared SQLite store only;
it does NOT call the detector or backup code directly.

Endpoints:
    GET  /api/status              component heartbeats, active alert count,
                                  last backup time, total snapshots,
                                  backup interval (minutes), storage telemetry
    GET  /api/alerts              list of alerts (newest first)
    GET  /api/snapshots           list of snapshots (newest first)
    GET  /api/backups             snapshots + deduplicated storage telemetry
    POST /api/backups/<id>/pin    toggle a snapshot's pinned flag
    POST /api/backups/cleanup     delete explicitly approved snapshots
    DELETE /api/backups/<id>      delete one snapshot (never auto-pruned)
    POST /api/commands            create a command  {type, payload?}
    GET  /api/commands/<id>       check a command's status
    GET  /api/commands            list all commands newest first

Usage:
    python api.py --db cyberguard.db --port 5000 --host 127.0.0.1
"""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

# Ensure the script's directory is on sys.path so `state_store` resolves
# when launched from another working directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import state_store  # noqa: E402
import snapshot_meta  # noqa: E402
import command_worker as cw  # noqa: E402
from app_paths import (  # noqa: E402
    FINAL_DIR,
    clear_focus_token,
    get_backup_destination,
    get_backup_guardrails,
    get_backup_vault_dir,
    get_data_dir,
    get_database_path,
    get_default_restore_target,
    get_network_config,
    get_program_data_dir,
    get_resource_path,
    get_restore_root,
    get_runtime_path,
    get_safe_restore_root,
    get_watched_folder,
    get_watched_folders,
    prepare_backup_vault_dir,
    read_focus_token,
    set_backup_guardrails,
    set_backup_vault_dir,
    set_network_config,
    set_watched_folders,
    validate_restore_target,
    validate_watched_folder,
    write_focus_token,
)

from flask import Flask, jsonify, request, send_from_directory  # noqa: E402

# Import shared config so the backup interval served by /api/status is
# consistent with config.py (not hardcoded in the API).
from config import (  # noqa: E402
    BACKUP_INTERVAL_MINUTES as CONFIG_BACKUP_INTERVAL,
    MONITOR_STALE_SECONDS,
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

DB_PATH = get_database_path()
HOST = "127.0.0.1"
PORT = 5000

# Backup interval in minutes - sourced from config.py so the UI never sees
# a hardcoded value. Override via config.py for demo sessions.
BACKUP_INTERVAL_MINUTES = CONFIG_BACKUP_INTERVAL

# The canary heartbeat is written by file_monitor.py under this component
# name. It is surfaced as the top-level "canary_armed" flag and deliberately
# kept OUT of the public "components" list.
CANARY_COMPONENT = "canary_tripwire"

# Frozen-aware runtime paths (identical to config values in development).
WATCHED_FOLDER = get_watched_folder()
WATCHED_FOLDERS = get_watched_folders()
BACKUP_DESTINATION = get_backup_destination()
RESTORE_ROOT = get_restore_root()
# Back-compat aliases (tests patch the CONFIG_* names).
CONFIG_WATCHED_FOLDER = WATCHED_FOLDER
CONFIG_WATCHED_FOLDERS = WATCHED_FOLDERS
CONFIG_DATABASE_PATH = DB_PATH
CONFIG_BACKUP_INTERVAL = BACKUP_INTERVAL_MINUTES
CONFIG_RESTORE_ROOT = RESTORE_ROOT


def _heartbeat_is_fresh(last_seen) -> bool:
    """True when *last_seen* is within MONITOR_STALE_SECONDS of now."""
    if not last_seen:
        return False
    try:
        ts = datetime.fromisoformat(last_seen)
    except (TypeError, ValueError):
        return False
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - ts).total_seconds()
    return age <= MONITOR_STALE_SECONDS

# The dashboard (UI/) is served by this same Flask app on the same origin,
# so the UI and the JSON API share one origin and no CORS is required.
# (No CORS "allow all" anywhere.)
UI_DIR = str(get_resource_path("UI"))

ADAPTERS_FILE = str(get_resource_path("adapters.json"))

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
SAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")

# Toast/protocol deep-link targets. Anything outside this list is rejected.
ALLOWED_FOCUS_TABS = {
    "alerts", "overview", "backups", "network", "activity", "settings",
}

# Detector identifiers surfaced to the dashboard so an alert can explain what
# actually fired (decoy event, silent hash watchdog, rename burst, or the
# classic entropy/rate threshold).
TRIGGER_SOURCES = (
    "canary_decoy", "hash_heartbeat", "rename_burst", "entropy_burst",
)


def _read_runtime_token():
    """Return the live per-session focus token.

    The machine-shared token file is authoritative because ``CyberGuardFocus``
    may run as a different interactive user than the elevated launcher.  The
    per-user ``runtime.json`` remains a backwards-compatible fallback for older
    installs that have not yet written the shared file.
    """
    try:
        token = read_focus_token()
    except Exception:
        token = ""
    if token:
        return token
    try:
        with open(get_runtime_path(), "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except Exception:
        return ""
    if not isinstance(payload, dict):
        return ""
    token = payload.get("token")
    return token if isinstance(token, str) else ""


def _harden_token_acl(path: Path) -> None:
    """Grant interactive users read access to the shared token file.

    Uses well-known SIDs rather than localized group names so the ACL is
    correct on every Windows language.  Administrators/SYSTEM keep full
    control; ``BUILTIN\\Users`` gets read-only.  Best effort: failure leaves
    the file readable via inherited ProgramData ACLs.
    """
    if sys.platform != "win32":
        return
    try:
        shared_root = get_program_data_dir().resolve()
        target = path.resolve()
        if shared_root not in target.parents and target != shared_root:
            return
    except Exception:
        return
    creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    for args in (
        # Final file: strip inheritance, then explicit read/full-control SIDs.
        [
            "icacls", str(path), "/inheritance:r",
            "/grant:r", "*S-1-5-32-544:(F)",
            "*S-1-5-18:(F)",
            "*S-1-5-32-545:(R)",
        ],
        # Directory: let interactive users traverse and read the token.
        [
            "icacls", str(path.parent), "/grant",
            "*S-1-5-32-545:(OI)(CI)(RX)",
        ],
    ):
        try:
            subprocess.run(
                args, check=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creation,
            )
        except Exception:
            pass


def write_runtime_file(port: int, token: str = None) -> str:
    """Persist the per-session token to runtime.json + the shared path.

    The non-elevated protocol helper reads the shared file so it never has to
    discover the port or hold a privileged process open, even when it runs as
    a Standard User while the launcher was elevated with different admin
    credentials.
    """
    token = token or secrets.token_urlsafe(24)
    path = get_runtime_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(
                {"port": int(port), "token": token, "pid": os.getpid()},
                handle,
            )
        os.replace(tmp, path)
    except OSError:
        app.logger.exception("Failed to write runtime hand-off file")
    if getattr(sys, "frozen", False):
        try:
            shared = write_focus_token(token)
            _harden_token_acl(shared)
        except Exception:
            app.logger.exception("Failed to write shared focus token")
    return token


def get_runtime_token() -> str:
    """Return the live focus token from the runtime hand-off file."""
    return _read_runtime_token()


@app.before_request
def _host_origin_guard():
    """Reject requests whose Host header (and mutating requests' Origin
    header) fall outside the loopback allowlist."""
    host_header = request.host or ""
    hostname = None
    try:
        host_parts = urlsplit(f"//{host_header}")
        hostname = host_parts.hostname
        host_netloc = host_parts.netloc
    except Exception:
        return jsonify({"error": "Forbidden host"}), 403
    if not hostname or "@" in host_netloc or hostname not in ALLOWED_HOSTS:
        return jsonify({"error": "Forbidden host"}), 403

    if request.method in SAFE_METHODS:
        origin = request.headers.get("Origin")
        if origin is not None:
            try:
                origin_parts = urlsplit(origin)
                origin_hostname = origin_parts.hostname
            except Exception:
                return jsonify({"error": "Forbidden origin"}), 403
            if not origin_hostname or origin_hostname not in ALLOWED_HOSTS:
                return jsonify({"error": "Forbidden origin"}), 403
    return None


@app.after_request
def _security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.errorhandler(413)
def _request_too_large(_err):
    return jsonify({"error": "Request body too large"}), 413


def _row_dict(row):
    return dict(row) if row is not None else None


def _read_adapters():
    """Read the adapter snapshot published by the command worker.

    Raises on malformed state so callers can decide whether to degrade or
    surface a 500; a missing file is handled by callers as "no adapters yet".
    """
    with open(ADAPTERS_FILE, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, list) else []


def _network_isolation_summary(adapters, persisted):
    """Combine the adapter snapshot with CyberGuard's persisted disabled list.

    Windows removes an administratively disabled interface from active-IP
    enumeration, so a snapshot taken while isolated can be incomplete, and a
    persisted list can name an adapter that no longer appears.  Either source
    is authoritative evidence of isolation, so both are merged
    case-insensitively here rather than trusting ``bool(disabled)`` alone.
    """
    persisted_names = [
        str(name).strip() for name in (persisted or []) if str(name).strip()
    ]
    persisted_keys = {name.lower() for name in persisted_names}
    admin_disabled = []
    for adapter in adapters:
        if not isinstance(adapter, dict):
            continue
        name = str(adapter.get("name") or "").strip()
        if not name:
            continue
        if (name.lower() in persisted_keys
                or str(adapter.get("admin_state") or "").strip().lower()
                == "disabled"):
            admin_disabled.append(name)
    seen = set()
    affected = []
    for name in [*persisted_names, *admin_disabled]:
        key = name.lower()
        if key not in seen:
            seen.add(key)
            affected.append(name)
    return {
        "isolated": bool(affected),
        "affected_adapters": affected,
        "admin_disabled_adapters": admin_disabled,
    }


def _network_status_payload():
    """Shared network containment status for the Network tab and Settings."""
    config = get_network_config()
    disabled = cw.get_disabled_adapters()
    try:
        adapters = _read_adapters()
    except Exception:
        adapters = []
    summary = _network_isolation_summary(adapters, disabled)
    return {
        "network_isolation_mode": config["network_isolation_mode"],
        "auto_isolate_network": config["auto_isolate_network"],
        "is_admin": bool(cw.is_admin()),
        "adapters": adapters,
        "disabled_adapters": disabled,
        "admin_disabled_adapters": summary["admin_disabled_adapters"],
        "affected_adapters": summary["affected_adapters"],
        "isolated": summary["isolated"],
    }


def _apply_network_updates(data):
    """Validate and persist network settings, returning the status payload."""
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    updates = {}
    for key in ("network_isolation_mode", "auto_isolate_network"):
        if key in data:
            updates[key] = data[key]
    if not updates:
        return jsonify({
            "error": "network_isolation_mode or auto_isolate_network is required"
        }), 400
    try:
        set_network_config(updates)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(_network_status_payload())


def _backup_telemetry():
    """Deduplicated storage + last-check telemetry shared by status/backups."""
    guardrails = get_backup_guardrails()
    dest = Path(get_backup_destination())
    try:
        storage = snapshot_meta.compute_backup_storage(dest)
    except Exception:
        storage = {"total_unique_bytes": 0, "total_logical_bytes": 0}
    soft_cap_mb = int(guardrails.get("storage_soft_cap_mb", 0) or 0)
    total_unique = int(storage.get("total_unique_bytes", 0) or 0)
    over = soft_cap_mb > 0 and total_unique > soft_cap_mb * 1024 * 1024
    return {
        "total_unique_bytes": total_unique,
        "total_logical_bytes": int(storage.get("total_logical_bytes", 0) or 0),
        "storage_soft_cap_mb": soft_cap_mb,
        "snapshot_count_soft_cap": int(
            guardrails.get("snapshot_count_soft_cap", 0) or 0),
        "over_storage_cap": over,
        "last_checked_at": state_store.get_setting(
            DB_PATH, "backup_last_checked_at", "") or "",
        "last_check_result": state_store.get_setting(
            DB_PATH, "backup_last_check_result", "") or "",
    }


@app.get("/api/status")
def status():
    all_components = state_store.get_component_statuses(DB_PATH)
    # Keep the public components list exactly as it was: the canary heartbeat
    # is reported separately via "canary_armed" only.
    components = [
        c for c in all_components
        if c.get("component") != CANARY_COMPONENT
    ]
    canary = next(
        (c for c in all_components if c.get("component") == CANARY_COMPONENT),
        None,
    )
    canary_armed = bool(
        canary
        and canary.get("state") == "armed"
        and _heartbeat_is_fresh(canary.get("last_seen"))
    )
    active_alerts = state_store.count_active_alerts(DB_PATH)
    last_backup = state_store.get_last_backup_time(DB_PATH)
    total_snapshots = state_store.count_snapshots(DB_PATH)
    ui_settings = state_store.get_ui_settings(DB_PATH, BACKUP_INTERVAL_MINUTES)
    folders = get_watched_folders()
    folder_details = []
    for folder in folders:
        try:
            exists = folder.is_dir()
            writable = exists and os.access(str(folder), os.W_OK)
        except OSError:
            exists = False
            writable = False
        folder_details.append({
            "path": str(folder),
            "exists": exists,
            "is_dir": exists,
            "writable": writable,
            "healthy": exists and writable,
        })
    return jsonify({
        "components": components,
        "active_alerts": active_alerts,
        "last_backup": last_backup,
        "total_snapshots": total_snapshots,
        "backup_interval_minutes": ui_settings["backup_interval_minutes"],
        "server_time": datetime.now().astimezone().isoformat(timespec="milliseconds"),
        "canary_armed": canary_armed,
        "watched_folder": str(folders[0]) if folders else "",
        "watched_folders": [str(folder) for folder in folders],
        "watched_folder_details": folder_details,
        # Elevation gate for real network isolation (fails safe to False).
        "is_admin": bool(cw.is_admin()),
        "backup_vault_dir": str(get_backup_vault_dir()),
        "default_restore_root": str(get_safe_restore_root()),
        # Detector attribution values the dashboard can render.  Keeping this
        # list explicit means an older/newer UI can always label every alert.
        "trigger_sources": sorted(state_store.ALERT_TRIGGER_SOURCES),
        **_backup_telemetry(),
    })


def _is_within_restore_root(candidate_path: str) -> bool:
    """Return True if candidate_path resolves inside CONFIG_RESTORE_ROOT."""
    root = Path(CONFIG_RESTORE_ROOT).resolve()
    p = Path(candidate_path)
    resolved = p.resolve() if p.is_absolute() else (root / p).resolve()
    try:
        resolved.relative_to(root)
        return True
    except ValueError:
        return False


@app.get("/api/settings")
def get_settings():
    ui_settings = state_store.get_ui_settings(DB_PATH, BACKUP_INTERVAL_MINUTES)
    ui_settings.update(get_backup_guardrails())
    ui_settings.update(get_network_config())
    ui_settings["restore_root"] = str(CONFIG_RESTORE_ROOT)
    ui_settings["backup_vault_dir"] = str(get_backup_vault_dir())
    _lock = state_store.get_backup_lock(DB_PATH)
    ui_settings["backup_locked"] = bool(_lock.get("backup_locked"))
    ui_settings["backup_lock_reason"] = _lock.get("backup_lock_reason") or ""
    return jsonify(ui_settings)


@app.post("/api/settings")
def update_settings():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    if "backup_interval_minutes" in data:
        raw_interval = data.get("backup_interval_minutes")
        if isinstance(raw_interval, bool) or not isinstance(raw_interval, int) or not (1 <= raw_interval <= 1440):
            return jsonify({"error": "backup_interval_minutes must be an integer between 1 and 1440"}), 400
        state_store.set_setting(DB_PATH, "backup_interval_minutes", str(raw_interval))

    if "poll_ms" in data:
        raw_poll = data.get("poll_ms")
        if isinstance(raw_poll, bool) or not isinstance(raw_poll, int) or not (1000 <= raw_poll <= 60000):
            return jsonify({"error": "poll_ms must be an integer between 1000 and 60000"}), 400
        state_store.set_setting(DB_PATH, "poll_ms", str(raw_poll))

    if "default_restore_target" in data:
        raw_target = data.get("default_restore_target")
        if raw_target not in ("safe", "original", "custom"):
            return jsonify({"error": "default_restore_target must be 'safe', 'original', or 'custom'"}), 400
        state_store.set_setting(DB_PATH, "default_restore_target", raw_target)

    if "custom_restore_folder" in data:
        raw_custom = data.get("custom_restore_folder")
        if not isinstance(raw_custom, str):
            return jsonify({"error": "custom_restore_folder must be a string"}), 400
        cleaned = raw_custom.strip()
        if cleaned:
            try:
                validate_restore_target(
                    cleaned, allowed_roots=[CONFIG_RESTORE_ROOT, get_safe_restore_root()])
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
        state_store.set_setting(DB_PATH, "custom_restore_folder", cleaned)

    guardrail_updates = {}
    for key in ("max_file_size_mb", "min_free_disk_mb",
                "storage_soft_cap_mb", "snapshot_count_soft_cap"):
        if key not in data:
            continue
        raw = data.get(key)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return jsonify({"error": f"{key} must be a number"}), 400
        value = int(raw)
        if value < 0:
            return jsonify({"error": f"{key} must be zero or greater"}), 400
        guardrail_updates[key] = value
    if guardrail_updates:
        try:
            set_backup_guardrails(guardrail_updates)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    network_updates = {}
    for key in ("network_isolation_mode", "auto_isolate_network"):
        if key in data:
            network_updates[key] = data[key]
    if network_updates:
        try:
            set_network_config(network_updates)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    ui_settings = state_store.get_ui_settings(DB_PATH, BACKUP_INTERVAL_MINUTES)
    ui_settings.update(get_backup_guardrails())
    ui_settings.update(get_network_config())
    if ui_settings["default_restore_target"] == "custom" and not ui_settings["custom_restore_folder"]:
        return jsonify({"error": "Please enter a custom restore folder path when 'Custom folder' is selected."}), 400

    ui_settings["restore_root"] = str(CONFIG_RESTORE_ROOT)
    ui_settings["backup_vault_dir"] = str(get_backup_vault_dir())
    _lock = state_store.get_backup_lock(DB_PATH)
    ui_settings["backup_locked"] = bool(_lock.get("backup_locked"))
    ui_settings["backup_lock_reason"] = _lock.get("backup_lock_reason") or ""
    return jsonify(ui_settings)


@app.post("/api/settings/vault")
def update_backup_vault():
    """Move the snapshot vault to a new location, migrating all snapshots.

    Rejected with HTTP 423 while the backup lock is engaged (a canary incident
    means clean recovery points must not move).
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    new_vault = data.get("backup_vault_dir") or data.get("path")
    if not isinstance(new_vault, str) or not new_vault.strip():
        return jsonify({"error": "backup_vault_dir must be a non-empty string"}), 400
    locked, _reason = _lock_payload()
    if locked:
        return jsonify({
            "error": "Backups are locked while a canary incident is active; "
                     "re-arm the canary tripwire before moving the vault.",
            "backup_locked": True,
            "backup_lock_reason": _reason,
        }), 423

    current = get_backup_vault_dir()
    watched = get_watched_folders()
    # Validate + create + probe the destination BEFORE touching the persisted
    # config, so a bad/same/nested path returns a clear 400 and a failed
    # migration never retargets the app at a half-prepared vault.
    try:
        new_dir = prepare_backup_vault_dir(
            new_vault, watched_folders=watched, current_vault=current)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        app.logger.exception("Failed to prepare the backup vault")
        return jsonify({"error": "Could not prepare the backup vault"}), 500

    migration = snapshot_meta.migrate_backup_vault(
        str(current), str(new_dir), db_path=str(DB_PATH))
    if not migration.get("ok"):
        return jsonify({
            "error": migration.get("error") or "Vault migration failed",
        }), 500

    try:
        new_dir = set_backup_vault_dir(new_vault, watched_folders=watched)
    except (ValueError, OSError):
        app.logger.exception("Failed to persist the backup vault")
        return jsonify({"error": "Could not persist the backup vault"}), 500

    # Keep this process's cached paths in sync immediately.  The supervised
    # backup agent/worker are retargeted by the reload nonce below.
    global BACKUP_DESTINATION
    BACKUP_DESTINATION = get_backup_destination()

    state_store.set_setting(DB_PATH, "backup_vault_reload_nonce", str(time.time()))
    return jsonify({
        "backup_vault_dir": str(new_dir),
        "migrated": int(migration.get("migrated") or 0),
    })


def _notify_watched_folders_changed() -> None:
    """Publish a reload nonce so the launcher restarts folder workers."""
    try:
        state_store.set_setting(
            DB_PATH, "watched_folders_reload_nonce", str(time.time()))
    except Exception:
        app.logger.exception("Failed to signal watched-folder reload")


def _watched_folders_payload(folders) -> dict:
    details = []
    for folder in folders:
        try:
            exists = folder.is_dir()
            writable = exists and os.access(str(folder), os.W_OK)
        except OSError:
            exists = False
            writable = False
        details.append({
            "path": str(folder),
            "exists": exists,
            "is_dir": exists,
            "writable": writable,
            "healthy": exists and writable,
        })
    return {
        "watched_folder": str(folders[0]) if folders else "",
        "watched_folders": [str(folder) for folder in folders],
        "watched_folder_details": details,
    }


def _refresh_watched_globals() -> list:
    """Refresh module-level aliases after the persisted list changes."""
    global WATCHED_FOLDER, WATCHED_FOLDERS
    global CONFIG_WATCHED_FOLDER, CONFIG_WATCHED_FOLDERS
    WATCHED_FOLDERS = get_watched_folders()
    WATCHED_FOLDER = WATCHED_FOLDERS[0] if WATCHED_FOLDERS else WATCHED_FOLDER
    CONFIG_WATCHED_FOLDERS = WATCHED_FOLDERS
    CONFIG_WATCHED_FOLDER = WATCHED_FOLDER
    return WATCHED_FOLDERS


def _path_is_within(path_str, root_str) -> bool:
    """Case-insensitive 'is descendant of' check that does not touch disk."""
    try:
        child = Path(os.path.normcase(str(path_str)))
        parent = Path(os.path.normcase(str(root_str)))
        child.relative_to(parent)
        return True
    except (ValueError, OSError):
        return False


def _prune_canary_baselines(root) -> int:
    """Drop persisted decoy baselines that belonged to a removed folder."""
    removed = 0
    try:
        rows = state_store.get_canary_baselines(DB_PATH)
    except Exception:
        return 0
    for row in rows:
        path = row.get("path") or ""
        if path and _path_is_within(path, root):
            try:
                state_store.delete_canary_baseline(DB_PATH, path)
                removed += 1
            except Exception:
                pass
    return removed


def _refresh_canary_heartbeat() -> None:
    """Recompute the canary heartbeat from the decoys still on disk.

    Called after a Settings folder add/remove so the dashboard keeps the
    Canary Tripwire online immediately, without waiting for the monitor
    worker to restart.
    """
    try:
        rows = state_store.get_canary_baselines(DB_PATH)
        armed = any(os.path.exists(row.get("path") or "") for row in rows)
        state_store.heartbeat(
            DB_PATH, CANARY_COMPONENT, "armed" if armed else "disabled")
    except Exception:
        app.logger.exception("Failed to refresh the canary heartbeat")


@app.post("/api/settings/watched-folders")
def update_watched_folders():
    """Add or remove one watched folder, persisting the full list.

    Body: ``{"action": "add"|"remove", "path": "C:\\\\Data\\\\Business"}``
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    action = data.get("action")
    raw_path = data.get("path")
    if action not in ("add", "remove"):
        return jsonify({"error": "action must be 'add' or 'remove'"}), 400
    if not isinstance(raw_path, str) or not raw_path.strip():
        return jsonify({"error": "path must be a non-empty string"}), 400

    current = get_watched_folders()
    cleaned = os.path.expandvars(os.path.expanduser(raw_path.strip()))
    try:
        target_key = os.path.normcase(str(Path(cleaned).resolve()))
    except (OSError, ValueError):
        target_key = os.path.normcase(cleaned)

    if action == "add":
        try:
            candidate = validate_watched_folder(cleaned, current)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception:
            app.logger.exception("Invalid watched folder path")
            return jsonify({"error": "Invalid watched folder path"}), 400
        if any(os.path.normcase(str(folder)) == target_key for folder in current):
            return jsonify(_watched_folders_payload(current))
        new_list = list(current) + [candidate]
    else:
        remaining = [
            folder for folder in current
            if os.path.normcase(str(folder)) != target_key
        ]
        if len(remaining) == len(current):
            return jsonify({"error": f"'{raw_path}' is not a watched folder"}), 404
        if not remaining:
            return jsonify({
                "error": "At least one watched folder must remain configured."
            }), 400
        new_list = remaining

    try:
        folders = set_watched_folders(new_list)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        app.logger.exception("Failed to write install_config.json")
        return jsonify({"error": "Failed to update watched folders"}), 500

    if action == "add":
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            import canary as canary_mod
            canary_mod.deploy_canaries_many([candidate], db_path=DB_PATH)
        except Exception:
            # A decoy hiccup must not undo a successfully saved folder.
            app.logger.exception("Failed to plant decoys in new folder")
    else:
        # Bind the Canary observer to the new folder set: forget baselines for
        # the folder that is no longer watched so stale decoys cannot keep the
        # tripwire "armed" from an unprotected location.
        try:
            _prune_canary_baselines(Path(cleaned).resolve())
        except Exception:
            app.logger.exception("Failed to prune canary baselines")

    _refresh_watched_globals()
    _refresh_canary_heartbeat()
    _notify_watched_folders_changed()
    return jsonify(_watched_folders_payload(folders))


@app.post("/api/settings/watched-folder")
def update_watched_folder():
    """Legacy single-folder endpoint (replaces the list with one folder)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    folder = data.get("folder")
    if not isinstance(folder, str) or not folder.strip():
        return jsonify({"error": "folder must be a non-empty string"}), 400
    try:
        folders = set_watched_folders([folder.strip()])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        app.logger.exception("Failed to write install_config.json")
        return jsonify({"error": "Failed to update watched folder"}), 500
    for item in folders:
        try:
            item.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    # Remove baselines for folders that are no longer configured, then keep
    # the canary heartbeat accurate without a worker restart.
    try:
        keep = [os.path.normcase(str(f)) for f in folders]
        for row in state_store.get_canary_baselines(DB_PATH):
            path = row.get("path") or ""
            if path and not any(
                    _path_is_within(path, k) for k in keep):
                state_store.delete_canary_baseline(DB_PATH, path)
    except Exception:
        app.logger.exception("Failed to prune canary baselines")
    _refresh_canary_heartbeat()
    _refresh_watched_globals()
    _notify_watched_folders_changed()
    return jsonify(_watched_folders_payload(folders))


def _clamp_limit(raw, default_value: int) -> int:
    """Clamp ?limit= to 1..500; fall back to the default when non-integer."""
    limit = default_value
    if raw is not None:
        try:
            parsed = int(str(raw))
        except (TypeError, ValueError):
            parsed = default_value
        limit = min(500, max(1, parsed))
    return limit


def _collect_recent_files(folder_path: str, limit: int = 50) -> list[str]:
    """Return up to `limit` recently modified filenames inside `folder_path`."""
    if not folder_path:
        return []
    try:
        root = Path(folder_path)
        if not root.is_dir():
            return []
        entries = []
        walked = 0
        for p in root.rglob("*"):
            if walked >= 2000:
                break
            walked += 1
            if p.is_file():
                try:
                    mtime = p.stat().st_mtime
                except OSError:
                    continue
                entries.append((mtime, str(p.relative_to(root))))
            if len(entries) >= limit * 4:
                break
        entries.sort(key=lambda item: item[0], reverse=True)
        return [rel for _, rel in entries[:limit]]
    except Exception:
        return []


@app.get("/api/alerts")
def alerts():
    limit = _clamp_limit(request.args.get("limit"), 100)
    alerts = state_store.get_alerts(DB_PATH, limit=limit)
    # Every alert carries its source; legacy/un-migrated rows read as
    # behavioral. setdefault keeps the key additive for old databases.
    for alert in alerts:
        alert.setdefault("source", "behavioral")
        # Canary alerts default to CRITICAL; behavioral rows keep the
        # existing warning-level shape.  The detail columns are additive and
        # NULL for legacy/behavioral rows.
        alert.setdefault(
            "severity",
            "CRITICAL" if alert.get("source") == "canary" else "warning",
        )
        alert.setdefault("event_type", None)
        alert.setdefault("file_path", None)
        alert.setdefault("before_hash", None)
        alert.setdefault("after_hash", None)
        if alert.get("status") == "active":
            cap = max(20, min(100, int(alert.get("event_count") or 20)))
            alert["affected_files"] = _collect_recent_files(alert.get("folder", ""), limit=cap)
    return jsonify({"alerts": alerts})


@app.get("/api/snapshots")
def snapshots():
    limit = _clamp_limit(request.args.get("limit"), 100)
    return jsonify({"snapshots": state_store.get_snapshots(DB_PATH, limit=limit)})


# ---------------------------------------------------------------------------
# Smart backups: storage telemetry, pinning, explicit cleanup, deletion
# ---------------------------------------------------------------------------

def _snapshot_backup_root(name):
    """Resolve the on-disk vault that owns *name* (DB row wins)."""
    row = state_store.get_snapshot_by_name(DB_PATH, name)
    if row and row.get("backup_root"):
        return Path(row["backup_root"])
    return Path(get_backup_destination())


def _resolve_snapshot_dir(name):
    """Return the snapshot directory for *name*, or None when unsafe/missing.

    Rejects path traversal (``..``, separators, drive letters) and anything
    that resolves outside the owning backup vault.
    """
    if not snapshot_meta.safe_snapshot_name(name):
        return None
    root = _snapshot_backup_root(name)
    try:
        root_resolved = root.resolve()
        candidate = (root_resolved / name).resolve()
    except OSError:
        return None
    if candidate.parent != root_resolved:
        return None
    return candidate


def _list_backup_dirs():
    """Return snapshot directories in the primary vault, newest first.

    Only ``backup_*`` folders (the naming convention) and folders registered
    in the state store are listed, so unrelated directories are never exposed.
    """
    dest = Path(get_backup_destination())
    if not dest.is_dir():
        return []
    try:
        dest_resolved = dest.resolve()
    except OSError:
        return []
    names = set()
    try:
        for path in dest.glob("backup_*"):
            if path.is_dir() and snapshot_meta.safe_snapshot_name(path.name):
                names.add(path.name)
    except OSError:
        return []
    try:
        rows = state_store.get_snapshots(DB_PATH, limit=1000)
    except Exception:
        rows = []
    for row in rows:
        name = row.get("name")
        if not name or not snapshot_meta.safe_snapshot_name(name):
            continue
        try:
            root = Path(row.get("backup_root") or dest).resolve()
        except OSError:
            continue
        if root == dest_resolved and (dest / name).is_dir():
            names.add(name)
    dirs = [dest / name for name in names if (dest / name).is_dir()]
    dirs.sort(key=lambda path: path.name, reverse=True)
    return dirs


def _snapshot_payload(snapshot_dir, row=None):
    """Merge DB row + on-disk metadata into one API snapshot object."""
    snapshot_dir = Path(snapshot_dir)
    meta = snapshot_meta.read_snapshot_meta(snapshot_dir)
    try:
        usage = snapshot_meta.compute_snapshot_usage(snapshot_dir)
    except Exception:
        usage = {"logical_bytes": 0, "unique_bytes": 0,
                 "file_count": 0, "hardlinked_files": 0}
    payload = dict(row) if row else {}
    payload["name"] = snapshot_dir.name
    payload["created_at"] = payload.get("created_at") or meta.get("created_at") or ""

    def _meta_int(key, fallback):
        value = meta.get(key)
        if value is None:
            return int(fallback)
        try:
            return int(value)
        except (TypeError, ValueError):
            return int(fallback)

    payload["logical_bytes"] = _meta_int(
        "logical_bytes", usage["logical_bytes"])
    payload["unique_bytes"] = int(usage["unique_bytes"])
    payload["file_count"] = _meta_int("file_count", usage["file_count"])
    payload["hardlinked_files"] = _meta_int(
        "hardlinked_files", usage["hardlinked_files"])
    payload["copied_files"] = _meta_int("copied_files", 0)
    payload["copied_bytes"] = _meta_int("copied_bytes", 0)
    payload["skipped_large_files"] = _meta_int("skipped_large_files", 0)
    payload["skipped_large_paths"] = list(
        meta.get("skipped_large_paths", []) or [])
    payload["skipped_excluded_files"] = _meta_int(
        "skipped_excluded_files", 0)
    payload["skipped_locked_files"] = _meta_int("skipped_locked_files", 0)
    payload["pinned"] = bool(meta.get("pinned", False))
    payload["files_copied"] = int(
        payload.get("files_copied") or payload["file_count"])
    payload["total_bytes"] = int(
        payload.get("total_bytes") or payload["logical_bytes"])
    payload["suspect"] = int(payload.get("suspect") or 0)
    payload["files_failed"] = int(payload.get("files_failed") or 0)
    payload["source_folder"] = payload.get("source_folder") or ""
    payload["backup_root"] = payload.get("backup_root") or str(snapshot_dir.parent)
    return payload


def _lock_payload():
    lock = state_store.get_backup_lock(DB_PATH)
    return bool(lock.get("backup_locked")), lock.get("backup_lock_reason") or ""


def _unpinned_snapshot_names(root=None):
    root = Path(root) if root is not None else Path(get_backup_destination())
    names = []
    try:
        candidates = sorted(root.iterdir())
    except OSError:
        return names
    for snapshot_dir in candidates:
        if not snapshot_dir.is_dir():
            continue
        if not snapshot_meta.safe_snapshot_name(snapshot_dir.name):
            continue
        meta = snapshot_meta.read_snapshot_meta(snapshot_dir)
        if not bool(meta.get("pinned", False)):
            names.append(snapshot_dir.name)
    return names


@app.get("/api/backups")
def backups():
    limit = _clamp_limit(request.args.get("limit"), 500)
    rows = {
        row["name"]: row
        for row in state_store.get_snapshots(DB_PATH, limit=1000)
    }
    items = [
        _snapshot_payload(snapshot_dir, rows.get(snapshot_dir.name))
        for snapshot_dir in _list_backup_dirs()
    ]
    telemetry = _backup_telemetry()
    locked, reason = _lock_payload()
    return jsonify({
        "backups": items[:limit],
        "snapshots": items[:limit],
        "snapshot_count": len(items),
        "backup_locked": locked,
        "backup_lock_reason": reason,
        **telemetry,
    })


@app.post("/api/backups/<snapshot_id>/pin")
def pin_backup(snapshot_id):
    snapshot_dir = _resolve_snapshot_dir(snapshot_id)
    if snapshot_dir is None:
        return jsonify({"error": "Invalid snapshot id"}), 400
    if not snapshot_dir.is_dir():
        return jsonify({"error": f"Snapshot '{snapshot_id}' not found"}), 404
    meta = snapshot_meta.read_snapshot_meta(snapshot_dir)
    meta["pinned"] = not bool(meta.get("pinned", False))
    meta.setdefault("created_at", "")
    try:
        snapshot_meta.write_snapshot_meta(snapshot_dir, meta)
    except OSError as exc:
        return jsonify({"error": f"Could not update snapshot: {exc}"}), 500
    return jsonify({"snapshot_id": snapshot_id, "pinned": meta["pinned"]})


def _validate_deletable(snapshot_id, to_delete_names):
    """Return an (error, status) tuple, or (None, None) when deletion is safe."""
    locked, reason = _lock_payload()
    if locked:
        return ({
            "error": "Backups are locked while a canary incident is active; "
                     "re-arm the canary tripwire first.",
            "backup_lock_reason": reason,
        }, 423)
    snapshot_dir = _resolve_snapshot_dir(snapshot_id)
    if snapshot_dir is None:
        return ({"error": "Invalid snapshot id"}, 400)
    if not snapshot_dir.is_dir():
        return ({"error": f"Snapshot '{snapshot_id}' not found"}, 404)
    meta = snapshot_meta.read_snapshot_meta(snapshot_dir)
    if bool(meta.get("pinned", False)):
        return ({"error": f"Snapshot '{snapshot_id}' is pinned. "
                          "Unpin it before deleting."}, 409)
    remaining = [
        name for name in _unpinned_snapshot_names(snapshot_dir.parent)
        if name not in set(to_delete_names)
    ]
    if not remaining:
        return ({"error": "Cannot delete the final remaining snapshot."}, 409)
    return (None, None)


def _delete_snapshot_dir(snapshot_id):
    snapshot_dir = _resolve_snapshot_dir(snapshot_id)
    if snapshot_dir is None or not snapshot_dir.is_dir():
        return False
    try:
        shutil.rmtree(snapshot_dir)
    except OSError:
        return False
    try:
        state_store.delete_snapshot(DB_PATH, snapshot_id)
    except Exception:
        pass
    return True


@app.post("/api/backups/cleanup")
def cleanup_backups():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    snapshot_ids = data.get("snapshot_ids")
    if (not isinstance(snapshot_ids, list) or not snapshot_ids
            or not all(isinstance(item, str) for item in snapshot_ids)):
        return jsonify({
            "error": "snapshot_ids must be a non-empty list of snapshot names"
        }), 400
    # De-duplicate while preserving the caller's order.
    snapshot_ids = list(dict.fromkeys(snapshot_ids))
    for snapshot_id in snapshot_ids:
        error, status = _validate_deletable(snapshot_id, snapshot_ids)
        if error:
            return jsonify(error), status
    deleted = []
    failed = []
    for snapshot_id in snapshot_ids:
        if _delete_snapshot_dir(snapshot_id):
            deleted.append(snapshot_id)
        else:
            failed.append(snapshot_id)
    if failed:
        return jsonify({
            "error": "Some snapshots could not be deleted",
            "deleted": deleted,
            "failed": failed,
        }), 500
    return jsonify({"deleted": deleted, "count": len(deleted)})


@app.delete("/api/backups/<snapshot_id>")
def delete_backup(snapshot_id):
    error, status = _validate_deletable(snapshot_id, [snapshot_id])
    if error:
        return jsonify(error), status
    if not _delete_snapshot_dir(snapshot_id):
        return jsonify({
            "error": f"Could not delete snapshot '{snapshot_id}'"
        }), 500
    return jsonify({"deleted": snapshot_id})



@app.post("/api/backup/now")
def backup_now():
    """Ask the background backup agent to take a snapshot immediately.

    The API process cannot touch the launcher's child processes, so it
    publishes a nonce in the shared store; the backup agent notices the
    change while it waits for its next interval and runs at once.  This keeps
    the "Backup now" action per-root aware: the agent re-reads every watched
    folder and writes one collision-safe multi-root snapshot.
    """
    if state_store.get_protection_state(DB_PATH).get("paused"):
        return jsonify({
            "error": "Protection is paused; resume it before requesting a backup."
        }), 409
    lock = state_store.get_backup_lock(DB_PATH)
    if lock.get("backup_locked"):
        return jsonify({
            "error": "Backups are locked while a canary incident is active; "
                     "re-arm the canary tripwire first.",
            "backup_locked": True,
            "reason": lock.get("backup_lock_reason", "") or "canary_tripwire",
        }), 423
    state_store.set_setting(DB_PATH, "backup_now_nonce", str(time.time()))
    return jsonify({"status": "requested"}), 202


def _canary_status_payload():
    baselines = state_store.get_canary_baselines(DB_PATH)
    import canary as canary_mod  # noqa: E402
    decoys = list(dict.fromkeys(
        canary_mod.canonical_path(row["path"])
        for row in baselines
        if row.get("path")
    ))
    lock = state_store.get_backup_lock(DB_PATH)
    network_config = get_network_config()
    statuses = state_store.get_component_statuses(DB_PATH)
    canary_row = next(
        (c for c in statuses if c.get("component") == CANARY_COMPONENT), None)
    state = "disabled"
    if canary_row:
        state = canary_row.get("state") or "disabled"
    if state not in ("armed", "tripped", "disabled"):
        state = "armed" if decoys else "disabled"
    alerts = state_store.get_alerts(DB_PATH, limit=50)
    last_trip = next(
        (a.get("detected_at") for a in alerts
         if a.get("source") == "canary"), None)
    return {
        "enabled": state != "disabled",
        "armed": state == "armed",
        "state": state,
        "decoy_count": len(decoys),
        "decoys": decoys,
        "backup_locked": bool(lock.get("backup_locked")),
        "backup_lock_reason": lock.get("backup_lock_reason") or "",
        "auto_isolate_on_canary": state_store.get_auto_isolate_on_canary(DB_PATH),
        "auto_isolate_network": network_config["auto_isolate_network"],
        "network_isolation_mode": network_config["network_isolation_mode"],
        "last_trip_at": last_trip,
    }


_RUNTIME_TOKEN = ""
_RUNTIME_INITIALIZED = False


@app.before_request
def _init_runtime_file_once():
    """Write runtime.json (port + focus token) beside the per-user data dir.

    Written once per process from the port the Flask app is about to listen on
    and never contains the token before this point, so the non-elevated
    protocol helper can always validate before sending the focus request.
    Implemented as a lazy ``before_request`` hook because the deprecated
    ``before_app_first_request`` hook is no longer available in Flask 2.3+.
    """
    global _RUNTIME_TOKEN, _RUNTIME_INITIALIZED
    if _RUNTIME_INITIALIZED:
        return None
    _RUNTIME_INITIALIZED = True
    _RUNTIME_TOKEN = write_runtime_file(PORT)
    return None


def _validated_focus_tab():
    """Validate the focus JSON body; returns ``(tab, error_response)``."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, (jsonify({"error": "Request body must be a JSON object"}), 400)
    tab = data.get("tab")
    if not isinstance(tab, str) or tab.strip().lower() not in ALLOWED_FOCUS_TABS:
        return None, (jsonify({
            "error": "tab must be one of: "
                     + ", ".join(sorted(ALLOWED_FOCUS_TABS)),
        }), 400)
    tab = tab.strip().lower()
    expected_token = _read_runtime_token()
    supplied_token = data.get("token")
    if expected_token and (not isinstance(supplied_token, str)
                            or supplied_token != expected_token):
        return None, (jsonify({"error": "Invalid focus token"}), 403)
    return tab, None


def _restore_native_window_from_api() -> bool:
    """Restore/raise the launcher's persisted desktop HWND from this process.

    The Flask API is a child of the elevated launcher, so it may call user32 on
    the launcher's window even though the pywebview object lives in another
    process.  The shared store supplies the HWND/PID saved by the launcher.
    """
    try:
        import windows_integration as wi
    except Exception:
        return False
    hwnd = 0
    try:
        hwnd = int(wi.load_window_handle(DB_PATH) or 0)
    except Exception:
        hwnd = 0
    if not hwnd:
        try:
            hwnd = int(wi.find_window() or 0)
        except Exception:
            hwnd = 0
    if not hwnd:
        return False
    try:
        wi.bring_to_front(hwnd)
    except Exception:
        app.logger.exception("Native window restore failed")
    # Finding the HWND is authoritative; a denied SetForegroundWindow must not
    # make the helper think there is no window and open a redundant browser.
    return True


@app.post("/api/window/focus")
def window_focus():
    """Restore the elevated dashboard window and route it to a tab.

    Preferred by the non-elevated ``CyberGuardFocus.exe`` helper: unlike the
    legacy pending-flag-only route this also raises the native window
    immediately (ShowWindow(SW_RESTORE) + SetForegroundWindow) and reports
    whether a native window actually existed, so the helper can fall back to a
    browser tab only when there is genuinely no desktop window.
    """
    tab, error = _validated_focus_tab()
    if error is not None:
        return error
    state_store.set_setting(DB_PATH, "pending_focus_tab", tab)
    state_store.set_setting(DB_PATH, "pending_window_show", "1")
    native = _restore_native_window_from_api()
    return jsonify({
        "ok": True,
        "tab": tab,
        "native": bool(native),
        "window_restored": bool(native),
    })


@app.post("/api/ui/focus")
def ui_focus():
    """Local-only deep-link endpoint for toast/touch-to-focus actions.

    Kept as a compatibility alias for older helpers.  The current
    ``CyberGuardFocus.exe`` posts to ``/api/window/focus`` so the elevated
    process restores its own window before the dashboard switches tabs.
    """
    tab, error = _validated_focus_tab()
    if error is not None:
        return error
    state_store.set_setting(DB_PATH, "pending_focus_tab", tab)
    state_store.set_setting(DB_PATH, "pending_window_show", "1")
    native = _restore_native_window_from_api()
    return jsonify({"ok": True, "tab": tab, "native": bool(native)})


@app.get("/api/focus-tab")
def get_focus_tab():
    return jsonify({"tab": state_store.get_setting(
        DB_PATH, "pending_focus_tab", "") or ""})


@app.post("/api/focus-tab")
def post_focus_tab():
    """Compatibility focus route used by older/non-elevated helpers.

    ``restore_window`` is accepted (and always honoured) so a helper can ask
    the elevated launcher to raise its native window before switching tabs.
    """
    tab, error = _validated_focus_tab()
    if error is not None:
        return error
    state_store.set_setting(DB_PATH, "pending_focus_tab", tab)
    state_store.set_setting(DB_PATH, "pending_window_show", "1")
    native = _restore_native_window_from_api()
    return jsonify({
        "ok": True,
        "tab": tab,
        "native": bool(native),
        "window_restored": bool(native),
        "restore_window": True,
    })


@app.post("/api/focus-tab/consumed")
def focus_tab_consumed():
    state_store.set_setting(DB_PATH, "pending_focus_tab", "")
    return jsonify({"ok": True})


@app.get("/api/canary/status")
def canary_status():
    return jsonify(_canary_status_payload())


@app.post("/api/canary/rearm")
def canary_rearm():
    import canary as canary_mod
    # Always prefer the full multi-folder list.  The singular alias is only a
    # back-compat fallback when no list exists, so a stale/legacy single folder
    # can never override the folders the installer or Settings configured.
    folders = list(CONFIG_WATCHED_FOLDERS or [])
    if not folders and CONFIG_WATCHED_FOLDER:
        folders = [CONFIG_WATCHED_FOLDER]
    if not folders:
        folders = get_watched_folders()
    try:
        baselines = canary_mod.rearm_canaries_many(
            folders, db_path=DB_PATH, include_subfolders=True)
    except Exception:
        app.logger.exception("Canary re-arm failed")
        return jsonify({"error": "Canary re-arm failed"}), 500
    # Signal a running monitor to reload baselines, clear the lock, and
    # restore the armed heartbeat.
    state_store.set_setting(DB_PATH, "canary_rearm_nonce", str(time.time()))
    state_store.set_backup_lock(DB_PATH, False, "")
    state_store.heartbeat(DB_PATH, CANARY_COMPONENT, "armed")
    return jsonify(_canary_status_payload())


@app.post("/api/canary/settings")
def canary_settings():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    if "auto_isolate_on_canary" not in data:
        return jsonify({"error": "auto_isolate_on_canary is required"}), 400
    value = data.get("auto_isolate_on_canary")
    if not isinstance(value, bool):
        return jsonify({"error": "auto_isolate_on_canary must be a boolean"}), 400
    state_store.set_auto_isolate_on_canary(DB_PATH, value)
    # Mirror into install_config so the worker/monitor see one consistent
    # automatic-isolation permission alongside the live/simulated mode.
    try:
        set_network_config({"auto_isolate_network": value})
    except Exception:
        app.logger.exception("Failed to persist auto_isolate_network")
    return jsonify(_canary_status_payload())


@app.get("/api/protection")
def get_protection():
    return jsonify(state_store.get_protection_state(DB_PATH))


@app.post("/api/protection/pause")
def pause_protection():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    minutes = data.get("minutes", None)
    if minutes is not None:
        if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes not in (15, 60):
            return jsonify({"error": "minutes must be 15, 60, or null"}), 400
    reason = data.get("reason", "")
    if reason is not None and not isinstance(reason, str):
        return jsonify({"error": "reason must be a string"}), 400
    state, changed, _ = state_store.set_protection_state(DB_PATH, True, minutes=minutes, reason=reason or "")
    return jsonify(state)


@app.post("/api/protection/resume")
def resume_protection():
    data = request.get_json(silent=True)
    if data is not None and not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    reason = ""
    if isinstance(data, dict):
        reason = data.get("reason", "") or ""
        if not isinstance(reason, str):
            return jsonify({"error": "reason must be a string"}), 400
    state, changed, _ = state_store.set_protection_state(DB_PATH, False, minutes=None, reason=reason)
    return jsonify(state)


COMMAND_TYPES = {"dismiss_alert", "resolve_alert", "restore_snapshot",
                 "delete_snapshot", "disconnect_computer", "reconnect_computer"}

# Commands that can change real network state. Manual network isolation is
# an administrator-only operation; un-elevated callers get a plain 403 with
# ``requires_admin`` instead of a destructive command ever being queued.
NETWORK_CONTROL_COMMANDS = {"disconnect_computer", "reconnect_computer"}


@app.post("/api/commands")
def create_command():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    ctype = data.get("type")
    if not isinstance(ctype, str) or ctype not in COMMAND_TYPES:
        return jsonify({"error": "Invalid command type"}), 400
    payload = data.get("payload")
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid command payload"}), 400
    if (ctype in NETWORK_CONTROL_COMMANDS and not cw.is_admin()
            and get_network_config()["network_isolation_mode"] == "live"):
        return jsonify({
            "error": "Administrator privileges required to modify network "
                     "adapters. Restart CyberGuard as administrator, or switch "
                     "Network Isolation to Simulated (Dry-Run) mode.",
            "requires_admin": True,
        }), 403

    if ctype == "restore_snapshot":
        payload_snapshot = payload.get("snapshot_name")
        if not isinstance(payload_snapshot, str) or not payload_snapshot.strip():
            return jsonify({"error": "snapshot_name is required for restore_snapshot"}), 400
        mode = payload.get("mode") or "safe"
        if mode not in ("safe", "original", "custom"):
            return jsonify({"error": "mode must be 'safe', 'original', or 'custom'"}), 400
        target_folder = payload.get("target_folder")
        if not isinstance(target_folder, str) or not target_folder.strip():
            return jsonify({"error": "target_folder must be a non-empty string for restore_snapshot"}), 400
        if mode != "original":
            # Safe / custom destinations may land either in the app's internal
            # restore root or in the per-user recommended safe folder
            # (<Desktop>\CyberGuard_Restored_Backup_<snapshot>).
            try:
                validate_restore_target(
                    target_folder, snapshot_id=payload_snapshot,
                    allowed_roots=[CONFIG_RESTORE_ROOT, get_safe_restore_root()])
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
        else:
            try:
                validate_restore_target(
                    target_folder, allow_original=True, original_roots=get_watched_folders())
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400

    cmd_id = state_store.insert_command(DB_PATH, ctype, payload)
    return jsonify({"id": cmd_id, "status": "pending"}), 201


@app.get("/api/commands/<int:cmd_id>")
def get_command(cmd_id):
    row = state_store.get_command(DB_PATH, cmd_id)
    if row is None:
        return jsonify({"error": "command not found"}), 404
    return jsonify(row)


@app.get("/api/commands")
def list_commands():
    """List all commands newest first (for the dashboard activity feed)."""
    limit = _clamp_limit(request.args.get("limit"), 50)
    return jsonify({"commands": state_store.list_commands(DB_PATH, limit=limit)})


@app.get("/api/network/status")
def network_status():
    """Return persisted containment mode, elevation, and adapter state."""
    return jsonify(_network_status_payload())


@app.route("/api/network", methods=["GET", "POST", "PATCH"])
def network_config_endpoint():
    """Read or update persisted network containment settings."""
    if request.method == "GET":
        return jsonify(_network_status_payload())
    return _apply_network_updates(request.get_json(silent=True))


@app.route("/api/network/mode", methods=["POST", "PATCH"])
def network_mode_endpoint():
    """Update the live/simulated enforcement mode (and optional auto flag)."""
    return _apply_network_updates(request.get_json(silent=True))


@app.get("/api/adapters")
def get_adapters():
    """Return detected network adapters (published by the command worker)."""
    if not os.path.exists(ADAPTERS_FILE):
        return jsonify({"adapters": []})
    try:
        return jsonify({"adapters": _read_adapters()})
    except Exception:
        app.logger.exception("Failed to read adapter state")
        return jsonify({"error": "Failed to read adapter state"}), 500


# --- Dashboard UI (same origin as the API; no CORS needed) ----------------

@app.get("/")
def ui_index():
    """Serve the dashboard HTML."""
    return send_from_directory(UI_DIR, "index.html")


@app.get("/<path:filename>")
def ui_static(filename):
    """Serve dashboard assets (CSS, JS, ...) from the UI folder.

    The catch-all is registered after the /api/* routes so Werkzeug's
    static-route preference keeps /api/* working; the api/ guard below is
    belt-and-braces.
    """
    if filename.startswith("api/"):
        return jsonify({"error": "not found"}), 404
    return send_from_directory(UI_DIR, filename)


def _heartbeat_loop(db_path: str, interval: float = 5.0):
    """Periodically heartbeat 'api' as 'running' so the dashboard never
    shows a stale 'starting' state."""
    while True:
        try:
            state_store.heartbeat(db_path, "api", "running")
        except Exception:
            pass
        time.sleep(interval)


def _remove_runtime_file() -> None:
    """Drop the loopback runtime hand-off and shared token files on shutdown."""
    try:
        path = get_runtime_path()
        if path.exists():
            path.unlink()
    except Exception:
        pass
    try:
        clear_focus_token()
    except Exception:
        pass


def main(argv=None):
    global DB_PATH, HOST, PORT
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - thin JSON read/command API"
    )
    parser.add_argument("--db", default=state_store.DEFAULT_DB,
                        help="Path to the shared SQLite state store")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Host to bind")
    parser.add_argument("--port", type=int, default=5000,
                        help="Port to listen on")
    args = parser.parse_args(argv)

    DB_PATH = args.db
    HOST = args.host
    PORT = args.port

    state_store.init_db(DB_PATH)
    state_store.heartbeat(DB_PATH, "api", "starting")

    # Per-session loopback runtime hand-off (port + focus token) for the
    # non-elevated protocol helper that wakes the dashboard on toast clicks.
    # Mark the token as initialised here: regenerating it on the first request
    # used to invalidate the token the helper had just read (HTTP 403 forever).
    global _RUNTIME_TOKEN, _RUNTIME_INITIALIZED
    _RUNTIME_TOKEN = write_runtime_file(PORT)
    _RUNTIME_INITIALIZED = True
    import atexit
    atexit.register(_remove_runtime_file)

    # Start periodic heartbeat thread so the api component shows "running"
    # instead of being stuck at "starting" forever.
    hb_thread = threading.Thread(
        target=_heartbeat_loop, args=(DB_PATH, 5.0), daemon=True
    )
    hb_thread.start()

    print(f"CyberGuard API listening on http://{HOST}:{PORT}")
    print(f"  State store: {os.path.abspath(DB_PATH)}")
    print("  Endpoints: GET /api/status | GET /api/alerts | GET /api/snapshots")
    print("             POST /api/commands | GET /api/commands/<id>")
    print("  Press Ctrl+C to stop.\n")

    app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
