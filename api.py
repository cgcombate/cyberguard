"""
CyberGuard SME - Thin Read/Command API (Flask)
-----------------------------------------------
JSON-only API (no HTML). Reads and writes the shared SQLite store only;
it does NOT call the detector or backup code directly.

Endpoints:
    GET  /api/status              component heartbeats, active alert count,
                                  last backup time, total snapshots,
                                  backup interval (minutes)
    GET  /api/alerts              list of alerts (newest first)
    GET  /api/snapshots           list of snapshots (newest first)
    POST /api/commands            create a command  {type, payload?}
    GET  /api/commands/<id>       check a command's status
    GET  /api/commands            list all commands newest first

Usage:
    python api.py --db cyberguard.db --port 5000 --host 127.0.0.1
"""

import argparse
import json
import os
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
from app_paths import (  # noqa: E402
    FINAL_DIR,
    get_backup_destination,
    get_database_path,
    get_resource_path,
    get_restore_root,
    get_watched_folder,
    get_watched_folders,
    set_watched_folders,
    validate_watched_folder,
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
    ui_settings["restore_root"] = str(CONFIG_RESTORE_ROOT)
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
        if cleaned and not _is_within_restore_root(cleaned):
            return jsonify({
                "error": f"Custom restore folder must stay inside the allowed restore root ({CONFIG_RESTORE_ROOT})"
            }), 400
        state_store.set_setting(DB_PATH, "custom_restore_folder", cleaned)

    ui_settings = state_store.get_ui_settings(DB_PATH, BACKUP_INTERVAL_MINUTES)
    if ui_settings["default_restore_target"] == "custom" and not ui_settings["custom_restore_folder"]:
        return jsonify({"error": "Please enter a custom restore folder path when 'Custom folder' is selected."}), 400

    ui_settings["restore_root"] = str(CONFIG_RESTORE_ROOT)
    return jsonify(ui_settings)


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

    _refresh_watched_globals()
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
    if state_store.get_backup_lock(DB_PATH).get("backup_locked"):
        return jsonify({
            "error": "Backups are locked while a canary incident is active; "
                     "re-arm the canary tripwire first."
        }), 409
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
        "last_trip_at": last_trip,
    }


@app.get("/api/focus-tab")
def get_focus_tab():
    return jsonify({"tab": state_store.get_setting(
        DB_PATH, "pending_focus_tab", "") or ""})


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
    folders = list(CONFIG_WATCHED_FOLDERS or [])
    # Tests and older callers patch the singular alias; honour it when it no
    # longer matches the first entry of the configured list.
    if (CONFIG_WATCHED_FOLDER
            and (not folders
                 or os.path.normcase(str(CONFIG_WATCHED_FOLDER))
                 != os.path.normcase(str(folders[0])))):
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


@app.get("/api/adapters")
def get_adapters():
    """Return detected network adapters (published by the command worker)."""
    try:
        with open(ADAPTERS_FILE, "r") as f:
            adapters = json.load(f)
        return jsonify({"adapters": adapters})
    except FileNotFoundError:
        return jsonify({"adapters": []})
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
