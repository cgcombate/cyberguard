"""
CyberGuard SME - Thin Read/Command API (Flask)
-----------------------------------------------
JSON-only API (no HTML). Reads and writes the shared SQLite store only;
it does NOT call the detector or backup code directly.

Endpoints:
    GET  /api/status              component heartbeats, active alert count,
                                  last backup time, total snapshots
    GET  /api/alerts              list of alerts (newest first)
    GET  /api/snapshots           list of snapshots (newest first)
    POST /api/commands            create a command  {type, payload?}
    GET  /api/commands/<id>       check a command's status

Usage:
    python api.py --db cyberguard.db --port 5000 --host 127.0.0.1
"""

import argparse
import os
import sys
from datetime import datetime, timezone

# Ensure the script's directory is on sys.path so `state_store` resolves
# when launched from another working directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import state_store  # noqa: E402
from flask import Flask, jsonify, request  # noqa: E402

app = Flask(__name__)

DB_PATH = state_store.DEFAULT_DB
HOST = "127.0.0.1"
PORT = 5000


def _row_dict(row):
    return dict(row) if row is not None else None


@app.get("/api/status")
def status():
    components = state_store.get_component_statuses(DB_PATH)
    active_alerts = state_store.count_active_alerts(DB_PATH)
    last_backup = state_store.get_last_backup_time(DB_PATH)
    total_snapshots = state_store.count_snapshots(DB_PATH)
    return jsonify({
        "components": components,
        "active_alerts": active_alerts,
        "last_backup": last_backup,
        "total_snapshots": total_snapshots,
        "server_time": datetime.now().astimezone().isoformat(timespec="milliseconds"),
    })


@app.get("/api/alerts")
def alerts():
    limit = request.args.get("limit", default=100, type=int)
    return jsonify({"alerts": state_store.get_alerts(DB_PATH, limit=limit)})


@app.get("/api/snapshots")
def snapshots():
    limit = request.args.get("limit", default=100, type=int)
    return jsonify({"snapshots": state_store.get_snapshots(DB_PATH, limit=limit)})


@app.post("/api/commands")
def create_command():
    data = request.get_json(silent=True) or {}
    ctype = data.get("type")
    if not ctype:
        return jsonify({"error": "missing 'type'"}), 400
    payload = data.get("payload", {})
    cmd_id = state_store.insert_command(DB_PATH, ctype, payload)
    return jsonify({"id": cmd_id, "status": "pending"}), 201


@app.get("/api/commands/<int:cmd_id>")
def get_command(cmd_id):
    row = state_store.get_command(DB_PATH, cmd_id)
    if row is None:
        return jsonify({"error": "command not found"}), 404
    return jsonify(row)


def main():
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
    args = parser.parse_args()

    DB_PATH = args.db
    HOST = args.host
    PORT = args.port

    state_store.init_db(DB_PATH)
    state_store.heartbeat(DB_PATH, "api", "starting")

    print(f"CyberGuard API listening on http://{HOST}:{PORT}")
    print(f"  State store: {os.path.abspath(DB_PATH)}")
    print("  Endpoints: GET /api/status | GET /api/alerts | GET /api/snapshots")
    print("             POST /api/commands | GET /api/commands/<id>")
    print("  Press Ctrl+C to stop.\n")

    app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
