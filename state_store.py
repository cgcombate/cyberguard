"""
Shared SQLite state store for the CyberGuard SME integration layer.

A single SQLite file (cyberguard.db by default) that the monitor, backup
agent, command worker and Flask API all read/write. This module is the
ONLY place that contains sqlite3 code - every other module calls these
functions, so locking/WAL/retry policy lives in exactly one place.

Concurrency model
-----------------
- WAL journal mode (PRAGMA journal_mode=WAL) so readers never block
  writers and a single writer never blocks readers. Multiple processes
  can read at the same time; writes are serialized by SQLite one at a time.
- Every public function opens its OWN connection, does one short
  transaction, commits and closes. SQLite connections are deliberately
  NOT shared across threads/processes, so there is no shared in-memory
  state to corrupt.
- busy_timeout=30s: instead of immediately failing with "database is
  locked", SQLite waits up to 30s for the write lock. On top of that we
  retry a few times with a short backoff (defence in depth for edge cases
  busy_timeout doesn't cover, e.g. a checkpoint in progress).
- If the lock still cannot be obtained after retries we raise
  DatabaseLockedError so the caller can decide (the command worker treats
  it as "try again next poll").

"database is locked" handling
-----------------------------
It is expected and normal under concurrent writers. We handle it by
(waiting via busy_timeout) + (retrying) rather than failing fast. The
command worker also sweeps stale 'running' commands on startup in case a
previous worker crashed mid-command, so no command is ever lost.

Retry observation
-----------------
Retry counts are returned through an optional `retries_out` list passed to
the write helpers (insert_alert / insert_snapshot return (lastrowid,
retries)).
"""

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

from canary import canonical_path

DEFAULT_DB = "cyberguard.db"
DEFAULT_BUSY_TIMEOUT_MS = 30000
DEFAULT_LOCKED_RETRIES = 5
DEFAULT_LOCKED_RETRY_DELAY = 0.25  # seconds, multiplied by attempt number

# Serialises init_db across threads in this process. Cross-process
# coordination is handled by SQLite itself (WAL + busy_timeout).
_init_lock = threading.Lock()


class DatabaseLockedError(RuntimeError):
    """Raised when the write lock cannot be obtained after retries."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at       TEXT NOT NULL,
    folder            TEXT NOT NULL,
    event_count       INTEGER NOT NULL,
    window_seconds    INTEGER NOT NULL,
    distinct_extensions INTEGER NOT NULL,
    avg_entropy       REAL NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active',
    resolved_at       TEXT,
    source            TEXT NOT NULL DEFAULT 'behavioral',
    severity          TEXT NOT NULL DEFAULT 'warning',
    event_type        TEXT,
    file_path         TEXT,
    before_hash       TEXT,
    after_hash        TEXT,
    affected_files    TEXT,
    trigger_source    TEXT
);
CREATE TABLE IF NOT EXISTS canary_baselines (
    path           TEXT PRIMARY KEY,
    sha256         TEXT NOT NULL,
    deployed_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    files_copied   INTEGER NOT NULL,
    total_bytes    INTEGER NOT NULL,
    duration_sec   REAL NOT NULL,
    suspect        INTEGER NOT NULL DEFAULT 0,
    files_failed   INTEGER DEFAULT 0,
    source_folder  TEXT NOT NULL,
    backup_root    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    type           TEXT NOT NULL,
    payload        TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    created_at     TEXT NOT NULL,
    completed_at   TEXT,
    result_message TEXT
);
CREATE TABLE IF NOT EXISTS component_status (
    component TEXT PRIMARY KEY,
    last_seen TEXT NOT NULL,
    state     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_detected_at ON alerts(detected_at);
CREATE INDEX IF NOT EXISTS idx_snapshots_name ON snapshots(name);
CREATE INDEX IF NOT EXISTS idx_commands_status ON commands(status);
CREATE INDEX IF NOT EXISTS idx_commands_created_at ON commands(created_at);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def connect(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    """Open one connection to the shared store with WAL + busy timeout.

    Each caller gets its own connection; we never share a connection
    across threads or processes, which is what makes multi-process access
    safe.
    """
    db_path = str(db_path)
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(
        db_path,
        timeout=DEFAULT_BUSY_TIMEOUT_MS / 1000.0,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(f"PRAGMA busy_timeout={DEFAULT_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: str = DEFAULT_DB) -> None:
    """Create tables if missing. Idempotent and safe to call repeatedly."""
    with _init_lock:
        conn = connect(db_path)
        try:
            conn.executescript(SCHEMA)
            # Additive migration for databases created before files_failed
            # existed. Only ALTER TABLE when the column is actually missing.
            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(snapshots)").fetchall()
            }
            if "files_failed" not in columns:
                conn.execute(
                    "ALTER TABLE snapshots "
                    "ADD COLUMN files_failed INTEGER DEFAULT 0"
                )
            # Additive migration for databases created before the canary
            # attribution columns existed. Only ALTER TABLE when a column is
            # actually missing, so init_db stays idempotent.
            alert_columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            alert_additions = {
                "source": "TEXT NOT NULL DEFAULT 'behavioral'",
                "severity": "TEXT NOT NULL DEFAULT 'warning'",
                "event_type": "TEXT",
                "file_path": "TEXT",
                "before_hash": "TEXT",
                "after_hash": "TEXT",
                "affected_files": "TEXT",
                "trigger_source": "TEXT",
            }
            for column, ddl in alert_additions.items():
                if column not in alert_columns:
                    conn.execute(
                        f"ALTER TABLE alerts ADD COLUMN {column} {ddl}"
                    )
            conn.commit()
        finally:
            conn.close()


def _is_locked_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return ("locked" in msg) or ("database is locked" in msg)


def _execute(db_path, fn, retries_out=None):
    """Run `fn(conn)` inside a retried write transaction.

    This avoids the `@contextmanager`-yield retry anti-pattern (which can
    raise "generator didn't stop after throw()") by running the operation
    as a regular function call inside a retry loop.
    """
    last_err = None
    total_retries = 0
    for attempt in range(DEFAULT_LOCKED_RETRIES + 1):
        conn = connect(db_path)
        try:
            result = fn(conn)
            conn.commit()
            if retries_out is not None:
                retries_out.append(total_retries)
            return result
        except sqlite3.OperationalError as exc:
            last_err = exc
            try:
                conn.rollback()
            except Exception:
                pass
            if not _is_locked_error(exc):
                raise  # genuine SQL error: don't wrap in DatabaseLockedError
            if attempt < DEFAULT_LOCKED_RETRIES:
                total_retries = attempt + 1
                time.sleep(DEFAULT_LOCKED_RETRY_DELAY * (attempt + 1))
                continue
            # locked error with no retries left -> fall through to DatabaseLockedError
            break
        finally:
            conn.close()
    raise DatabaseLockedError(
        f"Could not obtain write lock on {db_path} after "
        f"{DEFAULT_LOCKED_RETRIES} retries"
    ) from last_err


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

ALERT_TRIGGER_SOURCES = frozenset({
    "canary_decoy", "hash_heartbeat", "rename_burst", "entropy_burst",
})


def insert_alert(db_path, folder, event_count, window_seconds,
                 distinct_extensions, avg_entropy, source: str = "behavioral",
                 *, severity: str = None, event_type: str = None,
                 file_path: str = None, before_hash: str = None,
                 after_hash: str = None, trigger_source: str = None):
    """Insert a new active alert. Returns (row_id, retries).

    ``source`` is "behavioral" for threshold alerts and "canary" for canary
    tripwire alerts; any other value is rejected.  ``trigger_source`` records
    the precise detector (`canary_decoy`, `hash_heartbeat`, `rename_burst`,
    or `entropy_burst`) so the dashboard can explain what fired.
    """
    if source not in ("behavioral", "canary"):
        raise ValueError(f"invalid alert source: {source!r}")
    if severity is None:
        severity = "CRITICAL" if source == "canary" else "warning"
    if trigger_source is None:
        trigger_source = "canary_decoy" if source == "canary" else "entropy_burst"
    if trigger_source not in ALERT_TRIGGER_SOURCES:
        raise ValueError(f"invalid trigger_source: {trigger_source!r}")
    retries_out = []
    row_id = _execute(db_path, lambda conn: conn.execute(
        """INSERT INTO alerts
           (detected_at, folder, event_count, window_seconds,
            distinct_extensions, avg_entropy, status, source, severity,
            event_type, file_path, before_hash, after_hash, trigger_source)
           VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)""",
        (_now(), folder, int(event_count), int(window_seconds),
         int(distinct_extensions), float(avg_entropy), source, severity,
         event_type, file_path, before_hash, after_hash, trigger_source),
    ).lastrowid, retries_out=retries_out)
    return row_id, (retries_out[0] if retries_out else 0)


def set_alert_status(db_path, alert_id, status):
    """Set an alert's status (active/dismissed/resolved). Returns rowcount."""
    if status not in ("active", "dismissed", "resolved"):
        raise ValueError(f"invalid alert status: {status!r}")
    resolved_at = None if status == "active" else _now()
    return _execute(db_path, lambda conn: conn.execute(
        "UPDATE alerts SET status=?, resolved_at=? WHERE id=?",
        (status, resolved_at, int(alert_id)),
    ).rowcount)


def get_alerts(db_path, limit=100):
    """Return alerts newest first as a list of dicts."""
    return [dict(r) for r in _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM alerts ORDER BY detected_at DESC LIMIT ?",
        (int(limit),),
    ).fetchall())]


def count_active_alerts(db_path):
    """Return the number of alerts with status='active'."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT COUNT(*) AS n FROM alerts WHERE status='active'"
    ).fetchone())
    return int(row["n"])


# ---------------------------------------------------------------------------
# Canary SHA-256 baselines
# ---------------------------------------------------------------------------

def upsert_canary_baseline(db_path, path, sha256, deployed_at=None):
    """Record or refresh one canary path's SHA-256 baseline.

    Deployment is idempotent: re-arming an intact decoy refreshes the row
    instead of inserting a duplicate.  ``path`` is normalized through the
    shared :func:`canary.canonical_path` helper before use.
    """
    deployed_at = deployed_at or _now()
    _execute(db_path, lambda conn: conn.execute(
        """INSERT INTO canary_baselines (path, sha256, deployed_at)
           VALUES (?, ?, ?)
           ON CONFLICT(path) DO UPDATE SET
             sha256=excluded.sha256,
             deployed_at=excluded.deployed_at""",
        (canonical_path(path), str(sha256), deployed_at),
    ))


def get_canary_baseline(db_path, path):
    """Return one canary baseline row as a dict, or None."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT path, sha256, deployed_at FROM canary_baselines WHERE path=?",
        (canonical_path(path),),
    ).fetchone())
    return dict(row) if row else None


def get_canary_baselines(db_path):
    """Return every canary baseline row, ordered by path."""
    rows = _execute(db_path, lambda conn: conn.execute(
        "SELECT path, sha256, deployed_at FROM canary_baselines ORDER BY path"
    ).fetchall())
    return [dict(row) for row in rows]


def delete_canary_baseline(db_path, path):
    """Delete one canary baseline row. Returns the number of rows removed."""
    return _execute(db_path, lambda conn: conn.execute(
        "DELETE FROM canary_baselines WHERE path=?", (canonical_path(path),)
    ).rowcount)


def clear_canary_baselines(db_path):
    """Delete every canary baseline row. Returns the number of rows removed."""
    return _execute(db_path, lambda conn: conn.execute(
        "DELETE FROM canary_baselines"
    ).rowcount)


def get_alert(db_path, alert_id):
    """Return one alert row as a dict, or None."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM alerts WHERE id=?", (int(alert_id),)
    ).fetchone())
    return dict(row) if row else None


def append_alert_affected_files(db_path, alert_id, paths):
    """Merge *paths* into an alert's affected_files JSON list."""
    import json as _json
    row = get_alert(db_path, alert_id)
    if row is None:
        return 0
    existing = []
    try:
        if row.get("affected_files"):
            loaded = _json.loads(row["affected_files"])
            if isinstance(loaded, list):
                existing = [str(p) for p in loaded]
    except (TypeError, ValueError):
        existing = []
    for path in paths:
        text = str(path)
        if text and text not in existing:
            existing.append(text)
    return _execute(db_path, lambda conn: conn.execute(
        "UPDATE alerts SET affected_files=? WHERE id=?",
        (_json.dumps(existing), int(alert_id)),
    ).rowcount)


# ---------------------------------------------------------------------------
# Canary response state (backup lock + opt-in auto-isolation)
# ---------------------------------------------------------------------------

BACKUP_LOCKED_KEY = "backup_locked"
BACKUP_LOCK_REASON_KEY = "backup_lock_reason"
BACKUP_LOCKED_AT_KEY = "backup_locked_at"
AUTO_ISOLATE_KEY = "auto_isolate_on_canary"


def get_backup_lock(db_path):
    """Return the persisted backup-lock state as a dict."""
    locked = str(get_setting(db_path, BACKUP_LOCKED_KEY, "0")).strip().lower()
    return {
        "backup_locked": locked in {"1", "true", "yes", "on"},
        "backup_lock_reason": get_setting(db_path, BACKUP_LOCK_REASON_KEY, "") or "",
        "backup_locked_at": get_setting(db_path, BACKUP_LOCKED_AT_KEY, "") or "",
    }


def set_backup_lock(db_path, locked, reason=""):
    """Persist the backup lock; returns the new state dict."""
    set_setting(db_path, BACKUP_LOCKED_KEY, "1" if locked else "0")
    set_setting(db_path, BACKUP_LOCK_REASON_KEY, reason if locked else "")
    set_setting(db_path, BACKUP_LOCKED_AT_KEY, _now() if locked else "")
    return get_backup_lock(db_path)


def get_auto_isolate_on_canary(db_path):
    """Return whether canary trips should enqueue a network disconnect."""
    raw = str(get_setting(db_path, AUTO_ISOLATE_KEY, "0")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def set_auto_isolate_on_canary(db_path, enabled):
    """Persist the opt-in auto-isolation flag (strict boolean)."""
    if not isinstance(enabled, bool):
        raise ValueError("auto_isolate_on_canary must be a boolean")
    set_setting(db_path, AUTO_ISOLATE_KEY, "1" if enabled else "0")
    return enabled


# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------

def insert_snapshot(db_path, name, files_copied, total_bytes, duration_sec,
                    suspect, source_folder, backup_root, files_failed=0):
    """Register a snapshot. Returns (row_id, retries)."""
    retries_out = []
    row_id = _execute(db_path, lambda conn: conn.execute(
        """INSERT INTO snapshots
           (name, created_at, files_copied, total_bytes, duration_sec,
            suspect, source_folder, backup_root, files_failed)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (name, _now(), int(files_copied), int(total_bytes),
         float(duration_sec), int(suspect), str(source_folder),
         str(backup_root), int(files_failed)),
    ).lastrowid, retries_out=retries_out)
    return row_id, (retries_out[0] if retries_out else 0)


def get_snapshots(db_path, limit=100):
    """Return snapshots newest first as a list of dicts."""
    return [dict(r) for r in _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM snapshots ORDER BY created_at DESC LIMIT ?",
        (int(limit),),
    ).fetchall())]


def get_last_backup_time(db_path):
    """Return the created_at of the most recent snapshot, or None."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT MAX(created_at) AS t FROM snapshots"
    ).fetchone())
    return row["t"] if row and row["t"] else None


def count_snapshots(db_path):
    """Return the total number of snapshots."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT COUNT(*) AS n FROM snapshots"
    ).fetchone())
    return int(row["n"])


def delete_snapshot(db_path, name):
    """Delete snapshot rows matching name. Returns number of rows deleted."""
    def _do(conn):
        cur = conn.execute("DELETE FROM snapshots WHERE name=?", (str(name),))
        return cur.rowcount
    return _execute(db_path, _do)


def get_snapshot_by_name(db_path, name):
    """Return the most recent snapshot row matching name, or None."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM snapshots WHERE name=? ORDER BY created_at DESC LIMIT 1",
        (name,),
    ).fetchone())
    return dict(row) if row else None


def retarget_snapshot_backup_roots(db_path, old_root, new_root):
    """Point every snapshot row's ``backup_root`` at the new vault location.

    Returns the number of rows updated.  Only rows whose ``backup_root``
    currently points at *old_root* are touched, so rows recorded for other
    vaults (should the vault ever be split) keep their own root.
    """
    import json as _json

    def _do(conn):
        cur = conn.execute(
            "UPDATE snapshots SET backup_root=? "
            "WHERE backup_root=?",
            (str(new_root), str(old_root)),
        )
        return cur.rowcount

    return _execute(db_path, _do)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def insert_command(db_path, type_, payload):
    """Create a pending command. Returns the new row id."""
    return _execute(db_path, lambda conn: conn.execute(
        "INSERT INTO commands (type, payload, status, created_at) "
        "VALUES (?, ?, 'pending', ?)",
        (type_, json.dumps(payload, default=str), _now()),
    ).lastrowid)


def get_command(db_path, cmd_id):
    """Return a command row as a dict, or None."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM commands WHERE id=?", (int(cmd_id),)
    ).fetchone())
    return dict(row) if row else None


def list_pending_commands(db_path, limit=50):
    """Return pending commands oldest first."""
    return [dict(r) for r in _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM commands WHERE status='pending' "
        "ORDER BY created_at ASC LIMIT ?",
        (int(limit),),
    ).fetchall())]


def list_commands(db_path, limit=50):
    """Return all commands newest first (for the dashboard activity feed)."""
    return [dict(r) for r in _execute(db_path, lambda conn: conn.execute(
        "SELECT * FROM commands ORDER BY created_at DESC LIMIT ?",
        (int(limit),),
    ).fetchall())]


def claim_command(db_path, cmd_id):
    """Atomically mark a pending command running. Returns True if claimed."""
    return _execute(db_path, lambda conn: conn.execute(
        "UPDATE commands SET status='running' WHERE id=? AND status='pending'",
        (int(cmd_id),),
    ).rowcount == 1)


def update_command(db_path, cmd_id, status, result_message=None):
    """Mark a command done/failed with a result message. Returns rowcount."""
    return _execute(db_path, lambda conn: conn.execute(
        "UPDATE commands SET status=?, completed_at=?, result_message=? "
        "WHERE id=?",
        (status, _now(), result_message, int(cmd_id)),
    ).rowcount)


# ---------------------------------------------------------------------------
# Component heartbeats
# ---------------------------------------------------------------------------

def heartbeat(db_path, component, state):
    """Upsert a component's last_seen and state."""
    _execute(db_path, lambda conn: conn.execute(
        """INSERT INTO component_status (component, last_seen, state)
           VALUES (?, ?, ?)
           ON CONFLICT(component) DO UPDATE SET
             last_seen=excluded.last_seen,
             state=excluded.state""",
        (component, _now(), state),
    ))


def get_component_statuses(db_path):
    """Return all component heartbeats as a list of dicts."""
    return [dict(r) for r in _execute(db_path, lambda conn: conn.execute(
        "SELECT component, last_seen, state FROM component_status "
        "ORDER BY component"
    ).fetchall())]


def reap_stale_commands(db_path, stale_seconds=300):
    """Mark 'running' commands abandoned (worker crash mid-command) as failed.

    Called by the command worker on startup so a crash does not leave a
    command stuck as 'running' forever.
    """
    cutoff = (datetime.now(timezone.utc) -
              timedelta(seconds=stale_seconds)).isoformat(timespec="milliseconds")
    msg = ("RESET: worker likely crashed mid-command; status set to failed.")
    return _execute(db_path, lambda conn: conn.execute(
        "UPDATE commands SET status='failed', completed_at=?, "
        "result_message=? WHERE status='running' AND completed_at IS NULL "
        "AND created_at < ?",
        (_now(), msg, cutoff),
    ).rowcount)


def get_setting(db_path, key, default=None):
    """Return a persisted setting string by key, or default if not set."""
    row = _execute(db_path, lambda conn: conn.execute(
        "SELECT value FROM settings WHERE key=?",
        (str(key),),
    ).fetchone())
    return row["value"] if row else default


def set_setting(db_path, key, value):
    """Upsert a persisted setting key/value pair."""
    _execute(db_path, lambda conn: conn.execute(
        """INSERT INTO settings (key, value, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET
             value=excluded.value,
             updated_at=excluded.updated_at""",
        (str(key), str(value), _now()),
    ))


def get_backup_interval_minutes(db_path, default_minutes=5):
    """Return the persisted backup interval in minutes (1..1440), or default."""
    raw = get_setting(db_path, "backup_interval_minutes")
    if raw is None:
        return int(default_minutes)
    try:
        val = int(str(raw).strip())
        if 1 <= val <= 1440:
            return val
    except (TypeError, ValueError):
        pass
    return int(default_minutes)


def get_ui_settings(db_path, default_interval=5):
    """Return all persisted dashboard/backup settings with safe defaults."""
    interval = get_backup_interval_minutes(db_path, default_interval)

    raw_poll = get_setting(db_path, "poll_ms")
    poll_ms = 3000
    if raw_poll is not None:
        try:
            parsed = int(str(raw_poll).strip())
            if 1000 <= parsed <= 60000:
                poll_ms = parsed
        except (TypeError, ValueError):
            pass

    raw_target = get_setting(db_path, "default_restore_target", "safe")
    default_restore_target = raw_target if raw_target in ("safe", "original", "custom") else "safe"
    custom_restore_folder = get_setting(db_path, "custom_restore_folder", "") or ""

    return {
        "backup_interval_minutes": interval,
        "poll_ms": poll_ms,
        "default_restore_target": default_restore_target,
        "custom_restore_folder": custom_restore_folder,
    }

from datetime import datetime, timezone, timedelta

def _iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def _parse_iso(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z","+00:00"))
    except Exception:
        return None

def get_protection_state(db_path):
    """Return protection pause state with atomic auto-resume."""
    def _do(conn):
        # read
        rows = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM settings WHERE key IN ('protection_paused','protection_paused_until','protection_pause_reason')"
        ).fetchall()}
        paused = rows.get("protection_paused") == "1"
        until_raw = rows.get("protection_paused_until")
        until = until_raw if until_raw else None
        reason = rows.get("protection_pause_reason") or ""
        # auto-resume check
        transitioned = False
        if paused and until:
            dt = _parse_iso(until)
            if dt is not None and datetime.now(timezone.utc) >= dt:
                # atomic clear
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                    ("protection_paused", "0", _now()),
                )
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                    ("protection_paused_until", "", _now()),
                )
                transitioned = True
                paused = False
                until = None
        return paused, until, reason, transitioned
    paused, until, reason, transitioned = _execute(db_path, _do)
    if transitioned:
        # write audit entry (completed, not pending)
        try:
            _execute(db_path, lambda conn: conn.execute(
                "INSERT INTO commands (type, payload, status, created_at, completed_at, result_message) "
                "VALUES (?,?,?,?,?,?)",
                ("protection_auto_resumed", json.dumps({}), "completed", _now(), _now(),
                 "Protection auto-resumed after timed pause expired."),
            ))
        except Exception:
            pass
    return {"paused": bool(paused), "paused_until": until, "reason": reason}

def set_protection_state(db_path, paused, minutes=None, reason=""):
    """Set pause state. Returns (state_dict, changed_bool, event_type)."""
    # determine paused_until
    until = None
    if paused and minutes in (15, 60):
        until = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat(timespec="seconds")
    # read current
    cur = get_protection_state(db_path)
    # idempotency: if same state, no change
    same = (cur["paused"] == bool(paused)) and (cur["paused_until"] == until) and (cur["reason"] == (reason or ""))
    if same:
        return get_protection_state(db_path), False, None
    # write
    _execute(db_path, lambda conn: conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        ("protection_paused", "1" if paused else "0", _now()),
    ))
    _execute(db_path, lambda conn: conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        ("protection_paused_until", until or "", _now()),
    ))
    _execute(db_path, lambda conn: conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        ("protection_pause_reason", reason or "", _now()),
    ))
    # audit log
    event = "protection_paused" if paused else "protection_resumed"
    msg = "Protection paused." if paused else "Protection resumed."
    try:
        _execute(db_path, lambda conn: conn.execute(
            "INSERT INTO commands (type, payload, status, created_at, completed_at, result_message) "
            "VALUES (?,?,?,?,?,?)",
            (event, json.dumps({"minutes": minutes, "reason": reason}), "completed", _now(), _now(), msg),
        ))
    except Exception:
        pass
    return get_protection_state(db_path), True, event