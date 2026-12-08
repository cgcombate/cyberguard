"""
CyberGuard SME - Shared System Configuration
============================================
Single source of truth for all system paths and settings.
Used by start_system.py (launcher) and reset_demo.py (demo reset).

All paths are resolved relative to this file's parent directory so the
configuration is portable and contains no hardcoded absolute paths.
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# ----------------------------------------------------------------------
# Shared configuration (editable in one place)
# ----------------------------------------------------------------------

# --- Folder paths (all relative to BASE_DIR) ---

# Folder watched by file_monitor.py for ransomware-like activity.
WATCHED_FOLDER = BASE_DIR / "test folder"

# Destination root where backup_agent.py writes versioned snapshots.
BACKUP_DESTINATION = BASE_DIR / "backups"

# Default restore target folder (used when no --target is specified).
RESTORE_TARGET = BASE_DIR / "restored"

# Database path used by api.py, file_monitor.py, backup_agent.py,
# command_worker.py.
DATABASE_PATH = BASE_DIR / "cyberguard_demo.db"

# Backup-agent --interval (minutes between backup runs).
BACKUP_INTERVAL_MINUTES = 5

# Restore root: command_worker.py --restore-root. Must cover any restore
# target. The backup destination is a user-chosen vault and is independent of
# this root.
RESTORE_ROOT = BASE_DIR

# Failsafe auto-reconnect: seconds after a successful real disconnect before
# the command worker automatically re-enables the interface. 0 disables it.
# Override per run with the CYBERGUARD_FAILSAFE_SECONDS env var or
# command_worker.py --failsafe-seconds.
CONTAINMENT_FAILSAFE_SECONDS = 0

# ----------------------------------------------------------------------
# Derived / computed constants
# ----------------------------------------------------------------------

# Flask API port and host.
API_PORT = 5000
API_HOST = "127.0.0.1"

# Backup-agent health threshold: interval + 60s slack (NOT the 15s monitor rule).
BACKUP_HEALTH_SLACK_SECONDS = 60

# File-monitor staleness threshold (seconds).
MONITOR_STALE_SECONDS = 15

# Entropy threshold considered "high" (matches file_monitor.py default).
ENTROPY_HIGH_THRESHOLD = 7.5

# Maximum restart attempts per component before giving up (crash-loop cap).
MAX_RESTARTS = 5

# Delay (seconds) between a component crash and its restart attempt.
RESTART_DELAY_SECONDS = 3