"""Frozen-aware runtime path resolution for the CyberGuard SME desktop app.

When running from a PyInstaller ``--onedir`` build (``sys.frozen`` is true and
``sys._MEIPASS`` points into the bundled ``_internal`` folder), read-only
assets (``UI/``, ``assets/``, ``adapters.json``) live under ``sys._MEIPASS``
while all writable runtime state (SQLite DB, backups, logs, watched folder,
stop flag, restore target) lives in a per-user data directory.

In development / tests this module resolves to the project root, so dev
workflows and the pytest suite keep using the exact same paths as before.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))
APP_NAME = "CyberGuardSME"
_DATA_DIR_NAME = APP_NAME


def get_resource_root() -> Path:
    """Base directory for bundled read-only assets."""
    return Path(sys._MEIPASS) if FROZEN else Path(__file__).resolve().parent


FINAL_DIR = get_resource_root()


def get_resource_path(rel_path) -> Path:
    """Return the absolute path for a bundled asset, e.g. ``UI/index.html``."""
    return FINAL_DIR / str(rel_path)


def get_data_dir() -> Path:
    """Writable per-user runtime directory (frozen) or project root (dev)."""
    if FROZEN:
        local_app_data = (
            os.environ.get("LOCALAPPDATA")
            or str(Path.home() / "AppData" / "Local")
        )
        return Path(local_app_data) / _DATA_DIR_NAME
    return FINAL_DIR


def _watched_folder_from_install_config() -> "Path | None":
    """Read the install-time watched folder from install_config.json.

    Expected format: ``{"watched_folder": "C:\\\\Path\\\\To\\\\Folder"}``.
    Returns ``None`` when the file is missing, unreadable, malformed or empty
    so callers can fall back to the default watched folder.
    """
    import json
    import os

    config_path = get_data_dir() / "install_config.json"
    try:
        with open(config_path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
        raw = payload.get("watched_folder") if isinstance(payload, dict) else None
        if not isinstance(raw, str):
            return None
        candidate = raw.strip().strip('"').strip("'")
        if not candidate:
            return None
        resolved = os.path.expandvars(os.path.expanduser(candidate))
        return Path(resolved)
    except Exception:
        return None


def get_watched_folder() -> Path:
    """Folder the file monitor watches.

    Checks ``<data dir>/install_config.json`` first (written by the Windows
    installer at install time); falls back to the default watched folder.
    """
    configured = _watched_folder_from_install_config()
    if configured is not None:
        try:
            configured.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        return configured
    if FROZEN:
        return get_data_dir() / "watched"
    from config import WATCHED_FOLDER
    return Path(WATCHED_FOLDER)


def get_backup_destination() -> Path:
    """Backup snapshot destination root (frozen: per-user data subdir)."""
    if FROZEN:
        return get_data_dir() / "backups"
    from config import BACKUP_DESTINATION
    return Path(BACKUP_DESTINATION)


def get_database_path() -> Path:
    """Shared SQLite state-store path (frozen: per-user data subdir)."""
    if FROZEN:
        return get_data_dir() / "cyberguard.db"
    from config import DATABASE_PATH
    return Path(DATABASE_PATH)


def get_restore_root() -> Path:
    """Restore root that must cover backups + restore targets."""
    if FROZEN:
        return get_data_dir()
    from config import RESTORE_ROOT
    return Path(RESTORE_ROOT)
