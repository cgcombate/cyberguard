"""Frozen-aware runtime path resolution for the CyberGuard SME desktop app.

When running from a PyInstaller ``--onedir`` build (``sys.frozen`` is true and
``sys._MEIPASS`` points into the bundled ``_internal`` folder), read-only
assets (``UI/``, ``assets/``, ``adapters.json``) live under ``sys._MEIPASS``
while all writable runtime state (SQLite DB, backups, logs, watched folders,
stop flag, restore target) lives in a per-user data directory.

In development / tests this module resolves to the project root, so dev
workflows and the pytest suite keep using the exact same paths as before.
"""

from __future__ import annotations

import json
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


# ----------------------------------------------------------------------
# Watched folder configuration
# ----------------------------------------------------------------------

_INSTALL_CONFIG_NAME = "install_config.json"


def _install_config_path() -> Path:
    return get_data_dir() / _INSTALL_CONFIG_NAME


def _normalize_entry(raw) -> "Path | None":
    """Expand env/user vars and resolve one configured folder string."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip().strip('"').strip("'")
    if not candidate:
        return None
    expanded = os.path.expandvars(os.path.expanduser(candidate))
    try:
        return Path(expanded).resolve()
    except (OSError, ValueError):
        return Path(expanded)


def _case_key(path: Path) -> str:
    """Comparison key that is case-insensitive on Windows."""
    return os.path.normcase(str(path))


def _dedupe(paths) -> list[Path]:
    """Drop duplicate folders case-insensitively on Windows, preserving order."""
    seen = set()
    unique: list[Path] = []
    for path in paths:
        key = _case_key(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def _read_install_config() -> "dict | None":
    """Read install_config.json (tolerating a UTF-8 BOM)."""
    config_path = _install_config_path()
    try:
        with open(config_path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def _configured_watched_strings() -> "list[str] | None":
    """Return the raw configured folder strings, or None when not configured.

    Reads the multi-folder ``watched_folders`` list first and migrates the
    legacy single ``watched_folder`` string into a one-element list so older
    installers/installs keep working.
    """
    payload = _read_install_config()
    if payload is None:
        return None

    folders = payload.get("watched_folders")
    if isinstance(folders, list):
        cleaned = [raw for raw in folders if isinstance(raw, str) and raw.strip()]
        if cleaned:
            return cleaned
        # An explicitly empty list is treated like "not configured" below.

    legacy = payload.get("watched_folder")
    if isinstance(legacy, str) and legacy.strip():
        return [legacy]
    return None


def _default_watched_folders() -> list[Path]:
    """Fallback watched folders when nothing is configured."""
    if FROZEN:
        return [get_data_dir() / "watched"]
    from config import WATCHED_FOLDER
    return [Path(WATCHED_FOLDER)]


def get_watched_folders() -> list[Path]:
    """Return every configured folder the background workers should watch.

    Backward compatible: an install config with only the legacy singular
    ``"watched_folder"`` is normalized into a one-element list.  When the
    config is missing, malformed or empty the default watched folder is used.
    """
    configured = _configured_watched_strings()
    if configured:
        paths = []
        for raw in configured:
            normalized = _normalize_entry(raw)
            if normalized is not None:
                paths.append(normalized)
        paths = _dedupe(paths)
        if paths:
            return paths
    return _dedupe(_default_watched_folders())


def _is_drive_root(path: Path) -> bool:
    """True for a filesystem root such as ``C:\\`` or ``/``."""
    try:
        return path == Path(path.anchor) or path.parent == path
    except (OSError, ValueError):
        return False


def _is_same_path(a: Path, b: Path) -> bool:
    return _case_key(a) == _case_key(b)


def _is_within(child: Path, parent: Path) -> bool:
    """True when *child* is *parent* or a descendant of it (case-insensitive)."""
    try:
        child_key = Path(_case_key(child))
        parent_key = Path(_case_key(parent))
        child_key.relative_to(parent_key)
        return True
    except (ValueError, OSError):
        return False


def validate_watched_folder(path, existing=None,
                            allow_internal: bool = False) -> Path:
    """Validate one watched folder and return its resolved path.

    Rejects filesystem drive roots, the CyberGuard data directory (and its
    ``backups``/``logs``/``db`` children), and folders that nest with an
    already-configured folder (parent/child overlaps).  Raises ``ValueError``
    with a user-facing message when the path is unsafe.

    ``allow_internal`` lets a folder that was already configured by an older
    installer (the legacy default under the data directory) keep working;
    newly added folders must always pass the internal-path check.
    """
    resolved = _normalize_entry(str(path))
    if resolved is None:
        raise ValueError("Watched folder path must be a non-empty string")

    if _is_drive_root(resolved):
        raise ValueError(
            f"Refusing to watch the filesystem drive root '{resolved}'. "
            "Choose a business folder such as C:\\Users\\You\\Documents\\Business."
        )

    data_root = _normalize_entry(str(get_data_dir()))
    if (not allow_internal and data_root is not None and (
            _is_same_path(resolved, data_root) or _is_within(resolved, data_root))):
        raise ValueError(
            f"Refusing to watch '{resolved}' because it is inside CyberGuard's "
            f"private data directory ({data_root}). Backups, logs, and the "
            "database live there and must never be monitored."
        )

    for other in existing or []:
        other_path = _normalize_entry(str(other))
        if other_path is None or _is_same_path(resolved, other_path):
            continue
        if _is_within(resolved, other_path):
            raise ValueError(
                f"'{resolved}' is already inside the watched folder "
                f"'{other_path}'. Watched folders cannot be nested."
            )
        if _is_within(other_path, resolved):
            raise ValueError(
                f"'{resolved}' would contain the already-watched folder "
                f"'{other_path}'. Watched folders cannot be nested."
            )
    return resolved


def set_watched_folders(paths) -> list[Path]:
    """Validate, persist, and return the configured watched folders.

    ``paths`` is an iterable of strings or ``Path`` objects.  Empty input (or
    input containing no usable paths) falls back to the default watched
    folder.  Raises ``ValueError`` for unsafe or nested folders.
    """
    if isinstance(paths, (str, Path)):
        paths = [paths]

    normalized: list[Path] = []
    for item in paths or []:
        entry = _normalize_entry(str(item))
        if entry is None:
            continue
        normalized.append(entry)
    normalized = _dedupe(normalized)
    if not normalized:
        # Empty input means "nothing to configure": use the safe default
        # rather than validating (and potentially rejecting) it.
        validated = _dedupe(_default_watched_folders())
    else:
        # Validate the complete final set against itself so callers get one
        # consistent, clearly-worded error before anything is written.  A
        # folder that is already effectively configured (for example the
        # installer's legacy default under the data directory) is allowed to
        # stay so adding an unrelated folder does not fail.
        current = _dedupe(get_watched_folders())
        validated = []
        for entry in normalized:
            allow_internal = any(
                _is_same_path(entry, existing) for existing in current)
            validated.append(validate_watched_folder(
                entry, validated, allow_internal=allow_internal))
        validated = _dedupe(validated)

    config_path = _install_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    # Merge into the existing config instead of replacing it: backup
    # guardrails (max file size, disk thresholds, ...) live in the same file
    # and must survive a watched-folder change.
    payload = dict(_read_install_config() or {})
    payload["watched_folders"] = [str(path) for path in validated]
    with open(config_path, "w", encoding="utf-8-sig") as handle:
        json.dump(payload, handle)
    return validated


# ----------------------------------------------------------------------
# Backup storage guardrails (persisted in install_config.json)
# ----------------------------------------------------------------------

DEFAULT_BACKUP_GUARDRAILS = {
    "max_file_size_mb": 250,
    "min_free_disk_mb": 2048,
    "storage_soft_cap_mb": 5120,
    "snapshot_count_soft_cap": 20,
}


def get_backup_guardrails() -> dict:
    """Return backup storage guardrails with safe defaults.

    Values are read from ``install_config.json`` and clamped to sane
    non-negative integers.  A missing or malformed config (including an
    install from before guardrails existed) falls back to the defaults, so
    upgrades never break backup runs.
    """
    payload = _read_install_config() or {}
    result = dict(DEFAULT_BACKUP_GUARDRAILS)
    for key, default in DEFAULT_BACKUP_GUARDRAILS.items():
        raw = payload.get(key, default)
        try:
            if isinstance(raw, bool):
                raise ValueError
            value = int(raw)
            if value < 0:
                raise ValueError
            result[key] = value
        except (TypeError, ValueError):
            result[key] = default
    return result


def set_backup_guardrails(updates) -> dict:
    """Persist one or more backup guardrail values.

    Only known guardrail keys are written; watched folders and any other
    install_config keys are preserved.  Invalid values raise ``ValueError``
    so the API can return a clean 400 instead of silently persisting junk.
    """
    if not isinstance(updates, dict):
        raise ValueError("guardrail updates must be an object")
    payload = dict(_read_install_config() or {})
    for key in DEFAULT_BACKUP_GUARDRAILS:
        if key not in updates:
            continue
        raw = updates[key]
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError(f"{key} must be a number")
        value = int(raw)
        if value < 0:
            raise ValueError(f"{key} must be zero or greater")
        payload[key] = value
    config_path = _install_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    with open(config_path, "w", encoding="utf-8-sig") as handle:
        json.dump(payload, handle)
    return get_backup_guardrails()


# ----------------------------------------------------------------------
# Network isolation configuration (persisted in install_config.json)
# ----------------------------------------------------------------------

DEFAULT_NETWORK_ISOLATION_MODE = "live"
NETWORK_ISOLATION_MODES = ("live", "simulated")
NETWORK_CONFIG_DEFAULTS = {
    "network_isolation_mode": DEFAULT_NETWORK_ISOLATION_MODE,
    "auto_isolate_network": True,
}


def _coerce_bool(raw, default: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    if isinstance(raw, str):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    return default


def get_network_config() -> dict:
    """Return persisted network containment settings with safe defaults.

    ``network_isolation_mode`` is ``"live"`` (default) or ``"simulated"``.
    ``auto_isolate_network`` is the master permission for automatic
    isolation triggered by detections such as a canary tripwire.  Missing or
    malformed values fall back to the defaults so upgrades stay predictable.
    """
    payload = _read_install_config() or {}
    mode_raw = payload.get("network_isolation_mode",
                           DEFAULT_NETWORK_ISOLATION_MODE)
    mode = str(mode_raw).strip().lower() if mode_raw is not None else ""
    if mode not in NETWORK_ISOLATION_MODES:
        mode = DEFAULT_NETWORK_ISOLATION_MODE
    return {
        "network_isolation_mode": mode,
        "auto_isolate_network": _coerce_bool(
            payload.get("auto_isolate_network"),
            NETWORK_CONFIG_DEFAULTS["auto_isolate_network"],
        ),
    }


def set_network_config(updates) -> dict:
    """Persist network containment settings, preserving every other key.

    Only known keys are written. Invalid values raise ``ValueError`` so the
    API can return a clean 400 instead of silently persisting junk.
    """
    if not isinstance(updates, dict):
        raise ValueError("network updates must be an object")
    payload = dict(_read_install_config() or {})
    changed = False
    if "network_isolation_mode" in updates:
        raw_mode = updates["network_isolation_mode"]
        if not isinstance(raw_mode, str):
            raise ValueError("network_isolation_mode must be a string")
        mode = raw_mode.strip().lower()
        if mode not in NETWORK_ISOLATION_MODES:
            allowed = " or ".join(f"'{item}'" for item in NETWORK_ISOLATION_MODES)
            raise ValueError(f"network_isolation_mode must be {allowed}")
        payload["network_isolation_mode"] = mode
        changed = True
    if "auto_isolate_network" in updates:
        raw_auto = updates["auto_isolate_network"]
        if not isinstance(raw_auto, bool):
            raise ValueError("auto_isolate_network must be a boolean")
        payload["auto_isolate_network"] = raw_auto
        changed = True
    if changed:
        config_path = _install_config_path()
        config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(config_path, "w", encoding="utf-8-sig") as handle:
            json.dump(payload, handle)
    return get_network_config()


def get_watched_folder() -> Path:
    """Backward-compatible singular accessor (first configured folder)."""
    return get_watched_folders()[0]


def existing_watched_folders(paths=None, announce: bool = True) -> list[Path]:
    """Return watched folders that currently exist as directories.

    A missing folder is *skipped and reported*, never created: the other
    configured roots must keep working, and the full configured list must
    remain intact so the API/UI can show the missing folder as
    ``Folder not found``.  Paths are returned unchanged (including spaces and
    parentheses), so callers can forward them as single CLI arguments.
    """
    candidates = list(paths) if paths is not None else get_watched_folders()
    existing: list[Path] = []
    for candidate in candidates:
        folder = Path(candidate)
        if folder.is_dir():
            existing.append(folder)
        elif announce:
            reason = ("is not a directory" if folder.exists()
                      else "does not exist")
            print(f"WARNING: watched folder {reason}, skipping: {folder}")
    return existing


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
