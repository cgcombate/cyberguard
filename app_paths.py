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
import re
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))
APP_NAME = "CyberGuardSME"
_DATA_DIR_NAME = APP_NAME

# Default name of the runtime hand-off file written beside the live API port.
RUNTIME_FILENAME = "runtime.json"

# Machine-shared per-session focus token.  The non-elevated protocol helper may
# run as a different interactive user than the elevated launcher, so this file
# must live outside any single user's profile and be world-readable.
FOCUS_TOKEN_FILENAME = "focus_token"
FOCUS_TOKEN_DIR_ENV = "CG_FOCUS_TOKEN_DIR"

# Probe file used to prove a newly selected backup vault is writable.  It is
# created only after the directory itself exists and is removed again.
BACKUP_VAULT_WRITE_TEST = ".cg_write_test"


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


def _decode_install_config(raw: bytes) -> "dict | None":
    """Decode installer/app-written JSON regardless of text encoding.

    Inno Setup's ``SaveStringToFile`` writes an ``AnsiString`` (system code
    page) while the app writes UTF-8 with a BOM.  Older installers or
    non-English Windows builds can therefore leave the file in a different
    encoding.  Trying the common encodings in order means a valid config is
    never silently ignored (which used to drop the user back to the default
    watched folder).
    """
    if not raw.strip():
        return {}
    for encoding in ("utf-8-sig", "utf-16", "utf-8", "cp1252", "latin-1"):
        try:
            text = raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
        try:
            payload = json.loads(text.lstrip("\ufeff"))
        except Exception:
            continue
        if isinstance(payload, dict):
            return payload
    return None


def _read_install_config() -> "dict | None":
    """Read install_config.json, tolerating BOMs and non-UTF-8 encodings."""
    config_path = _install_config_path()
    try:
        raw = config_path.read_bytes()
    except Exception:
        return None
    return _decode_install_config(raw)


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


def has_configured_watched_folders() -> bool:
    """True when install_config.json explicitly lists watched folders.

    Used at first launch to decide whether the default fallback folder is a
    real install choice (create it so the monitor/canary can bind) or simply
    a missing user-selected folder (never auto-create it).
    """
    return bool(_configured_watched_strings())


def get_default_watched_folders() -> list[Path]:
    """Public accessor for the fallback folder(s) used when unconfigured."""
    return _dedupe(_default_watched_folders())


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


def get_desktop_dir() -> Path:
    """Return the current user's desktop folder.

    Uses the standard Windows profile layout and never hardcodes a username
    such as ``C:\\Users\\Admin``.  When a Desktop folder cannot be determined
    the user's home directory is used as a safe fallback.
    """
    home = Path(os.environ.get("USERPROFILE") or Path.home())
    desktop = home / "Desktop"
    if desktop.is_dir():
        return desktop
    # OneDrive-redirected desktops are still common; fall back to the
    # standard per-user Desktop path so the value is always deterministic.
    return desktop


def get_safe_restore_root() -> Path:
    """Root for the recommended separate-folder restore destination."""
    return get_desktop_dir()


def _safe_restore_label(snapshot_id) -> str:
    """Sanitize a snapshot id for use in a restore folder name."""
    label = re.sub(r"[^A-Za-z0-9._-]+", "_", str(snapshot_id or "").strip())
    label = label.strip("._")
    return label or "snapshot"


def get_default_restore_target(snapshot_id) -> Path:
    """Return the dynamic per-user default safe restore folder.

    Format: ``<CurrentUserDesktop>\\CyberGuard_Restored_Backup_<snapshot_id>``.
    """
    return get_safe_restore_root() / (
        f"CyberGuard_Restored_Backup_{_safe_restore_label(snapshot_id)}"
    )


def _windows_program_dirs() -> list[Path]:
    """Directories that must never be used as a vault or restore target."""
    candidates = []
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if windir:
        candidates.append(Path(windir))
    for env_name, fallback in (
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ):
        raw = os.environ.get(env_name) or fallback
        if raw:
            candidates.append(Path(raw))
    return candidates


def _is_blocked_system_path(path: Path) -> bool:
    """True for Windows / Program Files trees (and descendants)."""
    resolved = _normalize_entry(str(path))
    if resolved is None:
        return False
    for blocked in _windows_program_dirs():
        blocked_path = _normalize_entry(str(blocked))
        if blocked_path is None:
            continue
        if _is_same_path(resolved, blocked_path) or _is_within(resolved, blocked_path):
            return True
    return False


def validate_restore_target(path, snapshot_id=None,
                            allow_original: bool = True,
                            original_roots=None,
                            allowed_roots=None) -> Path:
    """Validate a separate-folder restore destination.

    Rejects filesystem roots, Windows/Program Files, the private CyberGuard
    data directory, and the active backup vault.  An original watched folder
    (when *allow_original*) and its descendants are permitted so the existing
    "restore to original location" flow keeps working.  Explicit *allowed_roots*
    (for example the internal recovery root) are permitted targets.  Raises
    ``ValueError`` with a user-facing message for unsafe paths.
    """
    resolved = _normalize_entry(str(path))
    if resolved is None:
        raise ValueError("Restore destination must be a non-empty path")

    if _is_drive_root(resolved):
        raise ValueError(
            f"Refusing to restore to the filesystem drive root '{resolved}'. "
            "Choose a dedicated folder instead."
        )
    if _is_blocked_system_path(resolved):
        raise ValueError(
            f"Refusing to restore into a Windows/Program Files location "
            f"('{resolved}'). Choose a business or desktop folder instead."
        )

    data_root = _normalize_entry(str(get_data_dir()))
    if data_root is not None and _is_same_path(resolved, data_root):
        raise ValueError(
            f"Refusing to restore directly into CyberGuard's private data "
            f"directory ({data_root}). Choose a subfolder or the Desktop."
        )

    vault = get_backup_vault_dir()
    if vault is not None and (
            _is_same_path(resolved, vault) or _is_within(resolved, vault)):
        raise ValueError(
            f"Refusing to restore into the active backup vault ({vault}). "
            "Restoring into the vault could overwrite clean recovery points."
        )

    if allow_original:
        for root in original_roots or []:
            root_path = _normalize_entry(str(root))
            if root_path is not None and (
                    _is_same_path(resolved, root_path)
                    or _is_within(resolved, root_path)):
                return resolved

    if allowed_roots:
        for root in allowed_roots:
            root_path = _normalize_entry(str(root))
            if root_path is None:
                continue
            if _is_same_path(resolved, root_path) or _is_within(resolved, root_path):
                return resolved
            # Allow relative paths resolved against an allowed root (legacy setting behavior).
            if not os.path.isabs(str(path)):
                try:
                    rel_resolved = (Path(root_path) / os.path.expandvars(os.path.expanduser(str(path).strip().strip('"').strip("'")))).resolve()
                except (OSError, ValueError):
                    rel_resolved = None
                if rel_resolved is not None and (_is_same_path(rel_resolved, root_path) or _is_within(rel_resolved, root_path)):
                    return rel_resolved
        allowed_display = ", ".join(str(r) for r in allowed_roots if r)
        raise ValueError(
            f"Restore destination must stay inside an allowed restore location ({allowed_display})."
        )
    return resolved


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

    # A watched folder must never overlap the active backup vault in either
    # direction: monitoring the vault would create snapshots of snapshots and
    # could corrupt recovery points.
    try:
        vault = get_backup_vault_dir()
    except Exception:
        vault = None
    if vault is not None and (
            _is_same_path(resolved, vault)
            or _is_within(resolved, vault)
            or _is_within(vault, resolved)):
        raise ValueError(
            f"Refusing to watch '{resolved}' because it overlaps the backup "
            f"vault '{vault}'. Watched folders and the vault must be separate."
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


def get_default_backup_vault_dir() -> Path:
    """Default snapshot vault (frozen: per-user data subdir)."""
    if FROZEN:
        return get_data_dir() / "backups"
    from config import BACKUP_DESTINATION
    return Path(BACKUP_DESTINATION)


def get_backup_vault_dir() -> Path:
    """Return the configured snapshot vault, falling back to the default.

    ``backup_vault_dir`` is persisted in ``install_config.json``.  Installs
    from before this setting existed (or a malformed value) transparently use
    the default vault, so upgrades never lose access to existing snapshots.
    """
    payload = _read_install_config() or {}
    raw = payload.get("backup_vault_dir")
    if isinstance(raw, str) and raw.strip():
        normalized = _normalize_entry(raw)
        if normalized is not None:
            return normalized
    return get_default_backup_vault_dir()


def validate_backup_vault_path(path, watched_folders=None,
                               current_vault=None) -> Path:
    """Validate a snapshot vault path and return its resolved form.

    Rejects filesystem drive roots, Windows/Program Files, the private data
    directory itself, any overlap with a watched folder in either direction,
    and moving the vault onto/into/around the currently active vault.  Raises
    ``ValueError`` for unsafe locations before anything is written.
    """
    resolved = _normalize_entry(str(path))
    if resolved is None:
        raise ValueError("Backup vault path must be a non-empty string")

    if _is_drive_root(resolved):
        raise ValueError(
            f"Refusing to use the filesystem drive root '{resolved}' as the "
            "backup vault. Choose a dedicated folder such as D:\\CyberGuardVault."
        )
    if _is_blocked_system_path(resolved):
        raise ValueError(
            f"Refusing to use a Windows/Program Files location "
            f"('{resolved}') as the backup vault."
        )

    data_root = _normalize_entry(str(get_data_dir()))
    if data_root is not None and _is_same_path(resolved, data_root):
        raise ValueError(
            f"Refusing to use CyberGuard's private data directory "
            f"({data_root}) directly as the vault. Choose a subfolder."
        )

    # Reject re-selecting the active vault, a folder inside it, or an ancestor
    # of it *before* the migration/write probe runs.  Doing this first avoids
    # probing a path that is already the live vault (and avoids copying the
    # vault into itself).
    active = _normalize_entry(str(current_vault)) if current_vault else None
    if active is not None:
        if _is_same_path(resolved, active):
            raise ValueError(
                f"The backup vault is already located at '{active}'. "
                "Choose a different folder to migrate it to."
            )
        if _is_within(resolved, active):
            raise ValueError(
                f"The new backup vault '{resolved}' is inside the active "
                f"vault '{active}'. Choose a folder outside it."
            )
        if _is_within(active, resolved):
            raise ValueError(
                f"The new backup vault '{resolved}' contains the active "
                f"vault '{active}'. Choose a folder outside it."
            )

    folders = list(watched_folders) if watched_folders is not None \
        else get_watched_folders()
    for folder in folders:
        folder_path = _normalize_entry(str(folder))
        if folder_path is None:
            continue
        if _is_same_path(resolved, folder_path):
            raise ValueError(
                f"The backup vault cannot be the watched folder "
                f"'{folder_path}'. Choose a separate location."
            )
        if _is_within(resolved, folder_path):
            raise ValueError(
                f"The backup vault '{resolved}' is inside the watched folder "
                f"'{folder_path}'. Choose a separate location."
            )
        if _is_within(folder_path, resolved):
            raise ValueError(
                f"The backup vault '{resolved}' contains the watched folder "
                f"'{folder_path}'. Choose a separate location."
            )
    return resolved


def prepare_backup_vault_dir(path, watched_folders=None,
                             current_vault=None) -> Path:
    """Validate, create, and write-probe a snapshot vault directory.

    The directory is created *before* the ``.cg_write_test`` probe is written,
    which fixes the ``[Errno 2] ... \\.cg_write_test`` failure seen when a
    brand-new vault folder was selected.  Nothing is persisted here; callers
    that only need a safe destination (for example the migration step) can use
    this without retargeting the live config yet.  On any probe failure the
    probe file and any directory we created are removed again.
    """
    resolved = validate_backup_vault_path(
        path, watched_folders=watched_folders, current_vault=current_vault)

    existed = resolved.exists()
    if existed and not resolved.is_dir():
        raise ValueError(
            f"The backup vault path '{resolved}' exists but is not a folder."
        )
    try:
        os.makedirs(resolved, exist_ok=True)
    except OSError as exc:
        raise ValueError(
            f"Could not create the backup vault '{resolved}': {exc}"
        ) from exc

    probe = resolved / BACKUP_VAULT_WRITE_TEST
    try:
        with open(probe, "w", encoding="utf-8") as handle:
            handle.write("cyberguard write probe")
        os.remove(probe)
    except OSError as exc:
        try:
            if probe.exists():
                os.remove(probe)
        except OSError:
            pass
        if not existed:
            try:
                os.rmdir(resolved)
            except OSError:
                pass
        raise ValueError(
            f"The destination folder must be writable: '{resolved}' ({exc})"
        ) from exc
    return resolved


def set_backup_vault_dir(path, watched_folders=None) -> Path:
    """Validate, create/probe, and persist the snapshot vault path."""
    resolved = prepare_backup_vault_dir(
        path,
        watched_folders=watched_folders,
        current_vault=get_backup_vault_dir(),
    )
    config_path = _install_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(_read_install_config() or {})
    payload["backup_vault_dir"] = str(resolved)
    with open(config_path, "w", encoding="utf-8-sig") as handle:
        json.dump(payload, handle)
    return resolved


def get_backup_destination() -> Path:
    """Backup snapshot destination root (configured vault or default)."""
    return get_backup_vault_dir()


def get_runtime_path() -> Path:
    """Path of the per-user runtime hand-off file (port + focus token)."""
    return get_data_dir() / RUNTIME_FILENAME


# ----------------------------------------------------------------------
# Cross-account focus token (machine-shared)
# ----------------------------------------------------------------------

def get_program_data_dir() -> Path:
    """Machine-wide ``%PROGRAMDATA%`` directory (never a user profile)."""
    raw = (
        os.environ.get("PROGRAMDATA")
        or os.environ.get("ALLUSERSPROFILE")
        or (r"C:\ProgramData" if os.name == "nt" else "/var/lib")
    )
    return Path(raw)


def get_shared_focus_token_path() -> Path:
    """Canonical machine-wide token path: ``%PROGRAMDATA%\\CyberGuardSME``."""
    return get_program_data_dir() / APP_NAME / FOCUS_TOKEN_FILENAME


def get_local_focus_token_path() -> Path:
    """Per-user fallback used only when ``%PROGRAMDATA%`` is not writable."""
    return get_data_dir() / FOCUS_TOKEN_FILENAME


def get_focus_token_read_paths() -> list[Path]:
    """Every location a helper should probe for the live focus token.

    A frozen helper runs as the interactive user, which may differ from the
    elevated launcher's account.  It therefore checks the machine-wide file
    first, then the per-user fallback written when ProgramData was read-only.
    """
    paths = []
    if bool(getattr(sys, "frozen", False)):
        paths.append(get_shared_focus_token_path())
    paths.append(get_local_focus_token_path())
    return paths


def _dir_writable(path: Path) -> bool:
    """True when a probe file can be created in *path* right now."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".cg_focus_write_test"
        probe.write_text("x", encoding="utf-8")
        probe.unlink()
        return True
    except Exception:
        return False


def get_writable_focus_token_path() -> Path:
    """Token path chosen for writing by the elevated API.

    ``%PROGRAMDATA%`` is preferred whenever it is writable.  The per-user
    ``%LOCALAPPDATA%`` fallback is used only when it is not.
    """
    override = os.environ.get(FOCUS_TOKEN_DIR_ENV)
    if override:
        return Path(override) / FOCUS_TOKEN_FILENAME
    if bool(getattr(sys, "frozen", False)):
        shared = get_shared_focus_token_path()
        if _dir_writable(shared.parent):
            return shared
    return get_local_focus_token_path()


def read_focus_token() -> str:
    """Return the non-empty per-session focus token from any known path."""
    for path in get_focus_token_read_paths():
        try:
            token = path.read_text(encoding="utf-8").strip()
        except Exception:
            continue
        if token:
            return token
    return ""


def write_focus_token(token: str) -> Path:
    """Write *token* atomically to the best available shared location."""
    token = str(token or "").strip()
    path = get_writable_focus_token_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(token, encoding="utf-8")
        os.replace(tmp, path)
        return path
    except OSError:
        fallback = get_local_focus_token_path()
        fallback.parent.mkdir(parents=True, exist_ok=True)
        tmp = fallback.with_suffix(".tmp")
        tmp.write_text(token, encoding="utf-8")
        os.replace(tmp, fallback)
        return fallback


def clear_focus_token() -> None:
    """Remove the per-session token files on a clean shutdown."""
    for path in (get_shared_focus_token_path(), get_local_focus_token_path()):
        try:
            path.unlink()
        except OSError:
            pass


def get_database_path() -> Path:
    """Shared SQLite state-store path (frozen: per-user data subdir)."""
    if FROZEN:
        return get_data_dir() / "cyberguard.db"
    from config import DATABASE_PATH
    return Path(DATABASE_PATH)


def get_restore_root() -> Path:
    """Restore root that covers restore targets."""
    if FROZEN:
        return get_data_dir()
    from config import RESTORE_ROOT
    return Path(RESTORE_ROOT)
