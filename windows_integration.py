"""
CyberGuard SME - Per-user Windows integration
=============================================

Small, dependency-free helpers shared by the launcher (``start_system.py``)
and the toast sidecar (``notifier.py``):

  * register the per-user ``AppUserModelId`` that gives every toast the
    "CyberGuard SME" header and shield icon instead of Python/PowerShell;
  * register the ``cyberguard://`` URI protocol so a toast button can focus
    the native pywebview window without opening a browser tab;
  * locate, restore, and foreground the running dashboard window.

Everything here is HKCU-only and therefore needs no administrator rights.
The module imports cleanly on non-Windows hosts: registry helpers accept an
injected ``winreg`` module and simply return ``False`` when unavailable.
"""

from __future__ import annotations

import logging
import sys
import urllib.request
import webbrowser
from pathlib import Path
from typing import Optional

logger = logging.getLogger("cyberguard.windows_integration")

_APP_USER32: "object | None" = None
_APP_KERNEL32: "object | None" = None

APP_NAME = "CyberGuard SME"
AUMID = "CyberGuard.SME.Desktop"
PROTOCOL_SCHEME = "cyberguard"
PROTOCOL_URI = f"{PROTOCOL_SCHEME}://focus"
WINDOW_TITLE = "CyberGuard SME"
# Windows expects the AUMID tile background as 8-digit ARGB (no '#').
ICON_BACKGROUND_COLOR = "FF112F26"
TOAST_LOGO_FILENAME = "cyberguard_toast.png"

ASSETS_DIR = (Path(__file__).resolve().parent / "assets").resolve()
AUMID_KEY = rf"Software\Classes\AppUserModelId\{AUMID}"
PROTOCOL_KEY = rf"Software\Classes\{PROTOCOL_SCHEME}"
PROTOCOL_COMMAND_KEY = PROTOCOL_KEY + r"\shell\open\command"

WINDOW_HWND_SETTING = "ui.window.hwnd"
WINDOW_PID_SETTING = "ui.window.pid"

# Window classes of known browser shells; never treated as the CyberGuard
# desktop window during EnumWindows-based discovery.
BROWSER_WINDOW_CLASSES = (
    "Chrome_WidgetWin_1",
    "MozillaWindowClass",
    "MSTitle",
    "MicrosoftEdge",
    "Brave_WidgetWin_1",
    "Firefox_Widgets_Win",
    "Opera Desktop Window Class",
)

# Win32 constants used by the focus helper.
SW_SHOW = 5
SW_RESTORE = 9
HWND_TOPMOST = -1
HWND_NOTOPMOST = -2
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_SHOWWINDOW = 0x0040


# ---------------------------------------------------------------------------
# Registry helpers
# ---------------------------------------------------------------------------

def _winreg():
    """Return the stdlib ``winreg`` module on Windows, else ``None``."""
    if sys.platform != "win32":
        return None
    try:
        import winreg
    except ImportError:  # pragma: no cover - Windows always has winreg
        return None
    return winreg


def toast_logo_path(assets_dir=None) -> Path:
    """Absolute path to the crisp PNG used for the AUMID header icon."""
    root = Path(assets_dir).resolve() if assets_dir is not None else ASSETS_DIR
    return root / TOAST_LOGO_FILENAME


def register_app_user_model_id(
    *,
    aumid: str = AUMID,
    display_name: str = APP_NAME,
    icon_uri=None,
    background_color: str = ICON_BACKGROUND_COLOR,
    winreg_module=None,
    assets_dir=None,
) -> bool:
    """Register ``HKCU\\Software\\Classes\\AppUserModelId\\<aumid>``.

    Returns ``True`` when the values were written, ``False`` on non-Windows
    or when the registry is unavailable.  Re-running is harmless.
    """
    winreg = winreg_module if winreg_module is not None else _winreg()
    if winreg is None:
        return False

    if icon_uri is None:
        icon_uri = str(toast_logo_path(assets_dir))

    key_path = rf"Software\Classes\AppUserModelId\{aumid}"
    key = winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
    )
    try:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, display_name)
        winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, str(icon_uri))
        winreg.SetValueEx(
            key, "IconBackgroundColor", 0, winreg.REG_SZ, background_color
        )
    finally:
        winreg.CloseKey(key)
    return True


def protocol_command(
    *,
    frozen: Optional[bool] = None,
    executable=None,
    script_path=None,
) -> str:
    """Build the silent command registered for ``cyberguard://``.

    Source checkouts use ``pythonw.exe`` (no console flash) beside the
    running interpreter when it exists; frozen builds point straight at the
    packaged executable.  ``"%1"`` is the URI Windows passes to the handler.
    """
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))

    exe = Path(executable) if executable is not None else Path(sys.executable)

    if frozen:
        return f'"{exe}" --focus "%1"'

    script = (
        Path(script_path)
        if script_path is not None
        else Path(__file__).resolve().parent / "start_system.py"
    )
    pythonw = exe.with_name("pythonw.exe")
    launcher = pythonw if pythonw.is_file() else exe
    return f'"{launcher}" "{script}" --focus "%1"'


def register_protocol_handler(
    *,
    scheme: str = PROTOCOL_SCHEME,
    command: Optional[str] = None,
    winreg_module=None,
    frozen: Optional[bool] = None,
    executable=None,
    script_path=None,
) -> bool:
    """Register ``HKCU\\Software\\Classes\\<scheme>`` as a URL protocol."""
    winreg = winreg_module if winreg_module is not None else _winreg()
    if winreg is None:
        return False

    if command is None:
        command = protocol_command(
            frozen=frozen, executable=executable, script_path=script_path
        )

    base = rf"Software\Classes\{scheme}"
    key = winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_SET_VALUE
    )
    try:
        winreg.SetValueEx(
            key, "", 0, winreg.REG_SZ, f"URL:{APP_NAME} Protocol"
        )
        winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")
    finally:
        winreg.CloseKey(key)

    command_path = base + r"\shell\open\command"
    command_key = winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, command_path, 0, winreg.KEY_SET_VALUE
    )
    try:
        winreg.SetValueEx(command_key, "", 0, winreg.REG_SZ, command)
    finally:
        winreg.CloseKey(command_key)
    return True


def register_all(*, winreg_module=None, assets_dir=None, **kwargs) -> dict:
    """Register the AUMID and the focus protocol. Never raises."""
    result = {"aumid": False, "protocol": False}
    try:
        result["aumid"] = register_app_user_model_id(
            winreg_module=winreg_module, assets_dir=assets_dir
        )
    except Exception:
        pass
    try:
        result["protocol"] = register_protocol_handler(
            winreg_module=winreg_module, **kwargs
        )
    except Exception:
        pass
    return result


# ---------------------------------------------------------------------------
# Focus / foreground helpers
# ---------------------------------------------------------------------------

def _is_browser_window_class(window_class: str) -> bool:
    """True when *window_class* belongs to a known browser shell."""
    name = (window_class or "").strip().lower()
    if not name:
        return False
    return any(name.startswith(prefix.lower()) for prefix in BROWSER_WINDOW_CLASSES)


def _get_kernel32():
    """Return the real ``kernel32`` DLL (lazily configured)."""
    global _APP_KERNEL32
    if _APP_KERNEL32 is None:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentThreadId.argtypes = [wintypes.DWORD]
        kernel32.GetCurrentThreadId.restype = wintypes.DWORD
        _APP_KERNEL32 = kernel32
    return _APP_KERNEL32


def _get_current_thread_id() -> Optional[int]:
    """Current thread id via kernel32 (which owns ``GetCurrentThreadId``)."""
    kernel32 = _get_kernel32()
    if kernel32 is None:
        return None
    try:
        return int(kernel32.GetCurrentThreadId())
    except Exception:
        return None


def _load_user32():
    """Configure and return the real ``user32`` DLL, or ``None``."""
    global _APP_USER32
    if _APP_USER32 is not None:
        return _APP_USER32
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.ShowWindow.restype = wintypes.BOOL
        user32.SetWindowPos.argtypes = [
            wintypes.HWND, wintypes.HWND,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_uint,
        ]
        user32.SetWindowPos.restype = wintypes.BOOL
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.DWORD)
        ]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.AttachThreadInput.argtypes = [
            wintypes.DWORD, wintypes.DWORD, wintypes.BOOL
        ]
        user32.AttachThreadInput.restype = wintypes.BOOL
        user32.BringWindowToTop.argtypes = [wintypes.HWND]
        user32.BringWindowToTop.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL
        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.IsWindow.restype = wintypes.BOOL
        user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, wintypes.INT]
        user32.GetClassNameW.restype = wintypes.BOOL
        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, wintypes.INT]
        user32.GetWindowTextW.restype = wintypes.INT
        _APP_USER32 = user32
        return user32
    except Exception as exc:  # pragma: no cover - host dependent
        logger.warning("Could not load real user32 handle: %s", exc)
        return None


def _is_window(hwnd: int, user32=None, pid: int = None) -> bool:
    """True when *hwnd* is a live, owned window (optionally for *pid*)."""
    user32 = user32 if user32 is not None else _load_user32()
    if user32 is None or not hwnd:
        return False
    try:
        if not user32.IsWindow(hwnd):
            return False
    except Exception:
        return False
    if pid is None:
        return True
    try:
        import ctypes as _ct

        box = _ct.c_ulong(0)
        ok = user32.GetWindowThreadProcessId(hwnd, box)
        # GetWindowThreadProcessId reports success via BOOL and writes the
        # owning PID through the out pointer; injected fakes may simply return
        # the PID, so fall back to the return value when the box is unused.
        owner_pid = int(box.value) if (ok and box.value) else (int(ok) if ok else None)
        if owner_pid and int(owner_pid) != int(pid):
            return False
    except Exception:
        return False
    return True


def find_window(title: str = WINDOW_TITLE, user32=None) -> int:
    """Return the HWND of the window titled *title*, or ``0``.

    Resolution order:
      1. ``FindWindowW`` with the exact title (the normal path).
      2. ``EnumWindows`` scan matching the title prefix, skipping known
         browser window classes so an open browser tab can never be mistaken
         for the CyberGuard desktop window.
    """
    user32 = user32 if user32 is not None else _load_user32()
    if user32 is None:
        logger.info("Real user32 handle unavailable; skipping window lookup.")
        return 0

    try:
        hwnd = user32.FindWindowW(None, title)
    except Exception:
        hwnd = 0
    if hwnd:
        return int(hwnd)

    enum_windows = getattr(user32, "EnumWindows", None)
    if enum_windows is None:
        return 0

    import ctypes

    found = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _callback(hwnd, _lparam):
        try:
            length = user32.GetWindowTextLengthW(hwnd)
            window_class = ""
            try:
                buf = ctypes.create_unicode_buffer(256)
                user32.GetClassNameW(hwnd, buf, 256)
                window_class = buf.value
            except Exception:
                window_class = ""
            if _is_browser_window_class(window_class):
                return True
            if length:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                if (buf.value or "").lower() == (title or "").lower():
                    found.append(int(hwnd))
                    return False
        except Exception:
            return True
        return True

    try:
        enum_windows(_callback, 0)
    except Exception:
        return 0
    return found[0] if found else 0


def bring_to_front(hwnd: int, user32=None) -> bool:
    """Restore *hwnd* and force it to the foreground.

    Uses the topmost-bounce + ``AttachThreadInput`` dance so the raise works
    even when Windows denies ``SetForegroundWindow`` to a background process
    (e.g. a toast button activation).
    """
    user32 = user32 if user32 is not None else _load_user32()
    if user32 is None or not hwnd:
        return False

    try:
        user32.ShowWindow(hwnd, SW_RESTORE)
        user32.ShowWindow(hwnd, SW_SHOW)
        user32.SetWindowPos(
            hwnd, HWND_TOPMOST, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        )
        user32.SetWindowPos(
            hwnd, HWND_NOTOPMOST, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        )

        foreground = user32.GetForegroundWindow()
        attached = False
        if foreground:
            fg_thread = user32.GetWindowThreadProcessId(foreground, None)
            my_thread = _get_current_thread_id()
            if fg_thread and my_thread and fg_thread != my_thread:
                attached = bool(
                    user32.AttachThreadInput(my_thread, fg_thread, True)
                )
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
        if attached:
            user32.AttachThreadInput(my_thread, fg_thread, False)
        return True
    except Exception as exc:
        logger.warning("Bring-to-front failed for hwnd=%s: %s", hwnd, exc)
        return False


def dashboard_url() -> str:
    """Local dashboard URL used only as a browser fallback."""
    try:
        import config

        port = int(config.API_PORT)
    except Exception:
        port = 5000
    return f"http://127.0.0.1:{port}/"


def api_reachable(url: Optional[str] = None, timeout: float = 1.5) -> bool:
    """True when the local dashboard API answers a request."""
    target = url or dashboard_url()
    try:
        with urllib.request.urlopen(target, timeout=timeout) as response:
            return 200 <= int(getattr(response, "status", 200)) < 500
    except Exception:
        return False


def focus_existing_window(
    title: str = WINDOW_TITLE,
    *,
    user32=None,
    opener=None,
    probe=None,
    url: Optional[str] = None,
    saved_hwnd: Optional[int] = None,
    saved_pid: Optional[int] = None,
) -> bool:
    """Focus the running dashboard window.

    Resolution order:
      1. The HWND persisted by the launcher (`saved_hwnd`, verified with
         ``IsWindow`` + PID ownership).
      2. ``FindWindowW`` with the exact title.
      3. ``EnumWindows`` prefix scan that skips browser windows.

    Returns ``True`` when a CyberGuard window was found and brought forward.
    The web-browser fallback is used only when no such window exists at all.
    """
    hwnd: Optional[int] = None
    if saved_hwnd:
        saved = int(saved_hwnd)
        if _is_window(saved, user32=user32, pid=saved_pid):
            hwnd = saved
    if not hwnd:
        hwnd = find_window(title, user32=user32)

    if hwnd:
        # Raise the live window to the foreground.  ``SetForegroundWindow``
        # may legitimately return 0 from a background protocol activation, so
        # the *found* window is authoritative: we return True here and never
        # fall back to the browser merely because the raise was imperfect.
        try:
            bring_to_front(int(hwnd), user32=user32)
        except Exception as exc:
            logger.warning("Bring-to-front failed for hwnd=%s: %s", hwnd, exc)
        return True

    logger.info(
        "No CyberGuard window found for title=%r; browser fallback allowed.",
        title,
    )
    target = url or dashboard_url()
    reachable = probe() if probe is not None else api_reachable(target)
    if reachable:
        try:
            (opener or webbrowser.open)(target)
        except Exception:
            return False
    return False


def save_window_handle(db_path, hwnd: int, pid: int) -> bool:
    """Persist the live desktop window handle (and PID) in the store."""
    import state_store

    store_path = str(db_path)
    state_store.set_setting(store_path, WINDOW_HWND_SETTING, str(int(hwnd)))
    state_store.set_setting(store_path, WINDOW_PID_SETTING, str(int(pid)))
    return True


def load_window_handle(db_path) -> Optional[int]:
    """Return the persisted desktop window handle, or ``None``."""
    import state_store

    try:
        raw = state_store.get_setting(str(db_path), WINDOW_HWND_SETTING)
    except Exception:
        return None
    if raw is None:
        return None
    try:
        hwnd = int(str(raw))
    except (TypeError, ValueError):
        return None
    return hwnd or None


def clear_window_handle(db_path) -> None:
    """Drop the persisted desktop window handle after shutdown."""
    import state_store

    try:
        state_store.set_setting(str(db_path), WINDOW_HWND_SETTING, "")
        state_store.set_setting(str(db_path), WINDOW_PID_SETTING, "")
    except Exception:
        pass


def handle_focus_request(argv=None) -> int:
    """Entry point for ``--focus``: never starts services, never raises.

    The web-browser fallback lives exclusively in :func:`focus_existing_window`
    and is attempted only when no CyberGuard desktop window exists; this
    handler must not open a second time for the same request.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    force_browser = "--browser" in argv or "--no-window" in argv
    target = dashboard_url()

    if force_browser:
        try:
            webbrowser.open(target)
            return 0
        except Exception:
            return 1

    if focus_existing_window():
        return 0
    # ``focus_existing_window`` already ran the browser fallback above when the
    # API was reachable; nothing left to do here.
    return 1
