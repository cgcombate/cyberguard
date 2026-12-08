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

Protocol handlers are registered machine-wide under ``HKLM`` when the process
is elevated, with stale overriding ``HKCU`` keys cleaned up; otherwise they
fall back to per-user ``HKCU``.  The module imports cleanly on non-Windows
hosts: registry helpers accept an injected ``winreg`` module and simply return
``False`` when unavailable.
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
PROTOCOL_SCHEME = "cyberguardsme"
# Older builds shipped the shorter ``cyberguard://`` scheme.  Keep it mapped to
# the same non-elevated helper on every launch so an upgraded install can never
# retain a stale ``CyberGuardSME.exe --focus`` handler.
LEGACY_PROTOCOL_SCHEME = "cyberguard"
PROTOCOL_SCHEMES = (PROTOCOL_SCHEME, LEGACY_PROTOCOL_SCHEME)
PROTOCOL_URI = f"{PROTOCOL_SCHEME}://open"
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

# Win32 redraw constants.
RDW_INVALIDATE = 0x0001
RDW_ERASE = 0x0004
RDW_FRAME = 0x0400
RDW_ALLCHILDREN = 0x0080
RDW_UPDATENOW = 0x0100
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

# Cross-process focus handoff.
WM_SYSCOMMAND = 0x0112
SC_RESTORE = 0xF120
SMTO_ABORTIFHUNG = 0x0002
WM_SIZE = 0x0005
SIZE_RESTORED = 0
WM_ACTIVATE = 0x0006
WA_ACTIVE = 1
WM_SETFOCUS = 0x0007
GWLP_WNDPROC = -4
WM_CYBERGUARD_FOCUS = 0  # set below after user32 loads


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


def install_dir() -> Path:
    """Directory containing the real executables (never pyinstaller ``_internal``).

    PyInstaller 6+ onedir builds place bundled modules under ``_internal`` while
    ``CyberGuardSME.exe`` / ``CyberGuardFocus.exe`` sit one level up.  Anything
    registered for the shell must point at the real, executable directory.
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def focus_helper_path(helper_executable=None, executable=None,
                      frozen: Optional[bool] = None) -> Optional[Path]:
    """Resolve ``CyberGuardFocus.exe``, normalizing any ``_internal`` path.

    Returns ``None`` for a source checkout (which uses ``--focus`` via
    ``pythonw.exe`` instead of a packaged helper).
    """
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))
    if not frozen:
        return None

    if executable is not None:
        base = Path(executable).resolve().parent
    else:
        base = install_dir()
    # If an older caller handed us ``...\\_internal\\CyberGuardFocus.exe`` move
    # it back beside the launcher; never emit a path that cannot be executed.
    if base.name.lower() == "_internal":
        base = base.parent

    if helper_executable is not None:
        helper = Path(helper_executable)
        if helper.parent.name.lower() == "_internal":
            helper = base / helper.name
    else:
        helper = base / "CyberGuardFocus.exe"
    return helper


def is_admin() -> bool:
    """True when the current Windows process token is elevated."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _delete_key_tree(winreg, root, path: str) -> None:
    """Best-effort recursive delete of one registry key (children first)."""
    for sub in (
        r"\shell\open\command", r"\shell\open", r"\shell", "",
    ):
        try:
            winreg.DeleteKey(root, path + sub)
        except Exception:
            pass


def _user_protocol_keys_to_clean(winreg) -> list[str]:
    """HKCU scheme keys that shadow a valid machine-wide focus helper."""
    stale = []
    for scheme in PROTOCOL_SCHEMES:
        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                rf"Software\Classes\{scheme}\shell\open\command",
                0, winreg.KEY_READ,
            )
            try:
                command, _kind = winreg.QueryValueEx(key, "")
            finally:
                winreg.CloseKey(key)
        except Exception:
            continue
        command = str(command or "")
        broken_internal = "\\_internal\\" in command.lower()
        if "CyberGuardFocus.exe" in command and not broken_internal:
            stale.append(rf"Software\Classes\{scheme}")
    return stale


def cleanup_stale_protocol_handlers(winreg_module=None) -> list[str]:
    """Remove per-user protocol keys that override the machine-wide handler.

    A Standard User's ``HKCU\\Software\\Classes\\<scheme>`` wins over ``HKLM``.
    Installers from older builds could leave a broken ``_internal\\`` or
    ``CyberGuardSME.exe --focus`` command there, so once HKLM holds a valid
    focus helper we delete the user copy.  Safe on non-Windows / missing keys.
    """
    winreg = winreg_module if winreg_module is not None else _winreg()
    if winreg is None:
        return []
    removed = []
    for path in _user_protocol_keys_to_clean(winreg):
        _delete_key_tree(winreg, winreg.HKEY_CURRENT_USER, path)
        removed.append(path)
    return removed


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
    helper_executable=None,
) -> str:
    """Build the silent command registered for the ``cyberguardsme://`` URI.

    The registered handler must never point directly at the elevated
    ``CyberGuardSME.exe``: OS protocol activations inherit the caller's
    (typically non-elevated) token, so the helper is a separate, non-elevated
    process that speaks to the already-running service.  Source checkouts use
    ``pythonw.exe`` (no console flash) beside the running interpreter; frozen
    builds point at the bundled non-elevated helper executable.

    ``"%1"`` is the URI Windows passes to the handler.
    """
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))

    if frozen:
        helper = focus_helper_path(
            helper_executable=helper_executable,
            executable=executable,
            frozen=True,
        )
        return f'"{helper}" "%1"'

    script = (
        Path(script_path)
        if script_path is not None
        else Path(__file__).resolve().parent / "start_system.py"
    )
    exe = Path(executable) if executable is not None else Path(sys.executable)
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
    helper_executable=None,
    elevated: bool = False,
    root=None,
    clean_user_keys: bool = True,
) -> bool:
    """Register ``Software\\Classes\\<scheme>`` as a URL protocol.

    Elevated installs write ``HKLM`` so every local account gets the handler;
    non-elevated runs write ``HKCU``.  After an HKLM write, a stale per-user
    key (which would override HKLM) is removed.
    """
    winreg = winreg_module if winreg_module is not None else _winreg()
    if winreg is None:
        return False

    if command is None:
        command = protocol_command(
            frozen=frozen, executable=executable, script_path=script_path,
            helper_executable=helper_executable,
        )

    if root is None:
        root = (
            winreg.HKEY_LOCAL_MACHINE if elevated
            else winreg.HKEY_CURRENT_USER
        )

    base = rf"Software\Classes\{scheme}"
    key = winreg.CreateKeyEx(root, base, 0, winreg.KEY_SET_VALUE)
    try:
        winreg.SetValueEx(
            key, "", 0, winreg.REG_SZ, f"URL:{APP_NAME} Protocol"
        )
        winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")
    finally:
        winreg.CloseKey(key)

    command_path = base + r"\shell\open\command"
    command_key = winreg.CreateKeyEx(
        root, command_path, 0, winreg.KEY_SET_VALUE
    )
    try:
        winreg.SetValueEx(command_key, "", 0, winreg.REG_SZ, command)
    finally:
        winreg.CloseKey(command_key)

    if elevated and clean_user_keys:
        cleanup_stale_protocol_handlers(winreg_module=winreg)
    return True


def register_all(
    *, winreg_module=None, assets_dir=None, helper_executable=None,
    elevated: bool = False, **kwargs
) -> dict:
    """Register the AUMID and every focus protocol alias. Never raises.

    ``helper_executable`` is forwarded to :func:`protocol_command`, which
    normalizes any PyInstaller ``_internal`` path to the real install
    directory.  ``elevated`` selects machine-wide ``HKLM`` registration and
    triggers cleanup of overriding per-user keys.
    """
    result = {
        "aumid": False, "protocol": False, "elevated": bool(elevated),
        "root": "HKLM" if elevated else "HKCU",
    }
    try:
        result["aumid"] = register_app_user_model_id(
            winreg_module=winreg_module, assets_dir=assets_dir
        )
    except Exception:
        pass

    requested = kwargs.pop("scheme", PROTOCOL_SCHEME)
    schemes = list(dict.fromkeys((requested, LEGACY_PROTOCOL_SCHEME)))
    for scheme in schemes:
        try:
            registered = register_protocol_handler(
                scheme=scheme,
                winreg_module=winreg_module,
                helper_executable=helper_executable,
                elevated=elevated,
                **kwargs,
            )
            result["protocol"] = bool(registered) or result["protocol"]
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
        # Extra prototypes for WebView2 child focus / repaint (guarded).
        try:
            user32.SetFocus.argtypes = [wintypes.HWND]
            user32.SetFocus.restype = wintypes.HWND
        except Exception:
            pass
        try:
            user32.RedrawWindow.argtypes = [
                wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint
            ]
            user32.RedrawWindow.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            user32.UpdateWindow.argtypes = [wintypes.HWND]
            user32.UpdateWindow.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            user32.EnumChildWindows.argtypes = [
                wintypes.HWND,
                ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM),
                wintypes.LPARAM,
            ]
            user32.EnumChildWindows.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            user32.IsIconic.argtypes = [wintypes.HWND]
            user32.IsIconic.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            user32.IsWindowVisible.argtypes = [wintypes.HWND]
            user32.IsWindowVisible.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
            user32.RegisterWindowMessageW.restype = wintypes.UINT
        except Exception:
            pass
        try:
            user32.AllowSetForegroundWindow.argtypes = [wintypes.DWORD]
            user32.AllowSetForegroundWindow.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            user32.SendMessageTimeoutW.argtypes = [
                wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                wintypes.UINT, wintypes.UINT, ctypes.POINTER(wintypes.DWORD),
            ]
            user32.SendMessageTimeoutW.restype = wintypes.LRESULT
        except Exception:
            pass
        try:
            user32.PostMessageW.argtypes = [
                wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
            ]
            user32.PostMessageW.restype = wintypes.BOOL
        except Exception:
            pass
        try:
            setter = getattr(user32, "SetWindowLongPtrW", None)
            if setter is None:
                setter = getattr(user32, "SetWindowLongW", None)
            if setter is not None:
                setter.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
                setter.restype = ctypes.c_void_p
        except Exception:
            pass
        try:
            user32.CallWindowProcW.argtypes = [
                ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                wintypes.WPARAM, wintypes.LPARAM
            ]
            user32.CallWindowProcW.restype = wintypes.LRESULT
        except Exception:
            pass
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
    (e.g. a toast button activation).  Also focuses the nested WebView2
    child control and forces an immediate repaint so the window does not
    stay blank (WinForms ``#112F26`` background) after restore.
    """
    user32 = user32 if user32 is not None else _load_user32()
    if user32 is None or not hwnd:
        return False

    # Resolve the owning PID for foreground-activation rights.
    target_pid = None
    try:
        import ctypes as _ct
        box = _ct.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, box)
        if box.value:
            target_pid = int(box.value)
    except Exception:
        target_pid = None

    # Cross-process restore: ask WinForms to transition WindowState cleanly.
    try:
        is_iconic = getattr(user32, "IsIconic", None)
        if is_iconic is not None and is_iconic(hwnd):
            send_timeout = getattr(user32, "SendMessageTimeoutW", None)
            if send_timeout is not None:
                try:
                    send_timeout(
                        hwnd, WM_SYSCOMMAND, SC_RESTORE, 0,
                        SMTO_ABORTIFHUNG, 500, None,
                    )
                except Exception:
                    try:
                        user32.ShowWindow(hwnd, SW_RESTORE)
                    except Exception:
                        pass
            else:
                user32.ShowWindow(hwnd, SW_RESTORE)
    except Exception:
        pass

    # Direct restore fallback (harmless no-op if not iconic) keeps legacy callers working.
    try:
        user32.ShowWindow(hwnd, SW_RESTORE)
    except Exception:
        pass

    # Grant foreground activation rights to the owning process.
    try:
        allow = getattr(user32, "AllowSetForegroundWindow", None)
        if allow is not None and target_pid is not None:
            allow(target_pid)
        elif allow is not None:
            allow(0xFFFFFFFF)  # ASFW_ANY
    except Exception:
        pass

    # Trigger in-process UI-thread wake-up via custom message.
    try:
        post = getattr(user32, "PostMessageW", None)
        if post is not None and WM_CYBERGUARD_FOCUS:
            post(hwnd, WM_CYBERGUARD_FOCUS, 0, 0)
    except Exception:
        pass

    try:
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
        my_thread = None
        fg_thread = None
        if foreground:
            try:
                fg_thread = user32.GetWindowThreadProcessId(foreground, None)
            except Exception:
                fg_thread = None
            my_thread = _get_current_thread_id()
            if fg_thread and my_thread and fg_thread != my_thread:
                try:
                    attached = bool(
                        user32.AttachThreadInput(my_thread, fg_thread, True)
                    )
                except Exception:
                    attached = False
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)

        child_hwnd = _find_webview_child(hwnd, user32)
        focus_target = child_hwnd or hwnd
        try:
            set_focus = getattr(user32, "SetFocus", None)
            if set_focus is not None:
                set_focus(focus_target)
        except Exception:
            pass

        _redraw_window(user32, hwnd)
        if child_hwnd and child_hwnd != hwnd:
            _redraw_window(user32, child_hwnd)

        if attached and my_thread and fg_thread:
            try:
                user32.AttachThreadInput(my_thread, fg_thread, False)
            except Exception:
                pass
        return True
    except Exception as exc:
        logger.warning("Bring-to-front failed for hwnd=%s: %s", hwnd, exc)
        return False


def _find_webview_child(hwnd: int, user32) -> int:
    """Return the nested WebView2 child HWND, or 0 if none found."""
    enum_child = getattr(user32, "EnumChildWindows", None)
    if enum_child is None:
        return 0
    import ctypes

    children = []

    try:
        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def _cb(child, _lparam):
            try:
                children.append(int(child))
            except Exception:
                pass
            return True

        enum_child(hwnd, _cb, 0)
    except Exception:
        return 0

    preferred = 0
    first_visible = 0
    for ch in children:
        cls = ""
        try:
            buf = ctypes.create_unicode_buffer(256)
            get_cls = getattr(user32, "GetClassNameW", None)
            if get_cls is not None:
                get_cls(ch, buf, 256)
                cls = buf.value or ""
        except Exception:
            cls = ""
        if cls in ("Chrome_WidgetWin_1", "Chrome_WidgetWin_0"):
            preferred = ch
            break
        if not first_visible:
            try:
                is_vis = getattr(user32, "IsWindowVisible", None)
                if is_vis is None or is_vis(ch):
                    first_visible = ch
            except Exception:
                if not first_visible:
                    first_visible = ch
    if preferred:
        return preferred
    return first_visible


def _redraw_window(user32, hwnd: int) -> None:
    try:
        rdw = getattr(user32, "RedrawWindow", None)
        if rdw is not None:
            rdw(
                hwnd, None, None,
                RDW_INVALIDATE | RDW_ERASE | RDW_FRAME
                | RDW_ALLCHILDREN | RDW_UPDATENOW,
            )
    except Exception:
        pass
    try:
        upd = getattr(user32, "UpdateWindow", None)
        if upd is not None:
            upd(hwnd)
    except Exception:
        pass




def wake_webview_window(window, hwnd=None) -> bool:
    """In-process WinForms/WebView2 wake-up (runs on the STA UI thread).

    Restores the Form, activates/focuses it, wakes the child WebView2
    control (IsVisible=True, NotifyParentWindowPositionChanged, MoveFocus),
    and nudges Chromium's compositor.  Safe to call from any thread; all
    attribute access is guarded.
    """
    try:
        if hwnd is None:
            try:
                hwnd = int(getattr(window, "hwnd", 0) or 0)
            except Exception:
                hwnd = 0
        if hwnd:
            try:
                u = _load_user32()
                if u is not None:
                    try:
                        u.SetForegroundWindow(hwnd)
                    except Exception:
                        pass
                    try:
                        u.BringWindowToTop(hwnd)
                    except Exception:
                        pass
            except Exception:
                pass

        form = getattr(window, "native", None)
        if form is None:
            form = getattr(window, "_window", None)

        # Restore Form.WindowState if minimized (Minimized == 1).
        try:
            ws = getattr(form, "WindowState", None)
            if ws is not None and int(ws) == 1:
                setattr(form, "WindowState", 0)  # Normal
        except Exception:
            pass

        for meth in ("Activate", "Focus", "PerformLayout"):
            try:
                fn = getattr(form, meth, None)
                if callable(fn):
                    fn()
            except Exception:
                pass

        # Find the WebView2 control inside form.Controls.
        ctrl = None
        try:
            controls = getattr(form, "Controls", None)
            if controls is not None:
                for c in list(controls):
                    name = type(c).__name__
                    if "WebView" in name or getattr(c, "CoreWebView2", None) is not None:
                        ctrl = c
                        break
                if ctrl is None and controls is not None:
                    try:
                        ctrl = controls[0]
                    except Exception:
                        ctrl = None
        except Exception:
            ctrl = None

        if ctrl is not None:
            for meth in ("Show", "Focus", "Select", "Invalidate", "Update"):
                try:
                    fn = getattr(ctrl, meth, None)
                    if callable(fn):
                        if meth == "Invalidate":
                            fn(True)
                        else:
                            fn()
                except Exception:
                    pass
            try:
                core = getattr(ctrl, "CoreWebView2", None)
                controller = None
                if core is not None:
                    controller = getattr(core, "Controller", None)
                if controller is None:
                    controller = getattr(ctrl, "CoreWebView2Controller", None)
                if controller is not None:
                    try:
                        setattr(controller, "IsVisible", True)
                    except Exception:
                        pass
                    try:
                        nm = getattr(controller, "NotifyParentWindowPositionChanged", None)
                        if callable(nm):
                            nm()
                    except Exception:
                        pass
                    try:
                        mf = getattr(controller, "MoveFocus", None)
                        if callable(mf):
                            mf(0)  # Programmatic
                    except Exception:
                        pass
            except Exception:
                pass

        # Nudge Chromium's compositor.
        try:
            evaluate = getattr(window, "evaluate_js", None)
            if callable(evaluate):
                evaluate(
                    "requestAnimationFrame(() => { "
                    "document.documentElement.style.opacity = '0.9999'; "
                    "requestAnimationFrame(() => { document.documentElement.style.opacity = ''; }); "
                    "});"
                )
        except Exception:
            pass
        return True
    except Exception:
        return False


def dashboard_url() -> str:
    """Local dashboard URL used only as a browser fallback."""
    try:
        import config

        port = int(config.API_PORT)
    except Exception:
        port = 5000
    return f"http://127.0.0.1:{port}/"


try:
    if sys.platform == "win32":
        _u = _load_user32()
        if _u is not None and getattr(_u, "RegisterWindowMessageW", None) is not None:
            WM_CYBERGUARD_FOCUS = int(_u.RegisterWindowMessageW("CyberGuard.FocusWindow"))
except Exception:
    WM_CYBERGUARD_FOCUS = 0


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


def parse_focus_tab(argv=None):
    """Return a requested dashboard tab from a ``cyberguardsme://open?tab=...`` deep link."""
    allowed_tabs = (
        "alerts", "overview", "backups", "network", "activity", "settings",
    )
    argv = list(sys.argv[1:] if argv is None else argv)
    for item in argv:
        if not isinstance(item, str) or not item.lower().startswith("cyberguard"):
            continue
        try:
            from urllib.parse import urlsplit, parse_qs
            parts = urlsplit(item)
            query = parse_qs(parts.query)
            tab = (query.get("tab") or [""])[0].strip().lower()
            if not tab:
                tab = "alerts"
            if tab not in allowed_tabs:
                return None
        except Exception:
            return None
        return tab
    return None


def handle_focus_request(argv=None) -> int:
    """Entry point for ``--focus``: never starts services, never raises.

    The web-browser fallback lives exclusively in :func:`focus_existing_window`
    and is attempted only when no CyberGuard desktop window exists; this
    handler must not open a second time for the same request.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    tab = parse_focus_tab(argv)
    saved_hwnd = None
    try:
        import state_store
        from config import DATABASE_PATH
        if tab:
            state_store.set_setting(DATABASE_PATH, "pending_focus_tab", tab)
        state_store.set_setting(DATABASE_PATH, "pending_window_show", "1")
        saved_hwnd = load_window_handle(DATABASE_PATH)
    except Exception:
        pass
    force_browser = "--browser" in argv or "--no-window" in argv
    target = dashboard_url()

    if force_browser:
        try:
            webbrowser.open(target)
            return 0
        except Exception:
            return 1

    if focus_existing_window(saved_hwnd=saved_hwnd):
        return 0
    # ``focus_existing_window`` already ran the browser fallback above when the
    # API was reachable; nothing left to do here.
    return 1
