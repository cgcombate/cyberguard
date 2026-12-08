"""CyberGuard SME - non-elevated ``cyberguardsme://`` protocol helper.

Windows hands ``cyberguardsme://open?...`` URI activations to this process,
which must never be the elevated ``CyberGuardSME.exe`` (a UAC manifest cannot be
launched from a non-elevated context without prompting).  This helper:

  1. reads the per-user runtime hand-off file (``runtime.json``) for the live
     loopback port and the machine-shared ``%PROGRAMDATA%\\CyberGuardSME\\
     focus_token`` file for the cross-account focus token,
  2. validates the requested tab against the allow-list,
  3. POSTs the focus request to ``POST /api/window/focus`` on the loopback API
     so the elevated launcher restores its own native window and switches tab,
  4. opens the local dashboard URL in a browser only when the API reports that
     no native desktop window exists,
  5. only launches ``CyberGuardSME.exe`` when no service instance is running.

It is dependency-free (stdlib only) so both a PyInstaller-built
``CyberGuardFocus.exe`` (``uac_admin=False``) and a source checkout's
``pythonw.exe`` can host it.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

ALLOWED_TABS = (
    "alerts", "overview", "backups", "network", "activity", "settings",
)
DEFAULT_TAB = "alerts"
FOCUS_PATH = "/api/window/focus"
FOCUS_TAB_PATH = "/api/focus-tab"


def _app_paths():
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    from app_paths import get_runtime_path  # noqa: WPS433
    return get_runtime_path


def read_runtime() -> dict:
    """Return the runtime hand-off dict (port/token), tolerating absence."""
    path = _app_paths()
    try:
        payload = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except Exception:
        return {"port": 5000, "token": ""}
    if not isinstance(payload, dict):
        return {"port": 5000, "token": ""}
    try:
        return {
            "port": int(payload.get("port") or 5000),
            "token": str(payload.get("token") or ""),
            "pid": payload.get("pid"),
        }
    except (TypeError, ValueError):
        return {"port": 5000, "token": ""}


def read_focus_token() -> str:
    """Read the per-session token from the machine-wide shared file.

    The helper can run as a Standard User while the elevated launcher (and its
    ``runtime.json``) belongs to a different administrator account.  The shared
    ``%PROGRAMDATA%\\CyberGuardSME\\focus_token`` file is therefore the only
    reliable credential source; the per-user fallback covers ProgramData being
    read-only.
    """
    try:
        from app_paths import read_focus_token as _read
    except Exception:
        return ""
    try:
        return str(_read() or "")
    except Exception:
        return ""


def focus_log_path() -> Path:
    """Per-user diagnostic log for protocol focus failures."""
    local_app_data = (
        os.environ.get("LOCALAPPDATA")
        or str(Path.home() / "AppData" / "Local")
    )
    return Path(local_app_data) / "CyberGuardSME" / "focus.log"


def log_focus(message: str) -> None:
    """Append one timestamped line to ``focus.log``; never raises."""
    try:
        path = focus_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{stamp} {message}\n")
    except Exception:
        pass


def resolve_tab(argv=None) -> str:
    """Map the deep-link argument (or default) onto an allowed tab."""
    items = [a for a in (list(argv) if argv is not None else sys.argv[1:]) if isinstance(a, str)]
    tab = ""
    for item in items:
        lowered = item.lower()
        if not lowered.startswith("cyberguard"):
            continue
        try:
            query = parse_qs(urlsplit(item).query)
            candidate = (query.get("tab") or [""])[0].strip().lower()
        except Exception:
            candidate = ""
        if candidate in ALLOWED_TABS:
            tab = candidate
            break
    return tab or DEFAULT_TAB


def _post_json(path: str, port: int, payload: dict,
               timeout: float = 2.0):
    """POST *payload* to a loopback API *path*; decoded dict or ``None``."""
    url = f"http://127.0.0.1:{int(port)}{path}"
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200))
            raw = response.read()
            if not (200 <= status < 300):
                log_focus(
                    f"POST http://127.0.0.1:{int(port)}{path} -> "
                    f"HTTP {status}: {raw[:300]!r}")
                return None
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read()[:300]
        except Exception:
            detail = b""
        log_focus(
            f"POST http://127.0.0.1:{int(port)}{path} -> "
            f"HTTP {exc.code} {exc.reason}: {detail!r}")
        return None
    except urllib.error.URLError as exc:
        log_focus(
            f"POST http://127.0.0.1:{int(port)}{path} -> "
            f"connection error: {exc.reason!r}")
        return None
    except Exception as exc:
        log_focus(
            f"POST http://127.0.0.1:{int(port)}{path} -> "
            f"error: {type(exc).__name__}: {exc}")
        return None
    if not raw:
        return {}
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except Exception:
        return {}
    return decoded if isinstance(decoded, dict) else {}


def request_focus(port: int, token: str, tab: str,
                  timeout: float = 2.0):
    """POST to ``/api/window/focus`` and return the decoded JSON payload.

    Returns ``None`` when the endpoint cannot be reached or rejects the
    request.  An empty/non-JSON 2xx response is treated as a successful native
    focus request (older API builds).
    """
    return _post_json(
        FOCUS_PATH, port, {"tab": tab, "token": token}, timeout=timeout)


def request_focus_tab(port: int, token: str, tab: str,
                      timeout: float = 2.0):
    """Compatibility POST to ``/api/focus-tab`` with ``restore_window``."""
    return _post_json(
        FOCUS_TAB_PATH, port,
        {"tab": tab, "token": token, "restore_window": True},
        timeout=timeout)


def post_focus(port: int, token: str, tab: str, timeout: float = 2.0) -> bool:
    """POST the focus request to the local API; True on a clean acceptance."""
    return request_focus(port, token, tab, timeout=timeout) is not None


def browser_fallback_url(port: int, tab: str = DEFAULT_TAB) -> str:
    """Dashboard URL used only when no native CyberGuard window exists."""
    safe_tab = tab if tab in ALLOWED_TABS else DEFAULT_TAB
    return f"http://127.0.0.1:{int(port)}/#{safe_tab}"


def open_browser_fallback(port: int, tab: str = DEFAULT_TAB) -> bool:
    """Open the loopback dashboard at *tab* without a console or UAC prompt."""
    try:
        import webbrowser

        return bool(webbrowser.open(browser_fallback_url(port, tab)))
    except Exception:
        return False


def allow_set_foreground_window() -> bool:
    """Grant this protocol activation the right to raise another window.

    ``ASFW_ANY`` (``-1``/``0xFFFFFFFF``) lets the elevated launcher's window
    come to the foreground even though the helper process is the one Windows
    marked as the foreground activation source.
    """
    try:
        import ctypes

        user32 = ctypes.windll.user32
        user32.AllowSetForegroundWindow(-1)
        return True
    except Exception:
        return False


def _api_alive(port: int, timeout: float = 1.0) -> bool:
    url = f"http://127.0.0.1:{int(port)}/api/status"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return 200 <= int(getattr(response, "status", 200)) < 500
    except Exception:
        return False


def launch_elevated_app() -> bool:
    """Launch the (elevated) CyberGuardSME.exe when no instance is running.

    In a PyInstaller 6+ onedir build ``__file__`` lives inside ``_internal``;
    the launcher executable is one level up, beside ``sys.executable``.
    """
    candidates = []
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve().parent / "CyberGuardSME.exe"
    else:
        exe = Path(__file__).resolve().parent / "CyberGuardSME.exe"
    if exe.is_file():
        candidates.append(exe)
    local_app_data = (
        os.environ.get("LOCALAPPDATA")
        or str(Path.home() / "AppData" / "Local")
    )
    candidates.append(Path(local_app_data) / "CyberGuardSME" / "CyberGuardSME.exe")
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            subprocess.Popen(
                [str(candidate)],
                shell=False,
                creationflags=0x08000000,  # CREATE_NO_WINDOW
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            continue
        return True
    return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="CyberGuardFocus",
        description="CyberGuard SME non-elevated protocol focus helper",
    )
    parser.add_argument("uri", nargs="?", default=None)
    parser.add_argument("--tab", default=None, help="Explicit dashboard tab override")
    args = parser.parse_args(list(argv) if argv is not None else None)

    tab = args.tab or resolve_tab(sys.argv[1:] if argv is None else list(argv))

    # A Standard User's HKCU protocol key overrides the machine-wide HKLM
    # registration.  If HKLM already points at the bundled helper, remove the
    # user's stale copy (including old ``_internal\`` / ``--focus`` handlers).
    if getattr(sys, "frozen", False):
        try:
            import windows_integration
            windows_integration.cleanup_stale_protocol_handlers()
        except Exception:
            pass

    runtime = read_runtime()
    port = int(runtime.get("port") or 5000)
    # A frozen helper runs under the interactive user, which may differ from
    # the elevated launcher's account: the machine-shared token is then
    # authoritative.  Source/dev runs keep using runtime.json.
    if getattr(sys, "frozen", False):
        token = read_focus_token() or str(runtime.get("token") or "")
    else:
        token = str(runtime.get("token") or "") or read_focus_token()
    if _api_alive(port):
        # The helper is the foreground activation source; grant the elevated
        # launcher permission to restore/foreground its own window.
        allow_set_foreground_window()
        result = request_focus(port, token, tab)
        if result is None:
            # Older API builds may expose only the focus-tab route; it asks the
            # launcher to restore the native window as well.
            result = request_focus_tab(port, token, tab)
        # A responding local API owns the focus decision.  Never open a
        # browser tab (or a second elevated process) when it answered at all.
        return 0
    # No live instance answered: only now is it safe to launch the app.  The
    # launcher is a separate elevated executable; this helper itself never
    # requests elevation, so a healthy running install produces zero UAC
    # prompts and no console window.
    log_focus(f"No API response on 127.0.0.1:{port}; launching CyberGuardSME.exe")
    try:
        launch_elevated_app()
    except Exception:
        pass
    time.sleep(2.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
