"""CyberGuard SME - non-elevated ``cyberguardsme://`` protocol helper.

Windows hands ``cyberguardsme://open?...`` URI activations to this process,
which must never be the elevated ``CyberGuardSME.exe`` (a UAC manifest cannot be
launched from a non-elevated context without prompting).  This helper:

  1. reads the per-user runtime hand-off file (``runtime.json``) for the live
     loopback port + focus token,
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


def request_focus(port: int, token: str, tab: str,
                  timeout: float = 2.0):
    """POST to ``/api/window/focus`` and return the decoded JSON payload.

    Returns ``None`` when the endpoint cannot be reached or rejects the
    request.  An empty/non-JSON 2xx response is treated as a successful native
    focus request (older API builds); only an explicit ``native: false`` asks
    the caller to use the browser fallback.
    """
    url = f"http://127.0.0.1:{int(port)}{FOCUS_PATH}"
    body = json.dumps({"tab": tab, "token": token}).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if not (200 <= int(getattr(response, "status", 200)) < 300):
                return None
            raw = response.read()
    except Exception:
        return None
    if not raw:
        return {}
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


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


def _api_alive(port: int, timeout: float = 1.0) -> bool:
    url = f"http://127.0.0.1:{int(port)}/api/status"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return 200 <= int(getattr(response, "status", 200)) < 500
    except Exception:
        return False


def launch_elevated_app() -> bool:
    """Launch the (elevated) CyberGuardSME.exe when no instance is running."""
    here = Path(__file__).resolve().parent
    candidates = []
    exe = here / "CyberGuardSME.exe"
    if exe.is_file():
        candidates.append(exe)
    local_app_data = (
        __import__("os").environ.get("LOCALAPPDATA")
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

    runtime = read_runtime()
    port = int(runtime.get("port") or 5000)
    token = str(runtime.get("token") or "")
    if _api_alive(port):
        result = request_focus(port, token, tab)
        if result is not None:
            # ``native`` is deliberately absent on older API builds; in that
            # case assume the native restore happened rather than opening a
            # duplicate browser tab.  Only an explicit false triggers fallback.
            if result.get("native") is False:
                open_browser_fallback(port, tab)
            return 0
        # The API is alive but the focus route failed: a local browser tab is
        # still better than silently doing nothing, and needs no elevation.
        open_browser_fallback(port, tab)
        return 0
    # No live instance answered: only now is it safe to launch the app.  The
    # launcher is a separate elevated executable; this helper itself never
    # requests elevation, so a healthy running install produces zero UAC
    # prompts and no console window.
    try:
        launch_elevated_app()
    except Exception:
        pass
    time.sleep(2.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
