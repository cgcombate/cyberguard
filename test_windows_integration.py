"""Per-user Windows integration tests.

No real registry writes, no Win32 window calls, and no toast dispatch: every
side effect is injected so the tests are fast and safe on any machine.
"""

import start_system
import windows_integration as wi


class FakeWinreg:
    """Records CreateKeyEx/SetValueEx calls in memory."""

    HKEY_CURRENT_USER = object()
    KEY_SET_VALUE = 0x0002
    REG_SZ = 1

    def __init__(self):
        self.values = {}
        self.created = []
        self.closed = []

    def CreateKeyEx(self, root, path, reserved, access):
        self.created.append(path)
        return path

    def SetValueEx(self, key, name, reserved, type_, value):
        self.values.setdefault(key, {})[name] = value

    def CloseKey(self, key):
        self.closed.append(key)


def test_aumid_registration_writes_branding_values(tmp_path):
    fake = FakeWinreg()
    logo = tmp_path / "cyberguard_toast.png"
    logo.write_bytes(b"png")

    assert wi.register_app_user_model_id(
        winreg_module=fake, icon_uri=str(logo)
    ) is True

    assert wi.AUMID_KEY in fake.created
    values = fake.values[wi.AUMID_KEY]
    assert values["DisplayName"] == "CyberGuard SME"
    assert values["IconUri"] == str(logo)
    # Windows expects the AUMID tile background as 8-digit ARGB (no '#').
    assert values["IconBackgroundColor"] == "FF112F26"
    assert fake.closed


def test_protocol_registration_source_uses_pythonw(tmp_path):
    fake = FakeWinreg()
    python = tmp_path / "python.exe"
    python.write_bytes(b"")
    pythonw = tmp_path / "pythonw.exe"
    pythonw.write_bytes(b"")
    script = tmp_path / "start_system.py"
    script.write_text("", encoding="utf-8")

    assert wi.register_protocol_handler(
        winreg_module=fake,
        frozen=False,
        executable=python,
        script_path=script,
    ) is True

    root = fake.values[wi.PROTOCOL_KEY]
    assert root[""] == "URL:CyberGuard SME Protocol"
    assert root["URL Protocol"] == ""

    command = fake.values[wi.PROTOCOL_COMMAND_KEY][""]
    assert str(pythonw) in command
    assert str(script) in command
    assert command.endswith('--focus "%1"')


def test_protocol_command_frozen_points_at_packaged_exe(tmp_path):
    exe = tmp_path / "CyberGuard.exe"
    command = wi.protocol_command(frozen=True, executable=exe)
    assert command == f'"{exe}" --focus "%1"'


def test_protocol_command_falls_back_without_pythonw(tmp_path):
    python = tmp_path / "python.exe"
    script = tmp_path / "start_system.py"
    command = wi.protocol_command(
        frozen=False, executable=python, script_path=script
    )
    assert command.startswith(f'"{python}"')
    assert str(script) in command
    assert command.endswith('--focus "%1"')


class FakeUser32:
    """Minimal user32 stand-in that records foreground calls."""

    def __init__(self, hwnd=0):
        self.hwnd = hwnd
        self.calls = []

    def FindWindowW(self, window_class, title):
        self.calls.append(("FindWindowW", window_class, title))
        return self.hwnd

    def ShowWindow(self, hwnd, command):
        self.calls.append(("ShowWindow", hwnd, command))
        return 1

    def SetWindowPos(self, *args):
        self.calls.append(("SetWindowPos",) + args)
        return 1

    def GetForegroundWindow(self):
        return 0

    def GetWindowThreadProcessId(self, hwnd, out):
        return 1

    def GetCurrentThreadId(self):
        return 2

    def AttachThreadInput(self, first, second, attach):
        self.calls.append(("AttachThreadInput", first, second, attach))
        return 1

    def BringWindowToTop(self, hwnd):
        self.calls.append(("BringWindowToTop", hwnd))
        return 1

    def SetForegroundWindow(self, hwnd):
        self.calls.append(("SetForegroundWindow", hwnd))
        # Windows foreground lock can deny from a background protocol
        # activation; the raise is still considered successful once the
        # window was restored.
        return 0

    def IsWindow(self, hwnd):
        self.calls.append(("IsWindow", hwnd))
        return True


def test_focus_existing_window_restores_and_foregrounds():
    fake = FakeUser32(hwnd=4242)

    assert wi.focus_existing_window(user32=fake) is True
    assert ("FindWindowW", None, "CyberGuard SME") in fake.calls
    assert ("ShowWindow", 4242, wi.SW_RESTORE) in fake.calls
    assert ("SetForegroundWindow", 4242) in fake.calls


def test_focus_browser_fallback_requires_reachable_api():
    fake = FakeUser32(hwnd=0)
    opened = []

    assert wi.focus_existing_window(
        user32=fake, probe=lambda: False, opener=opened.append
    ) is False
    assert opened == []

    assert wi.focus_existing_window(
        user32=fake, probe=lambda: True, opener=opened.append
    ) is False
    assert opened and opened[0].startswith("http://127.0.0.1:")


def test_focus_returns_true_when_window_found_even_if_foreground_denied():
    """Regression: a denied SetForegroundWindow must not trigger browser."""

    fake = FakeUser32(hwnd=4242)
    opened = []

    # SetForegroundWindow now deliberately returns 0 (background activation).
    assert wi.focus_existing_window(
        user32=fake, opener=opened.append, probe=lambda: True
    ) is True
    assert opened == []  # no browser fallback when the app window exists


def test_focus_uses_saved_hwnd_first(tmp_path):
    fake = FakeUser32(hwnd=0)
    fake.IsWindow = lambda hwnd: True
    fake.GetWindowThreadProcessId = lambda hwnd, out: 77

    assert wi.focus_existing_window(
        saved_hwnd=4242, saved_pid=77, user32=fake
    ) is True


def test_focus_saved_hwnd_must_belong_to_saved_pid():
    fake = FakeUser32(hwnd=0)
    fake.IsWindow = lambda hwnd: True
    fake.GetWindowThreadProcessId = lambda hwnd, out: 999

    assert wi.focus_existing_window(
        saved_hwnd=4242, saved_pid=77, user32=fake
    ) is False


def test_browser_window_classes_are_filtered():
    assert wi._is_browser_window_class("Chrome_WidgetWin_1")
    assert wi._is_browser_window_class("MozillaWindowClass")
    assert wi._is_browser_window_class("MSTitle")
    assert not wi._is_browser_window_class("CyberGuardDesktop")


def test_on_window_shown_accepts_zero_or_one_args(monkeypatch):
    """Regression: pywebview may invoke 'shown' with no arguments."""
    import start_system

    class Win:
        hwnd = 5678

    calls = []

    def fake_save(db_path, hwnd, pid):
        calls.append((str(db_path), int(hwnd), int(pid)))
        return True

    monkeypatch.setattr(start_system.windows_integration, "save_window_handle", fake_save)

    # Zero arguments: falls back to the module-level _WINDOW.
    win0 = Win()
    win0.hwnd = 1111
    start_system._WINDOW = win0
    start_system._on_window_shown()
    assert len(calls) == 1
    assert calls[-1][1] == 1111

    # One positional argument: uses the passed window.
    win1 = Win()
    win1.hwnd = 2222
    start_system._on_window_shown(win1)
    assert len(calls) == 2
    assert calls[-1][1] == 2222

    # No window available: must not raise and must not persist.
    start_system._WINDOW = None
    before = len(calls)
    start_system._on_window_shown()
    assert len(calls) == before


def test_bring_to_front_focuses_webview_child_and_repaints():
    class FakeUser32:
        def __init__(self):
            self.calls = []
            self._children = [101, 102]
            self._classes = {101: "SomeClass", 102: "Chrome_WidgetWin_1"}

        def IsIconic(self, hwnd):
            self.calls.append(("IsIconic", hwnd))
            return False

        def ShowWindow(self, hwnd, cmd):
            self.calls.append(("ShowWindow", hwnd, cmd))
            return 1

        def SetWindowPos(self, *args):
            self.calls.append(("SetWindowPos",) + args)
            return 1

        def GetForegroundWindow(self):
            return 0

        def GetWindowThreadProcessId(self, hwnd, out):
            self.calls.append(("GetWindowThreadProcessId", hwnd))
            return 0

        def BringWindowToTop(self, hwnd):
            self.calls.append(("BringWindowToTop", hwnd))
            return 1

        def SetForegroundWindow(self, hwnd):
            self.calls.append(("SetForegroundWindow", hwnd))
            return 1

        def EnumChildWindows(self, parent, cb, lparam):
            self.calls.append(("EnumChildWindows", parent))
            for ch in self._children:
                cb(ch, lparam)
            return True

        def GetClassNameW(self, hwnd, buf, n):
            import ctypes
            val = self._classes.get(hwnd, "")
            buf.value = val
            self.calls.append(("GetClassNameW", hwnd, val))
            return True

        def IsWindowVisible(self, hwnd):
            self.calls.append(("IsWindowVisible", hwnd))
            return True

        def SetFocus(self, hwnd):
            self.calls.append(("SetFocus", hwnd))
            return hwnd

        def RedrawWindow(self, hwnd, r1, r2, flags):
            self.calls.append(("RedrawWindow", hwnd, flags))
            return True

        def UpdateWindow(self, hwnd):
            self.calls.append(("UpdateWindow", hwnd))
            return True

    fake = FakeUser32()
    assert wi.bring_to_front(4242, user32=fake) is True

    # SetFocus called on the WebView2 child (Chrome_WidgetWin_1 -> 102)
    set_focus_calls = [c for c in fake.calls if c[0] == "SetFocus"]
    assert set_focus_calls and set_focus_calls[-1][1] == 102

    # RedrawWindow called with the required flags on the outer hwnd
    rdw = wi.RDW_INVALIDATE | wi.RDW_ERASE | wi.RDW_FRAME | wi.RDW_ALLCHILDREN | wi.RDW_UPDATENOW
    rdw_calls = [c for c in fake.calls if c[0] == "RedrawWindow"]
    assert any(c[1] == 4242 and c[2] == rdw for c in rdw_calls)
    assert any(c[1] == 102 and c[2] == rdw for c in rdw_calls)

    # UpdateWindow called on both outer and child
    upd = [c for c in fake.calls if c[0] == "UpdateWindow"]
    assert any(c[1] == 4242 for c in upd)
    assert any(c[1] == 102 for c in upd)


def test_real_user32_prototypes_load_on_windows():
    import sys
    if sys.platform != "win32":
        import pytest
        pytest.skip("Windows only")
    user32 = wi._load_user32()
    assert user32 is not None
    # Calling the configured prototypes must not raise ctypes.ArgumentError.
    import ctypes
    from ctypes import wintypes
    for name in ("SetFocus", "RedrawWindow", "UpdateWindow", "EnumChildWindows"):
        assert getattr(user32, name) is not None
    # Smoke: RedrawWindow on a null hwnd should not crash (returns False/0).
    try:
        user32.RedrawWindow(0, None, None, wi.RDW_INVALIDATE | wi.RDW_UPDATENOW)
    except ctypes.ArgumentError as exc:
        raise AssertionError(f"ArgumentError: {exc}")


def test_focus_fast_path_exits_without_starting_services(monkeypatch):
    calls = []
    monkeypatch.setattr(
        start_system.windows_integration,
        "handle_focus_request",
        lambda argv: calls.append(argv) or 0,
    )
    monkeypatch.setattr(
        start_system, "start_component",
        lambda comp: (_ for _ in ()).throw(
            AssertionError("--focus must not start components")
        ),
    )
    monkeypatch.setattr(
        start_system, "wait_for_api",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("--focus must not wait for the API")
        ),
    )
    monkeypatch.setattr(
        start_system, "stop_all",
        lambda: (_ for _ in ()).throw(
            AssertionError("--focus must not stop services")
        ),
    )

    assert start_system.main(["--focus", "cyberguard://focus"]) == 0
    assert calls == [["--focus", "cyberguard://focus"]]
    calls = []
    monkeypatch.setattr(
        start_system.windows_integration,
        "handle_focus_request",
        lambda argv: calls.append(argv) or 0,
    )
    monkeypatch.setattr(
        start_system, "start_component",
        lambda comp: (_ for _ in ()).throw(
            AssertionError("--focus must not start components")
        ),
    )
    monkeypatch.setattr(
        start_system, "wait_for_api",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("--focus must not wait for the API")
        ),
    )
    monkeypatch.setattr(
        start_system, "stop_all",
        lambda: (_ for _ in ()).throw(
            AssertionError("--focus must not stop services")
        ),
    )

    assert start_system.main(["--focus", "cyberguard://focus"]) == 0
    assert calls == [["--focus", "cyberguard://focus"]]
    calls = []
    monkeypatch.setattr(
        start_system.windows_integration,
        "handle_focus_request",
        lambda argv: calls.append(argv) or 0,
    )
    monkeypatch.setattr(
        start_system, "start_component",
        lambda comp: (_ for _ in ()).throw(
            AssertionError("--focus must not start components")
        ),
    )
    monkeypatch.setattr(
        start_system, "wait_for_api",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("--focus must not wait for the API")
        ),
    )
    monkeypatch.setattr(
        start_system, "stop_all",
        lambda: (_ for _ in ()).throw(
            AssertionError("--focus must not stop services")
        ),
    )

    assert start_system.main(["--focus", "cyberguard://focus"]) == 0
    assert calls == [["--focus", "cyberguard://focus"]]
