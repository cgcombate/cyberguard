"""Unit tests for CyberGuard SME system tray & close-to-tray persistence."""

from types import SimpleNamespace
from pathlib import Path
from PIL import Image

import start_system
import windows_integration


class _FakeMenuItem:
    def __init__(self, text, action=None, default=False, enabled=True):
        self.text = text
        self.action = action
        self.default = default
        self.enabled = enabled


class _FakeMenu:
    SEPARATOR = "---"

    def __init__(self, *items):
        self.items = list(items)


class _FakeIcon:
    HAS_NOTIFICATION = True

    def __init__(self, name, icon, title, menu):
        self.name = name
        self.icon = icon
        self.title = title
        self.menu = menu
        self.started = False
        self.stopped = False
        self.notifications = []

    def run_detached(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def notify(self, message, title=None):
        self.notifications.append((message, title))


class _FakePystray:
    Menu = _FakeMenu
    MenuItem = _FakeMenuItem
    Icon = _FakeIcon


class _FailingIcon(_FakeIcon):
    def run_detached(self):
        raise RuntimeError("No display / tray unavailable")


class _FailingPystray:
    Menu = _FakeMenu
    MenuItem = _FakeMenuItem
    Icon = _FailingIcon


class _FakeEvent(list):
    def __iadd__(self, fn):
        self.append(fn)
        return self


class _FakeWindow:
    def __init__(self):
        self.hidden = False
        self.shown = False
        self.destroyed = False
        self.events = SimpleNamespace(
            closing=_FakeEvent(),
            closed=_FakeEvent(),
        )

    def hide(self):
        self.hidden = True
        self.shown = False

    def show(self):
        self.shown = True
        self.hidden = False

    def destroy(self):
        self.destroyed = True


def test_close_to_tray_hides_window_and_notifies_once(capsys):
    win = _FakeWindow()
    opened = []
    exited = []
    tray = start_system.TrayController(
        on_open=lambda: opened.append(True),
        on_exit=lambda: exited.append(True),
        pystray_module=_FakePystray,
    )
    assert tray.start() is True
    assert tray.allow_quit is False

    # First close: hides window, cancels close (returns False), notifies once.
    assert tray.handle_window_closing(win) is False
    assert win.hidden is True
    assert exited == []
    assert len(tray._icon.notifications) == 1
    assert start_system.TRAY_MINIMIZE_NOTICE in tray._icon.notifications[0][0]

    # Second close: still hides, does not spam notification again.
    win.hidden = False
    assert tray.handle_window_closing(win) is False
    assert win.hidden is True
    assert len(tray._icon.notifications) == 1

    out = capsys.readouterr().out
    assert out.count(start_system.TRAY_MINIMIZE_NOTICE) == 1


def test_explicit_quit_allows_closing_and_stops_tray():
    win = _FakeWindow()
    exited = []
    tray = start_system.TrayController(
        on_open=lambda: None,
        on_exit=lambda: exited.append(True),
        pystray_module=_FakePystray,
    )
    assert tray.start() is True
    icon_ref = tray._icon

    # Trigger Exit CyberGuard SME from tray menu
    exit_item = [
        item for item in icon_ref.menu.items
        if isinstance(item, _FakeMenuItem) and item.text == "Exit CyberGuard SME"
    ][0]
    exit_item.action(icon_ref, exit_item)

    assert tray.allow_quit is True
    assert tray.active is False
    assert icon_ref.stopped is True
    assert exited == [True]
    # Now closing handler allows the window to close.
    assert tray.handle_window_closing(win) is True


def test_tray_menu_default_open_and_disabled_status():
    opened = []
    tray = start_system.TrayController(
        on_open=lambda: opened.append(True),
        on_exit=lambda: None,
        pystray_module=_FakePystray,
    )
    assert tray.start() is True
    items = [i for i in tray._icon.menu.items if isinstance(i, _FakeMenuItem)]
    open_item = items[0]
    status_item = items[1]

    assert open_item.text == "Open CyberGuard SME"
    assert open_item.default is True
    assert status_item.text == "Protection Active"
    assert status_item.enabled is False

    open_item.action(tray._icon, open_item)
    assert opened == [True]


def test_tray_startup_failure_falls_back_gracefully():
    win = _FakeWindow()
    tray = start_system.TrayController(
        on_open=lambda: None,
        on_exit=lambda: None,
        pystray_module=_FailingPystray,
    )
    assert tray.start() is False
    assert tray.active is False
    # Closing must NOT be intercepted when tray is inactive.
    assert tray.handle_window_closing(win) is True
    assert win.hidden is False


def test_no_tray_flag_skips_tray_creation(monkeypatch, tmp_path):
    """start_system.main(['--no-tray']) must not start TrayController."""
    tray_calls = []

    class _SpyTray:
        def __init__(self, *a, **kw):
            tray_calls.append((a, kw))

        def start(self):
            tray_calls.append("started")
            return True

    fake_win = _FakeWindow()
    fake_webview = SimpleNamespace(
        create_window=lambda *a, **kw: fake_win,
        start=lambda **kw: None,
    )

    monkeypatch.setattr(start_system, "TrayController", _SpyTray)
    monkeypatch.setattr(start_system, "validate_config", lambda: [])
    monkeypatch.setattr(start_system, "start_component", lambda comp: True)
    monkeypatch.setattr(start_system, "wait_for_api", lambda *a, **kw: True)
    monkeypatch.setattr(start_system, "stop_all", lambda: None)
    monkeypatch.setattr(start_system, "EXISTING_BACKUP_CHECK", False, raising=False)
    monkeypatch.setenv("CG_STOP_FLAG", str(tmp_path / "stop.flag"))
    monkeypatch.setattr(start_system, "BACKUP_DESTINATION", tmp_path / "backups")
    monkeypatch.setattr(start_system, "DATABASE_PATH", tmp_path / "cg.db")
    monkeypatch.setitem(__import__("sys").modules, "webview", fake_webview)
    monkeypatch.setattr(start_system.windows_integration, "register_all", lambda: {})
    monkeypatch.setattr(start_system.windows_integration, "clear_window_handle", lambda *a: None)

    start_system.shutting_down = False
    start_system.main(["--no-tray"])
    assert tray_calls == []


def test_load_tray_icon_fallback_when_ico_missing(tmp_path):
    missing = tmp_path / "nonexistent.ico"
    img = start_system.load_tray_icon_image(missing)
    assert isinstance(img, Image.Image)
    assert img.size == (64, 64)
    assert img.mode == "RGBA"


def test_load_tray_icon_reads_existing_ico():
    ico = Path(__file__).resolve().parent / "assets" / "cyberguard.ico"
    if ico.is_file():
        img = start_system.load_tray_icon_image(ico)
        assert isinstance(img, Image.Image)
        assert img.mode == "RGBA"


def test_focus_request_marks_pending_window_show_and_uses_saved_hwnd(monkeypatch, tmp_path):
    import state_store
    import config

    db = tmp_path / "state.db"
    state_store.init_db(db)
    windows_integration.save_window_handle(db, 424242, 9999)
    monkeypatch.setattr(config, "DATABASE_PATH", db)

    seen_kwargs = []
    monkeypatch.setattr(
        windows_integration,
        "focus_existing_window",
        lambda **kw: seen_kwargs.append(kw) or True,
    )

    rc = windows_integration.handle_focus_request(
        ["--focus", "cyberguard://focus?tab=alerts"]
    )
    assert rc == 0
    assert state_store.get_setting(db, "pending_focus_tab") == "alerts"
    assert state_store.get_setting(db, "pending_window_show") == "1"
    assert seen_kwargs == [{"saved_hwnd": 424242}]
