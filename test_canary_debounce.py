"""Tests for per-canary alert debouncing.

Debouncing is controlled by ``--canary-debounce-seconds`` /
``CG_CANARY_DEBOUNCE_SECONDS`` (default 2.0 s, 0 disables).  The debounce clock
is faked with ``time.monotonic`` so these tests never sleep; the single live
Observer test is named ``...live...`` and can be deselected with
``-k "not live"`` (or skipped with ``CG_SKIP_LIVE_CANARY=1``).
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from watchdog.observers import Observer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import canary  # noqa: E402
import file_monitor as fm  # noqa: E402

ROOT = Path(__file__).resolve().parent


class _Event:
    """Minimal stand-in for a watchdog FileSystemEvent."""

    def __init__(self, src_path, dest_path=None, is_directory=False):
        self.src_path = str(src_path)
        self.dest_path = str(dest_path) if dest_path is not None else None
        self.is_directory = is_directory


class FakeClock:
    def __init__(self, start=1000.0):
        self.t = start

    def monotonic(self):
        return self.t

    def advance(self, dt):
        self.t += dt


@pytest.fixture
def clock(monkeypatch):
    fake = FakeClock()
    monkeypatch.setattr(fm.time, "monotonic", fake.monotonic)
    return fake


@pytest.fixture
def make_handler(tmp_path):
    loggers = []

    def factory(debounce=2.0, enable_canary=True):
        logger = fm.ActivityLogger(
            str(tmp_path / f"activity_{len(loggers)}.csv"))
        loggers.append(logger)
        handler = fm.WatchedFolderHandler(
            logger, fm.SuspicionTracker(), folder=str(tmp_path),
            enable_canary=enable_canary,
            canary_debounce_seconds=debounce,
        )
        handler.alerts = []

        def capture(alert, force=False):
            if alert:
                handler.alerts.append(alert)

        handler._maybe_alert = capture
        return handler

    yield factory
    for logger in loggers:
        logger.close()


def _canary_path(tmp_path, index=0):
    return tmp_path / canary.CANARY_FILENAMES[index]


def _tamper(path, size=128):
    path.write_bytes(os.urandom(size))


# ---------------------------------------------------------------------------
# Core debounce behaviour
# ---------------------------------------------------------------------------

def test_two_rapid_modified_events_debounce_to_one(clock, make_handler, tmp_path):
    handler = make_handler(debounce=2.0)
    target = _canary_path(tmp_path)

    _tamper(target)
    handler.on_modified(_Event(target))
    clock.advance(0.1)
    _tamper(target, 256)
    handler.on_modified(_Event(target))

    assert len(handler.alerts) == 1
    assert handler.alerts[0]["reason"] == "canary_tripwire"


def test_event_after_window_stays_latched_until_rearm(
        clock, make_handler, tmp_path):
    handler = make_handler(debounce=2.0)
    target = _canary_path(tmp_path)

    _tamper(target)
    handler.on_modified(_Event(target))
    clock.advance(2.1)
    _tamper(target, 256)
    handler.on_modified(_Event(target))

    # A tripped decoy is latched by normalized path: the expired debounce
    # window alone must not produce a second incident/toast/isolation command.
    assert len(handler.alerts) == 1

    # Re-arm Decoys clears the latch; the next tamper is a fresh incident.
    handler.reload_canary_baselines()
    handler._canary_rearm_until = 0.0
    _tamper(target, 256)
    handler.on_modified(_Event(target))
    assert len(handler.alerts) == 2


def test_different_canary_inside_window_alerts(clock, make_handler, tmp_path):
    handler = make_handler(debounce=2.0)
    first = _canary_path(tmp_path, 0)
    second = _canary_path(tmp_path, 1)

    _tamper(first)
    handler.on_modified(_Event(first))
    clock.advance(0.5)
    _tamper(second)
    handler.on_modified(_Event(second))

    assert len(handler.alerts) == 2


def test_rename_src_and_dest_both_debounced(clock, make_handler, tmp_path):
    handler = make_handler(debounce=2.0)
    src = _canary_path(tmp_path, 0)
    moved_dir = tmp_path / "moved"
    moved_dir.mkdir()
    dest = moved_dir / src.name

    os.replace(src, dest)
    handler.on_moved(_Event(src, dest))
    assert len(handler.alerts) == 1

    # Both sides of the move are recorded as canary paths.
    assert handler._norm_path(str(src)) in handler._canary_last_alert
    assert handler._norm_path(str(dest)) in handler._canary_last_alert

    # Follow-up event on the destination inside the window: no second alert.
    clock.advance(0.5)
    _tamper(dest)
    handler.on_modified(_Event(dest))
    assert len(handler.alerts) == 1

    # The rename incident stays latched even after the debounce window.
    clock.advance(2.0)
    _tamper(dest, 256)
    handler.on_modified(_Event(dest))
    assert len(handler.alerts) == 1

    # Only an explicit re-arm clears the latch and permits a new incident.
    handler.reload_canary_baselines()
    handler._canary_rearm_until = 0.0
    _tamper(dest, 256)
    handler.on_modified(_Event(dest))
    assert len(handler.alerts) == 2


def test_zero_debounce_disables(clock, make_handler, tmp_path):
    handler = make_handler(debounce=0.0)
    target = _canary_path(tmp_path)

    _tamper(target)
    handler.on_modified(_Event(target))
    clock.advance(0.01)
    _tamper(target, 256)
    handler.on_modified(_Event(target))

    # Zero disables the time-based debounce map, but the incident latch still
    # guarantees exactly one alert until Re-arm Decoys.
    assert len(handler.alerts) == 1
    assert handler._canary_last_alert == {}
    assert handler._norm_path(str(target)) in handler._canary_tripped_paths

    handler.reload_canary_baselines()
    handler._canary_rearm_until = 0.0
    _tamper(target, 256)
    handler.on_modified(_Event(target))
    assert len(handler.alerts) == 2


# ---------------------------------------------------------------------------
# Parsing / resolution (CLI + env)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    (None, 2.0),
    ("0", 0.0),
    ("1.5", 1.5),
    ("2", 2.0),
    (0, 0.0),
    (3.25, 3.25),
])
def test_parse_canary_debounce(raw, expected):
    assert fm.parse_canary_debounce(raw) == expected


@pytest.mark.parametrize("raw", ["abc", "", "   ", "-1", "-0.1", "nan", "inf"])
def test_parse_canary_debounce_rejects_invalid(raw):
    with pytest.raises(ValueError):
        fm.parse_canary_debounce(raw)


def test_resolve_cli_over_env():
    assert fm.resolve_canary_debounce("1.0", "3.0") == 1.0


def test_resolve_env_when_cli_missing():
    assert fm.resolve_canary_debounce(None, "3.0") == 3.0


def test_resolve_empty_env_uses_default():
    assert fm.resolve_canary_debounce(None, "") == 2.0
    assert fm.resolve_canary_debounce(None, "   ") == 2.0
    assert fm.resolve_canary_debounce(None, None) == 2.0


def test_resolve_invalid_env_rejected():
    with pytest.raises(ValueError) as excinfo:
        fm.resolve_canary_debounce(None, "abc")
    assert "CG_CANARY_DEBOUNCE_SECONDS" in str(excinfo.value)


def test_cli_invalid_negative_rejected(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "file_monitor.py"), str(tmp_path),
         "--canary-debounce-seconds", "-1"],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 2
    assert "must be a finite number >= 0" in proc.stderr


def test_env_invalid_rejected(tmp_path):
    env = dict(os.environ)
    env["CG_CANARY_DEBOUNCE_SECONDS"] = "abc"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "file_monitor.py"), str(tmp_path),
         "--enable-canary"],
        capture_output=True, text=True, timeout=30, env=env,
    )
    assert proc.returncode == 2
    assert "CG_CANARY_DEBOUNCE_SECONDS must be a number" in proc.stderr


# ---------------------------------------------------------------------------
# Unchanged default behaviour / bounded state
# ---------------------------------------------------------------------------

def test_canary_off_unchanged(clock, make_handler, tmp_path):
    handler = make_handler(enable_canary=False)
    target = _canary_path(tmp_path)
    target.write_bytes(os.urandom(64))

    handler.on_modified(_Event(target))

    assert handler.alerts == []
    assert handler._canary_last_alert == {}


def test_normal_files_do_not_populate_debounce_map(clock, make_handler,
                                                   tmp_path):
    handler = make_handler(debounce=2.0)
    for index in range(5):
        normal = tmp_path / f"normal_{index}.txt"
        normal.write_text("ordinary edit", encoding="utf-8")
        handler.on_modified(_Event(normal))

    assert handler.alerts == []
    assert handler._canary_last_alert == {}


def test_debounce_map_bounded_to_recent_canary_paths(clock, make_handler,
                                                     tmp_path):
    handler = make_handler(debounce=2.0)
    first = _canary_path(tmp_path, 0)

    _tamper(first)
    handler.on_modified(_Event(first))
    assert set(handler._canary_last_alert) == {handler._norm_path(str(first))}

    clock.advance(2.1)
    second = _canary_path(tmp_path, 1)
    _tamper(second)
    handler.on_modified(_Event(second))

    # The stale first entry was pruned; only the fresh canary path remains.
    assert set(handler._canary_last_alert) == {handler._norm_path(str(second))}
    assert all(canary.is_canary_file(key)
               for key in handler._canary_last_alert)
    assert len(handler.alerts) == 2


def test_two_canaries_bypass_global_cooldown(clock, tmp_path, capsys):
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    handler = fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(tmp_path),
        enable_canary=True, alert_cooldown=30.0,
        canary_debounce_seconds=2.0,
    )
    try:
        first = _canary_path(tmp_path, 0)
        second = _canary_path(tmp_path, 1)
        _tamper(first)
        handler.on_modified(_Event(first))
        clock.advance(0.5)
        _tamper(second)
        handler.on_modified(_Event(second))
        out = capsys.readouterr().out
        assert out.count("reason: canary_tripwire") == 2
    finally:
        logger.close()


# ---------------------------------------------------------------------------
# One live watchdog test (timing-sensitive; easy to deselect)
# ---------------------------------------------------------------------------

@pytest.mark.skipif(os.environ.get("CG_SKIP_LIVE_CANARY") == "1",
                    reason="live watchdog test disabled by CG_SKIP_LIVE_CANARY")
def test_live_canary_observer_debounces_duplicate_writes(tmp_path):
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    handler = fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(tmp_path),
        enable_canary=True, canary_debounce_seconds=2.0,
    )
    alerts = []

    def capture(alert, force=False):
        if alert:
            alerts.append(alert)

    handler._maybe_alert = capture

    observer = Observer()
    observer.schedule(handler, str(tmp_path), recursive=True)
    observer.start()
    try:
        time.sleep(0.4)  # let the observer start (not debounce timing)
        target = _canary_path(tmp_path, 0)
        target.write_bytes(os.urandom(64))
        time.sleep(0.1)
        target.write_bytes(os.urandom(128))

        deadline = time.time() + 1.5
        while time.time() < deadline and not alerts:
            time.sleep(0.02)
        time.sleep(0.25)  # allow any (incorrect) duplicate alert to arrive

        assert len(alerts) == 1
        assert alerts[0]["reason"] == "canary_tripwire"
    finally:
        observer.stop()
        observer.join()
        logger.close()
