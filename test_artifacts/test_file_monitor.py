"""Unit tests for the pure detection pieces: entropy math and
SuspicionTracker scoring. Run with:  python -m pytest -q"""

import file_monitor as fm


# ---------------------------------------------------------------------------
# calculate_entropy
# ---------------------------------------------------------------------------

def test_entropy_empty_is_zero():
    assert fm.calculate_entropy(b"") == 0.0


def test_entropy_constant_bytes_is_zero():
    assert fm.calculate_entropy(b"aaaa" * 100) == 0.0


def test_entropy_two_symbols_is_one():
    # two symbols, equally likely -> exactly 1 bit
    assert fm.calculate_entropy(b"abab") == 1.0


def test_entropy_all_byte_values_is_eight():
    # every byte value once -> exactly 8 bits (theoretical max)
    assert fm.calculate_entropy(bytes(range(256))) == 8.0


def test_entropy_high_for_random_bytes():
    import os
    assert fm.calculate_entropy(os.urandom(4096)) >= 7.5


# ---------------------------------------------------------------------------
# read_sample
# ---------------------------------------------------------------------------

def test_read_sample_missing_file(tmp_path):
    assert fm.read_sample(str(tmp_path / "nope.bin")) == b""


def test_read_sample_respects_size_limit(tmp_path):
    p = tmp_path / "data.bin"
    p.write_bytes(b"\x00" * 100)
    assert fm.read_sample(str(p), sample_size=10) == b"\x00" * 10


def test_read_sample_returns_short_files_whole(tmp_path):
    p = tmp_path / "small.bin"
    p.write_bytes(b"hello")
    assert fm.read_sample(str(p)) == b"hello"


# ---------------------------------------------------------------------------
# SuspicionTracker  (time is faked so tests are deterministic)
# ---------------------------------------------------------------------------

class FakeClock:
    def __init__(self, start=1000.0):
        self.t = start

    def time(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def _feed(tracker, n, ext=".locked", entropy=7.9):
    """Record n events, return the alerts that fired (list)."""
    alerts = []
    for _ in range(n):
        alert = tracker.record(ext, entropy)
        if alert:
            alerts.append(alert)
    return alerts


def test_no_alert_below_threshold(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    assert _feed(tracker, 14) == []


def test_alert_exactly_once_on_burst(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    alerts = _feed(tracker, 15)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 15
    assert alerts[0]["avg_entropy"] >= 7.5


def test_single_alert_per_burst_even_with_more_events(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    alerts = _feed(tracker, 40)
    assert len(alerts) == 1  # latch stops repeat banners


def test_rearms_after_window_ages_out(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    assert len(_feed(tracker, 15)) == 1          # first burst alerts

    clock.advance(11)                             # everything ages out
    assert tracker.record(".locked", 7.9) is None # trimmed + re-armed

    assert len(_feed(tracker, 14)) == 1           # second burst alerts again


def test_low_entropy_never_alerts(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    assert _feed(tracker, 30, entropy=4.0) == []  # normal edits: fast but boring


def test_too_many_extensions_never_alerts(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    alerts = []
    for i in range(20):                            # 5 distinct extensions > 3
        alert = tracker.record(f".type{i % 5}", 7.9)
        if alert:
            alerts.append(alert)
    assert alerts == []                            # random-ish burst, not a funnel


def test_three_extensions_still_alerts(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    alerts = []
    for i in range(15):                            # exactly at the funnel limit
        alert = tracker.record(f".ext{i % 3}", 7.9)
        if alert:
            alerts.append(alert)
    assert len(alerts) == 1


def test_custom_max_extensions(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15,
                                  max_extensions=1)
    alerts = []
    for i in range(15):                            # 2 distinct > custom limit of 1
        alert = tracker.record(f".ext{i % 2}", 7.9)
        if alert:
            alerts.append(alert)
    assert alerts == []


def test_unreadable_events_count_toward_rate(monkeypatch):
    # entropy=None (file locked/renamed before we could read it) must still
    # count toward the event rate, without breaking the entropy average.
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    alerts = []
    for _ in range(7):
        alerts += [a for a in [tracker.record(".locked", None)] if a]
    for _ in range(8):
        alerts += [a for a in [tracker.record(".locked", 7.9)] if a]
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 15
    assert alerts[0]["avg_entropy"] >= 7.5         # None did not drag the avg down


def test_all_unreadable_never_alerts(monkeypatch):
    # rate is high but nothing could be scored -> average is 0 -> no alert
    # (conservative: we do not claim "encryption" without entropy evidence)
    clock = FakeClock()
    monkeypatch.setattr(fm.time, "time", clock.time)
    tracker = fm.SuspicionTracker(window_seconds=10, event_threshold=15)
    assert _feed(tracker, 30, entropy=None) == []


def test_explicit_timestamps_age_events_out():
    # replaying a historical log: events must age out based on their
    # logged timestamps, not the wall clock of whoever replays them
    tracker = fm.SuspicionTracker(window_seconds=2, event_threshold=10)
    for i in range(5):
        tracker.record(".locked", 7.9, ts=1000.0 + i * 0.1)
    assert len(tracker.recent_events) == 5
    tracker.record(".locked", 7.9, ts=1010.0)   # 10s after the first event
    assert len(tracker.recent_events) == 1      # old ones aged out


def test_analyzer_replay_alerts_on_historical_burst():
    from datetime import datetime, timedelta
    from analyze_log import replay_tracker

    base = datetime(2026, 1, 1, 12, 0, 0)
    rows = [
        {"dt": base + timedelta(milliseconds=80 * i),
         "event_type": "renamed", "path": "x", "ext": ".locked",
         "entropy": 7.9}
        for i in range(15)
    ]
    first_dt, alert, bursts = replay_tracker(rows, 2, 10, 7.5, 3)
    assert alert is not None
    assert alert["event_count"] == 10   # fires at the threshold crossing
    assert bursts == 1
    assert first_dt is not None
