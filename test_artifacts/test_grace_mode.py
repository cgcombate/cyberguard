"""Tests for the experimental high_entropy_grace evidence mode.

The rule: CREATED events never count as evidence; a MODIFIED event counts
only when its path was not created within the last grace_seconds (2.0 by
default); every RENAME counts; evidence is then filtered exactly like
evidence_mode "high_entropy".
"""

import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from file_monitor import SuspicionTracker  # noqa: E402

HIGH = 7.9
LOW = 4.0


def feed(tracker, events, start=1000.0, step=0.1):
    """Feed (extension, entropy) pairs; return the alerts raised."""
    alerts = []
    for i, (ext, entropy) in enumerate(events):
        alert = tracker.record(ext, entropy, ts=start + i * step)
        if alert is not None:
            alerts.append(alert)
    return alerts


def feed_timed(tracker, events):
    """Feed (ts, extension, entropy, event_kind, path) tuples."""
    alerts = []
    for ts, ext, entropy, kind, path in events:
        alert = tracker.record(ext, entropy, ts=ts, event_kind=kind,
                               path=path)
        if alert is not None:
            alerts.append(alert)
    return alerts


def test_copy_created_then_modified_soon_never_alerts():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace")
    events = []
    for i in range(20):
        path = f"copy_{i:02d}.jpg"
        created = 1000.0 + i * 0.2
        events.append((created, ".jpg", HIGH, "created", path))
        events.append((created + 0.05, ".jpg", HIGH, "modified", path))
    assert feed_timed(tracker, events) == []


def test_modified_without_created_alerts():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace",
                               event_threshold=10)
    events = [
        (1000.0 + i * 0.1, ".locked", HIGH, "modified", f"old_{i}.dat")
        for i in range(10)
    ]
    alerts = feed_timed(tracker, events)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 10
    assert alerts[0]["distinct_extensions"] == 1


def test_rename_events_alert():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace",
                               event_threshold=10)
    events = [
        (1000.0 + i * 0.1, ".locked", HIGH, "renamed", f"a{i}.dat")
        for i in range(10)
    ]
    alerts = feed_timed(tracker, events)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 10


def test_rename_counts_even_right_after_created():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace")
    tracker.record(".locked", HIGH, ts=1000.0,
                   event_kind="created", path="r")
    tracker.record(".locked", HIGH, ts=1000.05,
                   event_kind="renamed", path="r")
    assert len(tracker.recent_events) == 1


def test_modified_after_grace_counts_but_boundary_does_not():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace")
    tracker.record(".dat", HIGH, ts=1000.0,
                   event_kind="created", path="late")
    tracker.record(".dat", HIGH, ts=1002.5,
                   event_kind="modified", path="late")
    assert len(tracker.recent_events) == 1

    at_boundary = SuspicionTracker(evidence_mode="high_entropy_grace")
    at_boundary.record(".dat", HIGH, ts=1000.0,
                       event_kind="created", path="edge")
    at_boundary.record(".dat", HIGH, ts=1002.0,
                       event_kind="modified", path="edge")
    assert len(at_boundary.recent_events) == 0


def test_ten_late_writes_alert():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace",
                               event_threshold=10)
    for i in range(10):
        tracker.record(".locked", HIGH, ts=1000.0,
                       event_kind="created", path=f"f{i}")
    alerts = []
    for i in range(10):
        alert = tracker.record(".locked", HIGH, ts=1003.0,
                               event_kind="modified", path=f"f{i}")
        if alert is not None:
            alerts.append(alert)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 10


def test_low_entropy_events_do_not_count():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace")
    events = []
    for i in range(20):
        path = f"benign_{i}.txt"
        created = 1000.0 + i * 0.1
        events.append((created, ".txt", LOW, "created", path))
        events.append((created + 0.05, ".txt", LOW, "modified", path))
    events += [
        (1010.0 + i * 0.1, ".txt", LOW, "modified", f"old_{i}.txt")
        for i in range(20)
    ]
    assert feed_timed(tracker, events) == []


def test_event_kind_none_behaves_like_modified():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace",
                               event_threshold=10)
    alerts = [tracker.record(".locked", HIGH, ts=1000.0 + i * 0.1)
              for i in range(10)]
    assert len([a for a in alerts if a is not None]) == 1

    suppressed = SuspicionTracker(evidence_mode="high_entropy_grace")
    suppressed.record(".dat", HIGH, ts=1000.0,
                      event_kind="created", path="p")
    suppressed.record(".dat", HIGH, ts=1000.5,
                      event_kind=None, path="p")
    assert len(suppressed.recent_events) == 0


def test_default_mode_unchanged():
    tracker = SuspicionTracker()
    alerts = feed(tracker, [(".locked", HIGH)] * 15)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 15


def test_default_mode_ignores_grace_arguments():
    tracker = SuspicionTracker()
    alerts = []
    for i in range(15):
        alert = tracker.record(".locked", HIGH, ts=1000.0 + i * 0.1,
                               event_kind="created", path=f"p{i}")
        if alert is not None:
            alerts.append(alert)
    assert len(alerts) == 1


def test_high_entropy_mode_unchanged():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    events = []
    for i in range(15):
        events.append((".locked", HIGH))
        events.append((f".t{i % 5}", LOW))
        events.append((f".u{i % 5}", LOW))
    alerts = feed(tracker, events)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 15
    assert alerts[0]["distinct_extensions"] == 1


@pytest.mark.parametrize("grace", [0, -1, -0.5])
def test_invalid_grace_seconds_rejected(grace):
    with pytest.raises(ValueError):
        SuspicionTracker(evidence_mode="high_entropy_grace",
                         grace_seconds=grace)


def test_created_entries_are_pruned():
    tracker = SuspicionTracker(evidence_mode="high_entropy_grace")
    for i in range(10000):
        tracker.record(".dat", None, ts=1000.0 + i * 0.01,
                       event_kind="created", path=f"p{i}")
    # ~2 s of 0.01 s creations stay; the dict must not grow with history.
    assert len(tracker.created) <= 250
    assert "p0" not in tracker.created
