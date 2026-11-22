"""Tests for the experimental high-entropy evidence mode in file_monitor.py."""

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
    results = []
    for i, (ext, entropy) in enumerate(events):
        alert = tracker.record(ext, entropy, ts=start + i * step)
        if alert is not None:
            results.append(alert)
    return results


def noisy_attack():
    events = []
    for i in range(15):
        events.append((".locked", HIGH))
        events.append((f".t{i % 5}", LOW))
        events.append((f".u{i % 5}", LOW))
    return events


def test_default_mode_alerts_on_high_entropy_burst():
    tracker = SuspicionTracker()
    results = feed(tracker, [(".locked", HIGH)] * 15)
    assert len(results) == 1
    assert results[0]["event_count"] == 15


def test_default_mode_does_not_alert_on_noisy_attack():
    tracker = SuspicionTracker()
    assert feed(tracker, noisy_attack()) == []


def test_high_entropy_mode_alerts_once_on_noisy_attack():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    results = feed(tracker, noisy_attack())
    assert len(results) == 1
    assert results[0]["event_count"] == 15
    assert results[0]["distinct_extensions"] == 1
    assert results[0]["avg_entropy"] == 7.9


def test_high_entropy_mode_ignores_low_entropy_jpg_bulk():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    assert feed(tracker, [(".jpg", LOW)] * 40) == []


def test_high_entropy_mode_never_alerts_on_unscored_events_only():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    assert feed(tracker, [(".dat", None)] * 40) == []


def test_high_entropy_mode_needs_half_scored_high():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    events = [(".locked", HIGH)] * 5 + [(".dat", None)] * 20
    assert feed(tracker, events) == []


def test_high_entropy_mode_respects_extension_limit():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    events = [(f".ext{i % 5}", HIGH) for i in range(30)]
    assert feed(tracker, events) == []


def test_high_entropy_mode_rearms_between_bursts():
    tracker = SuspicionTracker(evidence_mode="high_entropy")
    first = feed(tracker, [(".locked", HIGH)] * 15, start=1000.0)
    second = feed(tracker, [(".locked", HIGH)] * 15, start=2000.0)
    assert len(first) == 1
    assert len(second) == 1


def test_invalid_evidence_mode_raises():
    with pytest.raises(ValueError):
        SuspicionTracker(evidence_mode="nope")
