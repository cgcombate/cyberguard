"""
CyberGuard SME - Activity Log Analyzer
---------------------------------------
Replays activity_log.csv through the SAME SuspicionTracker the live monitor
uses and prints the Objective 4 numbers straight from the log:

  - first-detection timestamp and detection latency (time from the first
    high-entropy event - that is, the attack start - to the first alert)
  - how many alert bursts the run produced
  - biggest event burst seen in any rolling window
  - entropy and event-type breakdowns for the methodology section

How to use:
    python analyze_log.py
    python analyze_log.py activity_log.csv --window 2 --event-threshold 10
"""

import argparse
import csv
import os
import sys
from collections import Counter
from datetime import datetime

from file_monitor import SuspicionTracker


def load_rows(log_path: str):
    """Reads the CSV written by ActivityLogger. Returns rows sorted in file
    order (the monitor appends in chronological order) with parsed fields."""
    if not os.path.exists(log_path):
        raise SystemExit(f"Log not found: {log_path}")
    with open(log_path, newline="") as f:
        reader = csv.DictReader(f)
        rows = []
        for row in reader:
            entropy_raw = (row.get("entropy") or "").strip()
            try:
                dt = datetime.fromisoformat(row["timestamp"])
            except (KeyError, ValueError):
                continue
            rows.append({
                "dt": dt,
                "event_type": row.get("event_type", ""),
                "path": row.get("path", ""),
                "ext": row.get("extension", "") or "(none)",
                "entropy": float(entropy_raw) if entropy_raw else None,
            })
    return rows


def max_events_in_window(rows, window_seconds: int):
    """Largest number of events inside any rolling window.
    Two-pointer sweep; uses the same trim rule as the monitor
    (events leave the window when age > window)."""
    best = 0
    best_span = (None, None)
    j = 0
    for i in range(len(rows)):
        while j <= i and (rows[i]["dt"] - rows[j]["dt"]).total_seconds() > window_seconds:
            j += 1
        count = i - j + 1
        if count > best:
            best = count
            best_span = (rows[j], rows[i])
    return best, best_span


def replay_tracker(rows, window: int, event_threshold: int,
                   entropy_threshold: float, max_extensions: int):
    """Feeds events through SuspicionTracker exactly as the live monitor does:
    created/modified/renamed all count toward the rate (even with no entropy
    score), deletions do not; entropy is averaged only over scored events."""
    tracker = SuspicionTracker(
        window_seconds=window,
        event_threshold=event_threshold,
        entropy_threshold=entropy_threshold,
        max_extensions=max_extensions,
    )
    first_alert_dt = None
    first_alert = None
    bursts = 0
    for row in rows:
        if row["event_type"] == "deleted":
            continue
        # Pass the logged event time so events age out of the window based
        # on when they HAPPENED, not when we are replaying them.
        alert = tracker.record(row["ext"], row["entropy"],
                               ts=row["dt"].timestamp())
        if alert:
            bursts += 1
            if first_alert is None:
                first_alert_dt = row["dt"]
                first_alert = alert
    return first_alert_dt, first_alert, bursts


def main():
    parser = argparse.ArgumentParser(
        description="Replay an activity log and report detection metrics"
    )
    parser.add_argument("log", nargs="?", default="activity_log.csv",
                        help="CSV log written by file_monitor.py")
    parser.add_argument("--window", type=int, default=10,
                        help="Same window the monitor used (default 10)")
    parser.add_argument("--event-threshold", type=int, default=15,
                        help="Same event threshold the monitor used (default 15)")
    parser.add_argument("--entropy-threshold", type=float, default=7.5,
                        help="Same entropy threshold the monitor used (default 7.5)")
    parser.add_argument("--max-extensions", type=int, default=3,
                        help="Same funnel limit the monitor used (default 3)")
    args = parser.parse_args()

    rows = load_rows(args.log)
    if not rows:
        raise SystemExit(f"No events in {args.log} - run a test first.")

    scored = [r for r in rows if r["entropy"] is not None]
    first_dt, last_dt = rows[0]["dt"], rows[-1]["dt"]
    span = (last_dt - first_dt).total_seconds()

    type_counts = Counter(r["event_type"] for r in rows)
    ext_counts = Counter(r["ext"] for r in rows)
    entropies = [r["entropy"] for r in scored]
    high = [e for e in entropies if e >= args.entropy_threshold]

    first_high = next((r for r in scored
                       if r["entropy"] >= args.entropy_threshold), None)

    first_alert_dt, first_alert, bursts = replay_tracker(
        rows, args.window, args.event_threshold,
        args.entropy_threshold, args.max_extensions,
    )

    best_count, (best_start, best_end) = max_events_in_window(rows, args.window)

    print(f"Analysis of: {args.log}")
    print(f"Period:      {first_dt.isoformat(timespec='seconds')} -> "
          f"{last_dt.isoformat(timespec='seconds')}  ({span:.1f}s)")
    print(f"Events:      {len(rows)} total, {len(scored)} with entropy scores")
    print("  by type:   " + ", ".join(
        f"{k}={v}" for k, v in sorted(type_counts.items())))
    print("  by ext:    " + ", ".join(
        f"{k}={v}" for k, v in ext_counts.most_common()))
    if entropies:
        print(f"  entropy:   mean={sum(entropies)/len(entropies):.3f}  "
              f"max={max(entropies):.3f}  "
              f">={args.entropy_threshold}: {len(high)}/{len(entropies)}")

    print(f"\nBiggest burst: {best_count} events within {args.window}s "
          f"({best_start['dt'].strftime('%H:%M:%S')} -> "
          f"{best_end['dt'].strftime('%H:%M:%S')})")

    print(f"\nSuspicionTracker replay "
          f"(window={args.window}s, threshold={args.event_threshold}, "
          f"entropy>={args.entropy_threshold}, "
          f"max_extensions={args.max_extensions}):")
    if first_alert is None:
        print("  NO alert fired with these thresholds.")
        print("  (Tune --window / --event-threshold / --entropy-threshold "
              "against this log and re-run.)")
    else:
        print(f"  First detection: {first_alert_dt.isoformat(timespec='seconds')}")
        print(f"    {first_alert['event_count']} events in "
              f"{first_alert['window_seconds']}s window, "
              f"{first_alert['distinct_extensions']} distinct ext(s), "
              f"avg entropy {first_alert['avg_entropy']}")
        if first_high is not None:
            latency = (first_alert_dt - first_high["dt"]).total_seconds()
            print(f"    latency from first high-entropy event: {latency:.1f}s")
        print(f"  Alert bursts in log: {bursts}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
