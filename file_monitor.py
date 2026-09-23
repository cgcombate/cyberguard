"""
CyberGuard SME - File Activity Monitor (Prototype)
----------------------------------------------------
Watches a folder for file changes and records the signals used to detect
ransomware: fast file changes, high entropy of written files, and only a
few file types being touched (funneling).

This is the "File activity monitor" + first version of the "Detection
engine" from the architecture diagram. The SuspicionTracker below is kept
simple on purpose - it is only the starting point of the detection logic
for Objective 1, not the final version. The right thresholds come from
testing with your own simulated attacks (see simulate_test_activity.py)
and adjusting the --event-threshold / --entropy-threshold values.

How to use:
    pip install -r requirements.txt
    python file_monitor.py "some_folder_to_watch"
"""

import argparse
import csv
import math
import os
import time
from collections import deque
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


def _console_ts() -> str:
    """HH:MM:SS prefix for console event lines - detection times can be read
    straight from a terminal screenshot for the paper."""
    return datetime.now().strftime("%H:%M:%S")


def calculate_entropy(data: bytes) -> float:
    """Shannon entropy of a byte string. 0 = repeated/same values, 8 = fully
    random. Encrypted or compressed data usually scores high (about 7.5-8.0)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    entropy = 0.0
    length = len(data)
    for count in freq:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def read_sample(path: str, sample_size: int = 4096, retries: int = 3,
                retry_delay: float = 0.02) -> bytes:
    """Reads up to sample_size bytes from a file for entropy analysis.
    Reading only a sample (not the whole file) keeps this fast and does not
    slow down the computer, even when it runs nonstop.

    It tries again briefly on locking errors: on Windows, the writing
    process or the antivirus may hold the file for a few milliseconds while
    it is being changed - that is exactly when we need a reading. Only
    FileNotFoundError is treated as final (the file was already renamed -
    the caller handles that through the rename event)."""
    for attempt in range(retries):
        try:
            with open(path, "rb") as f:
                return f.read(sample_size)
        except FileNotFoundError:
            return b""
        except OSError:  # includes PermissionError / sharing violations
            if attempt < retries - 1:
                time.sleep(retry_delay)
            else:
                return b""
    return b""


class ActivityLogger:
    """Writes every observed file event to a CSV log for later analysis.
    This log is also useful evidence when you write up your testing results
    (Objective 4: detection time, false-positive rate)."""

    def __init__(self, log_path: str):
        self.log_path = log_path
        log_dir = os.path.dirname(log_path)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        is_new = not os.path.exists(log_path)
        self.file = open(log_path, "a", newline="")
        self.writer = csv.writer(self.file)
        if is_new:
            self.writer.writerow(
                ["timestamp", "event_type", "path", "extension", "entropy"]
            )

    def log(self, event_type: str, path: str, entropy: float = None):
        ext = os.path.splitext(path)[1].lower() or "(none)"
        # Millisecond timestamps: whole-second precision is too rough to
        # replay a 2s detection window accurately, and Objective 4 needs
        # sub-second detection latency numbers anyway.
        self.writer.writerow(
            [datetime.now().isoformat(timespec="milliseconds"),
             event_type, path, ext, entropy]
        )
        self.file.flush()

    def close(self):
        self.file.close()


class SuspicionTracker:
    """
    Flags when, within a short rolling time window, we see:
      - many file write/modify events (rate)
      - from only a few file extensions (funneling)
      - with high average entropy (the randomness typical of encryption)

    All three must line up together - that combination is what the
    research (CryptoDrop, ShieldFS, RWGuard) uses to tell real ransomware
    apart from an ordinary bulk operation like a backup tool or photo editor.
    """

    def __init__(self, window_seconds: int = 10, event_threshold: int = 15,
                 entropy_threshold: float = 7.5, max_extensions: int = 3):
        self.window_seconds = window_seconds
        self.event_threshold = event_threshold
        self.entropy_threshold = entropy_threshold
        self.max_extensions = max_extensions
        self.recent_events = deque()  # (timestamp, extension, entropy)
        self._alerted = False  # latch: one alert per burst

    def record(self, extension: str, entropy, ts: float = None):
        """entropy may be None when the file could not be read - the event
        still counts toward the rate; None entries are skipped when
        averaging entropy.

        ts is the event time in epoch seconds; it defaults to "right now"
        for live monitoring. The log analyzer passes the LOGGED event time
        instead, so replaying an old log ages events out correctly."""
        now = ts if ts is not None else time.time()
        self.recent_events.append((now, extension, entropy))
        self._trim(now)
        return self._evaluate()

    def _trim(self, now: float):
        while self.recent_events and now - self.recent_events[0][0] > self.window_seconds:
            self.recent_events.popleft()

    def _evaluate(self):
        count = len(self.recent_events)
        if count < self.event_threshold:
            self._alerted = False  # burst left the window - re-armed for the next one
            return None

        extensions = {e[1] for e in self.recent_events}
        entropies = [e[2] for e in self.recent_events if e[2] is not None]
        avg_entropy = sum(entropies) / len(entropies) if entropies else 0

        funneled = len(extensions) <= self.max_extensions
        high_entropy = avg_entropy >= self.entropy_threshold

        if funneled and high_entropy:
            if self._alerted:
                return None  # already alerted for this burst
            self._alerted = True
            return {
                "event_count": count,
                "window_seconds": self.window_seconds,
                "distinct_extensions": len(extensions),
                "avg_entropy": round(avg_entropy, 3),
            }
        return None


class WatchedFolderHandler(FileSystemEventHandler):
    def __init__(self, logger: ActivityLogger, tracker: SuspicionTracker):
        self.logger = logger
        self.tracker = tracker

    def on_created(self, event):
        if event.is_directory:
            return
        self._handle("created", event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        self._handle("modified", event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        # A "moved" event with a changed extension often means a rename,
        # e.g. invoice.docx -> invoice.docx.locked - a classic ransomware sign.
        #
        # Important: ransomware (and our simulator) usually writes new
        # content and renames the file within milliseconds of each other.
        # By the time the earlier "modified" event is handled, the file may
        # already be gone from that path (it was renamed), so its entropy
        # reading is lost. We read entropy from the NEW path here instead,
        # since that is the one guaranteed to exist when this event fires.
        # This is what catches the write+rename pattern reliably.
        sample = read_sample(event.dest_path)
        entropy = calculate_entropy(sample) if sample else None
        self.logger.log("renamed", f"{event.src_path} -> {event.dest_path}", entropy)

        entropy_str = f"{entropy:.2f}" if entropy is not None else "n/a"
        print(f"[{_console_ts()}] [RENAME] {event.src_path} -> {event.dest_path}  "
              f"entropy={entropy_str}")

        ext = os.path.splitext(event.dest_path)[1].lower() or "(none)"
        # Always record, even when the entropy read failed: the rename itself
        # is a rate signal, and _evaluate averages only over scored events.
        self._maybe_alert(self.tracker.record(ext, entropy))

    def on_deleted(self, event):
        if event.is_directory:
            return
        self.logger.log("deleted", event.src_path)
        print(f"[{_console_ts()}] [DELETE] {event.src_path}")

    def _handle(self, event_type: str, path: str):
        sample = read_sample(path)
        entropy = calculate_entropy(sample) if sample else None
        self.logger.log(event_type, path, entropy)

        ext = os.path.splitext(path)[1].lower() or "(none)"
        entropy_str = f"{entropy:.2f}" if entropy is not None else "n/a"
        print(f"[{_console_ts()}] [{event_type.upper()}] {path}  "
              f"entropy={entropy_str}")

        # Always record, even when the entropy read failed (file already
        # renamed or locked): the change still counts toward the rate.
        self._maybe_alert(self.tracker.record(ext, entropy))

    def _maybe_alert(self, alert):
        if not alert:
            return
        print("\n" + "=" * 60)
        print(f"[{datetime.now().isoformat(timespec='seconds')}] "
              f"POSSIBLE RANSOMWARE-LIKE ACTIVITY DETECTED")
        print(f"  {alert['event_count']} file changes in "
              f"{alert['window_seconds']}s")
        print(f"  touching only {alert['distinct_extensions']} "
              f"distinct file type(s)")
        print(f"  average write entropy: {alert['avg_entropy']}")
        print("=" * 60 + "\n")
        # This is the hook point for Objective 3 (alert & isolation):
        # call your alert/notification code and network-isolation
        # code from right here once those pieces exist.


def main():
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - file activity monitor prototype"
    )
    parser.add_argument("folder", help="Folder to watch")
    parser.add_argument("--log", default="activity_log.csv",
                         help="CSV file to write events to")
    parser.add_argument("--window", type=int, default=10,
                         help="Suspicion scoring window in seconds")
    parser.add_argument("--event-threshold", type=int, default=15,
                         help="Events in window to trigger evaluation")
    parser.add_argument("--entropy-threshold", type=float, default=7.5,
                        help="Average entropy (0-8) considered high")
    parser.add_argument("--max-extensions", type=int, default=3,
                        help="Alert only if this many or fewer distinct file "
                             "types were touched in the window")
    args = parser.parse_args()

    if not os.path.isdir(args.folder):
        raise SystemExit(f"Folder not found: {args.folder}")

    logger = ActivityLogger(args.log)
    tracker = SuspicionTracker(
        window_seconds=args.window,
        event_threshold=args.event_threshold,
        entropy_threshold=args.entropy_threshold,
        max_extensions=args.max_extensions,
    )
    handler = WatchedFolderHandler(logger, tracker)

    observer = Observer()
    observer.schedule(handler, args.folder, recursive=True)
    observer.start()

    print(f"Watching: {os.path.abspath(args.folder)}")
    print(f"Logging to: {args.log}")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
    finally:
        observer.stop()
        observer.join()
        logger.close()


if __name__ == "__main__":
    main()
