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
testing with our own simulated attacks (see simulate_attack.py)
and adjusting the --event-threshold / --entropy-threshold values.

How to use:
    pip install -r requirements.txt
    python file_monitor.py "some_folder_to_watch"
"""

import argparse
import csv
import math
import os
import queue
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Optional shared state store. Imported lazily in main() only when --db is
# given, so running without --db imports nothing new and behaves exactly as
# before.
state_store = None

# Import shared config for default paths.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app_paths import (  # noqa: E402
    existing_watched_folders,
    get_database_path,
    get_network_config,
    get_watched_folder,
    get_watched_folders,
)
from config import DATABASE_PATH  # noqa: E402
WATCHED_FOLDER = get_watched_folder()
DATABASE_PATH = get_database_path()
from canary import (  # noqa: E402
    canonical_path,
    deploy_canaries_with_baselines,
    is_canary_file,
    sha256_file,
)


class _AlertWriter:
    """Writes alert rows to the shared store on a background thread.

    Event processing (the watchdog thread) only enqueues; it never blocks
    on SQLite.  This keeps the detection hot path stall-free even when the
    database is temporarily locked by another writer.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._q: "queue.Queue[tuple] | None" = queue.Queue()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def enqueue(self, folder, event_count, window_seconds,
                distinct_extensions, avg_entropy, source="behavioral",
                **extra):
        if self._q is not None:
            self._q.put((folder, event_count, window_seconds,
                         distinct_extensions, avg_entropy, source, extra))

    def _run(self):
        while True:
            item = self._q.get()
            try:
                if item is None:  # sentinel -> shutdown
                    return
                *args, extra = item
                state_store.insert_alert(self.db_path, *args, **extra)
            except Exception as exc:
                # Never crash the detector because of a database problem.
                print(f"  [!] Failed to write alert to state store: {exc}")
            finally:
                self._q.task_done()

    def close(self):
        if self._q is not None:
            self._q.put(None)
            self._thread.join(timeout=5)
            self._q = None


def _console_ts() -> str:
    """HH:MM:SS prefix for console event lines - detection times can be read
    straight from a terminal screenshot for the paper."""
    return datetime.now().strftime("%H:%M:%S")


# Default per-canary alert debounce window (seconds). A single file operation
# often produces several OS events (e.g. 2-3 MODIFIED events within ~1 ms), so
# canary alerts are collapsed per path unless the caller overrides this.
CANARY_DEBOUNCE_DEFAULT = 2.0

# Periodic decoy hash watchdog.  Memory-mapped writes and delayed Windows
# Cache Manager flushes can change a file without producing a usable watchdog
# event, so a cheap SHA-256 pass complements the event-driven tripwire.
CANARY_HASH_HEARTBEAT_SECONDS = 3.0
CANARY_REARM_SUPPRESSION_SECONDS = 2.0

# A rename burst is five distinct files changing to a suspicious/unknown
# extension inside this many seconds.  Office/browser atomic-save noise is
# filtered explicitly below.
RENAME_BURST_WINDOW_SECONDS = 2.0
RENAME_BURST_THRESHOLD = 5

# Extensions that ordinary SME work legitimately produces.  A rename to any
# extension outside this set is treated as "unknown/suspicious" (e.g. .locked,
# .enc, .crypted, .zepto) and may contribute to a burst.
BENIGN_FILE_EXTENSIONS = frozenset({
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
    ".txt", ".csv", ".rtf", ".odt", ".ods", ".odp",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff",
    ".mp3", ".wav", ".mp4", ".mov", ".avi", ".mkv",
    ".zip", ".7z", ".rar", ".json", ".xml", ".html", ".htm",
    ".log", ".ini", ".cfg", ".md", ".eml", ".msg",
})

# Explicit benign intermediate suffixes used by Office, browsers and editors.
BENIGN_RENAME_SUFFIXES = frozenset({
    ".tmp", ".temp", ".crdownload", ".part", ".partial", ".download",
    ".swp", ".swo", ".bak", ".asd",
})


def parse_canary_debounce(value, source="--canary-debounce-seconds") -> float:
    """Parse and validate a canary debounce value in seconds.

    None -> CANARY_DEBOUNCE_DEFAULT.  "0" -> 0.0 (debouncing disabled).
    Negative, non-numeric or non-finite values raise ValueError with a clear
    message naming the source (CLI flag or environment variable).
    """
    if value is None:
        return CANARY_DEBOUNCE_DEFAULT
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise ValueError(
            f"{source} must be a number, got {value!r}") from None
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError(
            f"{source} must be a finite number >= 0, got {value!r}")
    return seconds


def resolve_canary_debounce(cli_value, env_value=None) -> float:
    """Resolve CLI value over CG_CANARY_DEBOUNCE_SECONDS over the 2.0 s default."""
    source = "--canary-debounce-seconds"
    raw = cli_value
    if raw is None:
        if env_value is not None and str(env_value).strip() != "":
            raw = env_value
            source = "CG_CANARY_DEBOUNCE_SECONDS"
    return parse_canary_debounce(raw, source)


CANARY_HEARTBEAT_DEFAULT = 3.0
CANARY_HEARTBEAT_MIN = 2.0
CANARY_HEARTBEAT_MAX = 5.0


def parse_canary_heartbeat(value, source="--canary-heartbeat-seconds") -> float:
    """Parse/validate the decoy hash-watchdog interval (2.0-5.0 seconds)."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return CANARY_HEARTBEAT_DEFAULT
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise ValueError(
            f"{source} must be a number between "
            f"{CANARY_HEARTBEAT_MIN:g} and {CANARY_HEARTBEAT_MAX:g}, "
            f"got {value!r}") from None
    if not math.isfinite(seconds):
        raise ValueError(f"{source} must be finite, got {value!r}")
    if not (CANARY_HEARTBEAT_MIN <= seconds <= CANARY_HEARTBEAT_MAX):
        raise ValueError(
            f"{source} must be between {CANARY_HEARTBEAT_MIN:g} and "
            f"{CANARY_HEARTBEAT_MAX:g} seconds, got {value!r}")
    return seconds


def resolve_canary_heartbeat(cli_value, env_value=None) -> float:
    """Resolve CLI over CG_CANARY_HEARTBEAT_SECONDS over the 3.0 s default."""
    source = "--canary-heartbeat-seconds"
    raw = cli_value
    if raw is None and env_value is not None and str(env_value).strip():
        raw = env_value
        source = "CG_CANARY_HEARTBEAT_SECONDS"
    return parse_canary_heartbeat(raw, source)


def resolve_canary_debounce_setting(cli_value, env_value, enabled) -> float:
    """Resolve the per-canary debounce for this run.

    A value given via ``--canary-debounce-seconds`` is always validated, even
    when canaries are disabled.  The environment variable is consulted only
    when canaries are enabled, so a stale/invalid ``CG_CANARY_DEBOUNCE_SECONDS``
    cannot stop a monitor run that is not even using canaries.
    """
    if cli_value is not None:
        return parse_canary_debounce(cli_value, "--canary-debounce-seconds")
    if enabled:
        return resolve_canary_debounce(None, env_value)
    return CANARY_DEBOUNCE_DEFAULT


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
                 entropy_threshold: float = 7.5, max_extensions: int = 3,
                 evidence_mode: str = "all", grace_seconds: float = 2.0):
        if evidence_mode not in ("all", "high_entropy",
                                 "high_entropy_grace"):
            raise ValueError(
                f"evidence_mode must be 'all', 'high_entropy' or "
                f"'high_entropy_grace', got {evidence_mode!r}"
            )
        if grace_seconds <= 0:
            raise ValueError(
                f"grace_seconds must be > 0, got {grace_seconds!r}"
            )
        self.evidence_mode = evidence_mode
        self.window_seconds = window_seconds
        self.event_threshold = event_threshold
        self.entropy_threshold = entropy_threshold
        self.max_extensions = max_extensions
        self.grace_seconds = float(grace_seconds)
        self.recent_events = deque()  # (timestamp, extension, entropy)
        # high_entropy_grace only: path -> creation timestamp, plus an
        # insertion-ordered deque used to prune the dict in O(1) amortized.
        self.created = {}
        self._created_order = deque()  # (timestamp, path)
        self._alerted = False  # latch: one alert per burst

    def record(self, extension: str, entropy, ts: float = None,
               event_kind: str = None, path: str = None):
        """entropy may be None when the file could not be read - the event
        still counts toward the rate; None entries are skipped when
        averaging entropy.

        ts is the event time in epoch seconds; it defaults to "right now"
        for live monitoring. The log analyzer passes the LOGGED event time
        instead, so replaying an old log ages events out correctly.

        event_kind and path are optional so existing callers keep working
        unchanged. They are only used by evidence_mode
        "high_entropy_grace":
          - "created": remember when the path was created; not evidence.
          - "renamed": always evidence.
          - "modified" (or None): evidence only when the path is unknown or
            was created more than grace_seconds before this event.
        """
        now = ts if ts is not None else time.time()
        if self.evidence_mode == "high_entropy_grace":
            self._prune_created(now)
            if event_kind == "created":
                if path is not None:
                    self.created[path] = now
                    self._created_order.append((now, path))
                self._trim(now)
                return self._evaluate()
            if event_kind != "renamed":
                recent_creation = (
                    path is not None
                    and path in self.created
                    and now - self.created[path] <= self.grace_seconds
                )
                if recent_creation:
                    # The file was written within the grace period of its
                    # creation - the copy signature, not attack evidence.
                    self._trim(now)
                    return self._evaluate()
        self.recent_events.append((now, extension, entropy))
        self._trim(now)
        return self._evaluate()

    def _prune_created(self, now: float):
        """Drop creation records older than grace_seconds (bounded memory)."""
        while (self._created_order
               and now - self._created_order[0][0] > self.grace_seconds):
            created_ts, path = self._created_order.popleft()
            if self.created.get(path) == created_ts:
                del self.created[path]

    def _trim(self, now: float):
        while self.recent_events and now - self.recent_events[0][0] > self.window_seconds:
            self.recent_events.popleft()

    def _evaluate(self):
        if self.evidence_mode in ("high_entropy", "high_entropy_grace"):
            return self._evaluate_high_entropy()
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

    def _evaluate_high_entropy(self):
        evidence = [e for e in self.recent_events
                    if e[2] is None or e[2] >= self.entropy_threshold]
        count = len(evidence)
        if count < self.event_threshold:
            self._alerted = False
            return None
        high = [e for e in evidence if e[2] is not None]
        if len(high) * 2 < count:
            return None
        extensions = {e[1] for e in high}
        if len(extensions) > self.max_extensions:
            return None
        if self._alerted:
            return None
        self._alerted = True
        return {"event_count": count, "window_seconds": self.window_seconds,
                "distinct_extensions": len(extensions),
                "avg_entropy": round(sum(e[2] for e in high) / len(high), 3)}


class WatchedFolderHandler(FileSystemEventHandler):
    def __init__(self, logger: ActivityLogger, tracker: SuspicionTracker,
                 folder: str = "", db_path: str = None,
                 alert_cooldown: float = 0.0,
                 alert_writer: _AlertWriter = None,
                 enable_canary: bool = False,
                 canary_debounce_seconds: float = 2.0,
                 canary_global_cooldown: float = 15.0,
                 canary_heartbeat_seconds: float = 0.0,
                 rename_burst_window_seconds: float = RENAME_BURST_WINDOW_SECONDS,
                 rename_burst_threshold: int = RENAME_BURST_THRESHOLD):
        self.logger = logger
        self.tracker = tracker
        self.folder = os.path.abspath(folder) if folder else ""
        self.db_path = db_path
        self.alert_cooldown = alert_cooldown
        self._last_alert_ts = None  # epoch seconds of last alert we emitted
        self.alert_writer = alert_writer
        self.enable_canary = enable_canary
        self.canary_debounce_seconds = float(canary_debounce_seconds)
        self.canary_global_cooldown = float(canary_global_cooldown)
        self._canary_incident_alert_id = None
        self._canary_cooldown_until = 0.0
        self._paused = threading.Event()
        # normalized canary path -> time.monotonic() of the last alert for it.
        # Per-path so two different canaries can each alert inside the window.
        self._canary_last_alert = {}
        # Normalized paths that already produced a tripwire incident.  Latched
        # until an explicit re-arm clears it: a missing/truncated decoy is
        # re-observed on every hash heartbeat, but it must never re-alert or
        # re-enqueue isolation for the same incident.
        self._canary_tripped_paths = set()
        self._canary_lock = threading.Lock()
        # path -> (size, mtime_ns) recorded right after deployment. Events
        # whose file still matches this baseline are the monitor's own
        # startup writes and must not raise a false tripwire.
        self._canary_baseline = {}
        # Hash-watchdog lifecycle.  Production enables this from main() with
        # the 3.0 s default; library/tests opt in explicitly so constructing a
        # handler never starts a background thread.
        self.canary_heartbeat_seconds = float(canary_heartbeat_seconds or 0.0)
        self._hash_stop = threading.Event()
        self._hash_thread = None
        self._canary_rearm_until = 0.0
        self._canary_suppression_seconds = CANARY_REARM_SUPPRESSION_SECONDS
        # Sliding rename-burst state (thread-safe; watchdog may call handlers
        # from more than one worker thread).
        self.rename_burst_window_seconds = float(rename_burst_window_seconds)
        self.rename_burst_threshold = int(rename_burst_threshold)
        self._rename_events = deque()
        self._rename_lock = threading.Lock()
        self._rename_burst_last_alert = 0.0
        if self.enable_canary and self.folder:
            self._deploy_canaries()

    # -- canary tripwire ---------------------------------------------------

    @staticmethod
    def _norm_path(path: str) -> str:
        """Canonical, case/absolute-separator-insensitive path key."""
        return canonical_path(path)

    def _deploy_canaries(self):
        """Arm decoy files and record their SHA-256 baselines.

        The in-memory map is the hot-path copy; when the monitor runs with a
        shared ``--db`` the same digest is also persisted in the
        ``canary_baselines`` table so a restart or the API can verify what
        was originally deployed.
        """
        try:
            baselines = deploy_canaries_with_baselines(self.folder)
        except Exception as exc:  # never let deployment stop the monitor
            print(f"  [!] Failed to deploy canary files: {exc}")
            return
        # Ignore our own just-written files for a short window.  This is the
        # same "re-arm suppression" period used after an explicit re-arm.
        self._canary_rearm_until = (
            time.monotonic() + self._canary_suppression_seconds)
        with self._canary_lock:
            self._canary_tripped_paths.clear()
        for path, digest in baselines.items():
            key = self._norm_path(str(path))
            self._canary_baseline[key] = digest
            if self.db_path and state_store is not None:
                try:
                    state_store.upsert_canary_baseline(
                        self.db_path, key, digest)
                except Exception:
                    # A DB hiccup must never prevent the decoys from arming.
                    pass
        if baselines:
            print(f"Canary tripwire: {len(baselines)} decoy file(s) armed under "
                  f"{self.folder}")

    def reload_canary_baselines(self):
        """Reload in-memory baselines after an external re-arm.

        The re-arm API is the single writer of fresh canary baselines; when a
        shared state store is configured we just re-read it instead of
        re-deploying (which would create redundant files/DB rows).
        """
        self._canary_baseline.clear()
        self._canary_last_alert.clear()
        with self._canary_lock:
            self._canary_tripped_paths.clear()
        self._canary_incident_alert_id = None
        self._canary_cooldown_until = 0.0
        self._canary_rearm_until = (
            time.monotonic() + self._canary_suppression_seconds)
        if not (self.enable_canary and self.folder):
            return
        rows = []
        if self.db_path and state_store is not None:
            try:
                rows = state_store.get_canary_baselines(self.db_path)
            except Exception:
                rows = []
        if rows:
            root_key = Path(os.path.normcase(self._norm_path(self.folder)))
            for row in rows:
                key = canonical_path(row.get("path") or "")
                if not key or not row.get("sha256"):
                    continue
                # Only re-arm decoys that belong to *this* watched root; a
                # folder removed in Settings must not keep the tripwire armed
                # from a location that is no longer protected.
                try:
                    Path(os.path.normcase(key)).relative_to(root_key)
                except (ValueError, OSError):
                    continue
                self._canary_baseline[key] = row["sha256"]
            print(f"Canary baselines reloaded: {len(self._canary_baseline)} "
                  f"decoy file(s)")
            return
        # No shared store rows yet: fall back to a local (idempotent) deploy.
        self._deploy_canaries()

    def _canary_hash(self, path: str):
        """Return the current SHA-256 of *path*, or None if unreadable."""
        try:
            return sha256_file(path)
        except OSError:
            return None

    def start_canary_heartbeat(self) -> bool:
        """Start the periodic SHA-256 decoy watchdog (idempotent)."""
        if not (self.enable_canary and self.folder):
            return False
        interval = float(self.canary_heartbeat_seconds or 0.0)
        if interval <= 0:
            return False
        if self._hash_thread is not None and self._hash_thread.is_alive():
            return True
        self._hash_stop.clear()
        self._hash_thread = threading.Thread(
            target=self._hash_heartbeat_loop,
            args=(interval,),
            name=f"canary-hash-{Path(self.folder).name or 'watched'}",
            daemon=True,
        )
        self._hash_thread.start()
        return True

    def stop_canary_heartbeat(self, timeout: float = 2.0) -> None:
        """Stop the SHA-256 watchdog thread, if running."""
        self._hash_stop.set()
        thread = self._hash_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._hash_thread = None

    def _hash_heartbeat_loop(self, interval: float) -> None:
        # Check several times per interval so a mmap write is noticed promptly
        # without busy-spinning; the SHA-256 pass itself is tiny (3 decoys).
        # Cap the tick at 250 ms so even a write that lands immediately after a
        # scan is detected comfortably inside the 3.5 s acceptance bound.
        tick = max(0.05, min(0.25, interval / 12.0))
        while not self._hash_stop.wait(tick):
            if self._paused.is_set():
                continue
            if time.monotonic() < self._canary_rearm_until:
                continue
            try:
                self._scan_canary_hashes()
            except Exception:
                # A transient sharing violation must never kill the watchdog.
                pass

    def _scan_canary_hashes(self) -> int:
        """Check every armed decoy's presence + SHA-256; alert on mismatch.

        Returns the number of decoys that fired.  The standard per-path
        debounce and global incident cooldown in ``_canary_tripwire`` merge a
        watchdog hit with an event-driven hit instead of creating duplicates.
        """
        if not (self.enable_canary and self.folder):
            return 0
        if time.monotonic() < self._canary_rearm_until:
            return 0
        fired = 0
        for key, baseline in list(self._canary_baseline.items()):
            if self._hash_stop.is_set():
                break
            try:
                stat_result = os.stat(key)
            except OSError:
                stat_result = None
            if stat_result is None or not stat_result.st_size:
                # Missing, unreadable, or truncated to zero: all are tamper.
                self._canary_tripwire(
                    "missing", key, before_hash=baseline, after_hash=None,
                    trigger_source="hash_heartbeat")
                fired += 1
                continue
            current = self._canary_hash(key)
            if current is not None and current != baseline:
                self._canary_tripwire(
                    "hash_changed", key, before_hash=baseline,
                    after_hash=current, trigger_source="hash_heartbeat")
                fired += 1
        return fired

    def _is_initial_canary_event(self, path: str) -> bool:
        """True when *path* still matches the digest we deployed at startup.

        Comparing content hashes (rather than size/mtime) means a harmless
        metadata touch or read does not trip the wire, while any real byte
        change does.
        """
        baseline = self._canary_baseline.get(self._norm_path(path))
        if baseline is None:
            return False
        current = self._canary_hash(path)
        return current is not None and current == baseline

    def _canary_debounced(self, paths) -> bool:
        """Return True when a canary event is a duplicate inside the window.

        Debouncing is per normalized canary path. The map is pruned on every
        call, so it only ever holds paths seen within the active window and
        stays bounded. A value <= 0 disables debouncing entirely.
        """
        window = self.canary_debounce_seconds
        if window <= 0:
            return False
        now = time.monotonic()
        for key, ts in list(self._canary_last_alert.items()):
            if now - ts >= window:
                del self._canary_last_alert[key]
        # Only real canary paths are tracked (a rename may also carry a
        # non-canary source/destination, which can never trip on its own).
        keys = [self._norm_path(p) for p in paths
                if p and is_canary_file(p)]
        if any(key in self._canary_last_alert for key in keys):
            return True
        for key in keys:
            self._canary_last_alert[key] = now
        return False

    def _canary_tripwire(self, event_type: str, path: str,
                         debounce_paths=None, before_hash=None,
                         after_hash=None,
                         trigger_source: str = "canary_decoy"):
        """Fire an immediate CRITICAL alert for a tampered decoy.

        ``debounce_paths`` lets a rename/move register both the source and
        destination canary paths; other events use the single ``path``.
        ``before_hash``/``after_hash`` are the SHA-256 baselines around the
        event (``after_hash`` is None for a deletion).
        """
        paths = debounce_paths if debounce_paths is not None else [path]
        store = state_store
        if self.db_path and store is None:
            try:
                import state_store as store
            except Exception:
                store = None

        keys = {self._norm_path(p) for p in paths if p and is_canary_file(p)}
        with self._canary_lock:
            # A latched decoy already produced its incident.  The heartbeat
            # keeps observing a deleted/truncated file, so this is the only
            # thing preventing an infinite stream of alerts and isolation
            # commands until the operator clicks Re-arm Decoys.
            if keys and keys.intersection(self._canary_tripped_paths):
                return
            if self._canary_debounced(paths):
                return
            # Latch before the (possibly slow) DB writes so a concurrent
            # hash-heartbeat hit cannot insert a second incident.
            self._canary_tripped_paths.update(keys)
            now = time.monotonic()
            # Global incident cooldown: additional distinct decoys inside the
            # window extend the active incident instead of raising duplicates.
            merged_id = (
                self._canary_incident_alert_id
                if (self._canary_incident_alert_id is not None
                    and now < self._canary_cooldown_until)
                else None
            )
        if merged_id is not None:
            if self.db_path and store is not None:
                try:
                    store.append_alert_affected_files(
                        self.db_path, merged_id, paths)
                except Exception:
                    pass
            print(f"[{_console_ts()}] [CANARY] {event_type.upper()} {path} "
                  f"(merged into incident {merged_id})")
            return
        print(f"[{_console_ts()}] [CANARY] {event_type.upper()} {path}")
        alert = {
            "event_count": 1,
            "window_seconds": 0,
            "distinct_extensions": 1,
            "avg_entropy": 0.0,
            "reason": "canary_tripwire",
            "severity": "CRITICAL",
            "event_type": event_type,
            "file_path": path,
            "before_hash": before_hash,
            "after_hash": after_hash,
            "trigger_source": trigger_source,
        }
        alert_id = None
        if self.db_path and store is not None:
            try:
                alert_id, _ = store.insert_alert(
                    self.db_path, self.folder, 1, 0, 1, 0.0,
                    source="canary", severity="CRITICAL",
                    event_type=event_type, file_path=path,
                    before_hash=before_hash, after_hash=after_hash,
                    trigger_source=trigger_source)
                store.append_alert_affected_files(
                    self.db_path, alert_id, paths)
            except Exception:
                alert_id = None
        # Print/notify but do not double-write when we inserted synchronously.
        if alert_id is None:
            self._maybe_alert(alert, force=True)
        if alert_id is not None:
            self._canary_incident_alert_id = alert_id
            self._canary_cooldown_until = now + self.canary_global_cooldown
            try:
                state_store.set_backup_lock(
                    self.db_path, True, "canary_tripwire")
                state_store.heartbeat(
                    self.db_path, CANARY_COMPONENT, "tripped")
                if state_store.get_auto_isolate_on_canary(self.db_path):
                    import command_worker as cw
                    network_config = get_network_config()
                    mode = network_config.get("network_isolation_mode", "live")
                    auto_allowed = bool(
                        network_config.get("auto_isolate_network", True))
                    if not auto_allowed:
                        print(f"[{_console_ts()}] [CANARY] auto-isolate "
                              f"disabled by network policy")
                    elif mode == "simulated" or cw.is_admin():
                        # Simulated mode is safe without elevation: the worker
                        # records a dry-run command and never touches netsh.
                        state_store.insert_command(
                            self.db_path, "disconnect_computer",
                            {"reason": "canary_tripwire"})
                    else:
                        # Live mode without elevation: never queue a
                        # destructive isolation for a process that could not
                        # perform it. Record the admin-required warning.
                        try:
                            state_store.set_setting(
                                self.db_path,
                                "canary_admin_required_warning",
                                str(time.time()))
                        except Exception:
                            pass
                        print(f"[{_console_ts()}] [CANARY] auto-isolate skipped: "
                              f"administrator rights required")
            except Exception:
                pass

    # -- rename-burst heuristic -------------------------------------------

    @staticmethod
    def _is_benign_atomic_save(src: str, dest: str) -> bool:
        """True for Office/browser/editor atomic-save rename patterns."""
        try:
            src_path = Path(src)
            dest_path = Path(dest)
            src_name = src_path.name.lower()
            dest_name = dest_path.name.lower()
        except (TypeError, ValueError):
            return True
        # Office lock files and temp siblings must never contribute.
        if src_name.startswith("~$") or dest_name.startswith("~$"):
            return True
        src_ext = src_path.suffix.lower()
        dest_ext = dest_path.suffix.lower()
        if src_ext in BENIGN_RENAME_SUFFIXES:
            return True
        if dest_ext in BENIGN_RENAME_SUFFIXES:
            return True
        # A same-extension rename is not encryption (case-only, move, etc.).
        if src_ext == dest_ext:
            return True
        if not dest_ext:
            return True
        # A rename *into* a normal business extension is an ordinary save.
        if dest_ext in BENIGN_FILE_EXTENSIONS:
            return True
        return False

    def _record_rename_burst(self, src: str, dest: str):
        """Track suspicious extension-changing renames in a sliding window.

        Returns an alert dict when the burst threshold is crossed, otherwise
        None.  Benign Office/browser atomic saves are excluded before they
        ever enter the deque, keeping false positives at zero.
        """
        if not self.rename_burst_threshold or self.rename_burst_window_seconds <= 0:
            return None
        if self._is_benign_atomic_save(src, dest):
            return None
        now = time.monotonic()
        cutoff = now - self.rename_burst_window_seconds
        with self._rename_lock:
            while self._rename_events and self._rename_events[0][0] < cutoff:
                self._rename_events.popleft()
            self._rename_events.append((now, self._norm_path(src)))
            distinct = {path for _ts, path in self._rename_events}
            if len(distinct) < self.rename_burst_threshold:
                return None
            # One alert per burst; reset so the next burst needs fresh files.
            paths = list(distinct)
            self._rename_events.clear()
            if (self._rename_burst_last_alert
                    and now - self._rename_burst_last_alert
                    < self.canary_global_cooldown):
                return None
            self._rename_burst_last_alert = now
        return {
            "event_count": len(paths),
            "window_seconds": int(self.rename_burst_window_seconds),
            "distinct_extensions": len({Path(p).suffix.lower() for p in paths}),
            "avg_entropy": 0.0,
            "reason": "rename_burst",
            "severity": "CRITICAL",
            "event_type": "rename_burst",
            "file_path": paths[0] if paths else "",
            "trigger_source": "rename_burst",
            "_paths": paths,
        }

    def _rename_burst_alert(self, alert) -> None:
        """Persist a rename-burst incident and engage backup containment."""
        paths = alert.pop("_paths", [])
        print(f"[{_console_ts()}] [RENAME-BURST] {alert['event_count']} "
              f"distinct files changed to suspicious extensions within "
              f"{self.rename_burst_window_seconds:g}s")
        store = state_store
        if self.db_path and store is None:
            try:
                import state_store as store
            except Exception:
                store = None
        alert_id = None
        if self.db_path and store is not None:
            try:
                alert_id, _ = store.insert_alert(
                    self.db_path, self.folder, alert["event_count"],
                    alert["window_seconds"], alert["distinct_extensions"],
                    alert["avg_entropy"], source="behavioral",
                    severity="CRITICAL", event_type="rename_burst",
                    file_path=alert["file_path"],
                    trigger_source="rename_burst")
                store.append_alert_affected_files(
                    self.db_path, alert_id, paths)
                store.set_backup_lock(
                    self.db_path, True, "rename_burst")
            except Exception:
                alert_id = None
        if alert_id is None:
            self._maybe_alert(dict(alert), force=True)

    def set_paused(self, paused):
        if paused:
            self._paused.set()
        else:
            if self._paused.is_set():
                try:
                    self.tracker.recent_events.clear()
                    self.tracker.created.clear()
                    self.tracker._created_order.clear()
                except Exception:
                    pass
            self._paused.clear()

    def on_created(self, event):
        if self._paused.is_set():
            return
        if event.is_directory:
            return
        self._handle("created", event.src_path)

    def on_modified(self, event):
        if self._paused.is_set():
            return
        if event.is_directory:
            return
        self._handle("modified", event.src_path)

    def on_moved(self, event):
        if self._paused.is_set():
            return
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

        # A canary being renamed/moved (or another file renamed onto a canary
        # name) is unambiguous tampering: alert immediately, no burst needed.
        if self.enable_canary and (
                is_canary_file(event.src_path)
                or is_canary_file(event.dest_path)):
            # Attribute the trip to the decoy itself: the source when the
            # decoy was renamed, or the destination when another file was
            # renamed onto a decoy name.
            canary_path = (event.src_path if is_canary_file(event.src_path)
                           else event.dest_path)
            before = self._canary_baseline.get(
                self._norm_path(canary_path))
            after = self._canary_hash(event.dest_path)
            if after is None:
                after = self._canary_hash(event.src_path)
            self._canary_tripwire(
                "renamed", canary_path,
                debounce_paths=[event.src_path, event.dest_path],
                before_hash=before, after_hash=after)
            return

        burst = self._record_rename_burst(
            event.src_path, event.dest_path)
        if burst is not None:
            self._rename_burst_alert(burst)
            return

        ext = os.path.splitext(event.dest_path)[1].lower() or "(none)"
        # Always record, even when the entropy read failed: the rename itself
        # is a rate signal, and _evaluate averages only over scored events.
        self._maybe_alert(self.tracker.record(
            ext, entropy, event_kind="renamed", path=event.dest_path))

    def on_deleted(self, event):
        if self._paused.is_set():
            return
        if event.is_directory:
            return
        self.logger.log("deleted", event.src_path)
        print(f"[{_console_ts()}] [DELETE] {event.src_path}")
        # Deleting a decoy is never legitimate: trip the wire immediately.
        if self.enable_canary and is_canary_file(event.src_path):
            before = self._canary_baseline.get(
                self._norm_path(event.src_path))
            self._canary_tripwire(
                "deleted", event.src_path,
                before_hash=before, after_hash=None)

    def _handle(self, event_type: str, path: str):
        if self._paused.is_set():
            return
        sample = read_sample(path)
        entropy = calculate_entropy(sample) if sample else None
        self.logger.log(event_type, path, entropy)

        ext = os.path.splitext(path)[1].lower() or "(none)"
        entropy_str = f"{entropy:.2f}" if entropy is not None else "n/a"
        print(f"[{_console_ts()}] [{event_type.upper()}] {path}  "
              f"entropy={entropy_str}")

        # Canary decoys bypass the burst/entropy thresholds entirely.  The
        # monitor's own deployment writes are recognised by their unchanged
        # SHA-256 baseline and ignored; a metadata-only touch also leaves the
        # digest unchanged, so only a real content change trips the wire.
        if self.enable_canary and is_canary_file(path):
            if not self._is_initial_canary_event(path):
                key = self._norm_path(path)
                before = self._canary_baseline.get(key)
                after = self._canary_hash(path)
                self._canary_tripwire(
                    event_type, path,
                    before_hash=before, after_hash=after)
            return

        # Always record, even when the entropy read failed (file already
        # renamed or locked): the change still counts toward the rate.
        self._maybe_alert(self.tracker.record(
            ext, entropy, event_kind=event_type, path=path))

    def _maybe_alert(self, alert, force: bool = False, persist: bool = True):
        if not alert:
            return
        now = time.time()
        if (not force and self.alert_cooldown and self._last_alert_ts is not None
                and now - self._last_alert_ts < self.alert_cooldown):
            # Cooldown after a recent alert: one alert per burst is enough.
            # Suppress the duplicate banner and (with --db) the duplicate DB row.
            return
        if not force:
            # Canary alerts (force=True) must not arm the behaviour cooldown:
            # a real behaviour alert after a canary trip must still be emitted.
            self._last_alert_ts = now
        print("\n" + "=" * 60)
        print(f"[{datetime.now().isoformat(timespec='seconds')}] "
              f"POSSIBLE RANSOMWARE-LIKE ACTIVITY DETECTED")
        if alert.get("reason"):
            print(f"  reason: {alert['reason']}")
        print(f"  {alert['event_count']} file changes in "
              f"{alert['window_seconds']}s")
        print(f"  touching only {alert['distinct_extensions']} "
              f"distinct file type(s)")
        print(f"  average write entropy: {alert['avg_entropy']}")
        print("=" * 60 + "\n")
        if persist and self.db_path and self.alert_writer is not None:
            # Non-blocking: enqueue; a background thread writes to SQLite.
            source = ("canary" if alert.get("reason") == "canary_tripwire"
                      else "behavioral")
            extra = {}
            if alert.get("trigger_source"):
                extra["trigger_source"] = alert["trigger_source"]
            if alert.get("severity"):
                extra["severity"] = alert["severity"]
            if alert.get("event_type"):
                extra["event_type"] = alert["event_type"]
            if alert.get("file_path"):
                extra["file_path"] = alert["file_path"]
            if source == "canary":
                extra.update({
                    "severity": alert.get("severity", "CRITICAL"),
                    "event_type": alert.get("event_type"),
                    "file_path": alert.get("file_path"),
                    "before_hash": alert.get("before_hash"),
                    "after_hash": alert.get("after_hash"),
                })
            self.alert_writer.enqueue(
                self.folder,
                alert["event_count"], alert["window_seconds"],
                alert["distinct_extensions"], alert["avg_entropy"],
                source,
                **extra,
            )
        # This is the hook point for Objective 3 (alert & isolation):
        # call your alert/notification code and network-isolation
        # code from right here once those pieces exist.


CANARY_COMPONENT = "canary_tripwire"


def _as_handler_list(handler) -> list:
    """Normalize a single handler or an iterable of handlers."""
    if handler is None:
        return []
    if isinstance(handler, (list, tuple, set)):
        return list(handler)
    return [handler]


def canary_heartbeat_state(handler) -> str:
    """Return 'armed' while at least one deployed decoy is still on disk.

    ``handler`` may be a single handler or a list of handlers (one per
    watched root); the state is armed when any root still has a decoy.
    """
    baselines = {}
    for item in _as_handler_list(handler):
        baselines.update(getattr(item, "_canary_baseline", None) or {})
    if not baselines:
        return "disabled"
    return "armed" if any(os.path.exists(path) for path in baselines) else "disabled"


def write_canary_heartbeat(db_path, handler) -> None:
    """Heartbeat the canary_tripwire component; no-op when canaries are off."""
    handlers = _as_handler_list(handler)
    if not any(getattr(item, "enable_canary", False) for item in handlers):
        return
    try:
        state_store.heartbeat(
            db_path, CANARY_COMPONENT, canary_heartbeat_state(handlers)
        )
    except Exception:
        # Same policy as the file_monitor heartbeat: never crash the monitor.
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - file activity monitor prototype"
    )
    parser.add_argument("folder", nargs="?", default=None,
                        help=f"Folder to watch (default: configured watched "
                             f"folders, currently {WATCHED_FOLDER})")
    parser.add_argument("--watched", action="append", default=None,
                        metavar="FOLDER",
                        help="Folder to watch. Repeat to watch multiple "
                             "folders (default: all configured watched folders).")
    parser.add_argument("--log", default=str(WATCHED_FOLDER.parent / "activity_log.csv"),
                         help=f"CSV file to write events to (default: {WATCHED_FOLDER.parent / 'activity_log.csv'})")
    parser.add_argument("--window", type=int, default=10,
                         help="Suspicion scoring window in seconds")
    parser.add_argument("--event-threshold", type=int, default=15,
                         help="Events in window to trigger evaluation")
    parser.add_argument("--entropy-threshold", type=float, default=7.5,
                        help="Average entropy (0-8) considered high")
    parser.add_argument("--max-extensions", type=int, default=3,
                        help="Alert only if this many or fewer distinct file "
                             "types were touched in the window")
    parser.add_argument("--evidence-mode",
                        choices=["all", "high_entropy",
                                 "high_entropy_grace"],
                        default=None,
                        help="Experimental. 'high_entropy' counts only "
                             "unreadable or high-entropy events as evidence. "
                             "'high_entropy_grace' also ignores MODIFIED "
                             "events on paths created within --grace-seconds. "
                             "If omitted, CG_EVIDENCE_MODE is used, else "
                             "'all'.")
    parser.add_argument("--grace-seconds", type=float, default=None,
                        help="Grace period in seconds for evidence mode "
                             "high_entropy_grace (default: 2.0).")
    parser.add_argument("--db", default=None,
                        help="Optional SQLite state store path. When given, "
                             "each alert is written to the alerts table and "
                             "a heartbeat is sent. When omitted, behavior is "
                             "identical to running without this flag.")
    parser.add_argument("--alert-cooldown", type=float, default=None,
                        help="Seconds to wait before emitting another alert "
                             "after one has fired (one alert per burst is "
                             "already enforced by the detection latch). "
                             "Default 30s when --db is given, 0s otherwise.")
    parser.add_argument("--enable-canary", action="store_true", default=False,
                        help="Arm canary decoy files in the watched folder and "
                             "alert immediately when one is modified, renamed, "
                             "or deleted. Also enabled by CG_ENABLE_CANARY.")
    parser.add_argument("--canary-debounce-seconds", type=str, default=None,
                        help="Per-canary alert debounce window in seconds "
                             "(default: 2.0; 0 disables). Also overridable "
                             "with CG_CANARY_DEBOUNCE_SECONDS.")
    parser.add_argument("--canary-global-cooldown-seconds", type=float,
                        default=None,
                        help="Global canary incident cooldown in seconds "
                             "(default: 15.0; 0 disables). Also overridable "
                             "with CG_CANARY_GLOBAL_COOLDOWN_SECONDS.")
    parser.add_argument("--canary-heartbeat-seconds", type=str, default=None,
                        help="Periodic decoy SHA-256 watchdog interval in "
                             "seconds (default: 3.0; allowed 2.0-5.0). Also "
                             "overridable with CG_CANARY_HEARTBEAT_SECONDS.")
    args = parser.parse_args(argv)
    enable_canary = (
        args.enable_canary
        or os.environ.get("CG_ENABLE_CANARY", "").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    try:
        canary_debounce_seconds = resolve_canary_debounce_setting(
            args.canary_debounce_seconds,
            os.environ.get("CG_CANARY_DEBOUNCE_SECONDS"),
            enable_canary,
        )
    except ValueError as exc:
        parser.error(str(exc))
    canary_global_cooldown = args.canary_global_cooldown_seconds
    if canary_global_cooldown is None:
        raw_cd = os.environ.get("CG_CANARY_GLOBAL_COOLDOWN_SECONDS")
        try:
            canary_global_cooldown = float(raw_cd) if raw_cd is not None else 15.0
        except (TypeError, ValueError):
            canary_global_cooldown = 15.0
    if canary_global_cooldown < 0:
        parser.error("--canary-global-cooldown-seconds must be >= 0")
    try:
        canary_heartbeat_seconds = resolve_canary_heartbeat(
            args.canary_heartbeat_seconds,
            os.environ.get("CG_CANARY_HEARTBEAT_SECONDS"),
        )
    except ValueError as exc:
        parser.error(str(exc))

    evidence_mode = args.evidence_mode or os.environ.get(
        "CG_EVIDENCE_MODE", "all"
    )
    grace_seconds = 2.0 if args.grace_seconds is None else args.grace_seconds

    if args.watched:
        watched_folders = [Path(p) for p in args.watched if str(p).strip()]
    elif args.folder:
        watched_folders = [Path(args.folder)]
    else:
        watched_folders = list(get_watched_folders())
    if not watched_folders:
        watched_folders = list(get_watched_folders())

    # Do not create missing roots here: a folder that vanished (a disconnected
    # drive, a renamed share) must stay visible as missing in Settings while
    # the remaining roots are monitored normally.
    watched_folders = existing_watched_folders(watched_folders)
    if not watched_folders:
        print("WARNING: no configured watched folder exists; monitor is idle.")

    # Optional state store. Imported here (not at module top) so that
    # running without --db behaves exactly as before.  Declared global so
    # _maybe_alert (a different scope) can write alerts / heartbeats.
    global state_store
    alert_writer = None
    if args.db:
        import state_store  # noqa: WPS433 (optional, only used with --db)
        state_store.init_db(args.db)
        alert_writer = _AlertWriter(args.db)

    if args.alert_cooldown is None:
        alert_cooldown = 30.0 if args.db else 0.0
    else:
        alert_cooldown = args.alert_cooldown

    logger = ActivityLogger(args.log)
    handlers = []
    observer = Observer()
    for folder in watched_folders:
        tracker = SuspicionTracker(
            window_seconds=args.window,
            event_threshold=args.event_threshold,
            entropy_threshold=args.entropy_threshold,
            max_extensions=args.max_extensions,
            evidence_mode=evidence_mode,
            grace_seconds=grace_seconds,
        )
        handler = WatchedFolderHandler(
            logger, tracker,
            folder=str(folder),
            db_path=args.db,
            alert_cooldown=alert_cooldown,
            alert_writer=alert_writer,
            enable_canary=enable_canary,
            canary_debounce_seconds=canary_debounce_seconds,
            canary_global_cooldown=canary_global_cooldown,
            canary_heartbeat_seconds=canary_heartbeat_seconds,
        )
        handlers.append(handler)
        observer.schedule(handler, str(folder), recursive=True)
    observer.start()

    # Start the periodic SHA-256 decoy watchdog.  It is deliberately enabled
    # only when canaries are armed so normal library use never spawns a
    # background thread.
    for handler in handlers:
        handler.start_canary_heartbeat()

    # Emit the canary heartbeat once at startup, after deployment. Only when
    # canaries are enabled and a shared DB is in use.
    if args.db and state_store is not None:
        write_canary_heartbeat(args.db, handlers)

    for folder in watched_folders:
        print(f"Watching: {os.path.abspath(str(folder))}")
    if enable_canary:
        debounce_note = (f"{canary_debounce_seconds:g}s"
                         if canary_debounce_seconds > 0 else "off")
        print(f"Canary tripwire: enabled (decoy files armed; "
              f"debounce {debounce_note})")
    if evidence_mode == "high_entropy_grace":
        print(f"Evidence mode: high_entropy_grace "
              f"(grace {grace_seconds} s)")
    elif evidence_mode != "all":
        print(f"Evidence mode: {evidence_mode}")
    print(f"Logging to: {args.log}")
    print("Press Ctrl+C to stop.\n")

    last_heartbeat = 0.0
    heartbeat_interval = 5.0  # seconds
    try:
        while True:
            time.sleep(1)
            if args.db and state_store is not None:
                try:
                    _st = state_store.get_protection_state(args.db)
                    paused = bool(_st.get("paused"))
                    for handler in handlers:
                        handler.set_paused(paused)
                except Exception:
                    pass
                now_ts = time.time()
                if now_ts - last_heartbeat >= heartbeat_interval:
                    state_store.heartbeat(args.db, "file_monitor", "monitoring")
                    write_canary_heartbeat(args.db, handlers)
                    last_heartbeat = now_ts
                nonce = state_store.get_setting(
                    args.db, "canary_rearm_nonce", "") or ""
                if nonce:
                    for handler in handlers:
                        if nonce != getattr(handler, "_canary_rearm_nonce", ""):
                            handler._canary_rearm_nonce = nonce
                            handler.reload_canary_baselines()
    except KeyboardInterrupt:
        print("\nStopping monitor...")
    finally:
        for handler in handlers:
            try:
                handler.stop_canary_heartbeat()
            except Exception:
                pass
        if alert_writer is not None:
            try:
                alert_writer.close()
            except Exception:
                pass
        if args.db and state_store is not None:
            try:
                state_store.heartbeat(args.db, "file_monitor", "stopped")
            except Exception:
                pass
        observer.stop()
        observer.join()
        logger.close()


if __name__ == "__main__":
    main()
