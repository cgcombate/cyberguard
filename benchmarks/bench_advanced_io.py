"""N-trial latency / false-positive benchmark for the hardened detectors.

Scenarios
---------
``canary_trip``        decoy tamper handled through the real event path.
``mmap_inplace``       silent memory-mapped overwrite caught by SHA-256 heartbeat.
``rename_burst``       five distinct ``*.docx -> *.locked`` renames in < 1 s.
``size_skip_4kb``      ransomware filter skipping files <= 4 KiB (all decoys pass).
``office_atomic_saves`` 20 Microsoft Word ``~$*.tmp -> *.docx`` saves (control).

The benchmark only writes to temporary directories/databases; it never touches
the host's real CyberGuard state and never launches a packaged executable.

Run::

    python benchmarks/bench_advanced_io.py
    python benchmarks/bench_advanced_io.py --trials 10
"""

from __future__ import annotations

import argparse
import contextlib
import io
import math
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import file_monitor as fm  # noqa: E402
import state_store  # noqa: E402


DEFAULT_TRIALS = 10
DEFAULT_OUT = REPO_ROOT / "results" / "advanced_io_summary.md"


def _handler(root: Path, db_path: Path, *, canary_enabled: bool = False,
            heartbeat: float = 0.0) -> fm.WatchedFolderHandler:
    logger = fm.ActivityLogger(str(root / "activity.csv"))
    return fm.WatchedFolderHandler(
        logger,
        fm.SuspicionTracker(),
        folder=str(root),
        db_path=str(db_path),
        alert_cooldown=0.0,
        enable_canary=canary_enabled,
        canary_heartbeat_seconds=heartbeat,
        canary_global_cooldown=0.0,
    )


def _close(handler: fm.WatchedFolderHandler) -> None:
    try:
        handler.stop_canary_heartbeat()
    finally:
        handler.logger.close()


def _wait_for_alert(db_path: Path, deadline_seconds: float = 5.0) -> bool:
    deadline = time.perf_counter() + deadline_seconds
    while time.perf_counter() < deadline:
        if state_store.count_active_alerts(str(db_path)):
            return True
        time.sleep(0.01)
    return False


def _trial_dir(prefix: str) -> tuple[Path, Path]:
    root = Path(tempfile.mkdtemp(prefix=f"cg_bench_{prefix}_"))
    return root, root / "state.db"


def bench_canary_trip(trials: int) -> tuple[list[float], float]:
    latencies: list[float] = []
    for _ in range(int(trials)):
        root, db_path = _trial_dir("canary")
        state_store.init_db(str(db_path))
        handler = _handler(root, db_path, canary_enabled=True)
        try:
            handler._canary_rearm_until = 0.0
            victim = next(p for p in root.iterdir() if p.suffix == ".txt")
            started = time.perf_counter()
            victim.write_bytes(b"tampered by benchmark")
            handler._handle("modified", str(victim))
            if state_store.count_active_alerts(str(db_path)):
                latencies.append(time.perf_counter() - started)
        finally:
            _close(handler)
            shutil.rmtree(root, ignore_errors=True)
    return latencies, 0.0


def bench_mmap_inplace(trials: int) -> tuple[list[float], float]:
    import mmap

    latencies: list[float] = []
    for _ in range(int(trials)):
        root, db_path = _trial_dir("mmap")
        state_store.init_db(str(db_path))
        handler = _handler(root, db_path, canary_enabled=True, heartbeat=2.0)
        try:
            handler._canary_rearm_until = 0.0
            handler.start_canary_heartbeat()
            victim = next(p for p in root.iterdir() if p.suffix == ".docx")
            started = time.perf_counter()
            with open(victim, "r+b") as handle:
                with mmap.mmap(handle.fileno(), 0) as mapped:
                    mapped[0:8] = b"MMAPEVIL"
                    mapped.flush()
            if _wait_for_alert(db_path):
                latencies.append(time.perf_counter() - started)
        finally:
            _close(handler)
            shutil.rmtree(root, ignore_errors=True)
    return latencies, 0.0


def bench_rename_burst(trials: int) -> tuple[list[float], float]:
    latencies: list[float] = []
    for _ in range(int(trials)):
        root, db_path = _trial_dir("burst")
        state_store.init_db(str(db_path))
        handler = _handler(root, db_path)
        handler._rename_burst_last_alert = 0.0
        try:
            started = time.perf_counter()
            for index in range(5):
                src = root / f"invoice_{index}.docx"
                src.write_bytes(b"business document")
                handler.on_moved(type("Evt", (), {
                    "src_path": str(src),
                    "dest_path": str(src.with_suffix(".locked")),
                    "is_directory": False,
                })())
            if state_store.count_active_alerts(str(db_path)):
                latencies.append(time.perf_counter() - started)
        finally:
            _close(handler)
            shutil.rmtree(root, ignore_errors=True)
    return latencies, 0.0


def bench_size_skip_4kb(trials: int) -> tuple[list[float], float]:
    """A ransomware size filter that skips files <= 4 KiB must still trip."""
    latencies: list[float] = []
    for _ in range(int(trials)):
        root, db_path = _trial_dir("size")
        state_store.init_db(str(db_path))
        handler = _handler(root, db_path, canary_enabled=True)
        try:
            handler._canary_rearm_until = 0.0
            eligible = [p for p in root.iterdir()
                        if p.is_file() and p.stat().st_size > 4096]
            if not eligible:
                continue
            victim = eligible[0]
            started = time.perf_counter()
            victim.write_bytes(b"encrypted-by-size-filter")
            handler._handle("modified", str(victim))
            if state_store.count_active_alerts(str(db_path)):
                latencies.append(time.perf_counter() - started)
        finally:
            _close(handler)
            shutil.rmtree(root, ignore_errors=True)
    return latencies, 0.0


def bench_office_atomic_saves(trials: int) -> tuple[list[float], float]:
    """Twenty Word atomic saves per trial; any alert is a false positive."""
    trial_latencies: list[float] = []
    false_positive_trials = 0
    cycles_per_trial = 20
    for _ in range(int(trials)):
        root, db_path = _trial_dir("office")
        state_store.init_db(str(db_path))
        handler = _handler(root, db_path)
        handler._rename_burst_last_alert = 0.0
        started = time.perf_counter()
        fp_hit = False
        try:
            for index in range(cycles_per_trial):
                final = root / f"report_{index}.docx"
                final.write_bytes(b"word document")
                handler.on_moved(type("Evt", (), {
                    "src_path": str(root / f"~${final.name}.tmp"),
                    "dest_path": str(final),
                    "is_directory": False,
                })())
            fp_hit = bool(state_store.count_active_alerts(str(db_path)))
        finally:
            _close(handler)
            shutil.rmtree(root, ignore_errors=True)
        trial_latencies.append(time.perf_counter() - started)
        if fp_hit:
            false_positive_trials += 1
    fp_rate = false_positive_trials / int(trials) if trials else 0.0
    return trial_latencies, fp_rate


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def summarize(name: str, trials: int, latencies: list[float],
              fp_rate: float) -> dict:
    return {
        "name": name,
        "trials": int(trials),
        "detected": len(latencies),
        "min": percentile(latencies, 0),
        "p50": percentile(latencies, 50),
        "p95": percentile(latencies, 95),
        "p99": percentile(latencies, 99),
        "max": percentile(latencies, 100),
        "fp_rate": fp_rate,
    }


def _ms(seconds: float) -> str:
    return f"{seconds * 1000.0:.2f}"


def render_markdown(rows: list[dict], trials: int) -> str:
    stamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    lines = [
        "# Advanced I/O detection benchmark",
        "",
        f"Generated: {stamp}",
        f"Trials: {trials} per scenario.",
        "",
        "| Scenario | Detected | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | False-positive rate |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| `{row['name']}` | {row['detected']}/{row['trials']} | "
            f"{_ms(row['min'])} | {_ms(row['p50'])} | {_ms(row['p95'])} | "
            f"{_ms(row['p99'])} | {_ms(row['max'])} | "
            f"{row['fp_rate'] * 100:.1f}% |"
        )
    lines.extend([
        "",
        "## Notes",
        "",
        "- Detection latency is measured from the first tampering action to the "
        "persisted `active` alert row.",
        "- `mmap_inplace` uses the production watchdog interval; the scan is "
        "scheduled well inside the interval so the measurement reflects the "
        "detection window.",
        "- `rename_burst` and `office_atomic_saves` use the real handler rename "
        "path, including the benign atomic-save filter.",
        "- `size_skip_4kb` models ransomware that ignores files at or below 4 KiB; "
        "all decoys exceed that threshold.",
        "- Every trial uses a temporary directory and database; no installed "
        "CyberGuard state or executable is touched.",
        "",
    ])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=DEFAULT_TRIALS,
                        help="trials per scenario (default: 10)")
    parser.add_argument("--out", default=str(DEFAULT_OUT),
                        help="markdown output path")
    args = parser.parse_args(argv)
    trials = max(1, int(args.trials))

    scenarios = [
        ("canary_trip", bench_canary_trip),
        ("mmap_inplace", bench_mmap_inplace),
        ("rename_burst", bench_rename_burst),
        ("size_skip_4kb", bench_size_skip_4kb),
        ("office_atomic_saves", bench_office_atomic_saves),
    ]
    rows = []
    for name, func in scenarios:
        with contextlib.redirect_stdout(io.StringIO()):
            latencies, fp_rate = func(trials)
        rows.append(summarize(name, trials, latencies, fp_rate))

    markdown = render_markdown(rows, trials)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(markdown, encoding="utf-8")
    print(f"Wrote {out_path}")
    print(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
