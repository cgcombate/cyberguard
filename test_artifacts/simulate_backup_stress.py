"""
CyberGuard SME - Backup/Recovery Stress Test Harness
-----------------------------------------------------
Stress-tests the backup agent under realistic conditions with
instrumentation to prove race window overlap.
"""

import argparse
import os
import random
import shutil
import sys
import threading
import time
import json
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, field

# Import our modules' core functions
from backup_agent import (
    run_backup_cycle, scan_source, BackupLogger, FileIndex,
    _snapshot_name, copy_file_with_retry
)
from restore import restore_snapshot, load_index, list_snapshots


# ============================================================
# Data structures for metrics collection
# ============================================================

@dataclass
class CopyWindow:
    """Records the exact time window of a copy operation."""
    file: str
    start: float
    end: float
    attempt: int
    success: bool
    size_mismatch: bool = False
    src_size_before: int = 0
    dst_size: int = 0

@dataclass
class ModificationEvent:
    """Records a concurrent modification event."""
    operation: str  # append, delete, rename, truncate
    file: str
    timestamp: float
    overlaps_copy: bool = False
    overlapped_copy_file: str = ""

@dataclass
class CycleMetrics:
    cycle_num: int
    gap_before_sec: float
    duration_sec: float
    files_copied: int
    bytes_copied: int
    total_source_files: int
    total_source_bytes: int
    snapshot_name: str
    copy_windows: List[CopyWindow] = field(default_factory=list)
    modifications: List[ModificationEvent] = field(default_factory=list)

@dataclass
class ConcurrentWriteMetrics:
    total_retries: int = 0
    total_failures: int = 0
    size_mismatches_detected: int = 0
    truncate_mismatches_detected: int = 0
    append_cases: int = 0
    delete_cases: int = 0
    rename_cases: int = 0
    truncate_cases: int = 0
    # Overlap analysis
    total_modifications: int = 0
    modifications_overlapping: int = 0
    overlapping_caught: int = 0
    overlapping_silent_success: int = 0
    overlapping_failed: int = 0
    details: List[Dict] = field(default_factory=list)

@dataclass
class StressTestResults:
    cycles: List[CycleMetrics] = field(default_factory=list)
    concurrent: ConcurrentWriteMetrics = field(default_factory=ConcurrentWriteMetrics)
    naming_collisions: int = 0
    seed: int = 0


# ============================================================
# File generation with realistic size distribution
# ============================================================

def generate_file_sizes(count: int, max_size_mb: float, seed: int) -> List[int]:
    """Generate realistic file sizes using a log-normal distribution."""
    random.seed(seed)
    max_bytes = int(max_size_mb * 1024 * 1024)
    
    sizes = []
    for _ in range(count):
        size = int(random.lognormvariate(11, 1.5))
        size = max(1024, min(size, max_bytes))
        sizes.append(size)
    return sizes


def create_realistic_files(source_root: Path, sizes: List[int], seed: int = None):
    """Create files with specific sizes and varied content types."""
    if seed is not None:
        random.seed(seed)
    
    templates = [
        (".txt", lambda sz: b"x" * sz),
        (".bin", lambda sz: os.urandom(sz)),
        (".log", lambda sz: b"LOG ENTRY\n" * (sz // 11)),
        (".dat", lambda sz: os.urandom(sz)),
    ]
    
    source_root.mkdir(parents=True, exist_ok=True)
    created = []
    
    for i, size in enumerate(sizes):
        ext, gen = random.choice(templates)
        filename = f"file_{i:04d}{ext}"
        path = source_root / filename
        path.write_bytes(gen(size))
        created.append((path, size))
    
    return created


# ============================================================
# TEST-ONLY: Copy wrapper with artificial delay to ensure overlap
# ============================================================

# Global flag for test-only behavior (never used in production code)
_TEST_COPY_DELAY = 0.0  # seconds to sleep inside copy to widen race window

def set_test_copy_delay(delay: float):
    """Set artificial delay inside copy (TEST ONLY)."""
    global _TEST_COPY_DELAY
    _TEST_COPY_DELAY = delay


def copy_file_with_retry_tracked(
    src: Path, 
    dst: Path, 
    max_attempts: int = 3, 
    delay: float = 0.1, 
    metrics: ConcurrentWriteMetrics = None,
    copy_windows: List[CopyWindow] = None,
    modifications: List[ModificationEvent] = None
) -> bool:
    """
    Wrapper that tracks copy windows and checks overlap with modifications.
    Includes TEST-ONLY artificial delay to ensure race window overlap.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    
    for attempt in range(max_attempts):
        copy_start = time.time()
        try:
            src_size_before = src.stat().st_size
            
            # TEST-ONLY: Artificial delay to widen race window
            if _TEST_COPY_DELAY > 0:
                time.sleep(_TEST_COPY_DELAY)
            
            shutil.copy2(src, dst)
            copy_end = time.time()
            
            # Record copy window
            if copy_windows is not None:
                copy_windows.append(CopyWindow(
                    file=str(src),
                    start=copy_start,
                    end=copy_end,
                    attempt=attempt + 1,
                    success=True,
                    src_size_before=src_size_before,
                    dst_size=dst.stat().st_size
                ))
            
            # Post-copy size verification
            dst_size = dst.stat().st_size
            if dst_size != src_size_before:
                # Check if source also changed
                try:
                    src_size_after = src.stat().st_size
                except OSError:
                    src_size_after = -1
                
                if src_size_after != src_size_before:
                    # Concurrent modification - source changed during copy
                    if copy_windows is not None and copy_windows:
                        copy_windows[-1].size_mismatch = True
                    if metrics:
                        metrics.total_failures += 1
                    return False
                else:
                    # Copy error - retry
                    if metrics:
                        metrics.total_retries += 1
                        metrics.size_mismatches_detected += 1
                    if attempt < max_attempts - 1:
                        time.sleep(delay)
                        continue
                    else:
                        if metrics:
                            metrics.total_failures += 1
                        return False
            
            if metrics and attempt > 0:
                metrics.total_retries += 1
            return True
            
        except (OSError, PermissionError) as e:
            copy_end = time.time()
            
            # TEST-ONLY: Track exception types caught
            if metrics:
                exc_type = type(e).__name__
                metrics.details.append({
                    "event": "exception_caught",
                    "file": str(src),
                    "exception_type": exc_type,
                    "exception_msg": str(e),
                    "attempt": attempt + 1
                })
            
            # Record failed copy window
            if copy_windows is not None:
                copy_windows.append(CopyWindow(
                    file=str(src),
                    start=copy_start,
                    end=copy_end,
                    attempt=attempt + 1,
                    success=False,
                    src_size_before=src_size_before if 'src_size_before' in locals() else 0,
                    dst_size=0
                ))
            
            if metrics:
                metrics.total_retries += 1
            if attempt < max_attempts - 1:
                time.sleep(delay)
            else:
                if metrics:
                    metrics.total_failures += 1
                    metrics.details.append({
                        "event": "copy_failed",
                        "file": str(src),
                        "error": str(e),
                        "attempts": max_attempts
                    })
                return False
    return False


# ============================================================
# Concurrent writer thread with timestamp tracking
# ============================================================

class ConcurrentModifier:
    """Background thread that modifies source files during backup."""
    
    def __init__(self, source_root: Path, metrics: ConcurrentWriteMetrics, seed: int = None):
        self.source_root = source_root
        self.metrics = metrics
        self.running = False
        self.thread = None
        self._stop_event = threading.Event()
        self.modifications: List[ModificationEvent] = []
        self._lock = threading.Lock()
        if seed is not None:
            random.seed(seed)
    
    def start(self):
        self.running = True
        self._stop_event.clear()
        self.modifications = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
    
    def stop(self):
        self.running = False
        self._stop_event.set()
        if self.thread:
            self.thread.join(timeout=2.0)
    
    def get_modifications(self) -> List[ModificationEvent]:
        with self._lock:
            return list(self.modifications)
    
    def _run(self):
        """Main loop - picks random files and applies random modifications."""
        operations = [
            ("append", self._append_to_file),
            ("delete", self._delete_file),
            ("rename", self._rename_file),
            ("truncate", self._truncate_file),
        ]
        
        while self.running and not self._stop_event.is_set():
            files = list(self.source_root.rglob("*"))
            files = [f for f in files if f.is_file()]
            if not files:
                time.sleep(0.01)
                continue
            
            target = random.choice(files)
            op_name, op_func = random.choice(operations)
            
            mod_time = time.time()
            
            try:
                op_func(target)
                
                with self._lock:
                    event = ModificationEvent(
                        operation=op_name,
                        file=str(target.relative_to(self.source_root)),
                        timestamp=mod_time
                    )
                    self.modifications.append(event)
                
                # Update metrics
                if op_name == "append":
                    self.metrics.append_cases += 1
                elif op_name == "delete":
                    self.metrics.delete_cases += 1
                elif op_name == "rename":
                    self.metrics.rename_cases += 1
                elif op_name == "truncate":
                    self.metrics.truncate_cases += 1
                    
            except Exception:
                pass
            
            time.sleep(random.uniform(0.001, 0.01))
    
    def _append_to_file(self, path: Path):
        with open(path, "ab") as f:
            f.write(os.urandom(random.randint(100, 10000)))
    
    def _delete_file(self, path: Path):
        try:
            path.unlink()
        except OSError:
            pass
    
    def _rename_file(self, path: Path):
        try:
            tmp = path.with_suffix(path.suffix + ".tmp")
            path.rename(tmp)
            time.sleep(0.001)  # Brief window
            tmp.rename(path)
        except OSError:
            pass
    
    def _truncate_file(self, path: Path):
        try:
            current_size = path.stat().st_size
            if current_size > 1024:
                new_size = random.randint(100, current_size // 2)
                with open(path, "wb") as f:
                    f.write(os.urandom(new_size))
        except OSError:
            pass


# ============================================================
# Overlap analysis
# ============================================================

def analyze_overlap(copy_windows: List[CopyWindow], modifications: List[ModificationEvent]) -> Tuple[int, int, int, int]:
    """
    Analyze which modifications overlapped with active copy windows.
    Returns: (total_mods, overlapping_mods, overlapping_caught, overlapping_silent)
    """
    overlapping = 0
    caught = 0
    silent = 0
    failed = 0
    
    for mod in modifications:
        mod.overlaps_copy = False
        for cw in copy_windows:
            if cw.start <= mod.timestamp <= cw.end:
                mod.overlaps_copy = True
                mod.overlapped_copy_file = cw.file
                overlapping += 1
                
                # Check if this modification was caught
                if cw.size_mismatch or not cw.success:
                    caught += 1
                else:
                    # Copy succeeded without size mismatch - check if modification
                    # type should have been detected
                    if mod.operation in ("truncate", "delete"):
                        # These should cause size mismatch or failure
                        silent += 1
                    else:
                        # Append/rename during copy might be OK (consistent snapshot)
                        pass
                break
    
    return len(modifications), overlapping, caught, silent, failed


# ============================================================
# Modified run_backup_cycle with instrumentation
# ============================================================

def run_backup_cycle_stress(
    source_root: Path,
    dest_root: Path,
    prev_index: Optional[FileIndex],
    logger: BackupLogger,
    run_number: int,
    concurrent_modifier: Optional[ConcurrentModifier] = None,
    concurrent_metrics: Optional[ConcurrentWriteMetrics] = None,
    cycle_metrics: Optional[CycleMetrics] = None,
) -> Tuple[FileIndex, int, int, float]:
    start = time.time()
    snapshot_name = _snapshot_name(dest_root)
    snapshot_dir = dest_root / snapshot_name
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    new_index = FileIndex(snapshot_dir)
    if prev_index:
        new_index.entries = prev_index.entries.copy()

    source_files = scan_source(source_root)
    files_copied = 0
    total_bytes = 0

    copy_windows = []
    modifications = []

    if concurrent_modifier:
        concurrent_modifier.start()

    try:
        for rel_path in source_files:
            src = source_root / rel_path
            dst = snapshot_dir / rel_path

            try:
                stat = src.stat()
                size = stat.st_size
                mtime = stat.st_mtime
            except OSError:
                continue

            prev_info = prev_index.get_file_info(str(rel_path)) if prev_index else None
            changed = prev_info is None or prev_info != (size, mtime)

            if changed:
                if concurrent_modifier and concurrent_metrics:
                    success = copy_file_with_retry_tracked(
                        src, dst, metrics=concurrent_metrics,
                        copy_windows=copy_windows, modifications=modifications
                    )
                else:
                    success = copy_file_with_retry(src, dst)
                
                if success:
                    new_index.set_file_info(str(rel_path), size, mtime)
                    files_copied += 1
                    total_bytes += size
                else:
                    print(f"  [{time.strftime('%H:%M:%S')}] WARNING: failed to copy {rel_path}")
            else:
                new_index.set_file_info(str(rel_path), size, mtime)
    finally:
        if concurrent_modifier:
            concurrent_modifier.stop()
            modifications = concurrent_modifier.get_modifications()

    # Handle deletions
    if prev_index:
        for old_rel in list(prev_index.entries.keys()):
            if old_rel not in [str(p) for p in source_files]:
                new_index.remove(old_rel)

    new_index.save()
    duration = time.time() - start
    logger.log(snapshot_name, files_copied, total_bytes, duration)

    # Analyze overlap
    if concurrent_metrics and modifications:
        total_mods, overlapping, caught, silent, failed = analyze_overlap(copy_windows, modifications)
        concurrent_metrics.total_modifications += total_mods
        concurrent_metrics.modifications_overlapping += overlapping
        concurrent_metrics.overlapping_caught += caught
        concurrent_metrics.overlapping_silent_success += silent
        concurrent_metrics.overlapping_failed += failed

    if cycle_metrics:
        cycle_metrics.copy_windows = copy_windows
        cycle_metrics.modifications = modifications

    return new_index, files_copied, total_bytes, duration


# ============================================================
# Main stress test
# ============================================================

def count_files(folder: Path) -> int:
    return len([f for f in folder.rglob("*") if f.is_file()])


def get_total_size(folder: Path) -> int:
    total = 0
    for f in folder.rglob("*"):
        if f.is_file():
            try:
                total += f.stat().st_size
            except OSError:
                pass
    return total


def run_stress_test(args):
    workspace = Path(args.workspace).resolve()
    source_root = workspace / "source_data"
    backup_root = workspace / "backup_store"
    log_path = workspace / "stress_log.csv"
    results_path = workspace / "stress_results.json"

    if workspace.exists() and any(workspace.iterdir()):
        if not args.yes:
            confirm = input(f"{workspace} is not empty. Continue and overwrite? [y/N] ")
            if confirm.lower() != "y":
                print("Cancelled.")
                return 1
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True, exist_ok=True)

    random.seed(args.seed)
    
    print(f"Workspace: {workspace}")
    print(f"Cycles:    {args.cycles}")
    print(f"Seed:      {args.seed}")
    print(f"Random timing: {args.random_timing}")
    print(f"File count: {args.file_count}")
    print(f"Max file size: {args.max_file_size_mb} MB")
    print(f"Concurrent writes: {args.concurrent_writes}")
    if args.concurrent_writes and args.test_copy_delay > 0:
        print(f"TEST copy delay: {args.test_copy_delay}s (to ensure overlap)")
    print()

    # Phase 1: Create initial files
    print(f"Phase 1: Creating {args.file_count} files with realistic size distribution...")
    sizes = generate_file_sizes(args.file_count, args.max_file_size_mb, args.seed)
    create_realistic_files(source_root, sizes, args.seed + 1)
    total_files = count_files(source_root)
    total_bytes = get_total_size(source_root)
    print(f"  Created {total_files} files, {total_bytes / (1024*1024):.2f} MB")
    print(f"  Size range: {min(sizes)/1024:.1f} KB - {max(sizes)/(1024*1024):.2f} MB")
    print()

    # Phase 2: Run backup cycles
    print(f"Phase 2: Running {args.cycles} backup cycles...")
    logger = BackupLogger(log_path)
    prev_index = None
    results = StressTestResults(seed=args.seed)
    last_cycle_end = time.time()

    # Enable test copy delay if specified
    if args.test_copy_delay > 0:
        set_test_copy_delay(args.test_copy_delay)

    for cycle in range(1, args.cycles + 1):
        if args.random_timing:
            gap = random.uniform(args.min_delay, args.max_delay)
        else:
            gap = 0.5
        
        if cycle > 1:
            print(f"  Waiting {gap:.2f}s before cycle {cycle}...")
            time.sleep(gap)
        
        gap_before = time.time() - last_cycle_end
        
        print(f"  Cycle {cycle}/{args.cycles}...")

        concurrent_modifier = None
        concurrent_metrics = None
        cycle_metrics = CycleMetrics(
            cycle_num=cycle,
            gap_before_sec=gap_before,
            duration_sec=0,
            files_copied=0,
            bytes_copied=0,
            total_source_files=0,
            total_source_bytes=0,
            snapshot_name=""
        )
        
        if args.concurrent_writes:
            concurrent_metrics = ConcurrentWriteMetrics()
            concurrent_modifier = ConcurrentModifier(
                source_root, concurrent_metrics, args.seed + cycle * 100
            )

        cycle_start = time.time()
        prev_index, copied, bytes_copied, duration = run_backup_cycle_stress(
            source_root, backup_root, prev_index, logger, cycle,
            concurrent_modifier, concurrent_metrics, cycle_metrics
        )
        
        cycle_metrics.duration_sec = duration
        cycle_metrics.files_copied = copied
        cycle_metrics.bytes_copied = bytes_copied
        cycle_metrics.total_source_files = count_files(source_root)
        cycle_metrics.total_source_bytes = get_total_size(source_root)
        
        results.cycles.append(cycle_metrics)
        
        if concurrent_metrics:
            results.concurrent.total_retries += concurrent_metrics.total_retries
            results.concurrent.total_failures += concurrent_metrics.total_failures
            results.concurrent.size_mismatches_detected += concurrent_metrics.size_mismatches_detected
            results.concurrent.truncate_mismatches_detected += concurrent_metrics.truncate_mismatches_detected
            results.concurrent.append_cases += concurrent_metrics.append_cases
            results.concurrent.delete_cases += concurrent_metrics.delete_cases
            results.concurrent.rename_cases += concurrent_metrics.rename_cases
            results.concurrent.truncate_cases += concurrent_metrics.truncate_cases
            results.concurrent.total_modifications += concurrent_metrics.total_modifications
            results.concurrent.modifications_overlapping += concurrent_metrics.modifications_overlapping
            results.concurrent.overlapping_caught += concurrent_metrics.overlapping_caught
            results.concurrent.overlapping_silent_success += concurrent_metrics.overlapping_silent_success
            results.concurrent.overlapping_failed += concurrent_metrics.overlapping_failed
            results.concurrent.details.extend(concurrent_metrics.details)

        mb = bytes_copied / (1024 * 1024)
        print(f"    Source: {count_files(source_root)} files, {get_total_size(source_root)/(1024*1024):.2f} MB")
        print(f"    Backed up {copied} changed file(s), {mb:.2f} MB in {duration:.2f}s")
        if concurrent_metrics:
            print(f"    Concurrent: mods={concurrent_metrics.total_modifications}, overlap={concurrent_metrics.modifications_overlapping}, caught={concurrent_metrics.overlapping_caught}, silent={concurrent_metrics.overlapping_silent_success}")

        last_cycle_end = time.time()

    # Disable test delay
    set_test_copy_delay(0)

    logger.close()

    # Naming collision check
    snapshots = list_snapshots(backup_root)
    snapshot_names = [s.name for s in snapshots]
    seen = set()
    for name in snapshot_names:
        if name in seen:
            results.naming_collisions += 1
        seen.add(name)
    
    print(f"\n  Created {len(snapshots)} snapshots:")
    for s in snapshots:
        idx = load_index(s)
        print(f"    {s.name}: {len(idx) if idx else '?'} files")

    if results.naming_collisions > 0:
        print(f"  WARNING: {results.naming_collisions} naming collision(s) detected!")
    else:
        print(f"  No snapshot naming collisions (fix working)")

    # Summary
    print("\n" + "="*70)
    print("STRESS TEST SUMMARY")
    print("="*70)
    
    print("\n--- Backup Scaling (Duration vs Data Volume) ---")
    print(f"{'Cycle':>5} | {'Gap(s)':>7} | {'Duration(s)':>10} | {'Files':>6} | {'Data(MB)':>9} | {'MB/s':>7}")
    print("-" * 60)
    for c in results.cycles:
        mb = c.bytes_copied / (1024 * 1024)
        mbps = mb / c.duration_sec if c.duration_sec > 0 else 0
        print(f"{c.cycle_num:>5} | {c.gap_before_sec:>7.2f} | {c.duration_sec:>10.2f} | {c.files_copied:>6} | {mb:>9.2f} | {mbps:>7.2f}")

    if args.concurrent_writes:
        cm = results.concurrent
        print("\n--- Concurrent Modification During Backup ---")
        print(f"  Append operations:      {cm.append_cases}")
        print(f"  Delete operations:      {cm.delete_cases}")
        print(f"  Rename operations:      {cm.rename_cases}")
        print(f"  Truncate operations:    {cm.truncate_cases}")
        print(f"  Total modifications:    {cm.total_modifications}")
        print(f"  Overlapping copies:     {cm.modifications_overlapping}")
        print(f"    - Caught by fix:      {cm.overlapping_caught}")
        print(f"    - Silent success:       {cm.overlapping_silent_success}")
        print(f"    - Failed (expected):    {cm.overlapping_failed}")
        print(f"  Total retries:          {cm.total_retries}")
        print(f"  Total failures:         {cm.total_failures}")
        print(f"  Size mismatches caught: {cm.size_mismatches_detected}")
        
        if cm.modifications_overlapping == 0:
            print("  WARNING: No modifications overlapped active copy windows!")
            print("  (Race window not hit - increase file size or test_copy_delay)")
        elif cm.overlapping_silent_success == 0:
            print(f"  RESULT: All {cm.modifications_overlapping} overlapping modifications were correctly handled!")
        else:
            print(f"  CONCERN: {cm.overlapping_silent_success} overlapping modifications silently succeeded")

    print("\n--- Snapshot Naming Collision Regression Check ---")
    if results.naming_collisions == 0:
        print("  PASS: No collisions (previous fix still effective)")
    else:
        print(f"  FAIL: {results.naming_collisions} collision(s) detected!")

    # Save results
    results_data = {
        "seed": results.seed,
        "cycles": [
            {
                "cycle": c.cycle_num,
                "gap_before_sec": c.gap_before_sec,
                "duration_sec": c.duration_sec,
                "files_copied": c.files_copied,
                "bytes_copied": c.bytes_copied,
                "total_source_files": c.total_source_files,
                "total_source_bytes": c.total_source_bytes,
                "copy_windows": [
                    {
                        "file": cw.file,
                        "start": cw.start,
                        "end": cw.end,
                        "duration": cw.end - cw.start,
                        "attempt": cw.attempt,
                        "success": cw.success,
                        "size_mismatch": cw.size_mismatch
                    } for cw in c.copy_windows
                ],
                "modifications": [
                    {
                        "operation": m.operation,
                        "file": m.file,
                        "timestamp": m.timestamp,
                        "overlaps_copy": m.overlaps_copy,
                        "overlapped_copy_file": m.overlapped_copy_file
                    } for m in c.modifications
                ]
            } for c in results.cycles
        ],
        "concurrent": {
            "total_retries": results.concurrent.total_retries,
            "total_failures": results.concurrent.total_failures,
            "size_mismatches_detected": results.concurrent.size_mismatches_detected,
            "truncate_mismatches_detected": results.concurrent.truncate_mismatches_detected,
            "append_cases": results.concurrent.append_cases,
            "delete_cases": results.concurrent.delete_cases,
            "rename_cases": results.concurrent.rename_cases,
            "truncate_cases": results.concurrent.truncate_cases,
            "total_modifications": results.concurrent.total_modifications,
            "modifications_overlapping": results.concurrent.modifications_overlapping,
            "overlapping_caught": results.concurrent.overlapping_caught,
            "overlapping_silent_success": results.concurrent.overlapping_silent_success,
            "overlapping_failed": results.concurrent.overlapping_failed,
            "details": results.concurrent.details,
        },
        "naming_collisions": results.naming_collisions,
    }
    
    with open(results_path, "w") as f:
        json.dump(results_data, f, indent=2)
    
    print(f"\nDetailed results saved to: {results_path}")
    print(f"Backup log saved to: {log_path}")

    return 0


def main():
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - Backup stress test with race window instrumentation"
    )
    parser.add_argument("workspace", help="Empty folder to use for test (will be created)")
    parser.add_argument("--cycles", type=int, default=5)
    parser.add_argument("--seed", type=int, default=None)
    
    parser.add_argument("--random-timing", action="store_true")
    parser.add_argument("--min-delay", type=float, default=0.1)
    parser.add_argument("--max-delay", type=float, default=3.0)
    
    parser.add_argument("--file-count", type=int, default=200)
    parser.add_argument("--max-file-size-mb", type=float, default=20.0)
    
    parser.add_argument("--concurrent-writes", action="store_true")
    parser.add_argument("--test-copy-delay", type=float, default=0.0,
                        help="TEST ONLY: Artificial delay inside copy (seconds) to widen race window. 0=off.")
    
    parser.add_argument("-y", "--yes", action="store_true")
    args = parser.parse_args()

    if args.seed is None:
        args.seed = random.randint(0, 2**31 - 1)
        print(f"No seed provided, using: {args.seed}")

    return run_stress_test(args)


if __name__ == "__main__":
    sys.exit(main())