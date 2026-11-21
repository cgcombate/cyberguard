#!/usr/bin/env python3
"""Backup/restore recovery harness for backup_agent.py + restore.py.

Scenarios (deterministic, fixed seed):
  files10   - 10 files x 10 KB
  files100  - 100 files x 10 KB
  files1000 - 1000 files x 10 KB
  big100    - 100 files x 1 MB

Each run is fully isolated: its own temp root inside the repository
(cg_recover_<random>), with separate source, backup, log and SQLite DB paths.
The temp root is deleted in a finally block.

Per-run flow:
  1. Create deterministic source files; record SHA-256 + size (snapshot_state).
  2. Run backup_agent.py as a subprocess (--runs 1) and time it. Read
     duration_sec for the snapshot from the backup CSV log.
  3. Edit 10 percent of the files after the snapshot, alternating an append
     (size changes) and an in-place overwrite (size unchanged). Record
     SHA-256 + size (pre_attack_state).
  4. Simulate the attack: overwrite every file with random bytes and rename
     it to <name>.locked.
  5. Restore with restore.restore_snapshot into the source folder, passing
     all snapshots so the incremental chain is searched. Time it.
  6. Verify independently with SHA-256 and size. restore.py's own check is
     size-only and is not used as the authority.

Outputs:
  results/recovery_<timestamp>.csv
  results/recovery_<timestamp>.md

The harness does not call command_worker.process_command and does not touch
the repository's backups/, restored/, activity_log.csv or cyberguard_demo.db.

Defaults to the two smallest scenarios (files10,files100) so an accidental
run is cheap. Use --scenarios files10,files100,files1000,big100 for the full
set.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import ctypes
import hashlib
import io
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from ctypes import wintypes
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
BACKUP_PATH = BASE_DIR / "backup_agent.py"
RESTORE_PATH = BASE_DIR / "restore.py"

sys.path.insert(0, str(BASE_DIR))
import restore  # noqa: E402

DEFAULT_SEED = 20261120
EDIT_FRACTION = 0.10
APPEND_BYTES = 512
INPLACE_BYTES = 256

SCENARIOS = {
    "files10": {"files": 10, "size": 10 * 1024},
    "files100": {"files": 100, "size": 10 * 1024},
    "files1000": {"files": 1000, "size": 10 * 1024},
    "big100": {"files": 100, "size": 1024 * 1024},
}
SCENARIO_NAMES = tuple(SCENARIOS)

CSV_FIELDS = [
    "scenario",
    "run",
    "n_files",
    "file_size_bytes",
    "backup_wall_s",
    "snapshot_duration_s",
    "restore_wall_s",
    "restore_returned_counts",
    "files_matching",
    "files_lost_vs_pre_attack",
    "files_lost_post_snapshot_edits",
    "size_only_matching",
    "locked_leftover",
    "backup_copy_warnings",
    "note",
]

EXTRA_SCENARIOS = {
    "chain100": {"files": 100, "size": 10 * 1024},
    "lock100": {"files": 100, "size": 10 * 1024},
}
EXTRA_SCENARIO_NAMES = tuple(EXTRA_SCENARIOS)

EXTRA_CSV_FIELDS = [
    "scenario",
    "run",
    "n_files",
    "backup1_files_copied",
    "backup2_files_copied",
    "backup3_files_copied",
    "snapshot_count",
    "backup1_wall_s",
    "backup2_wall_s",
    "backup3_wall_s",
    "restore_latest_wall_s",
    "restore_pit_wall_s",
    "latest_matching_state2",
    "latest_lost_vs_pre_attack",
    "latest_lost_expected",
    "pit_matching_state1",
    "snapshot2_contains_only_changed",
    "backup2_copy_warnings",
    "locked_edited_files",
    "locked_new_files",
    "restored_total",
    "restore_failed",
    "locked_edited_restored_as_snapshot1_version",
    "locked_edited_restored_as_current",
    "locked_new_in_any_snapshot",
    "locked_new_restored",
    "restore_reported_warning_or_failure",
    "notes",
]

EXTRA_DEFINITIONS = [
    "chain100: 100 files x 10 KB. Three backups. Sets A, B and C are 10 "
    "disjoint files each; A and B are backed up, C is edited after backup #3. "
    "The latest restore should reproduce state_2 for all 100 files; the only "
    "loss versus state_3 should be set C. The point-in-time restore of "
    "snapshot #2 should reproduce state_1.",
    "snapshot2_contains_only_changed: snapshot #2 contains exactly set A and "
    "no unchanged file copies (true/false).",
    "backup1_wall_s/backup2_wall_s/backup3_wall_s: wall time of each "
    "backup_agent.py subprocess.",
    "lock100: 100 files x 10 KB. Set E is 10 edited files; set N is 5 new "
    "files. Five edited files (LE) and all five new files are held open with "
    "dwShareMode=0 during backup #2.",
    "backup2_copy_warnings: number of 'WARNING: failed to copy' lines from "
    "backup #2.",
    "locked_edited_restored_as_snapshot1_version: LE files whose restored "
    "SHA-256 equals state_0 (the snapshot #1 version).",
    "locked_edited_restored_as_current: LE files whose restored SHA-256 "
    "equals state_1 (the locked current version).",
    "locked_new_in_any_snapshot: any set-N name appears in any snapshot index "
    "or snapshot folder (true/false).",
    "locked_new_restored: set-N files present after restore with the state_1 "
    "hash.",
    "restore_reported_warning_or_failure: restore returned failed>0 or printed "
    "MISSING/FAILED/SIZE MISMATCH (true/false).",
]

DEFINITIONS = [
    "files_matching: restored SHA-256 equals the snapshot-time SHA-256. "
    "This measures restore correctness; expect 100 percent.",
    "files_lost_post_snapshot_edits: files edited after the snapshot and "
    "therefore reverted to snapshot content by design. Expect exactly 1 for "
    "files10 and 10 for files100.",
    "files_lost_vs_pre_attack: restored SHA-256 differs from the pre-attack "
    "SHA-256. Expect it to equal files_lost_post_snapshot_edits; any excess is "
    "a restore problem.",
    "size_only_matching: restored size equals the pre-attack size. Compare "
    "with the hash result to see what a size-only check would miss.",
    "locked_leftover: .locked files still present under the source folder "
    "after restore.",
    "restore_returned_counts: (files_restored, files_failed, bytes_restored) "
    "returned by restore.restore_snapshot.",
    "backup_copy_warnings: subprocess stdout lines containing "
    "\"WARNING: failed to copy\".",
]


class HarnessError(RuntimeError):
    """A harness-side failure (not a recovery result)."""


# ---------------------------------------------------------------------------
# Metadata for the report header
# ---------------------------------------------------------------------------

def run_git(args: List[str]) -> str:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        return (proc.stdout or "").strip()
    except Exception as exc:  # pragma: no cover - environment dependent
        return f"<git failed: {exc}>"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_short(path: Path, length: int = 12) -> str:
    return sha256_file(path)[:length]


def cpu_name() -> str:
    if os.name == "nt":
        try:
            import winreg

            key_path = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                return str(value).strip()
        except Exception:
            pass
    return platform.processor() or "unknown"


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def total_ram_gb() -> Optional[float]:
    if os.name != "nt":
        return None
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return status.ullTotalPhys / (1024 ** 3)
    except Exception:
        pass
    return None


def windows_version() -> str:
    try:
        version = sys.getwindowsversion()
        return (
            f"{platform.platform()} "
            f"(sys.getwindowsversion: {version.major}.{version.minor}."
            f"{version.build})"
        )
    except Exception:
        return platform.platform()


DRIVE_TYPES = {
    0: "unknown",
    1: "no root directory",
    2: "removable",
    3: "fixed",
    4: "network",
    5: "cd-rom",
    6: "ramdisk",
}


def repo_drive_type() -> str:
    root = (BASE_DIR.drive or "C:") + "\\"
    if os.name != "nt":
        return f"{root} (non-Windows)"
    try:
        code = int(ctypes.windll.kernel32.GetDriveTypeW(root))
        return f"{root} {DRIVE_TYPES.get(code, f'type {code}')}"
    except Exception as exc:
        return f"{root} <drive type failed: {exc}>"


def build_header_lines(seed: int) -> List[str]:
    git_hash = run_git(["rev-parse", "--short", "HEAD"])
    git_status = run_git(["status", "--short"])
    status_lines = git_status.splitlines() if git_status else ["(empty)"]
    ram = total_ram_gb()
    ram_text = f"{ram:.2f} GB" if ram is not None else "unknown"

    return [
        f"git short hash: {git_hash}",
        f"sha256(measure_recovery.py)[:12]: "
        f"{sha256_short(Path(__file__).resolve())}",
        f"sha256(restore.py)[:12]: {sha256_short(RESTORE_PATH)}",
        f"sha256(backup_agent.py)[:12]: {sha256_short(BACKUP_PATH)}",
        "git status --short:",
        *(f"  {line}" for line in status_lines),
        f"Python: {sys.version.replace(os.linesep, ' ').strip()}",
        f"Python executable: {sys.executable}",
        f"Windows: {windows_version()}",
        f"CPU: {cpu_name()} ({os.cpu_count()} logical cores)",
        f"RAM: {ram_text}",
        f"Repository drive: {repo_drive_type()}",
        f"Seed: {seed}",
        "Antivirus: record manually",
    ]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def rmtree_with_retries(path: Path, attempts: int = 10,
                        delay: float = 0.2) -> bool:
    target = str(path)
    for attempt in range(attempts):
        try:
            shutil.rmtree(target)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            if attempt == attempts - 1:
                return False
            time.sleep(delay)
    return False


def format_command(cmd: List[str]) -> str:
    return " ".join(f'"{part}"' if " " in part else part for part in cmd)


def tail_lines(text: str, count: int = 15) -> str:
    lines = (text or "").splitlines()
    return "\n".join(lines[-count:]).rstrip()


def expected_post_snapshot_edits(n_files: int) -> int:
    return max(1, int(round(n_files * EDIT_FRACTION)))


def create_sources(source: Path, n_files: int, file_size: int,
                   rng: random.Random) -> List[str]:
    names = []
    source.mkdir(parents=True, exist_ok=True)
    for index in range(n_files):
        name = f"file_{index:04d}.dat"
        (source / name).write_bytes(rng.randbytes(file_size))
        names.append(name)
    return names


def hash_tree(root: Path, names: List[str]) -> Dict[str, Tuple[str, int]]:
    state = {}
    for name in names:
        path = root / name
        if not path.is_file():
            continue
        state[name] = (sha256_file(path), path.stat().st_size)
    return state


def read_backup_log(log_path: Path) -> dict:
    with open(log_path, "r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise HarnessError(f"backup log has no data rows: {log_path}")
    return rows[-1]


def edit_after_snapshot(source: Path, names: List[str],
                        rng: random.Random) -> List[str]:
    """Edit 10 percent deterministically: even index appends, odd overwrites."""
    n_files = len(names)
    count = expected_post_snapshot_edits(n_files)
    chosen = sorted(rng.sample(range(n_files), count))
    edited = []
    for position, index in enumerate(chosen):
        name = names[index]
        path = source / name
        if position % 2 == 0:
            with open(path, "ab") as handle:
                handle.write(rng.randbytes(APPEND_BYTES))
        else:
            with open(path, "r+b") as handle:
                handle.seek(0)
                handle.write(rng.randbytes(INPLACE_BYTES))
        edited.append(name)
    return edited


def attack_folder(source: Path, names: List[str]) -> None:
    """Overwrite every file with random bytes, then rename to .locked."""
    for name in names:
        path = source / name
        size = path.stat().st_size
        path.write_bytes(os.urandom(size))
        os.replace(str(path), str(path.with_name(path.name + ".locked")))


def count_locked(source: Path) -> int:
    return sum(
        1 for path in source.rglob("*")
        if path.is_file() and path.name.endswith(".locked")
    )


def run_once(scenario: str, run_no: int, seed: int) -> dict:
    spec = SCENARIOS[scenario]
    n_files = spec["files"]
    file_size = spec["size"]
    run_seed = seed + SCENARIO_NAMES.index(scenario) * 100_000 + run_no

    temp_root = Path(
        tempfile.mkdtemp(prefix="cg_recover_", dir=str(BASE_DIR))
    )
    source = temp_root / "source"
    dest = temp_root / "backup"
    log_path = temp_root / "backup_log.csv"
    db_path = temp_root / "recover.db"

    row = {
        "scenario": scenario,
        "run": run_no,
        "n_files": n_files,
        "file_size_bytes": file_size,
        "backup_wall_s": "",
        "snapshot_duration_s": "",
        "restore_wall_s": "",
        "restore_returned_counts": "",
        "files_matching": "",
        "files_lost_vs_pre_attack": "",
        "files_lost_post_snapshot_edits": "",
        "size_only_matching": "",
        "locked_leftover": "",
        "backup_copy_warnings": "",
        "note": "",
    }
    notes: List[str] = []

    print(f"\n[{scenario} run {run_no}] seed={run_seed} "
          f"files={n_files} size={file_size} bytes")
    print(f"[{scenario} run {run_no}] temp dir: {temp_root}")

    try:
        # 1. Deterministic sources + snapshot-time state.
        rng = random.Random(run_seed)
        names = create_sources(source, n_files, file_size, rng)
        snapshot_state = hash_tree(source, names)
        if len(snapshot_state) != n_files:
            raise HarnessError(
                f"created {len(snapshot_state)}/{n_files} source files"
            )

        # 2. Backup subprocess, timed.
        cmd = [
            sys.executable,
            "-u",
            str(BACKUP_PATH),
            str(source),
            "--dest",
            str(dest),
            "--interval",
            "1",
            "--runs",
            "1",
            "--log",
            str(log_path),
            "--db",
            str(db_path),
        ]
        print(f"[{scenario} run {run_no}] {format_command(cmd)}")
        started = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        backup_wall = time.perf_counter() - started
        combined_output = (proc.stdout or "") + (proc.stderr or "")
        warnings = sum(
            1 for line in combined_output.splitlines()
            if "WARNING: failed to copy" in line
        )
        row["backup_wall_s"] = f"{backup_wall:.6f}"
        row["backup_copy_warnings"] = warnings
        for line in combined_output.splitlines():
            print(f"  backup: {line}")
        if proc.returncode != 0:
            raise HarnessError(
                f"backup_agent.py exited with {proc.returncode}: "
                f"{tail_lines(combined_output, 20)}"
            )

        last = read_backup_log(log_path)
        snapshot_name = last.get("snapshot_name", "")
        if not snapshot_name:
            raise HarnessError(f"no snapshot_name in backup log: {log_path}")
        try:
            row["snapshot_duration_s"] = f"{float(last['duration_sec']):.3f}"
        except (KeyError, TypeError, ValueError):
            notes.append("snapshot duration_sec missing/unreadable in log")
        print(f"[{scenario} run {run_no}] backup wall={backup_wall:.3f}s "
              f"snapshot duration={row['snapshot_duration_s'] or 'n/a'}s "
              f"copy warnings={warnings}")

        snapshot_dir = dest / snapshot_name
        if not snapshot_dir.is_dir():
            raise HarnessError(f"snapshot folder not found: {snapshot_dir}")
        snaps = restore.list_snapshots(dest)
        index = restore.load_index(snapshot_dir)
        if index is None:
            raise HarnessError(
                f"load_index returned None for {snapshot_dir}"
            )
        if len(index) != n_files:
            notes.append(
                f"snapshot index has {len(index)} entries, expected {n_files}"
            )

        # Cheap backup fidelity check: every snapshot copy exists at the
        # snapshot-time size. Full hashing of the snapshot is not needed here.
        snapshot_missing = 0
        snapshot_size_mismatch = 0
        for name, (_, size) in snapshot_state.items():
            copy = snapshot_dir / name
            if not copy.is_file():
                snapshot_missing += 1
            elif copy.stat().st_size != size:
                snapshot_size_mismatch += 1
        if snapshot_missing or snapshot_size_mismatch:
            notes.append(
                f"backup copies missing={snapshot_missing}, "
                f"size_mismatch={snapshot_size_mismatch}"
            )

        # 3. Post-snapshot edits, then record the pre-attack state.
        edit_rng = random.Random(run_seed ^ 0x5EED)
        edited = edit_after_snapshot(source, names, edit_rng)
        pre_attack_state = hash_tree(source, names)
        if len(pre_attack_state) != n_files:
            raise HarnessError(
                f"pre-attack state has {len(pre_attack_state)}/{n_files} files"
            )
        n_appended = (len(edited) + 1) // 2
        notes.append(
            f"edited {len(edited)} file(s) after snapshot "
            f"(append={n_appended}, in-place={len(edited) - n_appended})"
        )
        print(f"[{scenario} run {run_no}] edited {len(edited)} file(s) "
              f"(append={n_appended}, in-place={len(edited) - n_appended})")

        # 4. Attack: random overwrite + .locked rename.
        attack_folder(source, names)

        # 5. Restore into the source folder, searching all snapshots.
        restore_buffer = io.StringIO()
        started = time.perf_counter()
        with contextlib.redirect_stdout(restore_buffer):
            restored, failed, total_bytes = restore.restore_snapshot(
                snapshot_dir,
                source,
                index,
                dry_run=False,
                all_snapshots=snaps,
                target_snapshot_name=snapshot_name,
            )
        restore_wall = time.perf_counter() - started
        row["restore_wall_s"] = f"{restore_wall:.6f}"
        row["restore_returned_counts"] = (
            f"restored={restored};failed={failed};bytes={total_bytes}"
        )
        restore_stdout = restore_buffer.getvalue()
        for line in restore_stdout.splitlines():
            print(f"  restore: {line}")
        size_mismatch_lines = restore_stdout.count("SIZE MISMATCH")
        failed_copy_lines = restore_stdout.count("FAILED to copy")
        missing_lines = restore_stdout.count("MISSING in snapshot chain")
        print(f"[{scenario} run {run_no}] restore wall={restore_wall:.3f}s "
              f"returned={row['restore_returned_counts']}")

        # 6. Independent SHA-256 + size verification.
        restored_state = hash_tree(source, names)
        files_matching = sum(
            1 for name in names
            if restored_state.get(name, (None, None))[0]
            == snapshot_state[name][0]
        )
        files_lost_vs_pre_attack = sum(
            1 for name in names
            if restored_state.get(name, (None, None))[0]
            != pre_attack_state[name][0]
        )
        size_only_matching = sum(
            1 for name in names
            if restored_state.get(name, (None, None))[1]
            == pre_attack_state[name][1]
        )
        size_only_wrong_content = sum(
            1 for name in names
            if restored_state.get(name, (None, None))[1]
            == pre_attack_state[name][1]
            and restored_state.get(name, (None, None))[0]
            != pre_attack_state[name][0]
        )
        locked_leftover = count_locked(source)
        missing_after_restore = n_files - len(restored_state)

        row["files_matching"] = files_matching
        row["files_lost_vs_pre_attack"] = files_lost_vs_pre_attack
        row["files_lost_post_snapshot_edits"] = len(edited)
        row["size_only_matching"] = size_only_matching
        row["locked_leftover"] = locked_leftover

        if files_matching == n_files:
            notes.append("all restored files match the snapshot hash (100%)")
        else:
            notes.append(
                f"RESTORE PROBLEM: only {files_matching}/{n_files} restored "
                f"files match the snapshot hash"
            )
        expected_lost = len(edited)
        if files_lost_vs_pre_attack == expected_lost:
            notes.append(
                "hash loss vs pre-attack equals the post-snapshot edits "
                "(as designed)"
            )
        else:
            notes.append(
                f"RESTORE PROBLEM: {files_lost_vs_pre_attack} restored files "
                f"differ from pre-attack, expected {expected_lost}"
            )
        if size_only_wrong_content:
            notes.append(
                f"size-only check vs pre-attack would accept "
                f"{size_only_wrong_content} file(s) whose content differs"
            )
        if missing_after_restore:
            notes.append(
                f"RESTORE PROBLEM: {missing_after_restore} file(s) missing "
                f"after restore"
            )
        if locked_leftover:
            notes.append(
                f"{locked_leftover} .locked file(s) left after restore "
                f"(restore does not remove them)"
            )
        notes.append(
            f"restore stdout: size_mismatch={size_mismatch_lines}, "
            f"failed_copy={failed_copy_lines}, missing={missing_lines}"
        )
        print(
            f"[{scenario} run {run_no}] matching={files_matching}/{n_files} "
            f"lost_vs_pre_attack={files_lost_vs_pre_attack} "
            f"expected_edits={len(edited)} "
            f"size_only_matching={size_only_matching} "
            f"locked_leftover={locked_leftover}"
        )
    except Exception as exc:
        notes.append(f"HARNESS_ERROR: {exc}")
        print(f"[{scenario} run {run_no}] HARNESS_ERROR: {exc}")
        traceback.print_exc()
    finally:
        if rmtree_with_retries(temp_root):
            print(f"[{scenario} run {run_no}] temp dir deleted")
        else:
            notes.append(f"WARNING: could not delete temp dir {temp_root}")
            print(f"[{scenario} run {run_no}] WARNING: could not delete "
                  f"temp dir {temp_root}")

    row["note"] = "; ".join(part for part in notes if part)
    return row


# ---------------------------------------------------------------------------
# Extra scenarios: chain100 and lock100
# ---------------------------------------------------------------------------

class LockProofError(HarnessError):
    """A locked file was still readable, so the scenario is invalid."""


def blank_extra_row(scenario: str, run_no: int, n_files: int) -> dict:
    row = {field: "" for field in EXTRA_CSV_FIELDS}
    row.update({"scenario": scenario, "run": run_no, "n_files": n_files})
    return row


def edit_selected(source: Path, names: List[str], indices: List[int],
                  rng: random.Random) -> List[str]:
    """Edit exactly the selected indices: even position appends, odd overwrites."""
    edited = []
    for position, index in enumerate(sorted(indices)):
        name = names[index]
        path = source / name
        if position % 2 == 0:
            with open(path, "ab") as handle:
                handle.write(rng.randbytes(APPEND_BYTES))
        else:
            with open(path, "r+b") as handle:
                handle.seek(0)
                handle.write(rng.randbytes(INPLACE_BYTES))
        edited.append(name)
    return edited


def create_new_files(source: Path, count: int, file_size: int,
                     rng: random.Random) -> List[str]:
    names = []
    for index in range(count):
        name = f"new_{index:04d}.dat"
        (source / name).write_bytes(rng.randbytes(file_size))
        names.append(name)
    return names


def count_sha_matches(actual: Dict[str, Tuple[str, int]],
                      expected: Dict[str, Tuple[str, int]],
                      names: List[str]) -> int:
    total = 0
    for name in names:
        got = actual.get(name)
        want = expected.get(name)
        if got is not None and want is not None and got[0] == want[0]:
            total += 1
    return total


def count_sha_different(actual: Dict[str, Tuple[str, int]],
                        expected: Dict[str, Tuple[str, int]],
                        names: List[str]) -> int:
    total = 0
    for name in names:
        got = actual.get(name)
        want = expected.get(name)
        if got is None or want is None or got[0] != want[0]:
            total += 1
    return total


def run_extra_backup(label: str, source: Path, dest: Path,
                     log_path: Path, db_path: Path) -> dict:
    cmd = [
        sys.executable,
        "-u",
        str(BACKUP_PATH),
        str(source),
        "--dest",
        str(dest),
        "--interval",
        "1",
        "--runs",
        "1",
        "--log",
        str(log_path),
        "--db",
        str(db_path),
    ]
    print(f"[{label}] {format_command(cmd)}")
    started = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(BASE_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    wall = time.perf_counter() - started
    output = (proc.stdout or "") + (proc.stderr or "")
    warnings = sum(
        1 for line in output.splitlines()
        if "WARNING: failed to copy" in line
    )
    for line in output.splitlines():
        print(f"  backup: {line}")
    if proc.returncode != 0:
        raise HarnessError(
            f"backup_agent.py exited with {proc.returncode}: "
            f"{tail_lines(output, 20)}"
        )

    last = read_backup_log(log_path)
    snapshot_name = last.get("snapshot_name", "")
    if not snapshot_name:
        raise HarnessError(f"no snapshot_name in backup log: {log_path}")
    try:
        files_copied = int(last["files_copied"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HarnessError(f"unreadable files_copied in {log_path}") from exc
    try:
        duration = float(last["duration_sec"])
    except (KeyError, TypeError, ValueError):
        duration = 0.0

    print(f"[{label}] wall={wall:.3f}s snapshot={snapshot_name} "
          f"files_copied={files_copied} warnings={warnings} "
          f"snapshot_duration={duration:.3f}s")
    return {
        "wall": wall,
        "warnings": warnings,
        "snapshot_name": snapshot_name,
        "snapshot_dir": dest / snapshot_name,
        "files_copied": files_copied,
        "duration": duration,
    }


def restore_extra(label: str, snapshot_dir: Path, source: Path,
                  snaps: List[Path], target_name: str) -> dict:
    index = restore.load_index(snapshot_dir)
    if index is None:
        raise HarnessError(f"load_index returned None for {snapshot_dir}")

    buffer = io.StringIO()
    started = time.perf_counter()
    with contextlib.redirect_stdout(buffer):
        restored, failed, total_bytes = restore.restore_snapshot(
            snapshot_dir,
            source,
            index,
            dry_run=False,
            all_snapshots=snaps,
            target_snapshot_name=target_name,
        )
    wall = time.perf_counter() - started
    output = buffer.getvalue()
    for line in output.splitlines():
        print(f"  restore: {line}")
    print(f"[{label}] restore wall={wall:.3f}s "
          f"returned=restored={restored};failed={failed};bytes={total_bytes}")
    return {
        "wall": wall,
        "restored": restored,
        "failed": failed,
        "bytes": total_bytes,
        "output": output,
    }


def snapshot_contains_only(snapshot_dir: Path, expected_names: List[str],
                           expected_state: Dict[str, Tuple[str, int]]) -> bool:
    files = sorted(
        path.name for path in snapshot_dir.iterdir()
        if path.is_file() and path.name != "index.csv"
    )
    if files != sorted(expected_names):
        return False
    for name in expected_names:
        copy = snapshot_dir / name
        want = expected_state.get(name)
        if want is None or not copy.is_file():
            return False
        if sha256_file(copy) != want[0]:
            return False
    return True


def name_in_any_snapshot(snaps: List[Path], names: List[str]) -> bool:
    for snapshot in snaps:
        index = restore.load_index(snapshot) or {}
        for name in names:
            if name in index or (snapshot / name).exists():
                return True
    return False


def lock_file_exclusive(path: Path):
    if os.name != "nt":
        raise HarnessError("lock100 requires Windows")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        str(path),
        0x80000000 | 0x40000000,  # GENERIC_READ | GENERIC_WRITE
        0,                         # dwShareMode = 0
        None,
        3,                         # OPEN_EXISTING
        0x80,                      # FILE_ATTRIBUTE_NORMAL
        None,
    )
    invalid = ctypes.c_void_p(-1).value
    if handle in (None, invalid):
        raise HarnessError(
            f"CreateFileW failed for {path}: {ctypes.WinError()}"
        )
    return kernel32, handle


def assert_lock_blocks_open(path: Path) -> None:
    try:
        with open(path, "rb") as handle:
            handle.read(1)
    except PermissionError:
        return
    raise LockProofError(
        f"normal open() succeeded on locked file {path}; "
        "the exclusive lock was not effective"
    )


def close_locked_handles(kernel32, handles: List[int]) -> None:
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    for handle in handles:
        close_handle(handle)


def run_chain100(run_no: int, seed: int) -> dict:
    spec = EXTRA_SCENARIOS["chain100"]
    n_files = spec["files"]
    file_size = spec["size"]
    run_seed = seed + 900_000 + run_no
    temp_root = Path(
        tempfile.mkdtemp(prefix="cg_recover_", dir=str(BASE_DIR))
    )
    source = temp_root / "source"
    dest = temp_root / "backup"
    log_path = temp_root / "backup_log.csv"
    db_path = temp_root / "recover.db"
    row = blank_extra_row("chain100", run_no, n_files)
    notes: List[str] = []

    print(f"\n[chain100 run {run_no}] seed={run_seed} "
          f"files={n_files} size={file_size} bytes")
    print(f"[chain100 run {run_no}] temp dir: {temp_root}")
    try:
        rng = random.Random(run_seed)
        names = create_sources(source, n_files, file_size, rng)
        state_0 = hash_tree(source, names)
        b1 = run_extra_backup(f"chain100 run {run_no} backup1",
                              source, dest, log_path, db_path)
        row["backup1_files_copied"] = b1["files_copied"]
        row["backup1_wall_s"] = f"{b1['wall']:.6f}"

        time.sleep(1.1)
        chosen = rng.sample(range(n_files), 30)
        set_a = chosen[0:10]
        set_b = chosen[10:20]
        set_c = chosen[20:30]
        set_a_names = edit_selected(source, names, set_a, rng)
        state_1 = hash_tree(source, names)
        b2 = run_extra_backup(f"chain100 run {run_no} backup2",
                              source, dest, log_path, db_path)
        row["backup2_files_copied"] = b2["files_copied"]
        row["backup2_wall_s"] = f"{b2['wall']:.6f}"

        time.sleep(1.1)
        set_b_names = edit_selected(source, names, set_b, rng)
        state_2 = hash_tree(source, names)
        b3 = run_extra_backup(f"chain100 run {run_no} backup3",
                              source, dest, log_path, db_path)
        row["backup3_files_copied"] = b3["files_copied"]
        row["backup3_wall_s"] = f"{b3['wall']:.6f}"

        time.sleep(1.1)
        set_c_names = edit_selected(source, names, set_c, rng)
        state_3 = hash_tree(source, names)

        snaps = restore.list_snapshots(dest)
        row["snapshot_count"] = len(snaps)
        if len(snaps) != 3:
            notes.append(f"snapshot count {len(snaps)}, expected 3")
        if not b3["snapshot_dir"].is_dir():
            raise HarnessError(f"missing snapshot #3: {b3['snapshot_dir']}")

        latest = restore_extra(
            f"chain100 run {run_no} latest",
            b3["snapshot_dir"], source, snaps, b3["snapshot_name"],
        )
        row["restore_latest_wall_s"] = f"{latest['wall']:.6f}"
        latest_state = hash_tree(source, names)
        latest_matching = count_sha_matches(latest_state, state_2, names)
        latest_lost = count_sha_different(latest_state, state_3, names)
        row["latest_matching_state2"] = latest_matching
        row["latest_lost_vs_pre_attack"] = latest_lost
        row["latest_lost_expected"] = len(set_c_names)
        row["snapshot2_contains_only_changed"] = (
            "true" if snapshot_contains_only(
                b2["snapshot_dir"], set_a_names, state_1
            ) else "false"
        )

        attack_folder(source, names)
        pit = restore_extra(
            f"chain100 run {run_no} pit-snapshot2",
            b2["snapshot_dir"], source, snaps, b2["snapshot_name"],
        )
        row["restore_pit_wall_s"] = f"{pit['wall']:.6f}"
        pit_state = hash_tree(source, names)
        pit_matching = count_sha_matches(pit_state, state_1, names)
        row["pit_matching_state1"] = pit_matching

        if b2["files_copied"] != len(set_a_names):
            notes.append(
                f"backup2 copied {b2['files_copied']}, "
                f"expected {len(set_a_names)}"
            )
        if b3["files_copied"] != len(set_b_names):
            notes.append(
                f"backup3 copied {b3['files_copied']}, "
                f"expected {len(set_b_names)}"
            )
        if latest_matching != n_files:
            notes.append(
                f"latest restore matched state_2 for {latest_matching}/"
                f"{n_files}, expected {n_files}"
            )
        if latest_lost != len(set_c_names):
            notes.append(
                f"latest loss vs state_3 was {latest_lost}, "
                f"expected {len(set_c_names)}"
            )
        if pit_matching != n_files:
            notes.append(
                f"point-in-time restore matched state_1 for {pit_matching}/"
                f"{n_files}, expected {n_files}"
            )
        if row["snapshot2_contains_only_changed"] != "true":
            notes.append("snapshot #2 did not contain exactly set A")
        if (latest_matching == n_files
                and latest_lost == len(set_c_names)
                and pit_matching == n_files
                and row["snapshot2_contains_only_changed"] == "true"):
            notes.append("chain checks passed")
        notes.append(
            f"sets A/B/C={len(set_a_names)}/{len(set_b_names)}/"
            f"{len(set_c_names)} disjoint files"
        )
        print(f"[chain100 run {run_no}] b1/b2/b3 copied="
              f"{b1['files_copied']}/{b2['files_copied']}/"
              f"{b3['files_copied']} snapshots={len(snaps)} "
              f"latest_state2={latest_matching}/{n_files} "
              f"lost_vs_state3={latest_lost} expected={len(set_c_names)} "
              f"pit_state1={pit_matching}/{n_files} "
              f"snapshot2_only_changed="
              f"{row['snapshot2_contains_only_changed']}")
    except Exception as exc:
        notes.append(f"HARNESS_ERROR: {exc}")
        print(f"[chain100 run {run_no}] HARNESS_ERROR: {exc}")
        traceback.print_exc()
    finally:
        if rmtree_with_retries(temp_root):
            print(f"[chain100 run {run_no}] temp dir deleted")
        else:
            notes.append(f"WARNING: could not delete temp dir {temp_root}")
            print(f"[chain100 run {run_no}] WARNING: could not delete "
                  f"temp dir {temp_root}")

    row["notes"] = "; ".join(part for part in notes if part)
    return row


def run_lock100(run_no: int, seed: int) -> dict:
    spec = EXTRA_SCENARIOS["lock100"]
    n_files = spec["files"]
    file_size = spec["size"]
    run_seed = seed + 910_000 + run_no
    temp_root = Path(
        tempfile.mkdtemp(prefix="cg_recover_", dir=str(BASE_DIR))
    )
    source = temp_root / "source"
    dest = temp_root / "backup"
    log_path = temp_root / "backup_log.csv"
    db_path = temp_root / "recover.db"
    row = blank_extra_row("lock100", run_no, n_files)
    notes: List[str] = []
    kernel32 = None
    handles: List[int] = []
    b2 = None

    print(f"\n[lock100 run {run_no}] seed={run_seed} "
          f"files={n_files} size={file_size} bytes")
    print(f"[lock100 run {run_no}] temp dir: {temp_root}")
    try:
        rng = random.Random(run_seed)
        names = create_sources(source, n_files, file_size, rng)
        state_0 = hash_tree(source, names)
        b1 = run_extra_backup(f"lock100 run {run_no} backup1",
                              source, dest, log_path, db_path)
        row["backup1_files_copied"] = b1["files_copied"]
        row["backup1_wall_s"] = f"{b1['wall']:.6f}"

        time.sleep(1.1)
        set_e = sorted(rng.sample(range(n_files), 10))
        set_e_names = edit_selected(source, names, set_e, rng)
        set_n_names = create_new_files(source, 5, file_size, rng)
        all_names = names + set_n_names
        state_1 = hash_tree(source, all_names)

        lock_edited = set_e_names[:5]
        lock_new = list(set_n_names)
        try:
            for name in lock_edited + lock_new:
                kernel32, handle = lock_file_exclusive(source / name)
                handles.append(handle)
            print(f"[lock100 run {run_no}] locked edited={len(lock_edited)} "
                  f"new={len(lock_new)} handles={len(handles)}")

            assert_lock_blocks_open(source / lock_edited[0])
            print(f"[lock100 run {run_no}] lock proof: normal open() raised "
                  f"PermissionError")

            b2 = run_extra_backup(f"lock100 run {run_no} backup2",
                                  source, dest, log_path, db_path)
            row["backup2_files_copied"] = b2["files_copied"]
            row["backup2_wall_s"] = f"{b2['wall']:.6f}"
            row["backup2_copy_warnings"] = b2["warnings"]
            row["snapshot_count"] = len(restore.list_snapshots(dest))
        finally:
            if kernel32 is not None and handles:
                close_locked_handles(kernel32, handles)
                print(f"[lock100 run {run_no}] closed {len(handles)} handles")

        if b2 is None:
            raise HarnessError("backup #2 did not run")

        attack_folder(source, all_names)
        snaps = restore.list_snapshots(dest)
        latest = restore_extra(
            f"lock100 run {run_no} latest",
            b2["snapshot_dir"], source, snaps, b2["snapshot_name"],
        )
        row["restored_total"] = latest["restored"]
        row["restore_failed"] = latest["failed"]
        restored_state = hash_tree(source, all_names)
        row["locked_edited_files"] = len(lock_edited)
        row["locked_new_files"] = len(lock_new)
        row["locked_edited_restored_as_snapshot1_version"] = (
            count_sha_matches(restored_state, state_0, lock_edited)
        )
        row["locked_edited_restored_as_current"] = (
            count_sha_matches(restored_state, state_1, lock_edited)
        )
        row["locked_new_in_any_snapshot"] = (
            "true" if name_in_any_snapshot(snaps, lock_new) else "false"
        )
        row["locked_new_restored"] = count_sha_matches(
            restored_state, state_1, lock_new
        )
        markers = ("MISSING in snapshot chain", "FAILED to copy",
                   "SIZE MISMATCH")
        row["restore_reported_warning_or_failure"] = (
            "true" if latest["failed"] > 0
            or any(marker in latest["output"] for marker in markers)
            else "false"
        )

        old_version = int(
            row["locked_edited_restored_as_snapshot1_version"]
        )
        current_version = int(row["locked_edited_restored_as_current"])
        new_in_snapshot = row["locked_new_in_any_snapshot"]
        new_restored = int(row["locked_new_restored"])
        reported = row["restore_reported_warning_or_failure"]

        if b2["warnings"] != len(lock_edited) + len(lock_new):
            notes.append(
                f"backup2 warnings {b2['warnings']}, expected "
                f"{len(lock_edited) + len(lock_new)}"
            )
        if b2["files_copied"] != len(set_e_names) - len(lock_edited):
            notes.append(
                f"backup2 copied {b2['files_copied']}, expected "
                f"{len(set_e_names) - len(lock_edited)} unlocked edits"
            )
        if old_version != len(lock_edited):
            notes.append(
                f"only {old_version}/{len(lock_edited)} locked edited files "
                "restored as snapshot #1 version"
            )
        if current_version:
            notes.append(
                f"{current_version} locked edited files restored as current"
            )
        if new_in_snapshot == "true":
            notes.append("at least one locked new file appeared in a snapshot")
        if new_restored:
            notes.append(f"{new_restored} locked new files were restored")
        if reported == "false":
            notes.append(
                "restore reported no warning/failure for the older versions "
                "or missing new files"
            )
        notes.append(
            f"locked edited: old={old_version}, current={current_version}; "
            f"new: in_snapshot={new_in_snapshot}, restored={new_restored}; "
            f"restore_reported={reported}"
        )
        print(f"[lock100 run {run_no}] backup2 warnings="
              f"{b2['warnings']} copied={b2['files_copied']} "
              f"restored={latest['restored']} failed={latest['failed']} "
              f"LE_old={old_version}/{len(lock_edited)} "
              f"LE_current={current_version} "
              f"new_in_snapshot={new_in_snapshot} "
              f"new_restored={new_restored} reported={reported}")
    except LockProofError as exc:
        print(f"[lock100 run {run_no}] HARNESS_ERROR: {exc}")
        traceback.print_exc()
        raise
    except Exception as exc:
        notes.append(f"HARNESS_ERROR: {exc}")
        print(f"[lock100 run {run_no}] HARNESS_ERROR: {exc}")
        traceback.print_exc()
    finally:
        if rmtree_with_retries(temp_root):
            print(f"[lock100 run {run_no}] temp dir deleted")
        else:
            notes.append(f"WARNING: could not delete temp dir {temp_root}")
            print(f"[lock100 run {run_no}] WARNING: could not delete "
                  f"temp dir {temp_root}")

    row["notes"] = "; ".join(part for part in notes if part)
    return row


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def read_csv(path: Path) -> List[dict]:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def markdown_table(rows: List[dict],
                   columns: Optional[List[str]] = None) -> str:
    columns = columns or CSV_FIELDS
    out = [
        "| " + " | ".join(columns) + " |",
        "|" + "|".join("---" for _ in columns) + "|",
    ]
    for row in rows:
        values = []
        for column in columns:
            value = str(row.get(column, "") or "").replace("|", "\\|")
            values.append(value)
        out.append("| " + " | ".join(values) + " |")
    return "\n".join(out)


def findings_lines(rows: List[dict]) -> List[str]:
    lines = []
    for row in rows:
        scenario = row["scenario"]
        run_no = row["run"]
        n_files = int(row["n_files"])
        matching = row["files_matching"]
        lost = row["files_lost_vs_pre_attack"]
        expected = row["files_lost_post_snapshot_edits"]
        size_only = row["size_only_matching"]
        locked = row["locked_leftover"]

        status = "OK"
        if str(matching) != str(n_files):
            status = "RESTORE PROBLEM"
        elif str(lost) != str(expected):
            status = "RESTORE PROBLEM (excess loss)"

        lines.append(
            f"- {scenario} run {run_no}: {status}; "
            f"hash matching {matching}/{n_files}; "
            f"lost vs pre-attack {lost} (expected {expected}); "
            f"size-only matching {size_only}/{n_files}; "
            f"locked leftover {locked}."
        )
    return lines


def extra_findings_lines(rows: List[dict]) -> List[str]:
    lines = []
    for row in rows:
        scenario = row["scenario"]
        run_no = row["run"]
        if scenario == "chain100":
            lines.append(
                f"- chain100 run {run_no}: b1/b2/b3 copied "
                f"{row['backup1_files_copied']}/"
                f"{row['backup2_files_copied']}/"
                f"{row['backup3_files_copied']}; snapshots "
                f"{row['snapshot_count']}; latest matched state_2 "
                f"{row['latest_matching_state2']}/100; loss vs state_3 "
                f"{row['latest_lost_vs_pre_attack']} (expected "
                f"{row['latest_lost_expected']}); point-in-time matched "
                f"state_1 {row['pit_matching_state1']}/100; snapshot #2 only "
                f"changed={row['snapshot2_contains_only_changed']}."
            )
        else:
            lines.append(
                f"- lock100 run {run_no}: backup #2 copied "
                f"{row['backup2_files_copied']} with "
                f"{row['backup2_copy_warnings']} copy warning(s); restored "
                f"{row['restored_total']}, failed {row['restore_failed']}; "
                f"locked edited old/current "
                f"{row['locked_edited_restored_as_snapshot1_version']}/"
                f"{row['locked_edited_restored_as_current']}; locked new "
                f"in any snapshot={row['locked_new_in_any_snapshot']}, "
                f"restored={row['locked_new_restored']}; restore reported "
                f"warning/failure="
                f"{row['restore_reported_warning_or_failure']}."
            )
        if row.get("notes"):
            lines.append(f"  - notes: {row['notes']}")
    return lines


def run_standard_main(scenarios: List[str], runs: int, seed: int) -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = RESULTS_DIR / f"recovery_{timestamp}.csv"
    md_path = RESULTS_DIR / f"recovery_{timestamp}.md"
    counter = 2
    while csv_path.exists() or md_path.exists():
        csv_path = RESULTS_DIR / f"recovery_{timestamp}_{counter}.csv"
        md_path = RESULTS_DIR / f"recovery_{timestamp}_{counter}.md"
        counter += 1

    header_lines = build_header_lines(seed)
    print("=" * 78)
    for line in header_lines:
        print(line)
    print("=" * 78)
    print(f"CSV: {csv_path}")
    print(f"MD:  {md_path}")
    print(
        f"scenarios={','.join(scenarios)} runs_per_scenario={runs} "
        f"seed={seed}"
    )

    rows = []
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        handle.flush()
        for scenario in scenarios:
            for run_no in range(1, runs + 1):
                row = run_once(scenario, run_no, seed)
                writer.writerow(row)
                handle.flush()
                rows.append(row)

    # Print the table from the CSV on disk, not from in-memory rows.
    csv_rows = read_csv(csv_path)
    table = markdown_table(csv_rows)

    print("\n" + "=" * 78)
    print("RUNS (read back from CSV)")
    print("=" * 78)
    print(table)
    print()

    findings = findings_lines(csv_rows)
    print("FINDINGS")
    for line in findings:
        print(line)

    with open(md_path, "w", encoding="utf-8", newline="") as handle:
        handle.write(f"# Recovery measurement - {timestamp}\n\n")
        handle.write("## Environment\n\n")
        handle.write("\n".join(header_lines))
        handle.write("\n\n## Definitions\n\n")
        handle.write("\n".join(f"- {item}" for item in DEFINITIONS))
        handle.write("\n\n## Runs\n\n")
        handle.write(table)
        handle.write("\n\n## Findings\n\n")
        handle.write("\n".join(findings))
        handle.write("\n")

    print(f"\nCSV written to: {csv_path}")
    print(f"MD written to:  {md_path}")
    return 0


def run_extra_main(extra_scenarios: List[str], runs: int, seed: int) -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = RESULTS_DIR / f"recovery_extra_{timestamp}.csv"
    md_path = RESULTS_DIR / f"recovery_extra_{timestamp}.md"
    counter = 2
    while csv_path.exists() or md_path.exists():
        csv_path = RESULTS_DIR / f"recovery_extra_{timestamp}_{counter}.csv"
        md_path = RESULTS_DIR / f"recovery_extra_{timestamp}_{counter}.md"
        counter += 1

    header_lines = build_header_lines(seed)
    print("=" * 78)
    for line in header_lines:
        print(line)
    print("=" * 78)
    print(f"CSV: {csv_path}")
    print(f"MD:  {md_path}")
    print(
        f"extra_scenarios={','.join(extra_scenarios)} "
        f"runs_per_scenario={runs} seed={seed}"
    )

    rows = []
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=EXTRA_CSV_FIELDS)
        writer.writeheader()
        handle.flush()
        for scenario in extra_scenarios:
            for run_no in range(1, runs + 1):
                try:
                    if scenario == "chain100":
                        row = run_chain100(run_no, seed)
                    else:
                        row = run_lock100(run_no, seed)
                except LockProofError as exc:
                    print(f"[{scenario} run {run_no}] run aborted and not "
                          f"recorded: {exc}")
                    continue
                writer.writerow(row)
                handle.flush()
                rows.append(row)

    csv_rows = read_csv(csv_path)
    table = markdown_table(csv_rows, EXTRA_CSV_FIELDS)

    print("\n" + "=" * 78)
    print("EXTRA RUNS (read back from CSV)")
    print("=" * 78)
    print(table)
    print()

    findings = extra_findings_lines(csv_rows)
    print("FINDINGS")
    for line in findings:
        print(line)

    with open(md_path, "w", encoding="utf-8", newline="") as handle:
        handle.write(f"# Extra recovery measurement - {timestamp}\n\n")
        handle.write("## Environment\n\n")
        handle.write("\n".join(header_lines))
        handle.write("\n\n## Definitions\n\n")
        handle.write("\n".join(f"- {item}" for item in EXTRA_DEFINITIONS))
        handle.write("\n\n## Runs\n\n")
        handle.write(table)
        handle.write("\n\n## Findings\n\n")
        handle.write("\n".join(findings))
        handle.write("\n")

    print(f"\nCSV written to: {csv_path}")
    print(f"MD written to:  {md_path}")
    return 0


def main() -> int:
    all_names = SCENARIO_NAMES + EXTRA_SCENARIO_NAMES
    parser = argparse.ArgumentParser(
        description=(
            "Backup/restore recovery harness for backup_agent.py + "
            f"restore.py (scenarios: {', '.join(all_names)})"
        )
    )
    parser.add_argument(
        "--runs", type=int, default=1,
        help="Runs per scenario (default: 1)",
    )
    parser.add_argument(
        "--scenarios", default="files10,files100",
        help=(
            "Comma-separated scenarios (default: files10,files100). "
            f"Allowed: {', '.join(all_names)}"
        ),
    )
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_SEED,
        help=f"Base seed (default: {DEFAULT_SEED})",
    )
    args = parser.parse_args()

    if args.runs < 1:
        parser.error("--runs must be at least 1")

    requested = [
        part.strip() for part in args.scenarios.split(",") if part.strip()
    ]
    if not requested:
        parser.error("--scenarios must not be empty")
    invalid = [name for name in requested if name not in all_names]
    if invalid:
        parser.error(
            f"unknown scenario(s): {', '.join(invalid)}; "
            f"allowed: {', '.join(all_names)}"
        )
    scenarios = list(dict.fromkeys(requested))

    if sys.version_info[:2] != (3, 11):
        print(
            f"WARNING: Python {sys.version.split()[0]} is running; "
            "the measurement environment is Python 3.11"
        )

    selected_existing = [name for name in scenarios if name in SCENARIOS]
    selected_extra = [name for name in scenarios if name in EXTRA_SCENARIOS]

    if selected_existing and not selected_extra:
        return run_standard_main(selected_existing, args.runs, args.seed)
    if selected_extra and not selected_existing:
        return run_extra_main(selected_extra, args.runs, args.seed)

    # Mixed request: preserve the existing output format for the original
    # scenarios, and write the extra scenarios to their own file.
    rc = run_standard_main(selected_existing, args.runs, args.seed)
    if rc != 0:
        return rc
    return run_extra_main(selected_extra, args.runs, args.seed)


if __name__ == "__main__":
    raise SystemExit(main())
