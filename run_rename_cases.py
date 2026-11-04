"""
Run the five rename/detection cases against file_monitor.py and save raw results.

This script does NOT modify file_monitor.py or any existing file. It creates:
  results/rename_cases_<date>.csv
  results/rename_cases_raw/<run>_stdout.txt
  results/rename_cases_raw/<run>_events.csv

Each run gets a fresh temp folder, a fresh monitor process, and a fresh
monitor CSV log. The monitor is started with the current venv Python in
unbuffered mode and without --db.
"""

import csv
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import date, datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
RAW_DIR = RESULTS_DIR / "rename_cases_raw"
RUN_DATE = date.today().isoformat()
CSV_PATH = RESULTS_DIR / f"rename_cases_{RUN_DATE}.csv"

WINDOW = 2
EVENT_THRESHOLD = 10
STARTUP_WAIT = 3.0
POST_ACTION_WAIT = 6.0

EVENT_RE = re.compile(
    r"^\[\d{2}:\d{2}:\d{2}\] \[(CREATED|MODIFIED|RENAME|DELETE)\]"
)
BANNER_MARKER = "POSSIBLE RANSOMWARE-LIKE ACTIVITY DETECTED"


def run_command(cmd):
    """Run a command and print its exact stdout/stderr."""
    print(f"$ {' '.join(cmd)}")
    proc = subprocess.run(
        cmd, cwd=str(BASE_DIR), capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    print(output.rstrip())
    print()


def make_note_files(folder: Path, count: int = 10):
    for i in range(1, count + 1):
        text = "\n".join([f"Sample note {i}"] * 20)
        (folder / f"note_{i}.txt").write_text(text, encoding="utf-8")


def case_a(folder: Path) -> int:
    """Rename all 10 files to <name>.locked, no content change."""
    ops = 0
    for i in range(1, 11):
        src = folder / f"note_{i}.txt"
        src.replace(folder / f"note_{i}.txt.locked")
        ops += 1
    return ops


def case_b(folder: Path) -> int:
    """Overwrite each file with 2048 random bytes, then rename it."""
    ops = 0
    for i in range(1, 11):
        src = folder / f"note_{i}.txt"
        src.write_bytes(os.urandom(2048))
        ops += 1
        src.replace(folder / f"note_{i}.txt.locked")
        ops += 1
    return ops


def case_c(folder: Path) -> int:
    """Rename the 10 files to .locked, one per second."""
    ops = 0
    for i in range(1, 11):
        src = folder / f"note_{i}.txt"
        src.replace(folder / f"note_{i}.txt.locked")
        ops += 1
        if i < 10:
            time.sleep(1.0)
    return ops


def case_d(folder: Path) -> int:
    """Create 10 NEW low-entropy .txt files at once."""
    ops = 0
    for i in range(1, 11):
        text = "\n".join([f"New sample note {i}"] * 20)
        (folder / f"new_{i}.txt").write_text(text, encoding="utf-8")
        ops += 1
    return ops


def case_e(folder: Path) -> int:
    """Control: do nothing for 10 seconds."""
    time.sleep(10.0)
    return 0


CASES = {
    "A": ("rename all 10 files to <name>.locked, no content change", case_a),
    "B": ("overwrite each file with 2048 random bytes then rename", case_b),
    "C": ("rename 10 files to .locked, one per second", case_c),
    "D": ("create 10 NEW low-entropy .txt files at once", case_d),
    "E": ("control: do nothing for 10 seconds", case_e),
}


def parse_banner(lines):
    """Return (banner_text, values, marker_index) from captured lines."""
    marker_index = None
    for i, (_ts, text) in enumerate(lines):
        if BANNER_MARKER in text:
            marker_index = i
            break

    if marker_index is None:
        return "", {}, None

    start = marker_index
    while start > 0 and not lines[start][1].startswith("="):
        start -= 1
    end = marker_index
    while end < len(lines) - 1 and not lines[end][1].startswith("="):
        end += 1

    banner_lines = [text for _ts, text in lines[start:end + 1]]
    banner_text = "\n".join(banner_lines)

    values = {
        "file_changes": "",
        "file_types": "",
        "avg_entropy": "",
        "banner_timestamp": "",
    }
    for _ts, text in lines[start:end + 1]:
        m = re.search(r"(\d+) file changes in (\d+)s", text)
        if m:
            values["file_changes"] = int(m.group(1))
        m = re.search(r"touching only (\d+) distinct file type", text)
        if m:
            values["file_types"] = int(m.group(1))
        m = re.search(r"average write entropy:\s*([0-9.]+)", text)
        if m:
            values["avg_entropy"] = float(m.group(1))
        m = re.match(r"^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\]", text)
        if m:
            values["banner_timestamp"] = m.group(1)

    return banner_text, values, marker_index


def run_case(case: str, rep: int):
    action_desc, action_fn = CASES[case]
    run_id = f"{case}{rep}"
    folder = Path(tempfile.mkdtemp(prefix=f"cg_rename_{case}_{rep}_"))
    make_note_files(folder)

    stdout_path = RAW_DIR / f"{run_id}_stdout.txt"
    log_path = RAW_DIR / f"{run_id}_events.csv"

    cmd = [
        sys.executable,
        "-u",
        str(BASE_DIR / "file_monitor.py"),
        str(folder),
        "--window", str(WINDOW),
        "--event-threshold", str(EVENT_THRESHOLD),
        "--log", str(log_path),
    ]

    print("=" * 70)
    print(f"RUN {run_id} | case {case} | repetition {rep}")
    print(f"folder: {folder}")
    print(f"monitor command: {' '.join(cmd)}")
    print(f"monitor log: {log_path}")
    print(f"stdout capture: {stdout_path}")
    print(f"action: {action_desc}")
    print()

    results = {
        "run_id": run_id,
        "case": case,
        "run_number": rep,
        "action": action_desc,
        "folder": str(folder),
        "monitor_stdout_file": str(stdout_path),
        "monitor_log_file": str(log_path),
        "flagged": "no",
        "banner_text": "",
        "banner_file_changes": "",
        "banner_file_types": "",
        "banner_avg_entropy": "",
        "seconds_to_banner": "",
        "event_lines": "",
        "event_line_count": 0,
        "file_operations_performed": 0,
        "error": "",
    }

    lines = []
    lines_lock = threading.Lock()
    proc = None
    reader = None
    # Keep the capture file open until the reader thread has exited. Closing it
    # while the reader is still draining stdout is what caused the old
    # "I/O operation on closed file" error after an aborted run.
    stdout_file = open(stdout_path, "w", encoding="utf-8", newline="")

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        def reader_thread():
            try:
                for line in proc.stdout:
                    stamp = time.monotonic()
                    text = line.rstrip("\r\n")
                    stdout_file.write(line)
                    stdout_file.flush()
                    with lines_lock:
                        lines.append((stamp, text))
            except (ValueError, OSError):
                # The pipe or capture file can be closed during shutdown.
                # The main thread owns cleanup and joining.
                return

        reader = threading.Thread(target=reader_thread, daemon=True)
        reader.start()

        time.sleep(STARTUP_WAIT)

        if proc.poll() is not None:
            raise RuntimeError(
                f"monitor exited before the case started "
                f"(return code {proc.returncode})"
            )

        action_start = time.monotonic()
        results["file_operations_performed"] = action_fn(folder)
        action_end = time.monotonic()

        time.sleep(POST_ACTION_WAIT)

        if proc.poll() is not None:
            raise RuntimeError(
                f"monitor exited during the case "
                f"(return code {proc.returncode})"
            )

        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

        if reader is not None:
            reader.join(timeout=10)

        with lines_lock:
            captured = list(lines)

        banner_text, values, marker_index = parse_banner(captured)
        event_lines = [text for _ts, text in captured if EVENT_RE.match(text)]

        results["flagged"] = "yes" if banner_text else "no"
        results["banner_text"] = banner_text
        results["banner_file_changes"] = values.get("file_changes", "")
        results["banner_file_types"] = values.get("file_types", "")
        results["banner_avg_entropy"] = values.get("avg_entropy", "")
        results["event_lines"] = "\n".join(event_lines)
        results["event_line_count"] = len(event_lines)

        if marker_index is not None:
            results["seconds_to_banner"] = round(
                captured[marker_index][0] - action_start, 3
            )

        print(f"flagged: {results['flagged']}")
        if banner_text:
            print("banner (verbatim):")
            print(banner_text)
            print(f"file changes: {results['banner_file_changes']}")
            print(f"file types: {results['banner_file_types']}")
            print(f"average entropy: {results['banner_avg_entropy']}")
            print(
                "seconds from first action to banner: "
                f"{results['seconds_to_banner']:.3f}"
            )
        else:
            print("banner: (none)")
            print("file changes: n/a")
            print("file types: n/a")
            print("average entropy: n/a")
            print("seconds from first action to banner: n/a")

        print(f"action duration: {action_end - action_start:.3f}s")
        print(f"event lines ({len(event_lines)}):")
        for line in event_lines:
            print(f"  {line}")
        print()

    except Exception as exc:
        results["error"] = f"{type(exc).__name__}: {exc}"
        print(f"ERROR in run {run_id}: {results['error']}")
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if reader is not None:
            reader.join(timeout=10)
        print()

    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if reader is not None:
            reader.join(timeout=10)
            if reader.is_alive() and proc is not None and proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
                reader.join(timeout=5)
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
        stdout_file.close()
        shutil.rmtree(folder, ignore_errors=True)

    return results


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    print(f"script python executable: {sys.executable}")
    run_command([sys.executable, "--version"])
    run_command(["git", "rev-parse", "--short", "HEAD"])
    run_command(["git", "status", "--short", "--", "file_monitor.py"])

    rows = []
    for case in "ABCDE":
        for rep in range(1, 4):
            rows.append(run_case(case, rep))

    fieldnames = [
        "run_id",
        "case",
        "run_number",
        "action",
        "folder",
        "monitor_stdout_file",
        "monitor_log_file",
        "flagged",
        "banner_text",
        "banner_file_changes",
        "banner_file_types",
        "banner_avg_entropy",
        "seconds_to_banner",
        "event_lines",
        "event_line_count",
        "file_operations_performed",
        "error",
    ]
    with open(CSV_PATH, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print("=" * 70)
    print(f"CSV written to: {CSV_PATH}")
    print(f"Raw monitor output directory: {RAW_DIR}")
    print(f"runs recorded: {len(rows)}")
    errors = [r for r in rows if r["error"]]
    print(f"runs with errors: {len(errors)}")
    for r in errors:
        print(f"  {r['run_id']}: {r['error']}")


if __name__ == "__main__":
    main()
