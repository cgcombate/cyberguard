"""
CyberGuard SME - Test Activity Simulator
------------------------------------------
Creates dummy files, then simulates two behaviors so you can watch
file_monitor.py react to each:

  1. Normal activity - a few slow, ordinary edits (should NOT alert)
  2. Ransomware-like activity - many fast, high-entropy rewrites +
     renames (SHOULD trigger the monitor's suspicion alert)

Safety: this script ONLY creates and changes files inside the folder you
point it at. Always use a dedicated, empty test folder - never point it at
a real data folder. This does not use or download any real malware; the
"encryption" is just os.urandom() bytes standing in for encrypted content,
which is exactly the entropy signal a real detector has to catch.

How to use:
    python simulate_test_activity.py "test folder"
    python simulate_test_activity.py "test folder" --yes --seed 42 --delay 0.05
"""

import argparse
import os
import random
import re
import time


def clean_previous(folder: str) -> int:
    """Deletes document_*.txt files (and their .locked copies) left behind
    by earlier runs so repeated tests start clean. Only touches this
    script's own naming pattern - never other files in the folder."""
    if not os.path.isdir(folder):
        return 0
    pattern = re.compile(r"document_\d+\.txt(\.locked)?$")
    removed = 0
    for name in os.listdir(folder):
        if pattern.match(name):
            os.remove(os.path.join(folder, name))
            removed += 1
    return removed


def make_dummy_files(folder: str, count: int = 20):
    os.makedirs(folder, exist_ok=True)
    paths = []
    for i in range(count):
        path = os.path.join(folder, f"document_{i}.txt")
        with open(path, "w") as f:
            f.write("This is a normal, boring text file.\n" * 20)
        paths.append(path)
    return paths


def simulate_normal_activity(paths, delay=1.5):
    print("Simulating normal activity (slow, occasional edits)...")
    sample = random.sample(paths, min(5, len(paths)))
    for path in sample:
        time.sleep(delay)
        with open(path, "a") as f:
            f.write(f"Edited at {time.time()}\n")
        print(f"  edited {os.path.basename(path)}")


def _rename_with_retry(src: str, dst: str, attempts: int = 8,
                       delay: float = 0.05) -> bool:
    """os.rename can throw WinError 32 when the monitor (or antivirus) has
    the file open at that exact moment. Retry briefly instead of crashing."""
    for _ in range(attempts):
        try:
            os.rename(src, dst)
            return True
        except PermissionError:
            time.sleep(delay)
    return False


def simulate_ransomware_like_activity(paths, delay=0.05):
    print("\nSimulating ransomware-like activity (fast, high-entropy rewrites)...")
    failed = 0
    for path in paths:
        time.sleep(delay)
        random_bytes = os.urandom(2048)  # stand-in for "encrypted" content
        locked_path = path + ".locked"
        with open(path, "wb") as f:
            f.write(random_bytes)
        if not _rename_with_retry(path, locked_path):
            failed += 1
            print(f"  WARNING: could not rename {os.path.basename(path)} "
                  f"(file kept busy too long)")
            continue
        print(f"  rewrote+renamed {os.path.basename(path)} -> "
              f"{os.path.basename(locked_path)}")
    if failed:
        print(f"  {failed} file(s) could not be renamed this run.")


def main():
    parser = argparse.ArgumentParser(
        description="Simulate normal vs ransomware-like activity for testing"
    )
    parser.add_argument("folder", help="Dedicated TEST folder (dummy files created here)")
    parser.add_argument("--files", type=int, default=20)
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Skip interactive prompts (for scripted/repeatable runs)")
    parser.add_argument("--delay", type=float, default=0.05,
                        help="Seconds between ransomware-style writes (default 0.05)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Seed the RNG so normal-activity file selection is reproducible")
    args = parser.parse_args()

    if not args.yes:
        confirm = input(
            f"This will create and modify test files inside:\n"
            f"  {os.path.abspath(args.folder)}\n"
            f"Continue? [y/N] "
        )
        if confirm.lower() != "y":
            print("Cancelled.")
            return

    if args.seed is not None:
        random.seed(args.seed)

    removed = clean_previous(args.folder)
    if removed:
        print(f"Removed {removed} file(s) left over from a previous run.")

    paths = make_dummy_files(args.folder, args.files)
    print(f"Created {len(paths)} dummy files in {args.folder}\n")

    simulate_normal_activity(paths)
    if args.yes:
        time.sleep(1)
    else:
        input("\nPress Enter to start the ransomware-like simulation...")
    simulate_ransomware_like_activity(paths, delay=args.delay)

    print("\nDone. Check the monitor's console output and activity_log.csv")


if __name__ == "__main__":
    main()
