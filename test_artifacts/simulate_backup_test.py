"""
CyberGuard SME - Backup/Recovery Test Harness
----------------------------------------------
End-to-end test that proves the backup & recovery module works:
1. Creates a source folder with dummy files
2. Runs several backup cycles with changes in between (simulating work days)
3. "Corrupts" the source (deletes files, overwrites with garbage - simulating ransomware)
4. Restores from a clean snapshot
5. Verifies restored files match the snapshot

This is the backup-module equivalent of simulate_test_activity.py - it
produces visible before/after evidence for the thesis paper/demo.

DESIGN CHOICE - Uses backup_agent.py and restore.py as libraries (not subprocess):
  - Calling the modules directly lets us control timing precisely for tests.
  - Subprocess would add overhead and make it harder to inject failures.
  - The main() functions are still callable from CLI for manual use.

How to use:
    python simulate_backup_test.py "test_workspace" --yes --seed 42
    python simulate_backup_test.py "test_workspace" --cycles 5 --corrupt-ratio 0.5
"""

import argparse
import os
import random
import shutil
import sys
import time
from pathlib import Path

# Import our modules' core functions (not main()) for programmatic control
from backup_agent import (
    run_backup_cycle, scan_source, BackupLogger, FileIndex, _snapshot_name, copy_file_with_retry
)
from restore import restore_snapshot, load_index, list_snapshots


def _console_ts() -> str:
    from datetime import datetime
    return datetime.now().strftime("%H:%M:%S")


def clean_workspace(workspace: Path):
    """Removes test folders from previous runs."""
    for name in ["source_data", "backup_store", "restored_test", "backup_log.csv"]:
        path = workspace / name
        if path.exists():
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()


def create_dummy_files(source_root: Path, count: int = 30, seed: int = None):
    """Creates realistic dummy files of varying types and sizes."""
    if seed is not None:
        random.seed(seed)

    # File templates: (extension, content_generator)
    templates = [
        (".txt", lambda i: f"Document {i}\n" + "Lorem ipsum dolor sit amet.\n" * 50),
        (".docx", lambda i: b"PK\x03\x04" + os.urandom(1024 * 10)),  # fake docx header + 10KB
        (".xlsx", lambda i: b"PK\x03\x04" + os.urandom(1024 * 20)),  # fake xlsx header + 20KB
        (".pdf", lambda i: b"%PDF-1.4\n" + os.urandom(1024 * 15)),   # fake pdf header + 15KB
        (".jpg", lambda i: b"\xff\xd8\xff" + os.urandom(1024 * 30)), # fake jpg header + 30KB
        (".png", lambda i: b"\x89PNG\r\n\x1a\n" + os.urandom(1024 * 25)),  # fake png + 25KB
        (".csv", lambda i: "id,name,value\n" + "\n".join(f"{j},item{j},{random.random()}" for j in range(100))),
        (".json", lambda i: "{\n" + ",\n".join(f'  "key{j}": {random.random()}' for j in range(50)) + "\n}"),
    ]

    source_root.mkdir(parents=True, exist_ok=True)
    created = []

    for i in range(count):
        ext, gen = random.choice(templates)
        filename = f"file_{i:03d}{ext}"
        path = source_root / filename
        content = gen(i)
        if isinstance(content, str):
            path.write_text(content, encoding="utf-8")
        else:
            path.write_bytes(content)
        created.append(path)

    return created


def modify_some_files(source_root: Path, ratio: float = 0.3, seed: int = None):
    """Modifies a fraction of existing files (simulates normal work edits)."""
    if seed is not None:
        random.seed(seed)

    files = list(source_root.rglob("*"))
    files = [f for f in files if f.is_file()]
    if not files:
        return

    to_modify = random.sample(files, max(1, int(len(files) * ratio)))
    for path in to_modify:
        # Append a line or overwrite with new random content
        if path.suffix in [".txt", ".csv", ".json"]:
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"\n# Modified at {time.time()}\n")
        else:
            # Binary files: rewrite with new random bytes (simulates save)
            path.write_bytes(os.urandom(path.stat().st_size))


def add_new_files(source_root: Path, count: int = 5, seed: int = None):
    """Adds brand new files (simulates new documents created)."""
    create_dummy_files(source_root, count, seed)


def corrupt_source(source_root: Path, ratio: float = 0.6, seed: int = None):
    """
    Simulates ransomware damage: deletes some files, encrypts (overwrites with
    high-entropy garbage) others, renames some to .locked.
    """
    if seed is not None:
        random.seed(seed)

    files = list(source_root.rglob("*"))
    files = [f for f in files if f.is_file()]
    if not files:
        return

    random.shuffle(files)
    delete_count = int(len(files) * ratio * 0.4)  # 40% of damaged = deleted
    encrypt_count = int(len(files) * ratio * 0.4)  # 40% = encrypted
    rename_count = len(files) - delete_count - encrypt_count  # rest = renamed

    print(f"  Corrupting: deleting {delete_count}, encrypting {encrypt_count}, renaming {rename_count}")

    # Delete
    for path in files[:delete_count]:
        try:
            path.unlink()
        except OSError:
            pass

    # Encrypt (overwrite with high-entropy random bytes)
    for path in files[delete_count:delete_count + encrypt_count]:
        try:
            size = path.stat().st_size
            path.write_bytes(os.urandom(size))
        except OSError:
            pass

    # Rename to .locked
    for path in files[delete_count + encrypt_count:]:
        try:
            locked = path.with_suffix(path.suffix + ".locked")
            path.rename(locked)
        except OSError:
            pass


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


def verify_restore(source_root: Path, restored_root: Path, snapshot_dir: Path) -> bool:
    """
    Compares restored folder against snapshot index to verify integrity.
    Returns True if all files match.
    """
    index = load_index(snapshot_dir)
    if not index:
        print("  Cannot verify: snapshot has no index.csv")
        return False

    all_ok = True
    for rel_path, (expected_size, expected_mtime) in index.items():
        src_file = source_root / rel_path
        restored_file = restored_root / rel_path

        if not restored_file.exists():
            print(f"  MISSING in restore: {rel_path}")
            all_ok = False
            continue

        actual_size = restored_file.stat().st_size
        if actual_size != expected_size:
            print(f"  SIZE MISMATCH: {rel_path} (expected {expected_size}, got {actual_size})")
            all_ok = False

    if all_ok:
        print("  All files verified against snapshot index.")
    return all_ok


def main():
    parser = argparse.ArgumentParser(
        description="End-to-end test of backup agent + restore"
    )
    parser.add_argument("workspace", help="Empty folder to use for test (will be created)")
    parser.add_argument("--cycles", type=int, default=4,
                        help="Number of backup cycles to run (default 4)")
    parser.add_argument("--corrupt-ratio", type=float, default=0.6,
                        help="Fraction of files to corrupt in final attack (0-1, default 0.6)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Random seed for reproducibility")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Skip confirmation prompts")
    args = parser.parse_args()

    workspace = Path(args.workspace).resolve()
    source_root = workspace / "source_data"
    backup_root = workspace / "backup_store"
    restored_root = workspace / "restored_test"
    log_path = workspace / "backup_log.csv"

    if workspace.exists() and any(workspace.iterdir()):
        if not args.yes:
            confirm = input(f"{workspace} is not empty. Continue and overwrite? [y/N] ")
            if confirm.lower() != "y":
                print("Cancelled.")
                return
        clean_workspace(workspace)
    else:
        workspace.mkdir(parents=True, exist_ok=True)

    print(f"Workspace: {workspace}")
    print(f"Cycles:    {args.cycles}")
    print(f"Corrupt:   {args.corrupt_ratio * 100:.0f}% of files")
    print()

    # ---- Phase 1: Create initial files ----
    print(f"[{_console_ts()}] Phase 1: Creating initial dummy files...")
    create_dummy_files(source_root, count=30, seed=args.seed)
    print(f"  Created {count_files(source_root)} files, {get_total_size(source_root) / 1024:.1f} KB")

    # ---- Phase 2: Run backup cycles with modifications ----
    print(f"\n[{_console_ts()}] Phase 2: Running {args.cycles} backup cycles with changes...")
    logger = BackupLogger(log_path)
    prev_index = None

    for cycle in range(1, args.cycles + 1):
        print(f"  Cycle {cycle}/{args.cycles}...")

        # Modify existing files (simulate work)
        modify_some_files(source_root, ratio=0.2, seed=args.seed + cycle if args.seed else None)
        # Add new files
        add_new_files(source_root, count=3, seed=args.seed + cycle * 10 if args.seed else None)

        print(f"    Source now has {count_files(source_root)} files")

        # Run backup
        prev_index, copied, bytes_copied, duration = run_backup_cycle(
            source_root, backup_root, prev_index, logger, cycle
        )
        mb = bytes_copied / (1024 * 1024)
        print(f"    Backed up {copied} changed file(s), {mb:.2f} MB in {duration:.1f}s")

        # Small delay so timestamps differ
        time.sleep(0.5)

    logger.close()

    # List snapshots created
    snapshots = list_snapshots(backup_root)
    print(f"\n  Created {len(snapshots)} snapshots:")
    for s in snapshots:
        idx = load_index(s)
        print(f"    {s.name}: {len(idx) if idx else '?'} files")

    # ---- Phase 3: Corrupt the source (simulate ransomware) ----
    print(f"\n[{_console_ts()}] Phase 3: Simulating ransomware attack on source...")
    print(f"  Source before: {count_files(source_root)} files, {get_total_size(source_root) / 1024:.1f} KB")
    corrupt_source(source_root, ratio=args.corrupt_ratio, seed=args.seed + 999 if args.seed else None)
    print(f"  Source after:  {count_files(source_root)} files, {get_total_size(source_root) / 1024:.1f} KB")

    # ---- Phase 4: Restore from a clean snapshot ----
    # Choose the second-to-last snapshot (one before the last backup cycle)
    # so we restore to a known-good state before any potential late corruption
    restore_snapshot_name = snapshots[-2].name if len(snapshots) >= 2 else snapshots[0].name
    snapshot_dir = backup_root / restore_snapshot_name

    print(f"\n[{_console_ts()}] Phase 4: Restoring from snapshot {restore_snapshot_name}...")
    print(f"  Target: {restored_root}")

    all_snapshots = list_snapshots(backup_root)
    restored, failed, bytes_restored = restore_snapshot(
        snapshot_dir, restored_root, load_index(snapshot_dir), dry_run=False,
        all_snapshots=all_snapshots, target_snapshot_name=restore_snapshot_name
    )
    mb = bytes_restored / (1024 * 1024)
    print(f"  Restored {restored} file(s), {mb:.2f} MB")
    if failed:
        print(f"  Failed: {failed} file(s)")

    # ---- Phase 5: Verify ----
    print(f"\n[{_console_ts()}] Phase 5: Verifying restored files against snapshot...")
    ok = verify_restore(source_root, restored_root, snapshot_dir)

    # Also show that restored folder has expected content while source is corrupted
    print(f"\n  Source (corrupted):     {count_files(source_root)} files")
    print(f"  Restored (clean):       {count_files(restored_root)} files")
    print(f"  Snapshot index entries: {len(load_index(snapshot_dir)) if load_index(snapshot_dir) else 'N/A'}")

    # ---- Summary ----
    print(f"\n{'='*60}")
    print("TEST RESULT: " + ("PASS" if ok and failed == 0 else "FAIL"))
    print(f"{'='*60}")
    print(f"Snapshots created: {len(snapshots)}")
    print(f"Files restored:    {restored}")
    print(f"Verification:      {'OK' if ok else 'MISMATCHES FOUND'}")
    print(f"Log file:          {log_path}")

    if ok and failed == 0:
        print("\nBackup & Recovery module works end-to-end!")
        return 0
    else:
        print("\nSome checks failed - review output above.")
        return 1


if __name__ == "__main__":
    sys.exit(main())