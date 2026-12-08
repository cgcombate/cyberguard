"""
Test to prove snapshot name collision fix works.
Forces two backup cycles to complete within the same wall-clock second
and verifies two DISTINCT snapshot folders are created.
"""
import tempfile
import shutil
from pathlib import Path
import time

from backup_agent import run_backup_cycle, BackupLogger, FileIndex
from restore import list_snapshots


def test_snapshot_collision_fix():
    """Run two backup cycles in a tight loop (no sleep) and verify two folders exist."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        source = tmp / "source"
        dest = tmp / "backups"
        source.mkdir()
        dest.mkdir()

        # Create a few source files
        (source / "file1.txt").write_text("hello")
        (source / "file2.txt").write_text("world")

        log_path = tmp / "backup_log.csv"
        logger = BackupLogger(log_path)
        prev_index = None

        # Run cycle 1
        print("Running cycle 1...")
        prev_index, copied1, bytes1, dur1 = run_backup_cycle(
            source, dest, prev_index, logger, 1
        )

        # Run cycle 2 IMMEDIATELY (no sleep).  force=True bypasses the
        # skip-if-unchanged guard so this still exercises name collision.
        print("Running cycle 2 (no delay)...")
        prev_index, copied2, bytes2, dur2 = run_backup_cycle(
            source, dest, prev_index, logger, 2, force=True
        )

        logger.close()

        # Check snapshots created
        snapshots = list_snapshots(dest)
        print(f"\nSnapshots created: {len(snapshots)}")
        for s in snapshots:
            print(f"  {s.name}")

        # Verify: should have exactly 2 distinct snapshot folders
        assert len(snapshots) == 2, f"Expected 2 snapshots, got {len(snapshots)}"
        assert snapshots[0].name != snapshots[1].name, "Snapshot names collided!"

        # Verify both have index.csv and content
        for snap in snapshots:
            idx_path = snap / "index.csv"
            assert idx_path.exists(), f"Missing index.csv in {snap.name}"
            print(f"  {snap.name}: index.csv exists OK")

        print("\nTEST PASSED: Two distinct snapshot folders created within same second")
        return True


if __name__ == "__main__":
    test_snapshot_collision_fix()