"""
CyberGuard SME - Reset Demo
============================
Resets the watched demo folder to a clean, seeded state and verifies
the baseline check passes (no .locked files, no high-entropy files).

Usage:
    python reset_demo.py [--seed N]

This calls seed_demo_data.py to re-seed the folder, then runs the
same baseline check used by start_system.py.
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import BASE_DIR, WATCHED_FOLDER  # noqa: E402


def main():
    parser = argparse.ArgumentParser(
        description="Reset the watched demo folder to a clean seeded state."
    )
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed for reproducible output (default: 42)")
    args = parser.parse_args()

    print("=" * 60)
    print("CyberGuard SME - Reset Demo")
    print("=" * 60)
    print(f"Watched folder: {WATCHED_FOLDER}")
    print(f"Seed:           {args.seed}")
    print("=" * 60)

    # Re-seed the folder
    print("[reset] Seeding demo data...")
    seed_cmd = [sys.executable, str(BASE_DIR / "seed_demo_data.py"),
                "--seed", str(args.seed), "--folder", str(WATCHED_FOLDER)]
    seed = subprocess.run(seed_cmd, cwd=BASE_DIR, capture_output=True, text=True)
    print(seed.stdout)
    if seed.stderr:
        print("STDERR:", seed.stderr)
    if seed.returncode != 0:
        print("[reset] ERROR: seed_demo_data.py failed.")
        return 1

    # Run baseline check inline (import from start_system)
    print("\n[reset] Running baseline check...")
    sys.path.insert(0, str(BASE_DIR))
    from start_system import baseline_check, ENTROPY_HIGH_THRESHOLD  # noqa: E402

    ok, messages = baseline_check()
    if ok:
        print("[reset] BASELINE CHECK PASSED — no attack artifacts detected.")
        for m in messages:
            print(f"  - {m}")
    else:
        print("[reset] BASELINE CHECK FAILED:")
        for m in messages:
            print(f"  - {m}")
        return 1

    print("\n[reset] Demo folder is ready for testing.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
