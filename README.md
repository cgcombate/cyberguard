# CyberGuard SME — File Activity Monitor (Prototype)

This is Objective 1 + the first pass of Objective 3: a working file-system
monitor that watches a folder, computes entropy on every write, and flags
ransomware-like behavior in real time.

## Setup

```
python -m venv .venv
.venv\Scripts\activate        # PowerShell (use source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt
```

Always run from inside the venv so the watchdog version matches what you
tested with (`.venv` currently has watchdog 6.0.0).

## Run the monitor

```
python file_monitor.py "test folder"
```

- **Quote the folder path if it contains spaces** — otherwise PowerShell
  splits it into separate arguments and argparse fails with
  `unrecognized arguments: ...`
- `folder` — any folder. Start with a test folder, never a real
  data folder, until you trust the detection logic.
- `--window` — how many seconds of recent activity to look at (default 10)
- `--event-threshold` — how many file changes in that window before we
  evaluate for an alert (default 15)
- `--entropy-threshold` — average entropy (0–8 scale) considered "high"
  (default 7.5)
- `--max-extensions` — funneling limit: alert requires this many or fewer
  distinct file types touched in the window (default 3)
- `--log` — CSV file to write every event to (default `activity_log.csv`)

Leave it running in one terminal.

## Test it with the simulator

In a second terminal:

```
python simulate_test_activity.py "test folder"
```

This creates 20 dummy text files, does a few slow "normal" edits (should
NOT alert), then — after you press Enter — rapidly rewrites and renames all
of them with random bytes (should alert). Only ever point this at a
dedicated test folder; it deletes/overwrites everything inside.

Useful flags (for repeatable Objective 4 runs):

- `--yes` — skip both interactive prompts (monitor-style unattended runs)
- `--delay SECONDS` — pause between ransomware-style writes (default 0.05;
  raise it to simulate a slower attack when tuning thresholds)
- `--files N` — how many dummy files to create (default 20)
- `--seed N` — seed the RNG so the "normal activity" file selection is
  reproducible across runs

## Analyze a run (Objective 4 numbers)

After a test run, replay its log:

```
python analyze_log.py activity_log.csv --window 2 --event-threshold 10
```

**Pass the same threshold flags the monitor run used.** The analyzer
replays the CSV through the same `SuspicionTracker` code the live monitor
uses and reports:

- first-detection timestamp and latency from the first high-entropy event
  (your detection-time number)
- how many alert bursts the run produced
- biggest event burst in any rolling window
- entropy / event-type / extension breakdowns

Alerts fire **once per burst** (the tracker latches until the window ages
out), so the analyzer's burst count matches the banners you saw on screen.
CSV timestamps have millisecond precision so sub-second latency numbers
are meaningful.

## Tests

```
python -m pytest -q
```

Unit tests for the entropy math, `read_sample`, and `SuspicionTracker`
scoring (thresholds, funneling, the one-alert-per-burst latch, and log
replay).

## What we already learned from testing this

Three things came up when we actually ran monitor + simulator together,
all worth mentioning in your methodology write-up:

1. **Renamed files need special handling.** Ransomware (and our simulator)
   writes new content and renames the file within milliseconds. The
   `modified` event often fires when the file has *already* been renamed,
   so reading its old path fails. The fix: read entropy from the file's
   *new* path when a rename event fires (`on_moved` in the code) — that's
   the one guaranteed to still exist.

2. **A window that's too long dilutes the signal.** With a 5-second window,
   a few leftover ordinary edits from right before the attack (low entropy)
   got averaged in with the attack's high-entropy renames, pulling the
    average just under the alert threshold — a false negative. Shortening
    the window to match how fast a real burst happens fixed it:

    ```
    python file_monitor.py "test folder" --window 2 --event-threshold 10
    ```

    This is a legitimate finding for your Objective 4 discussion:
   detection accuracy is sensitive to window size, and it needs to be tuned
   against your own test data rather than guessed.

3. **Windows locks files at the worst moment.** During a burst, both the
   monitor's entropy read and the simulator's `os.rename` can hit sharing
   violations (writer or antivirus still holds the file — WinError 32
   crashed the first automated test run). Fixes now in the code:
   `read_sample()` briefly retries on locks, events still count toward the
   *rate* when their entropy read fails (the average uses only scored
   events, so an all-unscored burst still can't alert — conservative), and
   the simulator retries renames. Without this, a full 20-file attack run
   produced **zero** alerts.

## Where this fits in the bigger system

This script is the "File activity monitor" + a first-pass "Detection
engine" from the architecture diagram. The `_maybe_alert()` method in
`file_monitor.py` is the hook point — that's where your Objective 3 code
(owner notification, network isolation) plugs in once it exists. The
backup module (Objective 2) is a separate, independent script that isn't
built yet.

## Known limitations 

- Detects at the *file* level, not the *process* level — it can't yet tell
  you *which running program* is responsible, only which files changed.
  Process-level attribution would need OS-level APIs (ETW on Windows) and
  is a reasonable "future work" item.
- Thresholds (`--window`, `--event-threshold`, `--entropy-threshold`) are
  starting points, not final numbers. Tuning them against real test runs
  is literally your Objective 4.
- Entropy sampling only reads the first 4KB of each file for speed — good
  enough to catch encryption, but a deliberately slow/partial-encryption
  ransomware variant could sample below that.
