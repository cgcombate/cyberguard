"""Safety tests for the merge-ready canary feature.

Covers the small fixes that make the canary feature safe to merge:

1. ``canary.is_canary_artifact`` recognises decoys and renamed/encrypted
   variants (``*.locked``, ``*_archived``).
2. ``backup_agent.scan_source`` skips decoy artifacts.
3. ``normal_activity`` candidate lists skip decoy artifacts and keep RNG
   consumption identical when no decoys exist.
4. ``seed_demo_data._clean_folder`` keeps decoy artifacts.
5. ``file_monitor`` canary alerts do not arm the behaviour cooldown/latch.
6. ``file_monitor`` validates ``CG_CANARY_DEBOUNCE_SECONDS`` only when
   canaries are enabled (CLI value is always validated).
7. ``start_system`` prints the canary line only when enabled.

No sleeping is used; all debounce/timing paths are faked where needed.
"""

import os
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import backup_agent  # noqa: E402
import canary  # noqa: E402
import file_monitor as fm  # noqa: E402
import normal_activity  # noqa: E402
import seed_demo_data  # noqa: E402


DECOY_NAMES = list(canary.CANARY_FILENAMES)


class FakeAlertWriter:
    def __init__(self):
        self.rows = []

    def enqueue(self, *args, **kwargs):
        self.rows.append((args, kwargs))


def _alert_dict(reason=None):
    alert = {
        "event_count": 1,
        "window_seconds": 0,
        "distinct_extensions": 1,
        "avg_entropy": 0.0,
    }
    if reason:
        alert["reason"] = reason
    return alert


def _make_handler(tmp_path, writer):
    logger = fm.ActivityLogger(str(tmp_path / "activity.csv"))
    handler = fm.WatchedFolderHandler(
        logger, fm.SuspicionTracker(), folder=str(tmp_path),
        db_path="fake.db", alert_cooldown=30.0, alert_writer=writer,
        enable_canary=False,
    )
    return handler, logger


# ---------------------------------------------------------------------------
# 1. is_canary_artifact
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "!00_cg_canary_payroll.xlsx",
    "!00_cg_canary_credentials.txt",
    "~00_cg_canary_backup_keys.docx",
    "!00_cg_canary_credentials.txt.locked",
    "!00_cg_canary_credentials_archived.txt",
    "~00_cg_canary_backup_keys.docx.locked",
])
def test_is_canary_artifact_true_for_decoys_and_variants(name):
    assert canary.is_canary_artifact(name) is True
    assert canary.is_canary_artifact(str(Path("sub") / name)) is True


@pytest.mark.parametrize("name", [
    "report.txt",
    "invoice_2024.locked",
    "backup_keys.docx",
    "notes_canary_evil.txt",
    "plain.txt",
    None,
])
def test_is_canary_artifact_false_for_unrelated_paths(name):
    assert canary.is_canary_artifact(name) is False


# ---------------------------------------------------------------------------
# 2. backup_agent.scan_source skips decoy artifacts
# ---------------------------------------------------------------------------

def test_backup_scan_source_skips_decoy_artifacts(tmp_path):
    (tmp_path / "ordinary.txt").write_text("hello", encoding="utf-8")
    (tmp_path / DECOY_NAMES[1]).write_text("decoy", encoding="utf-8")
    (tmp_path / "!00_cg_canary_credentials.txt.locked").write_text(
        "encrypted", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "!00_cg_canary_payroll.xlsx").write_text("encrypted",
                                                    encoding="utf-8")
    (sub / "ordinary.csv").write_text("a,b", encoding="utf-8")

    found = {p.as_posix() for p in backup_agent.scan_source(tmp_path)}

    assert found == {"ordinary.txt", "sub/ordinary.csv"}


# ---------------------------------------------------------------------------
# 3. normal_activity candidate lists skip decoy artifacts
# ---------------------------------------------------------------------------

def _make_activity_tree(root: Path) -> None:
    for sub in ("sales", "inventory", "reports"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    for i in range(15):
        (root / f"ordinary_{i}.txt").write_text(f"line {i}\n", encoding="utf-8")
    for name in DECOY_NAMES:
        (root / name).write_text("decoy", encoding="utf-8")
        (root / "sales" / name).write_text("decoy", encoding="utf-8")
        (root / "reports" / name).write_text("decoy", encoding="utf-8")


def test_bulk_copy_never_copies_a_decoy(tmp_path):
    for seed in range(25):
        root = tmp_path / f"copy_{seed}"
        root.mkdir()
        _make_activity_tree(root)
        normal_activity.action_bulk_copy(
            random.Random(seed), root, tmp_path / f"log_{seed}.csv")
        copied = [
            p for p in root.rglob("*")
            if p.is_file() and p.parent.name.startswith("bulk_copy_")
        ]
        assert copied, f"seed {seed}: expected a bulk copy"
        for p in copied:
            assert canary.is_canary_artifact(p) is False
        for name in DECOY_NAMES:
            assert (root / name).exists(), f"seed {seed}: decoy {name} lost"


def test_bulk_rename_never_renames_a_decoy(tmp_path):
    for seed in range(25):
        root = tmp_path / f"rename_{seed}"
        root.mkdir()
        reports = root / "reports"
        reports.mkdir()
        for i in range(8):
            (reports / f"report_{i}.txt").write_text("data\n", encoding="utf-8")
        decoy = reports / DECOY_NAMES[1]
        decoy.write_text("decoy", encoding="utf-8")
        normal_activity.action_bulk_rename(
            random.Random(seed), root, tmp_path / f"rlog_{seed}.csv")
        assert decoy.exists(), f"seed {seed}: decoy was renamed"
        renamed = list(reports.glob("*_archived.txt"))
        assert len(renamed) == 5
        for p in renamed:
            assert canary.is_canary_artifact(p) is False


def test_bulk_copy_and_rename_choices_unchanged_without_decoys(tmp_path):
    # No decoys: for a fixed seed the chosen source set must be identical.
    root = tmp_path / "clean"
    root.mkdir()
    for i in range(12):
        (root / f"f_{i}.txt").write_text("x\n", encoding="utf-8")
    src = [p for p in root.rglob("*")
           if p.is_file() and p.suffix in (".csv", ".txt", ".json")]
    expected_bulk = {p.name for p in random.Random(7).sample(
        src, min(30, len(src)))}
    normal_activity.action_bulk_copy(
        random.Random(7), root, tmp_path / "bulk_log.csv")
    copied = {p.name for p in root.rglob("*")
              if p.is_file() and p.parent.name.startswith("bulk_copy_")}
    assert copied == expected_bulk

    reports = root / "reports"
    reports.mkdir()
    for i in range(8):
        (reports / f"r_{i}.txt").write_text("x\n", encoding="utf-8")
    txts = list(reports.glob("*.txt"))
    chosen = random.Random(7).sample(txts, min(5, len(txts)))
    expected_renamed = {f.stem + "_archived" + f.suffix for f in chosen}
    normal_activity.action_bulk_rename(
        random.Random(7), root, tmp_path / "rename_log.csv")
    renamed = {p.name for p in reports.glob("*_archived.txt")}
    assert renamed == expected_renamed


# ---------------------------------------------------------------------------
# 4. seed_demo_data._clean_folder keeps decoy artifacts
# ---------------------------------------------------------------------------

def test_seed_clean_folder_keeps_decoy_artifacts(tmp_path, capsys):
    decoy = tmp_path / "!00_cg_canary_credentials.txt"
    decoy.write_text("decoy", encoding="utf-8")
    decoy_locked = tmp_path / "!00_cg_canary_credentials.txt.locked"
    decoy_locked.write_text("encrypted", encoding="utf-8")
    ordinary = tmp_path / "ordinary.txt"
    ordinary.write_text("x", encoding="utf-8")

    removed = seed_demo_data._clean_folder(tmp_path)

    assert decoy.exists()
    assert decoy_locked.exists()
    assert not ordinary.exists()
    assert seed_demo_data.is_canary_artifact(decoy_locked) is True
    assert removed == 1
    assert "Kept 2 canary decoy file(s)." in capsys.readouterr().out


def test_reset_demo_baseline_check_ignores_canary_decoys(tmp_path, monkeypatch):
    import start_system  # noqa: E402

    monkeypatch.setattr(start_system, "WATCHED_FOLDER", tmp_path)
    for name in DECOY_NAMES:
        path = tmp_path / name
        path.write_bytes(canary._canary_content(name))

    ok, messages = start_system.baseline_check()

    assert ok is True
    assert messages == []


# ---------------------------------------------------------------------------
# 5. file_monitor: canary vs behaviour alert ordering
# ---------------------------------------------------------------------------

def test_canary_then_behaviour_alert_still_emits_behaviour(tmp_path):
    writer = FakeAlertWriter()
    handler, logger = _make_handler(tmp_path, writer)
    try:
        handler._maybe_alert(_alert_dict("canary_tripwire"), force=True)
        assert len(writer.rows) == 1
        # Canary must not arm the behaviour cooldown.
        assert handler._last_alert_ts is None

        handler._maybe_alert(_alert_dict(), force=False)
        assert len(writer.rows) == 2
        assert handler._last_alert_ts is not None
    finally:
        logger.close()


def test_behaviour_then_canary_alert_still_emits_canary(tmp_path):
    writer = FakeAlertWriter()
    handler, logger = _make_handler(tmp_path, writer)
    try:
        handler._maybe_alert(_alert_dict(), force=False)
        assert len(writer.rows) == 1
        assert handler._last_alert_ts is not None

        handler.tracker._alerted = False
        handler._maybe_alert(_alert_dict("canary_tripwire"), force=True)
        assert len(writer.rows) == 2
        # Canary must not touch the behaviour latch.
        assert handler.tracker._alerted is False
    finally:
        logger.close()


# ---------------------------------------------------------------------------
# 5b. file_monitor: debounce env validation gating
# ---------------------------------------------------------------------------

def test_debounce_env_ignored_when_canaries_disabled():
    assert fm.resolve_canary_debounce_setting(None, "not-a-number", False) == 2.0
    assert fm.resolve_canary_debounce_setting(None, None, False) == 2.0


def test_debounce_env_rejected_when_canaries_enabled():
    with pytest.raises(ValueError) as excinfo:
        fm.resolve_canary_debounce_setting(None, "not-a-number", True)
    assert "CG_CANARY_DEBOUNCE_SECONDS" in str(excinfo.value)


def test_cli_debounce_still_validated_when_canaries_disabled():
    with pytest.raises(ValueError):
        fm.resolve_canary_debounce_setting("-5", None, False)
    assert fm.resolve_canary_debounce_setting("0", "bogus", False) == 0.0
    assert fm.resolve_canary_debounce_setting("3.5", "9.9", True) == 3.5


# ---------------------------------------------------------------------------
# 6. start_system launcher canary line
# ---------------------------------------------------------------------------

def _run_launcher_main(monkeypatch, capsys, tmp_path, argv):
    import start_system  # noqa: E402

    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(start_system, "CANARY_ENABLED", False)
    monkeypatch.setattr(start_system, "WATCHED_FOLDER", tmp_path / "watch")
    monkeypatch.setattr(start_system, "BACKUP_DESTINATION", tmp_path / "backups")
    monkeypatch.setattr(start_system, "validate_config", lambda: [])
    monkeypatch.setattr(start_system, "start_component", lambda comp: False)
    monkeypatch.setattr(start_system, "stop_all", lambda: {})
    rc = start_system.main()
    return rc, capsys.readouterr().out


def test_launcher_prints_no_canary_line_when_disabled(monkeypatch, capsys,
                                                     tmp_path):
    rc, out = _run_launcher_main(monkeypatch, capsys, tmp_path,
                                 ["start_system.py", "--disable-canary"])
    assert rc == 1
    assert "Canary tripwire" not in out


def test_launcher_prints_canary_line_when_enabled(monkeypatch, capsys, tmp_path):
    rc, out = _run_launcher_main(monkeypatch, capsys, tmp_path,
                                 ["start_system.py", "--enable-canary"])
    assert rc == 1
    assert "Canary tripwire:  enabled" in out
