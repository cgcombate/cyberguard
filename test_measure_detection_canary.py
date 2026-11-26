"""Canary evaluation support tests for the detection-latency harness.

Covers the merge-safe canary additions to measure_detection.py:

1. ``--enable-canary`` defaults to ``False`` and is accepted by the CLI parser.
2. Subprocess env sanitization: ambient ``CG_ENABLE_CANARY`` is stripped and no
   ``--enable-canary`` flag is passed when the harness flag is off.
3. ``canary_detected`` parses the monitor log into ``canary_triggered``.
4. The canary traversal orderings place the canary before / between / after the
   ordinary attack targets.
5. With two alerts in a run's DB, the harness selects the first (id=1) alert
   and attributes ``canary_triggered`` to that first alert only.
"""

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import measure_detection as md  # noqa: E402

REPO = Path(__file__).resolve().parent


def _harness_settings(enable_canary: bool = False) -> dict:
    return {
        "config_label": "test-tuned",
        "window_s": 2,
        "event_threshold": 10,
        "evidence_mode": "all",
        "grace_seconds": None,
        "precreate_wait_s": 0.0,
        "monitor_defaults": {
            "window": 10,
            "event_threshold": 15,
            "entropy_threshold": 7.5,
            "max_extensions": 3,
        },
        "launcher_defaults": False,
        "enable_canary": enable_canary,
        "jpg_dir": None,
        "mixed_dir": None,
        "copy_interval": 0.05,
    }


def _args_namespace(enable_canary: bool) -> SimpleNamespace:
    return SimpleNamespace(
        launcher_defaults=False,
        window=2,
        event_threshold=10,
        evidence_mode="all",
        grace_seconds=None,
        jpg_dir=None,
        mixed_dir=None,
        copy_interval=0.05,
        enable_canary=enable_canary,
    )


def test_enable_canary_flag_defaults_off_and_is_accepted():
    proc = subprocess.run(
        [sys.executable, str(REPO / "measure_detection.py"), "--help"],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0
    assert "--enable-canary" in proc.stdout


def test_enable_canary_resolve_settings_off_and_on():
    assert md.resolve_settings(_args_namespace(False), None)["enable_canary"] is False
    assert md.resolve_settings(_args_namespace(True), None)["enable_canary"] is True


def test_monitor_env_sanitized_when_canary_disabled(monkeypatch):
    captured = {}

    class FakeProc:
        pid = 4242

        def poll(self):
            return None

        def terminate(self):
            return None

        def wait(self, timeout=None):
            return 0

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = kwargs.get("env")
        return FakeProc()

    monkeypatch.setattr(md.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(md, "wait_for_ready", lambda *a, **k: None)
    monkeypatch.setattr(md, "poll_for_alert", lambda *a, **k: None)
    monkeypatch.setattr(md, "IDLE_SECONDS", 0.0)
    monkeypatch.setenv("CG_ENABLE_CANARY", "1")
    monkeypatch.delenv("CG_CANARY_DEBOUNCE_SECONDS", raising=False)

    row = md.run_once("idle", 1, 5, False, _harness_settings(False))

    assert "--enable-canary" not in captured["cmd"]
    assert captured["env"].get("CG_ENABLE_CANARY") is None
    assert captured["env"].get("CG_CANARY_DEBOUNCE_SECONDS") is None
    assert row["canary_triggered"] == "no"
    assert row["outcome"] == "CORRECT_NONE"


def test_canary_stdout_parsing_sets_triggered(tmp_path):
    yes_log = tmp_path / "canary_yes.log"
    yes_log.write_text(
        "[16:00:00] [CANARY] MODIFIED "
        "C:\\watch\\!00_cg_canary_credentials.txt\n", encoding="utf-8")
    no_log = tmp_path / "canary_no.log"
    no_log.write_text(
        "[16:00:00] [MODIFIED] C:\\watch\\note_01.txt\n",
        encoding="utf-8",
    )
    assert md.canary_detected(yes_log) is True
    assert md.canary_detected(no_log) is False


def test_canary_first_places_canary_before_targets(tmp_path):
    watched = tmp_path / "w_first"
    watched.mkdir()
    counter = {"n": 0}
    retry_log = []
    overwrite = []
    canary_at = md.canary_attack_first(watched, counter, retry_log, overwrite)
    assert overwrite[0][0] == 1
    assert canary_at <= overwrite[0][1]


def test_canary_middle_places_canary_between_halves(tmp_path):
    watched = tmp_path / "w_middle"
    watched.mkdir()
    counter = {"n": 0}
    retry_log = []
    overwrite = []
    canary_at = md.canary_attack_middle(
        watched, counter, retry_log, overwrite, md.CANARY_SPLIT_INDEX)
    assert len(overwrite) == md.ATTACK_FILES
    split_time = overwrite[md.CANARY_SPLIT_INDEX - 1][1]
    next_time = overwrite[md.CANARY_SPLIT_INDEX][1]
    assert split_time <= canary_at <= next_time


def test_canary_last_places_canary_after_targets(tmp_path):
    watched = tmp_path / "w_last"
    watched.mkdir()
    counter = {"n": 0}
    retry_log = []
    overwrite = []
    canary_at = md.canary_attack_last(watched, counter, retry_log, overwrite)
    assert len(overwrite) == md.ATTACK_FILES
    assert canary_at > overwrite[-1][1]


def _insert_alert(db_path: Path, event_count: int, avg_entropy: float) -> int:
    """Insert one alert via the real state store; returns its row id."""
    md.state_store.init_db(str(db_path))
    alert_id, _retries = md.state_store.insert_alert(
        str(db_path), "watch", event_count, 2,
        1 if event_count == 1 else 2, avg_entropy,
    )
    return alert_id


def test_first_alert_selected_and_attributed_to_first(tmp_path):
    """Two alerts in one DB: id=1 wins for selection and canary attribution."""
    log = tmp_path / "monitor_canary.log"
    log.write_text(
        "[CANARY] MODIFIED C:\\watch\\!00_cg_canary_credentials.txt\n",
        encoding="utf-8",
    )

    # id=1 is the canary alert, id=2 the later behavior alert.
    db_canary_first = tmp_path / "canary_first.db"
    assert _insert_alert(db_canary_first, 1, 0.0) == 1
    assert _insert_alert(db_canary_first, 10, 7.95) == 2
    first = md.poll_for_alert(db_canary_first, 1.0, None)
    assert first["id"] == 1
    assert md.is_canary_alert(first, log) is True

    # Reverse: id=1 is the behavior alert, id=2 the later canary alert.
    db_behavior_first = tmp_path / "behavior_first.db"
    assert _insert_alert(db_behavior_first, 10, 7.95) == 1
    assert _insert_alert(db_behavior_first, 1, 0.0) == 2
    first = md.poll_for_alert(db_behavior_first, 1.0, None)
    assert first["id"] == 1
    assert md.is_canary_alert(first, log) is False
