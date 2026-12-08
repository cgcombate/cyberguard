"""Unit tests for notifier.py using a fake toast sender (no real toast)."""

from datetime import datetime, timedelta, timezone

import notifier
import state_store


class Clock:
    """Controllable UTC + monotonic clock so staleness tests never sleep."""

    def __init__(self):
        self.current = datetime.now(timezone.utc)
        self._elapsed = 0.0

    def __call__(self):
        return self.current

    def monotonic(self):
        return self._elapsed

    def advance(self, seconds):
        self.current = self.current + timedelta(seconds=seconds)
        self._elapsed += seconds

    def reset_to_now(self):
        self.current = datetime.now(timezone.utc)


class FakeSender:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, title, body, url, kind):
        self.calls.append((title, body, url, kind))
        if self.fail:
            raise RuntimeError("simulated toast failure")


def set_monitor_last_seen(db_path, when):
    """Write a file_monitor heartbeat with a specific UTC last_seen value."""
    state_store.heartbeat(str(db_path), "file_monitor", "monitoring")
    conn = state_store.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE component_status SET last_seen=? WHERE component='file_monitor'",
            (when.isoformat(timespec="milliseconds"),),
        )
        conn.commit()
    finally:
        conn.close()


def make_notifier(tmp_path, sender, clock):
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    return notifier.Notifier(
        db_path=db_path,
        poll_interval=0.01,
        toast_sender=sender,
        now_fn=clock,
        monotonic_fn=clock.monotonic,
    )


def test_new_alert_notified_once_then_not_repeated(tmp_path):
    clock = Clock()
    sender = FakeSender()
    n = make_notifier(tmp_path, sender, clock)

    n.poll_once()
    assert sender.calls == []

    state_store.insert_alert(
        str(tmp_path / "state.db"), r"C:\watched", 12, 10, 3, 7.9
    )

    n.poll_once()
    assert len(sender.calls) == 1
    title, body, url, kind = sender.calls[0]
    assert kind == "alert"
    assert title == "Possible ransomware activity"
    assert body == (
        r"12 file changes in C:\watched. Click Open Dashboard to focus "
        "CyberGuard SME."
    )
    assert url == notifier.FOCUS_URI

    # Same alert on the next poll must not repeat.
    n.poll_once()
    assert len(sender.calls) == 1


def test_existing_active_alert_notified_once_on_startup(tmp_path):
    clock = Clock()
    sender = FakeSender()
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    alert_id, _ = state_store.insert_alert(
        str(db_path), r"C:\watched", 4, 10, 2, 7.8
    )
    state_store.set_alert_status(str(db_path), alert_id, "dismissed")
    state_store.insert_alert(str(db_path), r"C:\watched", 9, 10, 3, 7.9)

    n = notifier.Notifier(
        db_path=db_path,
        toast_sender=sender,
        now_fn=clock,
        monotonic_fn=clock.monotonic,
    )

    # First poll: the dismissed alert is marked seen silently, the active
    # alert that already existed is announced exactly once.
    n.poll_once()
    assert len(sender.calls) == 1
    n.poll_once()
    assert len(sender.calls) == 1


def test_monitor_stale_then_recovery_notified_once_each(tmp_path):
    clock = Clock()
    sender = FakeSender()
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    n = notifier.Notifier(
        db_path=db_path,
        toast_sender=sender,
        now_fn=clock,
        monotonic_fn=clock.monotonic,
    )

    # Fresh heartbeat: no protection-off toast.
    state_store.heartbeat(str(db_path), "file_monitor", "monitoring")
    n.poll_once()
    assert sender.calls == []

    # Heartbeat goes stale: exactly one protection-off toast.
    clock.advance(30)
    n.poll_once()
    assert len(sender.calls) == 1
    assert sender.calls[0][0] == "CyberGuard: protection is off"
    assert sender.calls[0][3] == "protection_off"

    # Still stale: no repeat.
    n.poll_once()
    assert len(sender.calls) == 1

    # Recovery: exactly one protection-restored toast.
    clock.reset_to_now()
    state_store.heartbeat(str(db_path), "file_monitor", "monitoring")
    n.poll_once()
    assert len(sender.calls) == 2
    assert sender.calls[1][0] == "CyberGuard: protection restored"
    assert sender.calls[1][3] == "protection_on"

    # Still healthy: no repeat.
    n.poll_once()
    assert len(sender.calls) == 2


def test_toast_sender_exception_does_not_stop_polling(tmp_path):
    clock = Clock()
    sender = FakeSender(fail=True)
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    n = notifier.Notifier(
        db_path=db_path,
        toast_sender=sender,
        now_fn=clock,
        monotonic_fn=clock.monotonic,
    )

    n.poll_once()  # no alerts yet
    state_store.insert_alert(str(db_path), r"C:\watched", 5, 10, 2, 7.8)
    n.poll_once()  # sender raises: must be swallowed
    state_store.insert_alert(str(db_path), r"C:\watched", 6, 10, 2, 7.8)
    n.poll_once()  # loop still alive, second attempt made
    assert len(sender.calls) == 2

    # Both alerts were marked seen before sending, so no retry storm.
    n.poll_once()
    assert len(sender.calls) == 2


class FakeToast:
    """Minimal Toast stand-in for icon attachment tests."""

    def __init__(self):
        self.images = []

    def AddImage(self, image):
        self.images.append(image)


def test_startup_stale_heartbeat_inside_grace_sends_nothing(tmp_path):
    clock = Clock()
    sender = FakeSender()
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    set_monitor_last_seen(db_path, clock.current - timedelta(seconds=30))

    n = notifier.Notifier(
        db_path=db_path,
        toast_sender=sender,
        now_fn=clock,
        monotonic_fn=clock.monotonic,
    )

    n.poll_once()  # elapsed = 0s, inside the 20s startup grace
    assert sender.calls == []


def test_stale_heartbeat_after_grace_sends_one_toast(tmp_path):
    clock = Clock()
    sender = FakeSender()
    db_path = tmp_path / "state.db"
    state_store.init_db(str(db_path))
    set_monitor_last_seen(db_path, clock.current - timedelta(seconds=30))

    n = notifier.Notifier(
        db_path=db_path,
        toast_sender=sender,
        now_fn=clock,
        monotonic_fn=clock.monotonic,
    )

    n.poll_once()  # inside grace: no toast
    assert sender.calls == []

    clock.advance(21)  # grace over, heartbeat still stale
    n.poll_once()
    assert len(sender.calls) == 1
    title, _body, _url, kind = sender.calls[0]
    assert title == "CyberGuard: protection is off"
    assert kind == "protection_off"

    n.poll_once()  # still stale: no repeat
    assert len(sender.calls) == 1


def test_missing_icon_file_does_not_raise(tmp_path):
    toast = FakeToast()
    attached = notifier.attach_icon(toast, "alert", tmp_path / "assets")
    assert attached is False
    assert toast.images == []


# ---------------------------------------------------------------------------
# Branded toast payload (AUMID, PNG tier, attribution, focus protocol)
# ---------------------------------------------------------------------------

class BrandedFakeToast:
    """Toast stand-in exposing the same kwargs the real constructor takes."""

    def __init__(self, text_fields=None, scenario=None, duration=None,
                 group=None, attribution_text=None, launch_action=None,
                 actions=()):
        self.kwargs = {
            "text_fields": text_fields,
            "scenario": scenario,
            "duration": duration,
            "group": group,
            "attribution_text": attribution_text,
            "launch_action": launch_action,
            "actions": tuple(actions),
        }
        self.images = []

    def AddImage(self, image):
        self.images.append(image)


class BrandedFakeToaster:
    instances = []

    def __init__(self, applicationText, notifierAUMID=None):
        self.applicationText = applicationText
        self.notifierAUMID = notifierAUMID
        self.shown = []
        BrandedFakeToaster.instances.append(self)

    def show_toast(self, toast):
        self.shown.append(toast)


def install_branded_toast(monkeypatch):
    BrandedFakeToaster.instances = []
    monkeypatch.setattr(notifier, "Toast", BrandedFakeToast)
    monkeypatch.setattr(
        notifier, "InteractableWindowsToaster", BrandedFakeToaster
    )
    monkeypatch.setattr(notifier, "WindowsToaster", BrandedFakeToaster)
    monkeypatch.setattr(
        notifier.windows_integration,
        "register_app_user_model_id",
        lambda **kwargs: True,
    )
    return BrandedFakeToaster


def test_critical_canary_toast_is_branded_and_focuses_window(monkeypatch):
    toaster_cls = install_branded_toast(monkeypatch)
    sender = notifier.build_windows_toast_sender()
    sender(
        notifier.CANARY_ALERT_TITLE,
        "CRITICAL: canary decoy modified.",
        notifier.FOCUS_URI,
        "alert_canary",
    )

    toaster = toaster_cls.instances[0]
    assert toaster.applicationText == "CyberGuard SME"
    assert toaster.notifierAUMID == "CyberGuard.SME.Desktop"

    toast = toaster.shown[0]
    assert toast.kwargs["attribution_text"] == "Canary Tripwire"
    assert toast.kwargs["scenario"] == notifier.ToastScenario.Important
    assert toast.kwargs["duration"] == notifier.ToastDuration.Long
    assert toast.kwargs["launch_action"] == "cyberguardsme://open?tab=alerts"
    assert "http://127.0.0.1" not in toast.kwargs["launch_action"]

    open_button, dismiss_button = toast.kwargs["actions"]
    assert open_button.content == "Open Dashboard"
    assert open_button.launch == "cyberguardsme://open?tab=alerts"
    assert dismiss_button.content == "Dismiss"
    assert dismiss_button.action == notifier.ToastSystemButtonAction.Dismiss

    image = toast.images[0]
    assert image.image.path.endswith("cyberguard_toast_danger.png")
    assert image.position == notifier.ToastImagePosition.AppLogo


def test_behavioral_toast_uses_warning_tier(monkeypatch):
    toaster_cls = install_branded_toast(monkeypatch)
    sender = notifier.build_windows_toast_sender()
    sender("CyberGuard: possible ransomware activity", "body",
           notifier.FOCUS_URI, "alert")

    toast = toaster_cls.instances[0].shown[0]
    assert toast.kwargs["attribution_text"] == "Behavioral Monitor"
    assert toast.kwargs["scenario"] == notifier.ToastScenario.Reminder
    assert toast.kwargs["duration"] == notifier.ToastDuration.Long
    assert toast.kwargs["launch_action"] == "cyberguardsme://open?tab=alerts"
    assert toast.images[0].image.path.endswith(
        "cyberguard_toast_warning.png"
    )


def test_status_and_test_toasts_use_safe_brand_tiers(monkeypatch):
    toaster_cls = install_branded_toast(monkeypatch)
    sender = notifier.build_windows_toast_sender()
    sender("off", "body", notifier.FOCUS_URI, "protection_off")
    sender("on", "body", notifier.FOCUS_URI, "protection_on")
    sender("test", "body", notifier.FOCUS_URI, "test")

    shown = toaster_cls.instances[0].shown
    assert shown[0].images[0].image.path.endswith(
        "cyberguard_toast_warning.png"
    )
    assert shown[1].images[0].image.path.endswith("cyberguard_toast_safe.png")
    assert shown[2].images[0].image.path.endswith("cyberguard_toast.png")
