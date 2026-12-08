"""
CyberGuard SME - Native Windows desktop notifications
====================================================

A small sidecar process that watches the shared SQLite state store and
raises native Windows toast notifications for:

  * new active ransomware alerts (one toast per alert, never repeated)
  * the file monitor's heartbeat going stale (protection off), plus one
    toast when it recovers (transition-only, never repeated)

The notifier never raises out of its polling loop: every toast send is
wrapped in try/except, failures are logged to the console and to
notifier.log, and polling continues.

Usage:
    python notifier.py                 # poll forever
    python notifier.py --test          # send one test toast and exit
    python notifier.py --db path.db --poll-interval 2
"""

import argparse
import inspect
import logging
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import config

from app_paths import get_data_dir, get_database_path  # noqa: E402

BASE_DIR = get_data_dir()
DATABASE_PATH = get_database_path()
MONITOR_STALE_SECONDS = config.MONITOR_STALE_SECONDS
import state_store
import windows_integration

try:
    from windows_toasts import (
        InteractableWindowsToaster,
        Toast,
        ToastButton,
        ToastDisplayImage,
        ToastDuration,
        ToastImagePosition,
        ToastScenario,
        ToastSystemButton,
        ToastSystemButtonAction,
        WindowsToaster,
    )

    _TOAST_IMPORT_ERROR = None
except Exception as exc:  # pragma: no cover - depends on the host OS
    InteractableWindowsToaster = None
    Toast = None
    ToastButton = None
    ToastDisplayImage = None
    ToastDuration = None
    ToastImagePosition = None
    ToastScenario = None
    ToastSystemButton = None
    ToastSystemButtonAction = None
    WindowsToaster = None
    _TOAST_IMPORT_ERROR = exc

APP_NAME = windows_integration.APP_NAME
AUMID = windows_integration.AUMID
FOCUS_URI = windows_integration.PROTOCOL_URI
ALERTS_FOCUS_URI = f"{FOCUS_URI}?tab=alerts"
NETWORK_FOCUS_URI = f"{FOCUS_URI}?tab=network"
DEFAULT_FOCUS_URI = FOCUS_URI
DEFAULT_FOCUS_TAB = "alerts"
ALERT_TITLE = "Possible ransomware activity"
CANARY_ALERT_TITLE = "Canary decoy tripped (CRITICAL)"
PROTECTION_OFF_TITLE = "CyberGuard: protection is off"
PROTECTION_ON_TITLE = "CyberGuard: protection restored"

ASSETS_DIR = (Path(__file__).resolve().parent / "assets").resolve()
STARTUP_GRACE_SECONDS = 20.0

# Tier-appropriate PNGs: Windows renders PNG reliably for appLogoOverride,
# whereas .ico often falls back to a blank/default image.
TOAST_ICON_FILES = {
    "alert_canary": "cyberguard_toast_danger.png",
    "alert": "cyberguard_toast_warning.png",
    "protection_off": "cyberguard_toast_warning.png",
    "protection_on": "cyberguard_toast_safe.png",
    "test": "cyberguard_toast.png",
}

logger = logging.getLogger("cyberguard.notifier")
_logging_configured = False


def configure_logging(log_path=None) -> logging.Logger:
    """Attach console + notifier.log handlers exactly once."""
    global _logging_configured
    if _logging_configured:
        return logger

    logger.setLevel(logging.INFO)
    # Never let a notifier record propagate into a root handler (which would
    # write the startup banner to notifier.log a second time).
    logger.propagate = False

    # A module reload can reset the module-level flag while the logger object
    # (and its handlers) survives.  Detect our already-attached handlers and
    # treat the logger as configured rather than stacking duplicates.
    if any(getattr(h, "_cyberguard_notifier", False)
           for h in logger.handlers):
        _logging_configured = True
        return logger

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S"
    )

    console = logging.StreamHandler()
    console.setFormatter(formatter)
    console._cyberguard_notifier = True
    logger.addHandler(console)

    path = Path(log_path) if log_path else (BASE_DIR / "notifier.log")
    try:
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setFormatter(formatter)
        file_handler._cyberguard_notifier = True
        logger.addHandler(file_handler)
    except OSError as exc:
        logger.warning("Could not open notifier log %s: %s", path, exc)

    _logging_configured = True
    return logger


def attach_icon(toast, kind, assets_dir=None) -> bool:
    """Attach the kind's icon to ``toast``.

    Missing files and image failures are logged as warnings and never raise;
    the toast is still sent without an image.
    """
    filename = TOAST_ICON_FILES.get(kind)
    if not filename:
        return False

    if ToastDisplayImage is None or ToastImagePosition is None:
        logger.warning("Toast image support unavailable; sending without icon.")
        return False

    root = Path(assets_dir).resolve() if assets_dir is not None else ASSETS_DIR
    icon_path = root / filename
    if not icon_path.is_file():
        logger.warning("Toast icon missing; sending without image: %s", icon_path)
        return False

    try:
        toast.AddImage(
            ToastDisplayImage.fromPath(
                str(icon_path), position=ToastImagePosition.AppLogo
            )
        )
        return True
    except Exception:
        logger.warning(
            "Could not attach toast icon %s; sending without image.",
            icon_path,
            exc_info=True,
        )
        return False


def focus_uri_for_kind(kind) -> str:
    """Return the deep-link launch URI matching a toast kind."""
    if kind in ("alert", "alert_canary"):
        # Canary / behavioral threat toasts deep-link to the Alerts tab.
        return ALERTS_FOCUS_URI
    if kind in ("network", "network_isolated", "network_reconnected"):
        # Network isolation toasts deep-link to the Network tab.
        return NETWORK_FOCUS_URI
    return DEFAULT_FOCUS_URI


def _toast_actions(launch_uri=FOCUS_URI):
    """Return the branded action row, or an empty tuple when unsupported."""
    if ToastButton is None or ToastSystemButton is None:
        return ()
    if ToastSystemButtonAction is None:
        return ()
    return (
        ToastButton("Open Dashboard", launch=launch_uri),
        ToastSystemButton(
            ToastSystemButtonAction.Dismiss, content="Dismiss"
        ),
    )


def build_windows_toast_sender(assets_dir=None):
    """Return a sender(title, body, url, kind) for branded Windows toasts.

    Every toast is sent under the per-user ``CyberGuard.SME.Desktop`` AUMID
    so the header shows the CyberGuard name and shield.  Severity selects the
    PNG logo, attribution text, and scenario/duration.  Threat alerts deep-link
    to the Alerts tab via the ``cyberguardsme://open?tab=...`` protocol; network
    isolation toasts deep-link to the Network tab.
    """
    if _TOAST_IMPORT_ERROR is not None:
        raise RuntimeError(
            f"windows-toasts is unavailable on this Python: {_TOAST_IMPORT_ERROR}"
        )

    icon_root = Path(assets_dir).resolve() if assets_dir is not None else ASSETS_DIR

    # Defensive: the launcher registers this at boot, but a standalone
    # `python notifier.py --test-critical` must work too.
    try:
        windows_integration.register_app_user_model_id(assets_dir=icon_root)
    except Exception:
        logger.warning("Could not register the CyberGuard AUMID.", exc_info=True)

    toaster_cls = InteractableWindowsToaster or WindowsToaster
    if toaster_cls is InteractableWindowsToaster:
        # InteractableWindowsToaster is required for action buttons and
        # binds the toast to our registered AUMID.
        toaster = InteractableWindowsToaster(APP_NAME, notifierAUMID=AUMID)
    else:  # pragma: no cover - only on older windows-toasts releases
        toaster = toaster_cls(APP_NAME)

    try:
        toast_params = inspect.signature(Toast.__init__).parameters
    except (TypeError, ValueError):
        toast_params = {}
    supports_launch_action = "launch_action" in toast_params
    supports_actions = "actions" in toast_params

    styles = {
        "alert_canary": {
            "scenario": ToastScenario.Important,
            "duration": ToastDuration.Long,
            "attribution_text": "Canary Tripwire",
            "group": "cyberguard-alerts",
        },
        "alert": {
            "scenario": ToastScenario.Reminder,
            "duration": ToastDuration.Long,
            "attribution_text": "Behavioral Monitor",
            "group": "cyberguard-alerts",
        },
        "protection_off": {
            "scenario": ToastScenario.Default,
            "duration": ToastDuration.Long,
            "attribution_text": "Protection Status",
            "group": "cyberguard-status",
        },
        "protection_on": {
            "scenario": ToastScenario.Default,
            "duration": ToastDuration.Default,
            "attribution_text": "Protection Status",
            "group": "cyberguard-status",
        },
        "test": {
            "scenario": ToastScenario.Default,
            "duration": ToastDuration.Default,
            "attribution_text": "CyberGuard SME",
            "group": "cyberguard-status",
        },
    }
    def send(title, body, url=None, kind="test"):
        style = styles.get(kind, styles["test"])
        if kind in ("alert", "alert_canary"):
            # Canary / behavioral threat toasts deep-link to the Alerts tab.
            launch_uri = ALERTS_FOCUS_URI
        elif kind in ("network", "network_isolated", "network_reconnected"):
            # Network isolation toasts deep-link to the Network tab.
            launch_uri = NETWORK_FOCUS_URI
        else:
            launch_uri = url or DEFAULT_FOCUS_URI
        actions = _toast_actions(launch_uri=launch_uri)
        kwargs = {
            "text_fields": [title, body],
            "scenario": style["scenario"],
            "duration": style["duration"],
            "group": style["group"],
        }
        if style["attribution_text"] is not None:
            kwargs["attribution_text"] = style["attribution_text"]
        if supports_launch_action:
            kwargs["launch_action"] = launch_uri
        if supports_actions and actions:
            kwargs["actions"] = actions

        toast = Toast(**kwargs)
        attach_icon(toast, kind, icon_root)
        toaster.show_toast(toast)

    return send


class Notifier:
    """Polls the state store and emits de-duplicated native notifications."""

    def __init__(
        self,
        db_path=None,
        poll_interval=2.0,
        toast_sender=None,
        now_fn=None,
        monotonic_fn=None,
        startup_grace_seconds=STARTUP_GRACE_SECONDS,
        dashboard_url=None,
        log_path=None,
    ):
        configure_logging(log_path)
        self.db_path = str(db_path if db_path is not None else DATABASE_PATH)
        self.poll_interval = float(poll_interval)
        self.toast_sender = toast_sender or build_windows_toast_sender()
        self.now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._monotonic = monotonic_fn or time.monotonic
        self.startup_grace_seconds = float(startup_grace_seconds)
        self._started_monotonic = self._monotonic()
        self.dashboard_url = dashboard_url or FOCUS_URI

        # Alert IDs already handled (notified or deliberately ignored).
        self.seen_alert_ids = set()
        # None = unknown (first status read), True = stale, False = healthy.
        self.monitor_stale = None
        self._stop = threading.Event()

    # -- notifications ---------------------------------------------------

    def _send_toast(self, title, body, kind):
        try:
            self.toast_sender(title, body, self.dashboard_url, kind)
        except Exception:
            logger.exception("Toast failed (title=%r); continuing to poll.", title)

    def _notify_alert(self, alert):
        if str(alert.get("source", "")).lower() == "canary":
            event_type = alert.get("event_type") or "tampered"
            file_path = alert.get("file_path") or alert.get("folder")
            title = CANARY_ALERT_TITLE
            body = (
                f"CRITICAL: canary decoy {event_type} at {file_path}. "
                "Click Open Dashboard to focus CyberGuard SME."
            )
            kind = "alert_canary"
        else:
            title = ALERT_TITLE
            body = (
                f"{alert.get('event_count')} file changes in "
                f"{alert.get('folder')}. Click Open Dashboard to focus "
                "CyberGuard SME."
            )
            kind = "alert"
        self._send_toast(title, body, kind)

    # -- polling ---------------------------------------------------------

    def _send_heartbeat(self):
        try:
            state_store.heartbeat(self.db_path, "notifier", "running")
        except Exception:
            logger.exception("Could not write notifier heartbeat; continuing.")

    def poll_alerts(self):
        alerts = state_store.get_alerts(self.db_path)
        # Newest first from the store; notify oldest-first for a natural order.
        for alert in reversed(alerts):
            alert_id = alert.get("id")
            if alert_id is None or alert_id in self.seen_alert_ids:
                continue
            # Mark seen before sending so a sender failure is never retried
            # in a loop (the same alert must not repeat).
            self.seen_alert_ids.add(alert_id)
            if str(alert.get("status", "")).lower() == "active":
                self._notify_alert(alert)

    def poll_monitor(self):
        # Startup grace: a stale heartbeat row left over from a previous
        # session must not raise a false "protection off" toast before the
        # monitor has had time to start and heartbeat again.
        elapsed = self._monotonic() - self._started_monotonic
        if elapsed < self.startup_grace_seconds:
            return

        statuses = state_store.get_component_statuses(self.db_path)
        monitor = next(
            (row for row in statuses if row.get("component") == "file_monitor"),
            None,
        )
        if monitor is None:
            # No heartbeat row yet: nothing reliable to compare against.
            return

        raw_last_seen = monitor.get("last_seen")
        if not raw_last_seen:
            return

        try:
            last_seen = datetime.fromisoformat(raw_last_seen)
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            age = (self.now_fn() - last_seen).total_seconds()
        except (TypeError, ValueError):
            logger.warning("Ignoring unparseable file_monitor heartbeat: %r",
                           raw_last_seen)
            return

        stale = age > MONITOR_STALE_SECONDS
        if self.monitor_stale is None:
            self.monitor_stale = stale
            if stale:
                self._send_toast(
                    PROTECTION_OFF_TITLE,
                    "The file monitor has stopped sending heartbeats. "
                    "Open the dashboard to check.",
                    "protection_off",
                )
        elif stale != self.monitor_stale:
            self.monitor_stale = stale
            if stale:
                self._send_toast(
                    PROTECTION_OFF_TITLE,
                    "The file monitor has stopped sending heartbeats. "
                    "Open the dashboard to check.",
                    "protection_off",
                )
            else:
                self._send_toast(
                    PROTECTION_ON_TITLE,
                    "The file monitor is sending heartbeats again.",
                    "protection_on",
                )

    def poll_once(self):
        """One full poll cycle. Re-raises unexpected store errors."""
        self._send_heartbeat()
        self.poll_alerts()
        self.poll_monitor()

    # -- lifecycle -------------------------------------------------------

    def stop(self):
        self._stop.set()

    def run(self):
        logger.info(
            "Notifier starting (db=%s, poll=%ss).", self.db_path, self.poll_interval
        )

        previous_handlers = []

        def handle_signal(signum, _frame):
            logger.info("Received signal %s; stopping notifier.", signum)
            self._stop.set()

        for name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                previous_handlers.append((sig, signal.signal(sig, handle_signal)))
            except (ValueError, OSError):
                # Not the main thread / unsupported platform: Ctrl+C still works.
                pass

        try:
            while not self._stop.is_set():
                try:
                    self.poll_once()
                except Exception:
                    logger.exception("Poll cycle failed; continuing to poll.")
                self._stop.wait(self.poll_interval)
        except KeyboardInterrupt:
            logger.info("Interrupted; stopping notifier.")
        finally:
            for sig, previous in previous_handlers:
                try:
                    signal.signal(sig, previous)
                except (ValueError, OSError):
                    pass
            try:
                state_store.heartbeat(self.db_path, "notifier", "stopped")
            except Exception:
                logger.exception("Could not write final notifier heartbeat.")
            logger.info("Notifier stopped.")
        return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CyberGuard SME - native Windows notifications"
    )
    parser.add_argument(
        "--db",
        default=str(DATABASE_PATH),
        help="SQLite state store path (default: config.DATABASE_PATH)",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between polls (default: 2)",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Send one test toast and exit",
    )
    parser.add_argument(
        "--test-critical",
        action="store_true",
        help="Send one CRITICAL canary-style toast and exit",
    )
    args = parser.parse_args(argv)

    configure_logging()

    try:
        sender = build_windows_toast_sender()
    except Exception:
        logger.exception("Native Windows notifications are not available.")
        return 1

    dashboard_url = FOCUS_URI

    if args.test or args.test_critical:
        try:
            if args.test_critical:
                sender(
                    CANARY_ALERT_TITLE,
                    "CRITICAL: canary decoy modified at "
                    r"C:\\watched\\!00_cg_canary_credentials.txt. "
                    "Click Open Dashboard to focus CyberGuard SME.",
                    dashboard_url,
                    "alert_canary",
                )
            else:
                sender(
                    "CyberGuard: test notification",
                    "Native desktop notifications are working.",
                    dashboard_url,
                    "test",
                )
        except Exception:
            logger.exception("Test toast failed.")
            return 1
        logger.info(
            "%s toast sent.",
            "CRITICAL test" if args.test_critical else "Test",
        )
        return 0

    notifier = Notifier(
        db_path=args.db,
        poll_interval=args.poll_interval,
        toast_sender=sender,
        dashboard_url=dashboard_url,
    )
    return notifier.run()


if __name__ == "__main__":
    sys.exit(main())
