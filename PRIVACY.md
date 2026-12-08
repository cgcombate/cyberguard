# Privacy Policy

CyberGuard SME is built with a **local-first** architecture. Your data stays on your Windows device.

## Zero Cloud Collection & Zero Telemetry

CyberGuard SME runs 100% locally on the Windows host. It does not collect analytics, usage metrics, crash telemetry, filenames, or personal data, and it never transmits data to external servers. There is no account, no cloud sync, and no background reporting.

## Local Data Stored on Your Device

CyberGuard SME writes only the local files it needs to operate, and those files are controlled solely by you:

- `%LOCALAPPDATA%\CyberGuardSME\` — application configuration, the SQLite alert/event history, and operational logs such as `api.log`, `worker.log`, `notifier.log`, and `focus.log`.
- `%PROGRAMDATA%\CyberGuardSME\focus_token` — a local per-session authentication token used to wake the elevated dashboard from an unelevated toast notification.
- Your user-configured backup vault directory (for example, `C:\Demo\Vault`) — local file snapshots created and managed by you.

None of these locations are uploaded or shared by the application.

## User Control & Data Deletion

You remain in control of all locally stored data. To remove everything CyberGuard SME stores:

1. Uninstall the application (see the README's **Uninstall** steps).
2. Delete `%LOCALAPPDATA%\CyberGuardSME`.
3. Delete `%PROGRAMDATA%\CyberGuardSME`.
4. Delete your chosen backup vault directory.

Deleting these locations completely removes the locally stored configuration, history, logs, token, and snapshots.

## Third-Party Platforms

Downloading releases or browsing this repository on GitHub is subject to GitHub's own privacy statement. CyberGuard SME itself does not contact GitHub or any other third party at runtime.
