# Security Policy & Threat Model

## Supported Versions

| Version | Supported |
|---|---|
| `v1.0-demo` / `master` | :white_check_mark: Yes |
| Older or untagged development snapshots | :x: No |

Only the current `master` branch and the `v1.0-demo` release receive security fixes.

## Reporting a Vulnerability

Please report security issues privately. **Do not open a public GitHub issue for a vulnerability.**

Use GitHub Private Vulnerability Reporting / Security Advisories:

**https://github.com/cgcombate/cyberguard/security/advisories/new**

Helpful details to include:

- Windows version and build.
- Clear steps to reproduce the issue.
- The potential impact (for example, privilege escalation, data exposure, or denial of service).
- Relevant log snippets from `%LOCALAPPDATA%\CyberGuardSME\`, with any secrets or personal data removed.

Please allow reasonable time for triage and a fix before any public disclosure.

## Security Architecture & Threat Model

CyberGuard SME is designed for a single Windows host used by a small business. Its trust boundaries are explicit.

### In-scope protections

- **Loopback-only API with `Origin` validation.** The local API binds to `127.0.0.1` and rejects cross-origin requests, limiting drive-by browser access.
- **`focus_token` ACL enforcement.** The per-session token is restricted so that `BUILTIN\Users` has Read-Only access while `Administrators` and `SYSTEM` have Full Control. This lets an unelevated toast wake the elevated dashboard without granting broader access.
- **`HTTP 423` backup-deletion lock.** Backup deletion is locked with `423 Locked` during an active incident, protecting evidence and recovery points from accidental or malicious removal.
- **Safe-path separate-folder restore.** Restores validate the destination and write to a separate folder rather than overwriting originals in place.
- **Unelevated `CyberGuardFocus.exe` (`asInvoker`) toast handoff.** The deep-link helper runs without elevation so a Standard User can activate the dashboard.
- **Machine-wide `HKLM` protocol registration.** The `cyberguard://` and `cyberguardsme://` handlers are registered under `HKLM` pointing at the non-elevated focus helper, avoiding per-user hijacking.

### Explicit out-of-scope / known boundaries

- **User-mode malware process termination.** CyberGuard SME does not kill malicious processes from user mode. Reliable process termination requires a signed kernel filesystem minifilter, which is outside this project's scope.
- **Attackers who already hold local `Administrator` or `SYSTEM` privileges.** Once an attacker has that level of access, they can disable, reconfigure, or tamper with the application. CyberGuard SME is not a defense against a fully privileged local attacker.
- **Windows SmartScreen warnings on unsigned builds.** This is an academic/open-source demo artifact and is not code-signed with a commercial certificate, so SmartScreen may warn before installation.
