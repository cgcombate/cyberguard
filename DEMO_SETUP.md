# CyberGuard SME v1.0 — VM Demo Setup & Snapshot Runbook

An actionable, copy-pasteable operator runbook for running the **CyberGuard SME v1.0** live demo on a Windows 10/11 (64-bit) virtual machine. It covers cleanup, installer verification, workspace generation, baseline snapshots, rehearsal, and demo-day recovery.

Related docs: [README](./README.md) · [Security Policy & Threat Model](./SECURITY.md) · [`demo/setup_demo.ps1`](./demo/setup_demo.ps1) · [`demo/simulate_all.ps1`](./demo/simulate_all.ps1)

---

## Overview & Network Safety Rule

- **Target platform:** Windows 10/11 (64-bit) VM with its own virtual network adapter (for example, `Ethernet0`).
- **Offline by design.** The demo VM has no internet connection. Download the installer and demo scripts on the host, then drag-and-drop them into the VM (Phase 2). Nothing inside the guest requires network access.
- **Containment is real.** The demo intentionally disables the VM's network adapter with `netsh`. Keep the demo inside the VM so the host stays online.
- **Never run live `netsh` adapter isolation on a host machine that is actively running Zoom, Teams, or Google Meet.** It will drop the call. Present from the VM console window instead, or use a second machine for the call.
- Complete **Phase 4** (the `Baseline-Ready` snapshot) before you run any simulation. It is your one-click recovery path on demo day.

---

## Phase 1: Clean the VM & Configure Windows Notifications

Run these in an **elevated PowerShell** unless noted.

### 1.1 Stop any running CyberGuard SME processes

```powershell
Stop-Process -Name CyberGuardSME, CyberGuardFocus -Force -ErrorAction SilentlyContinue
```

### 1.2 Uninstall a previous build (if present)

```powershell
$uninst = 'C:\Program Files\CyberGuardSME\unins000.exe'
if (Test-Path -LiteralPath $uninst) {
    Start-Process -FilePath $uninst -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
}
```

### 1.3 Wipe stale local state and demo data

```powershell
Remove-Item "$env:LOCALAPPDATA\CyberGuardSME" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$env:PROGRAMDATA\CyberGuardSME" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\Demo' -Recurse -Force -ErrorAction SilentlyContinue
```

Confirm the VM is clean (all three should print `False`):

```powershell
foreach ($p in @("$env:LOCALAPPDATA\CyberGuardSME", "$env:PROGRAMDATA\CyberGuardSME", 'C:\Demo')) {
    '{0}: {1}' -f $p, (Test-Path -LiteralPath $p)
}
```

### 1.4 Keep native toasts visible while projecting

Windows can suppress notifications automatically when it thinks you are presenting or gaming. Turn that off:

1. Open **Settings > System > Notifications**.
2. Turn **Do not disturb** (Focus) **Off** if it is currently on.
3. Under **Turn on do not disturb automatically**, uncheck:
   - **When duplicating my display** (may be worded "When I'm duplicating my display").
   - **When playing a game / using an app in full-screen mode** (may be worded "When I'm playing a game full screen").
4. Leave notification banners enabled so CyberGuard SME toasts appear during the demo.

---

## Phase 2: Transfer Release, Verify SHA-256 & Generate `C:\Demo` Workspace

> **This VM is offline.** Download everything on the host, then drag-and-drop it into the VM. Do not run `git clone`, `Invoke-WebRequest`, or any other network command inside the guest.

### 2.1 On the host: download the installer and demo scripts

Open the release page on the **host**: **https://github.com/cgcombate/cyberguard/releases/tag/v1.0-demo**

```powershell
# Run on the HOST, which has internet access.
New-Item -ItemType Directory -Force -Path 'C:\cg_transfer\demo' | Out-Null

Invoke-WebRequest `
    -Uri 'https://github.com/cgcombate/cyberguard/releases/download/v1.0-demo/CyberGuardSME-Setup.exe' `
    -OutFile 'C:\cg_transfer\CyberGuardSME-Setup.exe'

Invoke-WebRequest `
    -Uri 'https://github.com/cgcombate/cyberguard/releases/download/v1.0-demo/setup_demo.ps1' `
    -OutFile 'C:\cg_transfer\demo\setup_demo.ps1'

Invoke-WebRequest `
    -Uri 'https://github.com/cgcombate/cyberguard/releases/download/v1.0-demo/simulate_all.ps1' `
    -OutFile 'C:\cg_transfer\demo\simulate_all.ps1'
```

If you already have a clone of the repository on the host, copy `demo\setup_demo.ps1` and `demo\simulate_all.ps1` from it instead. The two scripts are self-contained and run fully offline.

### 2.2 Drag-and-drop into the VM

1. Enable bidirectional drag-and-drop for the guest:
   - **VirtualBox:** install Guest Additions, then set **Devices > Drag and Drop > Bidirectional**.
   - **VMware Workstation/Player:** **VM > Settings > Options > Guest Isolation**, enable **Drag and Drop**.
   - **Hyper-V:** enable **Enhanced Session Mode** for the VM.
2. In the VM, create `C:\cyberguard`, then drag the contents of `C:\cg_transfer` into it (or drag the folder itself and rename it to `cyberguard`). The VM should end up with:

   ```text
   C:\cyberguard\CyberGuardSME-Setup.exe
   C:\cyberguard\demo\setup_demo.ps1
   C:\cyberguard\demo\simulate_all.ps1
   ```

   If drag-and-drop is unavailable, attach a host folder as a shared folder or mount an ISO and copy the same three files.

### 2.3 Verify the exact SHA-256 inside the VM

Run in the VM:

```powershell
Set-Location C:\cyberguard
$expected = '40C252ACCE1115098FBE2B0F9C1B547CC49AD6978A48A092BCD21830E20557F9'
$actual   = (Get-FileHash '.\CyberGuardSME-Setup.exe' -Algorithm SHA256).Hash
if ($actual -eq $expected) { "OK: installer hash matches" } else { throw "MISMATCH: $actual" }
```

Do not continue if the check fails; delete the transferred installer and copy it again. Verifying after the transfer also confirms the drag-and-drop copy is intact.

### 2.4 Enable script execution and generate the demo workspace

```powershell
Set-Location C:\cyberguard
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\demo\setup_demo.ps1
```

This creates:

- `C:\Demo\Finance` — 4 dummy SME finance files.
- `C:\Demo\HR` — 4 dummy SME HR files.
- `C:\Demo\Vault` — empty backup vault, outside OneDrive.

Confirm the layout:

```powershell
Get-ChildItem 'C:\Demo\Finance', 'C:\Demo\HR' -File | Select-Object Directory, Name
(Get-ChildItem 'C:\Demo\Vault' -Force | Measure-Object).Count   # expect 0
```

---

## Phase 3: Install, Configure Wizard & Verify Health

### 3.1 Install CyberGuard SME

```powershell
Start-Process -FilePath 'C:\cyberguard\CyberGuardSME-Setup.exe' -Verb RunAs
```

- **SmartScreen:** choose **More info > Run anyway**. The demo build is not code-signed with a commercial certificate.
- **UAC:** accept the Administrator prompt.

### 3.2 Wizard inputs

| Field | Value |
|---|---|
| Watched folder 1 | `C:\Demo\Finance` |
| Watched folder 2 | `C:\Demo\HR` |
| Backup vault | `C:\Demo\Vault` |

The dashboard opens at **http://127.0.0.1:5000/**.

### 3.3 Enable automatic containment

In the dashboard, toggle **Auto-isolate network** to **ON**.

### 3.4 Verify health

```powershell
# Process model: launcher + 5 workers = 6 processes
@(Get-Process -Name CyberGuardSME -ErrorAction SilentlyContinue).Count

# Machine-wide protocol handler
(Get-ItemProperty 'HKLM:\Software\Classes\cyberguard\shell\open\command').'(default)'
(Get-ItemProperty 'HKLM:\Software\Classes\cyberguardsme\shell\open\command').'(default)'

# No stale per-user override
Test-Path 'HKCU:\Software\Classes\cyberguard'      # expect False
Test-Path 'HKCU:\Software\Classes\cyberguardsme'   # expect False

# Baseline snapshot exists in the vault
Get-ChildItem 'C:\Demo\Vault' -Recurse | Select-Object FullName, Length, LastWriteTime
```

Expected results:

- Process count is **6**.
- Both `HKLM` commands point to `"C:\Program Files\CyberGuardSME\CyberGuardFocus.exe" "%1"`.
- The vault contains at least one baseline snapshot.

---

## Phase 4: Save Clean Hypervisor Snapshot (`Baseline-Ready`)

Capture a clean snapshot **before** running any attack simulation.

1. Close the CyberGuard SME dashboard from the tray (or shut the VM down cleanly). Prefer a clean shutdown so the snapshot has consistent state.
2. Take a snapshot named **`Baseline-Ready`**:

| Hypervisor | Steps |
|---|---|
| **VirtualBox** | Machine > Take Snapshot…, name `Baseline-Ready`. CLI: `VBoxManage snapshot "CyberGuardSME-Demo" take "Baseline-Ready"` |
| **VMware Workstation** | VM > Snapshot > Take Snapshot, name `Baseline-Ready` |
| **Hyper-V** | Checkpoint, then rename it `Baseline-Ready`. CLI: `Checkpoint-VM -Name "CyberGuardSME-Demo" -SnapshotName "Baseline-Ready"` |

This snapshot is your instant 1-click reversion if a rehearsal or the live demo goes sideways.

---

## Phase 5: Dress Rehearsal (`simulate_all.ps1`) & Reset

Preconditions: dashboard open, **Auto-isolate network** ON, and the `Baseline-Ready` snapshot captured.

### 5.1 Rehearsal loop

1. **Minimize** the CyberGuard SME dashboard. Leave the app running.
2. In PowerShell (from `C:\cyberguard`):

   ```powershell
   .\demo\simulate_all.ps1
   ```

3. **Click the Windows toast notification.**
   - Verify the dashboard wakes **without a UAC prompt** and lands on the **Alerts** tab (cross-account focus handoff).
4. Verify containment:
   - **Network** tab: `Ethernet0` shows **disabled**.
   - **Backups** tab: snapshots show as **locked** (`HTTP 423` during an active incident).
5. Run a **1-click separate-folder restore** to `C:\Demo\Recovered`:

   ```powershell
   Get-ChildItem 'C:\Demo\Recovered' -Recurse -File | Select-Object FullName
   ```

   Confirm the restored files are readable and contain no `.locked` files.
6. In the dashboard, click **Re-arm Decoys** and then **Reconnect**.
7. Confirm `Ethernet0` is enabled again under **Network**.

### 5.2 Reset for the next run

```powershell
Set-Location C:\cyberguard
.\demo\setup_demo.ps1 -Reset
Remove-Item 'C:\Demo\Recovered' -Recurse -Force -ErrorAction SilentlyContinue
```

For a fully pristine state, revert the VM to the **`Baseline-Ready`** snapshot instead of (or after) the script reset.

---

## Phase 6: Emergency Demo-Day Rescue Commands

### 6.1 Manually restore the network adapter (elevated)

```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status
netsh interface set interface name="Ethernet0" admin=enabled
```

Replace `Ethernet0` with the actual adapter name from `Get-NetAdapter`. Quote names that contain spaces.

### 6.2 Manually trigger the toast deep-link wake

```powershell
Start-Process explorer.exe "cyberguard://alerts"
```

Alternatively, press **Win + N** to open the Windows notification center and click the CyberGuard SME alert.

### 6.3 Clean wizard reset

```powershell
Stop-Process -Name CyberGuardSME, CyberGuardFocus -Force -ErrorAction SilentlyContinue
Remove-Item "$env:LOCALAPPDATA\CyberGuardSME\install_config.json" -Force -ErrorAction SilentlyContinue
Set-Location C:\cyberguard
.\demo\setup_demo.ps1 -Reset
```

Then relaunch **CyberGuard SME** and re-run the wizard (Phase 3).

### 6.4 If all else fails

Revert the VM to the **`Baseline-Ready`** snapshot, relaunch, and continue. Do not debug during a live demo.
