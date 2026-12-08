# Builds the standalone Windows executable and installer:
#   dist\CyberGuardSME\CyberGuardSME.exe
#   dist\CyberGuardSME-Setup.exe
# Usage (from the project root):
#   .\build_exe.ps1
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

# PyInstaller writes its INFO/DEBUG log to stderr. Windows PowerShell treats
# native stderr as a terminating error when ErrorActionPreference is Stop, so
# run native tools with a relaxed preference and check their exit code.
$nativePreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"

& ".venv\Scripts\python.exe" -m PyInstaller `
    --noconfirm --clean CyberGuardSME.spec 2>&1 | ForEach-Object { Write-Host $_ }
$pyinstallerExit = $LASTEXITCODE
$ErrorActionPreference = $nativePreference
if ($pyinstallerExit -ne 0) {
    Write-Host "PyInstaller failed with exit code $pyinstallerExit"
    exit $pyinstallerExit
}
Write-Host "PyInstaller build complete: dist\CyberGuardSME\CyberGuardSME.exe"

# Build the non-elevated protocol helper used by cyberguardsme:// toast deep links.
# It must never be launched with UAC elevation; Windows protocol activations
# from a non-elevated context cannot spawn an elevated handler.
$ErrorActionPreference = "Continue"
& ".venv\Scripts\python.exe" -m PyInstaller `
    --noconfirm --distpath dist\focus --workpath build\CyberGuardFocus CyberGuardFocus.spec 2>&1 | ForEach-Object { Write-Host $_ }
$focusExit = $LASTEXITCODE
$ErrorActionPreference = $nativePreference
if ($focusExit -ne 0) {
    Write-Host "CyberGuardFocus build failed with exit code $focusExit"
    exit $focusExit
}
Copy-Item "dist\focus\CyberGuardFocus.exe" "dist\CyberGuardSME\CyberGuardFocus.exe" -Force
Write-Host "PyInstaller build complete: dist\CyberGuardSME\CyberGuardFocus.exe"

$iscc = @(
    "$env:ProgramFiles(x86)\Inno Setup 6\ISCC.exe"
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    "$env:ProgramFiles(x86)\Inno Setup 7\ISCC.exe"
    "$env:ProgramFiles\Inno Setup 7\ISCC.exe"
    "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($iscc) {
    $ErrorActionPreference = "Continue"
    & $iscc "installer.iss" 2>&1 | ForEach-Object { Write-Host $_ }
    $isccExit = $LASTEXITCODE
    $ErrorActionPreference = $nativePreference
    if ($isccExit -ne 0) {
        exit $isccExit
    }
    Write-Host "Inno Setup build complete: dist\CyberGuardSME-Setup.exe"
} else {
    Write-Host "Inno Setup (ISCC.exe) not found - skipping installer build. Install with: winget install --id JRSoftware.InnoSetup -e"
}
Write-Host "Build complete: dist\CyberGuardSME\CyberGuardSME.exe"
