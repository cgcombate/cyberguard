# Builds the standalone Windows executable and installer:
#   dist\CyberGuardSME\CyberGuardSME.exe
#   dist\CyberGuardSME-Setup.exe
# Usage (from the project root):
#   .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean CyberGuardSME.spec
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
& ".venv\Scripts\python.exe" -m PyInstaller `
    --noconfirm --clean CyberGuardSME.spec
Write-Host "PyInstaller build complete: dist\CyberGuardSME\CyberGuardSME.exe"

$iscc = @(
    "$env:ProgramFiles(x86)\Inno Setup 6\ISCC.exe"
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    "$env:ProgramFiles(x86)\Inno Setup 7\ISCC.exe"
    "$env:ProgramFiles\Inno Setup 7\ISCC.exe"
    "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($iscc) {
    & $iscc "installer.iss"
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    Write-Host "Inno Setup build complete: dist\CyberGuardSME-Setup.exe"
} else {
    Write-Host "Inno Setup (ISCC.exe) not found - skipping installer build. Install with: winget install --id JRSoftware.InnoSetup -e"
}
Write-Host "Build complete: dist\CyberGuardSME\CyberGuardSME.exe"
