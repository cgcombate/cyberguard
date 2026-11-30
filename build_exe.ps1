# Builds the standalone Windows executable:
#   dist\CyberGuardSME\CyberGuardSME.exe
# Usage (from the project root):
#   .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean CyberGuardSME.spec
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
& ".venv\Scripts\python.exe" -m PyInstaller `
    --noconfirm --clean CyberGuardSME.spec
Write-Host "Build complete: dist\CyberGuardSME\CyberGuardSME.exe"
