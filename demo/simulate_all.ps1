<#
.SYNOPSIS
    Reversible XOR-0x5A sandbox attack simulator for CyberGuard SME demos.

.DESCRIPTION
    Scrambles files in the target folders with XOR 0x5A and appends .locked.
    Hidden and system files are included so canary decoys are reliably tripped.
    Already-locked files are skipped, and folders named Vault are ignored unless
    -AllowVault is supplied.

.PARAMETER TargetFolders
    Folders to scramble. Defaults to C:\Demo\Finance and C:\Demo\HR.

.PARAMETER LockedExtension
    Suffix appended to scrambled files. Defaults to .locked.

.PARAMETER AllowVault
    Permit operation on a folder named Vault. Use with care.

.PARAMETER Restore
    Reverse the transform and remove the .locked suffix.

.EXAMPLE
    .\demo\simulate_all.ps1

.EXAMPLE
    .\demo\simulate_all.ps1 -TargetFolders "D:\MyDemo\FolderA","D:\MyDemo\FolderB"

.EXAMPLE
    .\demo\simulate_all.ps1 -Restore
#>
[CmdletBinding()]
param(
    [string[]]$TargetFolders = @("C:\Demo\Finance", "C:\Demo\HR"),
    [string]$LockedExtension = ".locked",
    [switch]$AllowVault,
    [switch]$Restore
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($LockedExtension)) {
    throw "LockedExtension must not be empty."
}
if (-not $LockedExtension.StartsWith(".")) {
    $LockedExtension = "." + $LockedExtension
}

function Test-ProtectedPath {
    param([Parameter(Mandatory)][string]$Path)

    $full = [System.IO.Path]::GetFullPath($Path)
    $trimmed = $full.TrimEnd('\')

    $driveRoot = [System.IO.Path]::GetFullPath("$env:SystemDrive\").TrimEnd('\')
    if ($trimmed -ieq $driveRoot) {
        return $true
    }

    $systemRoots = @(
        [System.IO.Path]::GetFullPath("$env:SystemRoot\"),
        [System.IO.Path]::GetFullPath("${env:ProgramFiles}\"),
        [System.IO.Path]::GetFullPath("${env:ProgramFiles(x86)}\"),
        [System.IO.Path]::GetFullPath("$env:ProgramData\")
    )
    foreach ($root in $systemRoots) {
        $r = [System.IO.Path]::GetFullPath($root).TrimEnd('\')
        if ($trimmed -ieq $r) { return $true }
        if ($trimmed.StartsWith($r + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Invoke-Xor0x5A {
    param([Parameter(Mandatory)][string]$Path)

    # File.WriteAllBytes uses CREATE_ALWAYS, which Windows denies for hidden
    # and system files. Temporarily clear those bits (and ReadOnly), then put
    # the original attributes back so canary decoys keep their hiding.
    $item = Get-Item -LiteralPath $Path -Force
    $originalAttributes = $item.Attributes
    $clearMask = [System.IO.FileAttributes]::ReadOnly -bor
                 [System.IO.FileAttributes]::Hidden -bor
                 [System.IO.FileAttributes]::System
    $writableAttributes = [System.IO.FileAttributes]($originalAttributes -band (-bnot $clearMask))
    if ($writableAttributes -eq 0) {
        $writableAttributes = [System.IO.FileAttributes]::Normal
    }
    $item.Attributes = $writableAttributes
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $bytes[$i] = $bytes[$i] -bxor 0x5A
        }
        [System.IO.File]::WriteAllBytes($Path, $bytes)
    }
    finally {
        (Get-Item -LiteralPath $Path -Force).Attributes = $originalAttributes
    }
}

$targets = New-Object System.Collections.Generic.List[string]
foreach ($folder in $TargetFolders) {
    if ([string]::IsNullOrWhiteSpace($folder)) { continue }

    $full = [System.IO.Path]::GetFullPath($folder)
    if (Test-ProtectedPath -Path $full) {
        throw "Refusing to operate on protected path '$full'. Use a dedicated sandbox folder such as C:\Demo\Finance."
    }

    $segments = $full -split '[\\/]'
    if (-not $AllowVault -and ($segments -contains "Vault")) {
        Write-Warning "Skipping backup vault '$full'. Pass -AllowVault only if you are sure you want to scramble it."
        continue
    }

    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        Write-Warning "Skipping missing folder '$full'."
        continue
    }

    $targets.Add($full)
}

if ($targets.Count -eq 0) {
    Write-Warning "No processable target folders. Nothing was changed."
    return
}

$changed = 0
if ($Restore) {
    foreach ($target in $targets) {
        foreach ($file in Get-ChildItem -LiteralPath $target -File -Force -Recurse) {
            if (-not $file.Name.EndsWith($LockedExtension, [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }
            $restoredName = $file.Name.Substring(0, $file.Name.Length - $LockedExtension.Length)
            $restoredPath = Join-Path $file.DirectoryName $restoredName
            if (Test-Path -LiteralPath $restoredPath) {
                Write-Warning "Skipping '$($file.FullName)': '$restoredPath' already exists."
                continue
            }
            Invoke-Xor0x5A -Path $file.FullName
            Move-Item -LiteralPath $file.FullName -Destination $restoredPath
            $changed++
        }
    }
    Write-Host ("Restored (XOR reversed) {0} file(s) in {1} folder(s)." -f $changed, $targets.Count)
}
else {
    foreach ($target in $targets) {
        foreach ($file in Get-ChildItem -LiteralPath $target -File -Force -Recurse) {
            if ($file.Name.EndsWith($LockedExtension, [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }
            $lockedPath = $file.FullName + $LockedExtension
            if (Test-Path -LiteralPath $lockedPath) {
                Write-Warning "Skipping '$($file.FullName)': '$lockedPath' already exists."
                continue
            }
            Invoke-Xor0x5A -Path $file.FullName
            Move-Item -LiteralPath $file.FullName -Destination $lockedPath
            $changed++
        }
    }
    Write-Host ("Simulated attack: XOR-0x5A scrambled {0} file(s) in {1} folder(s) and appended '{2}'." -f $changed, $targets.Count, $LockedExtension)
    if ($changed -gt 0) {
        Write-Host "Reverse with: .\demo\simulate_all.ps1 -Restore"
    }
}
