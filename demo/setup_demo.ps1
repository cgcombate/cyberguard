<#
.SYNOPSIS
    Prepare a clean, plug-and-play CyberGuard SME demo workspace.

.DESCRIPTION
    Creates sibling Finance, HR, and Vault folders and fills Finance/HR with
    realistic dummy SME documents. The Vault stays empty so it can be selected
    as the CyberGuard SME backup vault.

.PARAMETER BasePath
    Parent folder for the demo workspace. Defaults to C:\Demo.

.PARAMETER Reset
    Delete and recreate Finance, HR, and Vault for a clean back-to-back demo.

.EXAMPLE
    .\demo\setup_demo.ps1

.EXAMPLE
    .\demo\setup_demo.ps1 -BasePath D:\MyDemo

.EXAMPLE
    .\demo\setup_demo.ps1 -Reset
#>
[CmdletBinding()]
param(
    [string]$BasePath = "C:\Demo",
    [switch]$Reset
)

$ErrorActionPreference = "Stop"

function Test-SameOrChildPath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Root
    )
    $p = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $r = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
    if ($p -ieq $r) { return $true }
    return $p.StartsWith($r + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-SafeBasePath {
    param([Parameter(Mandatory)][string]$Path)

    $full = [System.IO.Path]::GetFullPath($Path)
    $trimmed = $full.TrimEnd('\')

    $driveRoot = [System.IO.Path]::GetFullPath("$env:SystemDrive\").TrimEnd('\')
    if ($trimmed -ieq $driveRoot) {
        throw "Refusing to use the drive root '$full'. Choose a dedicated folder such as C:\Demo."
    }

    $userProfile = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
    if ($trimmed -ieq $userProfile) {
        throw "Refusing to use the user profile root '$full'. Choose a dedicated folder such as C:\Demo."
    }

    foreach ($name in @("Desktop", "Documents")) {
        $userDir = [System.IO.Path]::GetFullPath((Join-Path $env:USERPROFILE $name)).TrimEnd('\')
        if ($trimmed -ieq $userDir) {
            throw "Refusing to use the $name folder '$full'. Choose a dedicated folder such as C:\Demo."
        }
    }

    $systemRoots = @(
        [System.IO.Path]::GetFullPath("$env:SystemRoot\"),
        [System.IO.Path]::GetFullPath("${env:ProgramFiles}\"),
        [System.IO.Path]::GetFullPath("${env:ProgramFiles(x86)}\"),
        [System.IO.Path]::GetFullPath("$env:ProgramData\")
    )
    foreach ($root in $systemRoots) {
        if (Test-SameOrChildPath -Path $full -Root $root) {
            throw "Refusing to use the system location '$full'. Choose a dedicated folder such as C:\Demo."
        }
    }
}

function Write-SyncWarnings {
    param([Parameter(Mandatory)][string]$Path)

    $oneDriveRoots = @($env:OneDrive, $env:OneDriveCommercial) |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    foreach ($root in $oneDriveRoots) {
        if (Test-SameOrChildPath -Path $Path -Root $root) {
            Write-Warning "BasePath '$Path' is inside OneDrive ('$root'). Synced folders can cause false alarms and upload .locked demo files. Prefer a local path such as C:\Demo."
            return
        }
    }

    foreach ($name in @("Desktop", "Documents")) {
        $userDir = Join-Path $env:USERPROFILE $name
        if (Test-SameOrChildPath -Path $Path -Root $userDir) {
            Write-Warning "BasePath '$Path' is inside $name, which is often OneDrive-synced. Prefer a local path such as C:\Demo."
            return
        }
    }
}

function Write-DemoFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        Set-Content -LiteralPath $Path -Value $Content -Encoding UTF8
        return
    }
    if ((Get-Item -LiteralPath $Path).Length -eq 0) {
        Set-Content -LiteralPath $Path -Value $Content -Encoding UTF8
    }
}

$fullBase = [System.IO.Path]::GetFullPath($BasePath)
Assert-SafeBasePath -Path $fullBase
Write-SyncWarnings -Path $fullBase

$finance = Join-Path $fullBase "Finance"
$hr = Join-Path $fullBase "HR"
$vault = Join-Path $fullBase "Vault"

if ($Reset) {
    foreach ($dir in @($finance, $hr, $vault)) {
        if (Test-Path -LiteralPath $dir) {
            Remove-Item -LiteralPath $dir -Recurse -Force
        }
    }
    Write-Host "Reset: removed previous Finance, HR, and Vault contents."
}

foreach ($dir in @($finance, $hr, $vault)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

Write-DemoFile -Path (Join-Path $finance "Q4_Invoices_2026.csv") -Content @"
InvoiceID,Client,Issued,Due,Amount,Status
INV-2026-1041,Northwind Traders,2026-10-01,2026-10-31,4820.00,Paid
INV-2026-1042,Contoso Retail,2026-10-04,2026-11-03,1275.50,Open
INV-2026-1043,Fabrikam Logistics,2026-10-09,2026-11-08,9340.00,Paid
INV-2026-1044,Adventure Works,2026-10-14,2026-11-13,2180.75,Open
INV-2026-1045,Lucerne Publishing,2026-10-21,2026-11-20,512.00,Overdue
"@

Write-DemoFile -Path (Join-Path $finance "Vendor_Payments_Summary.txt") -Content @"
CyberGuard SME demo - vendor payments summary
Period: Q4 2026
Prepared by: Finance Operations

Vendor                  Invoice ref     Amount      Due date      Status
Northwind Traders       NW-8841         4820.00     2026-10-31    Paid
Contoso Retail          CR-2210         1275.50     2026-11-03    Scheduled
Fabrikam Logistics      FL-7734         9340.00     2026-11-08    Paid
Adventure Works         AW-1182         2180.75     2026-11-13    Pending approval

Notes:
- Batch ACH run is scheduled for the first business day of each month.
- Hold payments to vendors with missing tax documents until Compliance signs off.
"@

Write-DemoFile -Path (Join-Path $finance "Client_Billing_Ledger.csv") -Content @"
Date,Client,Description,Hours,Rate,Amount
2026-10-02,Northwind Traders,Quarterly advisory retainer,12,180,2160.00
2026-10-08,Contoso Retail,Implementation support,8,165,1320.00
2026-10-15,Fabrikam Logistics,Data migration review,10,190,1900.00
2026-10-22,Adventure Works,Training workshop,6,175,1050.00
2026-10-29,Lucerne Publishing,Month-end close assistance,4,160,640.00
"@

Write-DemoFile -Path (Join-Path $finance "Tax_Filing_Checklist.md") -Content @"
# Q4 2026 Tax Filing Checklist

- [x] Reconcile bank statements through 31 October
- [x] Confirm VAT ledger totals for October
- [ ] Collect missing W-9 forms from two vendors
- [ ] Review payroll tax deposits for November
- [ ] Export general ledger to the accountant
- [ ] Archive signed returns in the compliance folder

Owner: Finance Operations
Due: 15 January 2027
"@

Write-DemoFile -Path (Join-Path $hr "Employee_Payroll_Dec2026.csv") -Content @"
EmployeeID,Name,Department,GrossPay,Deductions,NetPay
EMP-1042,Avery Chen,Finance,5400.00,1180.00,4220.00
EMP-1088,Jordan Patel,Operations,4750.00,1025.00,3725.00
EMP-1131,Morgan Rivera,Sales,6100.00,1430.00,4670.00
EMP-1176,Riley Thompson,Support,3980.00,860.00,3120.00
EMP-1204,Casey Nguyen,Engineering,7200.00,1690.00,5510.00
"@

Write-DemoFile -Path (Join-Path $hr "Onboarding_Handbook.txt") -Content @"
CyberGuard SME demo - employee onboarding handbook
Version 4.2 - December 2026

Week 1
1. Collect laptop, badge, and building access.
2. Complete security awareness training and MFA enrolment.
3. Meet the team lead and confirm the 30-day plan.

Week 2
4. Shadow a customer onboarding call.
5. Review the expense and leave policies.
6. Set up payroll and benefits portal accounts.

Manager checklist
- Confirm probation review date.
- Assign a buddy for the first month.
- Record completed training in the HR tracker.
"@

Write-DemoFile -Path (Join-Path $hr "Leave_Tracker_2026.csv") -Content @"
EmployeeID,Name,LeaveType,StartDate,EndDate,Days,Status
EMP-1042,Avery Chen,Annual,2026-12-21,2026-12-27,5,Approved
EMP-1088,Jordan Patel,Sick,2026-11-12,2026-11-13,2,Approved
EMP-1131,Morgan Rivera,Annual,2027-01-04,2027-01-08,5,Pending
EMP-1176,Riley Thompson,Personal,2026-12-14,2026-12-14,1,Approved
EMP-1204,Casey Nguyen,Parental,2027-02-01,2027-04-30,60,Planned
"@

Write-DemoFile -Path (Join-Path $hr "Client_Meeting_Notes.txt") -Content @"
CyberGuard SME demo - client meeting notes
Date: 3 December 2026
Client: Northwind Traders
Attendees: A. Chen (Finance), J. Patel (Operations), client procurement team

Discussion
- Confirmed the January delivery milestone and acceptance criteria.
- Client requested a monthly billing summary instead of weekly invoices.
- Follow-up security questionnaire is due before the next board meeting.

Actions
- Send the revised billing schedule by 8 December.
- Book a technical review with the client IT lead.
- Update the shared risk register after the review.
"@

Write-Host ""
Write-Host "CyberGuard SME demo workspace ready."
Write-Host ("  Watched folder 1 : {0}" -f $finance)
Write-Host ("  Watched folder 2 : {0}" -f $hr)
Write-Host ("  Backup vault     : {0}" -f $vault)
Write-Host ""
Write-Host "In the CyberGuard SME wizard, add both watched folders and select the Vault above."
Write-Host "Run the reversible attack simulation against this workspace:"
Write-Host ('  .\demo\simulate_all.ps1 -TargetFolders "{0}","{1}"' -f $finance, $hr)
Write-Host "Or use the zero-argument default (C:\Demo\Finance and C:\Demo\HR):"
Write-Host "  .\demo\simulate_all.ps1"
Write-Host "Reverse the simulation with -Restore, or reset between demos with:"
Write-Host ('  .\demo\setup_demo.ps1 -BasePath "{0}" -Reset' -f $fullBase)
