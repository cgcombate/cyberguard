param([Parameter(Mandatory=$true)][string]$Log, [Parameter(Mandatory=$true)][string]$Out)
$lines = Get-Content $Log
$rows = New-Object System.Collections.Generic.List[string]
$rows.Add('timestamp,event_type,path,extension,entropy')
$bad = 0
foreach ($line in $lines) {
    if ($line -match '^\[(\d{2}:\d{2}:\d{2})\]\s+\[([A-Z_]+)\]\s+(.*?)\s+entropy=(\S+)\s*$') {
        $t = $Matches[1]; $ev = $Matches[2].ToLower(); $p = $Matches[3]; $ent = $Matches[4]
        if ($p -match ' -> ') { $parts = $p -split ' -> '; $p = $parts[-1].Trim() }
        $ext = ''
        if ($p -match '(\.[A-Za-z0-9]+)$') { $ext = $Matches[1].ToLower() }
        if (-not $ext) { $bad++ }
        if ($ent -eq 'n/a') { $ent = '' }
        $pQ = '"' + $p.Replace('"','""') + '"'
        $rows.Add("2026-11-16T$t,$ev,$pQ,$ext,$ent")
    }
}
Set-Content -Path $Out -Value $rows -Encoding ASCII
"wrote {0} events to {1} (rows without extension: {2})" -f ($rows.Count - 1), $Out, $bad
