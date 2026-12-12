# Runs inside the sealed sandbox: unpacks the samples, scans them and writes the scorecard. Nothing is executed
# except fangscan itself. run.ps1 starts it; it refuses to run anywhere that isn't a VM without network.
param([string] $Kit = 'C:\kit')
$ErrorActionPreference = 'Stop'

# ---- safety: real malware gets unpacked below ----
$model = (Get-CimInstance Win32_ComputerSystem).Model
if ($env:USERNAME -ne 'WDAGUtilityAccount' -and $model -notmatch 'Virtual|VMware|KVM|QEMU') { throw "This is not a virtual machine. Use run.ps1." }
if ([Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) { throw "This machine has a network connection. Disconnect it first." }
# ---- end safety ----

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$scanner = "$Kit\Fangscan\scanner\fangscan.exe"
$work = Join-Path $env:USERPROFILE 'fangscan-test'
if (Test-Path -LiteralPath $work) { throw "$work already exists. Start from a fresh sandbox." }
New-Item -ItemType Directory "$work\check", "$work\malware", "$work\clean" | Out-Null

# Returns path -> verdict, score and reasons. Evidence, which samples control, is indented deeper and ignored.
function Invoke-Scan([string] $folder) {
    $out = & $scanner $folder
    if ($LASTEXITCODE -notin 0, 1) { throw "fangscan failed on $folder (exit $LASTEXITCODE)" }
    $found = @{}; $current = $null
    foreach ($line in $out) {
        if ($line -cmatch '^(LIKELY MALWARE|SUSPICIOUS)  score (\d+)  (.+)$') {
            $current = [pscustomobject]@{ Verdict = $Matches[1]; Score = [int] $Matches[2]; Reasons = @() }
            # A hit inside a ZIP, "a.zip > bad.js", counts for the ZIP. The highest score comes first.
            $file = ($Matches[3] -split ' > ')[0]
            if (-not $found[$file]) { $found[$file] = $current }
        } elseif ($current -and $line -match '^    \+(\d.*)$') { $current.Reasons += $Matches[1] }
    }
    $found
}

# A broken Java sandbox would quietly lower every score, so prove that it works here first.
Copy-Item -LiteralPath "$Kit\check\update.js.sample" "$work\check\update.js"
$check = (Invoke-Scan "$work\check")["$work\check\update.js"]
if (-not $check -or -not ($check.Reasons -match 'evasive')) { throw "fangscan's Java sandbox doesn't work on this machine, so a score would be meaningless." }

function Measure-Set([string] $set) {
    $folder = "$work\$set"
    $badArchives = 0
    $number = 0
    foreach ($item in Get-ChildItem -LiteralPath "$Kit\samples\$set" -Recurse -File -Force) {
        $number++
        $to = "$folder\$number"
        New-Item -ItemType Directory $to | Out-Null
        if ($item.Extension -eq '.zip') {
            $ErrorActionPreference = 'Continue' # tar explains failures on stderr; the exit code decides
            & "$env:SystemRoot\System32\tar.exe" -x --passphrase infected -f $item.FullName -C $to 2>$null
            if ($LASTEXITCODE) { # a failed unpack leaves garbage files that would count as missed
                $badArchives++
                Write-Warning "Skipped $($item.Name): it could not be unpacked (is the password 'infected'?)"
                Remove-Item -LiteralPath $to -Recurse -Force
            }
            $ErrorActionPreference = 'Stop'
        } else { Copy-Item -LiteralPath $item.FullName $to }
    }
    Write-Host "Reading $set files..."
    $seen = @{}; $duplicates = 0; $unreadable = 0; $rows = @()
    foreach ($file in Get-ChildItem -LiteralPath $folder -Recurse -File -Force) {
        # An antivirus in the VM may block a file: that is neither caught nor missed by fangscan.
        try { $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash } catch { $hash = $null }
        if (-not $hash) { $unreadable++; continue }
        if ($seen[$hash]) { $duplicates++; Remove-Item -LiteralPath $file.FullName -Force; continue }
        $seen[$hash] = $true
        $rows += [pscustomobject]@{
            Set = $set; Verdict = 'not flagged'; Score = 0; Type = $file.Extension.ToLower(); SHA256 = $hash
            File = '.' + $file.FullName.Substring($folder.Length); Reasons = ''; Path = $file.FullName
        }
    }
    if ($rows) {
        Write-Host "Scanning $($rows.Count) $set files. Thousands of scripts can take an hour or more..."
        $found = Invoke-Scan $folder
        foreach ($row in $rows) {
            if ($hit = $found[$row.Path]) { $row.Verdict = $hit.Verdict; $row.Score = $hit.Score; $row.Reasons = $hit.Reasons -join '; ' }
        }
    }
    [pscustomobject]@{ Rows = $rows; Duplicates = $duplicates; Unreadable = $unreadable; BadArchives = $badArchives }
}

function Format-Share([int] $part, [int] $all) { if ($all) { '{0} of {1} ({2:0.0}%)' -f $part, $all, (100 * $part / $all) } else { 'not measured (no files)' } }
function Format-Types($rows) {
    $rows | Group-Object Type | Sort-Object Count -Descending | ForEach-Object {
        [pscustomobject]@{
            Type = if ($_.Name) { $_.Name } else { '(none)' }; Files = $_.Count
            Flagged = @($_.Group | Where-Object Score -gt 0).Count
            'Likely malware' = @($_.Group | Where-Object Verdict -eq 'LIKELY MALWARE').Count
        }
    } | Format-Table -AutoSize | Out-String
}

$bad = Measure-Set 'malware'
$good = Measure-Set 'clean'
$caught = @($bad.Rows | Where-Object Score -gt 0).Count
$alarms = @($good.Rows | Where-Object Score -gt 0).Count
$lines = @(
    "fangscan test on real samples, $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
    "Scanner SHA-256: $((Get-FileHash -LiteralPath $scanner).Hash)"
    ''
    "Malware caught:  $(Format-Share $caught $bad.Rows.Count)"
    "False alarms:    $(Format-Share $alarms $good.Rows.Count)"
)
foreach ($s in @(@('malware', $bad), @('clean', $good))) {
    $lines += "Left out of $($s[0]): $($s[1].Duplicates) duplicates, $($s[1].Unreadable) unreadable files, $($s[1].BadArchives) archives that could not be unpacked"
}
if ($bad.Rows.Count -lt 100) { $lines += 'Fewer than 100 malware files: treat the percentage as a rough hint only.' }
if ($bad.Rows) { $lines += "`r`nMalware by file type:", (Format-Types $bad.Rows) }
if ($good.Rows) { $lines += "`r`nClean files by file type:", (Format-Types $good.Rows) }
$evasive = @($bad.Rows | Where-Object Reasons -match 'evasive: only acts')
$lines += "Caught hiding from sandboxes: $($evasive.Count)"
foreach ($list in @(@('Malware that got through', @($bad.Rows | Where-Object Score -eq 0)), @('Safe files that raised an alarm', @($good.Rows | Where-Object Score -gt 0)))) {
    $lines += "`r`n$($list[0]): $($list[1].Count)"
    $lines += $list[1] | Select-Object -First 50 | ForEach-Object { "  $($_.File)  $($_.Reasons)" }
    if ($list[1].Count -gt 50) { $lines += '  ... the rest is in files.csv' }
}

$results = "$Kit\results\$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory $results | Out-Null
$lines | Set-Content -LiteralPath "$results\score.txt" -Encoding utf8
@($bad.Rows) + @($good.Rows) | Where-Object { $_ } | Select-Object Set, Verdict, Score, Type, SHA256, File, Reasons |
    Export-Csv -LiteralPath "$results\files.csv" -NoTypeInformation -Encoding UTF8
$lines
"Saved to testkit\results\$(Split-Path $results -Leaf). Close this window's sandbox to wipe the samples."
