# Runs inside the sealed sandbox: unpacks the samples, scans them and writes the scorecard. Nothing is executed
# except fangscan itself. run.ps1 starts it; it refuses to run anywhere that isn't a VM without network.
param([string] $Kit = 'C:\kit', [switch] $DryRun)
$ErrorActionPreference = 'Stop'

# ---- safety: real malware gets unpacked below ----
$model = (Get-CimInstance Win32_ComputerSystem).Model
if ($env:USERNAME -ne 'WDAGUtilityAccount' -and $model -notmatch 'Virtual|VMware|KVM|QEMU') { throw "This is not a virtual machine. Use run.ps1." }
if ([Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) { throw "This machine has a network connection. Disconnect it first." }
# ---- end safety ----

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$scanner = "$Kit\Fangscan\scanner\fangscan.exe"
$env:FANGSCAN_NEW = '1' # judge files as they are judged when they arrive in Downloads
$work = Join-Path $env:USERPROFILE 'fangscan-test'
if (Test-Path -LiteralPath $work) { throw "$work already exists. Start from a fresh sandbox." }
New-Item -ItemType Directory "$work\check", "$work\malware", "$work\clean" | Out-Null

# Runs fangscan on some files. Returns its output, or nothing if it crashed or took too long.
function Start-Scanner([string[]] $paths, [int] $minutes) {
    $start = New-Object Diagnostics.ProcessStartInfo $scanner, (($paths | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $start.UseShellExecute = $false; $start.RedirectStandardOutput = $true; $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($start)
    $reading = $process.StandardOutput.ReadToEndAsync()
    if (-not $process.WaitForExit($minutes * 60000)) { & "$env:SystemRoot\System32\taskkill.exe" /T /F /PID $process.Id | Out-Null; return }
    if ($process.ExitCode -in 0, 1) { $reading.Result }
}

# Returns path -> verdict, score and reasons. Evidence, which samples control, is indented deeper and ignored.
# Scans a few files at a time, so a sample that breaks fangscan is found out and doesn't cost the whole score.
function Invoke-Scan([string[]] $paths) {
    $found = @{}; $size = 40
    for ($i = 0; $i -lt $paths.Count; $i += $size) {
        $some = $paths[$i..([Math]::Min($i + $size, $paths.Count) - 1)]
        Write-Progress 'Scanning' "$i of $($paths.Count) files" -PercentComplete (100 * $i / $paths.Count)
        $out = Start-Scanner $some 20
        if ($null -eq $out) {
            $out = foreach ($path in $some) {
                $one = Start-Scanner @($path) 3
                if ($null -eq $one) { $found[$path] = [pscustomobject]@{ Verdict = 'BROKE FANGSCAN'; Score = 0; Reasons = @('crashed, or took more than 3 minutes') } } else { $one }
            }
        }
        $current = $null
        foreach ($line in ($out -join "`n") -split '\r?\n') {
            if ($line -cmatch '^(LIKELY MALWARE|SUSPICIOUS)  score (\d+)  (.+)$') {
                $current = [pscustomobject]@{ Verdict = $Matches[1]; Score = [int] $Matches[2]; Reasons = @() }
                # A hit inside a ZIP, "a.zip > bad.js", counts for the ZIP. The highest score comes first.
                $file = ($Matches[3] -split ' > ')[0]
                if (-not $found[$file]) { $found[$file] = $current }
            } elseif ($current -and $line -match '^    \+(\d.*)$') { $current.Reasons += $Matches[1] }
        }
    }
    Write-Progress 'Scanning' -Completed
    $found
}

# A broken Java sandbox would quietly lower every score, so prove that it works here first.
Copy-Item -LiteralPath "$Kit\check\update.js.sample" "$work\check\update.js"
$check = (Invoke-Scan @("$work\check\update.js"))["$work\check\update.js"]
if (-not $check -or -not ($check.Reasons -match 'evasive')) { throw "fangscan's Java sandbox doesn't work on this machine, so a score would be meaningless." }

# Malware for Linux, phones and Macs can't harm Windows, and fangscan doesn't claim to know it.
$otherSystems = '.elf', '.sh', '.apk', '.dex', '.macho', '.dmg', '.pkg', '.ipa', '.so', '.deb', '.rpm'
function Test-OtherSystem($file) {
    if ($file.Extension.ToLower() -in $otherSystems) { return $true }
    try { $stream = [IO.File]::OpenRead($file.FullName) } catch { return $false }
    $head = New-Object byte[] 4; [void] $stream.Read($head, 0, 4); $stream.Dispose()
    [BitConverter]::ToString($head) -in '7F-45-4C-46', 'CF-FA-ED-FE', '64-65-78-0A' # Linux, Mac, Android
}

function Measure-Set([string] $set) {
    $folder = "$work\$set"
    $badArchives = 0
    $number = 0
    foreach ($item in Get-ChildItem -LiteralPath "$Kit\samples\$set" -Recurse -File -Force) {
        $number++
        $to = "$folder\$number"
        New-Item -ItemType Directory $to | Out-Null
        if ($DryRun) {
            # The harmless samples from harness\, under their real names. Split ones need all their parts, so they stay out.
            if ($item.Name -match '^\+|\.001\.|\.part1\.') { continue }
            Copy-Item -LiteralPath $item.FullName (Join-Path $to ($item.Name -replace '\.sample$' -replace '\{RLO\}', [char] 0x202e))
        } elseif ($item.Extension -eq '.zip') {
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
    $seen = @{}; $duplicates = 0; $unreadable = 0; $foreign = 0; $rows = @()
    foreach ($file in Get-ChildItem -LiteralPath $folder -Recurse -File -Force) {
        if (Test-OtherSystem $file) { $foreign++; continue }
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
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $found = Invoke-Scan @($rows.Path)
        $seconds = $clock.Elapsed.TotalSeconds
        foreach ($row in $rows) {
            if ($hit = $found[$row.Path]) { $row.Verdict = $hit.Verdict; $row.Score = $hit.Score; $row.Reasons = $hit.Reasons -join '; ' }
        }
    }
    [pscustomobject]@{ Rows = $rows; Duplicates = $duplicates; Unreadable = $unreadable; Foreign = $foreign; BadArchives = $badArchives; Seconds = $seconds }
}

function Format-Share([int] $part, [int] $all) { if ($all) { '{0} of {1} ({2:0.0}%)' -f $part, $all, (100 * $part / $all) } else { 'not measured (no files)' } }
function Format-Types($rows) {
    $rows | Group-Object Type | Sort-Object Count -Descending | ForEach-Object {
        [pscustomobject]@{
            Type = if ($_.Name) { $_.Name } else { '(none)' }; Files = $_.Count
            Flagged = @($_.Group | Where-Object Score -gt 0).Count
            Share = '{0:0}%' -f (100 * @($_.Group | Where-Object Score -gt 0).Count / $_.Count)
            'Likely malware' = @($_.Group | Where-Object Verdict -eq 'LIKELY MALWARE').Count
        }
    } | Format-Table -AutoSize | Out-String
}

# What a file would score without the reasons that start with one of these marks, such as "3 [sandbox] runs commands".
function Get-ScoreWithout($row, [string] $marks) {
    $sum = 0
    $row.Reasons -split '; ' | Where-Object { $_ -match '^(\d+) ' -and $_ -notmatch $marks } | ForEach-Object { $sum += [int] ($_ -split ' ')[0] }
    $sum
}

$bad = Measure-Set 'malware'
$good = Measure-Set 'clean'
$caught = @($bad.Rows | Where-Object Score -gt 0).Count
$sure = @($bad.Rows | Where-Object Verdict -eq 'LIKELY MALWARE').Count
$alarms = @($good.Rows | Where-Object Score -gt 0).Count
$lines = @(
    "fangscan test on real samples, $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
    "Scanner SHA-256: $((Get-FileHash -LiteralPath $scanner).Hash)"
    ''
    if ($DryRun) { 'DRY RUN with harmless samples: this shows that the kit works, not how good fangscan is.' }
    "Malware caught:  $(Format-Share $caught $bad.Rows.Count), for sure: $(Format-Share $sure $bad.Rows.Count)"
    "False alarms:    $(Format-Share $alarms $good.Rows.Count)"
)
foreach ($s in @(@('malware', $bad), @('clean', $good))) {
    $lines += "Left out of $($s[0]): $($s[1].Duplicates) duplicates, $($s[1].Foreign) for other systems than Windows, $($s[1].Unreadable) unreadable files, $($s[1].BadArchives) archives that could not be unpacked"
}
if ($bad.Rows.Count -lt 100) { $lines += 'Fewer than 100 malware files: treat the percentage as a rough hint only.' }
if ($bad.Rows) { $lines += "`r`nMalware by file type:", (Format-Types $bad.Rows) }
if ($good.Rows) { $lines += "`r`nClean files by file type:", (Format-Types $good.Rows) }
$hits = @($bad.Rows | Where-Object Score -gt 0)
$evasive = @($hits | Where-Object Reasons -match 'evasive: only acts')
$bySandbox = @($hits | Where-Object { (Get-ScoreWithout $_ '\[sandbox\]') -lt 3 })
$byDecoding = @($hits | Where-Object { (Get-ScoreWithout $_ '\[decoded\]') -lt 3 })
$lines += "Caught hiding from sandboxes: $($evasive.Count)", "Missed without the sandbox: $($bySandbox.Count)", "Missed without decoding and decryption: $($byDecoding.Count)"
if ($bad.Seconds) { $lines += 'Time: {0:0.0} seconds per malware file' -f ($bad.Seconds / $bad.Rows.Count) }
if ($hits) {
    $lines += "`r`nWhat gave malware away most often:"
    $lines += $hits | ForEach-Object { $_.Reasons -split '; ' } | Where-Object { $_ -match '^[1-9]' } | ForEach-Object { $_ -replace '^\d+ ' } |
        Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { '{0,6}  {1}' -f $_.Count, $_.Name }
}
$broken = @(@($bad.Rows) + @($good.Rows) | Where-Object Verdict -eq 'BROKE FANGSCAN')
if ($broken) { $lines += "`r`nFiles that crashed or stalled fangscan: $($broken.Count)"; $lines += $broken | ForEach-Object { "  $($_.File)  $($_.SHA256)" } }
foreach ($list in @(@('Malware that got through', @($bad.Rows | Where-Object Score -eq 0 | Sort-Object Type)), @('Safe files that raised an alarm', @($good.Rows | Where-Object Score -gt 0)))) {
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
