# Run this on your PC. It opens a sealed Windows Sandbox (no network, no clipboard) that unpacks the samples,
# scores fangscan on them and is wiped when closed. Samples are never unpacked out here. See testkit\README.md.
param(
    [switch] $Baseline, # score the older build kept in testkit\baseline, to compare
    [switch] $DryRun    # harmless samples only, to see that everything works before any malware is involved
)
$ErrorActionPreference = 'Stop'
$kit = $PSScriptRoot
$root = Split-Path $kit
$malware = "$kit\samples\malware"
$clean = "$kit\samples\clean"
New-Item -ItemType Directory -Force $malware, $clean, "$kit\results" | Out-Null
$sets = if ($DryRun) { "$root\harness\malware", "$root\harness\clean" } else { $malware, $clean }

$app = if ($Baseline) { "$kit\baseline\Fangscan" } else { "$root\dist\Fangscan" }
if (-not (Test-Path "$app\scanner\fangscan.exe")) { throw "No fangscan in $app. Build it first: .\package.ps1" }
if (-not (Test-Path "$root\harness\evasive\update.js.sample")) { throw 'The harmless check sample harness\evasive\update.js.sample is missing, and the kit needs it to test the sandbox first.' }
$files = @(Get-ChildItem -LiteralPath $sets[0] -Recurse -File -Force)
if (-not $files) { throw "No samples yet. Put password-protected .zip files in $malware" }
if (-not $DryRun) {
    $loose = @($files | Where-Object Extension -ne '.zip')
    if ($loose) { throw "Only .zip files may be in $malware, so nothing can be opened by accident. Found: $($loose[0].Name)" }
    foreach ($file in $files) {
        # Bit 1 of byte 6 tells that the first file in a ZIP is locked.
        $stream = [IO.File]::OpenRead($file.FullName); $head = New-Object byte[] 8; [void] $stream.Read($head, 0, 8); $stream.Dispose()
        if ($head[0] -ne 0x50 -or $head[1] -ne 0x4B -or -not ($head[6] -band 1)) { throw "$($file.Name) is not locked with a password. Get the locked ZIP instead, so nothing in it can start by accident." }
    }
    $size = ($files | Measure-Object Length -Sum).Sum
    if ((Get-PSDrive $env:SystemDrive[0]).Free -lt 4 * $size + 10GB) { throw 'Not enough free space: the sandbox needs about four times the size of the samples, and 10 GB for itself.' }
}
if (-not (Test-Path "$env:SystemRoot\System32\WindowsSandbox.exe")) {
    throw "Windows Sandbox is off. Turn it on in an admin PowerShell, then restart:`n  Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM"
}

function Get-MappedFolder([string] $hostPath, [string] $name, [string] $readOnly) {
    "<MappedFolder><HostFolder>$([Security.SecurityElement]::Escape($hostPath))</HostFolder>" +
    "<SandboxFolder>C:\kit\$name</SandboxFolder><ReadOnly>$readOnly</ReadOnly></MappedFolder>"
}
# Only the results folder can be written from inside.
$wsb = @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <VGpu>Disable</VGpu>
  <ProtectedClient>Enable</ProtectedClient>
  <MemoryInMB>8192</MemoryInMB>
  <MappedFolders>
    $(Get-MappedFolder $app 'Fangscan' 'true')
    $(Get-MappedFolder "$root\harness\evasive" 'check' 'true')
    $(Get-MappedFolder $sets[0] 'samples\malware' 'true')
    $(Get-MappedFolder $sets[1] 'samples\clean' 'true')
    $(Get-MappedFolder "$kit\guest" 'guest' 'true')
    $(Get-MappedFolder "$kit\results" 'results' 'false')
  </MappedFolders>
  <LogonCommand><Command>cmd.exe /c start powershell.exe -NoExit -ExecutionPolicy Bypass -File C:\kit\guest\evaluate.ps1$(if ($DryRun) { ' -DryRun' })</Command></LogonCommand>
</Configuration>
"@
$config = "$kit\results\fangscan-test.wsb"
Set-Content -LiteralPath $config -Value $wsb -Encoding utf8
Start-Process $config
"Sandbox starting with $($files.Count) $(if ($DryRun) { 'harmless sample' } else { 'archive' })(s). The score will appear in its window and in $kit\results"
