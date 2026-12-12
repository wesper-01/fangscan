# Run this on your PC. It opens a sealed Windows Sandbox (no network, no clipboard) that unpacks the samples,
# scores fangscan on them and is wiped when closed. Samples are never unpacked out here. See testkit\README.md.
param([switch] $Baseline) # score the older build kept in testkit\baseline, to compare
$ErrorActionPreference = 'Stop'
$kit = $PSScriptRoot
$root = Split-Path $kit
$malware = "$kit\samples\malware"
$clean = "$kit\samples\clean"
New-Item -ItemType Directory -Force $malware, $clean, "$kit\results" | Out-Null

$app = if ($Baseline) { "$kit\baseline\Fangscan" } else { "$root\dist\Fangscan" }
if (-not (Test-Path "$app\scanner\fangscan.exe")) { throw "No fangscan in $app. Build it first: .\package.ps1" }
$files = @(Get-ChildItem -LiteralPath $malware -Recurse -File -Force)
if (-not $files) { throw "No samples yet. Put password-protected .zip files in $malware" }
$loose = @($files | Where-Object Extension -ne '.zip')
if ($loose) { throw "Only .zip files may be in $malware, so nothing can be opened by accident. Found: $($loose[0].Name)" }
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
    $(Get-MappedFolder "$kit\samples" 'samples' 'true')
    $(Get-MappedFolder "$kit\guest" 'guest' 'true')
    $(Get-MappedFolder "$kit\results" 'results' 'false')
  </MappedFolders>
  <LogonCommand><Command>cmd.exe /c start powershell.exe -NoExit -ExecutionPolicy Bypass -File C:\kit\guest\evaluate.ps1</Command></LogonCommand>
</Configuration>
"@
$config = "$kit\results\fangscan-test.wsb"
Set-Content -LiteralPath $config -Value $wsb -Encoding utf8
Start-Process $config
"Sandbox starting with $($files.Count) archive(s). The score will appear in its window and in $kit\results"
