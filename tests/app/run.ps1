# End-to-end test of the app: starts it with a folder and data of its own, no window, and checks it with check.js.
# Needs Node and the detection samples. Build first: cargo build --release
$root = Split-Path (Split-Path $PSScriptRoot)
if (Get-Process fangscan-app, Fangscan -ErrorAction SilentlyContinue | Where-Object Path -notlike '*\scanner\*') { throw 'Quit fangscan first: only one copy can run.' }
$work = Join-Path ([IO.Path]::GetTempPath()) "fangscan-app-test-$PID"
New-Item -ItemType Directory "$work\data", "$work\Downloads" | Out-Null
$env:LOCALAPPDATA = "$work\data"
$env:FANGSCAN_WATCH = "$work\Downloads"
$env:FANGSCAN_NO_WINDOW = '1'
$env:FANGSCAN_SCANNER = "$root\target\release\fangscan.exe"
$app = Start-Process "$root\target\release\fangscan-app.exe" -PassThru
Start-Sleep 2
node "$PSScriptRoot\check.js" (Get-Content "$work\data\fangscan\address.txt") "$work\Downloads"
$result = $LASTEXITCODE
Stop-Process $app -Force
Start-Sleep 1
Remove-Item -Recurse -Force $work
exit $result
