# Installs, updates and removes fangscan for real, in folders of its own. Run package.ps1 first.
# The few registry entries are the real ones of this Windows account, so it refuses if fangscan is installed.
param([string] $Pictures)
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot)
$setup = (Get-Item "$root\dist\Fangscan-Setup-*.exe").FullName; if (-not $setup) { throw 'Run package.ps1 first.' }
$listed = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\fangscan'
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$starts = { (Get-ItemProperty $run -ErrorAction SilentlyContinue).fangscan }
if ((Test-Path $listed) -or (& $starts)) { throw 'fangscan is installed or starts with Windows here. Remove it first.' }
if (Get-Process Fangscan, fangscan-app -ErrorAction SilentlyContinue) { throw 'Quit fangscan first.' }
$work = Join-Path ([IO.Path]::GetTempPath()) "fangscan setup 100% & test-$PID"
New-Item -ItemType Directory "$work\local", "$work\roaming", "$work\Downloads" | Out-Null
$env:LOCALAPPDATA = "$work\local"; $env:APPDATA = "$work\roaming"; $env:FANGSCAN_WATCH = "$work\Downloads"; $env:FANGSCAN_NO_WINDOW = '1'
$home_ = "$work\local\Programs\Fangscan"; $data = "$work\local\fangscan"; $link = "$work\roaming\Microsoft\Windows\Start Menu\Programs\fangscan.lnk"
$script:failed = 0
function Check($name, $ok) { if ($ok) { "ok   $name" } else { "FAIL $name"; $script:failed++ } }
function Run($program, $arguments) { $p = Start-Process $program $arguments -PassThru; if (-not $p.WaitForExit(90000)) { $p.Kill(); return 'stuck' }; $p.ExitCode }
function Wait-Until($what) { foreach ($i in 1..60) { if (& $what) { return $true }; Start-Sleep -Milliseconds 250 }; $false }

# A copy in a folder full of planted libraries: none may be loaded.
New-Item -ItemType Directory "$work\planted" | Out-Null
$copy = "$work\planted\Fangscan-Setup.exe"; Copy-Item $setup $copy
foreach ($dll in Get-ChildItem "$env:SystemRoot\System32\*.dll" | Where-Object { $_.Length -lt 3MB -and $_.BaseName -match '^(bcrypt|bcryptprimitives|crypt|comctl32|comdlg32|uxtheme|version|dwmapi|textshaping|textinputframework|coremessaging|coreuicomponents|propsys|profapi|userenv|winmm|wtsapi32|ws2_32|iphlpapi|netapi32|secur32|sspicli|apphelp|shcore|windows\.storage|wldp|urlmon|iertutil|srvcli|netutils|linkinfo|ntshrui|cscapi|edputil|msimg32|dpapi|powrprof|umpdc|kernel\.appcore|cfgmgr32|oleacc|wintypes)' }) { Copy-Item $dll.FullName "$work\planted\" }
$p = Start-Process $copy -PassThru; Start-Sleep 3; $p.Refresh()
$loaded = @($p.Modules | Where-Object { $_.FileName -like '*\planted\*.dll' })
Check "asks before it does anything, and loads none of $((Get-ChildItem "$work\planted\*.dll").Count) planted libraries ($($loaded.ModuleName -join ', '))" (-not $p.HasExited -and $p.MainWindowHandle -ne 0 -and -not $loaded -and -not (Test-Path $home_))
$p.Kill(); $p.WaitForExit()

$t = [Diagnostics.Stopwatch]::StartNew()
Check 'installs' ((Run $setup '--quiet') -eq 0 -and (Test-Path "$home_\Fangscan.exe")); "     in $([math]::Round($t.Elapsed.TotalSeconds, 1)) s"
$files = { param($f) (Get-ChildItem $f -Recurse -File | ForEach-Object { $_.FullName.Substring($f.Length) + ' ' + (Get-FileHash $_.FullName).Hash }) -join "`n" }
Check 'every file is the packaged one' ((& $files $home_) -eq (& $files "$root\dist\Fangscan"))
$e = Get-ItemProperty $listed
Check 'it is listed under Apps' ($e.DisplayName -eq 'fangscan' -and $e.UninstallString -eq "`"$home_\Fangscan.exe`" --uninstall" -and $e.EstimatedSize -gt 30000)
Check 'it starts with Windows' ((& $starts) -eq "`"$home_\Fangscan.exe`" quiet")
Check 'the Start menu leads to it' ((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -eq "$home_\Fangscan.exe")

$app = Start-Process "$home_\Fangscan.exe" -PassThru
Check 'it runs' (Wait-Until { Test-Path "$data\address.txt" })
Copy-Item "$root\harness\malware\locker.exe.sample" "$work\Downloads\new.exe" -ErrorAction SilentlyContinue
if (Test-Path "$work\Downloads\new.exe") { Check 'and finds a bad file' (Wait-Until { (Get-Content "$data\waiting.txt" -ErrorAction SilentlyContinue) -match 'new.exe' }) }
Add-Content "$data\settings.txt" '# mine'; Set-Content "$home_\old.txt" 'left over'
Remove-ItemProperty $run fangscan
Check 'updates while it runs' ((Run $setup '--quiet') -eq 0)
Check 'the running copy was closed' $app.HasExited
Check 'nothing of the old version stays' ((& $files $home_) -eq (& $files "$root\dist\Fangscan") -and @(Get-ChildItem "$work\local\Programs").Count -eq 1)
Check 'settings stay' ((Get-Content "$data\settings.txt") -contains '# mine')
Check 'and it still does not start with Windows, as the user wanted' (-not (& $starts))

$bytes = [IO.File]::ReadAllBytes($setup); $bad = "$work\broken.exe"
for ($i = 0; $i -lt 2000; $i++) { $bytes[$bytes.Length - 5000000 + $i] = 0 }; [IO.File]::WriteAllBytes($bad, $bytes)
Check 'a damaged installer changes nothing' ((Run $bad '--quiet') -eq 1 -and (& $files $home_) -eq (& $files "$root\dist\Fangscan") -and @(Get-ChildItem "$work\local\Programs").Count -eq 1)
$open = [IO.File]::Open("$home_\README.md", 'Open', 'Read', 'None')
Check 'nor does a file that is in use' ((Run $setup '--quiet') -eq 1 -and (Test-Path "$home_\Fangscan.exe")); $open.Close()
Check 'an unzipped copy does not remove itself' ((Run "$root\dist\Fangscan\Fangscan.exe" '--uninstall --quiet') -eq 1 -and (Test-Path "$root\dist\Fangscan\Fangscan.exe"))

$app = Start-Process "$home_\Fangscan.exe" 'quiet' -PassThru; Start-Sleep 3
Check 'removes itself while it runs' ((Run "$home_\Fangscan.exe" '--uninstall --quiet') -eq 0 -and $app.HasExited)
Check 'with all its files' (Wait-Until { -not (Test-Path $home_) })
Check 'its place under Apps, in the Start menu and at the start' (-not (Test-Path $listed) -and -not (Test-Path $link) -and -not (& $starts))
Check 'but not the settings and the quarantine' (Test-Path "$data\settings.txt")

# The same with its windows, pressing their buttons. Give a folder as -Pictures to see them.
Add-Type -ReferencedAssemblies System.Drawing @'
using System; using System.Drawing; using System.Runtime.InteropServices; using System.Text;
public static class Box {
    delegate bool Each(IntPtr window, IntPtr data);
    [DllImport("user32")] static extern bool EnumWindows(Each each, IntPtr data);
    [DllImport("user32")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int size);
    [DllImport("user32", CharSet = CharSet.Unicode)] static extern uint GetDlgItemText(IntPtr window, int item, StringBuilder text, int size);
    [DllImport("user32")] static extern bool PostMessage(IntPtr window, uint message, IntPtr w, IntPtr l);
    [DllImport("user32")] static extern bool PrintWindow(IntPtr window, IntPtr to, uint flags);
    [DllImport("user32")] static extern bool GetWindowRect(IntPtr window, out Rectangle at);
    static IntPtr Find(int process) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((w, d) => { uint id; GetWindowThreadProcessId(w, out id); var name = new StringBuilder(50); GetClassName(w, name, 50); if (id == process && (name.ToString() == "#32770" || name.ToString() == "fangscan-setup")) found = w; return true; }, IntPtr.Zero);
        return found;
    }
    // Finds Windows' own message windows and the installer's. Presses a button (6 yes, 7 no, 2 OK) and returns the text that was there.
    public static string Press(int process, int button, string picture) {
        IntPtr window = IntPtr.Zero;
        for (int i = 0; i < 120 && window == IntPtr.Zero; i++) { System.Threading.Thread.Sleep(250); window = Find(process); }
        if (window == IntPtr.Zero) return "no window";
        // Read at once: the window takes the keyboard, so a key pressed by whoever sits here can close it.
        var text = new StringBuilder(2000);
        for (int i = 0; i < 40 && text.Length == 0; i++) { GetDlgItemText(window, 0xffff, text, 2000); System.Threading.Thread.Sleep(10); }
        System.Threading.Thread.Sleep(400);
        if (picture != "") { Rectangle r; GetWindowRect(window, out r); using (var b = new Bitmap(r.Width - r.X, r.Height - r.Y)) { using (var g = Graphics.FromImage(b)) { var to = g.GetHdc(); PrintWindow(window, to, 2); g.ReleaseHdc(to); } b.Save(picture); } }
        PostMessage(window, 0x111, (IntPtr) button, IntPtr.Zero);
        for (int i = 0; i < 40 && Find(process) == window; i++) System.Threading.Thread.Sleep(100);
        return text.ToString();
    }
}
'@
$script:n = 0
function Press($p, $button) { $script:n++; [Box]::Press($p.Id, $button, $(if ($Pictures) { "$Pictures\$($script:n).png" } else { '' })) }
function Said($name, $ok) { Check $name $ok; if (-not $ok) { "     it said: [$said]" } }
$p = Start-Process $setup -PassThru; $said = Press $p 7; [void] $p.WaitForExit(20000)
Said 'No installs nothing' ($said -like '*starts with Windows*' -and -not (Test-Path $home_))
$p = Start-Process $setup -PassThru; $said = Press $p 6; [void] $p.WaitForExit(60000)
Check 'Yes installs and opens it' ($p.HasExited -and $p.ExitCode -eq 0 -and (Test-Path "$home_\Fangscan.exe") -and (Wait-Until { Get-Process Fangscan -ErrorAction SilentlyContinue }))
$p = Start-Process $bad -PassThru; $said = Press $p 2
Said 'a damaged installer says so' ($said -like '*damaged*')
Start-Sleep 2; Set-Content "$work\Downloads\locked.txt" 'in quarantine'; & "$home_\scanner\fangscan.exe" --quarantine "$work\Downloads\locked.txt" | Out-Null
$p = Start-Process "$home_\Fangscan.exe" '--uninstall' -PassThru; $said = Press $p 7; [void] $p.WaitForExit(20000)
Said 'No removes nothing' ($said -like 'Remove fangscan*' -and (Test-Path "$home_\Fangscan.exe") -and (Test-Path $listed))
$p = Start-Process "$home_\Fangscan.exe" '--uninstall' -PassThru; [void] (Press $p 6); $said = Press $p 6; $last = Press $p 2; [void] $p.WaitForExit(60000)
Said 'warns about the file in quarantine' ($said -like '*the file in quarantine*')
Check 'deletes everything when told to' ($last -eq 'fangscan is removed.' -and (Wait-Until { -not (Test-Path $home_) }) -and -not (Test-Path $data) -and -not (Test-Path $listed))
Get-Process Fangscan -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Recurse -Force -LiteralPath $work
if ($script:failed) { "$($script:failed) failed"; exit 1 } else { 'all ok' }
