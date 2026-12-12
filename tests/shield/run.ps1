# Tests the shield's add-on without installing it: plays the part of Windows, and replaces fangscan's own process with
# ones that hang, crash or talk nonsense. Whatever happens, code must run unless fangscan clearly says otherwise.
# Build first: cargo build --release. Needs the samples in harness\.
param([string] $Scene, [string] $Folder) # used when it starts itself
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot)

$types = @'
using System; using System.Diagnostics; using System.Linq; using System.Runtime.InteropServices; using System.Text; using System.Threading.Tasks;
[ComImport, Guid("3e47f2e5-81d4-4d3b-897f-545096770373"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IStream2 { [PreserveSig] int GetAttribute(int what, int size, IntPtr to, out int got); [PreserveSig] int Read(long at, int size, IntPtr to, out int got); }
[ComImport, Guid("b2cabfe3-fe04-42b1-a5df-08d483d4d125"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IProvider { [PreserveSig] int Scan(IStream2 s, out int result); [PreserveSig] void CloseSession(long s); [PreserveSig] int DisplayName([MarshalAs(UnmanagedType.LPWStr)] out string name); }
[ComImport, Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IFactory { [PreserveSig] int CreateInstance(IntPtr outer, ref Guid id, [MarshalAs(UnmanagedType.IUnknown)] out object made); [PreserveSig] int LockServer(bool on); }
public class Code : IStream2 {
    readonly byte[] d; readonly IntPtr place; readonly string app, name;
    public Code(byte[] code, bool inMemory, string app, string name) { d = code; this.app = app; this.name = name; if (inMemory && d.Length > 0) { place = Marshal.AllocHGlobal(d.Length); Marshal.Copy(d, 0, place, d.Length); } }
    public int GetAttribute(int what, int size, IntPtr to, out int got) {
        byte[] v = what == 0 ? Encoding.Unicode.GetBytes(app + "\0") : what == 1 ? Encoding.Unicode.GetBytes(name + "\0") : what == 2 ? BitConverter.GetBytes((long)d.Length) : what == 3 && place != IntPtr.Zero ? BitConverter.GetBytes(place.ToInt64()) : null;
        got = v == null ? 0 : v.Length; if (v == null) return unchecked((int)0x80004001); if (v.Length > size) return unchecked((int)0x8007007A);
        Marshal.Copy(v, 0, to, v.Length); return 0; }
    public int Read(long at, int size, IntPtr to, out int got) { got = (int)Math.Min(Math.Min(size, 1000), d.Length - at); if (got > 0) Marshal.Copy(d, (int)at, to, got); return 0; }
}
public static class Windows {
    [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32")] static extern IntPtr GetProcAddress(IntPtr module, string name);
    delegate int Get(ref Guid what, ref Guid id, [MarshalAs(UnmanagedType.IUnknown)] out object made);
    static IProvider provider;
    public static string Load(string dll) {
        var get = (Get)Marshal.GetDelegateForFunctionPointer(GetProcAddress(LoadLibrary(dll), "DllGetClassObject"), typeof(Get));
        Guid ours = new Guid("7D8B2C64-3F0E-4A57-9C1B-FA965CA70002"), factory = typeof(IFactory).GUID, id = typeof(IProvider).GUID; object f, p;
        if (get(ref ours, ref factory, out f) != 0) return null; if (((IFactory)f).CreateInstance(IntPtr.Zero, ref id, out p) != 0) return null;
        provider = (IProvider)p; string name; provider.DisplayName(out name); return name; }
    public static int Ask(byte[] code, bool inMemory, string app, string name) { int r; int done = provider.Scan(new Code(code, inMemory, app, name), out r); return done == 0 ? r : done; }
    public static int AskText(string code) { return Ask(Encoding.Unicode.GetBytes(code), true, "PowerShell_test", ""); }
    // Many at once, good and bad ones mixed. Returns how many got the wrong answer.
    public static int Crowd(string good, string bad, int count) { return Enumerable.Range(0, count).AsParallel().WithDegreeOfParallelism(8).Count(i => AskText(i % 2 == 0 ? good + i : bad + " #" + i) != (i % 2 == 0 ? 1 : 32768)); }
}
'@

if ($Scene) {
    # Plays Windows, in a process of its own.
    Add-Type -TypeDefinition $types
    $script:fails = 0
    function Check($what, $ok) { "$(if ($ok) { 'ok  ' } else { 'FAIL' }) $Scene`: $what"; if (-not $ok) { $script:fails++ } }
    $bad = [IO.File]::ReadAllText("$root\harness\malware\gzip.ps1.sample"); $good = 'Get-ChildItem C:\ | Sort-Object Length #'
    function Time([scriptblock] $do) { $t = [Diagnostics.Stopwatch]::StartNew(); $r = & $do; [pscustomobject]@{ Answer = $r; Ms = $t.ElapsedMilliseconds } }
    Check 'loads' ([Windows]::Load("$Folder\shield.dll") -eq 'fangscan')
    if ($Scene -eq 'real') {
        $first = Time { [Windows]::AskText($good) }; Check "good code runs, first answer after $($first.Ms) ms" ($first.Answer -eq 1)
        $next = Time { [Windows]::AskText($good + 1) }; Check "the next after $($next.Ms) ms" ($next.Answer -eq 1 -and $next.Ms -lt 100)
        Check 'bad code is stopped' ([Windows]::AskText($bad) -eq 32768)
        $bytes = [Text.Encoding]::Unicode.GetBytes($bad)
        Check 'also if Windows hands it over in pieces' ([Windows]::Ask($bytes, $false, 'PowerShell_test', '') -eq 32768)
        Check 'other programs are none of its business' ([Windows]::Ask($bytes, $true, 'VBScript', '') -eq 1)
        Check 'a very long name does no harm' ([Windows]::Ask($bytes, $true, 'PowerShell_test', ('C:\' + 'x' * 3000)) -eq 32768)
        foreach ($size in 0, 1, 3, 1000001) { Check "$size random bytes run" ([Windows]::Ask((New-Object byte[] $size), $true, 'PowerShell_test', '') -eq 1) }
        $big = Time { [Windows]::Ask((New-Object byte[] 40MB), $true, 'PowerShell_test', '') }; Check "40 MB run at once ($($big.Ms) ms)" ($big.Answer -eq 1 -and $big.Ms -lt 500)
        $busy = Time { [Windows]::AskText(('$a = "x" + $b; ' * 200000)) }; Check "3 MB of code hold it up $($busy.Ms) ms at most" ($busy.Ms -lt 1500)
        Check '200 questions from 8 threads, all answered right' ([Windows]::Crowd($good, $bad, 200) -eq 0)
        $net = [IO.File]::ReadAllBytes("$root\harness\malware\grabber.exe.sample")
        Check 'a bad program loaded from memory is stopped' ([Windows]::Ask($net, $true, 'DotNet', '') -eq 32768)
        Check 'a normal one runs' ([Windows]::Ask([IO.File]::ReadAllBytes("$root\harness\clean\tool.exe.sample"), $true, 'DotNet', '') -eq 1)
        $log = [IO.File]::ReadAllText("$env:LOCALAPPDATA\fangscan\stopped.txt")
        Check 'what was stopped is noted, with the reason' ($log -match 'PowerShell web download')
        Check 'but never the code' ($log -notmatch 'FromBase64String|MemoryStream|discord.com')
        $hash = ($log -split "`r`n")[0].Split('|')[1]; [IO.File]::WriteAllText("$env:LOCALAPPDATA\fangscan\stop-allow.txt", $hash)
        $other = [IO.File]::ReadAllText("$root\harness\malware\xor.ps1.sample"); Check 'other bad code is still stopped' ([Windows]::AskText($other) -eq 32768)
        Check 'the user can let it run' ([Windows]::AskText($bad) -eq 1)
        Check 'with everything it unpacks' ([Windows]::AskText($other) -eq 1)
        Start-Sleep 11; Check 'but nothing that comes later' ([Windows]::AskText($other) -eq 32768)
    } else {
        $slowest = 0
        $answers = 1..14 | ForEach-Object { $t = Time { [Windows]::AskText($bad + $_) }; $slowest = [Math]::Max($slowest, $t.Ms); $t.Answer }
        Check "14 times, the code just runs (slowest $slowest ms)" (@($answers | Where-Object { $_ -ne 1 }).Count -eq 0 -and $slowest -lt 1200)
        $last = Time { [Windows]::AskText($bad) }; Check "it gives up in the end ($($last.Ms) ms)" ($last.Ms -lt 60)
    }
    exit $script:fails
}

$built = if ($env:CARGO_TARGET_DIR) { "$env:CARGO_TARGET_DIR\release" } else { "$root\target\release" }
if (-not (Test-Path "$root\harness\malware")) { 'SKIPPED: the samples are not in this copy.'; exit 0 }
$work = Join-Path ([IO.Path]::GetTempPath()) "fangscan-shield-test-$PID"
$fakes = @{
    hangs    = 'System.Threading.Thread.Sleep(60000);'
    crashes  = 'System.Environment.Exit(3);'
    nonsense = 'var o = System.Console.OpenStandardOutput(); while (true) { o.WriteByte(77); }'
    deaf     = 'System.Console.OpenStandardInput().Close(); System.Threading.Thread.Sleep(60000);'
}
$bad = 0
foreach ($name in @('real', 'missing') + $fakes.Keys) {
    $dir = "$work\$name"; New-Item -ItemType Directory $dir, "$work\data" -Force | Out-Null
    Copy-Item "$built\fangscan_shield.dll" "$dir\shield.dll"
    if ($name -eq 'real') { Copy-Item "$built\fangscan.exe" $dir }
    elseif ($fakes[$name]) { Add-Type -TypeDefinition "public class P { public static void Main() { $($fakes[$name]) } }" -OutputAssembly "$dir\fangscan.exe" -OutputType ConsoleApplication }
    $env:LOCALAPPDATA = "$work\data"
    powershell -MTA -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Scene $name -Folder $dir
    $bad += $LASTEXITCODE
    Start-Sleep -Milliseconds 500
    $left = @(Get-Process fangscan -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$work*" })
    "$(if ($left) { $bad++; 'FAIL' } else { 'ok  ' }) $name`: nothing is left running"
    $left | Stop-Process -Force
}
Start-Sleep 1
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
if ($bad) { "$bad FAILED"; exit 1 } else { 'all ok' }
