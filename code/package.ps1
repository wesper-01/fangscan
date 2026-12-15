# Builds dist\Fangscan (the app, the scanner and a small Java for the sandbox), the installer and ZIP made of it, and dist\site.
# -WithShield also packs the experimental PowerShell shield (see docs/THREAT-MODEL.md); without it the app offers no shield.
param([switch] $WithShield)
# Needs: Rust (cargo) and JDK 17 (javac, jar, jlink) on PATH. The bundled Java is built from that JDK, and the
# sandbox's second wall (the security manager) needs it: later JDKs refuse it and Java 24 removed it.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$version = (Select-String -Path "$root\Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$root\target" }
$dist = "$root\dist"
$app = "$dist\Fangscan"

function Invoke-Step([string] $what, [scriptblock] $step) {
    $ErrorActionPreference = 'Continue' # cargo and javac print progress on stderr; the exit code decides
    & $step 2>&1 | Out-Host
    if ($LASTEXITCODE) { throw "$what failed (exit $LASTEXITCODE)" }
}

# Everyone who gets the zip runs these: ship only the exact Rhino 1.9.3 from Maven Central.
$rhinoSha256 = '9c10e8b14d3bc777093d115dd2899b05e831d810efc8bd00aaa55f7812d0fb8f'
if ((Get-FileHash "$root\jsbox\rhino.jar" -Algorithm SHA256).Hash -ne $rhinoSha256) { throw "jsbox\rhino.jar is not the expected Rhino 1.9.3" }
# TypeScript 4.9.5, the last major version the sandbox engine can run. Checked against a second, independent copy.
$converterSha256 = '2e78d8d8d3b631646830e478dbee1ca109474840fe5ed7ca6c5b418f2e20b1a2'
if ((Get-FileHash "$root\jsbox\typescript.js" -Algorithm SHA256).Hash -ne $converterSha256) { throw "jsbox\typescript.js is not the expected TypeScript 4.9.5" }

if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory "$dist\stage", "$app\scanner", "$app\app" | Out-Null

Invoke-Step "cargo build" { cargo build --release --quiet --manifest-path "$root\Cargo.toml" }
Invoke-Step "javac" { javac --release 11 -cp "$root\jsbox\rhino.jar" -d "$dist\stage" "$root\jsbox\JsBox.java" }
Invoke-Step "jar" { jar --create --file "$app\app\jsbox.jar" -C "$dist\stage" . }
# Only what the sandbox uses; windows, sound and networking are left out.
Invoke-Step "jlink" {
    jlink --add-modules java.base,jdk.dynalink,jdk.unsupported --strip-debug --no-man-pages --no-header-files --compress=2 --output "$app\runtime"
}
Copy-Item "$root\jsbox\rhino.jar", "$root\jsbox\typescript.js", "$root\jsbox\typescript-LICENSE.txt", "$root\jsbox\typescript-ThirdPartyNoticeText.txt" "$app\app\"
Copy-Item "$target\release\fangscan.exe" "$app\scanner\"
if ($WithShield) { Copy-Item "$target\release\fangscan_shield.dll" "$app\scanner\shield.dll" } # used only once the user turns it on
Copy-Item "$target\release\fangscan-app.exe" "$app\Fangscan.exe"
Copy-Item "$root\..\docs\GUIDE.md" "$app\README.md" # the user guide; the repository's README is for GitHub
Copy-Item "$root\THIRD-PARTY-NOTICES.txt" $app
Remove-Item -Recurse -Force "$dist\stage"

# Windows shows this icon for Fangscan.exe. Each picture of the .ico becomes a resource, plus a list of them.
Add-Type -Namespace Fangscan -Name Resources -MemberDefinition @'
[DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr BeginUpdateResource(string file, bool delete);
[DllImport("kernel32", SetLastError = true)] public static extern bool UpdateResource(IntPtr update, IntPtr type, IntPtr name, ushort language, byte[] data, uint size);
[DllImport("kernel32", SetLastError = true)] public static extern bool EndUpdateResource(IntPtr update, bool discard);
// As in app\shield.rs.
public static ulong Sum(byte[] bytes) { ulong h = 0xcbf29ce484222325; foreach (byte b in bytes) h = (h ^ b) * 0x100000001b3; return h; }
'@
$ico = [IO.File]::ReadAllBytes("$root\app\icon.ico")
$count = [BitConverter]::ToUInt16($ico, 4)
$update = [Fangscan.Resources]::BeginUpdateResource("$app\Fangscan.exe", $false)
[byte[]] $list = $ico[0..5]
$ok = $update -ne [IntPtr]::Zero
for ($i = 0; $i -lt $count; $i++) {
    $at = 6 + 16 * $i
    $size = [BitConverter]::ToUInt32($ico, $at + 8)
    $start = [BitConverter]::ToUInt32($ico, $at + 12)
    [byte[]] $picture = $ico[$start..($start + $size - 1)]
    $ok = $ok -and [Fangscan.Resources]::UpdateResource($update, [IntPtr] 3, [IntPtr] ($i + 1), 0, $picture, $size)
    $list += $ico[$at..($at + 11)] + [BitConverter]::GetBytes([uint16] ($i + 1))
}
$ok = $ok -and [Fangscan.Resources]::UpdateResource($update, [IntPtr] 14, [IntPtr] 1, 0, $list, $list.Length)
# Tells Windows that this program knows today's buttons and sharp screens, and never needs administrator rights to start.
[byte[]] $manifest = [IO.File]::ReadAllBytes("$root\app\manifest.xml")
$ok = $ok -and [Fangscan.Resources]::UpdateResource($update, [IntPtr] 24, [IntPtr] 1, 0, $manifest, $manifest.Length)
if (-not ([Fangscan.Resources]::EndUpdateResource($update, $false) -and $ok)) { throw "could not set the icon of Fangscan.exe" }

# The installer: the app itself with everything packed behind it, see app\setup.rs.
$setup = "$dist\Fangscan-Setup-$version.exe"
Invoke-Step "tar" { & "$env:SystemRoot\System32\tar.exe" -czf "$dist\packed" -C $app . }
$packed = [IO.File]::ReadAllBytes("$dist\packed")
[byte[]] $end = [BitConverter]::GetBytes([Fangscan.Resources]::Sum($packed)) + [BitConverter]::GetBytes([uint64] $packed.Length) + [Text.Encoding]::ASCII.GetBytes('FANGSCAN-PACKED1')
Copy-Item "$app\Fangscan.exe" $setup
$file = [IO.File]::Open($setup, 'Append')
$file.Write($packed, 0, $packed.Length)
$file.Write($end, 0, $end.Length)
$file.Close()
Remove-Item "$dist\packed"
"Built $setup ($([math]::Round((Get-Item $setup).Length / 1MB, 1)) MB)"

Compress-Archive -Path $app -DestinationPath "$dist\Fangscan-$version.zip"
"Built $dist\Fangscan-$version.zip ($([math]::Round((Get-Item "$dist\Fangscan-$version.zip").Length / 1MB, 1)) MB)"

# The website, ready to upload: the page with this version's numbers, next to the installer.
New-Item -ItemType Directory "$dist\site" | Out-Null
Copy-Item "$root\site\*", "$root\THIRD-PARTY-NOTICES.txt", $setup "$dist\site\"
foreach ($file in Get-Item "$dist\site\*.html") {
    $page = [IO.File]::ReadAllText($file.FullName).Replace('{{VERSION}}', $version)
    $page = $page.Replace('{{SIZE}}', [string] [math]::Round((Get-Item $setup).Length / 1MB)).Replace('{{SHA256}}', (Get-FileHash $setup -Algorithm SHA256).Hash)
    [IO.File]::WriteAllText($file.FullName, $page)
}
"Built $dist\site"
