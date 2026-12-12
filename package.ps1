# Builds dist\Fangscan (tray app + Rust scanner + its own trimmed Java) and dist\Fangscan-<version>.zip.
# Needs: Rust (cargo) and JDK 17 (javac, jar, jpackage) on PATH. The bundled Java is built from that JDK,
# and the sandbox's second wall (the security manager) needs it: later JDKs refuse it and Java 24 removed it.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$version = (Select-String -Path "$root\Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$root\target" }
$dist = "$root\dist"
$stage = "$dist\stage"

function Invoke-Step([string] $what, [scriptblock] $step) {
    $ErrorActionPreference = 'Continue' # cargo and javac print progress on stderr; the exit code decides
    & $step 2>&1 | Out-Host
    if ($LASTEXITCODE) { throw "$what failed (exit $LASTEXITCODE)" }
}

# Everyone who gets the zip runs this jar: ship only the exact Rhino 1.9.3 from Maven Central.
$rhinoSha256 = '9c10e8b14d3bc777093d115dd2899b05e831d810efc8bd00aaa55f7812d0fb8f'
if ((Get-FileHash "$root\jsbox\rhino.jar" -Algorithm SHA256).Hash -ne $rhinoSha256) { throw "jsbox\rhino.jar is not the expected Rhino 1.9.3" }

# TypeScript 4.9.5, the last major version the sandbox engine can run. Checked against a second, independent copy.
$converterSha256 = '2e78d8d8d3b631646830e478dbee1ca109474840fe5ed7ca6c5b418f2e20b1a2'
if ((Get-FileHash "$root\jsbox\typescript.js" -Algorithm SHA256).Hash -ne $converterSha256) { throw "jsbox\typescript.js is not the expected TypeScript 4.9.5" }

if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory "$stage\jsbox", "$stage\tray", "$stage\input" | Out-Null

Invoke-Step "cargo build" { cargo build --release --quiet --manifest-path "$root\Cargo.toml" }
Invoke-Step "javac JsBox" { javac --release 11 -cp "$root\jsbox\rhino.jar" -d "$stage\jsbox" "$root\jsbox\JsBox.java" }
Invoke-Step "javac tray" { javac --release 17 -d "$stage\tray" "$root\tray\FangscanTray.java" }
Invoke-Step "jar jsbox" { jar --create --file "$stage\input\jsbox.jar" -C "$stage\jsbox" . }
Invoke-Step "jar tray" { jar --create --file "$stage\input\tray.jar" --main-class FangscanTray -C "$stage\tray" . }
Copy-Item "$root\jsbox\rhino.jar", "$root\jsbox\typescript.js" "$stage\input\"
Invoke-Step "icon" { java -cp "$stage\input\tray.jar" FangscanTray --write-ico "$stage\fangscan.ico" }

# The private Java keeps bin\java.exe (jpackage strips it by default) because the scanner runs the sandbox with it.
Invoke-Step "jpackage" {
    jpackage --type app-image --name Fangscan --app-version $version --vendor fangscan `
        --input "$stage\input" --main-jar tray.jar --main-class FangscanTray --icon "$stage\fangscan.ico" `
        --add-modules java.base,java.desktop,jdk.dynalink,jdk.unsupported `
        --jlink-options "--strip-debug --no-man-pages --no-header-files" `
        --java-options "-Xmx96m" --dest $dist
}

New-Item -ItemType Directory "$dist\Fangscan\scanner" | Out-Null
Copy-Item "$target\release\fangscan.exe" "$dist\Fangscan\scanner\"
Copy-Item "$root\README.md", "$root\THIRD-PARTY-NOTICES.txt" "$dist\Fangscan\"
Remove-Item -Recurse -Force $stage
Compress-Archive -Path "$dist\Fangscan" -DestinationPath "$dist\Fangscan-$version.zip"
"Built $dist\Fangscan-$version.zip ($([math]::Round((Get-Item "$dist\Fangscan-$version.zip").Length / 1MB, 1)) MB)"
