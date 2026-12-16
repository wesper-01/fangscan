[Back to the front page](../README.md)

# The code

![A download goes to app, the taskbar app and its window. It asks src, the scanner, written in Rust without crates. That uses jsbox, the JavaScript sandbox in Java. Beside them are shield, an experimental PowerShell check that is off, site, the website, and package.ps1, which builds the installer and the ZIP. Below are tests, harness with harmless samples, fuzz with broken input, and testkit for a sealed test PC.](../docs/images/code-map.svg)

Open a folder: [`app/`](app) [`src/`](src) [`jsbox/`](jsbox) [`shield/`](shield) [`site/`](site) [`tests/`](tests) [`harness/`](harness) [`fuzz/`](fuzz) [`testkit/`](testkit)

## Build it

![You need 64-bit Windows, Rust with cargo on PATH, and JDK 17 with javac on PATH. package.ps1 builds and packs it all into an installer and a ZIP that runs without installing.](../docs/images/build.svg)

```powershell
cd code
rustup override set stable-x86_64-pc-windows-gnu    # the Rust that fangscan is built and tested with
.\package.ps1    # makes the installer and the ZIP in dist
cargo test       # runs the tests
```

The sandbox needs Java 17 to 23, because Java 24 removed the security manager it relies on. Without it, scripts are reported as not fully checked.

## Read more

<a href="../docs/ARCHITECTURE.md"><img src="../docs/images/go/architecture.svg" width="400" alt="Understand the code: Architecture"></a>
<a href="../docs/TESTING.md"><img src="../docs/images/go/testing.svg" width="400" alt="Run or add tests: Testing"></a>
<a href="../.github/CONTRIBUTING.md"><img src="../docs/images/go/contributing.svg" width="400" alt="Help out: Contributing"></a>
<a href="../.github/SECURITY.md"><img src="../docs/images/go/security.svg" width="400" alt="Report a security hole: Security policy"></a>
<a href="../docs/DESIGN.md"><img src="../docs/images/go/design.svg" width="400" alt="Why it looks like this: Design"></a>
