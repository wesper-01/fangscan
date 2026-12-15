<h1><img src="docs/images/logo.svg" width="40" alt="" align="top"> fangscan</h1>

**Is this download safe?** fangscan watches your Downloads and Desktop on Windows, checks every new file, and tells you in plain words what it found and what to do.

[What it does](#what-it-does) | [Try it](#try-it) | [Command line](#command-line) | [What it misses](#what-it-misses) | [Build it](#build-it) | [Find your way around](#find-your-way-around)

![The fangscan window. A solid red block says 1 file needs you, next to a meter that points at Danger. Below it, install.js is marked as dangerous.](docs/images/overview.png)

<sub>The real app. The file is a harmless sample that copies the tricks of malware, like every sample in this project.</sub>

> **This is a test version.** One person builds it, nobody has audited it, and it has never been measured on real malware. It's a second opinion next to Microsoft Defender, so keep Defender on.

## What it does

### It catches scripts that play dead

Some malware behaves while it's being watched. So fangscan runs suspicious JavaScript in a locked sandbox, on two made-up PCs.

![The same script runs on a PC that looks watched, where it does nothing, and on one that looks like yours, where it starts PowerShell. That difference gives it away. Up to eleven more runs each add one sign of a lab, and show what the script looks for.](docs/images/plays-dead.svg)

### It opens the box inside the box

![A locked ZIP named mega-pack pass 9021.zip is opened with the password in its name. The disc image inside is opened too. In there is preview.jpg.exe, a program that pretends to be a picture. Archives are opened three deep: ZIP, RAR, 7z, CAB, ISO and virtual disks.](docs/images/boxes.svg)

### It treats every kind of file its own way

![JavaScript is decoded, and runs in a sealed sandbox if it still looks suspicious. PowerShell, VBScript and batch files are decoded layer by layer and never run. Office files and PDFs are read for macros, hidden files and links, and never opened. Programs are checked for a broken signature, password theft and hidden content, and never started.](docs/images/kinds.svg)

The details are in [How fangscan checks files](docs/DETECTION.md), and more pictures in [Inside fangscan](docs/INSIDE.md).

### It tells you what to do

![The page of a dangerous file. On the left, steps for what to do. On the right, the reasons, and two panels that compare how the script acts when it feels watched with how it acts on a real PC.](docs/images/file.png)

### It says so when it doesn't know

![A damaged file, one that couldn't be read and one that ran out of time are called not fully checked, with the reason. They are never called all clear.](docs/images/unknown.svg)

### It keeps your files on your PC

![Your files, reports, settings and quarantine stay on your PC. There are no uploads, no account and no update check. Only a file's fingerprint leaves it, and only if you click to look it up on VirusTotal.](docs/images/stays.svg)

## Try it

There's no public download yet, so [build the installer](#build-it) first. Run it and click **Install and open**. It needs no administrator rights. Windows will warn you that it doesn't know the maker, because the app isn't code-signed.

![The setup window, before and during the installation. The two fangs of the logo fill with green from the tips up as the work gets done.](docs/images/setup.png)

Then download something, or feed it a file yourself:

![The drop area of the app, shaped like a mouth with fangs. It says Drop files here to check them. Nothing is opened or sent anywhere.](docs/images/drop.png)

The [guide](docs/GUIDE.md) covers quarantine, settings, your own lists and rules, and how to uninstall.

## Command line

The scanner also works without the app:

```
fangscan.exe [--html report.html] <file-or-folder>...
```

Every clue it finds adds points. These are the real clues for the file in the pictures above:

![Five clues in better-minimap-mod.zip > install.js: runs commands, 3 points. Looks through files, 2. Starts PowerShell, 2. Checks for a test lab, 1. Only acts on a real PC, 5. Together 13 points. From 3 points a file is not sure, from 5 it is dangerous, and the scanner prints LIKELY MALWARE.](docs/images/score.svg)

For scripts of your own, the exit code is the answer:

![Exit code 0: everything was checked, nothing was flagged. 1: something was flagged. 2: fangscan itself failed. 3: nothing was flagged, but not everything could be checked.](docs/images/exit-codes.svg)

## What it misses

![Rules have holes: there is no list of known viruses in fangscan, so it can miss one, or warn for nothing. Only JavaScript is run: a program or PowerShell script that hides its insides well can get past it. No key, no look inside: real encryption can't be broken when the key is not in the file. It can't block: it can't stop a program that you start, so keep your antivirus on.](docs/images/misses.svg)

It can quarantine dangerous files by itself if you turn that on. All size limits and gaps are in [Limitations](docs/LIMITATIONS.md), and what the sandbox does and doesn't protect against is in the [threat model](docs/THREAT-MODEL.md).

## Build it

![You need 64-bit Windows, Rust with cargo on PATH, and JDK 17 with javac on PATH. package.ps1 builds and packs it all into an installer and a ZIP that runs without installing.](docs/images/build.svg)

```powershell
.\package.ps1    # makes the installer and the ZIP in dist
cargo test       # runs the tests
```

The sandbox needs Java 17 to 23, because Java 24 removed the security manager it relies on. Without it, scripts are reported as not fully checked.

## Find your way around

<a href="docs/GUIDE.md"><img src="docs/images/go/guide.svg" width="400" alt="Use the app: Guide"></a>
<a href="docs/INSIDE.md"><img src="docs/images/go/inside.svg" width="400" alt="See how it works: Inside fangscan"></a>
<a href="docs/DETECTION.md"><img src="docs/images/go/detection.svg" width="400" alt="How a file is checked: How fangscan checks files"></a>
<a href="docs/LIMITATIONS.md"><img src="docs/images/go/limitations.svg" width="400" alt="What it can't do: Limitations"></a>
<a href="docs/THREAT-MODEL.md"><img src="docs/images/go/threat-model.svg" width="400" alt="How safe it is to run: Threat model"></a>
<a href="docs/ARCHITECTURE.md"><img src="docs/images/go/architecture.svg" width="400" alt="Understand the code: Architecture"></a>
<a href="docs/TESTING.md"><img src="docs/images/go/testing.svg" width="400" alt="Run or add tests: Testing"></a>
<a href="SECURITY.md"><img src="docs/images/go/security.svg" width="400" alt="Report a security hole: Security policy"></a>
<a href="CONTRIBUTING.md"><img src="docs/images/go/contributing.svg" width="400" alt="Help out: Contributing"></a>
<a href="DESIGN.md"><img src="docs/images/go/design.svg" width="400" alt="Why it looks like this: Design"></a>

### The code

![A download goes to app, the taskbar app and its window. It asks src, the scanner, written in Rust without crates. That uses jsbox, the JavaScript sandbox in Java. Beside them are shield, an experimental PowerShell check that is off, site, the website, and docs. Below are tests, harness with harmless samples, fuzz with broken input, and testkit for a sealed test PC.](docs/images/code-map.svg)

Open a folder: [`app/`](app) [`src/`](src) [`jsbox/`](jsbox) [`shield/`](shield) [`site/`](site) [`docs/`](docs) [`tests/`](tests) [`harness/`](harness) [`fuzz/`](fuzz) [`testkit/`](testkit)

## Licence

There is none yet, so fangscan is not open source and the code may not be reused. [Licensing](docs/LICENSING.md) lists what is still open. The parts by others are named in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
