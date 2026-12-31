<picture><img src="docs/images/cover.svg" width="100%" alt="fangscan. Is this download safe? The words stand in an open mouth with fangs."></picture>

<p align="center">
<a href="https://github.com/wesper-01/fangscan/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/wesper-01/fangscan/ci.yml?branch=main&style=flat-square&labelColor=121715&label=tests" alt="Result of the latest tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-14e07e?style=flat-square&labelColor=121715" alt="licence: MIT"></a>
<a href="docs/GUIDE.md"><img src="https://img.shields.io/badge/Windows-64--bit-14e07e?style=flat-square&labelColor=121715" alt="Windows: 64-bit"></a>
<a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/scanner-Rust%2C%20no%20crates-14e07e?style=flat-square&labelColor=121715" alt="scanner: Rust, no crates"></a>
</p>

<p align="center">
<a href="https://wesper-01.github.io/get-fangscan/">Website</a> &nbsp;|&nbsp; <a href="docs/GUIDE.md">Guide</a> &nbsp;|&nbsp; <a href="docs/INSIDE.md">How it works</a> &nbsp;|&nbsp; <a href="code/README.md">Build it</a> &nbsp;|&nbsp; <a href="https://github.com/wesper-01/fangscan/issues/new/choose">Report a problem</a>
</p>

fangscan watches your Downloads and Desktop on Windows, checks every new file, and tells you in plain words what it found and what to do.

![The fangscan window. A solid red block says 1 file needs you, next to a meter that points at Danger. Below it, install.js is marked as dangerous.](docs/images/overview.png)

<sub>The real app. The file is a harmless sample that copies the tricks of malware, like every sample in this project.</sub>

> **This is a test version.** One person builds it, nobody has audited it, and it has never been measured on real malware. It can miss malware and it can't block anything, so keep Microsoft Defender on.

## What it does

Click one to look inside.

<details>
<summary><picture><img src="docs/images/door/plays-dead.svg" width="95%" align="middle" alt="It catches scripts that play dead. Harmless while you watch. Not on a real PC."></picture></summary>

Some malware behaves while it's being watched. So fangscan runs suspicious JavaScript in a locked sandbox, on two made-up PCs.

![The same script runs on a PC that looks watched, where it does nothing, and on one that looks like yours, where it starts PowerShell. That difference gives it away. Up to eleven more runs each add one sign of a lab, and show what the script looks for.](docs/images/plays-dead.svg)

</details>

<details>
<summary><picture><img src="docs/images/door/boxes.svg" width="95%" align="middle" alt="It opens the box inside the box. Even a locked one, if the password is in its name."></picture></summary>

![A locked ZIP named mega-pack pass 9021.zip is opened with the password in its name. The disc image inside is opened too. In there is preview.jpg.exe, a program that pretends to be a picture. Archives are opened three deep: ZIP, RAR, 7z, CAB, ISO and virtual disks.](docs/images/boxes.svg)

</details>

<details>
<summary><picture><img src="docs/images/door/kinds.svg" width="95%" align="middle" alt="It treats every kind of file its own way. Only JavaScript is run, and only in a sealed sandbox."></picture></summary>

![JavaScript is decoded, and runs in a sealed sandbox if it still looks suspicious. PowerShell, VBScript and batch files are decoded layer by layer and never run. Office files and PDFs are read for macros, hidden files and links, and never opened. Programs are checked for a broken signature, password theft and hidden content, and never started.](docs/images/kinds.svg)

</details>

<details>
<summary><picture><img src="docs/images/door/file.svg" width="95%" align="middle" alt="It tells you what to do. In plain words, with the reasons next to it."></picture></summary>

![The page of a dangerous file. On the left, steps for what to do. On the right, the reasons, and two panels that compare how the script acts when it feels watched with how it acts on a real PC.](docs/images/file.png)

</details>

<details>
<summary><picture><img src="docs/images/door/unknown.svg" width="95%" align="middle" alt="It says so when it doesn't know. A file it could not check is never called clean."></picture></summary>

![A damaged file, one that couldn't be read and one that ran out of time are called not fully checked, with the reason. They are never called all clear.](docs/images/unknown.svg)

</details>

<details>
<summary><picture><img src="docs/images/door/stays.svg" width="95%" align="middle" alt="It keeps your files on your PC. No uploads, no account, no update check."></picture></summary>

![Your files, reports, settings and quarantine stay on your PC. There are no uploads, no account and no update check. Only a file's fingerprint leaves it, and only if you click to look it up on VirusTotal.](docs/images/stays.svg)

</details>

## More, when you want it

<details>
<summary><b>What it misses</b></summary>

![Rules have holes: there is no list of known viruses in fangscan, so it can miss one, or warn for nothing. Only JavaScript is run: a program or PowerShell script that hides its insides well can get past it. No key, no look inside: real encryption can't be broken when the key is not in the file. It can't block: it can't stop a program that you start, so keep your antivirus on.](docs/images/misses.svg)

You can turn on automatic quarantine for dangerous files checked directly by the scanner. A separate process with fewer rights inspects archives, disk images, PDFs and Office files. Its findings appear in the report for you to review before quarantine. FangScan marks these files **not fully checked** because it cannot independently verify how much the process inspected.

See [Limitations](docs/LIMITATIONS.md) for size limits and gaps, and the [threat model](docs/THREAT-MODEL.md) for what the sandbox and parser worker protect against.

</details>

<details>
<summary><b>Install it and try it</b></summary>

There's no installer to download right now: 0.4.0 still has to be tested on a clean PC. Until then, [build it yourself](code/README.md). Run it and click **Install and open**. It needs no administrator rights. Windows will warn you that it doesn't know the maker, because the app isn't code-signed.

![The setup window, before and during the installation. The two fangs of the logo fill with green from the tips up as the work gets done.](docs/images/setup.png)

Then download something, or feed it a file yourself:

![The drop area of the app, shaped like a mouth with fangs. It says Drop files here to check them. Nothing is opened or sent anywhere.](docs/images/drop.png)

The [guide](docs/GUIDE.md) covers quarantine, settings, your own lists and rules, and how to uninstall.

</details>

<details>
<summary><b>Use it from the command line</b></summary>

The scanner also works without the app:

```
fangscan.exe [--html report.html] <file-or-folder>...
```

Every clue it finds adds points. These are the real clues for the file in the picture at the top:

![Five clues in better-minimap-mod.zip > install.js: runs commands, 3 points. Looks through files, 2. Starts PowerShell, 2. Checks for a test lab, 1. Only acts on a real PC, 5. Together 13 points. From 3 points a file is not sure, from 5 it is dangerous, and the scanner prints LIKELY MALWARE.](docs/images/score.svg)

For scripts of your own, the exit code is the answer:

![Exit code 0: everything was checked, nothing was flagged. 1: something was flagged. 2: fangscan itself failed. 3: nothing was flagged, but not everything could be checked.](docs/images/exit-codes.svg)

</details>

<details>
<summary><b>Licence</b></summary>

fangscan is open source under the [MIT licence](LICENSE): use it, change it, share it. The parts by others keep their own licences, named in [THIRD-PARTY-NOTICES.txt](code/THIRD-PARTY-NOTICES.txt). [Licensing](docs/LICENSING.md) has the details.

</details>

<a href="docs/GUIDE.md"><img src="docs/images/go/guide.svg" width="400" alt="Use the app: Guide"></a>
<a href="docs/INSIDE.md"><img src="docs/images/go/inside.svg" width="400" alt="See how it works: Inside fangscan"></a>
<a href="docs/DETECTION.md"><img src="docs/images/go/detection.svg" width="400" alt="How a file is checked: How fangscan checks files"></a>
<a href="docs/LIMITATIONS.md"><img src="docs/images/go/limitations.svg" width="400" alt="What it can't do: Limitations"></a>
<a href="docs/THREAT-MODEL.md"><img src="docs/images/go/threat-model.svg" width="400" alt="How safe it is to run: Threat model"></a>
<a href="code/README.md"><img src="docs/images/go/code.svg" width="400" alt="Build it or read it: The code"></a>
