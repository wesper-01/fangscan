# fangscan

fangscan watches your Downloads and Desktop folders and checks every new file for signs of malware, especially the scripts antivirus tends to miss. Suspicious JavaScript is run inside a locked-down sandbox to see what it really does, including malware that plays dead when it notices it's being analysed.

It's a second opinion, not an antivirus: keep Microsoft Defender on.

> **Status:** test version, built by one person, not audited and not code-signed. The repository has no licence yet, so it is not open source: see [docs/LICENSING.md](docs/LICENSING.md). How it works, what it can't do and how it is tested: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [docs/TESTING.md](docs/TESTING.md).

fangscan is built to be your **second check**. Upload a file to VirusTotal (free) first; its engines look mostly for malware they already know. fangscan looks differently: it runs risky scripts in a sandbox and decodes hidden content. When it flags a file you can look it up on VirusTotal in one click, straight from the app. It opens content hidden with a findable key (XOR, base64, gzip, AES when the key is in the file); it cannot break real encryption whose key it does not have.

## Install

1. Run `Fangscan-Setup-<version>.exe`. It installs for your Windows account only and needs no administrator rights.
2. Windows may say "Windows protected your PC", because the app isn't code-signed. Click **More info**, then **Run anyway**.
3. The fangscan window opens, and an icon with two fangs appears in the taskbar tray. It may be hidden under the **^** arrow.

It starts with Windows from then on; **Settings** has a switch for that. To update, run the newer installer: your settings, reports and quarantine stay.

Without installing: unzip `Fangscan-<version>.zip` somewhere permanent and run `Fangscan.exe`.

The window uses the browser you already have: Edge, Chrome, Brave or Vivaldi as a window of its own, or else a tab in your usual browser.

## Using it

- New files in Downloads and Desktop, including in subfolders, are checked a few seconds after they finish downloading. If a file looks fine, nothing happens. If not, you get a message: click it to see why, and what to do.
- To check something yourself, drop files on the window, or choose files or a folder. Dropped files are copied first, so only the copy is checked.
- The meter shows the most serious file still waiting for your decision. For each one you can **Quarantine** it, which you can undo, or say **I trust this file**.
- Closing the window keeps fangscan watching. The icon turns red while a file needs you, and gray while watching is paused. Right-click it to scan, pause or quit.
- fangscan warns you; it can't stop a program you start. Turn on **Lock away dangerous files for me** to have new ones quarantined as soon as they are found.
- A file fangscan could not fully check, such as a damaged archive, a file it couldn't read or a script whose sandbox run timed out, is never called clean. The command line and the HTML report list these under "not fully checked".

## Settings and your own lists

The app keeps everything in `%LOCALAPPDATA%\fangscan`. **Settings** changes `settings.txt` there, which you can also edit. The same folder can hold lists that fangscan reads at every scan, so you can keep it up to date without a new version:

| File | One entry per line |
|---|---|
| `allow.txt` | SHA-256 of a file, or a folder, that is never reported |
| `known-bad.txt` | SHA-256 of known malware |
| `bad-addresses.txt` | Web addresses or host names used by malware |
| `rules.txt` | Your own rule: `weight \| words & more words \| what it means`. 3 makes a file suspicious, 5 likely malware |

fangscan never goes online, so it doesn't update these by itself. Files in quarantine are stored scrambled and can't run. Files that belong to Windows or an installed program are never moved.

| Label | What to do |
|---|---|
| Dangerous | Don't open it. Follow the steps the app shows for that file, whether or not you already opened it. |
| Not sure | Check where it came from and whether you expected it before opening it. |

## How it catches malware that hides

Plenty of malware checks whether it's being analysed and does nothing if so. fangscan turns that against it:

1. A suspicious script runs twice in the sandbox, on a machine that looks like an analysis VM and on one that looks like a real PC. Long sleeps are skipped, and the clock is moved to match.
2. If it only misbehaves on the "real PC", it's evasive.
3. Eleven more runs then each add one sandbox sign to the real PC (in scans of more than 2,000 files this step is skipped; scan the file alone to see it): VM hardware, one CPU core, little memory, a small disk, a small screen, a sandbox-style name, a computer that just started, VM or analysis programs, a robot-driven browser, nobody moving the mouse, a sleep that ends early. When one of them makes the script stop, the report names it under "Plays dead when it sees".

Modern JavaScript (classes, `async`, `import`) is first rewritten in an older form the sandbox engine can run, inside the same locked sandbox. Rewriting takes a few seconds per script, so scripts over 512 KB are left out and can hide in their size, and scans of more than 2,000 files only do it for scripts with a clear warning sign.

The sandbox holds no real data, so private data is just its own name. When a script sends `document.cookie` or all of `process.env` to a website, that name shows up in the request, and the report says what was sent where.

The report also shows the attack step by step, the MITRE ATT&CK techniques it uses, and the web addresses in the script, made unclickable. Every run gets its own Java process, so a script that hangs or crashes one run can't hide from the others. The script is interpreted by Rhino with no access to Java; behind that, Java's security manager refuses files, network and programs, and a Windows job object stops the process from starting any other program and caps its memory. The process still runs as your Windows account: it is not an AppContainer or a low-integrity process, so a flaw in both Java walls would have your rights. Windows APIs the script calls (`WScript.Shell`, `fetch`, `fs`) are simulated, not real: they record what the script asked for. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

PowerShell, VBScript and batch files aren't run. fangscan works out what they're hiding instead: joined or reversed strings, character codes, base64, gzip and simple keys, layer by layer. What it finds is marked `[decoded]` in the report.

Office documents and PDF files are read, not opened. In Office files fangscan looks for macros (also the kind from before 1993, and ones whose text was removed), files hidden in the document, fields that start programs, and templates or objects fetched from the internet. Macros go through the same rules and decoding as scripts. In PDF files it looks for actions that start programs, hidden files, scripts that use known holes in PDF readers, and addresses, also where these are packed inside other objects. Macros are normal in many companies, so they only count for what they do.

Programs aren't run either. fangscan knows one by its contents, so an `.exe` renamed to `.dat` or `.pdf` is checked too:

- Windows checks the signature, without going online, so a certificate revoked since Windows last fetched the list still passes. A valid signature is one sign among others, never a pass: a program signed by someone Windows trusts is still searched, its weak signs don't count, and strong ones still do. One that was changed after signing, or whose certificate is revoked, is flagged. Unsigned programs are checked in memory; signed ones need a short copy on disk for Windows to check them.
- Other programs are searched for signs of packing and for telltale combinations, such as reading Chrome's saved passwords and sending data to a Discord webhook.
- What a program keeps encrypted is opened where possible: words hidden with a one-byte key, whole programs hidden with a repeating key of up to 32 bytes, and base64, gzip or AES data whose key is in the program as well. Whatever comes out is checked the same way.
- If you have a list of malware hashes, save it as `%LOCALAPPDATA%\fangscan\known-bad.txt`. Any text file with SHA-256 hashes in it works, including exports from MalwareBazaar. Files on the list are always flagged. fangscan ships without a list, and never looks anything up online.

ZIP, RAR, 7z, CAB, disc image (`.iso`, `.img`) and virtual disk files (`.vhd`, `.vhdx` with NTFS, FAT or exFAT) are opened too, including ones inside each other, three deep by default, and deeper ones are flagged as suspicious. Every check above applies to the files in them, and the report shows where the problem is: `photos.zip > album\sunset.jpg`.

For a password-protected archive, fangscan tries passwords that malware often uses, and words from its name and from text files in it. If none fits and there is a program or script inside, or even the names of the files are locked, the archive is flagged as suspicious. Locked Office and PDF files work the same way. A locked PDF is only mentioned if you pick that very file, since banks and doctors send them every day. If you know the password, enter it on the file's page in the app; it is used for that one check and not saved. On the command line, put it in the `FANGSCAN_PASSWORD` environment variable.

Archives split into several files are read as one, whichever part you pick, as long as the parts are in the same folder.

All of this is done by fangscan itself, in memory. Only for RAR files in the older RAR 4 format does Windows' own `tar.exe` do the unpacking, from a cleaned copy in your temporary folder.

Most files in an archive are checked in memory. Signed programs and some scripts are unpacked for a moment to your temporary folder, under a number instead of their name, and deleted right after. If Microsoft Defender objects to one, it may show its own alert, and the report says that your antivirus, not fangscan, blocked it.

### The PowerShell shield

Scripts in a browser, a document or a shortcut often start PowerShell with code that never touches the disk, so no scan can find it. **Stop dangerous PowerShell code** in Settings deals with that. It is off at first.

When it's on, Windows shows every piece of PowerShell code to fangscan right before it runs, also code that other code has just unpacked, and programs that PowerShell loads from memory. Clearly dangerous code is stopped: downloads that were disguised, attempts to switch off antivirus checks, deleting backups, stealing passwords. Anything doubtful runs, since a good script that stops is worse than a warning. Downloading something and running it in the open, as many installers ask you to, is allowed.

- Windows asks for permission once to turn it on and once to turn it off, as its two files go to `C:\Program Files\fangscan shield`, where only administrators can change them.
- fangscan writes down when and why something was stopped, never the code. Under Settings you can let it run from then on.
- If anything goes wrong, PowerShell simply carries on. Code is never held up longer than 0.7 seconds at a time.
- It works next to Microsoft Defender, and also while the fangscan app is closed.
- It covers the 64-bit Windows PowerShell, not batch files, VBScript, Node.js or other programs. Attackers know ways to switch off this part of Windows, so it's one more layer, not a wall. PowerShell 7 should work but wasn't tested, and a PC with Smart App Control on will probably refuse it, as fangscan isn't signed.

In JavaScript, where harmless libraries are full of odd-looking words, a suspicious word counts as a mention until the sandbox sees the script actually do it. A small script that names such tools and can't be run is marked as suspicious, since nobody saw what it does.

A script with a signature Windows trusts, such as the ones that come with Windows and Office, has its weak signs excused; strong ones, a disguised name and your lists still count. Changing one letter breaks the signature. Inside a ZIP, signatures on scripts aren't checked.

## Uninstall

Go to Windows **Settings > Apps** and remove fangscan there. It turns off the PowerShell shield first if it's on, and asks whether your settings, reports and quarantine should go too. They stay unless you say so, in `%LOCALAPPDATA%\fangscan`.

An unzipped copy isn't listed there. In **Settings**, turn off **Stop dangerous PowerShell code** and **Start with Windows**, quit it from its icon, then delete its folder and `%LOCALAPPDATA%\fangscan`.

## Limits

- It uses rules, not a virus signature database: it can flag safe installer scripts and unsigned tools and it can miss malware.
- It opens `.zip`, `.rar`, `.7z` files, disc images, virtual disks and CABs, but not ZIP files packed with PPMd or other very rare methods, files that NTFS itself compressed or encrypted, or virtual disks that only hold the changes to another one. Files over 64 MB inside a ZIP or RAR, anything past the first 512 MB, and 7z files that unpack to more than 256 MB in one go only get name checks. If a part of a split archive is missing, files that reach into it aren't checked. Macros and PDF scripts are read but not run. Locks of Office 97 to 2003 (`.doc`, `.xls`, `.ppt`) can't be opened, but they don't cover macros, except in `.ppt`. Locked RAR 4 files were only tested with contents that aren't compressed, as today's WinRAR can't make them.
- Scripts are read up to 16 MB and programs searched up to 32 MB; anything longer is reported as only partly checked.
- Only JavaScript runs in the sandbox. PowerShell, VBScript and batch files are decoded but not run, so a script that builds its words while running can still hide them. Programs are searched, not run. Ones that are packed, or encrypted with a key that isn't in the file, hide most of what they do, and malware signed with a stolen certificate passes.

## Command line

```
Fangscan\scanner\fangscan.exe [--html report.html] <file-or-folder>...
Fangscan\scanner\fangscan.exe --quarantine <file>... | --allow <file>... | --restore <id>... | --list-quarantine
```

Exit code 0 means everything was checked and nothing was flagged, 1 means something was flagged, 3 means nothing was flagged but some files were missing, could not be fully checked, or are kinds fangscan has no checks for (such as photos), 2 means an error.

## Building

Needs Rust and JDK 17 on `PATH`. The bundled Java is made from that JDK, and the sandbox's second wall, Java's security manager, needs Java 17 to 23: Java 24 removed it, and the sandbox then refuses to run scripts and reports them as not fully checked.

```powershell
.\package.ps1          # builds the installer, the ZIP and the website in dist
cargo test             # scanner, sandbox, app, synthetic and harness tests (see docs/TESTING.md)
.\tests\app\run.ps1    # the running app, end to end (needs Node)
.\tests\setup\run.ps1  # installs, updates and removes it (run package.ps1 first)
```

| Folder | What it is |
|---|---|
| `src/` | Rust scanner, its HTML report, and the wording both share (`words.js`) |
| `jsbox/` | JVM sandbox (`JsBox.java`) and the Rhino JavaScript engine |
| `app/` | The app: taskbar icon, folder watcher, local server and window (Rust and `app.html`) |
| `site/` | The website. `package.ps1` fills in version and checksum and puts it in `dist\site`, ready to upload |
| `shield/` | The add-on that Windows loads into PowerShell; `tests/shield/run.ps1` tries to break it |
| `harness/`, `tests/harness.rs` | Detection harness: labelled samples and the scorecard runner |
| `testkit/` | Measures fangscan on real malware in a sealed Windows Sandbox: see `testkit/README.md` |

## Detection harness

```powershell
cargo test --test harness   # scorecard only; plain `cargo test` runs it too (not --release, which has no sandbox)
```

It copies every sample to a temporary folder, scans them with the real `fangscan` binary, and prints a line per sample plus "Caught N of M malicious samples, F false alarms, W wrong verdicts". It fails if any verdict is wrong, so run it after every rule change.

The folder a sample sits in is the verdict it must get:

| Folder | Must get |
|---|---|
| `harness/clean/` | not flagged |
| `harness/suspicious/` | flagged, at least Suspicious |
| `harness/malware/` | Likely malware |
| `harness/evasive/` | Likely malware and evasive, naming what it hides from |
| `harness/attacks/` | The same, although the sample also attacks the sandbox itself |

The attack samples try to break out of the sandbox, flood its log, forge log lines, hang it, exhaust its memory, break its hooks, unmask it as a fake Windows, hide code in comments, and avoid being sandboxed at all. They all carry the same harmless payload behind a VM check, so seeing through one proves that attack failed. The harness also fails if a sample manages to write a file outside the sandbox.

Only `harness/clean/` is in the repository. `tests/synthetic.rs` builds its own harmless samples at test time, so it runs from a fresh clone. The fake malware is harmless, but GitHub and antivirus tools may object to it, so it is kept on the developer's PC. Without it the harness says it was skipped.

To add a sample:

- Name it `<real name>.sample`, for example `invoice.pdf.js.sample`, so nothing in the repo runs on a double-click. Write `{RLO}` where the name needs the right-to-left override character.
- Keep it harmless: copy the trick, not the damage. Point downloads at `203.0.113.7`, an address reserved for documentation that goes nowhere.
- Keep the words in comments neutral. A comment that says "curl | sh" matches a rule and hides whether the code itself is caught.
- Samples encoded by machine come from `harness/generate.js`: change them there and run `node harness/generate.js`.
- Write it with an editor rather than a shell command: Windows Defender blocks command lines containing tricks like `certutil -urlcache`.
- A real false alarm or a missed sample goes in the matching folder first, then the rule gets fixed until the harness passes.
