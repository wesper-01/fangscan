# Using fangscan

fangscan is a second opinion, not an antivirus: keep Microsoft Defender on.

## Install

1. Run `Fangscan-Setup-<version>.exe`. It installs for your Windows account only and needs no administrator rights.
2. Windows may say "Windows protected your PC", because the app isn't code-signed. Click **More info**, then **Run anyway**.
3. Click **Install and open**. It takes a few seconds.
4. The fangscan window opens, and an icon with two fangs appears in the taskbar tray. It may be hidden under the **^** arrow.

It starts with Windows from then on; **Settings** has a switch for that. To update, run the newer installer: your settings, reports and quarantine stay.

Without installing: unzip `Fangscan-<version>.zip` somewhere permanent and run `Fangscan.exe`.

The window uses the browser you already have: Edge, Chrome, Brave or Vivaldi as a window of its own, or else a tab in your usual browser.

## Day to day

- New files in Downloads and Desktop, including in subfolders, are checked a few seconds after they finish downloading. If a file looks fine, nothing happens. If not, you get a message: click it to see why, and what to do.
- To check something yourself, drop files on the window, or choose files or a folder. Dropped files are copied first, so only the copy is checked.
- The meter shows the most serious file still waiting for your decision. For each one you can **Quarantine** it, which you can undo, or say **I trust this file**.
- Closing the window keeps fangscan watching. The icon turns red while a file needs you, and gray while watching is paused. Right-click it to scan, pause or quit.
- Turn on **Lock away dangerous files for me** to quarantine new dangerous files automatically when the scanner checks them directly. For archives, disk images and documents inspected by the parser worker, you decide whether to quarantine the file.
- Worker scans always show **not fully checked**. FangScan shows what the worker found, but cannot independently confirm that it inspected everything. If nothing is flagged, a scan that used the worker exits with code 3.
- A file fangscan could not fully check, such as a damaged archive, a file it couldn't read or a script whose sandbox run timed out, is never called clean. The app, the command line and the HTML report list these as "not fully checked".

### What the labels mean

| Label | What to do |
|---|---|
| Dangerous | Don't open it. Follow the steps the app shows for that file, whether or not you already opened it. |
| Not sure | Check where it came from and whether you expected it before opening it. |

## Settings and your own lists

The app keeps everything in `%LOCALAPPDATA%\fangscan`. **Settings** changes `settings.txt` there, which you can also edit. The same folder can hold lists that fangscan reads at every scan, so you can keep it up to date without a new version:

| File | One entry per line |
|---|---|
| `allow.txt` | SHA-256 of a file, or a folder, that is never reported |
| `known-bad.txt` | SHA-256 of known malware |
| `bad-addresses.txt` | Web addresses or host names used by malware |
| `rules.txt` | Your own rule: `weight \| words & more words \| what it means`. 3 makes a file suspicious, 5 likely malware |

fangscan never goes online, so it doesn't update these by itself. Files in quarantine are stored scrambled and can't run. Files that belong to Windows or an installed program are never moved.

## The PowerShell shield (experimental)

Normal builds leave the shield out, and then **Settings** has no switch for it. It is only there in a package made with `package.ps1 -WithShield`.

Scripts in a browser, a document or a shortcut often start PowerShell with code that never touches the disk, so no scan can find it. **Stop dangerous PowerShell code** in Settings deals with that. It is off at first.

When it's on, Windows shows every piece of PowerShell code to fangscan right before it runs, also code that other code has just unpacked, and programs that PowerShell loads from memory. Clearly dangerous code is stopped: downloads that were disguised, attempts to switch off antivirus checks, deleting backups, stealing passwords. Anything doubtful runs, since a good script that stops is worse than a warning. Downloading something and running it in the open, as many installers ask you to, is allowed.

- Windows asks for permission once to turn it on and once to turn it off, as its two files go to `C:\Program Files\fangscan shield`, where only administrators can change them.
- fangscan writes down when and why something was stopped, never the code. Under Settings you can let it run from then on.
- If anything goes wrong, PowerShell simply carries on. Code is never held up longer than 0.7 seconds at a time.
- It works next to Microsoft Defender, and also while the fangscan app is closed.
- It covers the 64-bit Windows PowerShell, not batch files, VBScript, Node.js or other programs. Attackers know ways to switch off this part of Windows, so it's one more layer, not a wall. PowerShell 7 should work but wasn't tested, and a PC with Smart App Control on will probably refuse it, as fangscan isn't signed.

## Command line

```
Fangscan\scanner\fangscan.exe [--html report.html] <file-or-folder>...
Fangscan\scanner\fangscan.exe --quarantine <file>... | --allow <file>... | --restore <id>... | --list-quarantine
```

Exit code 0 means everything was checked and nothing was flagged, 1 means something was flagged, 3 means nothing was flagged but some files were missing, could not be fully checked, or are kinds fangscan has no checks for (such as photos), 2 means an error.

## Uninstall

Go to Windows **Settings > Apps** and remove fangscan there. It turns off the PowerShell shield first if it's on, and asks whether your settings, reports and quarantine should go too. They stay unless you say so, in `%LOCALAPPDATA%\fangscan`.

An unzipped copy isn't listed there. In **Settings**, turn off **Stop dangerous PowerShell code** and **Start with Windows**, quit it from its icon, then delete its folder and `%LOCALAPPDATA%\fangscan`.
