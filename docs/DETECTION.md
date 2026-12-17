[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# How fangscan checks files

fangscan looks at what a file really is, not at its name, and treats each kind differently. Only JavaScript is run, and only in a sandbox.

![JavaScript is decoded, and runs in a sealed sandbox if it still looks suspicious. PowerShell, VBScript and batch files are decoded layer by layer and never run. Office files and PDFs are read for macros, hidden files and links, and never opened. Programs are checked for a broken signature, password theft and hidden content, and never started.](images/kinds.svg)

## JavaScript: catching malware that hides

Plenty of malware checks whether it's being analysed and does nothing if so. fangscan turns that against it:

1. A suspicious script runs twice in the sandbox, on a machine that looks like an analysis VM and on one that looks like a real PC. Long sleeps are skipped, and the clock is moved to match.
2. If it only misbehaves on the "real PC", it's evasive.
3. Eleven more runs then each add one sandbox sign to the real PC (in scans of more than 2,000 files this step is skipped; scan the file alone to see it): VM hardware, one CPU core, little memory, a small disk, a small screen, a sandbox-style name, a computer that just started, VM or analysis programs, a robot-driven browser, nobody moving the mouse, a sleep that ends early. When one of them makes the script stop, the report names it under "Plays dead when it sees".

### What happens inside the sandbox

Modern JavaScript (classes, `async`, `import`) is first rewritten in an older form the sandbox engine can run, inside the same locked sandbox. Rewriting takes from a few seconds to minutes per script, so scripts over 512 KB are left out and can hide in their size, a rewrite is stopped after a fixed amount of work (about 10 s), and scans of more than 2,000 files only do it for scripts with a clear warning sign. A script that is not rewritten is reported as not fully checked, with the reason.

The sandbox holds no real data, so private data is just its own name. When a script sends `document.cookie` or all of `process.env` to a website, that name shows up in the request, and the report says what was sent where.

The report also shows the attack step by step, the MITRE ATT&CK techniques it uses, and the web addresses in the script, made unclickable. Every run gets its own Java process, so a script that hangs or crashes one run can't hide from the others. The script is interpreted by Rhino with no access to Java; behind that, Java's security manager refuses files, network and programs, and a Windows job object stops the process from starting any other program and caps its memory. That process runs in a Windows AppContainer with no capabilities: no network, and no access to your files. If Windows can't confirm that, the script isn't run and the file is reported as not fully checked. Windows APIs the script calls (`WScript.Shell`, `fetch`, `fs`) are simulated, not real: they record what the script asked for. What is left uncovered is in [THREAT-MODEL.md](THREAT-MODEL.md).

In JavaScript, where harmless libraries are full of odd-looking words, a suspicious word counts as a mention until the sandbox sees the script actually do it. A small script that names such tools and can't be run is marked as suspicious, since nobody saw what it does.

## PowerShell, VBScript and batch files

These aren't run. fangscan works out what they're hiding instead: joined or reversed strings, character codes, base64, gzip and simple keys, layer by layer. What it finds is marked `[decoded]` in the report.

## Office documents and PDFs

Office documents and PDF files are read, not opened. In Office files fangscan looks for macros (also the kind from before 1993, and ones whose text was removed), files hidden in the document, fields that start programs, and templates or objects fetched from the internet. Macros go through the same rules and decoding as scripts. In PDF files it looks for actions that start programs, hidden files, scripts that use known holes in PDF readers, and addresses, also where these are packed inside other objects. Macros are normal in many companies, so they only count for what they do.

## Programs

Programs aren't run either. fangscan knows one by its contents, so an `.exe` renamed to `.dat` or `.pdf` is checked too:

- Windows checks the signature, without going online, so a certificate revoked since Windows last fetched the list still passes. A valid signature is one sign among others, never a pass: a program signed by someone Windows trusts is still searched, its weak signs don't count, and strong ones still do. One that was changed after signing, or whose certificate is revoked, is flagged. Unsigned programs are checked in memory; signed ones need a short copy on disk for Windows to check them.
- Other programs are searched for signs of packing and for telltale combinations, such as reading Chrome's saved passwords and sending data to a Discord webhook.
- What a program keeps encrypted is opened where possible: words hidden with a one-byte key, whole programs hidden with a repeating key of up to 32 bytes, and base64, gzip or AES data whose key is in the program as well. Whatever comes out is checked the same way.
- If you have a list of malware hashes, save it as `%LOCALAPPDATA%\fangscan\known-bad.txt`. Any text file with SHA-256 hashes in it works, including exports from MalwareBazaar. Files on the list are always flagged. fangscan ships without a list, and never looks anything up online.

## Archives and disk images

![A locked ZIP named mega-pack pass 9021.zip is opened with the password in its name. The disc image inside is opened too. In there is preview.jpg.exe, a program that pretends to be a picture. Archives are opened three deep: ZIP, RAR, 7z, CAB, ISO and virtual disks.](images/boxes.svg)

ZIP, RAR, 7z, CAB, disc image (`.iso`, `.img`) and virtual disk files (`.vhd`, `.vhdx` with NTFS, FAT or exFAT) are opened too, including ones inside each other, three deep by default, and deeper ones are flagged as suspicious. Every check above applies to the files in them, and the report shows where the problem is: `photos.zip > album\sunset.jpg`.

For a password-protected archive, fangscan tries passwords that malware often uses, and words from its name and from text files in it. If none fits and there is a program or script inside, or even the names of the files are locked, the archive is flagged as suspicious. Locked Office and PDF files work the same way. A locked PDF is only mentioned if you pick that very file, since banks and doctors send them every day. If you know the password, enter it on the file's page in the app; it is used for that one check and not saved. On the command line, put it in the `FANGSCAN_PASSWORD` environment variable.

Archives split into several files are read as one, whichever part you pick, as long as the parts are in the same folder.

All of this is done by fangscan itself, in memory. Only for RAR files in the older RAR 4 format does Windows' own `tar.exe` do the unpacking, from a cleaned copy in your temporary folder.

Most files in an archive are checked in memory. Signed programs and some scripts are unpacked for a moment to your temporary folder, under a number instead of their name, and deleted right after. If Microsoft Defender objects to one, it may show its own alert, and the report says that your antivirus, not fangscan, blocked it.

## Signed scripts

A script with a signature Windows trusts, such as the ones that come with Windows and Office, has its weak signs excused; strong ones, a disguised name and your lists still count. Changing one letter breaks the signature. Inside a ZIP, signatures on scripts aren't checked.
