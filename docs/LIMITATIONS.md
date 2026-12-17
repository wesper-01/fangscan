[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Limitations

fangscan is a rule-based second opinion. It has never been measured against a large set of real malware, so there is no detection rate to quote.

![Rules have holes: there is no list of known viruses in fangscan, so it can miss one, or warn for nothing. Only JavaScript is run: a program or PowerShell script that hides its insides well can get past it. No key, no look inside: real encryption can't be broken when the key is not in the file. It can't block: it can't stop a program that you start, so keep your antivirus on.](images/misses.svg)

## What it does and doesn't do

| | Static analysis | Decoding | Emulation (sandbox) | Real execution |
|---|---|---|---|---|
| JavaScript | yes | yes | yes, with simulated Windows and Node objects | never |
| PowerShell, VBScript, batch | yes | yes | no | never |
| Programs (`.exe`, `.dll`) | yes | encrypted strings and payloads with a key in the file | no | never |
| Office macros, PDF scripts | yes | yes | no | never |

## Size and depth limits

| Limit | Value | What happens past it |
|---|---|---|
| Script read | 16 MB | reported as only partly checked |
| Program search | 32 MB | reported as only partly checked |
| Archive nesting | 3 levels (setting) | deeper archives flagged as suspicious |
| One archive entry | 64 MB | name checks only |
| One archive in total | 512 MB | reported as only partly checked |
| RAR unpack time | 60 s per archive | the rest is not checked |
| Sandbox run | 20 s, 50 million instructions, 768 MB, 100 timers and handlers (every round of a repeating timer counts) | reported as only partly seen, not clean |
| Calls the sandbox notes down | 2,000 with a word from a rule, and 20 more for each rule | reported as only partly seen, not clean |
| One call, as noted down | its first 4,000 characters, and the text around the first mention of each word from a rule after that | the rest is not looked at |
| Modern-JS conversion | scripts up to 512 KB, a billion instructions per rewrite (about 10 s), 60 s | larger ones, and ones that need more work, are not run: static checks only, and the report says which limit it was |
| Trigger discovery | scans of up to 2,000 files | skipped in larger scans |

## Signatures

`WinVerifyTrust` runs offline. Revocation is checked from the local cache only; if that can't decide, the signature is accepted as "trusted, revocation not checked". A certificate revoked after the cache was filled, or a stolen one, passes. A valid signature excuses weak signs only (weights 1 to 3); strong signs still count. Inside archives, script signatures are not checked.

## Other

- The sandbox needs Java 17 to 23 (SecurityManager). Without it, JavaScript is reported as not fully checked.
- The sandbox's simulated objects return made-up answers; a script that checks them closely can tell it is not on a real PC.
- Archives, PDFs and Office files are opened by a separate helper process with fewer rights: if one crashes or hangs it, only that file is marked as not fully checked. The helper can still read everything you can and reach the internet. Programs and scripts are still read inside the scanner itself, where a file built to break that code could stall the whole scan. The [threat model](THREAT-MODEL.md#isolation-gaps) lists every gap.
- Rewriting modern JavaScript runs TypeScript inside the sandbox engine, which is slow: on the developer's PC about 7 s for a 51 KB script, 26 s for an 82 KB minified one and 100 s for 63 KB of dense modern code. A rewrite may take a billion instructions, about 10 s there, so the last two are never rewritten: they are not fully checked, and a small script with a strong warning sign gets 2 points for not being run. The limit counts work, not time, so a busy PC gets the same answer, unless it is so busy that a rewrite takes longer than 60 s.
- A package's helper that starts a program with nothing but its caller's words is not flagged for that. Words of its own count as arguments, in the settings or typed in later, but not as the default for a missing argument, and a changed environment (`env`) is not judged.
- A script that looks for a build server, with `process.env.CI` or `GITHUB_ACTIONS` for example, is run again as if on one. One that looks in a roundabout way, such as through a list of all variables, is not.
- In a `for (let ...)` loop, the timers and handlers set up in it all see the counter's last value instead of their own, so a step that waits for its own number is not seen.
- Each event handler is run once, so a script that waits for the tenth click or message is not seen acting on it.
- The sandbox notes the objects a call is given two levels deep, and objects inside a list not at all, unless the script turns them into text first. Private data sent from there is not recognised.
- It opens `.zip`, `.rar`, `.7z` files, disc images, virtual disks and CABs, but not ZIP files packed with PPMd or other very rare methods, files that NTFS itself compressed or encrypted, or virtual disks that only hold the changes to another one. Files over 64 MB inside a ZIP or RAR, anything past the first 512 MB, and 7z files that unpack to more than 256 MB in one go only get name checks. If a part of a split archive is missing, files that reach into it aren't checked. Macros and PDF scripts are read but not run. Locks of Office 97 to 2003 (`.doc`, `.xls`, `.ppt`) can't be opened, but they don't cover macros, except in `.ppt`. Locked RAR 4 files were only tested with contents that aren't compressed, as today's WinRAR can't make them.
- Only JavaScript runs in the sandbox. PowerShell, VBScript and batch files are decoded but not run, so a script that builds its words while running can still hide them. Programs are searched, not run. Ones that are packed, or encrypted with a key that isn't in the file, hide most of what they do, and malware signed with a stolen certificate passes.
