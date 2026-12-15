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
| Sandbox run | 20 s, 50 million instructions, 768 MB | reported as timed out, not clean |
| Modern-JS conversion | scripts up to 512 KB | larger ones run unconverted and may fail to parse |
| Trigger discovery | scans of up to 2,000 files | skipped in larger scans |

## Signatures

`WinVerifyTrust` runs offline. Revocation is checked from the local cache only; if that can't decide, the signature is accepted as "trusted, revocation not checked". A certificate revoked after the cache was filled, or a stolen one, passes. A valid signature excuses weak signs only (weights 1 to 3); strong signs still count. Inside archives, script signatures are not checked.

## Other

- The sandbox needs Java 17 to 23 (SecurityManager). Without it, JavaScript is reported as not fully checked.
- The sandbox's simulated objects return made-up answers; a script that checks them closely can tell it is not on a real PC.
- It opens `.zip`, `.rar`, `.7z` files, disc images, virtual disks and CABs, but not ZIP files packed with PPMd or other very rare methods, files that NTFS itself compressed or encrypted, or virtual disks that only hold the changes to another one. Files over 64 MB inside a ZIP or RAR, anything past the first 512 MB, and 7z files that unpack to more than 256 MB in one go only get name checks. If a part of a split archive is missing, files that reach into it aren't checked. Macros and PDF scripts are read but not run. Locks of Office 97 to 2003 (`.doc`, `.xls`, `.ppt`) can't be opened, but they don't cover macros, except in `.ppt`. Locked RAR 4 files were only tested with contents that aren't compressed, as today's WinRAR can't make them.
- Only JavaScript runs in the sandbox. PowerShell, VBScript and batch files are decoded but not run, so a script that builds its words while running can still hide them. Programs are searched, not run. Ones that are packed, or encrypted with a key that isn't in the file, hide most of what they do, and malware signed with a stolen certificate passes.
