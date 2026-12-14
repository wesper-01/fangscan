# Limitations

fangscan is a rule-based second opinion. It has never been measured against a large set of real malware, so there is no detection rate to quote.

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
- The HTML report lists not-fully-checked files; the app window does not show them yet.
- Unsupported: ZIP with PPMd, NTFS-compressed or encrypted files inside disk images, differencing virtual disks, Office 97-2003 encryption.
