# Threat model

## What is protected

The user's PC and files. fangscan reads files that may be hostile: every byte of a scanned file, including file names inside archives, is attacker-controlled.

## Attacker goals and what stands in the way

| Goal | Defence | How much it is worth |
|---|---|---|
| Run code through the JavaScript sandbox | Rhino interpreted mode, no Java classes (`ClassShutter`), Java globals trapped; Java SecurityManager; job object (no child processes, memory cap) | Two software walls plus OS limits on process creation and memory. **Not** an OS sandbox: the JVM runs with the user's token. A bug that defeats both Rhino and the SecurityManager would have the user's file and network access. |
| Crash or hang the scanner with a crafted archive, PDF, Office file or program | Checked sizes and limits; `catch_unwind` per file; overflow checks on in release; RAR unpack time limit | The parsers run **in the scanner process**. A panic is caught and reported; an endless loop or huge allocation inside a parser is not stopped per file (only RAR unpacking has a time limit). Parsers had a short mutation fuzz run, not coverage-guided fuzzing. |
| Hide from fangscan | Decoding, two sandbox profiles, trigger discovery, content-based type detection | Rules, not signatures: fangscan can be evaded. It is a second opinion. |
| Make a file look clean | Unreadable, damaged, too large, timed out, or not run: reported as *not fully checked*, exit code 3 | A file that is only partly checked is never called clean. |
| Abuse a signature | A valid signature only excuses weak signs; revoked, tampered and untrusted signatures add weight | Checked offline: a certificate revoked after Windows last fetched the revocation list still looks valid. Stolen certificates pass. |
| Forge sandbox output | Fixed prefixes, one line per event, length caps | Covered by the `attacks` harness samples on the developer's PC (not in git). |
| Abuse the app's local server | Binds to `127.0.0.1` | Not re-reviewed in this pass. |

## Release blockers found

1. **No OS-level sandbox for the JVM.** No restricted token, low integrity or AppContainer. The job object limits processes and memory, not file or network access.
2. **The SecurityManager exists only on Java 17 to 23.** It is deprecated for removal. When it is gone JsBox refuses to run, so JavaScript is no longer emulated. A replacement (an OS sandbox, see 1) is needed before Java 17's support ends.
3. **Parsers run in-process.** A hang inside one parser can stall that worker; there is no per-file wall-clock limit outside archives. Moving parsing into a contained child process would fix both this and the shared-memory risk.
4. **Parsers are not fuzzed in depth.** Only a seeded mutation smoke test (see [TESTING.md](TESTING.md)).
5. **Binaries are not code-signed.**
6. **No licence** (see [LICENSING.md](LICENSING.md)).
7. **The PowerShell shield** (`shield/`, off by default) runs inside every PowerShell process with 31 `unsafe` sites and fails open by design. It was not changed in this pass. It should stay off by default and be reviewed on its own before any release that promotes it.

## Features reviewed

- **TypeScript conversion**: runs the TypeScript compiler inside the same sandbox, with its own instruction budget and the same 20 s and memory limits. A conversion that is cut off is reported, not used. Kept.
- **Trigger discovery** (eleven extra runs per evasive script): kept, but skipped in scans of more than 2,000 files, where it multiplied JVM starts.
- **Defender as an oracle**: when Windows refuses to read a file because an antivirus flagged it, the report now says "your antivirus (not fangscan) blocked this file as malware". Unsigned programs are now checked in memory, so fewer files are written to `%TEMP%`. Signed programs and some scripts still are, because `WinVerifyTrust` needs a file.

## Out of scope

Attackers with code already running on the PC, attackers who can change fangscan's own files, and network attacks (fangscan does not go online).
