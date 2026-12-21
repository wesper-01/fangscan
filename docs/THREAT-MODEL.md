[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Threat model

## What is protected

The user's PC and files. fangscan reads files that may be hostile: every byte of a scanned file, including file names inside archives, is attacker-controlled.

## Attacker goals and what stands in the way

| Goal | Defence | How much it is worth |
|---|---|---|
| Run code through the JavaScript sandbox | Rhino interpreted mode, no Java classes (`ClassShutter`), Java globals trapped; Java SecurityManager; the JVM runs in an **AppContainer** (`fangscan.sandbox`, no capabilities) inside a job (one process, 768 MB, 60 s CPU, no UI access) | Two software walls plus an OS sandbox. The AppContainer is checked on the token before the JVM is resumed; if it can't be confirmed the run is killed and the file is *not fully checked*. Tests try to read and write the user's files, reach the network and start processes from inside it (`contain.rs`, `tests/synthetic.rs`). The AppContainer can read only what is granted to it: the Java runtime, JsBox and its own folder. |
| Crash, hang or take over the scanner with a crafted archive, PDF or Office file | These parsers run in a **separate worker process** (`fangscan --worker`, `src/worker.rs`) with a write-restricted token, in a job (2 GB, 900 s CPU, killed with fangscan), 300 s per file | A crash, hang, memory exhaustion, or a malformed, oversized, wrong-version or wrong-file answer kills the worker and makes the file *not fully checked*; the next file gets a new worker. Adversarial tests: `tests/synthetic.rs` (crash, hog, hang, garbage, huge, deep, elsewhere, label, escape). What it does **not** stop: see "Isolation gaps". |
| Crash or hang the scanner with a crafted program or script | Checked sizes and limits; `catch_unwind` per file; overflow checks on in release | Program (PE) inspection and script decoding still run **in the scanner process**. A panic is caught; an endless loop or huge allocation is not stopped per file. |
| Hide from fangscan | Decoding, two sandbox profiles, trigger discovery, content-based type detection | Rules, not signatures: fangscan can be evaded. It is a second opinion. |
| Make a file look clean | Unreadable, damaged, too large, timed out, or not run: reported as *not fully checked*, exit code 3 | A file that is only partly checked is never called clean. |
| Abuse a signature | A valid signature only excuses weak signs; revoked, tampered and untrusted signatures add weight | Checked offline: a certificate revoked after Windows last fetched the revocation list still looks valid. Stolen certificates pass. |
| Forge sandbox output | Fixed prefixes, one line per event, length caps | Covered by the `attacks` harness samples on the developer's PC (not in git) and the sandbox tests in `tests/synthetic.rs`. |
| Lie through the parser worker | Protocol version 1; request line at most 64 KB, answer line at most 8 MB, each string 16 KB, each list 2,000 items, nesting 5 deep; strict JSON parser; weights must be 0 to 20 and labels ones fangscan uses; scores are recomputed by the scanner; every finding must be for the file asked about | A worker that breaks any of these is killed and the file is *not fully checked*. A worker that answers well-formed but false (for example "nothing found") is believed: process isolation can't detect that. |
| Abuse the app's local server | Binds to `127.0.0.1` | Not re-reviewed in this pass. |

## Isolation gaps

What the two sandboxes still allow. Each was checked against the code; none is hidden by a test.

**Parser worker** (write-restricted token, verified on the token before the worker is resumed: exactly the restricting SIDs RESTRICTED S-1-5-12, the logon SID and Everyone S-1-1-0, and no privilege but SeChangeNotify):

1. **It reads everything the user can.** It must, to read the files being scanned. A parser bug turned into code execution can read the user's documents.
2. **The network is not blocked.** Such code could send what it reads. Blocking it would need an AppContainer or a firewall rule, see 6.
3. **It can write where RESTRICTED, the logon SID or Everyone may write.** Tests confirm it can't write to `%TEMP%`, `%USERPROFILE%` or HKCU. It can write to its own scratch folder and to places Windows opens to everyone, such as `C:\Users\Public` and some `ProgramData` folders. Everyone is needed: without it the worker dies at start (0xC0000142) on the development PC.
4. **It can start processes.** It starts `tar.exe` for some disk images and the JVM sandbox for scripts inside archives. Children inherit the restricted token and stay in the worker's job.
5. **A lying worker is believed.** A well-formed answer of "nothing found" is accepted (the `clean` test fault shows this). Process isolation contains a compromised parser; it can't make its verdict trustworthy.
6. **It is not an AppContainer or low integrity.** Low integrity was tried and rejected: on the development PC (Windows 10.0.26300) a low-integrity process was denied everything granted to the JVM's AppContainer, so it could not start the JavaScript sandbox for scripts inside archives. An AppContainer worker would need read access granted to every scanned file.
7. **Programs and scripts are still parsed in the scanner process,** not the worker (see the table).

**JavaScript sandbox** (AppContainer, verified on the token before the JVM is resumed):

8. **It depends on the SecurityManager for its second wall,** which exists only on Java 17 to 23. On a later Java JsBox refuses to run; the AppContainer then is the only OS wall, and JavaScript is not emulated.
9. **The sample reaches it through stdin,** capped at 64 MB on both sides, so no copy is written to disk for it.

## Release blockers

1. ~~No OS-level sandbox for the JVM.~~ Done: AppContainer, see above.
2. **The SecurityManager exists only on Java 17 to 23** (gap 8).
3. ~~Parsers run in-process.~~ Archive, PDF and Office parsers now run in the worker. Gaps 1 to 7 remain.
4. **Fuzzing is short.** Coverage-guided fuzz targets exist and run in CI for 2 minutes each; they have never run longer, and PE, PDF and Office have no target yet (see [TESTING.md](TESTING.md)).
5. **Binaries are not code-signed.**
6. ~~No licence.~~ MIT. Notices for the parts by others still have open points, see [LICENSING.md](LICENSING.md).
7. **The PowerShell shield** is experimental. Reviewed in 0.4.0 (below); left out of the default package.

## The PowerShell shield (experimental)

`shield/lib.rs` is an AMSI provider: once turned on, Windows loads it into every 64-bit Windows PowerShell process. Review in 0.4.0:

- **31 `unsafe` uses** (14 blocks), all at the COM boundary: the class factory and provider vtables, raw pointers and lengths AMSI hands in, and registry calls. The exported class-factory function and panic-capable COM callbacks catch Rust unwinding panics across their full implementations. The constant-returning `AddRef`, `Release`, `LockServer`, `CloseSession`, and `DllCanUnloadNow` callbacks remain unwrapped because they have no panic-capable operations. This containment requires an unwind-enabled build; `panic=abort` terminates the host instead. It cannot protect against invalid non-null pointers, undefined behavior, access violations, or allocation/process aborts. The boundary was read, not proved; there is no fuzzing of it.
- **A panic during `Scan` fails open.** The callback returns `S_OK` with `AMSI_RESULT_NOT_DETECTED`, matching the shield's existing policy when the helper cannot provide a clear result. This means the result is not proof that inspection completed; AMSI's provider contract defines HRESULT success/error and an output result, but does not prescribe fail-open versus fail-closed panic policy. See [Microsoft's `IAntimalwareProvider::Scan` contract](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalwareprovider-scan).
- **Caught panics still run the configured Rust panic hook first.** The hook may write diagnostic output in the PowerShell host process before `catch_unwind` applies the callback's fallback.
- **It fails open on purpose.** If its helper (`fangscan.exe --shield`) is missing, crashes, answers anything but one byte, or takes more than 700 ms, the code runs. After 5 failed starts it stops trying. Failing closed would break PowerShell for the user.
- **What an attacker can do:** switch AMSI off in their own process (well-known bypasses), make the helper slow so that code runs, or use a host that does not call AMSI. It is one more signal, not a wall.
- **Decision:** kept as experimental. `package.ps1` packs `shield.dll` only with `-WithShield`; without it the app shows no shield switch. It stays off by default either way.

## Features reviewed

- **TypeScript conversion**: runs the TypeScript compiler inside the same sandbox, with the same memory limit. An instruction budget (a billion, about 10 s of work) decides whether a script is converted, not the clock, so a busy PC gets the same answer; a 60 s limit stays behind it. A conversion that is cut off is reported, not used, and the report says why a script was not converted. A script can make its conversion expensive on purpose to stay out of the sandbox: it then gets static checks only, plus 2 points if it is small and has a strong warning sign. Kept.
- **Trigger discovery** (eleven extra runs per evasive script): kept, but skipped in scans of more than 2,000 files, where it multiplied JVM starts.
- **Defender as an oracle**: when Windows refuses to read a file because an antivirus flagged it, the report now says "your antivirus (not fangscan) blocked this file as malware". Unsigned programs are now checked in memory, so fewer files are written to `%TEMP%`. Signed programs and some scripts still are, because `WinVerifyTrust` needs a file.

## Out of scope

Attackers with code already running on the PC, attackers who can change fangscan's own files, and network attacks (fangscan does not go online).
