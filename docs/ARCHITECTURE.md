# Architecture

fangscan has three programs, one scanner library-in-a-binary, and one Java class. Nothing goes online.

| Part | Language | What it does |
|---|---|---|
| `src/` → `fangscan.exe` | Rust, no crates | The scanner. Reads files, unpacks archives, decodes scripts, inspects programs, runs JavaScript in the sandbox, scores, prints a report and an optional HTML report. |
| `jsbox/JsBox.java` | Java 11 bytecode, run on Java 17 | The JavaScript sandbox. One process per run. |
| `app/` → `Fangscan.exe` | Rust | Taskbar app: watches Downloads and Desktop, runs the scanner, serves its window on `127.0.0.1`, quarantine, installer and uninstaller. |
| `shield/` → `fangscan_shield.dll` | Rust | Optional AMSI provider for PowerShell (off by default, see [THREAT-MODEL.md](THREAT-MODEL.md)). |

## How a file is checked

Words used below, and in all docs: **static analysis** means reading bytes without running anything. **Decoding** means undoing obfuscation (base64, gzip, XOR, string joins) to read hidden text. **Emulation** means running the script in an interpreter whose environment is fake. **Simulation** means Windows objects the script calls (`WScript.Shell`, `fetch`, `fs`) are stand-ins that record the call and return made-up answers. fangscan never runs a file as a real program.

1. `main.rs` walks the folders and hands each file to a worker thread. Each file runs inside `catch_unwind`: if a parser panics, that file is reported as *not fully checked* and the scan goes on.
2. `scan_as` reads up to 16 MB (scripts) and decides what the file really is from its content, not its name.
3. By kind:
   - **Archives** (`archive.rs`, `sevenzip.rs`, `unrar.rs`, `cab.rs`, `disc.rs`, `disk.rs`): unpacked in memory, 3 levels deep, at most 64 MB per entry and 512 MB per archive; RAR unpacking stops after 60 s. A damaged or unreadable archive is reported as not fully checked.
   - **Programs** (`program.rs`): static only. The signature is checked by `WinVerifyTrust` offline. Unsigned programs are inspected in memory; signed ones are written to a temporary file for Windows to verify.
   - **Office and PDF** (`office.rs`, `pdf.rs`): macros and scripts are extracted and read, never run.
   - **PowerShell, VBScript, batch**: decoded (`unhide.rs`), never run.
   - **JavaScript**: decoded, then emulated in the sandbox (below).
4. Rules (`RULE_TABLE`, `rules.txt`) add weights. 3 makes a file suspicious, 5 likely malware.
5. Output: one block per flagged file, a list of files not fully checked, and an exit code.

| Exit code | Meaning |
|---|---|
| 0 | every file was checked, nothing flagged |
| 1 | something was flagged |
| 2 | fangscan itself failed (bad arguments, no files) |
| 3 | nothing flagged, but at least one file was not fully checked |

## The JavaScript sandbox

`detonate()` in `main.rs` starts:

```
java -Xmx256m -Xss4m -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -XX:-UsePerfData -Djava.security.manager=allow -cp <jsbox> JsBox <file> <profile> <name> <typescript.js>
```

- `contain.rs` starts it suspended with no window, puts it in a Windows **job object** (no child processes, 768 MB memory, killed when fangscan exits, no UI access), then resumes it. If the job can't be set up, the process is killed and the file is reported as not fully checked.
- Rust kills the run after 20 s; JsBox stops itself after 50 million interpreted instructions, or after 3 s stuck in one call.
- Inside: Rhino in interpreted mode, `initSafeStandardObjects`, a `ClassShutter` that refuses every Java class, and Java names (`java`, `Packages`, `getClass` and others) replaced by traps that log the attempt. Behind that, Java's `SecurityManager` refuses files, network, process start and reflection. On a Java without a SecurityManager (24 and later) JsBox refuses to run and reports `unavailable:`.
- Profiles: `vm` (looks like an analysis VM), `pc` (looks like a real PC), the eleven single-sign profiles used by trigger discovery, and `convert`, which runs the bundled TypeScript 4.9.5 compiler to rewrite modern JavaScript into ES5 first.

### Trace protocol

JsBox writes one line per event to stdout. Rust reads it in `Run::read`. Every line a script can influence starts with a fixed prefix chosen by JsBox, newlines in script values are removed, and lines are cut to a fixed length, so a script can't forge a line of another kind.

| Prefix | Written when |
|---|---|
| `== guard security-manager` | the SecurityManager is in place (first line) |
| `call <path>(<args>)` | a simulated object's method is called |
| `new <path>(<args>)` | a simulated object is created |
| `set <path> = <value>` | a property of a simulated object is set |
| `eval: ` / `new Function: ` / `atob: ` | code or text the script built at run time |
| `env-probe: <what> -> <answer>` | the script asked about the machine |
| `read: <what>` | the script read something private (cookies, env) |
| `long-sleep: ` / `timer: ` | a wait of 30 s or more, skipped |
| `error: ` | the script threw |
| `blocked: Java access (<name>)` | the script reached for a hidden Java global |
| `blocked: security-manager refused <what>` | the SecurityManager stopped something: the script got past Rhino's lockdown |
| `unreadable: ` | the file could not be parsed as JavaScript |
| `unavailable: ` | JsBox refused to run (no SecurityManager) |
| `exit: ` | the script called `WScript.Quit` or similar |
| `killed: ` | the run was stopped: instruction budget, stall, or (written by Rust) `killed: sandbox timed out` |

## Statuses

A file ends up as **likely malware**, **suspicious**, **not flagged**, or **not fully checked**. Not fully checked covers unreadable, damaged, unsupported, cut short by a size limit, timed out, sandbox unavailable, and internal errors; the reason is always printed. A file can be flagged and not fully checked at the same time. *Not flagged* means fangscan found nothing, not that the file is safe.

## Code layout

`main.rs` is large (rules, scanning, archives glue, sandbox glue, output). It was left in one piece on purpose in this pass: splitting it without a behaviour change would have made the security diff harder to review. The parsers already live in their own modules.
