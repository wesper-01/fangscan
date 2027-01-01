[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Architecture

fangscan has three programs, one scanner library-in-a-binary, and one Java class. Nothing goes online. Paths on this page start in [`code/`](../code).

| Part | Language | What it does |
|---|---|---|
| `src/` → `fangscan.exe` | Rust, no crates | The scanner. Reads files, decodes scripts, inspects programs, runs JavaScript in the sandbox, scores, prints a report and an optional HTML report. The same program, started as `fangscan --worker`, is the parser worker that unpacks archives and reads documents. |
| `jsbox/JsBox.java` | Java 11 bytecode, run on Java 17 | The JavaScript sandbox. One process per run. |
| `app/` → `Fangscan.exe` | Rust | Taskbar app: watches Downloads and Desktop, runs the scanner, serves its window on `127.0.0.1`, quarantine, installer and uninstaller. |
| `shield/` → `fangscan_shield.dll` | Rust | Experimental AMSI provider for PowerShell (off by default, packed only with `package.ps1 -WithShield`, see [THREAT-MODEL.md](THREAT-MODEL.md)). |

## How a file is checked

Words used below, and in all docs: **static analysis** means reading bytes without running anything. **Decoding** means undoing obfuscation (base64, gzip, XOR, string joins) to read hidden text. **Emulation** means running the script in an interpreter whose environment is fake. **Simulation** means Windows objects the script calls (`WScript.Shell`, `fetch`, `fs`) are stand-ins that record the call and return made-up answers. fangscan never runs a file as a real program.

1. `main.rs` walks the folders and hands each file to a thread. Archives, PDF and Office files go to that thread's **parser worker process** (below); everything else is checked in the scanner under `catch_unwind`: if a parser panics, that file is reported as *not fully checked* and the scan goes on.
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
| 2 | fangscan itself failed (bad arguments, a report that can't be written) |
| 3 | nothing flagged, but at least one file or folder was missing, could not be fully checked, or is of a kind fangscan has no checks for (listed apart) |

## The parser worker

`src/worker.rs`. Each scanning thread keeps one worker process, `fangscan --worker <scratch folder>`, and starts a new one after any failure.

- **Start** (`contain.rs`): the scanner makes a write-restricted copy of its own token (`CreateRestrictedToken` with `DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED`, restricting SIDs RESTRICTED, the logon SID and Everyone), starts the worker suspended with it (`CreateProcessAsUserW`), passes only the worker's two pipe handles, has it inside its job from its first moment, then **reads the token back**. Unless it has exactly those restricting SIDs and no privilege but SeChangeNotify, the worker is killed and the file is not fully checked.
- **Limits**: Windows applies a child-process restriction at creation and a one-process job limit. The worker retains the 2 GiB process memory, 3 GiB job memory and 900 s CPU limits. Closing the scanner kills the job.
- **Helpers** (`src/worker/helpers.rs`): during a scan the worker can send a numbered header and a length-delimited byte payload for JavaScript or RAR4. The scanner selects the executable, flags and sandbox. Java gets script bytes on stdin, an allowed profile and a display name. Windows tar gets a read-only handle to a new, unshared, delete-on-close copy made from the supplied bytes. The worker supplies no filesystem path to open. The scanner bounds input, output, operation count and time within the original scan deadline. Each helper runs in its own one-process job and capability-free AppContainer. The RAR profile is separate from the JVM profile.
- **Environment**: the worker gets SystemRoot, a short PATH, LOCALAPPDATA for scanner settings and the archive password if supplied. Debug builds also pass USERPROFILE for the write test. The scanner drops unrelated shell variables. The tar helper receives no archive password in its environment.
- **Scratch folder**: `%TEMP%\fangscan-worker-<pid>-<n>`, the only user folder the RESTRICTED SID may write to. The worker points TEMP and TMP there. It is deleted when the worker ends; leftovers older than an hour are cleaned up at the next start.
- **Protocol, version 1**: each scan request and final reply starts with a decimal request number and a tab followed by a JSON object. The parent refuses a missing or mismatched number, including for empty replies. This detects stale replies. A compromised worker can echo the number and still lie about what it checked. The request names the file and the options. The answer holds the findings for that file. The scanner treats the answer as hostile input: line at most 8 MB, strings 16 KB, lists 2,000 items, nesting 5 deep, version must be 1, every finding must be for the file asked about, weights 0 to 20, labels only ones fangscan uses; scores are recomputed. Anything else kills the worker.
- **Time**: the scanner waits up to 300 s per file for the pipe exchange, including the request write. One I/O thread handles one request and one bounded reply at a time. Extra data already buffered after a reply causes rejection.
- Any failure (crash, timeout, job limit hit, malformed answer, token not confirmed) gives the file a *not fully checked* reason that says the worker failed and nothing inside the file is known.
- What an archive can put in an answer is bounded before it is sent: the 50 worst findings, then 20 notes per kind of problem and a count of the rest, with long names and texts cut. Otherwise an archive with thousands of odd entries would get its whole answer refused, and the detection in it lost.
- In debug builds a file named `fangscan-worker-<fault>.*` makes the worker misbehave on purpose; release builds have no such switch. `tests/synthetic.rs` uses it, and shortens the time limit with `FANGSCAN_WORKER_TIMEOUT`, also debug only.

## The JavaScript sandbox

`detonate()` in `main.rs` starts:

```
java -Xmx256m -Xss4m -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -XX:-UsePerfData -Djava.security.manager=allow -cp <jsbox> JsBox - <profile> <name> <typescript.js>
```

- The sample is not written to disk for the sandbox: `-` tells JsBox to read it from stdin (a length line, then the bytes, then the patterns), at most 64 MB, checked on both sides.
- `contain.rs` starts it suspended with no window in an **AppContainer** (profile `fangscan.sandbox`, no capabilities, child processes refused) and inside a Windows **job object** from its first moment (one process, 768 MB memory, 60 s CPU, killed when fangscan exits, no UI access), checks that it is in that job and that the token really is an AppContainer token, then resumes it. If any step fails, the process is killed and the file is reported as not fully checked.
- The AppContainer can read only what is granted to its SID: the Java runtime, `jsbox.jar`, Rhino, TypeScript and a scratch folder of its own. Permissions of the folders above those are never changed.
- Rust kills the run after 20 s; JsBox stops itself after 50 million interpreted instructions, or after 3 s stuck in one call. A TypeScript rewrite gets a billion instructions and 60 s instead: the instructions decide, so a busy PC gets the same answer.
- Inside: Rhino in interpreted mode, `initSafeStandardObjects`, a `ClassShutter` that refuses every Java class, and Java names (`java`, `Packages`, `getClass` and others) replaced by traps that log the attempt. Behind that, Java's `SecurityManager` refuses files, network, process start and reflection. On a Java without a SecurityManager (24 and later) JsBox refuses to run and reports `unavailable:`.
- Profiles: `vm` (looks like an analysis VM), `pc` (looks like a real PC), the eleven single-sign profiles used by trigger discovery, and `convert`, which runs the bundled TypeScript 4.9.5 compiler to rewrite modern JavaScript into ES5 first.

### Trace protocol

JsBox writes one line per event to stdout. Rust reads it in `Run::read`. Every line a script can influence starts with a fixed prefix chosen by JsBox, newlines in script values are removed, and lines are cut to a fixed length, so a script can't forge a line of another kind. Text the script encoded itself is told behind the line as `[btoa(<text>)]`; the line keeps its own words. Lines without a word from a rule stop after 400. Lines with one get 20 for each rule and 2,000 more for all rules together, and losing one after that is told with `killed: `.

| Prefix | Written when |
|---|---|
| `== guard security-manager` | the SecurityManager is in place (first line; a run that ends without it counts as stopped early) |
| `call <path>(<args>)` | a simulated object's method is called |
| `asked <path>(<args>)` | an exported function starts a program with nothing but what its caller gave it, or passes more of the caller's words on to that program |
| `new <path>(<args>)` | a simulated object is created |
| `set <path> = <value>` | a property of a simulated object is set |
| `eval: ` / `new Function: ` / `atob: ` | code or text the script built at run time |
| `env-probe: <what> -> <answer>` | the script asked about the machine |
| `read: <what>` | the script read something private (cookies, env). One that looks for a build server (`CI` and the like) is run again as if on one |
| `long-sleep: ` / `timer: ` | a wait of 30 s or more, skipped |
| `error: ` | the script threw |
| `stopped: ` | the script's own code ended with that error, so the rest of it never ran (reported as not fully checked) |
| `unseen: ` | the script ran code that only the sandbox made up, such as an answer from the network or a packing it can't undo (reported as not fully checked) |
| `blocked: Java access (<name>)` | the script reached for a hidden Java global |
| `blocked: security-manager refused <what>` | the SecurityManager stopped something: the script got past Rhino's lockdown |
| `unreadable: ` | the file could not be parsed as JavaScript |
| `unavailable: ` | JsBox refused to run (no SecurityManager) |
| `exit: ` | the script called `WScript.Quit` or similar |
| `killed: ` | the run was stopped: instruction budget, memory, stall, more timers and handlers than the 100 it runs, or (written by Rust) `killed: sandbox timed out` or `killed: sandbox stopped early` (always reported as not fully checked) |

## Statuses

A file ends up as **likely malware**, **suspicious**, **not flagged**, or **not fully checked**. Not fully checked covers unreadable, damaged, unsupported, cut short by a size limit, timed out, sandbox unavailable, and internal errors; the reason is always printed. A file can be flagged and not fully checked at the same time. *Not flagged* means fangscan found nothing, not that the file is safe.

## Code layout

`main.rs` is large (rules, scanning, archives glue, sandbox glue, output). It was left in one piece on purpose in this pass: splitting it without a behaviour change would have made the security diff harder to review. The parsers already live in their own modules.
