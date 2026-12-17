[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Testing

No test uses real malware, and none should. Every sample is harmless: it copies a trick, not its damage, and any web address in it is `203.0.113.7` (reserved for documentation, RFC 5737). Commands and paths on this page start in [`code/`](../code).

## Suites

| Command | What it checks | Needs |
|---|---|---|
| `cargo test --bins --lib` | Unit tests: parsers, rules, signatures, the job object, the sandbox (escape attempts, timeouts, memory hog, Java access), the fuzz smoke test | Java 17 for the sandbox tests |
| `cargo test --test build_script` | The real `build.rs` in a small project, debug and release: a sandbox that does not compile or a missing JDK stops the build, no classes of an earlier build are left, an edit during the build is noticed, an unchanged build compiles nothing | JDK 17 |
| `cargo test --test synthetic` | End to end on the real binary, with samples **built at test time** by `tests/synthetic.rs`: benign files, disguised and obfuscated scripts, archive edge cases (nested, path climbing, too deep, cut, fake, lying sizes), sandbox escapes, no Java, signed programs | Java 17 |
| `cargo test --test harness` | Scorecard on labelled samples in `harness/` | `harness/clean/` is in git; the malicious samples are kept off GitHub and live only on the developer's PC. Without them it checks only the 40 clean samples, prints NOT TESTED HERE for the rest, and passes. **Not reproducible from a clone.** |
| `.\tests\app\run.ps1`, `.\tests\setup\run.ps1`, `.\tests\shield\run.ps1` | The running app, installer, and PowerShell shield | Node, a built package; not run in CI |

Cargo notices a changed `jsbox/JsBox.java` by its date, so a file replaced by an **older** one (a restored backup) is not compiled again. A debug build then refuses its old sandbox classes: scripts are reported as not fully checked and the sandbox tests fail. Save `JsBox.java` again and rebuild. Release builds never use these classes; `package.ps1` compiles its own.

## Fuzzing

`src/fuzz.rs` is a **seeded mutation smoke test**, not coverage-guided fuzzing. It takes each archive, document and program sample from `harness/clean/` (19 seeds), makes damaged copies (bit flips, extreme sizes, truncation, duplicated and deleted chunks), scans each one under `catch_unwind`, and fails on a panic or on a copy that takes more than 20 s. It also feeds noise to the LZMA, PPMd, BZip2, Deflate and RAR decompressors.

```powershell
$env:FANGSCAN_FUZZ_ITERS = 400; $env:FANGSCAN_FUZZ_SEED = 12345
cargo test --bin fangscan fuzz
```

Coverage-guided targets in `fuzz/` compile the same parser source files as a separate library crate. CI runs `decompress`, `archive` and `script` for two minutes each on Windows with nightly Rust and MSVC AddressSanitizer. These runs cover archive/decompression and script decoding; PE, PDF and Office parsing do not yet have coverage-guided targets. The fuzz runs are useful smoke coverage, not evidence that the parsers are free of bugs.

One CI run, 17 December 2026, seed 1:

| Target | What it feeds | Seeds | Inputs run in 121 s | Per second | Code reached (libFuzzer `cov`) |
|---|---|---|---|---|---|
| `decompress` | the Deflate, Deflate64, BZip2, LZMA, PPMd and RAR decompressors | none | 36,699 | 303 | 1,286 |
| `archive` | a whole file as the scanner opens it: its kind, its file list, and the contents of ZIP, 7z, CAB, disc and disk images (RAR: the list only) | 12 from `harness/clean/` | 72,679 | 600 | 2,391 |
| `script` | PowerShell and VBScript decoding | 7 from `harness/clean/` | 16,677 | 137 | 1,862 |

Nothing crashed, broke AddressSanitizer's memory rules, took more than 20 s on one input or used more than 2 GB. CI keeps no corpus between runs, so every run starts again from the same seeds: the minutes do not add up.

## Results on the development PC

Intel Core i7-11850H, 32 GB RAM, SSD, Windows 11, Rust stable (windows-gnu), Temurin 17.0.21.

| Run | Before this pass (main, 0.3.0) | After (security-hardening) |
|---|---|---|
| shield lib tests | 2 passed | 2 passed |
| scanner tests | 41 passed | 51 passed |
| app tests | 4 passed | 4 passed |
| synthetic tests | (did not exist) | 6 passed |
| local harness | 111 of 111 caught, 0 false alarms | 111 of 111 caught, 0 false alarms, 11 of 11 sandbox attacks held |
| whole `cargo test`, wall time (not comparable: build state differed) | 1 min 30 s | 1 min 19 s |
| fuzz, 25 copies per seed (default) | (did not exist) | passed, 13 s |
| fuzz, 400 copies per seed, seed 12345 | (did not exist) | passed, 105 s |

The harness numbers are on the developer's own samples, written to exercise fangscan's rules. They say nothing about detection of real malware.

### 0.4.0 from a fresh clone

17 December 2026, same PC: `main` at `dcd587b` (the commit on GitHub) cloned into an empty folder, then the steps of `.github/workflows/ci.yml` in order, each with `--locked`, on rustc 1.100.1 and Java 17.0.21. The clone has none of the private samples, like anyone else's.

| Step | Result | Time |
|---|---|---|
| `cargo fmt --check` | nothing to change | 1 s |
| `cargo build --all-targets` | built, no warnings | 13 s |
| `cargo clippy --all-targets` | passed, with 38 older style warnings and none that stops the build | 5 s |
| `cargo test --bins --lib` | 2 shield, 90 scanner and 5 app tests passed | 55 s |
| `cargo test --test build_script` | 2 passed | 11 s |
| `cargo test --test synthetic` | 10 passed | 11 s |
| `cargo test --test harness` | 0 false alarms on the 40 clean samples; the malicious ones NOT TESTED HERE | 25 s |
| fuzz smoke test, 200 copies per seed | 2 passed | 50 s |
| `cargo build --release` | built, no warnings | 21 s |

The same day, on the developer's copy with the private samples and the same commit, `cargo test --test harness` checked 152 samples in 50 s: 111 of 111 malicious samples caught, 0 false alarms, 0 wrong verdicts, 11 of 11 sandbox attacks held.

## Performance

Measured on the same PC, release builds, warm file cache. Each line is three runs; peak memory is the scanner's peak working set. These are one machine's numbers, not a benchmark.

| Scan | 0.3.0 | security-hardening | 0.4.0 | Why it changed |
|---|---|---|---|---|
| `C:\Windows\System32\WindowsPowerShell`, 879 files | 0.28 s, 24-25 MB, read 5.4 MB | 0.71 s, 39-40 MB, read 14.4 MB | 0.48-0.50 s, 41-43 MB, read 14.4 MB | signed programs are now searched, not skipped |
| `C:\Windows\System32\drivers`, 847 files (846 for 0.4.0) | 0.94-1.0 s, 31-37 MB, read 6.6 MB | 4.5-4.7 s, 115-117 MB, read 190 MB | 2.79-2.85 s, 98-100 MB, read 190 MB | the same |
| one 50 MB random program | | 3.7 s | | |
| one 18.8 MB PowerShell script | | 1.2 s | | |
| scanner start (`--about`) | | 48 ms (one run) | | |

Neither folder had a false alarm before or after.

The 0.4.0 column was measured on 17 December 2026, against 0.3.0 rebuilt from its commit and run in turns with it; 0.3.0 matched its column (0.26-0.28 s and 0.95-0.99 s). One change since security-hardening was measured on its own: the search for programs hidden under a repeating XOR key now tests eight places at once, which took the drivers scan from 5.1-5.75 s to 3.6-4.3 s when it was made, with the same results (a test compares it with the old search). 0.4.0 also lists what it did not check, and 0.3.0 did not: 707 files in WindowsPowerShell and 23 in drivers are of kinds it has no checks for, and Windows does not let it open the `DriverData` folder. So 0.4.0 ends both scans with exit code 3, where 0.3.0 ended with 0.

JavaScript sandbox, same PC:

| Case | Sandbox runs | Wall time | Largest memory of one JVM (job object peak) |
|---|---|---|---|
| one obfuscated script | 2 (VM and PC profile) | 0.78-0.81 s | 294 MB |
| that script plus one using classes and `async` (conversion) | 6 | 2.6-2.7 s | 311 MB |

The memory figure is what Windows charged to the process (committed memory), which includes the JVM's reserved heap; it is well under the 768 MB cap.

## The detection harness

```powershell
cargo test --test harness   # scorecard only; plain `cargo test` runs it too (not --release, which has no sandbox)
```

![Samples lie in five folders. The real scanner checks a copy of every one, and each folder says what the answer must be.](images/harness.svg)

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

Only `harness/clean/` is in the repository. `tests/synthetic.rs` builds its own harmless samples at test time, so it runs from a fresh clone. The fake malware is harmless, but GitHub and antivirus tools may object to it, so it is kept on the developer's PC. Without it the harness checks only the clean samples and says the rest were not tested.

To add a sample:

- Name it `<real name>.sample`, for example `invoice.pdf.js.sample`, so nothing in the repo runs on a double-click. Write `{RLO}` where the name needs the right-to-left override character.
- Keep it harmless: copy the trick, not the damage. Point downloads at `203.0.113.7`, an address reserved for documentation that goes nowhere.
- Keep the words in comments neutral. A comment that says "curl | sh" matches a rule and hides whether the code itself is caught.
- Samples encoded by machine come from `harness/generate.js`: change them there and run `node harness/generate.js`.
- Write it with an editor rather than a shell command: Windows Defender blocks command lines containing tricks like `certutil -urlcache`.
- A real false alarm or a missed sample goes in the matching folder first, then the rule gets fixed until the harness passes.
