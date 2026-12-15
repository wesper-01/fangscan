# Contributing

Thank you for wanting to help. fangscan is under the [MIT licence](../LICENSE), and what you contribute is shared under the same licence.

Found a bug, a false alarm or a file it should have caught? Open an issue. For a bigger change, open one first, so we can agree on it before you write it.

## Ground rules

- **No real malware in issues, pull requests or tests.** Write a harmless sample that copies the trick, not the damage, and point any address at `203.0.113.7`.
- Never run real malware on your own PC to test fangscan. `code/testkit/` describes a sealed Windows Sandbox setup for that.
- Don't weaken a check to make a test pass. If a test is wrong, say why in the pull request.
- No new crates without a strong reason: the scanner has none.

## Building and testing

Needs Rust (the `x86_64-pc-windows-gnu` toolchain is what CI uses) and JDK 17 on `PATH`. Windows only. Everything runs from the `code` folder.

```powershell
cd code
cargo build
cargo test                     # everything: unit, sandbox, synthetic, harness
cargo fmt --check
cargo clippy --all-targets
```

More in [docs/TESTING.md](../docs/TESTING.md).

## Adding a detection rule

Add a harmless sample that the rule should catch, and check that `cargo test` still reports no false alarms on `code/harness/clean/` and in `code/tests/synthetic.rs`. Prefer adding a generated case to `code/tests/synthetic.rs`, which runs from a fresh clone.
