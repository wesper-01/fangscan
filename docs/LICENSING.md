[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Licensing report

**This repository has no licence.** Without one, nobody else has the right to copy, change or share the code, so the project is **not open source** yet. Nothing in this pass adds a licence or decides one; that is the owner's decision, ideally with legal advice. This page lists what has to be settled.

## Open questions

1. **Choose a licence for fangscan's own code**, or decide to keep it closed. Common choices are MIT or Apache-2.0 (permissive), MPL-2.0 (file-level copyleft, the same as Rhino) or GPL-3.0 (strong copyleft).
2. **The website terms conflict with most open-source licences.** `site/terms.html` asks people not to sell fangscan or pass on a changed version under its name. Every OSI-approved licence allows selling, and most allow sharing changed versions. A name restriction can be kept as a trademark policy, separate from the code licence.
3. **Authorship.** Much of the code was written with AI assistance. Whether, and how far, such code is protected by copyright differs by country and is unsettled. It affects what a licence can grant. This needs advice, not a guess.

## Third-party components

| Component | Where | Licence | Obligations to check |
|---|---|---|---|
| Mozilla Rhino 1.9.3 | `jsbox/rhino.jar`, shipped | MPL-2.0 | Unmodified. The jar holds no licence file; `THIRD-PARTY-NOTICES.txt` names MPL-2.0 and links the source repository. MPL-2.0 section 3.2 asks that recipients be told how to get the source: linking the exact 1.9.3 release, not just the repository, would be clearer. |
| TypeScript 4.9.5 | `jsbox/typescript.js`, shipped | Apache-2.0 | The file starts with Microsoft's copyright and Apache-2.0 header, and the notice links the licence. Apache-2.0 section 4(a) asks for a copy of the licence itself, and TypeScript's package also carries `ThirdPartyNoticeText.txt`. Neither file is shipped yet: **to fix before a release**, by copying both, unchanged, from the TypeScript 4.9.5 package (not done here: it needs a download the owner approves). |
| Eclipse Temurin JDK 17 runtime | built by `jlink` into the package | GPLv2 with Classpath Exception | Module licence texts ship in `runtime/legal`. GPLv2 section 3 needs the corresponding source to be offered for the binaries shipped; the notice links Adoptium's repository. Confirm that link meets section 3 for the exact build shipped. |
| MITRE ATT&CK names and IDs | `src/main.rs` | MITRE terms of use | Attribution is in `THIRD-PARTY-NOTICES.txt`. |
| Rust standard library | compiled into every binary | MIT or Apache-2.0 | Now named in `THIRD-PARTY-NOTICES.txt` with a link to both texts. MIT asks for its notice in copies: shipping the text itself would be safer than a link. |
| MinGW-w64 and GCC runtime pieces | linked in by the `x86_64-pc-windows-gnu` toolchain | mostly permissive; libgcc under the GCC Runtime Library Exception | **Not verified.** Which objects end up in the binaries, and whether any needs a notice, was not checked. Building with the MSVC toolchain instead would change this list. |
| libfuzzer-sys 0.4.10 (and LLVM's libFuzzer in it) | `fuzz/` only | MIT / Apache-2.0; Apache-2.0 with LLVM exception | Used only to build the fuzz targets in CI. Never shipped. |

The scanner, the app and the shield use no Rust crates. The fuzz targets (`fuzz/`, a separate workspace) use one, listed above.

## What ships where

- **The ZIP and the installer** (`package.ps1`): the installer is `Fangscan.exe` with the same folder packed behind it, so both carry the same files, including `THIRD-PARTY-NOTICES.txt` and the JDK's `runtime/legal`.
- **The PowerShell shield** (`shield.dll`) is packed only with `package.ps1 -WithShield` (it is experimental; see [THREAT-MODEL.md](THREAT-MODEL.md)).
- **The website** (`site/`) links `THIRD-PARTY-NOTICES.txt` from every page.

## Before calling it open source

- [ ] Owner picks a licence and adds `LICENSE`.
- [ ] `site/terms.html` brought in line with it.
- [ ] TypeScript licence and notice files shipped in the package.
- [ ] Rust standard library licence text shipped, not only linked.
- [ ] MinGW-w64 / GCC runtime pieces in the binaries listed and their notices checked.
- [ ] Rhino notice points at the exact 1.9.3 source.
- [ ] GPLv2 source offer for the bundled JDK confirmed.
- [ ] README updated to name the licence.
