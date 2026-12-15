[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Licensing

fangscan's own code is under the [MIT licence](../LICENSE), chosen by its owner on 15 December 2026. You may use, change, share and sell it if you keep the copyright note.

This page lists what others wrote, and what still has to be settled before the next installer is published. It is not legal advice.

- **The name:** the licence covers the code. The [website's terms](../code/site/terms.html) ask that changed versions get a name of their own.
- **Authorship:** much of the code was written with AI assistance. Whether, and how far, such code is protected by copyright differs by country and is unsettled.

## Third-party components

| Component | Where | Licence | Obligations to check |
|---|---|---|---|
| Mozilla Rhino 1.9.3 | `jsbox/rhino.jar`, shipped | MPL-2.0 | Unmodified. The jar holds no licence file; `THIRD-PARTY-NOTICES.txt` names MPL-2.0 and links the source of the exact release, because MPL-2.0 section 3.2 asks that recipients be told how to get it. |
| TypeScript 4.9.5 | `jsbox/typescript.js`, shipped | Apache-2.0 | The file starts with Microsoft's copyright and Apache-2.0 header, and the notice links the licence. Apache-2.0 section 4(a) asks for a copy of the licence itself: it ships as `app\typescript-LICENSE.txt`, with TypeScript's own notices as `app\typescript-ThirdPartyNoticeText.txt`. Both are unchanged from the TypeScript 4.9.5 npm package, whose `typescript.js` is identical to ours. |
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

## Before the next installer

- [x] Owner picks a licence and adds `LICENSE`.
- [x] `code/site/terms.html` brought in line with it.
- [x] TypeScript licence and notice files shipped in the package.
- [ ] Rust standard library licence text shipped, not only linked.
- [ ] MinGW-w64 / GCC runtime pieces in the binaries listed and their notices checked.
- [x] Rhino notice points at the exact 1.9.3 source.
- [ ] GPLv2 source offer for the bundled JDK confirmed.
- [x] README updated to name the licence.
