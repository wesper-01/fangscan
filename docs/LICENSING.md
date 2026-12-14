# Licensing report

**This repository has no licence.** Without one, nobody else has the right to copy, change or share the code, so the project is **not open source** yet. Nothing in this pass adds a licence or decides one; that is the owner's decision, ideally with legal advice. This page lists what has to be settled.

## Open questions

1. **Choose a licence for fangscan's own code**, or decide to keep it closed. Common choices are MIT or Apache-2.0 (permissive), MPL-2.0 (file-level copyleft, the same as Rhino) or GPL-3.0 (strong copyleft).
2. **The website terms conflict with most open-source licences.** `site/terms.html` asks people not to sell fangscan or pass on a changed version under its name. Every OSI-approved licence allows selling, and most allow sharing changed versions. A name restriction can be kept as a trademark policy, separate from the code licence.
3. **Authorship.** Much of the code was written with AI assistance. Whether, and how far, such code is protected by copyright differs by country and is unsettled. It affects what a licence can grant. This needs advice, not a guess.

## Third-party components

| Component | Where | Licence | Obligations to check |
|---|---|---|---|
| Mozilla Rhino 1.9.3 | `jsbox/rhino.jar`, shipped | MPL-2.0 | Ship the licence notice; source of Rhino stays available (unmodified, linked in `THIRD-PARTY-NOTICES.txt`). |
| TypeScript 4.9.5 | `jsbox/typescript.js`, shipped | Apache-2.0 | Ship the Apache-2.0 text and Microsoft's `ThirdPartyNoticeText.txt` that comes with TypeScript. Only a link is shipped today: **to fix before a release.** |
| Eclipse Temurin JDK 17 runtime | built by `jlink` into the package | GPLv2 with Classpath Exception | Module licence texts ship in `runtime/legal`. GPLv2 section 3 needs the corresponding source to be offered for the binaries shipped; the notice links Adoptium's repository. Confirm that link meets section 3 for the exact build shipped. |
| MITRE ATT&CK names and IDs | `src/main.rs` | MITRE terms of use | Attribution is in `THIRD-PARTY-NOTICES.txt`. |
| Rust standard library | compiled in | MIT / Apache-2.0 | Usually satisfied by a notice. |

No Rust crates are used.

## Before calling it open source

- [ ] Owner picks a licence and adds `LICENSE`.
- [ ] `site/terms.html` brought in line with it.
- [ ] TypeScript licence and notice files shipped in the package.
- [ ] GPLv2 source offer for the bundled JDK confirmed.
- [ ] README updated to name the licence.
