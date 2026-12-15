//! fangscan's parsers for archives, disk images, decompression and script de-obfuscation, compiled from the same
//! source files the scanner uses (nothing is copied), so the fuzz targets exercise the code that ships.
//! Not here yet: PDF, Office and program (PE) parsing, which lean on the rest of the scanner; the mutation smoke test
//! in src/fuzz.rs covers those (docs/TESTING.md).

// The scanner uses all of these; this crate only reaches some of them.
#![allow(dead_code)]

#[path = "../../src/archive.rs"]
pub mod archive;
#[path = "../../src/cab.rs"]
pub mod cab;
#[path = "../../src/decrypt.rs"]
pub mod decrypt;
#[path = "../../src/disc.rs"]
pub mod disc;
#[path = "../../src/disk.rs"]
pub mod disk;
#[path = "../../src/ppmd.rs"]
pub mod ppmd;
#[path = "../../src/rar.rs"]
pub mod rar;
#[path = "../../src/sevenzip.rs"]
pub mod sevenzip;
#[path = "../../src/unhide.rs"]
pub mod unhide;
#[path = "../../src/unrar.rs"]
pub mod unrar;

use std::path::PathBuf;

/// The parsers read archives from files, so each input is written to one first: one file per fuzzing process.
pub fn as_file(data: &[u8]) -> Option<archive::Source> {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let path = PATH.get_or_init(|| std::env::temp_dir().join(format!("fangscan-fuzz-input-{}", std::process::id())));
    std::fs::write(path, data).ok()?;
    archive::Source::open(std::slice::from_ref(path))
}
