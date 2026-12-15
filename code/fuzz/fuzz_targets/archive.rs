//! A whole file as the scanner opens it: what kind of archive it is, its list of files, and their contents for the
//! kinds fangscan unpacks itself. RAR contents go through tar.exe in the scanner, so only the RAR list is read here
//! (the RAR decompressor is in the decompress target).
#![no_main]

use libfuzzer_sys::fuzz_target;
use parsers::archive::{self, Kind};
use parsers::{cab, disc, disk, rar, sevenzip};

const MAX: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let Some(mut source) = parsers::as_file(data) else { return };
    match archive::kind(&mut source) {
        Kind::Zip => {
            for entry in archive::entries(&mut source).unwrap_or_default() {
                let _ = archive::read(&mut source, &entry, MAX);
                let _ = archive::locked_body(&mut source, &entry, MAX);
            }
        }
        Kind::SevenZip => {
            if let Ok(found) = sevenzip::read(&mut source, None) {
                for folder in 0..found.folders.len() {
                    let _ = found.unpack(&mut source, folder, None, MAX as u64);
                }
            }
        }
        Kind::Cab => {
            if let Some((_, folders)) = cab::read(&mut source) {
                for folder in &folders {
                    let _ = folder.unpack(&mut source, MAX);
                }
            }
        }
        Kind::Rar => drop(rar::read(&mut source, None)),
        Kind::Disc => drop(disc::files(&mut source)),
        Kind::Disk => drop(disk::files(&mut source)),
        Kind::HalfDisk => {}
    }
});
