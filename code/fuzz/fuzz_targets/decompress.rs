//! The decompressors on raw input: Deflate, Deflate64, BZip2, LZMA, PPMd and RAR. The first bytes choose the method
//! and its settings, the rest is the packed data.
#![no_main]

use libfuzzer_sys::fuzz_target;
use parsers::{ppmd, sevenzip, unhide, unrar};

fuzz_target!(|data: &[u8]| {
    let Some((&[method, a, b, c, d, e], packed)) = data.split_first_chunk::<6>() else { return };
    let settings = [a, b, c, d, e];
    // What the archive claims the unpacked size is: up to 1 MB, so a run stays fast.
    let size = u32::from_le_bytes([a, b, c, 0]) as usize % (1 << 20);
    match method % 6 {
        0 => drop(unhide::inflate(packed, size)),
        1 => drop(unhide::inflate_as(packed, size, true)),
        2 => drop(ppmd::bzip2(packed, size)),
        3 => drop(sevenzip::lzma(&settings, packed, size)),
        4 => drop(ppmd::ppmd(&settings, packed, size)),
        _ => drop(unrar::Unpacker::default().unpack(packed, size, 1 << 20, e & 1 == 1)),
    }
});
