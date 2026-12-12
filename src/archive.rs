//! Reads ZIP files. Everything in one was chosen by whoever made it, so sizes and positions are only believed when the
//! file really has that much data, and names are never used as paths.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub struct Entry {
    /// Cleaned up for display.
    pub name: String,
    pub locked: bool,
    /// The size it claims to unpack to.
    pub size: u64,
    method: u16,
    /// For the AES kind of lock: its strength.
    aes: Option<u8>,
    /// What the 12th byte of a classic lock must come out as.
    check: u8,
    crc: u32,
    pub packed: u64,
    header: u64,
}

/// Why an archive, or a file in it, could not be read.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    /// It needs a password, or a different one.
    Locked,
    Broken,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Zip,
    SevenZip,
    Rar,
}

/// What an archive really is: Windows and WinRAR go by the contents too, whatever the name says.
pub fn kind(file: &mut File) -> Kind {
    match piece(file, 0, 7).as_deref() {
        Some([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, ..]) => Kind::SevenZip,
        Some(b"Rar!\x1a\x07\x00" | b"Rar!\x1a\x07\x01") => Kind::Rar,
        _ => Kind::Zip,
    }
}

/// A name for display: no control characters, `\` between folders, not longer than 300 letters.
pub fn clean(name: &str) -> String {
    name.chars().take(300).map(|c| if c.is_control() { '?' } else if c == '/' { '\\' } else { c }).collect()
}

const MAX_ENTRIES: usize = 20_000;

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?).into())
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

/// At most `size` bytes from position `at`.
pub fn piece(file: &mut File, at: u64, size: u64) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(at)).ok()?;
    let mut data = Vec::new();
    file.take(size).read_to_end(&mut data).ok()?;
    Some(data)
}

/// The files in a ZIP, from the list at its end: the one Windows Explorer goes by.
pub fn entries(file: &mut File) -> Option<Vec<Entry>> {
    let length = file.metadata().ok()?.len();
    let tail_at = length.saturating_sub(22 + 0xffff); // the end record can be followed by a comment
    let tail = piece(file, tail_at, 22 + 0xffff)?;
    let end = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let (mut size, mut start) = (u32_at(&tail, end + 12)?, u32_at(&tail, end + 16)?);
    if start == 0xffff_ffff || size == 0xffff_ffff {
        // ZIP64: a pointer right before the end record leads to one with room for big numbers.
        let pointer = end.checked_sub(20).filter(|&at| tail[at..].starts_with(b"PK\x06\x07"))?;
        let big = piece(file, u64_at(&tail, pointer + 8)?, 56)?;
        (size, start) = (u64_at(&big, 40)?, u64_at(&big, 48)?);
    }
    let list = piece(file, start, size.min(64 << 20))?;
    let mut entries = Vec::new();
    let mut at = 0;
    while entries.len() < MAX_ENTRIES && list[at..].starts_with(b"PK\x01\x02") {
        let Some((entry, next)) = entry(&list, at) else { break };
        entries.push(entry);
        at = next;
    }
    Some(entries)
}

fn entry(list: &[u8], at: usize) -> Option<(Entry, usize)> {
    let (name_size, extra_size, comment_size) = (u16_at(list, at + 28)?, u16_at(list, at + 30)?, u16_at(list, at + 32)?);
    let extra_at = at + 46 + usize::from(name_size);
    let comment_at = extra_at + usize::from(extra_size);
    let name = String::from_utf8_lossy(list.get(at + 46..extra_at)?);
    let mut extra = list.get(extra_at..comment_at)?;
    let next = comment_at + usize::from(comment_size);
    let (mut packed, mut size, mut header) = (u32_at(list, at + 20)?, u32_at(list, at + 24)?, u32_at(list, at + 42)?);
    let (mut method, mut aes) = (u16_at(list, at + 10)?, None);
    // ZIP64 keeps the numbers that didn't fit in an extra field, in this order.
    while let (Some(kind), Some(length)) = (u16_at(extra, 0), u16_at(extra, 2)) {
        let body = extra.get(4..4 + usize::from(length))?;
        if kind == 1 {
            let mut from = 0;
            for number in [&mut size, &mut packed, &mut header] {
                if *number == 0xffff_ffff {
                    *number = u64_at(body, from)?;
                    from += 8;
                }
            }
        }
        if kind == 0x9901 && method == 99 && body.len() >= 7 {
            (method, aes) = (u16_at(body, 5)?, Some(body[4]));
        }
        extra = &extra[4 + body.len()..];
    }
    let name = clean(&name);
    let flags = u16_at(list, at + 8)?;
    let crc = u32_at(list, at + 16)? as u32;
    // The check comes from the time instead if the checksum was written after the data.
    let check = if flags & 8 != 0 { u16_at(list, at + 12)? >> 8 } else { (crc >> 24) as u16 } as u8;
    Some((Entry { name, locked: flags & 1 != 0, size, method, aes, check, crc, packed, header }, next.min(list.len())))
}

/// The first `max` bytes of a file in the ZIP. None if it is locked, damaged or packed in a rare way.
pub fn read(file: &mut File, entry: &Entry, max: usize) -> Option<Vec<u8>> {
    if entry.locked {
        return None;
    }
    let start = body_at(file, entry)?;
    match entry.method {
        0 => piece(file, start, entry.packed.min(max as u64)),
        // Packing never makes data much bigger, so this is enough for `max` bytes of output.
        8 => crate::unhide::inflate(&piece(file, start, entry.packed.min(max as u64 + max as u64 / 8 + 65_536))?, max),
        _ => None,
    }
}

fn body_at(file: &mut File, entry: &Entry) -> Option<u64> {
    let local = piece(file, entry.header, 30)?;
    let start = entry.header + 30 + u64::from(u16_at(&local, 26)?) + u64::from(u16_at(&local, 28)?);
    local.starts_with(b"PK\x03\x04").then_some(start)
}

/// The packed data of a locked file that unpacks to at most `max` bytes, for `unlock`.
pub fn locked_body(file: &mut File, entry: &Entry, max: usize) -> Option<Vec<u8>> {
    if !entry.locked || entry.size > max as u64 || entry.packed > max as u64 + 65_536 {
        return None;
    }
    let start = body_at(file, entry)?;
    piece(file, start, entry.packed)
}

/// Opens a locked file with a password. None if that isn't the one.
pub fn unlock(entry: &Entry, body: &[u8], password: &str, max: usize) -> Option<Vec<u8>> {
    let packed = match entry.aes {
        Some(strength) => crate::decrypt::zip_aes(password.as_bytes(), strength, body)?,
        None => crate::decrypt::zip_classic(password.as_bytes(), entry.check, body)?,
    };
    let data = match entry.method {
        0 => packed,
        8 => crate::unhide::inflate(&packed, max)?,
        _ => return None,
    };
    (entry.aes.is_some() || crate::decrypt::crc32(&data) == entry.crc).then_some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ZIP with one stored file.
    fn small_zip() -> Vec<u8> {
        let (name, body) = (b"dir/a\nb.txt", b"hello");
        let mut z = b"PK\x03\x04".to_vec();
        z.extend([0; 22]);
        z.extend((name.len() as u16).to_le_bytes());
        z.extend([0; 2]);
        z.extend(name);
        z.extend(body);
        let list = z.len() as u32;
        z.extend(b"PK\x01\x02");
        z.extend([0; 16]);
        z.extend(5u32.to_le_bytes());
        z.extend(5u32.to_le_bytes());
        z.extend((name.len() as u16).to_le_bytes());
        z.extend([0; 16]);
        z.extend(name);
        let size = z.len() as u32 - list;
        z.extend(b"PK\x05\x06");
        z.extend([0; 8]);
        z.extend(size.to_le_bytes());
        z.extend(list.to_le_bytes());
        z.extend([0; 2]);
        z
    }

    #[test]
    fn damaged_7z_and_rar_do_no_harm() {
        let samples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("harness").join("clean");
        let path = std::env::temp_dir().join(format!("fangscan-damaged-{}", std::process::id()));
        for name in ["photos.7z.sample", "docs.rar.sample"] {
            let good = std::fs::read(samples.join(name)).unwrap();
            let open = |data: &[u8]| {
                std::fs::write(&path, data).unwrap();
                let mut file = File::open(&path).unwrap();
                if name.contains("7z") {
                    let list = crate::sevenzip::read(&mut file, None)?;
                    (0..list.folders.len()).try_for_each(|i| list.unpack(&mut file, i, None, 1 << 20).map(drop))?;
                    Ok(list.items.len())
                } else {
                    crate::rar::read(&mut file, None).map(|a| a.items.len())
                }
            };
            assert_eq!(open(&good), Ok(2), "{name}");
            for i in 0..good.len() {
                let mut bad = good.clone();
                for value in [0, 0x7f, 0xff] {
                    bad[i] = value;
                    let _ = open(&bad);
                }
                let _ = open(&good[..i]);
            }
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn damaged_zips_do_no_harm() {
        let path = std::env::temp_dir().join(format!("fangscan-zip-{}", std::process::id()));
        let open = |data: &[u8]| {
            std::fs::write(&path, data).unwrap();
            let mut file = File::open(&path).unwrap();
            let entries = entries(&mut file).unwrap_or_default();
            let bodies: Vec<_> = entries.iter().map(|e| read(&mut file, e, 100)).collect();
            (entries, bodies)
        };
        let good = small_zip();
        let (entries, bodies) = open(&good);
        assert_eq!(entries[0].name, "dir\\a?b.txt", "a line break in a name could fake a line of output");
        assert_eq!(bodies, [Some(b"hello".to_vec())]);
        for i in 0..good.len() {
            let mut bad = good.clone();
            for value in [0, 8, 0xff] {
                bad[i] = value;
                open(&bad);
            }
            open(&good[..i]);
            open(&good[i..]);
        }
        std::fs::remove_file(&path).unwrap();
    }
}
