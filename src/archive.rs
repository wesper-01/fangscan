//! Reads ZIP files. Everything in one was chosen by whoever made it, so sizes and positions are only believed when the
//! file really has that much data, and names are never used as paths.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub struct Entry {
    /// Cleaned up for display: no control characters, `\` between folders, not longer than 300 letters.
    pub name: String,
    pub locked: bool,
    /// The size it claims to unpack to.
    pub size: u64,
    method: u16,
    packed: u64,
    header: u64,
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
fn piece(file: &mut File, at: u64, size: u64) -> Option<Vec<u8>> {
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
        extra = &extra[4 + body.len()..];
    }
    let name = name.chars().take(300).map(|c| if c.is_control() { '?' } else if c == '/' { '\\' } else { c }).collect();
    let locked = u16_at(list, at + 8)? & 1 != 0;
    Some((Entry { name, locked, size, method: u16_at(list, at + 10)?, packed, header }, next.min(list.len())))
}

/// The first `max` bytes of a file in the ZIP. None if it is locked, damaged or packed in a rare way.
pub fn read(file: &mut File, entry: &Entry, max: usize) -> Option<Vec<u8>> {
    if entry.locked {
        return None;
    }
    let local = piece(file, entry.header, 30)?;
    if !local.starts_with(b"PK\x03\x04") {
        return None;
    }
    let start = entry.header + 30 + u64::from(u16_at(&local, 26)?) + u64::from(u16_at(&local, 28)?);
    match entry.method {
        0 => piece(file, start, entry.packed.min(max as u64)),
        // Packing never makes data much bigger, so this is enough for `max` bytes of output.
        8 => crate::unhide::inflate(&piece(file, start, entry.packed.min(max as u64 + max as u64 / 8 + 65_536))?, max),
        _ => None,
    }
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
