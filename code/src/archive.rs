//! Reads ZIP files. Everything in one was chosen by whoever made it, so sizes and positions are only believed when the
//! file really has that much data, and names are never used as paths.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// An archive, which can be split over several files. They are read as if they were one.
pub struct Source {
    files: Vec<File>,
    /// Where each file starts, and at the end where the last one stops.
    pub starts: Vec<u64>,
    /// For a virtual disk: where its blocks are. Places are then those on the disk.
    blocks: Option<crate::disk::Blocks>,
}

impl Source {
    pub fn open(paths: &[PathBuf]) -> Option<Source> {
        let mut source = Source { files: Vec::new(), starts: vec![0], blocks: None };
        for path in paths {
            let file = File::open(path).ok()?;
            source.starts.push(source.length() + file.metadata().ok()?.len());
            source.files.push(file);
        }
        Some(source)
    }

    pub fn length(&self) -> u64 {
        self.blocks.as_ref().map_or(*self.starts.last().unwrap(), |b| b.length)
    }
}

/// All files of the split archive that `path` is a part of, in order, as far as they are there. Just `path` if it isn't.
pub fn parts(path: &Path) -> Vec<PathBuf> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let low = name.to_ascii_lowercase();
    let there = |names: &mut dyn Iterator<Item = String>| names.map(|n| path.with_file_name(n)).take_while(|p| p.exists()).take(1000).collect::<Vec<_>>();
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (stem, ext) = low.rsplit_once('.').unwrap_or((&low, ""));
    let kept = &name[..stem.len()];
    let found = if ext.len() == 3 && number(ext) {
        there(&mut (1..).map(|i| format!("{kept}.{i:03}"))) // a.7z.001
    } else if let Some((first, digits)) = stem.rsplit_once(".part").filter(|p| ext == "rar" && number(p.1)) {
        let (first, width) = (&name[..first.len()], digits.len());
        there(&mut (1..).map(|i| format!("{first}.part{i:0width$}.rar"))) // a.part1.rar
    } else if ext == "rar" || ext.starts_with('r') && number(&ext[1..]) && ext.len() == 3 {
        let more = (0..).map(|i| format!("{kept}.{}{:02}", char::from(b'r' + (i / 100).min(8) as u8), i % 100));
        there(&mut std::iter::once(format!("{kept}.rar")).chain(more)) // a.rar, a.r00
    } else if ext == "zip" || ext.starts_with('z') && number(&ext[1..]) && ext.len() == 3 {
        let mut all = there(&mut (1..).map(|i| format!("{kept}.z{i:02}"))); // a.z01, and a.zip last
        all.extend(there(&mut std::iter::once(format!("{kept}.zip"))));
        all
    } else {
        Vec::new()
    };
    // A part that isn't reached from the first one is on its own.
    if found.iter().any(|p| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(&name))) { found } else { vec![path.to_path_buf()] }
}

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
    Disc,
    Cab,
    Disk,
    /// A virtual disk that only holds the changes to another one.
    HalfDisk,
}

/// What an archive really is: Windows and WinRAR go by the contents too, whatever the name says.
pub fn kind(file: &mut Source) -> Kind {
    if piece(file, 16 * 2048 + 1, 5).is_some_and(|d| [b"CD001", b"BEA01"].iter().any(|m| d == *m)) {
        return Kind::Disc;
    }
    match crate::disk::blocks(file) {
        Some(Ok(blocks)) => {
            file.blocks = Some(blocks);
            return Kind::Disk;
        }
        Some(Err(())) => return Kind::HalfDisk,
        None => {}
    }
    match piece(file, 0, 7).as_deref() {
        Some([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, ..]) => Kind::SevenZip,
        Some([b'M', b'S', b'C', b'F', ..]) => Kind::Cab,
        Some(b"Rar!\x1a\x07\x00" | b"Rar!\x1a\x07\x01") => Kind::Rar,
        Some(start) if !start.starts_with(b"PK") && piece(file, 510, 2).as_deref() == Some(&[0x55, 0xaa]) => Kind::Disk,
        _ => Kind::Zip,
    }
}

/// A name for display: no control characters, `\` between folders, not longer than 300 letters.
pub fn clean(name: &str) -> String {
    name.chars()
        .take(300)
        .map(|c| {
            if c.is_control() {
                '?'
            } else if c == '/' {
                '\\'
            } else {
                c
            }
        })
        .collect()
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
pub fn piece(source: &mut Source, mut at: u64, size: u64) -> Option<Vec<u8>> {
    if let Some(blocks) = source.blocks.take() {
        let data = disk_piece(source, &blocks, at, size.min(blocks.length.saturating_sub(at)));
        source.blocks = Some(blocks);
        return data;
    }
    let mut data = Vec::new();
    while (data.len() as u64) < size && at < source.length() {
        let i = source.starts.partition_point(|&s| s <= at) - 1;
        let file = &mut source.files[i];
        file.seek(SeekFrom::Start(at - source.starts[i])).ok()?;
        let wanted = (size - data.len() as u64).min(source.starts[i + 1] - at);
        let read = file.take(wanted).read_to_end(&mut data).ok()?;
        if read == 0 {
            break; // it has become shorter
        }
        at += read as u64;
    }
    Some(data)
}

fn disk_piece(source: &mut Source, blocks: &crate::disk::Blocks, mut at: u64, mut size: u64) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    while size > 0 {
        let inside = at % blocks.size;
        let part = size.min(blocks.size - inside);
        match blocks.at.get((at / blocks.size) as usize) {
            Some(&crate::disc::ZEROS) => data.resize(data.len() + part as usize, 0),
            Some(&start) => data.extend(piece(source, start.checked_add(inside)?, part).filter(|d| d.len() as u64 == part)?),
            None => break,
        }
        at += part;
        size -= part;
    }
    Some(data)
}

/// The files in a ZIP, from the list at its end: the one Windows Explorer goes by.
pub fn entries(file: &mut Source) -> Option<Vec<Entry>> {
    let length = file.length();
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
    // In a split ZIP, places count from the start of one of its parts.
    let part = |number: Option<u16>| number.and_then(|n| file.starts.get(usize::from(n))).copied().filter(|_| file.starts.len() > 2).unwrap_or(0);
    start = start.checked_add(part(u16_at(&tail, end + 6)))?;
    let offsets: Vec<u64> = file.starts.clone();
    let list = piece(file, start, size.min(64 << 20))?;
    let mut entries = Vec::new();
    let mut at = 0;
    while entries.len() < MAX_ENTRIES && list[at..].starts_with(b"PK\x01\x02") {
        let Some((mut entry, next)) = entry(&list, at) else { break };
        if offsets.len() > 2 {
            entry.header = entry.header.saturating_add(u16_at(&list, at + 34).and_then(|n| offsets.get(usize::from(n))).copied().unwrap_or(0));
        }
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
pub fn read(file: &mut Source, entry: &Entry, max: usize) -> Option<Vec<u8>> {
    if entry.locked {
        return None;
    }
    let start = body_at(file, entry)?;
    match entry.method {
        0 => piece(file, start, entry.packed.min(max as u64)),
        // Packing never makes data much bigger, so this is enough for `max` bytes of output.
        _ => unpack(entry, &piece(file, start, entry.packed.min(max as u64 + max as u64 / 8 + 65_536))?, max),
    }
}

/// The rare ways of packing are whole or not at all, so for those `max` has to be at least the size of the file.
fn unpack(entry: &Entry, packed: &[u8], max: usize) -> Option<Vec<u8>> {
    match entry.method {
        8 | 9 => crate::unhide::inflate_as(packed, max, entry.method == 9),
        12 if entry.size <= max as u64 => crate::ppmd::bzip2(packed, max),
        // In front: the version (2 bytes), the size of the settings (2), and the settings.
        14 if entry.size <= max as u64 => crate::sevenzip::lzma(packed.get(4..9)?, packed.get(9..)?, entry.size as usize),
        _ => None,
    }
}

fn body_at(file: &mut Source, entry: &Entry) -> Option<u64> {
    let local = piece(file, entry.header, 30)?;
    let start = entry.header + 30 + u64::from(u16_at(&local, 26)?) + u64::from(u16_at(&local, 28)?);
    local.starts_with(b"PK\x03\x04").then_some(start)
}

/// The packed data of a locked file that unpacks to at most `max` bytes, for `unlock`.
pub fn locked_body(file: &mut Source, entry: &Entry, max: usize) -> Option<Vec<u8>> {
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
        _ => unpack(entry, &packed, max)?,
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
            let open = |data: &[u8]| -> Result<usize, Fault> {
                std::fs::write(&path, data).unwrap();
                let mut file = Source::open(std::slice::from_ref(&path)).unwrap();
                if name.contains("7z") {
                    let list = crate::sevenzip::read(&mut file, None)?;
                    (0..list.folders.len()).try_for_each(|i| list.unpack(&mut file, i, None, 1 << 20).map(drop))?;
                    Ok(list.items.len())
                } else {
                    let list = crate::rar::read(&mut file, None)?;
                    let mut seen = 0;
                    list.unpack(&mut file, &vec![true; list.items.len()], None, crate::worker::tar, std::time::Duration::from_secs(5), &mut |_, _| seen += 1);
                    Ok(seen)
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
    fn damaged_discs_do_no_harm() {
        let good = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("harness/clean/photos.iso.sample")).unwrap();
        let path = std::env::temp_dir().join(format!("fangscan-disc-{}", std::process::id()));
        let open = |data: &[u8]| {
            std::fs::write(&path, data).unwrap();
            let mut source = Source::open(std::slice::from_ref(&path)).unwrap();
            crate::disc::files(&mut source).map(|(files, _)| files.into_iter().map(|f| f.name).collect::<Vec<_>>())
        };
        assert_eq!(open(&good).unwrap(), ["beach.jpg", "notes.txt"]);
        let mut bad = good.clone();
        for i in (0..good.len()).filter(|&i| good[i] != 0).take(1500) {
            for value in [1, 0xff] {
                bad[i] = value;
                open(&bad);
            }
            bad[i] = good[i];
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn finds_all_parts_of_a_split_archive() {
        let dir = std::env::temp_dir().join(format!("fangscan-parts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sets: [&[&str]; 4] =
            [&["a.7z.001", "a.7z.002"], &["B.part1.rar", "B.part2.rar", "B.part3.rar"], &["c.rar", "c.r00", "c.r01"], &["d.z01", "d.z02", "d.zip"]];
        for name in sets.iter().flat_map(|s| *s).chain(&["B.part5.rar", "e.zip"]) {
            std::fs::write(dir.join(name), name).unwrap();
        }
        let found = |name: &str| parts(&dir.join(name)).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>();
        for set in sets {
            for part in set {
                assert_eq!(found(part), set);
            }
        }
        assert_eq!(found("B.part5.rar"), ["B.part5.rar"], "part 4 is missing");
        assert_eq!(found("e.zip"), ["e.zip"]);
        // Reading goes on from one part to the next.
        let mut source = Source::open(&parts(&dir.join("a.7z.002"))).unwrap();
        assert_eq!(piece(&mut source, 6, 4).unwrap(), b"01a.");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn damaged_zips_do_no_harm() {
        let path = std::env::temp_dir().join(format!("fangscan-zip-{}", std::process::id()));
        let open = |data: &[u8]| {
            std::fs::write(&path, data).unwrap();
            let mut file = Source::open(std::slice::from_ref(&path)).unwrap();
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
