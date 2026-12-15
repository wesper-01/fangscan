//! Reads disc images (.iso, .img): UDF, and ISO 9660 with or without long names (Joliet). Windows opens these with a
//! double-click, and shows the UDF list if there is one, else the long names, else the short ones. So does this.

use crate::archive::{Source, clean, piece};

/// Instead of a place: nothing was ever written there, so it reads as zeros.
pub const ZEROS: u64 = u64::MAX;

#[derive(Default)]
pub struct File {
    pub name: String,
    pub size: u64,
    /// Where its contents are in the image: (place, size).
    pub parts: Vec<(u64, u64)>,
    /// Or the contents themselves, if they can't be read from one place.
    pub here: Option<Vec<u8>>,
    /// Kept in a way that fangscan can't read.
    pub unreadable: bool,
}

const SECTOR: u64 = 2048;
const MAX_FILES: usize = 50_000;
const MAX_FOLDER: u64 = 16 << 20;

/// All files. None if it is no disc image, or of a kind Windows can't read either. The bool tells that the image has a
/// UDF list that couldn't be read, so Windows may show other files than these.
pub fn files(source: &mut Source) -> Option<(Vec<File>, bool)> {
    let marks: Vec<Vec<u8>> = (16..64).map_while(|s| piece(source, s * SECTOR, 6).filter(|m| m.len() == 6)).collect();
    let has = |name: &[u8]| marks.iter().any(|m| &m[1..] == name);
    let udf = has(b"NSR02") || has(b"NSR03");
    if udf {
        if let Some(files) = read_udf(source) {
            return Some((files, false));
        }
    }
    if !has(b"CD001") {
        return udf.then(|| (Vec::new(), true));
    }
    read_iso(source).map(|files| (files, udf))
}

fn u16_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?).into())
}

fn u32_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?).into())
}

fn letters(raw: &[u8]) -> String {
    String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

// ---------- ISO 9660 ----------

fn read_iso(source: &mut Source) -> Option<Vec<File>> {
    let mut best: Option<(bool, Vec<u8>)> = None;
    for sector in 16..48 {
        let d = piece(source, sector * SECTOR, SECTOR)?;
        if d.get(1..6)? != b"CD001" || d[0] == 255 {
            break;
        }
        let long = d[0] == 2 && matches!(d.get(88..91)?, b"%/@" | b"%/C" | b"%/E");
        if d[0] == 1 && best.is_none() || long {
            best = Some((long, d));
        }
    }
    let (long, main) = best?;
    let root = main.get(156..190)?;
    let mut folders = vec![(String::new(), u32_at(root, 2)?, u32_at(root, 10)?)];
    let mut known = std::collections::HashSet::new();
    let mut files: Vec<File> = Vec::new();
    while let Some((prefix, sector, size)) = folders.pop() {
        if !known.insert(sector) || files.len() >= MAX_FILES {
            continue;
        }
        let list = piece(source, sector * SECTOR, size.min(MAX_FOLDER))?;
        let mut more = false;
        for block in list.chunks(SECTOR as usize) {
            let mut at = 0;
            // A record never crosses into the next sector: the rest of this one is zeros.
            while let Some(record) = block.get(at).filter(|&&l| l > 33).and_then(|&l| block.get(at..at + usize::from(l))) {
                at += record.len();
                let raw = record.get(33..33 + usize::from(record[32])).unwrap_or(&[]);
                if matches!(raw, [0] | [1] | []) {
                    continue; // the folder itself, and the one it is in
                }
                let name = if long { letters(raw) } else { String::from_utf8_lossy(raw).into_owned() };
                let name = clean(&format!("{prefix}{}", name.split_once(';').map_or(name.as_str(), |n| n.0)));
                let (start, size) = (u32_at(record, 2)?, u32_at(record, 10)?);
                if record[25] & 2 != 0 {
                    folders.push((format!("{name}\\"), start, size));
                    continue;
                }
                // Files over 4 GB come in several records.
                if more {
                    if let Some(last) = files.last_mut() {
                        last.size += size;
                        last.parts.push((start * SECTOR, size));
                    }
                } else {
                    files.push(File { name, size, parts: vec![(start * SECTOR, size)], ..File::default() });
                }
                more = record[25] & 0x80 != 0;
            }
        }
    }
    Some(files)
}

// ---------- UDF ----------

struct Udf<'a> {
    source: &'a mut Source,
    block: u64,
    /// By number: where the blocks of each partition are, in order.
    partitions: Vec<Vec<(u64, u64)>>,
}

/// Where the parts of a file are, or the few bytes it holds.
enum Body {
    Parts(Vec<(u64, u64)>),
    Here(Vec<u8>),
}

fn tag(d: &[u8]) -> Option<u64> {
    u16_at(d, 0)
}

fn read_udf(source: &mut Source) -> Option<Vec<File>> {
    let anchor = piece(source, 256 * SECTOR, SECTOR).filter(|d| tag(d) == Some(2))?;
    let (length, start) = (u32_at(&anchor, 16)?, u32_at(&anchor, 20)?);
    let (mut physical, mut volume) = (Vec::new(), None);
    for sector in start..start + (length / SECTOR).min(64) {
        let d = piece(source, sector * SECTOR, SECTOR)?;
        match tag(&d)? {
            5 => physical.push((u16_at(&d, 22)?, u32_at(&d, 188)? * SECTOR, u32_at(&d, 192)? * SECTOR)),
            6 => volume = Some(d),
            8 => break,
            _ => {}
        }
    }
    let volume = volume?;
    let mut udf = Udf { source, block: u32_at(&volume, 212)?, partitions: Vec::new() };
    if udf.block != SECTOR {
        return None;
    }
    let mut maps = volume.get(440..440 + u32_at(&volume, 264)? as usize)?;
    for _ in 0..u32_at(&volume, 268)?.min(8) {
        let map = maps.get(..usize::from(*maps.get(1)?)).filter(|m| m.len() >= 6)?;
        maps = &maps[map.len()..];
        let plain = |number: u64| physical.iter().find(|p| p.0 == number).map(|p| vec![(p.1, p.2)]);
        if map[0] == 1 {
            udf.partitions.push(plain(u16_at(map, 4)?)?);
        } else if map.get(5..28)? == b"*UDF Metadata Partition" {
            // Its blocks are those of a file in the partition it lies on.
            let at = u32_at(map, 40)?;
            udf.partitions.push(plain(u16_at(map, 38)?)?);
            let last = udf.partitions.len() - 1;
            let Body::Parts(parts) = udf.entry(last, at)?.2 else { return None };
            udf.partitions[last] = parts;
        } else {
            return None; // for discs that can be written in pieces
        }
    }
    let set = udf.read_block(u16_at(&volume, 256)? as usize, u32_at(&volume, 252)?).filter(|d| tag(d) == Some(256))?;
    let mut folders = vec![(String::new(), u16_at(&set, 408)? as usize, u32_at(&set, 404)?)];
    let mut known = std::collections::HashSet::new();
    let mut files = Vec::new();
    while let Some((prefix, partition, at)) = folders.pop() {
        if !known.insert((partition, at)) || files.len() >= MAX_FILES {
            continue;
        }
        let (_, size, body) = udf.entry(partition, at)?;
        let list = match body {
            Body::Here(list) => list,
            Body::Parts(parts) => {
                let mut list = Vec::new();
                for (start, length) in parts {
                    list.extend(piece(udf.source, start, length.min(MAX_FOLDER - list.len() as u64))?);
                }
                list.truncate(size as usize);
                list
            }
        };
        let mut rest = list.as_slice();
        while rest.len() >= 38 {
            if tag(rest) != Some(257) {
                return None;
            }
            let (kind, name_size, own_size) = (rest[18], usize::from(rest[19]), u16_at(rest, 36)? as usize);
            let (inside, at) = (u16_at(rest, 28)? as usize, u32_at(rest, 24)?);
            let name = rest.get(38 + own_size..38 + own_size + name_size)?;
            rest = rest.get((38 + own_size + name_size).next_multiple_of(4)..).unwrap_or(&[]);
            if kind & 0x0c != 0 || name.is_empty() {
                continue; // deleted, or the folder this one is in
            }
            let name = if name[0] == 16 { letters(&name[1..]) } else { name[1..].iter().map(|&b| char::from(b)).collect() };
            let name = clean(&format!("{prefix}{name}"));
            if kind & 2 != 0 {
                folders.push((format!("{name}\\"), inside, at));
            } else if let Some((place, size, body)) = udf.entry(inside, at) {
                let parts = match body {
                    Body::Parts(parts) => parts,
                    Body::Here(bytes) => vec![(place, bytes.len() as u64)],
                };
                files.push(File { name, size, parts, ..File::default() });
            }
        }
    }
    Some(files)
}

impl Udf<'_> {
    fn place(&self, partition: usize, block: u64) -> Option<u64> {
        let mut at = block * self.block;
        for &(start, size) in self.partitions.get(partition)? {
            if at < size {
                return Some(start + at);
            }
            at -= size;
        }
        None
    }

    fn read_block(&mut self, partition: usize, block: u64) -> Option<Vec<u8>> {
        let at = self.place(partition, block)?;
        piece(self.source, at, self.block)
    }

    /// The description of a file: where contents that are kept in it start, its size, and its contents.
    fn entry(&mut self, partition: usize, block: u64) -> Option<(u64, u64, Body)> {
        let place = self.place(partition, block)?;
        let d = piece(self.source, place, self.block)?;
        let head = match tag(&d)? {
            261 => 176,
            266 => 216,
            _ => return None,
        };
        let size = u64::from_le_bytes(d.get(56..64)?.try_into().ok()?);
        let from = head + u32_at(&d, head - 8)? as usize;
        let list = d.get(from..from + u32_at(&d, head - 4)? as usize)?;
        let step = match u16_at(&d, 34)? & 7 {
            0 => 8,
            1 => 16,
            3 => return Some((place + from as u64, size, Body::Here(list.to_vec()))),
            _ => return None,
        };
        let (mut parts, mut left) = (Vec::new(), size);
        for part in list.chunks_exact(step) {
            let (length, at) = (u32_at(part, 0)?, u32_at(part, 4)?);
            if length >> 30 == 3 {
                return None; // the list goes on elsewhere, which only huge scattered files need
            }
            let length = (length & 0x3fff_ffff).min(left);
            if length == 0 {
                break;
            }
            let partition = if step == 16 { u16_at(part, 8)? as usize } else { partition };
            parts.push((self.place(partition, at)?, length));
            left -= length;
        }
        Some((place, size, Body::Parts(parts)))
    }
}
