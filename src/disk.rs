//! Reads virtual disks (.vhd, .vhdx) and raw disk images. Windows opens the first two with a double-click, like a USB
//! stick. First the blocks are put in order, then the file system on them is read: NTFS, FAT or exFAT.

use crate::archive::{Source, clean, piece};
use crate::disc::{File, ZEROS};
use std::collections::{HashMap, HashSet};

/// Where each block of a virtual disk is in its file.
pub struct Blocks {
    /// How big the disk is, and its blocks.
    pub length: u64,
    pub size: u64,
    /// `ZEROS` for blocks that were never written to.
    pub at: Vec<u64>,
}

const MAX_FILES: usize = 100_000;
const MAX_LIST: u64 = 64 << 20;

fn le(d: &[u8], at: usize, size: usize) -> Option<u64> {
    Some(d.get(at..at + size)?.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b)))
}

fn be(d: &[u8], at: usize, size: usize) -> Option<u64> {
    Some(d.get(at..at + size)?.iter().fold(0, |n, &b| n << 8 | u64::from(b)))
}

/// The blocks of a virtual disk, or None if this isn't one. Err if it is one that builds on another file.
pub fn blocks(source: &mut Source) -> Option<Result<Blocks, ()>> {
    let end = source.length();
    if piece(source, 0, 8)? == b"vhdxfile" {
        return Some(vhdx(source).ok_or(()));
    }
    let foot = piece(source, end.checked_sub(512)?, 512).filter(|f| f.starts_with(b"conectix"))?;
    Some(vhd(source, &foot, end - 512).ok_or(()))
}

fn vhd(source: &mut Source, foot: &[u8], end: u64) -> Option<Blocks> {
    let length = be(foot, 48, 8)?;
    match be(foot, 60, 4)? {
        2 => Some(Blocks { length: length.min(end), size: end.max(1), at: vec![0] }),
        3 => {
            let head = piece(source, be(foot, 16, 8)?, 1024).filter(|h| h.starts_with(b"cxsparse"))?;
            let (table, count, size) = (be(&head, 16, 8)?, be(&head, 28, 4)?, be(&head, 32, 4)?);
            if !size.is_power_of_two() || size < 4096 || count > 1 << 24 {
                return None;
            }
            // In front of each block is a map of the sectors in use.
            let map = (size / 512 / 8).next_multiple_of(512);
            let table = piece(source, table, count * 4)?;
            let at = table.chunks_exact(4).map(|e| be(e, 0, 4).filter(|&s| s != 0xffff_ffff).map_or(ZEROS, |s| s * 512 + map)).collect();
            Some(Blocks { length, size, at })
        }
        _ => None,
    }
}

fn vhdx(source: &mut Source) -> Option<Blocks> {
    const BAT: [u8; 4] = [0x66, 0x77, 0xc2, 0x2d];
    const ABOUT: [u8; 4] = [0x06, 0xa2, 0x7c, 0x8b];
    let regions = piece(source, 192 << 10, 64 << 10).filter(|r| r.starts_with(b"regi"))?;
    let region = |id: [u8; 4]| {
        (0..le(&regions, 8, 4)?.min(2047) as usize)
            .map(|i| 16 + i * 32)
            .find(|&at| regions.get(at..at + 4) == Some(&id))
            .and_then(|at| Some((le(&regions, at + 16, 8)?, le(&regions, at + 24, 4)?)))
    };
    let (table_at, table_size) = region(BAT)?;
    let about = piece(source, region(ABOUT)?.0, 1 << 20).filter(|a| a.starts_with(b"metadata"))?;
    let item = |id: [u8; 4]| {
        (0..le(&about, 10, 2)?.min(2047) as usize)
            .map(|i| 32 + i * 32)
            .find(|&at| about.get(at..at + 4) == Some(&id))
            .and_then(|at| le(&about, at + 16, 4))
            .map(|at| at as usize)
    };
    let settings = item([0x37, 0x67, 0xa1, 0xca])?;
    let length = le(&about, item([0x24, 0x42, 0xa5, 0x2f])?, 8)?;
    let sector = le(&about, item([0x1d, 0xbf, 0x41, 0x81])?, 4)?;
    let size = le(&about, settings, 4)?;
    if le(&about, settings + 4, 4)? & 2 != 0 || !size.is_power_of_two() || size < 1 << 20 || ![512, 4096].contains(&sector) {
        return None; // only the changes to another disk
    }
    // After so many blocks, the table has an entry that is for something else.
    let group = (sector << 23) / size;
    let count = length.div_ceil(size);
    if count > 1 << 24 {
        return None;
    }
    let table = piece(source, table_at, table_size.min(MAX_LIST * 2))?;
    let entry = |i: u64| le(&table, (i + i / group) as usize * 8, 8);
    let at = (0..count).map(|i| entry(i).filter(|e| matches!(e & 7, 6 | 7)).map_or(ZEROS, |e| e & !0xf_ffff)).collect();
    Some(Blocks { length, size, at })
}

// ---------- partitions ----------

/// All files on the disk. None if there is no file system on it that Windows reads.
pub fn files(source: &mut Source) -> Option<Vec<File>> {
    let first = piece(source, 0, 512)?;
    let mut starts = Vec::new();
    if !known(&first) && first.get(510..512) == Some(&[0x55, 0xaa]) {
        for entry in first[446..510].chunks_exact(16) {
            match entry[4] {
                0 => {}
                0xee => {
                    // A list of its own, on disks of the last twenty years. Its start depends on the size of a sector.
                    for sector in [512, 4096] {
                        let head = piece(source, sector, 512)?;
                        if !head.starts_with(b"EFI PART") {
                            continue;
                        }
                        let (at, count, size) = (le(&head, 72, 8)?, le(&head, 80, 4)?.min(256), le(&head, 84, 4)?.clamp(128, 4096));
                        let list = piece(source, at.checked_mul(sector)?, count * size)?;
                        starts.extend(list.chunks_exact(size as usize).filter(|e| e[..16] != [0; 16]).filter_map(|e| le(e, 32, 8)?.checked_mul(sector)));
                        break;
                    }
                }
                _ => starts.push(le(entry, 8, 4)? * 512),
            }
        }
    } else {
        starts.push(0);
    }
    let (mut all, mut readable) = (Vec::new(), false);
    for start in starts {
        let Some(boot) = piece(source, start, 512).filter(|b| known(b)) else { continue };
        let files = match &boot[3..11] {
            b"NTFS    " => ntfs(source, start, &boot),
            b"EXFAT   " => exfat(source, start, &boot),
            _ => fat(source, start, &boot),
        };
        readable |= files.is_some();
        all.extend(files.unwrap_or_default());
    }
    readable.then_some(all)
}

/// Whether a file system starts with this.
fn known(boot: &[u8]) -> bool {
    boot.len() == 512
        && boot[510..] == [0x55, 0xaa]
        && (boot[3..11] == *b"NTFS    "
            || boot[3..11] == *b"EXFAT   "
            || matches!(boot[0], 0xeb | 0xe9) && matches!(boot[11..13], [0, 2 | 4 | 8 | 16]) && boot[13].is_power_of_two() && matches!(boot[16], 1 | 2))
}

// ---------- FAT and exFAT ----------

/// The table that tells which cluster follows which.
struct Chains {
    table: Vec<u8>,
    bits: usize,
    /// Where cluster number 0 would be, and the size of one.
    base: u64,
    cluster: u64,
    count: u64,
}

impl Chains {
    fn next(&self, cluster: u64) -> Option<u64> {
        let at = cluster as usize * self.bits / 8;
        let value = match self.bits {
            12 => le(&self.table, at, 2)? >> (cluster % 2 * 4) & 0xfff,
            16 => le(&self.table, at, 2)?,
            _ => le(&self.table, at, 4)? & 0x0fff_ffff,
        };
        (2..self.count + 2).contains(&value).then_some(value)
    }

    /// Where a file is. `straight`: its clusters follow each other, and the table says nothing about them.
    fn parts(&self, first: u64, size: u64, straight: bool) -> Vec<(u64, u64)> {
        let (mut parts, mut left, mut at): (Vec<(u64, u64)>, _, _) = (Vec::new(), size, Some(first).filter(|f| (2..self.count + 2).contains(f)));
        if straight {
            return at.map(|f| (self.base + f * self.cluster, size)).into_iter().collect();
        }
        let mut steps = 0;
        while let Some(cluster) = at.filter(|_| left > 0 && steps <= self.count) {
            let (start, length) = (self.base + cluster * self.cluster, left.min(self.cluster));
            match parts.last_mut() {
                Some(last) if last.0 + last.1 == start => last.1 += length,
                _ => parts.push((start, length)),
            }
            left -= length;
            steps += 1;
            at = self.next(cluster);
        }
        parts
    }
}

fn gather(source: &mut Source, parts: &[(u64, u64)]) -> Vec<u8> {
    let mut data = Vec::new();
    for &(at, size) in parts {
        data.extend(piece(source, at, size.min(MAX_LIST - data.len() as u64)).unwrap_or_default());
    }
    data
}

fn utf16(raw: &[u8]) -> String {
    let letters: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&letters)
}

fn fat(source: &mut Source, start: u64, boot: &[u8]) -> Option<Vec<File>> {
    let sector = le(boot, 11, 2)?;
    let (cluster, reserved, tables, roots) = (u64::from(boot[13]) * sector, le(boot, 14, 2)?, u64::from(boot[16]), le(boot, 17, 2)?);
    let either = |short: usize, long: usize| le(boot, short, 2).filter(|&n| n > 0).or_else(|| le(boot, long, 4));
    let (total, table) = (either(19, 32)?, either(22, 36)?);
    let root_at = start + (reserved + tables * table) * sector;
    let data_at = root_at + (roots * 32).next_multiple_of(sector);
    let count = (start + total * sector).checked_sub(data_at)? / cluster;
    let bits = if count < 4085 {
        12
    } else if count < 65525 {
        16
    } else {
        32
    };
    let chains = Chains {
        table: piece(source, start + reserved * sector, (table * sector).min(MAX_LIST * 4))?,
        bits,
        base: data_at.checked_sub(2 * cluster)?,
        cluster,
        count,
    };
    let root = if bits == 32 { chains.parts(le(boot, 44, 4)?, MAX_LIST, false) } else { vec![(root_at, roots * 32)] };
    let (mut folders, mut seen, mut files) = (vec![(String::new(), root)], HashSet::new(), Vec::new());
    while let Some((prefix, parts)) = folders.pop() {
        let mut long: Vec<u8> = Vec::new();
        for e in gather(source, &parts).chunks_exact(32) {
            if e[0] == 0 || files.len() >= MAX_FILES {
                break;
            }
            if e[0] == 0xe5 {
                long.clear(); // deleted
                continue;
            }
            if e[11] & 0x3f == 0x0f {
                // A long name comes first, in pieces from the last to the first.
                long.splice(0..0, [&e[1..11], &e[14..26], &e[28..32]].concat());
                continue;
            }
            let name = std::mem::take(&mut long);
            if e[11] & 8 != 0 || e[0] == b'.' {
                continue; // the name of the disk, or this folder and the one it is in
            }
            // Short names are in capitals, with a note if they should be shown small.
            let short = |raw: &[u8], small: bool| {
                raw.iter()
                    .map(|&b| {
                        if b >= 128 {
                            '_'
                        } else if small {
                            char::from(b).to_ascii_lowercase()
                        } else {
                            char::from(b)
                        }
                    })
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            };
            let name = if name.is_empty() {
                format!("{}.{}", short(&e[..8], e[12] & 8 != 0), short(&e[8..11], e[12] & 16 != 0)).trim_end_matches('.').to_string()
            } else {
                utf16(&name)
            };
            let name = clean(&format!("{prefix}{name}"));
            let first = le(e, 20, 2)? << 16 & if bits == 32 { !0 } else { 0 } | le(e, 26, 2)?;
            if e[11] & 0x10 != 0 {
                if seen.insert(first) {
                    folders.push((format!("{name}\\"), chains.parts(first, MAX_LIST, false)));
                }
            } else {
                let size = le(e, 28, 4)?;
                files.push(File { name, size, parts: chains.parts(first, size, false), ..File::default() });
            }
        }
    }
    Some(files)
}

fn exfat(source: &mut Source, start: u64, boot: &[u8]) -> Option<Vec<File>> {
    let sector = 1u64 << boot[108].min(12);
    let cluster = sector << boot[109].min(25);
    let table = piece(source, start + le(boot, 80, 4)? * sector, (le(boot, 84, 4)? * sector).min(MAX_LIST * 4))?;
    let chains = Chains { table, bits: 32, base: (start + le(boot, 88, 4)? * sector).checked_sub(2 * cluster)?, cluster, count: le(boot, 92, 4)? };
    let (mut folders, mut seen, mut files) = (vec![(String::new(), chains.parts(le(boot, 96, 4)?, MAX_LIST, false))], HashSet::new(), Vec::new());
    while let Some((prefix, parts)) = folders.pop() {
        let list = gather(source, &parts);
        let mut entries = list.chunks_exact(32);
        while let Some(e) = entries.next() {
            if e[0] == 0 || files.len() >= MAX_FILES {
                break;
            }
            if e[0] != 0x85 {
                continue;
            }
            // A file takes several entries: this one, where it is, and its name in pieces.
            let (mut place, mut name) = (None, Vec::new());
            for _ in 0..e[1] {
                let Some(more) = entries.next() else { break };
                match more[0] {
                    0xc0 => place = Some((le(more, 20, 4)?, le(more, 24, 8)?, more[1] & 2 != 0, usize::from(more[3]))),
                    0xc1 => name.extend(&more[2..]),
                    _ => {}
                }
            }
            let Some((first, size, straight, letters)) = place else { continue };
            let name = clean(&format!("{prefix}{}", utf16(&name[..name.len().min(letters * 2)])));
            if e[4] & 0x10 != 0 {
                if seen.insert(first) {
                    folders.push((format!("{name}\\"), chains.parts(first, size, straight)));
                }
            } else {
                files.push(File { name, size, parts: chains.parts(first, size, straight), ..File::default() });
            }
        }
    }
    Some(files)
}

// ---------- NTFS ----------

/// What the list of files says about one, gathered from all its entries.
#[derive(Default)]
struct Entry {
    name: String,
    folder: u64,
    size: u64,
    is_folder: bool,
    /// Contents small enough to be kept in the list itself.
    here: Option<Vec<u8>>,
    /// Pieces of a bigger one: (which cluster of the file they start with, where they are).
    runs: Vec<(u64, Vec<(u64, u64)>)>,
    unreadable: bool,
}

/// Where the contents are: pairs of a length and how far from the one before, in as few bytes as possible.
fn runs(mut d: &[u8], start: u64, cluster: u64) -> Option<Vec<(u64, u64)>> {
    let (mut parts, mut at) = (Vec::new(), 0i64);
    while let Some((&head, rest)) = d.split_first().filter(|(h, _)| **h != 0) {
        let (a, b) = (usize::from(head & 15), usize::from(head >> 4));
        if a > 8 || b > 8 {
            return None;
        }
        let length = le(rest, 0, a)?.checked_mul(cluster)?;
        if b == 0 {
            parts.push((ZEROS, length));
        } else {
            let shift = 64 - 8 * b as u32;
            at = at.checked_add((le(rest, a, b)? << shift) as i64 >> shift)?;
            parts.push((u64::try_from(at).ok()?.checked_mul(cluster)?.checked_add(start)?, length));
        }
        d = rest.get(a + b..)?;
    }
    Some(parts)
}

fn ntfs(source: &mut Source, start: u64, boot: &[u8]) -> Option<Vec<File>> {
    let sector = le(boot, 11, 2)?;
    let per_cluster = if boot[13] > 128 { 1u64.checked_shl(256 - u32::from(boot[13]))? } else { boot[13].into() };
    let cluster = sector * per_cluster;
    let record = match boot[64] as i8 {
        n if n > 0 => n as u64 * cluster,
        n => 1u64.checked_shl(u32::from(n.unsigned_abs()))?,
    };
    if !(512..=65536).contains(&record) || !(512..=2 << 20).contains(&cluster) {
        return None;
    }
    let first = start + le(boot, 48, 8)?.checked_mul(cluster)?;
    let mut entries: HashMap<u64, Entry> = HashMap::new();
    // The list is a file itself, and its first entry is about that.
    let own = piece(source, first, record)?;
    read_record(&own, 0, start, cluster, &mut entries)?;
    let list = entries.remove(&0)?;
    let mut number = 0u64;
    for &(at, length) in list.runs.iter().flat_map(|r| &r.1) {
        for part in 0..length / (record * 1024) + 1 {
            let from = part * record * 1024;
            let many = piece(source, at + from, (record * 1024).min(length - from))?;
            for one in many.chunks_exact(record as usize) {
                let _ = read_record(one, number, start, cluster, &mut entries);
                number += 1;
            }
            if entries.len() > MAX_FILES * 2 {
                return None;
            }
        }
    }
    let mut files = Vec::new();
    for (&number, e) in &entries {
        // The first ones are the file system's own.
        if e.is_folder || number < 24 || e.name.is_empty() || files.len() >= MAX_FILES {
            continue;
        }
        let (mut name, mut folder, mut steps) = (e.name.clone(), e.folder, 0);
        while folder != 5 && steps < 100 {
            let Some(up) = entries.get(&folder).filter(|u| u.is_folder) else { break };
            name = format!("{}\\{name}", up.name);
            (folder, steps) = (up.folder, steps + 1);
        }
        if name.starts_with("$Extend\\") {
            continue;
        }
        let mut pieces: Vec<_> = e.runs.iter().collect();
        pieces.sort_by_key(|r| r.0);
        let (mut left, mut parts) = (e.size, Vec::new());
        for &(at, length) in pieces.iter().flat_map(|r| &r.1) {
            parts.push((at, length.min(left)));
            left -= length.min(left);
        }
        files.push(File { name: clean(&name), size: e.size, parts, here: e.here.clone(), unreadable: e.unreadable || left > 0 && e.here.is_none() });
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Some(files)
}

fn read_record(raw: &[u8], number: u64, start: u64, cluster: u64, entries: &mut HashMap<u64, Entry>) -> Option<()> {
    if !raw.starts_with(b"FILE") || le(raw, 22, 2)? & 1 == 0 {
        return None; // never used, or deleted
    }
    // The last two bytes of every 512 were swapped for a mark, to notice half-written entries. The real ones are in a table.
    let mut d = raw.to_vec();
    let (table, count) = (le(raw, 4, 2)? as usize, le(raw, 6, 2)? as usize);
    for i in 1..count {
        let real = raw.get(table + i * 2..table + i * 2 + 2)?;
        d.get_mut(i * 512 - 2..i * 512)?.copy_from_slice(real);
    }
    let base = le(&d, 32, 6)?;
    let entry = entries.entry(if base == 0 { number } else { base }).or_default();
    entry.is_folder |= base == 0 && le(&d, 22, 2)? & 2 != 0;
    let mut at = le(&d, 20, 2)? as usize;
    while let Some(kind) = le(&d, at, 4).filter(|&k| k != 0xffff_ffff) {
        let length = le(&d, at + 4, 4)? as usize;
        let a = d.get(at..at + length).filter(|a| a.len() >= 24)?;
        at += length;
        let own = a[8] == 0;
        let here = || a.get(le(a, 20, 2)? as usize..)?.get(..le(a, 16, 4)? as usize);
        if kind == 0x30 && own {
            let name = here()?;
            // Besides its name a file can have a short one for old programs.
            if entry.name.is_empty() || *name.get(65)? != 2 {
                entry.name = utf16(name.get(66..66 + usize::from(*name.get(64)?) * 2)?);
                entry.folder = le(name, 0, 6)?;
            }
        } else if kind == 0x80 && a[9] == 0 {
            // Compressed or encrypted by Windows: not packed again by anyone who makes such a disk by hand.
            entry.unreadable |= le(a, 12, 2)? & 0x40ff != 0;
            if own {
                entry.here = Some(here()?.to_vec());
                entry.size = entry.here.as_ref()?.len() as u64;
            } else {
                let from = le(a, 16, 8)?;
                if from == 0 {
                    entry.size = le(a, 48, 8)?;
                }
                entry.runs.push((from, runs(a.get(le(a, 32, 2)? as usize..)?, start, cluster)?));
            }
        }
    }
    Some(())
}
