//! Reads the list of files in a RAR, opens locked ones, and lets Windows' own tar.exe do the unpacking.
//!
//! tar.exe silently leaves out files with letters it doesn't know in their names, which malware could use to hide. So it
//! gets a copy of the archive in which every file is just a number, nothing is locked and nothing else is left to read.
//! It runs as a process of its own and only sends back bytes, so no unpacked file is written to disk.

use crate::archive::{Fault, clean, piece};
use crate::decrypt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

pub struct Archive {
    pub items: Vec<Item>,
    /// Each file builds on the ones before it, so none can be left out.
    pub solid: bool,
    /// One piece of a set: files can start or end in another one.
    pub partial: bool,
    old: bool,
}

pub struct Item {
    pub name: String,
    pub size: u64,
    pub locked: bool,
    lock: Option<Lock>,
    at: u64,
    pub packed: u64,
    stored: bool,
    /// What the copy needs to repeat: for RAR 5 the fields between the size and the name, else the whole header.
    header: Vec<u8>,
}

#[derive(Clone)]
struct Lock {
    /// The number of rounds that turn the password into a key, as a power of 2.
    rounds: u8,
    salt: [u8; 16],
    start: [u8; 16],
    check: Option<[u8; 8]>,
}

const OLD: &[u8] = b"Rar!\x1a\x07\x00";
const NEW: &[u8] = b"Rar!\x1a\x07\x01\x00";
const MAX_FILES: usize = 50_000;
const MAX_HEADER: u64 = 2 << 20;
/// The biggest copy for tar.exe.
const MAX_COPY: u64 = 1 << 30;
const NO_WINDOW: u32 = 0x0800_0000;

/// Reads the list of files. `Fault::Locked` if even the names need a (different) password.
pub fn read(file: &mut File, password: Option<&str>) -> Result<Archive, Fault> {
    let start = piece(file, 0, 8).ok_or(Fault::Broken)?;
    if start.starts_with(NEW) {
        read_new(file, password)
    } else if start.starts_with(OLD) {
        read_old(file)
    } else {
        Err(Fault::Broken)
    }
}

/// A number in pieces of 7 bits, lowest first.
fn number(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for i in 0..10 {
        let (&b, rest) = data.split_first()?;
        *data = rest;
        value |= u64::from(b & 0x7f).checked_shl(7 * i)?;
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn put(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (part, rest) = data.split_at_checked(n)?;
    *data = rest;
    Some(part)
}

impl Lock {
    /// From the record of a file, or of the whole archive (which has no start value of its own).
    fn read(mut d: &[u8], of_file: bool) -> Option<Lock> {
        let d = &mut d;
        if number(d)? != 0 {
            return None; // a newer way of locking
        }
        let checked = number(d)? & 1 != 0;
        let rounds = take(d, 1)?[0];
        let salt = take(d, 16)?.try_into().ok()?;
        let start = if of_file { take(d, 16)?.try_into().ok()? } else { [0; 16] };
        let check = if checked { Some(take(d, 8)?.try_into().ok()?) } else { None };
        Some(Lock { rounds, salt, start, check })
    }

    /// The key, unless the password is wrong.
    fn key(&self, password: &str) -> Option<[u8; 32]> {
        if self.rounds > 20 {
            return None; // would take minutes
        }
        let rounds = 1u64 << self.rounds;
        if let Some(check) = self.check {
            let long = decrypt::pbkdf2_sha256(password.as_bytes(), &self.salt, rounds + 32)?;
            let mut folded = [0; 8];
            long.iter().enumerate().for_each(|(i, b)| folded[i % 8] ^= b);
            if folded != check {
                return None;
            }
        }
        decrypt::pbkdf2_sha256(password.as_bytes(), &self.salt, rounds)
    }
}

/// Whether the password fits. True if the archive doesn't say: then only unpacking can tell.
pub fn fits(item: &Item, password: &str) -> bool {
    item.lock.as_ref().is_some_and(|lock| lock.key(password).is_some())
}

fn read_new(file: &mut File, password: Option<&str>) -> Result<Archive, Fault> {
    let length = file.metadata().map_err(|_| Fault::Broken)?.len();
    let mut archive = Archive { items: Vec::new(), solid: false, partial: false, old: false };
    let mut key: Option<[u8; 32]> = None;
    let mut at = NEW.len() as u64;
    while at < length && archive.items.len() < MAX_FILES {
        // A locked list has its own start value before every header.
        let (header, next) = match &key {
            None => plain_header(file, at),
            Some(key) => locked_header(file, at, key),
        }
        .ok_or(if key.is_some() { Fault::Locked } else { Fault::Broken })?;
        let Header { kind, flags, data: data_size, body: mut d, extra } = split(&header).ok_or(Fault::Broken)?;
        archive.partial |= kind == 2 && flags & 0x18 != 0;
        match kind {
            1 => {
                let flags = number(&mut d).ok_or(Fault::Broken)?;
                archive.solid = flags & 4 != 0;
                archive.partial |= flags & 1 != 0;
            }
            2 => {
                if let Some(item) = new_item(d, extra, next, data_size).ok_or(Fault::Broken)? {
                    archive.items.push(item);
                }
            }
            4 => {
                let lock = Lock::read(d, false).ok_or(Fault::Locked)?;
                key = Some(password.and_then(|p| lock.key(p)).ok_or(Fault::Locked)?);
            }
            5 => break,
            _ => {}
        }
        at = next.checked_add(data_size).ok_or(Fault::Broken)?;
    }
    Ok(archive)
}

struct Header<'a> {
    kind: u64,
    flags: u64,
    /// How much data follows it.
    data: u64,
    body: &'a [u8],
    extra: &'a [u8],
}

fn split(mut d: &[u8]) -> Option<Header<'_>> {
    let d = &mut d;
    let (kind, flags) = (number(d)?, number(d)?);
    let extra = if flags & 1 != 0 { number(d)? } else { 0 };
    let data = if flags & 2 != 0 { number(d)? } else { 0 };
    let (body, extra) = d.split_at(d.len().checked_sub(usize::try_from(extra).ok()?)?);
    Some(Header { kind, flags, data, body, extra })
}

/// A header without its checksum and size, and where it ends.
fn plain_header(file: &mut File, at: u64) -> Option<(Vec<u8>, u64)> {
    let start = piece(file, at, 4 + 10)?;
    let mut rest = start.get(4..)?;
    let before = rest.len();
    let size = number(&mut rest).filter(|&s| s > 0 && s <= MAX_HEADER)?;
    let from = at + 4 + (before - rest.len()) as u64;
    let header = piece(file, from, size).filter(|h| h.len() as u64 == size)?;
    let mut checked = start[4..4 + before - rest.len()].to_vec();
    checked.extend(&header);
    (decrypt::crc32(&checked).to_le_bytes() == start[..4]).then_some((header, from + size))
}

fn locked_header(file: &mut File, at: u64, key: &[u8; 32]) -> Option<(Vec<u8>, u64)> {
    let start = piece(file, at, 32)?;
    let first = decrypt::aes_blocks(key, start.get(..16)?, start.get(16..32)?)?;
    let mut rest = &first[4..];
    let size = number(&mut rest).filter(|&s| s > 0 && s <= MAX_HEADER)?;
    let whole = (16 - rest.len()) as u64 + size;
    let blocks = whole.div_ceil(16) * 16;
    let plain = decrypt::aes_blocks(key, &start[..16], &piece(file, at + 16, blocks).filter(|b| b.len() as u64 == blocks)?)?;
    let plain = &plain[..whole as usize];
    (decrypt::crc32(&plain[4..]).to_le_bytes() == plain[..4]).then(|| (plain[16 - rest.len()..].to_vec(), at + 16 + blocks))
}

/// A file. None inside for folders and links, which hold nothing.
fn new_item(mut d: &[u8], mut extra: &[u8], at: u64, packed: u64) -> Option<Option<Item>> {
    let d = &mut d;
    let flags = number(d)?;
    let size = number(d)?;
    let attributes = number(d)?;
    if flags & 2 != 0 {
        take(d, 4)?; // when it was changed
    }
    if flags & 4 != 0 {
        take(d, 4)?; // its checksum, which is scrambled if the file is locked
    }
    let (method, system) = (number(d)?, number(d)?);
    let length = usize::try_from(number(d)?).ok()?;
    let name = clean(&String::from_utf8_lossy(take(d, length)?));
    let (mut lock, mut locked, mut link) = (None, false, false);
    while !extra.is_empty() {
        let size = usize::try_from(number(&mut extra)?).ok()?;
        let mut record = take(&mut extra, size)?;
        match number(&mut record)? {
            1 => (lock, locked) = (Lock::read(record, true), true),
            5 => link = true,
            _ => {}
        }
    }
    let mut header = Vec::new();
    [attributes, method, system].into_iter().for_each(|n| put(&mut header, n));
    // Without a size, tar.exe can't tell where one file ends and the next begins.
    let usable = flags & 8 == 0;
    let item = Item { name, size: if usable { size } else { u64::MAX }, locked, lock, at, packed, stored: method >> 7 & 7 == 0, header };
    Some((flags & 1 == 0 && !link).then_some(item))
}

/// RAR 4 and older. Locked ones stay locked: WinRAR hasn't made them for years.
fn read_old(file: &mut File) -> Result<Archive, Fault> {
    let length = file.metadata().map_err(|_| Fault::Broken)?.len();
    let mut archive = Archive { items: Vec::new(), solid: false, partial: false, old: true };
    let mut at = OLD.len() as u64;
    while at + 7 <= length && archive.items.len() < MAX_FILES {
        let start = piece(file, at, 7).filter(|s| s.len() == 7).ok_or(Fault::Broken)?;
        let (kind, flags, size) = (start[2], u16::from_le_bytes([start[3], start[4]]), u64::from(u16::from_le_bytes([start[5], start[6]])));
        let header = piece(file, at, size).filter(|h| size >= 7 && h.len() as u64 == size).ok_or(Fault::Broken)?;
        if decrypt::crc32(&header[2..]) as u16 != u16::from_le_bytes([start[0], start[1]]) {
            return Err(Fault::Broken);
        }
        let long = |at: usize| header.get(at..at + 4).map_or(0, |b| u64::from(u32::from_le_bytes(b.try_into().unwrap())));
        let mut data = if flags & 0x8000 != 0 { long(7) } else { 0 };
        match kind {
            0x73 => {
                archive.partial = flags & 1 != 0;
                archive.solid = flags & 8 != 0;
                if flags & 0x80 != 0 {
                    return Err(Fault::Locked);
                }
            }
            0x74 => {
                let mut size = long(11);
                let mut name_at = 32;
                if flags & 0x100 != 0 {
                    data |= long(32) << 32;
                    size |= long(36) << 32;
                    name_at = 40;
                }
                let length = header.get(26..28).map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
                let name = header.get(name_at..name_at + length).ok_or(Fault::Broken)?;
                archive.partial |= flags & 3 != 0;
                // Folders have all three of these bits.
                if flags & 0xe0 != 0xe0 {
                    let name = clean(&old_name(name, flags & 0x200 != 0));
                    let item = Item { name, size, locked: flags & 4 != 0, lock: None, at: at + header.len() as u64, packed: data, stored: header[25] == 0x30, header };
                    archive.items.push(item);
                }
            }
            0x7b => break,
            _ => {}
        }
        at = at.checked_add(size).and_then(|a| a.checked_add(data)).ok_or(Fault::Broken)?;
    }
    Ok(archive)
}

/// A name in plain letters, after which a packed form can follow with the ones that don't fit in there.
fn old_name(raw: &[u8], packed: bool) -> String {
    let Some(end) = raw.iter().position(|&b| b == 0).filter(|_| packed) else { return String::from_utf8_lossy(raw).into_owned() };
    let (plain, mut code) = (&raw[..end], &raw[end + 1..]);
    let mut name: Vec<u16> = Vec::new();
    let full = (|| {
        let code = &mut code;
        let high = u16::from(take(code, 1)?[0]) << 8;
        let (mut kinds, mut left) = (0, 0);
        while !code.is_empty() && name.len() < 1000 {
            if left == 0 {
                (kinds, left) = (take(code, 1)?[0], 4);
                continue;
            }
            let kind = kinds >> 6;
            (kinds, left) = (kinds << 2, left - 1);
            match kind {
                0 => name.push(take(code, 1)?[0].into()),
                1 => name.push(high | u16::from(take(code, 1)?[0])),
                2 => name.push(u16::from_le_bytes(take(code, 2)?.try_into().ok()?)),
                _ => {
                    let length = take(code, 1)?[0];
                    let shift = if length & 0x80 != 0 { Some(take(code, 1)?[0]) } else { None };
                    for _ in 0..(length & 0x7f) + 2 {
                        let letter = *plain.get(name.len())?;
                        name.push(shift.map_or(letter.into(), |s| high | u16::from(letter.wrapping_add(s))));
                    }
                }
            }
        }
        Some(())
    })();
    if full.is_some() { String::from_utf16_lossy(&name) } else { String::from_utf8_lossy(plain).into_owned() }
}

// ---------- unpacking ----------

impl Archive {
    /// Unpacks the files that `pick` chooses, in order, and hands over each one's number and contents. The ones it
    /// doesn't choose are passed over, though in a solid archive they are still unpacked. `temp` is for the copy.
    pub fn unpack(&self, file: &mut File, pick: &[bool], password: Option<&str>, temp: &Path, time: Duration, each: &mut dyn FnMut(usize, &[u8])) {
        let last = pick.iter().rposition(|&p| p).map_or(0, |l| l + 1);
        let used: Vec<usize> = (0..last).filter(|&i| pick[i] || self.solid).collect();
        if used.iter().map(|&i| self.items[i].packed).fold(0, u64::saturating_add) <= MAX_COPY && self.copy(file, &used, password, temp).is_some() {
            self.run_tar(&used, pick, temp, time, each);
        }
        let _ = std::fs::remove_file(temp);
    }

    fn run_tar(&self, used: &[usize], pick: &[bool], copy: &Path, time: Duration, each: &mut dyn FnMut(usize, &[u8])) {
        let Ok(copy) = File::open(copy) else { return };
        let tar = std::env::var_os("SystemRoot").map_or("C:\\Windows".into(), std::path::PathBuf::from).join("System32").join("tar.exe");
        let started = Command::new(tar).args(["-xOf", "-"]).creation_flags(NO_WINDOW).stdin(copy).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let Ok(mut child) = started else { return };
        let mut from = child.stdout.take().unwrap();
        let (child, done) = (Mutex::new(child), AtomicBool::new(false));
        std::thread::scope(|s| {
            s.spawn(|| {
                let start = Instant::now();
                while !done.load(Relaxed) && start.elapsed() < time {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = child.lock().unwrap().kill();
            });
            // It writes the files one after the other, so their sizes tell them apart.
            for &i in used {
                let size = self.items[i].size;
                let whole = if pick[i] {
                    let mut data = Vec::new();
                    let whole = (&mut from).take(size).read_to_end(&mut data).is_ok() && data.len() as u64 == size;
                    if whole {
                        each(i, &data);
                    }
                    whole
                } else {
                    std::io::copy(&mut (&mut from).take(size), &mut std::io::sink()).is_ok_and(|n| n == size)
                };
                if !whole {
                    break;
                }
            }
            done.store(true, Relaxed);
        });
        let _ = child.lock().unwrap().wait();
    }

    /// Writes the archive again, with only the files in `used`, named after their number and unlocked.
    fn copy(&self, file: &mut File, used: &[usize], password: Option<&str>, to: &Path) -> Option<()> {
        let mut out = File::create(to).ok()?;
        let mut made = if self.old { OLD.to_vec() } else { NEW.to_vec() };
        if self.old {
            made.extend(old_header(&[0, 0, 0x73, if self.solid { 8 } else { 0 }, 0, 13, 0, 0, 0, 0, 0, 0, 0]));
        } else {
            made.extend(new_header(&[1, 0, if self.solid { 4 } else { 0 }]));
        }
        // Files usually share their salt, and turning a password into a key is slow on purpose.
        let mut known: Option<([u8; 16], [u8; 32])> = None;
        for &i in used {
            let item = &self.items[i];
            if item.size == u64::MAX {
                return None;
            }
            let open = if item.locked {
                let lock = item.lock.as_ref()?;
                let key = match known {
                    Some((salt, key)) if salt == lock.salt => key,
                    _ => lock.key(password?)?,
                };
                known = Some((lock.salt, key));
                if item.packed > 256 << 20 || item.packed % 16 != 0 {
                    return None;
                }
                let mut data = decrypt::aes_blocks(&key, &lock.start, &piece(file, item.at, item.packed)?)?;
                if item.stored {
                    data.truncate(item.size as usize);
                } else {
                    data.truncate(packed_end(&data)?);
                }
                Some(data)
            } else {
                None
            };
            let packed = open.as_ref().map_or(item.packed, |d| d.len() as u64);
            let name = i.to_string();
            if self.old {
                let start = if item.header[4] & 1 != 0 { 40 } else { 32 };
                let mut h = item.header[..start].to_vec();
                // No salt, no packed name, no dates after the name.
                let flags = u16::from_le_bytes([h[3], h[4]]) & !(0x400 | 0x200 | 0x1000 | 0x04);
                h[3..5].copy_from_slice(&flags.to_le_bytes());
                h[5..7].copy_from_slice(&((start + name.len()) as u16).to_le_bytes());
                h[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
                h.extend(name.as_bytes());
                made.extend(old_header(&h));
            } else {
                let mut h = vec![2, 2];
                put(&mut h, packed);
                put(&mut h, 0); // no date, no checksum
                put(&mut h, item.size);
                h.extend(&item.header);
                put(&mut h, name.len() as u64);
                h.extend(name.as_bytes());
                made.extend(new_header(&h));
            }
            if let Some(data) = open {
                made.extend(data);
            } else {
                out.write_all(&std::mem::take(&mut made)).ok()?;
                file.seek(SeekFrom::Start(item.at)).ok()?;
                std::io::copy(&mut file.take(item.packed), &mut out).ok().filter(|&n| n == item.packed)?;
            }
        }
        made.extend(if self.old { old_header(&[0, 0, 0x7b, 0, 0x40, 7, 0]) } else { new_header(&[5, 0, 0]) });
        out.write_all(&made).ok()
    }
}

/// Where packed data really ends: locking fills it up to whole blocks of 16, which tar.exe would take for more data.
/// Also where a wrong password shows, if the archive has no check for it.
fn packed_end(data: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        let flags = *data.get(at)?;
        let bytes = usize::from(flags >> 3 & 3) + 1;
        let size = data.get(at + 2..at + 2 + bytes).filter(|_| bytes < 4)?;
        if size.iter().fold(0x5a ^ flags, |sum, b| sum ^ b) != data[at + 1] {
            return None;
        }
        at += 2 + bytes + size.iter().rev().fold(0, |n, &b| n << 8 | usize::from(b));
        if flags & 0x40 != 0 {
            return (at <= data.len()).then_some(at);
        }
    }
}

fn new_header(body: &[u8]) -> Vec<u8> {
    let mut sized = Vec::new();
    put(&mut sized, body.len() as u64);
    sized.extend(body);
    let mut out = decrypt::crc32(&sized).to_le_bytes().to_vec();
    out.extend(sized);
    out
}

fn old_header(whole: &[u8]) -> Vec<u8> {
    let mut out = whole.to_vec();
    let crc = decrypt::crc32(&whole[2..]) as u16;
    out[..2].copy_from_slice(&crc.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_names() {
        assert_eq!(old_name(b"plain.txt", false), "plain.txt");
        // "a" as it is, one letter in full, then three copied from the plain form.
        let packed = [b"a?.exe\0".as_slice(), &[0, 0b0010_1100, b'a', 0x2e, 0x20, 2]].concat();
        assert_eq!(old_name(&packed, true), "a\u{202e}.exe");
        for cut in 0..packed.len() {
            old_name(&packed[..cut], true);
        }
    }

    #[test]
    fn numbers_go_round() {
        for n in [0, 127, 128, 300, 1 << 40] {
            let mut out = Vec::new();
            put(&mut out, n);
            assert_eq!(number(&mut out.as_slice()), Some(n));
        }
        assert_eq!(number(&mut [0xff; 20].as_slice()), None);
    }
}
