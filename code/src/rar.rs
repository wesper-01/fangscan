//! Reads RAR files, locked and split ones too. Those of today (RAR 5) are unpacked by unrar.rs.
//!
//! The older RAR 4 goes to Windows' own tar.exe. That silently leaves out files with letters it doesn't know in their
//! names, which malware could use to hide. So it gets a copy of the archive in which every file is just a number, nothing
//! is locked or split, and nothing else is left to read. It runs as a process of its own and only sends back bytes, so
//! no unpacked file is written to disk.

use crate::archive::{Fault, Source, clean, piece};
use crate::decrypt;
use crate::unrar::Unpacker;
use std::fs::File;
use std::io::{Read, Write};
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
    old: bool,
}

pub struct Item {
    pub name: String,
    pub size: u64,
    pub locked: bool,
    /// False if a part of it is in a file that isn't there.
    pub whole: bool,
    lock: Option<Lock>,
    /// Where its packed data is, in order.
    parts: Vec<(u64, u64)>,
    stored: bool,
    crc: Option<u32>,
    /// How it was packed, in RAR 5's own numbers.
    method: u64,
    /// For RAR 4: its header.
    header: Vec<u8>,
}

impl Item {
    pub fn packed(&self) -> u64 {
        self.parts.iter().map(|p| p.1).fold(0, u64::saturating_add)
    }
}

#[derive(Clone)]
enum Lock {
    New {
        /// The number of rounds that turn the password into a key, as a power of 2.
        rounds: u8,
        salt: [u8; 16],
        start: [u8; 16],
        check: Option<[u8; 8]>,
    },
    Old(Vec<u8>),
}

const OLD: &[u8] = b"Rar!\x1a\x07\x00";
const NEW: &[u8] = b"Rar!\x1a\x07\x01\x00";
const MAX_FILES: usize = 50_000;
const MAX_HEADER: u64 = 2 << 20;
/// The most packed data that is read for one file, or copied for tar.exe.
const MAX_PACKED: u64 = 512 << 20;
/// The most that is unpacked on the way to the files that are wanted.
const MAX_SOLID: u64 = 1 << 30;
const NO_WINDOW: u32 = 0x0800_0000;

/// Reads the list of files. `Fault::Locked` if even the names need a (different) password.
pub fn read(source: &mut Source, password: Option<&str>) -> Result<Archive, Fault> {
    let start = piece(source, 0, 8).ok_or(Fault::Broken)?;
    let old = !start.starts_with(NEW);
    let mut archive = Archive { items: Vec::new(), solid: false, old };
    // Each part of a split archive has a start and an end of its own.
    for i in 0..source.starts.len() - 1 {
        let (from, to) = (source.starts[i], source.starts[i + 1]);
        let read = if old { archive.read_old(source, from, to, password) } else { archive.read_new(source, from, to, password) };
        match read {
            // What the first parts say still holds if a later one is damaged.
            Err(fault) if i == 0 || fault == Fault::Locked => return Err(fault),
            Err(_) => break,
            Ok(()) => {}
        }
    }
    Ok(archive)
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
        Some(Lock::New { rounds, salt, start, check })
    }

    /// The key and start value, unless the password is known to be wrong.
    fn key(&self, password: &str) -> Option<(Vec<u8>, [u8; 16])> {
        let (rounds, salt, start, check) = match self {
            Lock::New { rounds, salt, start, check } => (*rounds, salt, start, check),
            Lock::Old(salt) => {
                let (key, start) = decrypt::old_rar_key(password, salt);
                return Some((key.to_vec(), start));
            }
        };
        if rounds > 20 {
            return None; // would take minutes
        }
        let rounds = 1u64 << rounds;
        if let Some(check) = check {
            let long = decrypt::pbkdf2_sha256(password.as_bytes(), salt, rounds + 32)?;
            let mut folded = [0; 8];
            long.iter().enumerate().for_each(|(i, b)| folded[i % 8] ^= b);
            if folded != *check {
                return None;
            }
        }
        Some((decrypt::pbkdf2_sha256(password.as_bytes(), salt, rounds)?.to_vec(), *start))
    }

    fn salt(&self) -> &[u8] {
        match self {
            Lock::New { salt, .. } => salt,
            Lock::Old(salt) => salt,
        }
    }
}

// ---------- RAR 5 ----------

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
fn plain_header(source: &mut Source, at: u64) -> Option<(Vec<u8>, u64)> {
    let start = piece(source, at, 4 + 10)?;
    let mut rest = start.get(4..)?;
    let before = rest.len();
    let size = number(&mut rest).filter(|&s| s > 0 && s <= MAX_HEADER)?;
    let from = at + 4 + (before - rest.len()) as u64;
    let header = piece(source, from, size).filter(|h| h.len() as u64 == size)?;
    let mut checked = start[4..4 + before - rest.len()].to_vec();
    checked.extend(&header);
    (decrypt::crc32(&checked).to_le_bytes() == start[..4]).then_some((header, from + size))
}

fn locked_header(source: &mut Source, at: u64, key: &[u8]) -> Option<(Vec<u8>, u64)> {
    let start = piece(source, at, 32)?;
    let first = decrypt::aes_blocks(key, start.get(..16)?, start.get(16..32)?)?;
    let mut rest = &first[4..];
    let size = number(&mut rest).filter(|&s| s > 0 && s <= MAX_HEADER)?;
    let whole = (16 - rest.len()) as u64 + size;
    let blocks = whole.div_ceil(16) * 16;
    let plain = decrypt::aes_blocks(key, &start[..16], &piece(source, at + 16, blocks).filter(|b| b.len() as u64 == blocks)?)?;
    let plain = &plain[..whole as usize];
    (decrypt::crc32(&plain[4..]).to_le_bytes() == plain[..4]).then(|| (plain[16 - rest.len()..].to_vec(), at + 16 + blocks))
}

/// A file. None inside for folders and links, which hold nothing.
fn new_item(mut d: &[u8], mut extra: &[u8], part: (u64, u64)) -> Option<Option<Item>> {
    let d = &mut d;
    let flags = number(d)?;
    let size = number(d)?;
    number(d)?; // attributes
    if flags & 2 != 0 {
        take(d, 4)?; // when it was changed
    }
    let mut crc = if flags & 4 != 0 { Some(u32::from_le_bytes(take(d, 4)?.try_into().ok()?)) } else { None };
    let method = number(d)?;
    number(d)?; // the system it was made on
    let length = usize::try_from(number(d)?).ok()?;
    let name = clean(&String::from_utf8_lossy(take(d, length)?));
    let (mut lock, mut locked, mut link) = (None, false, false);
    while !extra.is_empty() {
        let size = usize::try_from(number(&mut extra)?).ok()?;
        let mut record = take(&mut extra, size)?;
        match number(&mut record)? {
            // The checksum of a locked file is scrambled, not to give anything away.
            1 => (lock, locked, crc) = (Lock::read(record, true), true, None),
            5 => link = true,
            _ => {}
        }
    }
    let size = if flags & 8 == 0 { size } else { u64::MAX }; // it doesn't say
    let item = Item { name, size, locked, whole: true, lock, parts: vec![part], stored: method >> 7 & 7 == 0, crc, method, header: Vec::new() };
    Some((flags & 1 == 0 && !link).then_some(item))
}

impl Archive {
    /// Adds a file, or its next part if it `goes_on` from the part of the archive before.
    fn add(&mut self, item: Option<Item>, goes_on: bool, unfinished: bool) {
        let Some(mut item) = item else { return };
        item.whole = !unfinished && !goes_on;
        if let Some(last) = self.items.last_mut().filter(|last| goes_on && !last.whole && last.name == item.name) {
            last.parts.append(&mut item.parts);
            last.whole = !unfinished;
            last.crc = item.crc; // only the last part has that of the whole file
        } else {
            self.items.push(item);
        }
    }

    fn read_new(&mut self, source: &mut Source, from: u64, to: u64, password: Option<&str>) -> Result<(), Fault> {
        if piece(source, from, 8).as_deref() != Some(NEW) {
            return Err(Fault::Broken);
        }
        let mut key: Option<Vec<u8>> = None;
        let mut at = from + NEW.len() as u64;
        while at < to && self.items.len() < MAX_FILES {
            // A locked list has its own start value before every header.
            let (header, next) = match &key {
                None => plain_header(source, at),
                Some(key) => locked_header(source, at, key),
            }
            .ok_or(if key.is_some() { Fault::Locked } else { Fault::Broken })?;
            let Header { kind, flags, data, body: mut d, extra } = split(&header).ok_or(Fault::Broken)?;
            match kind {
                1 => self.solid = number(&mut d).ok_or(Fault::Broken)? & 4 != 0,
                2 => self.add(new_item(d, extra, (next, data)).ok_or(Fault::Broken)?, flags & 8 != 0, flags & 0x10 != 0),
                4 => {
                    let lock = Lock::read(d, false).ok_or(Fault::Locked)?;
                    key = Some(password.and_then(|p| lock.key(p)).ok_or(Fault::Locked)?.0);
                }
                5 => break,
                _ => {}
            }
            at = next.checked_add(data).ok_or(Fault::Broken)?;
        }
        Ok(())
    }

    // ---------- RAR 4 ----------

    fn read_old(&mut self, source: &mut Source, from: u64, to: u64, password: Option<&str>) -> Result<(), Fault> {
        if piece(source, from, 7).as_deref() != Some(OLD) {
            return Err(Fault::Broken);
        }
        let mut at = from + OLD.len() as u64;
        let (mut secret, mut known) = (false, None);
        while at + 7 <= to && self.items.len() < MAX_FILES {
            let (header, next) = if secret {
                old_locked_header(source, at, password.ok_or(Fault::Locked)?, &mut known).ok_or(Fault::Locked)?
            } else {
                old_plain_header(source, at).ok_or(Fault::Broken)?
            };
            let flags = u16::from_le_bytes([header[3], header[4]]);
            let long = |at: usize| header.get(at..at + 4).map_or(0, |b| u64::from(u32::from_le_bytes(b.try_into().unwrap())));
            let mut data = if flags & 0x8000 != 0 { long(7) } else { 0 };
            match header[2] {
                0x73 => {
                    self.solid = flags & 8 != 0;
                    secret = flags & 0x80 != 0;
                    if secret && password.is_none() {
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
                    let salt = if flags & 0x400 != 0 { header.get(name_at + length..name_at + length + 8).ok_or(Fault::Broken)? } else { &[] };
                    let locked = flags & 4 != 0;
                    // Folders have all three of these bits.
                    let item = (flags & 0xe0 != 0xe0).then(|| Item {
                        name: clean(&old_name(name, flags & 0x200 != 0)),
                        size,
                        locked,
                        whole: true,
                        // Files from before 2002 were locked in a weaker way.
                        lock: (locked && header[24] >= 29).then(|| Lock::Old(salt.to_vec())),
                        parts: vec![(next, data)],
                        stored: header[25] == 0x30,
                        crc: Some(long(16) as u32),
                        method: 0,
                        header: header.clone(),
                    });
                    self.add(item, flags & 1 != 0, flags & 2 != 0);
                }
                0x7b => break,
                _ => {}
            }
            at = next.checked_add(data).ok_or(Fault::Broken)?;
        }
        Ok(())
    }
}

fn old_checked(header: &[u8]) -> bool {
    decrypt::crc32(&header[2..]) as u16 == u16::from_le_bytes([header[0], header[1]])
}

fn old_plain_header(source: &mut Source, at: u64) -> Option<(Vec<u8>, u64)> {
    let start = piece(source, at, 7).filter(|s| s.len() == 7)?;
    let size = u64::from(u16::from_le_bytes([start[5], start[6]]));
    let header = piece(source, at, size).filter(|h| size >= 7 && h.len() as u64 == size)?;
    old_checked(&header).then_some((header, at + size))
}

type OldKey = (Vec<u8>, ([u8; 16], [u8; 16]));

/// Each header has a salt of its own in front, though it is usually the same one.
fn old_locked_header(source: &mut Source, at: u64, password: &str, known: &mut Option<OldKey>) -> Option<(Vec<u8>, u64)> {
    let salt = piece(source, at, 8).filter(|s| s.len() == 8)?;
    if known.as_ref().is_none_or(|k| k.0 != salt) {
        *known = Some((salt.clone(), decrypt::old_rar_key(password, &salt)));
    }
    let (key, start) = known.as_ref()?.1;
    let first = decrypt::aes_blocks(&key, &start, &piece(source, at + 8, 16).filter(|b| b.len() == 16)?)?;
    let size = u16::from_le_bytes([first[5], first[6]]);
    let blocks = u64::from(size).div_ceil(16) * 16;
    let mut header = decrypt::aes_blocks(&key, &start, &piece(source, at + 8, blocks).filter(|b| b.len() as u64 == blocks)?)?;
    header.truncate(size.into());
    (size >= 7 && old_checked(&header)).then_some((header, at + 8 + blocks))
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

/// Files usually share their salt, and turning a password into a key is slow on purpose.
type Known = Option<(Vec<u8>, (Vec<u8>, [u8; 16]))>;

impl Archive {
    /// Whether the password opens file number `i`.
    pub fn opens(&self, source: &mut Source, i: usize, password: &str, temp: &Path) -> bool {
        let Some(lock) = &self.items[i].lock else { return false };
        if let Lock::New { check: Some(_), .. } = lock {
            return lock.key(password).is_some();
        }
        // It doesn't say, so only unpacking can tell.
        let (mut pick, mut opened) = (vec![false; self.items.len()], false);
        pick[i] = true;
        self.unpack(source, &pick, Some(password), temp, Duration::from_secs(10), &mut |_, _| opened = true);
        opened
    }

    /// Unpacks the files that `pick` chooses, in order, and hands over each one's number and contents. The ones it
    /// doesn't choose are passed over, though in a solid archive they are still unpacked. `temp` is for tar.exe.
    pub fn unpack(&self, source: &mut Source, pick: &[bool], password: Option<&str>, temp: &Path, time: Duration, each: &mut dyn FnMut(usize, &[u8])) {
        let last = pick.iter().rposition(|&p| p).map_or(0, |l| l + 1);
        let used: Vec<usize> = (0..last).filter(|&i| pick[i] || self.solid).collect();
        let mut each = |i: usize, data: &[u8]| {
            let right = self.items[i].crc.is_none_or(|crc| crc == decrypt::crc32(data));
            if right && pick[i] {
                each(i, data);
            }
            right
        };
        if !self.old {
            self.unpack_new(source, &used, password, time, &mut each);
        } else {
            if self.copy(source, &used, password, temp).is_some() {
                self.run_tar(&used, temp, time, &mut each);
            }
            let _ = std::fs::remove_file(temp);
        }
    }

    /// The packed data of a file, unlocked.
    fn data(&self, source: &mut Source, i: usize, password: Option<&str>, known: &mut Known) -> Option<Vec<u8>> {
        let item = &self.items[i];
        if !item.whole || item.size == u64::MAX || item.packed() > MAX_PACKED {
            return None;
        }
        let mut data = Vec::new();
        for &(at, size) in &item.parts {
            data.extend(piece(source, at, size).filter(|d| d.len() as u64 == size)?);
        }
        if item.locked {
            let lock = item.lock.as_ref()?;
            if known.as_ref().is_none_or(|k| k.0 != lock.salt()) {
                *known = Some((lock.salt().to_vec(), lock.key(password?)?));
            }
            let (key, start) = &known.as_ref()?.1;
            // RAR 5 gives each file a start value of its own.
            let start = if let Lock::New { start, .. } = lock { start } else { start };
            data.truncate(data.len() / 16 * 16);
            data = decrypt::aes_blocks(key, start, &data)?;
        }
        if item.stored {
            data.truncate(item.size as usize);
        }
        Some(data)
    }

    fn unpack_new(&self, source: &mut Source, used: &[usize], password: Option<&str>, time: Duration, each: &mut dyn FnMut(usize, &[u8]) -> bool) {
        let (start, mut known, mut unpacker, mut total) = (Instant::now(), None, Unpacker::default(), 0u64);
        for &i in used {
            let item = &self.items[i];
            total = total.saturating_add(item.size);
            if total > MAX_SOLID && self.solid || start.elapsed() > time {
                return;
            }
            let unpacked = self.data(source, i, password, &mut known).and_then(|data| {
                if item.stored {
                    return (data.len() as u64 == item.size).then_some(data);
                }
                if item.method & 0x40 == 0 {
                    unpacker = Unpacker::default(); // starts afresh
                }
                let (large, power) = (item.method & 0x3f == 1, item.method >> 10 & 0x1f);
                let dictionary = (0x2_0000u64 << power).saturating_add((0x1000u64 << power) * if large { item.method >> 15 & 0x1f } else { 0 });
                if item.method & 0x3f > 1 {
                    return None; // a version after this one
                }
                unpacker.unpack(&data, item.size as usize, usize::try_from(dictionary).ok()?, large)
            });
            // In a solid archive, nothing after a damaged file can be right.
            if !unpacked.is_some_and(|data| each(i, &data)) && self.solid {
                return;
            }
        }
    }

    fn run_tar(&self, used: &[usize], copy: &Path, time: Duration, each: &mut dyn FnMut(usize, &[u8]) -> bool) {
        let Ok(copy) = File::open(copy) else { return };
        let tar = std::env::var_os("SystemRoot").map_or("C:\\Windows".into(), std::path::PathBuf::from).join("System32").join("tar.exe");
        let started = Command::new(tar)
            .args(["-xOf", "-"])
            .env_remove("FANGSCAN_PASSWORD") // tar reads an already decrypted copy
            .creation_flags(NO_WINDOW)
            .stdin(copy)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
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
                let mut data = Vec::new();
                let size = self.items[i].size;
                if size > MAX_PACKED || (&mut from).take(size).read_to_end(&mut data).is_err() || data.len() as u64 != size || !each(i, &data) {
                    break;
                }
            }
            done.store(true, Relaxed);
        });
        let _ = child.lock().unwrap().wait();
    }

    /// Writes the archive again for tar.exe, with only the files in `used`, named after their number and unlocked.
    fn copy(&self, source: &mut Source, used: &[usize], password: Option<&str>, to: &Path) -> Option<()> {
        if used.iter().map(|&i| self.items[i].packed()).fold(0, u64::saturating_add) > MAX_PACKED {
            return None;
        }
        let mut out = File::create(to).ok()?;
        out.write_all(OLD).ok()?;
        out.write_all(&old_header(&[0, 0, 0x73, if self.solid { 8 } else { 0 }, 0, 13, 0, 0, 0, 0, 0, 0, 0])).ok()?;
        let mut known = None;
        for &i in used {
            let data = self.data(source, i, password, &mut known)?;
            let (item, name) = (&self.items[i], i.to_string());
            let start = if item.header[4] & 1 != 0 { 40 } else { 32 };
            let mut h = item.header.get(..start)?.to_vec();
            // Not split, not locked, no salt, no packed name, no dates after the name.
            let flags = u16::from_le_bytes([h[3], h[4]]) & !(0x1000 | 0x400 | 0x200 | 0x07);
            h[3..5].copy_from_slice(&flags.to_le_bytes());
            h[5..7].copy_from_slice(&((start + name.len()) as u16).to_le_bytes());
            h[7..11].copy_from_slice(&(data.len() as u32).to_le_bytes());
            h[16..20].copy_from_slice(&item.crc?.to_le_bytes());
            h[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            if start == 40 {
                h[32..36].fill(0);
            }
            h.extend(name.as_bytes());
            out.write_all(&old_header(&h)).ok()?;
            out.write_all(&data).ok()?;
        }
        out.write_all(&old_header(&[0, 0, 0x7b, 0, 0x40, 7, 0])).ok()
    }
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
    fn numbers_end() {
        assert_eq!(number(&mut [0xac, 0x02].as_slice()), Some(300));
        assert_eq!(number(&mut [0xff; 20].as_slice()), None);
    }
}
