//! Reads 7z files, locked ones too. As with ZIP files, everything in one was chosen by whoever made it: every number
//! is checked against what is really there, and nothing is unpacked past the size the caller allows.

use crate::archive::{Fault, Source, clean, piece};
use crate::{decrypt, ppmd};

pub struct Archive {
    pub items: Vec<Item>,
    pub folders: Vec<Folder>,
    /// Where each packed stream is in the file.
    packs: Vec<(u64, u64)>,
}

pub struct Item {
    pub name: String,
    pub size: u64,
    /// Which folder it is in, and where it starts there.
    pub place: Option<(usize, u64)>,
}

/// Files that are packed together, and the steps to unpack them.
#[derive(Default)]
pub struct Folder {
    pub size: u64,
    pub locked: bool,
    coders: Vec<Coder>,
    /// (input, output): that input is fed by that output.
    binds: Vec<(usize, usize)>,
    /// The inputs fed from the file itself, by number of the packed stream.
    packed: Vec<usize>,
    first_pack: usize,
    sizes: Vec<u64>,
    crc: Option<u32>,
}

struct Coder {
    id: u64,
    inputs: usize,
    settings: Vec<u8>,
}

const COPY: u64 = 0;
const LZMA: u64 = 0x03_0101;
const LZMA2: u64 = 0x21;
const DEFLATE: u64 = 0x04_0108;
const DEFLATE64: u64 = 0x04_0109;
const PPMD: u64 = 0x03_0401;
const BZIP2: u64 = 0x04_0202;
const DELTA: u64 = 3;
const ARM64: u64 = 10;
const X86: u64 = 0x0303_0103;
const X86_SPLIT: u64 = 0x0303_011B;
const AES: u64 = 0x06F1_0701;

const MAX_HEADER: u64 = 64 << 20;
const MAX_FILES: u64 = 200_000;

/// Reads the list of files. `Fault::Locked` if even the names need a (different) password.
pub fn read(file: &mut Source, password: Option<&str>) -> Result<Archive, Fault> {
    let start = piece(file, 0, 32).filter(|s| s.len() == 32).ok_or(Fault::Broken)?;
    let number = |at: usize| u64::from_le_bytes(start[at..at + 8].try_into().unwrap());
    let (at, size) = (number(12), number(20));
    if size == 0 {
        return Ok(Archive { items: Vec::new(), folders: Vec::new(), packs: Vec::new() });
    }
    if size > MAX_HEADER {
        return Err(Fault::Broken);
    }
    let mut header = piece(file, 32u64.checked_add(at).ok_or(Fault::Broken)?, size).ok_or(Fault::Broken)?;
    // The list itself is usually packed, and sometimes more than once.
    for _ in 0..4 {
        let mut r = Reader(&header);
        match r.byte().ok_or(Fault::Broken)? {
            1 => return list(&mut r).ok_or(Fault::Broken),
            0x17 => {
                let mut streams = Streams::default();
                streams.read(&mut r).ok_or(Fault::Broken)?;
                let holder = Archive { items: Vec::new(), folders: streams.folders, packs: streams.packs };
                header = holder.unpack(file, 0, password, MAX_HEADER)?;
            }
            _ => break,
        }
    }
    Err(Fault::Broken)
}

impl Archive {
    /// How much of the file a folder takes up.
    pub fn packed(&self, folder: usize) -> u64 {
        let f = &self.folders[folder];
        self.packs.iter().skip(f.first_pack).take(f.packed.len()).map(|p| p.1).fold(0, u64::saturating_add)
    }

    /// The contents of a folder of at most `max` bytes.
    pub fn unpack(&self, file: &mut Source, folder: usize, password: Option<&str>, max: u64) -> Result<Vec<u8>, Fault> {
        let f = self.folders.get(folder).ok_or(Fault::Broken)?;
        if f.locked && password.is_none() {
            return Err(Fault::Locked);
        }
        if f.sizes.iter().any(|&s| s > max) {
            return Err(Fault::Broken);
        }
        // With a wrong password anything can go wrong, so then that is the reason.
        let fault = if f.locked { Fault::Locked } else { Fault::Broken };
        let last = (0..f.coders.len()).find(|o| !f.binds.iter().any(|b| b.1 == *o)).ok_or(Fault::Broken)?;
        let data = self.output(file, f, last, password.unwrap_or(""), max, 0).ok_or(fault)?;
        if f.crc.is_some_and(|crc| crc != decrypt::crc32(&data)) { Err(fault) } else { Ok(data) }
    }

    /// What coder number `at` makes. Each has one output, so coders and outputs share their numbers.
    fn output(&self, file: &mut Source, f: &Folder, at: usize, password: &str, max: u64, depth: usize) -> Option<Vec<u8>> {
        if depth > f.coders.len() {
            return None; // a circle
        }
        let coder = f.coders.get(at)?;
        let size = *f.sizes.get(at)? as usize;
        let first: usize = f.coders[..at].iter().map(|c| c.inputs).sum();
        let mut inputs = Vec::new();
        for input in first..first + coder.inputs {
            inputs.push(if let Some(bind) = f.binds.iter().find(|b| b.0 == input) {
                self.output(file, f, bind.1, password, max, depth + 1)?
            } else {
                let pack = f.packed.iter().position(|&p| p == input)?;
                let &(start, length) = self.packs.get(f.first_pack + pack)?;
                piece(file, start, length.min(max + (64 << 10)))?
            });
        }
        let mut data = match (coder.id, inputs.as_slice()) {
            (COPY, [data]) => data.clone(),
            (LZMA, [data]) => lzma(&coder.settings, data, size)?,
            (LZMA2, [data]) => lzma2(data, size)?,
            (DEFLATE | DEFLATE64, [data]) => crate::unhide::inflate_as(data, size, coder.id == DEFLATE64)?,
            (PPMD, [data]) => ppmd::ppmd(&coder.settings, data, size)?,
            (BZIP2, [data]) => ppmd::bzip2(data, size)?,
            (X86, [data]) => {
                let mut data = data.clone();
                x86(&mut data);
                data
            }
            (DELTA, [data]) => {
                // Each byte was replaced by its difference to the one a fixed distance before.
                let (mut data, distance) = (data.clone(), usize::from(*coder.settings.first()?) + 1);
                for i in distance..data.len() {
                    data[i] = data[i].wrapping_add(data[i - distance]);
                }
                data
            }
            (ARM64, [data]) => {
                let mut data = data.clone();
                let start = coder.settings.get(..4).map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()));
                arm64(&mut data, start);
                data
            }
            (X86_SPLIT, [main, calls, jumps, choices]) => x86_split(main, calls, jumps, choices, size)?,
            (AES, [data]) => decrypt::seven_zip(password, &coder.settings, data)?,
            _ => return None,
        };
        if data.len() < size {
            return None;
        }
        data.truncate(size);
        Some(data)
    }
}

// ---------- the list of files ----------

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(usize::try_from(n).ok()?)?;
        self.0 = rest;
        Some(part)
    }

    /// A number of 1 to 9 bytes: the first one tells how many follow, and holds the highest bits.
    fn number(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let more = first.leading_ones();
        let mut value = 0;
        for i in 0..more {
            value |= u64::from(self.byte()?) << (8 * i);
        }
        let high = if more >= 7 { 0 } else { u64::from(first & (0x7f >> more)) };
        Some(value | high.checked_shl(8 * more).unwrap_or(0))
    }

    fn count(&mut self, most: u64) -> Option<usize> {
        self.number().filter(|&n| n <= most).map(|n| n as usize)
    }

    fn bits(&mut self, count: usize) -> Option<Vec<bool>> {
        let bytes = self.take(count.div_ceil(8) as u64)?;
        Some((0..count).map(|i| bytes[i / 8] & (0x80 >> (i % 8)) != 0).collect())
    }

    /// Checksums, for the ones that have one.
    fn checksums(&mut self, count: usize) -> Option<Vec<Option<u32>>> {
        let known = if self.byte()? != 0 { vec![true; count] } else { self.bits(count)? };
        known.into_iter().map(|k| if k { Some(Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))) } else { Some(None) }).collect()
    }
}

#[derive(Default)]
struct Streams {
    packs: Vec<(u64, u64)>,
    folders: Vec<Folder>,
    /// The files in each folder: (size, checksum).
    parts: Vec<Vec<u64>>,
}

impl Streams {
    fn read(&mut self, r: &mut Reader) -> Option<()> {
        loop {
            match r.byte()? {
                0 => break,
                6 => self.packs(r)?,
                7 => self.folders(r)?,
                8 => self.parts(r)?,
                _ => return None,
            }
        }
        if self.parts.is_empty() {
            self.parts = self.folders.iter().map(|f| vec![f.size]).collect();
        }
        Some(())
    }

    fn packs(&mut self, r: &mut Reader) -> Option<()> {
        let mut at = r.number()?.checked_add(32)?;
        let count = r.count(MAX_FILES)?;
        loop {
            match r.byte()? {
                0 => return Some(()),
                9 => {
                    for _ in 0..count {
                        let size = r.number()?;
                        self.packs.push((at, size));
                        at = at.checked_add(size)?;
                    }
                }
                10 => _ = r.checksums(count)?,
                _ => return None,
            }
        }
    }

    fn folders(&mut self, r: &mut Reader) -> Option<()> {
        if r.byte()? != 11 {
            return None;
        }
        let count = r.count(MAX_FILES)?;
        if r.byte()? != 0 {
            return None; // kept elsewhere, which no packer does
        }
        let mut pack = 0;
        for _ in 0..count {
            let mut f = folder(r)?;
            f.first_pack = pack;
            pack += f.packed.len();
            self.folders.push(f);
        }
        if r.byte()? != 12 {
            return None;
        }
        for f in &mut self.folders {
            f.sizes = (0..f.coders.len()).map(|_| r.number()).collect::<Option<_>>()?;
            let last = (0..f.coders.len()).find(|o| !f.binds.iter().any(|b| b.1 == *o))?;
            f.size = f.sizes[last];
        }
        loop {
            match r.byte()? {
                0 => return Some(()),
                10 => {
                    for (f, crc) in self.folders.iter_mut().zip(r.checksums(count)?) {
                        f.crc = crc;
                    }
                }
                _ => return None,
            }
        }
    }

    fn parts(&mut self, r: &mut Reader) -> Option<()> {
        let mut counts = vec![1; self.folders.len()];
        let mut kind = r.byte()?;
        if kind == 13 {
            for count in &mut counts {
                *count = r.count(MAX_FILES)?;
            }
            kind = r.byte()?;
        }
        if counts.iter().sum::<usize>() as u64 > MAX_FILES {
            return None;
        }
        for (f, &count) in self.folders.iter().zip(&counts) {
            let (mut sizes, mut left) = (Vec::new(), f.size);
            for _ in 1..count {
                // All sizes but the last, which is whatever remains.
                let size = if kind == 9 { r.number()? } else { return None };
                left = left.checked_sub(size)?;
                sizes.push(size);
            }
            if count > 0 {
                sizes.push(left);
            }
            self.parts.push(sizes);
        }
        if kind == 9 {
            kind = r.byte()?;
        }
        if kind == 10 {
            // Those of folders with one file are known already.
            let unknown = self.folders.iter().zip(&counts).filter(|(f, c)| **c != 1 || f.crc.is_none()).map(|(_, c)| c).sum();
            r.checksums(unknown)?;
            kind = r.byte()?;
        }
        (kind == 0).then_some(())
    }
}

fn folder(r: &mut Reader) -> Option<Folder> {
    let mut f = Folder::default();
    let mut inputs = 0;
    for _ in 0..r.count(32)? {
        let kind = r.byte()?;
        let id = r.take(u64::from(kind & 15).min(8))?.iter().fold(0, |id, &b| id << 8 | u64::from(b));
        let count = if kind & 0x10 != 0 { r.count(32)? } else { 1 };
        if kind & 0x10 != 0 && r.number()? != 1 || kind & 0x80 != 0 {
            return None; // more than one output, which no packer uses any more
        }
        let settings = if kind & 0x20 != 0 {
            let n = r.number()?;
            r.take(n)?.to_vec()
        } else {
            Vec::new()
        };
        f.locked |= id == AES;
        inputs += count;
        f.coders.push(Coder { id, inputs: count, settings });
    }
    for _ in 1..f.coders.len() {
        f.binds.push((r.count(1024)?, r.count(32)?));
    }
    // Two inputs fed by one output would let a small file ask for endless work.
    if (0..f.coders.len()).any(|o| f.binds.iter().filter(|b| b.1 == o).count() > 1) {
        return None;
    }
    let packed = inputs.checked_sub(f.binds.len())?;
    f.packed = if packed == 1 {
        vec![(0..inputs).find(|i| !f.binds.iter().any(|b| b.0 == *i))?]
    } else {
        (0..packed).map(|_| r.count(1024)).collect::<Option<_>>()?
    };
    Some(f)
}

fn list(r: &mut Reader) -> Option<Archive> {
    let mut streams = Streams::default();
    let mut kind = r.byte()?;
    if kind == 2 {
        // Notes about the archive, which nobody uses.
        loop {
            if r.number()? == 0 {
                break;
            }
            let size = r.number()?;
            r.take(size)?;
        }
        kind = r.byte()?;
    }
    if kind == 4 {
        streams.read(r)?;
        kind = r.byte()?;
    }
    let mut items = Vec::new();
    if kind == 5 {
        let count = r.count(MAX_FILES)?;
        let (mut names, mut empty) = (Vec::new(), vec![false; count]);
        loop {
            let about = r.number()?;
            if about == 0 {
                break;
            }
            let size = r.number()?;
            let mut body = Reader(r.take(size)?);
            if about == 14 {
                empty = body.bits(count)?;
            } else if about == 17 && body.byte()? == 0 {
                let letters: Vec<u16> = body.0.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                names = letters.split(|&c| c == 0).take(count).map(String::from_utf16_lossy).collect();
            }
        }
        let mut places = streams.parts.iter().enumerate().flat_map(|(folder, sizes)| {
            sizes.iter().scan(0, move |at, &size| {
                *at += size;
                Some((folder, *at - size, size))
            })
        });
        for (name, empty) in names.iter().zip(empty) {
            let place = if empty { None } else { places.next() };
            items.push(Item { name: clean(name), size: place.map_or(0, |p| p.2), place: place.map(|p| (p.0, p.1)) });
        }
    }
    Some(Archive { items, folders: streams.folders, packs: streams.packs })
}

// ---------- unpacking ----------

/// The arithmetic decoder under LZMA: each bit is guessed from the ones before it, and costs less the better the guess.
struct Range<'a> {
    data: &'a [u8],
    at: usize,
    range: u32,
    code: u32,
}

const HALF: u16 = 1 << 10;

impl Range<'_> {
    fn new(data: &[u8]) -> Option<Range<'_>> {
        let code = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?);
        (data[0] == 0).then_some(Range { data, at: 5, range: !0, code })
    }

    fn more(&mut self) {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | u32::from(self.data.get(self.at).copied().unwrap_or(0));
            self.at += 1;
        }
    }

    fn bit(&mut self, guess: &mut u16) -> usize {
        self.more();
        let bound = (self.range >> 11) * u32::from(*guess);
        if self.code < bound {
            self.range = bound;
            *guess += (2048 - *guess) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *guess -= *guess >> 5;
            1
        }
    }

    fn plain_bits(&mut self, count: u32) -> u32 {
        let mut value = 0;
        for _ in 0..count {
            self.more();
            self.range >>= 1;
            let one = self.code >= self.range;
            if one {
                self.code -= self.range;
            }
            value = value << 1 | u32::from(one);
        }
        value
    }

    /// `bits` bits, highest first, each guessed from those before it.
    fn tree(&mut self, guesses: &mut [u16], bits: u32) -> usize {
        let mut at = 1;
        for _ in 0..bits {
            at = at << 1 | self.bit(&mut guesses[at]);
        }
        at - (1 << bits)
    }

    /// The same, lowest first.
    fn reverse_tree(&mut self, guesses: &mut [u16], bits: u32) -> usize {
        let (mut at, mut value) = (1, 0);
        for i in 0..bits {
            let bit = self.bit(&mut guesses[at]);
            at = at << 1 | bit;
            value |= bit << i;
        }
        value
    }

    fn spent(&self) -> bool {
        self.at > self.data.len() + 8
    }
}

struct Length {
    choice: [u16; 2],
    low: [[u16; 8]; 16],
    middle: [[u16; 8]; 16],
    high: [u16; 256],
}

impl Length {
    fn new() -> Length {
        Length { choice: [HALF; 2], low: [[HALF; 8]; 16], middle: [[HALF; 8]; 16], high: [HALF; 256] }
    }

    fn read(&mut self, r: &mut Range, part: usize) -> usize {
        if r.bit(&mut self.choice[0]) == 0 {
            2 + r.tree(&mut self.low[part], 3)
        } else if r.bit(&mut self.choice[1]) == 0 {
            10 + r.tree(&mut self.middle[part], 3)
        } else {
            18 + r.tree(&mut self.high, 8)
        }
    }
}

/// What the decoder has learned so far, and where it is.
struct Lzma {
    context_bits: u32,
    place_bits: u32,
    part_mask: usize,
    state: usize,
    last: [usize; 4],
    letters: Vec<u16>,
    is_match: [[u16; 16]; 12],
    is_repeat: [u16; 12],
    repeat0: [u16; 12],
    repeat1: [u16; 12],
    repeat2: [u16; 12],
    repeat_long: [[u16; 16]; 12],
    slots: [[u16; 64]; 4],
    special: [u16; 128],
    align: [u16; 16],
    length: Length,
    repeat_length: Length,
}

impl Lzma {
    fn new(settings: u8) -> Option<Lzma> {
        if settings >= 9 * 5 * 5 {
            return None;
        }
        let (context_bits, rest) = (u32::from(settings % 9), settings / 9);
        let (place_bits, part_bits) = (u32::from(rest % 5), rest / 5);
        Some(Lzma {
            context_bits,
            place_bits,
            part_mask: (1 << part_bits) - 1,
            state: 0,
            last: [0; 4],
            letters: vec![HALF; 0x300 << (context_bits + place_bits)],
            is_match: [[HALF; 16]; 12],
            is_repeat: [HALF; 12],
            repeat0: [HALF; 12],
            repeat1: [HALF; 12],
            repeat2: [HALF; 12],
            repeat_long: [[HALF; 16]; 12],
            slots: [[HALF; 64]; 4],
            special: [HALF; 128],
            align: [HALF; 16],
            length: Length::new(),
            repeat_length: Length::new(),
        })
    }

    /// Adds to `out` until it holds `size` bytes. `start` is where the text it may copy from begins.
    fn run(&mut self, r: &mut Range, out: &mut Vec<u8>, start: usize, size: usize) -> Option<()> {
        while out.len() < size {
            if r.spent() {
                return None;
            }
            let at = out.len() - start;
            let part = at & self.part_mask;
            if r.bit(&mut self.is_match[self.state][part]) == 0 {
                let before = if at > 0 { out[out.len() - 1] } else { 0 };
                let group = ((at & ((1 << self.place_bits) - 1)) << self.context_bits) + (usize::from(before) >> (8 - self.context_bits));
                let guesses = &mut self.letters[0x300 * group..][..0x300];
                let mut letter = 1;
                if self.state >= 7 {
                    // After a copy, the letter that would have come next is a good hint.
                    let mut hint = usize::from(*out.get(out.len().checked_sub(self.last[0] + 1)?)?);
                    while letter < 0x100 {
                        let expected = hint >> 7 & 1;
                        hint <<= 1;
                        let bit = r.bit(&mut guesses[((1 + expected) << 8) + letter]);
                        letter = letter << 1 | bit;
                        if bit != expected {
                            break;
                        }
                    }
                }
                while letter < 0x100 {
                    letter = letter << 1 | r.bit(&mut guesses[letter]);
                }
                out.push(letter as u8);
                self.state = match self.state {
                    0..4 => 0,
                    4..10 => self.state - 3,
                    _ => self.state - 6,
                };
                continue;
            }
            let length = if r.bit(&mut self.is_repeat[self.state]) == 0 {
                self.last = [0, self.last[0], self.last[1], self.last[2]];
                let length = self.length.read(r, part);
                self.state = if self.state < 7 { 7 } else { 10 };
                let slot = r.tree(&mut self.slots[(length - 2).min(3)], 6);
                self.last[0] = if slot < 4 {
                    slot
                } else {
                    let bits = (slot >> 1) as u32 - 1;
                    let high = (2 | slot & 1) << bits;
                    if slot < 14 {
                        high + r.reverse_tree(&mut self.special[high - slot..], bits)
                    } else {
                        high + ((r.plain_bits(bits - 4) as usize) << 4) + r.reverse_tree(&mut self.align, 4)
                    }
                };
                if self.last[0] == 0xFFFF_FFFF {
                    return None; // the end, too early
                }
                length
            } else {
                if r.bit(&mut self.repeat0[self.state]) == 0 {
                    if r.bit(&mut self.repeat_long[self.state][part]) == 0 {
                        self.state = if self.state < 7 { 9 } else { 11 };
                        self.copy(out, start, 1, size)?;
                        continue;
                    }
                } else {
                    let which = if r.bit(&mut self.repeat1[self.state]) == 0 { 1 } else { 2 + r.bit(&mut self.repeat2[self.state]) };
                    self.last[..=which].rotate_right(1);
                }
                let length = self.repeat_length.read(r, part);
                self.state = if self.state < 7 { 8 } else { 11 };
                length
            };
            self.copy(out, start, length, size)?;
        }
        Some(())
    }

    fn copy(&self, out: &mut Vec<u8>, start: usize, length: usize, size: usize) -> Option<()> {
        let from = out.len().checked_sub(self.last[0] + 1).filter(|&f| f >= start)?;
        // A copy may overlap itself: that is how runs are written.
        for i in from..from + length.min(size - out.len()) {
            out.push(out[i]);
        }
        Some(())
    }
}

pub fn lzma(settings: &[u8], data: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    Lzma::new(*settings.first()?)?.run(&mut Range::new(data)?, &mut out, 0, size)?;
    Some(out)
}

/// LZMA in chunks, each of which says whether to start afresh.
fn lzma2(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let (mut out, mut start, mut decoder, mut settings): (Vec<u8>, usize, Option<Lzma>, Option<u8>) = (Vec::new(), 0, None, None);
    let mut r = Reader(data);
    while out.len() < size {
        let kind = r.byte()?;
        if kind == 1 || kind >= 0xE0 {
            start = out.len();
        }
        let pair = |r: &mut Reader| Some(usize::from(u16::from_be_bytes(r.take(2)?.try_into().ok()?)));
        match kind {
            1 | 2 => {
                let length = pair(&mut r)? + 1;
                out.extend(r.take(length as u64)?);
            }
            0x80.. => {
                let length = (usize::from(kind & 0x1f) << 16) + pair(&mut r)? + 1;
                let packed = pair(&mut r)? + 1;
                if kind >= 0xC0 {
                    settings = Some(r.byte()?);
                }
                if kind >= 0xA0 {
                    decoder = Some(Lzma::new(settings?)?);
                }
                let until = (out.len() + length).min(size);
                decoder.as_mut()?.run(&mut Range::new(r.take(packed as u64)?)?, &mut out, start, until)?;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Undoes the filter for programs, which turns jumps to the same place into the same bytes.
fn x86(data: &mut [u8]) {
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const DISTANCE: [usize; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let far = |b: u8| b == 0 || b == 0xff;
    let (mut mask, mut before, mut at) = (0usize, None::<usize>, 0);
    while at + 4 < data.len() {
        if data[at] & 0xfe != 0xe8 {
            at += 1;
            continue;
        }
        let gap = before.map_or(usize::MAX, |b| at - b);
        mask = if gap > 3 { 0 } else { mask << (gap - 1) & 7 };
        before = Some(at);
        if mask != 0 && (!ALLOWED[mask] || far(data[at + 4 - DISTANCE[mask]])) || !far(data[at + 4]) {
            mask = mask << 1 & 7 | 1;
            at += 1;
            continue;
        }
        let mut from = u32::from_le_bytes(data[at + 1..at + 5].try_into().unwrap());
        let to = loop {
            let to = from.wrapping_sub(at as u32 + 5);
            let shift = DISTANCE[mask] as u32 * 8;
            if mask == 0 || !far((to >> (24 - shift)) as u8) {
                break to;
            }
            from = to ^ ((1u32 << (32 - shift)) - 1);
        };
        data[at + 1..at + 5].copy_from_slice(&to.to_le_bytes());
        data[at + 4] = if to >> 24 & 1 != 0 { 0xff } else { 0 };
        at += 5;
    }
}

/// The same for ARM programs: calls, and addresses built from the page they are in.
fn arm64(data: &mut [u8], start: u32) {
    const PAGE: u32 = 1 << 20;
    for (i, code) in data.chunks_exact_mut(4).enumerate() {
        let at = start.wrapping_add(i as u32 * 4);
        let v = u32::from_le_bytes((&*code).try_into().unwrap());
        let real = if v & 0xfc00_0000 == 0x9400_0000 {
            v.wrapping_sub(at >> 2) & 0x03ff_ffff | 0x9400_0000
        } else if v & 0x9f00_0000 == 0x9000_0000 {
            let v = v.wrapping_sub(0x9000_0000).wrapping_add(PAGE);
            if v & 0x00e0_0000 != 0 {
                continue; // too far away to have been changed
            }
            let page = (v & 0xffff_ffe0 | v >> 26).wrapping_sub(at >> 9 & !7);
            v & 0x1f | 0x9000_0000 | page << 26 | 0x00ff_ffe0 & (page & (2 * PAGE - 1)).wrapping_sub(PAGE)
        } else {
            continue;
        };
        code.copy_from_slice(&real.to_le_bytes());
    }
}

/// The stronger version of that filter, which keeps the targets of calls and jumps in streams of their own.
fn x86_split(main: &[u8], calls: &[u8], jumps: &[u8], choices: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut r = Range::new(choices)?;
    let mut guesses = [HALF; 258];
    let (mut main, mut calls, mut jumps) = (Reader(main), Reader(calls), Reader(jumps));
    let (mut out, mut before) = (Vec::new(), 0);
    while out.len() < size {
        let b = main.byte()?;
        out.push(b);
        let jump = b & 0xfe == 0xe8 || before == 0x0f && b & 0xf0 == 0x80;
        if !jump {
            before = b;
            continue;
        }
        if out.len() == size {
            break;
        }
        let guess = match b {
            0xe8 => usize::from(before),
            0xe9 => 256,
            _ => 257,
        };
        before = b;
        if r.bit(&mut guesses[guess]) == 1 {
            let from = if b == 0xe8 { &mut calls } else { &mut jumps };
            let to = u32::from_be_bytes(from.take(4)?.try_into().ok()?).wrapping_sub(out.len() as u32 + 4);
            out.extend(to.to_le_bytes());
            before = (to >> 24) as u8;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_every_length() {
        let read = |b: &[u8]| Reader(b).number();
        assert_eq!(read(&[0x7f]), Some(0x7f));
        assert_eq!(read(&[0x81, 0x02]), Some(0x102));
        assert_eq!(read(&[0xc1, 0x02, 0x03]), Some(0x1_0302));
        assert_eq!(read(&[0xff, 1, 2, 3, 4, 5, 6, 7, 8]), Some(0x0807_0605_0403_0201));
        assert_eq!(read(&[0xff, 1]), None);
    }

    #[test]
    fn nonsense_does_no_harm() {
        let mut seed = 1u32;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (seed >> 24) as u8
                })
                .collect()
        };
        for round in 0..300 {
            let mut data = noise(400);
            data[0] = 0;
            lzma(&[(round % 225) as u8], &data, 5000);
            x86_split(&data[100..], &data[..50], &data[50..], &data, 2000);
            let mut code = data.clone();
            code.iter_mut().step_by(3).for_each(|b| *b = 0xe8);
            x86(&mut code);
            arm64(&mut code, round as u32);
            data[0] = [1, 2, 0x80, 0xa0, 0xc0, 0xe0][round % 6];
            lzma2(&data, 5000);
            list(&mut Reader(&data));
            data[0] = 4;
            list(&mut Reader(&data));
        }
    }
}
