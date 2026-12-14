//! Reads CAB files, Windows' own archives: plain, MSZIP and LZX.

use crate::archive::{Source, clean, piece};
use crate::unrar::{Bits, Codes};

pub struct File {
    pub name: String,
    pub size: u64,
    /// Which folder it is in, and where it starts there. None if it goes on in another CAB.
    pub place: Option<(usize, u64)>,
}

/// Files that are packed together.
pub struct Folder {
    start: u64,
    blocks: usize,
    method: u16,
    /// Room that the maker of the CAB kept free in front of each block.
    extra: u64,
}

const FRAME: usize = 1 << 15;

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?).into())
}

pub fn read(source: &mut Source) -> Option<(Vec<File>, Vec<Folder>)> {
    let head = piece(source, 0, 2048)?;
    let (folders, files, flags) = (u16_at(&head, 26)?, u16_at(&head, 28)?, u16_at(&head, 30)?);
    let mut at = 36;
    let (mut own, mut per_folder, mut per_block) = (0, 0, 0);
    if flags & 4 != 0 {
        (own, per_folder, per_block) = (usize::from(u16_at(&head, 36)?), usize::from(*head.get(38)?), u64::from(*head.get(39)?));
        at += 4;
    }
    at += own;
    // The names of the CABs before and after this one, and of the disks they are on.
    let names = piece(source, at as u64, 1024)?;
    let mut skipped = 0;
    for _ in 0..2 * ((flags & 1) + (flags >> 1 & 1)) {
        skipped += names.get(skipped..)?.iter().position(|&b| b == 0)? + 1;
    }
    let list = piece(source, (at + skipped) as u64, u64::from(folders) * (8 + per_folder as u64))?;
    let folders = list
        .chunks_exact(8 + per_folder)
        .map(|f| Some(Folder { start: u32_at(f, 0)?, blocks: u16_at(f, 4)?.into(), method: u16_at(f, 6)?, extra: per_block }))
        .collect::<Option<Vec<_>>>()?;
    let list = piece(source, u32_at(&head, 16)?, u64::from(files) * (16 + 256))?;
    let (mut found, mut rest) = (Vec::new(), list.as_slice());
    for _ in 0..files {
        let end = rest.get(16..)?.iter().position(|&b| b == 0)? + 16;
        let raw = &rest[16..end];
        // Names are UTF-8 if marked so, else in an older alphabet where only plain letters are certain.
        let name = String::from_utf8_lossy(raw);
        let folder = usize::from(u16_at(rest, 8)?);
        let place = (folder < folders.len()).then_some((folder, u32_at(rest, 4)?));
        found.push(File { name: clean(&name), size: u32_at(rest, 0)?, place });
        rest = &rest[end + 1..];
    }
    Some((found, folders))
}

impl Folder {
    /// Everything in the folder, if that is at most `max` bytes.
    pub fn unpack(&self, source: &mut Source, max: usize) -> Option<Vec<u8>> {
        let mut at = self.start;
        let mut out = Vec::new();
        let (mut packed, mut total) = (Vec::new(), 0);
        for _ in 0..self.blocks {
            let head = piece(source, at, 8)?;
            let (size, full) = (u16_at(&head, 4)?, usize::from(u16_at(&head, 6)?));
            let data = piece(source, at + 8 + self.extra, size.into()).filter(|d| d.len() == usize::from(size))?;
            at += 8 + self.extra + u64::from(size);
            total += full;
            if total > max || full > FRAME {
                return None;
            }
            match self.method & 15 {
                0 => out.extend(data),
                1 => {
                    // Each block can copy from the ones before it.
                    out = crate::unhide::inflate_after(out, data.strip_prefix(b"CK")?, total, false)?;
                }
                3 => packed.extend(data),
                _ => return None, // Quantum, which nobody has used since the nineties
            }
            if self.method & 15 != 3 && out.len() != total {
                return None;
            }
        }
        if self.method & 15 == 3 { lzx(packed, u32::from(self.method >> 8 & 31), total) } else { Some(out) }
    }
}

// ---------- LZX ----------

/// Reads the lengths of `lengths.len()` codes, written as differences to those of the block before.
fn read_lengths(b: &mut Bits, lengths: &mut [u8]) -> Option<()> {
    let short: Vec<u8> = (0..20).map(|_| b.take(4) as u8).collect();
    let short = Codes::new(&short);
    let mut at = 0;
    while at < lengths.len() {
        let symbol = short.read(b)?;
        let (count, change) = match symbol {
            17 => (b.take(4) + 4, None),
            18 => (b.take(5) + 20, None),
            19 => (b.take(1) + 4, Some(short.read(b)?)),
            _ => (1, Some(symbol)),
        };
        let value = match change {
            Some(change) if change < 17 => ((usize::from(lengths[at]) + 17 - change) % 17) as u8,
            Some(_) => return None,
            None => 0,
        };
        let end = (at + count).min(lengths.len());
        lengths[at..end].fill(value);
        at = end;
    }
    Some(())
}

fn lzx(mut data: Vec<u8>, window: u32, size: usize) -> Option<Vec<u8>> {
    let slots = match window {
        15..=20 => [30, 32, 34, 36, 38, 42][window as usize - 15],
        21 => 50,
        _ => return None,
    };
    let extra = |slot: usize| if slot < 4 { 0 } else { (slot / 2 - 1).min(17) };
    let bases: Vec<usize> = (0..slots)
        .scan(0, |base, slot| {
            let this = *base;
            *base += 1 << extra(slot);
            Some(this)
        })
        .collect();
    // It is read in pairs of bytes, with the second one first.
    data.resize(data.len().next_multiple_of(2), 0);
    data.chunks_exact_mut(2).for_each(|p| p.swap(0, 1));
    let mut b = Bits { data: &data, at: 0 };
    let program_size = if b.take(1) == 1 { (b.take(16) << 16 | b.take(16)) as u32 } else { 0 };
    let mut out: Vec<u8> = Vec::new();
    let mut last = [1usize; 3];
    let (mut main_lengths, mut long_lengths) = (vec![0u8; 256 + 8 * slots], [0u8; 249]);
    while out.len() < size {
        if b.at > data.len() * 8 {
            return None;
        }
        let kind = b.take(3);
        let end = out.len() + (b.take(16) << 8 | b.take(8));
        if kind == 3 {
            // As it is, after a gap of 1 to 16 bits.
            b.at = (b.at / 16 + 1) * 16;
            let byte = |at: usize| data.get(at ^ 1).copied();
            let mut at = b.at / 8;
            for l in &mut last {
                *l = (0..4).map(|i| Some(usize::from(byte(at + i)?) << (8 * i))).sum::<Option<usize>>()?;
                at += 4;
            }
            while out.len() < end.min(size) {
                out.push(byte(at)?);
                at += 1;
            }
            b.at = at.next_multiple_of(2) * 8;
            continue;
        }
        if kind != 1 && kind != 2 {
            return None;
        }
        let aligned = if kind == 2 { Codes::new(&(0..8).map(|_| b.take(3) as u8).collect::<Vec<_>>()) } else { Codes::default() };
        read_lengths(&mut b, &mut main_lengths[..256])?;
        read_lengths(&mut b, &mut main_lengths[256..])?;
        read_lengths(&mut b, &mut long_lengths)?;
        let (main, long) = (Codes::new(&main_lengths), Codes::new(&long_lengths));
        while out.len() < end.min(size) {
            let before = out.len();
            let symbol = main.read(&mut b)?;
            if symbol < 256 {
                out.push(symbol as u8);
            } else {
                let mut length = (symbol - 256) & 7;
                if length == 7 {
                    length += long.read(&mut b)?;
                }
                let slot = (symbol - 256) >> 3;
                if slot < 3 {
                    last.swap(0, slot);
                } else {
                    let bits = extra(slot);
                    let more = if kind == 2 && bits >= 3 { (b.take(bits - 3) << 3) + aligned.read(&mut b)? } else { b.take(bits) };
                    last = [bases.get(slot)? - 2 + more, last[0], last[1]];
                }
                let from = out.len().checked_sub(last[0]).filter(|_| last[0] > 0)?;
                for i in from..from + length + 2 {
                    out.push(out[i]);
                }
            }
            // Every 32 KB it starts on a fresh pair of bytes.
            if before / FRAME != out.len() / FRAME {
                b.at = b.at.next_multiple_of(16);
            }
        }
    }
    out.truncate(size);
    if program_size > 0 {
        for (i, frame) in out.chunks_mut(FRAME).enumerate().take(32768) {
            calls(frame, (i * FRAME) as i32, program_size as i32);
        }
    }
    Some(out)
}

/// Undoes the filter for programs: calls to the same place had been turned into the same bytes.
fn calls(frame: &mut [u8], start: i32, size: i32) {
    let mut at = 0;
    while at + 10 < frame.len() {
        if frame[at] != 0xe8 {
            at += 1;
            continue;
        }
        let here = start + at as i32;
        let to = i32::from_le_bytes(frame[at + 1..at + 5].try_into().unwrap());
        if to >= -here && to < size {
            let real = if to >= 0 { to - here } else { to.wrapping_add(size) };
            frame[at + 1..at + 5].copy_from_slice(&real.to_le_bytes());
        }
        at += 5;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonsense_does_no_harm() {
        let mut seed = 5u32;
        for round in 0..2000u32 {
            let mut data: Vec<u8> = (0..400)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (seed >> 24) as u8
                })
                .collect();
            data[1] = (round % 4) as u8 * 0x10;
            lzx(data, 15 + round % 7, 5000);
        }
    }
}
