//! Unpacks RAR 5 data: copies of earlier text and single letters, both written in codes that are shorter the more often
//! they are used, with filters for programs on top.

const LETTERS: usize = 306;
const LOW_DISTANCES: usize = 16;
const LENGTHS: usize = 44;

pub struct Bits<'a> {
    pub data: &'a [u8],
    pub at: usize,
}

impl Bits<'_> {
    /// The next 16 bits, without moving on. Past the end there are only zeros.
    fn peek(&self) -> usize {
        let byte = |i: usize| usize::from(self.data.get(self.at / 8 + i).copied().unwrap_or(0));
        (byte(0) << 16 | byte(1) << 8 | byte(2)) >> (8 - self.at % 8) & 0xffff
    }

    pub fn take(&mut self, count: usize) -> usize {
        let mut value = 0;
        let mut left = count;
        while left > 0 {
            let part = left.min(16);
            value = value << part | self.peek() >> (16 - part);
            self.at += part;
            left -= part;
        }
        value
    }
}

/// Codes of up to 16 bits, shorter ones first.
#[derive(Clone, Default)]
pub struct Codes {
    /// For each length: where its codes end, as 16 bits, and how many symbols come before them.
    ends: [usize; 17],
    before: [usize; 17],
    symbols: Vec<u16>,
    /// What the next 9 bits mean, if that is enough: (symbol, length).
    quick: Vec<(u16, u8)>,
}

impl Codes {
    pub fn new(lengths: &[u8]) -> Codes {
        let mut counts = [0; 17];
        lengths.iter().filter(|&&l| l > 0).for_each(|&l| counts[usize::from(l)] += 1);
        let mut codes = Codes::default();
        let (mut end, mut seen) = (0, 0);
        for length in 1..17 {
            end += counts[length] << (16 - length);
            codes.ends[length] = end;
            codes.before[length] = seen;
            seen += counts[length];
        }
        for length in 1..17 {
            codes.symbols.extend((0..lengths.len()).filter(|&s| usize::from(lengths[s]) == length).map(|s| s as u16));
        }
        codes.quick = (0..512).map(|start| codes.find(start << 7).filter(|f| f.1 <= 9).unwrap_or((0, 0))).collect();
        codes
    }

    fn find(&self, bits: usize) -> Option<(u16, u8)> {
        let length = (1..17).find(|&l| bits < self.ends[l])?;
        let index = self.before[length] + ((bits - self.ends[length - 1]) >> (16 - length));
        Some((*self.symbols.get(index)?, length as u8))
    }

    pub fn read(&self, b: &mut Bits) -> Option<usize> {
        let bits = b.peek();
        let quick = *self.quick.get(bits >> 7)?;
        let (symbol, length) = if quick.1 > 0 { quick } else { self.find(bits)? };
        b.at += usize::from(length);
        Some(symbol.into())
    }
}

struct Filter {
    kind: usize,
    channels: usize,
    start: usize,
    size: usize,
}

/// What carries over from one file to the next in a solid archive.
#[derive(Default)]
pub struct Unpacker {
    /// The text so far, for copying from. Kept without the filters' changes.
    text: Vec<u8>,
    codes: [Codes; 4],
    distances: [usize; 4],
    length: usize,
}

impl Unpacker {
    /// Unpacks one file. `large` is for archives with dictionaries of more than 4 GB, which know more distances.
    /// `dictionary`: how far back copies can reach.
    pub fn unpack(&mut self, data: &[u8], size: usize, dictionary: usize, large: bool) -> Option<Vec<u8>> {
        // Text too far back to copy from can go.
        let extra = self.text.len().saturating_sub(dictionary);
        if extra > dictionary.max(16 << 20) {
            self.text.drain(..extra);
        }
        let start = self.text.len();
        let mut filters: Vec<Filter> = Vec::new();
        let mut b = Bits { data, at: 0 };
        let (mut end, mut last) = (0, false);
        while self.text.len() - start < size {
            while b.at >= end {
                if last {
                    return None; // over, too early
                }
                (end, last) = self.block(&mut b, large)?;
            }
            let symbol = self.codes[0].read(&mut b)?;
            match symbol {
                0..256 => self.text.push(symbol as u8),
                256 => {
                    let number = |b: &mut Bits| {
                        let bytes = b.take(2) + 1;
                        (0..bytes).map(|i| b.take(8) << (8 * i)).sum::<usize>()
                    };
                    let (from, size) = (number(&mut b), number(&mut b));
                    let kind = b.take(3);
                    let channels = if kind == 0 { b.take(5) + 1 } else { 0 };
                    if filters.len() > 8192 || size > 4 << 20 {
                        return None;
                    }
                    filters.push(Filter { kind, channels, start: self.text.len() - start + from, size });
                }
                257 => {
                    if self.length > 0 {
                        self.copy(self.length, self.distances[0], start + size)?;
                    }
                }
                258..262 => {
                    let which = symbol - 258;
                    self.distances[..=which].rotate_right(1);
                    let slot = self.codes[3].read(&mut b)?;
                    self.length = length(slot, &mut b);
                    self.copy(self.length, self.distances[0], start + size)?;
                }
                _ => {
                    let mut length = length(symbol - 262, &mut b);
                    let slot = self.codes[1].read(&mut b)?;
                    let mut distance = 1 + slot;
                    if slot >= 4 {
                        let bits = slot / 2 - 1;
                        distance = 1 + ((2 | slot & 1) << bits);
                        if bits >= 4 {
                            distance += b.take(bits - 4) << 4;
                            distance += self.codes[2].read(&mut b)?;
                        } else {
                            distance += b.take(bits);
                        }
                    }
                    length += usize::from(distance > 0x100) + usize::from(distance > 0x2000) + usize::from(distance > 0x40000);
                    self.distances = [distance, self.distances[0], self.distances[1], self.distances[2]];
                    self.length = length;
                    self.copy(length, distance, start + size)?;
                }
            }
        }
        let mut out = self.text[start..].to_vec();
        for f in filters {
            // Filters stand in the order of the text they change, and don't overlap.
            let part = out.get_mut(f.start..f.start.checked_add(f.size)?)?;
            match f.kind {
                0 => delta(part, f.channels),
                1 | 2 => x86(part, f.start, f.kind == 2),
                3 => arm(part, f.start),
                _ => return None,
            }
        }
        Some(out)
    }

    fn copy(&mut self, length: usize, distance: usize, until: usize) -> Option<()> {
        let from = self.text.len().checked_sub(distance).filter(|_| distance > 0)?;
        for i in from..from + length.min(until - self.text.len()) {
            self.text.push(self.text[i]);
        }
        Some(())
    }

    /// Reads the start of a block, with new codes if it has them. Returns where it ends, and whether it is the last.
    fn block(&mut self, b: &mut Bits, large: bool) -> Option<(usize, bool)> {
        b.at = b.at.div_ceil(8) * 8;
        if b.at / 8 >= b.data.len() {
            return None;
        }
        let (flags, check) = (b.take(8), b.take(8));
        let bytes = (flags >> 3 & 3) + 1;
        let (mut size, mut sum) = (0, 0x5a ^ flags);
        for i in 0..bytes {
            let byte = b.take(8);
            size |= byte << (8 * i);
            sum ^= byte;
        }
        if bytes == 4 || sum != check {
            return None;
        }
        let end = b.at + (size.checked_sub(1)? * 8) + (flags & 7) + 1;
        if flags & 0x80 != 0 {
            self.read_codes(b, large)?;
        }
        Some((end, flags & 0x40 != 0))
    }

    fn read_codes(&mut self, b: &mut Bits, large: bool) -> Option<()> {
        // The lengths of the codes are written in a small code of their own.
        let mut short = [0u8; 20];
        let mut i = 0;
        while i < 20 {
            let length = b.take(4);
            let zeros = if length == 15 { b.take(4) } else { 0 };
            if zeros > 0 {
                i += zeros + 2;
                continue;
            }
            short[i] = length as u8;
            i += 1;
        }
        let short = Codes::new(&short);
        let sizes = [LETTERS, if large { 80 } else { 64 }, LOW_DISTANCES, LENGTHS];
        let all = sizes.iter().sum();
        let mut lengths: Vec<u8> = Vec::with_capacity(all);
        while lengths.len() < all {
            let symbol = short.read(b)?;
            let (value, count) = match symbol {
                0..16 => (symbol as u8, 1),
                16 => (*lengths.last()?, b.take(3) + 3),
                17 => (*lengths.last()?, b.take(7) + 11),
                18 => (0, b.take(3) + 3),
                _ => (0, b.take(7) + 11),
            };
            lengths.extend(std::iter::repeat_n(value, count.min(all - lengths.len())));
        }
        let mut rest = lengths.as_slice();
        for (codes, size) in self.codes.iter_mut().zip(sizes) {
            let (part, after) = rest.split_at(size);
            *codes = Codes::new(part);
            rest = after;
        }
        Some(())
    }
}

fn length(slot: usize, b: &mut Bits) -> usize {
    if slot < 8 {
        return 2 + slot;
    }
    let bits = slot / 4 - 1;
    2 + ((4 | slot & 3) << bits) + b.take(bits)
}

// ---------- filters ----------

/// Differences within each channel, as in pictures and sound.
fn delta(data: &mut [u8], channels: usize) {
    let packed = data.to_vec();
    let mut from = packed.iter();
    for channel in 0..channels {
        let mut before = 0u8;
        for (to, change) in (channel..data.len()).step_by(channels).zip(&mut from) {
            before = before.wrapping_sub(*change);
            data[to] = before;
        }
    }
}

/// Calls (and jumps) to the same place were turned into the same bytes.
fn x86(data: &mut [u8], start: usize, jumps: bool) {
    const SPAN: u32 = 0x100_0000;
    let mut at = 0;
    while at + 4 < data.len() {
        let b = data[at];
        at += 1;
        if b != 0xe8 && !(jumps && b == 0xe9) {
            continue;
        }
        let offset = (at + start) as u32 % SPAN;
        let address = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        let real = if address & 0x8000_0000 != 0 {
            (address.wrapping_add(offset) & 0x8000_0000 == 0).then(|| address.wrapping_add(SPAN))
        } else {
            (address.wrapping_sub(SPAN) & 0x8000_0000 != 0).then(|| address.wrapping_sub(offset))
        };
        if let Some(real) = real {
            data[at..at + 4].copy_from_slice(&real.to_le_bytes());
        }
        at += 4;
    }
}

fn arm(data: &mut [u8], start: usize) {
    for at in (0..data.len().saturating_sub(3)).step_by(4) {
        if data[at + 3] == 0xeb {
            let address = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], 0]).wrapping_sub(((start + at) / 4) as u32);
            data[at..at + 3].copy_from_slice(&address.to_le_bytes()[..3]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonsense_does_no_harm() {
        let mut seed = 3u32;
        for round in 0..3000 {
            let mut data: Vec<u8> = (0..300)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (seed >> 24) as u8
                })
                .collect();
            // A valid start, so the codes and the text after them get read.
            data[0] = 0xc0 | 0x08 | (round % 8) as u8;
            (data[2], data[3]) = (0x20, 1);
            data[1] = 0x5a ^ data[0] ^ data[2] ^ data[3];
            let mut u = Unpacker::default();
            for _ in 0..2 {
                u.unpack(&data, 5000, 1 << 17, round % 2 == 0);
            }
        }
    }
}
