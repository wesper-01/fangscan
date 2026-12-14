//! Two rare ways of packing in 7z files: PPMd (version H), which guesses each letter from the ones before it, and bzip2.
//!
//! PPMd keeps its model in a fixed amount of memory and starts over when that is full. Whoever packed the file ran out at
//! the same moment, so memory has to be handed out in exactly the same way: the arena below follows that design to the
//! byte. Positions in it are plain numbers and every access is checked.

const MAX_ORDER: usize = 64;
const UNIT: usize = 12;
const SIZES: usize = 38;
const MAX_FREQ: u32 = 124;
const PERIOD: u32 = 7;
const ESCAPES: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const FIRST_BINARY: [u16; 8] = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051];

#[derive(Clone, Copy, Default)]
struct See {
    sum: u16,
    shift: u8,
    count: u8,
}

/// A letter that can follow, how often it did, and where to go on after it. In memory: 1 + 1 + 4 bytes.
#[derive(Clone, Copy)]
struct State {
    letter: u8,
    freq: u8,
    next: usize,
}

struct Range<'a> {
    data: &'a [u8],
    at: usize,
    range: u32,
    code: u32,
}

impl Range<'_> {
    fn new(data: &[u8]) -> Option<Range<'_>> {
        let code = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?);
        (data[0] == 0).then_some(Range { data, at: 5, range: !0, code })
    }

    fn threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range.max(1)
    }

    fn decode(&mut self, start: u32, size: u32) {
        self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.more();
    }

    fn bit(&mut self, zero: u32) -> bool {
        let bound = (self.range >> 14) * zero;
        let one = self.code >= bound;
        if one {
            self.code -= bound;
            self.range -= bound;
        } else {
            self.range = bound;
        }
        self.more();
        one
    }

    fn more(&mut self) {
        for _ in 0..2 {
            if self.range < 1 << 24 {
                self.code = self.code << 8 | u32::from(self.data.get(self.at).copied().unwrap_or(0));
                self.range <<= 8;
                self.at += 1;
            }
        }
    }
}

// A context, in memory: the number of letters (2 bytes), the sum of their frequencies (2), the place of the list (4) and
// the next shorter context (4). One with a single letter keeps it in place of the sum and the list.
struct Model {
    mem: Vec<u8>,
    base: usize,
    size: usize,
    max_order: usize,
    min_context: usize,
    max_context: usize,
    found: usize,
    order_fall: usize,
    escape: u32,
    previous: u32,
    high_bits: usize,
    run: i32,
    first_run: i32,
    glue: u32,
    text: usize,
    units_start: usize,
    low: usize,
    high: usize,
    free: [usize; SIZES],
    to_units: [u8; SIZES],
    to_index: [u8; 128],
    group: [u8; 256],
    see_group: [u8; 256],
    binary: [[u16; 64]; 128],
    see: [[See; 16]; 25],
}

impl Model {
    fn new(max_order: usize, size: usize) -> Model {
        let mut to_units = [0; SIZES];
        let mut to_index = [0; 128];
        let mut k = 0;
        for i in 0..SIZES {
            for _ in 0..if i >= 12 { 4 } else { (i >> 2) + 1 } {
                to_index[k] = i as u8;
                k += 1;
            }
            to_units[i] = k as u8;
        }
        let mut group = [6; 256];
        group[0] = 0;
        group[1] = 2;
        group[2..11].fill(4);
        let mut see_group = [0; 256];
        let (mut m, mut left) = (3u8, 1);
        for (i, g) in see_group.iter_mut().enumerate() {
            if i < 3 {
                *g = i as u8;
                continue;
            }
            *g = m;
            left -= 1;
            if left == 0 {
                m += 1;
                left = m - 2;
            }
        }
        let base = 4 - (size & 3);
        let mut model = Model {
            mem: vec![0; base + size + UNIT],
            base,
            size,
            max_order,
            min_context: 0,
            max_context: 0,
            found: 0,
            order_fall: 0,
            escape: 0,
            previous: 0,
            high_bits: 0,
            run: 0,
            first_run: 0,
            glue: 0,
            text: 0,
            units_start: 0,
            low: 0,
            high: 0,
            free: [0; SIZES],
            to_units,
            to_index,
            group,
            see_group,
            binary: [[0; 64]; 128],
            see: [[See::default(); 16]; 25],
        };
        model.restart();
        model
    }

    fn u16(&self, at: usize) -> usize {
        usize::from(u16::from_le_bytes([self.mem[at], self.mem[at + 1]]))
    }

    fn set_u16(&mut self, at: usize, v: usize) {
        self.mem[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
    }

    fn u32(&self, at: usize) -> usize {
        u32::from_le_bytes(self.mem[at..at + 4].try_into().unwrap()) as usize
    }

    fn set_u32(&mut self, at: usize, v: usize) {
        self.mem[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
    }

    fn state(&self, at: usize) -> State {
        State { letter: self.mem[at], freq: self.mem[at + 1], next: self.u32(at + 2) }
    }

    fn set_state(&mut self, at: usize, s: State) {
        self.mem[at] = s.letter;
        self.mem[at + 1] = s.freq;
        self.set_u32(at + 2, s.next);
    }

    fn letter(&self, at: usize) -> u8 {
        self.mem[at]
    }

    fn freq(&self, at: usize) -> u32 {
        self.mem[at + 1].into()
    }

    fn count(&self, context: usize) -> usize {
        self.u16(context)
    }

    fn sum(&self, context: usize) -> usize {
        self.u16(context + 2)
    }

    fn add_sum(&mut self, context: usize, more: usize) {
        self.set_u16(context + 2, self.u16(context + 2) + more);
    }

    /// Where the list of letters is: a single one sits in the context itself.
    fn states(&self, context: usize) -> usize {
        if self.count(context) == 1 { context + 2 } else { self.u32(context + 4) }
    }

    fn shorter(&self, context: usize) -> usize {
        self.u32(context + 8)
    }

    fn find(&self, context: usize, letter: u8) -> usize {
        let states = self.states(context);
        (0..self.count(context)).map(|i| states + i * 6).find(|&s| self.letter(s) == letter).unwrap_or(states)
    }

    fn swap(&mut self, a: usize, b: usize) {
        let (x, y) = (self.state(a), self.state(b));
        self.set_state(a, y);
        self.set_state(b, x);
    }

    fn restart(&mut self) {
        self.free = [0; SIZES];
        self.text = self.base;
        self.high = self.text + self.size;
        self.low = self.high - self.size / 8 / UNIT * 7 * UNIT;
        self.units_start = self.low;
        self.glue = 0;
        self.order_fall = self.max_order;
        self.first_run = -(self.max_order.min(12) as i32) - 1;
        self.run = self.first_run;
        self.previous = 0;
        self.high -= UNIT;
        self.min_context = self.high;
        self.max_context = self.high;
        let context = self.min_context;
        self.set_u16(context, 256);
        self.set_u16(context + 2, 257);
        self.found = self.low;
        self.low += 128 * UNIT;
        self.set_u32(context + 4, self.found);
        self.set_u32(context + 8, 0);
        for i in 0..256 {
            self.set_state(self.found + i * 6, State { letter: i as u8, freq: 1, next: 0 });
        }
        for i in 0..128 {
            for k in 0..64 {
                self.binary[i][k] = (1 << 14) - FIRST_BINARY[k % 8] / (i as u16 + 2);
            }
        }
        for i in 0..25 {
            self.see[i] = [See { sum: (5 * i as u16 + 10) << (PERIOD - 4), shift: PERIOD as u8 - 4, count: 4 }; 16];
        }
    }

    // ---------- memory ----------

    fn units(&self, index: usize) -> usize {
        self.to_units[index].into()
    }

    fn index(&self, units: usize) -> usize {
        self.to_index[units - 1].into()
    }

    fn give_back(&mut self, at: usize, index: usize) {
        self.set_u32(at, self.free[index]);
        self.free[index] = at;
    }

    fn reuse(&mut self, index: usize) -> usize {
        let at = self.free[index];
        self.free[index] = self.u32(at);
        at
    }

    /// Gives back `units` units, as one piece or two.
    fn give_back_units(&mut self, at: usize, units: usize) {
        let mut index = self.index(units);
        if self.units(index) != units {
            index -= 1;
            let k = self.units(index);
            self.give_back(at + k * UNIT, units - k - 1);
        }
        self.give_back(at, index);
    }

    fn split(&mut self, at: usize, old: usize, new: usize) {
        let (from, to) = (self.units(old), self.units(new));
        self.give_back_units(at + to * UNIT, from - to);
    }

    /// Joins free pieces that lie next to each other. While this runs a piece holds: a mark (2 bytes, 0 = free), its size
    /// in units (2), the next one (4) and the one before (4).
    fn join(&mut self) {
        let head = self.base + self.size;
        let mut n = head;
        self.glue = 255;
        for i in 0..SIZES {
            let mut next = std::mem::take(&mut self.free[i]);
            while next != 0 {
                let after = self.u32(next);
                self.set_u32(next + 4, n);
                self.set_u32(n + 8, next);
                n = next;
                self.set_u16(next, 0);
                self.set_u16(next + 2, self.units(i));
                next = after;
            }
        }
        self.set_u16(head, 1);
        self.set_u32(head + 4, n);
        self.set_u32(n + 8, head);
        if self.low != self.high {
            self.set_u16(self.low, 1);
        }
        while n != head {
            let mut units = self.u16(n + 2);
            loop {
                let other = n + units * UNIT;
                if self.u16(other) != 0 || units + self.u16(other + 2) >= 0x10000 {
                    break;
                }
                units += self.u16(other + 2);
                let (next, before) = (self.u32(other + 4), self.u32(other + 8));
                self.set_u32(before + 4, next);
                self.set_u32(next + 8, before);
                self.set_u16(n + 2, units);
            }
            n = self.u32(n + 4);
        }
        n = self.u32(head + 4);
        while n != head {
            let next = self.u32(n + 4);
            let (mut at, mut units) = (n, self.u16(n + 2));
            while units > 128 {
                self.give_back(at, SIZES - 1);
                at += 128 * UNIT;
                units -= 128;
            }
            self.give_back_units(at, units);
            n = next;
        }
    }

    fn take_rare(&mut self, index: usize) -> Option<usize> {
        if self.glue == 0 {
            self.join();
            if self.free[index] != 0 {
                return Some(self.reuse(index));
            }
        }
        let Some(bigger) = (index + 1..SIZES).find(|&i| self.free[i] != 0) else {
            let bytes = self.units(index) * UNIT;
            self.glue -= 1;
            // Last resort: the room between the text and the units.
            return (self.units_start - self.text > bytes).then(|| {
                self.units_start -= bytes;
                self.units_start
            });
        };
        let at = self.reuse(bigger);
        self.split(at, bigger, index);
        Some(at)
    }

    fn take(&mut self, index: usize) -> Option<usize> {
        if self.free[index] != 0 {
            return Some(self.reuse(index));
        }
        let bytes = self.units(index) * UNIT;
        if bytes <= self.high - self.low {
            self.low += bytes;
            return Some(self.low - bytes);
        }
        self.take_rare(index)
    }

    fn take_context(&mut self) -> Option<usize> {
        if self.high != self.low {
            self.high -= UNIT;
            Some(self.high)
        } else if self.free[0] != 0 {
            Some(self.reuse(0))
        } else {
            self.take_rare(0)
        }
    }

    fn shrink(&mut self, at: usize, old: usize, new: usize) -> usize {
        let (from, to) = (self.index(old), self.index(new));
        if from == to {
            return at;
        }
        if self.free[to] != 0 {
            let place = self.reuse(to);
            self.mem.copy_within(at..at + new * UNIT, place);
            self.give_back(at, from);
            return place;
        }
        self.split(at, from, to);
        at
    }

    // ---------- learning ----------

    fn new_contexts(&mut self, skip: bool) -> Option<usize> {
        let found = self.state(self.found);
        let branch = found.next;
        let mut c = self.min_context;
        let mut waiting = Vec::with_capacity(MAX_ORDER);
        if !skip {
            waiting.push(self.found);
        }
        while self.shorter(c) != 0 {
            c = self.shorter(c);
            let s = self.find(c, found.letter);
            let next = self.u32(s + 2);
            if next != branch {
                c = next;
                if waiting.is_empty() {
                    return Some(c);
                }
                break;
            }
            waiting.push(s);
        }
        let letter = self.mem[branch];
        let s = self.find(c, letter);
        let freq = if self.count(c) == 1 {
            self.freq(s)
        } else {
            let cf = self.freq(s) - 1;
            let s0 = (self.sum(c) - self.count(c)) as u32 - cf;
            1 + if 2 * cf <= s0 { u32::from(5 * cf > s0) } else { (2 * cf + 3 * s0 - 1) / (2 * s0) }
        };
        let up = State { letter, freq: freq as u8, next: branch + 1 };
        while let Some(s) = waiting.pop() {
            let new = self.take_context()?;
            self.set_u16(new, 1);
            self.set_state(new + 2, up);
            self.set_u32(new + 8, c);
            self.set_u32(s + 2, new);
            c = new;
        }
        Some(c)
    }

    fn update(&mut self) {
        if self.learn().is_none() {
            self.restart(); // memory is full
        }
    }

    fn learn(&mut self) -> Option<()> {
        let found = self.state(self.found);
        if u32::from(found.freq) < MAX_FREQ / 4 && self.shorter(self.min_context) != 0 {
            let c = self.shorter(self.min_context);
            let mut s = self.find(c, found.letter);
            if self.count(c) == 1 {
                if self.freq(s) < 32 {
                    self.mem[s + 1] += 1;
                }
            } else {
                if s != self.states(c) && self.freq(s) >= self.freq(s - 6) {
                    self.swap(s, s - 6);
                    s -= 6;
                }
                if self.freq(s) < MAX_FREQ - 9 {
                    self.mem[s + 1] += 2;
                    self.add_sum(c, 2);
                }
            }
        }
        if self.order_fall == 0 {
            let c = self.new_contexts(true)?;
            self.min_context = c;
            self.max_context = c;
            self.set_u32(self.found + 2, c);
            return Some(());
        }
        self.mem[self.text] = found.letter;
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            return None;
        }
        // Read again: the swap above may have moved what `found` points at.
        let mut next = self.u32(self.found + 2);
        if next != 0 {
            if next <= successor {
                next = self.new_contexts(false)?;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = next;
                self.text -= usize::from(self.max_context != self.min_context);
            }
        } else {
            self.set_u32(self.found + 2, successor);
            next = self.min_context;
        }
        let found_freq = self.freq(self.found) as usize;
        let letter = self.letter(self.found);
        let ns = self.count(self.min_context);
        let s0 = self.sum(self.min_context).wrapping_sub(ns).wrapping_sub(found_freq - 1);
        let mut c = self.max_context;
        while c != self.min_context {
            let n = self.count(c);
            if n != 1 {
                if n & 1 == 0 {
                    let old = n >> 1;
                    let i = self.index(old);
                    if i != self.index(old + 1) {
                        let place = self.take(i + 1)?;
                        let from = self.u32(c + 4);
                        self.mem.copy_within(from..from + old * UNIT, place);
                        self.give_back(from, i);
                        self.set_u32(c + 4, place);
                    }
                }
                let more = usize::from(2 * n < ns) + 2 * usize::from(4 * n <= ns && self.sum(c) <= 8 * n);
                self.add_sum(c, more);
            } else {
                let place = self.take(0)?;
                let mut s = self.state(c + 2);
                s.freq = if u32::from(s.freq) < MAX_FREQ / 4 - 1 { s.freq << 1 } else { MAX_FREQ as u8 - 4 };
                self.set_state(place, s);
                self.set_u32(c + 4, place);
                self.set_u16(c + 2, usize::from(s.freq) + self.escape as usize + usize::from(ns > 3));
            }
            let cf = 2 * found_freq * (self.sum(c) + 6);
            let sf = s0 + self.sum(c);
            let freq = if cf < 6 * sf {
                self.add_sum(c, 3);
                1 + usize::from(cf > sf) + usize::from(cf >= 4 * sf)
            } else {
                let freq = 4 + usize::from(cf >= 9 * sf) + usize::from(cf >= 12 * sf) + usize::from(cf >= 15 * sf);
                self.add_sum(c, freq);
                freq
            };
            let s = self.u32(c + 4) + n * 6;
            self.set_state(s, State { letter, freq: freq as u8, next: successor });
            self.set_u16(c, n + 1);
            c = self.shorter(c);
        }
        self.min_context = next;
        self.max_context = next;
        Some(())
    }

    /// Halves all frequencies of the current context, when one has grown too big.
    fn rescale(&mut self) {
        let c = self.min_context;
        let states = self.states(c);
        let first = self.state(self.found);
        self.mem.copy_within(states..self.found, states + 6);
        self.set_state(states, first);
        let adder = u32::from(self.order_fall != 0);
        let mut escape = self.sum(c) as i64 - i64::from(first.freq);
        let mut s = states;
        self.mem[s + 1] = ((u32::from(first.freq) + 4 + adder) >> 1) as u8;
        let mut sum = self.freq(s);
        let count = self.count(c);
        for _ in 1..count {
            s += 6;
            escape -= i64::from(self.freq(s));
            self.mem[s + 1] = ((self.freq(s) + adder) >> 1) as u8;
            sum += self.freq(s);
            if self.freq(s) > self.freq(s - 6) {
                let moved = self.state(s);
                let mut to = s;
                while to != states && u32::from(moved.freq) > self.freq(to - 6) {
                    let before = self.state(to - 6);
                    self.set_state(to, before);
                    to -= 6;
                }
                self.set_state(to, moved);
            }
        }
        if self.freq(s) == 0 {
            let mut gone = 0;
            while self.freq(s) == 0 {
                gone += 1;
                s -= 6;
            }
            escape += gone as i64;
            let left = count - gone;
            self.set_u16(c, left);
            let (n0, n1) = ((count + 1) >> 1, (left + 1) >> 1);
            if left == 1 {
                let mut only = self.state(states);
                loop {
                    only.freq -= only.freq >> 1;
                    escape >>= 1;
                    if escape <= 1 {
                        break;
                    }
                }
                self.give_back(states, self.index(n0));
                self.set_state(c + 2, only);
                self.found = c + 2;
                return;
            }
            if n0 != n1 {
                let place = self.shrink(states, n0, n1);
                self.set_u32(c + 4, place);
            }
        }
        self.set_u16(c + 2, (i64::from(sum) + escape - (escape >> 1)) as usize);
        self.found = self.u32(c + 4);
    }

    fn go_on(&mut self) {
        let next = self.u32(self.found + 2);
        if self.order_fall == 0 && next > self.text {
            self.min_context = next;
            self.max_context = next;
        } else {
            self.update();
        }
    }

    fn letter_found(&mut self) {
        self.add_sum(self.min_context, 4);
        self.mem[self.found + 1] += 4;
    }

    // ---------- decoding ----------

    /// The next letter. None at the end, or if the data is broken.
    fn next(&mut self, r: &mut Range) -> Option<u8> {
        let mut masked = [false; 256];
        let c = self.min_context;
        let count = self.count(c);
        if count != 1 {
            let states = self.states(c);
            let total = self.sum(c) as u32;
            let at = r.threshold(total);
            let mut high = 0;
            for i in 0..count {
                let s = states + i * 6;
                let freq = self.freq(s);
                high += freq;
                if high <= at {
                    continue;
                }
                r.decode(high - freq, freq);
                self.found = s;
                let letter = self.letter(s);
                if i == 0 {
                    self.previous = u32::from(2 * freq > total);
                    self.run += self.previous as i32;
                    self.letter_found();
                    if self.freq(s) > MAX_FREQ {
                        self.rescale();
                    }
                } else {
                    self.previous = 0;
                    self.letter_found();
                    if self.freq(s) > self.freq(s - 6) {
                        self.swap(s, s - 6);
                        self.found = s - 6;
                        if self.freq(self.found) > MAX_FREQ {
                            self.rescale();
                        }
                    }
                }
                self.go_on();
                return Some(letter);
            }
            self.previous = 0;
            if at >= total {
                return None;
            }
            self.high_bits = usize::from(self.letter(self.found) >= 0x40) * 8;
            r.decode(high, total - high);
            (0..count).for_each(|i| masked[usize::from(self.letter(states + i * 6))] = true);
        } else {
            let only = c + 2;
            self.high_bits = usize::from(self.letter(self.found) >= 0x40) * 8;
            let shorter = self.count(self.shorter(c));
            let slot = self.previous as usize
                + usize::from(self.group[shorter - 1])
                + self.high_bits
                + 2 * usize::from(self.letter(only) >= 0x40) * 8
                + (self.run >> 26 & 0x20) as usize;
            let guess = &mut self.binary[usize::from(self.mem[only + 1]) - 1][slot];
            let mean = (*guess + (1 << (PERIOD - 2))) >> PERIOD;
            if !r.bit((*guess).into()) {
                *guess += (1 << 7) - mean;
                self.found = only;
                let letter = self.letter(only);
                self.mem[only + 1] += u8::from(self.freq(only) < 128);
                self.previous = 1;
                self.run += 1;
                self.go_on();
                return Some(letter);
            }
            *guess -= mean;
            self.escape = ESCAPES[usize::from(*guess >> 10)].into();
            masked[usize::from(self.letter(only))] = true;
            self.previous = 0;
        }
        // Not one of those: try ever shorter contexts, without the letters already ruled out.
        loop {
            let known = self.count(self.min_context);
            loop {
                self.order_fall += 1;
                self.min_context = self.shorter(self.min_context);
                if self.min_context == 0 {
                    return None;
                }
                if self.count(self.min_context) != known {
                    break;
                }
            }
            let c = self.min_context;
            let (states, count) = (self.states(c), self.count(c));
            let open = |m: &Model, i: &usize| !masked[usize::from(m.letter(states + i * 6))];
            let high: u32 = (0..count).filter(|i| open(self, i)).map(|i| self.freq(states + i * 6)).sum();
            let left = count - known;
            let see = (count != 256).then(|| {
                let wider = self.count(self.shorter(c)).wrapping_sub(count);
                let kind = usize::from(left < wider) + 2 * usize::from(self.sum(c) < 11 * count) + 4 * usize::from(known > left) + self.high_bits;
                (usize::from(self.see_group[left - 1]), kind)
            });
            let escape = see.map_or(1, |(i, k)| {
                let see = &mut self.see[i][k];
                let mean = see.sum >> see.shift;
                see.sum = see.sum.wrapping_sub(mean);
                u32::from(mean).max(1)
            });
            let total = escape + high;
            let at = r.threshold(total);
            if at < high {
                let mut sum = 0;
                let s = (0..count).filter(|i| open(self, i)).map(|i| states + i * 6).find(|&s| {
                    sum += self.freq(s);
                    sum > at
                })?;
                r.decode(sum - self.freq(s), self.freq(s));
                if let Some((i, k)) = see {
                    let see = &mut self.see[i][k];
                    if see.shift < PERIOD as u8 {
                        see.count = see.count.wrapping_sub(1);
                        if see.count == 0 {
                            see.sum <<= 1;
                            see.count = (3u32 << see.shift) as u8;
                            see.shift += 1;
                        }
                    }
                }
                self.found = s;
                let letter = self.letter(s);
                self.letter_found();
                if self.freq(s) > MAX_FREQ {
                    self.rescale();
                }
                self.run = self.first_run;
                self.update();
                return Some(letter);
            }
            if at >= total {
                return None;
            }
            r.decode(high, total - high);
            if let Some((i, k)) = see {
                self.see[i][k].sum = self.see[i][k].sum.wrapping_add(total as u16);
            }
            (0..count).for_each(|i| masked[usize::from(self.letter(states + i * 6))] = true);
        }
    }
}

/// Unpacks PPMd data. `settings`: how many letters back it looks, and the memory it may use.
pub fn ppmd(settings: &[u8], data: &[u8], size: usize) -> Option<Vec<u8>> {
    let (&order, memory) = settings.split_first()?;
    let memory = u32::from_le_bytes(memory.get(..4)?.try_into().ok()?) as usize;
    if !(2..=MAX_ORDER).contains(&order.into()) || !(1 << 11..=256 << 20).contains(&memory) {
        return None;
    }
    let mut r = Range::new(data)?;
    let mut model = Model::new(order.into(), memory);
    let mut out = Vec::new();
    while out.len() < size {
        if r.at > data.len() + 16 {
            return None;
        }
        out.push(model.next(&mut r)?);
    }
    Some(out)
}

// ---------- bzip2 ----------

struct Bits<'a> {
    data: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn take(&mut self, count: usize) -> Option<usize> {
        let mut value = 0;
        for _ in 0..count {
            value = value << 1 | usize::from(*self.data.get(self.at / 8)? >> (7 - self.at % 8) & 1);
            self.at += 1;
        }
        Some(value)
    }
}

/// Unpacks bzip2 data of at most `size` bytes.
pub fn bzip2(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut b = Bits { data, at: 0 };
    if data.get(..3)? != b"BZh" {
        return None;
    }
    let most = usize::from(data.get(3)?.checked_sub(b'0').filter(|n| (1..=9).contains(n))?) * 100_000;
    b.at = 32;
    let mut out = Vec::new();
    while out.len() < size {
        match b.take(48)? {
            0x3141_5926_5359 => bzip2_block(&mut b, most, &mut out)?,
            0x1772_4538_5090 => break,
            _ => return None,
        }
    }
    Some(out)
}

fn bzip2_block(b: &mut Bits, most: usize, out: &mut Vec<u8>) -> Option<()> {
    b.take(32)?; // its checksum: the 7z file has one for the whole
    if b.take(1)? != 0 {
        return None; // shuffled, which no packer has done for decades
    }
    let origin = b.take(24)?;
    // The letters that occur, in a map of maps.
    let rows = b.take(16)?;
    let mut letters = Vec::new();
    for row in (0..16).filter(|r| rows >> (15 - r) & 1 != 0) {
        let columns = b.take(16)?;
        letters.extend((0..16).filter(|c| columns >> (15 - c) & 1 != 0).map(|c| (row * 16 + c) as u8));
    }
    let tables = b.take(3)?;
    let selectors = b.take(15)?;
    if letters.is_empty() || !(2..=6).contains(&tables) || selectors == 0 {
        return None;
    }
    let mut recent: Vec<usize> = (0..tables).collect();
    let mut order = Vec::new();
    for _ in 0..selectors {
        let mut n = 0;
        while b.take(1)? == 1 {
            n += 1;
        }
        let table = *recent.get(n)?;
        recent[..=n].rotate_right(1);
        order.push(table);
    }
    let count = letters.len() + 2;
    // Per table: how many codes there are of each length, and the symbols in order.
    let mut codes = Vec::new();
    for _ in 0..tables {
        let mut length = b.take(5)?;
        let mut lengths = Vec::new();
        for _ in 0..count {
            while b.take(1)? == 1 {
                length = if b.take(1)? == 0 { length + 1 } else { length.checked_sub(1)? };
            }
            if !(1..=20).contains(&length) {
                return None;
            }
            lengths.push(length);
        }
        let mut counts = [0usize; 21];
        lengths.iter().for_each(|&l| counts[l] += 1);
        let mut symbols: Vec<usize> = (0..count).collect();
        symbols.sort_by_key(|&s| lengths[s]);
        codes.push((counts, symbols));
    }
    let (mut block, mut run, mut step): (Vec<u8>, usize, usize) = (Vec::new(), 0, 1);
    'all: for table in order {
        let (counts, symbols) = &codes[table];
        for _ in 0..50 {
            let (mut code, mut first, mut index) = (0, 0, 0);
            let mut symbol = None;
            for &n in &counts[1..] {
                code |= b.take(1)?;
                if code < first + n {
                    symbol = Some(symbols[index + code - first]);
                    break;
                }
                index += n;
                first = (first + n) << 1;
                code <<= 1;
            }
            let symbol = symbol?;
            if symbol < 2 {
                // Runs are written as numbers with the digits 1 and 2.
                run = run.checked_add(step << symbol)?;
                step = step.checked_mul(2)?;
                if run > most {
                    return None;
                }
                continue;
            }
            block.extend(std::iter::repeat_n(letters[0], run));
            (run, step) = (0, 1);
            if symbol == count - 1 {
                break 'all;
            }
            letters[..symbol].rotate_right(1);
            block.push(letters[0]);
            if block.len() > most {
                return None;
            }
        }
    }
    // Back to the original order: each position leads to the one after it.
    let mut starts = [0usize; 257];
    block.iter().for_each(|&l| starts[usize::from(l) + 1] += 1);
    (1..257).for_each(|i| starts[i] += starts[i - 1]);
    let mut next = vec![0u32; block.len()];
    for (i, &l) in block.iter().enumerate() {
        next[starts[usize::from(l)]] = i as u32;
        starts[usize::from(l)] += 1;
    }
    let mut at = *next.get(origin)? as usize;
    // Four equal letters are followed by how many more there are.
    let (mut same, mut before) = (0, None);
    for _ in 0..block.len() {
        let letter = block[at];
        at = next[at] as usize;
        if same == 4 {
            out.extend(std::iter::repeat_n(before?, letter.into()));
            (same, before) = (0, None);
            continue;
        }
        same = if before == Some(letter) { same + 1 } else { 1 };
        before = Some(letter);
        out.push(letter);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonsense_does_no_harm() {
        let mut seed = 7u32;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (seed >> 24) as u8
                })
                .collect()
        };
        for round in 0..60u32 {
            // Little memory, so the model fills up and starts over many times.
            let mut data = noise(40_000);
            data[0] = 0;
            let memory = (2048 + round * 1001).to_le_bytes();
            ppmd(&[&[2 + round as u8], memory.as_slice()].concat(), &data, 200_000);
            let mut data = [b"BZh1".as_slice(), &[0x31, 0x41, 0x59, 0x26, 0x53, 0x59], &noise(3000)].concat();
            data[14] &= 0x7f;
            bzip2(&data, 100_000);
        }
    }
}
