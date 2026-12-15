//! Looks into PDF files: programs they start, files hidden in them, scripts and addresses. Locked ones are opened with a
//! password. The list at the end that tells where everything is gets ignored: malware writes a wrong one on purpose, and
//! readers then search the whole file, as this does from the start.

use crate::archive::Fault;
use crate::decrypt::{self, Hash};
use crate::office::Seen;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Name(String),
    Text(Vec<u8>),
    Number(i64),
    /// Another object, by number.
    See(u32),
    List(Vec<Value>),
    Map(HashMap<String, Value>),
    Other,
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        if let Value::Map(m) = self { m.get(key) } else { None }
    }

    fn name(&self) -> &str {
        if let Value::Name(n) = self { n } else { "" }
    }

    fn number(&self) -> Option<i64> {
        if let Value::Number(n) = self { Some(*n) } else { None }
    }

    fn bytes(&self) -> &[u8] {
        if let Value::Text(t) = self { t } else { &[] }
    }
}

const MAX_OBJECTS: usize = 300_000;
/// What may be unpacked from one file.
const BUDGET: usize = 128 << 20;

// ---------- reading ----------

struct Reader<'a> {
    d: &'a [u8],
    at: usize,
}

fn space(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn ends(b: u8) -> bool {
    space(b) || b"()<>[]{}/%".contains(&b)
}

fn digit(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.d.get(self.at).copied()
    }

    fn skip(&mut self) {
        while let Some(b) = self.peek() {
            if b == b'%' {
                while self.peek().is_some_and(|b| b != b'\n' && b != b'\r') {
                    self.at += 1;
                }
            } else if space(b) {
                self.at += 1;
            } else {
                return;
            }
        }
    }

    fn word(&mut self) -> &[u8] {
        let start = self.at;
        while self.peek().is_some_and(|b| !ends(b)) {
            self.at += 1;
        }
        &self.d[start..self.at]
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.skip();
        if depth > 60 {
            return None;
        }
        match self.peek()? {
            b'/' => {
                self.at += 1;
                // Any letter can be written as #41: a favourite way to hide /JavaScript.
                let raw = self.word().to_vec();
                let (mut name, mut i) = (Vec::new(), 0);
                while i < raw.len() {
                    if let (b'#', Some(a), Some(b)) = (raw[i], raw.get(i + 1).and_then(|&b| digit(b)), raw.get(i + 2).and_then(|&b| digit(b))) {
                        name.push(a << 4 | b);
                        i += 3;
                    } else {
                        name.push(raw[i]);
                        i += 1;
                    }
                }
                Some(Value::Name(String::from_utf8_lossy(&name).into_owned()))
            }
            b'(' => Some(Value::Text(self.text())),
            b'<' if self.d.get(self.at + 1) == Some(&b'<') => {
                self.at += 2;
                let mut map = HashMap::new();
                loop {
                    self.skip();
                    if self.d.get(self.at..self.at + 2) == Some(b">>") {
                        self.at += 2;
                        return Some(Value::Map(map));
                    }
                    let Value::Name(key) = self.value(depth + 1)? else { return Some(Value::Map(map)) };
                    map.insert(key, self.value(depth + 1)?);
                }
            }
            b'<' => {
                self.at += 1;
                let mut digits = Vec::new();
                while let Some(b) = self.peek().filter(|&b| b != b'>') {
                    digits.extend(digit(b));
                    self.at += 1;
                }
                self.at += 1;
                Some(Value::Text(digits.chunks(2).map(|c| c[0] << 4 | c.get(1).unwrap_or(&0)).collect()))
            }
            b'[' => {
                self.at += 1;
                let mut list = Vec::new();
                loop {
                    self.skip();
                    if self.peek()? == b']' {
                        self.at += 1;
                        return Some(Value::List(list));
                    }
                    list.push(self.value(depth + 1)?);
                }
            }
            b')' | b'>' | b']' | b'{' | b'}' => {
                self.at += 1;
                Some(Value::Other)
            }
            _ => {
                let word = self.word().to_vec();
                let number = |w: &[u8]| std::str::from_utf8(w).ok()?.parse::<f64>().ok().map(|n| n as i64);
                let Some(first) = number(&word) else {
                    return Some(match word.as_slice() {
                        b"true" => Value::Number(1),
                        b"false" => Value::Number(0),
                        _ => Value::Other,
                    });
                };
                // "12 0 R" is another object.
                let after = self.at;
                self.skip();
                let second = self.word().to_vec();
                self.skip();
                if !second.is_empty() && second.iter().all(u8::is_ascii_digit) && self.word() == b"R" {
                    return Some(Value::See(u32::try_from(first).ok()?));
                }
                self.at = after;
                Some(Value::Number(first))
            }
        }
    }

    fn text(&mut self) -> Vec<u8> {
        self.at += 1;
        let (mut out, mut open) = (Vec::new(), 1);
        while let Some(b) = self.peek() {
            self.at += 1;
            match b {
                b'(' => open += 1,
                b')' => {
                    open -= 1;
                    if open == 0 {
                        break;
                    }
                }
                b'\\' => {
                    let Some(next) = self.peek() else { break };
                    self.at += 1;
                    match next {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'0'..=b'7' => {
                            let mut code = u32::from(next - b'0');
                            for _ in 0..2 {
                                if let Some(d @ b'0'..=b'7') = self.peek() {
                                    code = code * 8 + u32::from(d - b'0');
                                    self.at += 1;
                                }
                            }
                            out.push(code as u8);
                        }
                        b'\r' => self.at += usize::from(self.peek() == Some(b'\n')),
                        b'\n' => {}
                        other => out.push(other),
                    }
                    continue;
                }
                _ => {}
            }
            out.push(b);
        }
        out
    }
}

struct Object {
    value: Value,
    /// Its raw data, if it has any: (start, end) in the file, or unpacked already for objects in other ones.
    stream: Option<(usize, usize)>,
    /// Version, which the key for it depends on.
    version: u16,
}

fn find(d: &[u8], from: usize, what: &[u8]) -> Option<usize> {
    d.get(from..)?.windows(what.len()).position(|w| w == what).map(|p| p + from)
}

/// Every "12 0 obj" in the file. Of several with one number, the last counts.
fn objects(d: &[u8]) -> HashMap<u32, Object> {
    let (mut found, mut at) = (HashMap::new(), 0);
    while let Some(word) = find(d, at, b"obj").filter(|_| found.len() < MAX_OBJECTS) {
        at = word + 3;
        // The two numbers in front of it.
        let mut back = word;
        let mut number = || {
            while back > 0 && space(d[back - 1]) {
                back -= 1;
            }
            let end = back;
            while back > 0 && d[back - 1].is_ascii_digit() {
                back -= 1;
            }
            std::str::from_utf8(&d[back..end]).ok()?.parse::<u32>().ok()
        };
        let (Some(version), Some(number)) = (number(), number()) else { continue };
        let mut r = Reader { d, at };
        let Some(value) = r.value(0) else { continue };
        r.skip();
        let mut stream = None;
        if d.get(r.at..r.at + 6) == Some(b"stream") {
            let mut start = r.at + 6;
            start += usize::from(d.get(start) == Some(&b'\r'));
            start += usize::from(d.get(start) == Some(&b'\n'));
            // The size it gives is right if "endstream" follows there. Else search for that.
            let told = value.get("Length").and_then(Value::number).and_then(|l| start.checked_add(usize::try_from(l).ok()?));
            let end = told.filter(|&e| d.get(e..).is_some_and(|rest| rest[..rest.len().min(14)].windows(9).any(|w| w == b"endstream")));
            let end = end.or_else(|| find(d, start, b"endstream")).unwrap_or(d.len());
            stream = Some((start, end));
            r.at = end;
        }
        at = r.at.max(at);
        found.insert(number, Object { value, stream, version: version as u16 });
    }
    found
}

// ---------- locks ----------

struct Lock {
    key: Vec<u8>,
    /// AES, or the older RC4.
    aes: bool,
    /// The newest way uses one key for everything.
    single: bool,
    plain_streams: bool,
}

const PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C,
    0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + usize::from(s[i]) + usize::from(key[i % key.len()])) % 256;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    data.iter()
        .map(|b| {
            i = (i + 1) % 256;
            j = (j + usize::from(s[i])) % 256;
            s.swap(i, j);
            b ^ s[(usize::from(s[i]) + usize::from(s[j])) % 256]
        })
        .collect()
}

impl Lock {
    fn new(about: &Value, id: &[u8], password: &str) -> Option<Lock> {
        let number = |key: &str| about.get(key).and_then(Value::number);
        let (kind, revision) = (number("V")?, number("R")?);
        let (user, owner) = (about.get("U")?.bytes(), about.get("O")?.bytes());
        // Since 2003 the way is described on the side, under a name.
        let way = |for_what: &str| {
            let name = about.get(for_what).map_or("Identity", Value::name);
            about.get("CF").and_then(|c| c.get(name)).and_then(|c| c.get("CFM")).map_or("None", Value::name).to_string()
        };
        let (aes, plain_streams) =
            if kind >= 4 { (way("StmF").starts_with("AES") || way("StrF").starts_with("AES"), way("StmF") == "None") } else { (false, false) };
        if revision >= 5 {
            let mut secret = password.as_bytes().to_vec();
            secret.truncate(127);
            let (check, salts) = (user.get(..32)?, user.get(32..48)?);
            if strong(&secret, &salts[..8], revision)? != check {
                return None;
            }
            let opens = strong(&secret, &salts[8..], revision)?;
            let key = decrypt::aes_blocks(&opens, &[0; 16], about.get("UE")?.bytes().get(..32)?)?;
            return Some(Lock { key, aes: true, single: true, plain_streams });
        }
        let size = if kind == 1 { 5 } else { (number("Length").unwrap_or(if kind >= 4 { 128 } else { 40 }) / 8).clamp(5, 16) as usize };
        let size = if kind >= 4 { 16 } else { size };
        // Letters outside the plain alphabet count as one byte each.
        let mut secret: Vec<u8> = password.chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')).chain(PAD).take(32).collect();
        secret.extend(owner.get(..32)?);
        secret.extend((number("P")? as i32).to_le_bytes());
        secret.extend(id);
        if revision >= 4 && about.get("EncryptMetadata").is_some_and(|m| *m == Value::Number(0)) {
            secret.extend([0xff; 4]);
        }
        let mut key = decrypt::hash(Hash::Md5, &secret)?;
        key.truncate(size);
        if revision >= 3 {
            for _ in 0..50 {
                key = decrypt::hash(Hash::Md5, &key)?;
                key.truncate(size);
            }
        }
        let right = if revision >= 3 {
            let mut check = decrypt::hash(Hash::Md5, &[&PAD, id].concat())?;
            for i in 0..20 {
                check = rc4(&key.iter().map(|k| k ^ i).collect::<Vec<_>>(), &check);
            }
            user.get(..16)? == check
        } else {
            user.get(..32)? == rc4(&key, &PAD)
        };
        right.then_some(Lock { key, aes, single: false, plain_streams })
    }

    fn open(&self, data: &[u8], number: u32, version: u16) -> Option<Vec<u8>> {
        let mut key = self.key.clone();
        if !self.single {
            key.extend(&number.to_le_bytes()[..3]);
            key.extend(version.to_le_bytes());
            if self.aes {
                key.extend(b"sAlT");
            }
            let size = (self.key.len() + 5).min(16);
            key = decrypt::hash(Hash::Md5, &key)?;
            key.truncate(size);
        }
        if !self.aes {
            return Some(rc4(&key, data));
        }
        let (start, body) = data.split_at_checked(16)?;
        let mut plain = decrypt::aes_blocks(&key, start, &body[..body.len() / 16 * 16])?;
        // The last byte tells how many were added to fill the last block.
        let added = usize::from(*plain.last()?);
        plain.truncate(plain.len() - if (1..=16).contains(&added) { added } else { 0 });
        Some(plain)
    }

    fn open_texts(&self, value: &mut Value, number: u32, version: u16) {
        match value {
            Value::Text(t) => *t = self.open(t, number, version).unwrap_or_default(),
            Value::List(l) => l.iter_mut().for_each(|v| self.open_texts(v, number, version)),
            Value::Map(m) => m.values_mut().for_each(|v| self.open_texts(v, number, version)),
            _ => {}
        }
    }
}

/// The hash of the newest lock: at least 64 rounds of packing the password many times over and hashing the result.
fn strong(password: &[u8], salt: &[u8], revision: i64) -> Option<Vec<u8>> {
    let mut key = decrypt::hash(Hash::Sha256, &[password, salt].concat())?;
    let mut round = 0;
    // Ends by round 288 at the latest: the last byte is at most 255.
    while revision >= 6 && round < 300 {
        let once = [password, &key].concat();
        let packed = decrypt::aes_lock(&key[..16], &key[16..32], &once.repeat(64))?;
        let alg = match packed[..16].iter().map(|&b| u32::from(b)).sum::<u32>() % 3 {
            0 => Hash::Sha256,
            1 => Hash::Sha384,
            _ => Hash::Sha512,
        };
        key = decrypt::hash(alg, &packed)?;
        round += 1;
        if round >= 64 && u32::from(*packed.last()?) + 32 <= round {
            break;
        }
    }
    key.truncate(32);
    Some(key)
}

// ---------- unpacking ----------

/// Undoes the usual ways of packing. None for pictures and the like, which hold nothing to look for.
fn unpack(value: &Value, mut data: Vec<u8>, all: &HashMap<u32, Object>, budget: &mut usize) -> Option<Vec<u8>> {
    let mut filters = value.get("Filter").or(value.get("F")).cloned().unwrap_or(Value::Other);
    if let Value::See(n) = filters {
        filters = all.get(&n)?.value.clone();
    }
    let names: Vec<String> = match &filters {
        Value::Name(n) => vec![n.clone()],
        Value::List(l) => l.iter().map(|v| v.name().to_string()).collect(),
        _ => Vec::new(),
    };
    for name in names.iter().take(8) {
        data = match name.as_str() {
            "FlateDecode" | "Fl" => crate::unhide::inflate(data.get(2..)?, *budget)?,
            "ASCIIHexDecode" | "AHx" => {
                let digits: Vec<u8> = data.iter().take_while(|&&b| b != b'>').filter_map(|&b| digit(b)).collect();
                digits.chunks(2).map(|c| c[0] << 4 | c.get(1).unwrap_or(&0)).collect()
            }
            "ASCII85Decode" | "A85" => ascii85(&data)?,
            "LZWDecode" | "LZW" => lzw(&data, *budget)?,
            "RunLengthDecode" | "RL" => {
                let (mut out, mut at) = (Vec::new(), 0);
                while let Some(&n) = data.get(at).filter(|&&n| n != 128) {
                    if n < 128 {
                        out.extend(data.get(at + 1..at + 2 + usize::from(n))?);
                        at += 2 + usize::from(n);
                    } else {
                        out.extend(std::iter::repeat_n(*data.get(at + 1)?, 257 - usize::from(n)));
                        at += 2;
                    }
                }
                out
            }
            "Crypt" => data,
            _ => return None,
        };
        *budget = budget.checked_sub(data.len())?;
    }
    Some(data)
}

fn ascii85(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut group = Vec::new();
    for &b in data.iter().take_while(|&&b| b != b'~') {
        match b {
            b'z' if group.is_empty() => out.extend([0; 4]),
            b'!'..=b'u' => group.push(u32::from(b - b'!')),
            b if space(b) => {}
            _ => return None,
        }
        if group.len() == 5 {
            out.extend(group.drain(..).fold(0u32, |n, d| n.wrapping_mul(85).wrapping_add(d)).to_be_bytes());
        }
    }
    if group.len() > 1 {
        let keep = group.len() - 1;
        group.resize(5, 84);
        out.extend(&group.iter().fold(0u32, |n, d| n.wrapping_mul(85).wrapping_add(*d)).to_be_bytes()[..keep]);
    }
    Some(out)
}

fn lzw(data: &[u8], max: usize) -> Option<Vec<u8>> {
    // Each code stands for a piece of the output: (start, length).
    let mut table: Vec<(usize, usize)> = Vec::new();
    let (mut out, mut bits, mut have, mut size): (Vec<u8>, u32, u32, u32) = (Vec::new(), 0, 0, 9);
    let mut last: Option<(usize, usize)> = None;
    for &b in data {
        bits = bits << 8 | u32::from(b);
        have += 8;
        if have < size {
            continue;
        }
        have -= size;
        let code = (bits >> have & ((1 << size) - 1)) as usize;
        let start = out.len();
        match code {
            256 => {
                table.clear();
                (size, last) = (9, None);
                continue;
            }
            257 => break,
            0..256 => out.push(code as u8),
            _ => {
                // It can be the very piece that is being added: the last one, and its first letter again.
                let (from, length) = table.get(code - 258).copied().or(last.filter(|_| code - 258 == table.len()).map(|l| (l.0, l.1 + 1)))?;
                (from..from + length).for_each(|i| out.push(out[i]));
            }
        }
        if let Some((from, length)) = last {
            table.push((from, length + 1));
        }
        last = Some((start, out.len() - start));
        size = match table.len() + 259 {
            ..512 => 9,
            512..1024 => 10,
            1024..2048 => 11,
            _ => 12,
        };
        if out.len() > max {
            return None;
        }
    }
    Some(out)
}

// ---------- judging ----------

/// Looks into a PDF. `Fault::Locked` if it needs a (different) password, `Fault::Broken` if there is nothing to read.
/// Many are locked with an empty password, only to forbid printing: those open by themselves.
pub fn look(d: &[u8], password: &str) -> Result<Seen, Fault> {
    let mut all = objects(d);
    if all.is_empty() {
        return Err(Fault::Broken);
    }
    // The trailer tells about the lock. Newer files have it in an object of the kind XRef.
    let mut trailers: Vec<Value> = Vec::new();
    let mut at = 0;
    while let Some(next) = find(d, at, b"trailer").filter(|_| trailers.len() < 50) {
        at = next + 7;
        trailers.extend(Reader { d, at }.value(0));
    }
    trailers.extend(all.values().filter(|o| o.value.get("Type").is_some_and(|t| t.name() == "XRef")).map(|o| o.value.clone()));
    let locked = trailers.iter().find(|t| t.get("Encrypt").is_some());
    if let Some(trailer) = locked {
        let (number, about) = match trailer.get("Encrypt") {
            Some(Value::See(n)) => (Some(*n), all.get(n).ok_or(Fault::Broken)?.value.clone()),
            Some(other) => (None, other.clone()),
            None => return Err(Fault::Broken),
        };
        let id = match trailer.get("ID") {
            Some(Value::List(l)) => l.first().map_or(Vec::new(), |v| v.bytes().to_vec()),
            _ => Vec::new(),
        };
        let lock = Lock::new(&about, &id, password).ok_or(Fault::Locked)?;
        return Ok(judge(d, &mut all, Some((lock, number))));
    }
    Ok(judge(d, &mut all, None))
}

fn judge(d: &[u8], all: &mut HashMap<u32, Object>, lock: Option<(Lock, Option<u32>)>) -> Seen {
    let mut budget = BUDGET;
    if let Some((lock, about)) = &lock {
        for (&number, o) in all.iter_mut().filter(|(n, _)| Some(**n) != *about) {
            lock.open_texts(&mut o.value, number, o.version);
        }
    }
    let data = |number: u32, o: &Object, all: &HashMap<u32, Object>, budget: &mut usize| {
        let (start, end) = o.stream?;
        let raw = d.get(start..end)?;
        let raw = match &lock {
            Some((lock, _)) if !lock.plain_streams && o.value.get("Type").is_none_or(|t| t.name() != "XRef") => lock.open(raw, number, o.version)?,
            _ => raw.to_vec(),
        };
        unpack(&o.value, raw, all, budget)
    };
    // Objects can be packed together in another one, where nobody who only searches the file sees them.
    let packed: Vec<u32> = all.iter().filter(|(_, o)| o.value.get("Type").is_some_and(|t| t.name() == "ObjStm")).map(|(n, _)| *n).collect();
    for number in packed {
        let Some(inner) = data(number, &all[&number], all, &mut budget) else { continue };
        let value = |key: &str| all[&number].value.get(key).and_then(Value::number).and_then(|n| usize::try_from(n).ok());
        let (Some(count), Some(first)) = (value("N"), value("First")) else { continue };
        let mut r = Reader { d: &inner, at: 0 };
        for _ in 0..count.min(MAX_OBJECTS) {
            let (Some(Value::Number(own)), Some(Value::Number(at))) = (r.value(0), r.value(0)) else { break };
            let (Ok(own), Ok(at)) = (u32::try_from(own), usize::try_from(at)) else { break };
            if let Some(value) = (Reader { d: &inner, at: first.saturating_add(at).min(inner.len()) }).value(0) {
                all.entry(own).or_insert(Object { value, stream: None, version: 0 });
            }
        }
    }
    let all = &*all;
    let mut seen = Seen::default();
    let see = |v: &Value| if let Value::See(n) = v { all.get(n).map(|o| o.value.clone()) } else { Some(v.clone()) };
    // A script is a text, or the data of an object.
    let mut text = |v: &Value| match v {
        Value::Text(t) => Some(letters(t)),
        Value::See(n) => {
            let o = all.get(n)?;
            if let Value::Text(t) = &o.value { Some(letters(t)) } else { data(*n, o, all, &mut budget).map(|t| letters(&t)) }
        }
        _ => None,
    };
    let (mut waiting, mut scripts, mut starts) = (Vec::new(), HashSet::new(), false);
    let mut numbers: Vec<&u32> = all.keys().collect();
    numbers.sort_unstable();
    waiting.extend(numbers.iter().rev().map(|n| &all[n].value));
    let mut attached: Vec<(String, u32)> = Vec::new();
    while let Some(value) = waiting.pop() {
        let Value::Map(map) = value else {
            if let Value::List(list) = value {
                waiting.extend(list);
            }
            continue;
        };
        waiting.extend(map.values());
        starts |= map.contains_key("OpenAction") || map.contains_key("AA");
        match map.get("S").map_or("", Value::name) {
            "JavaScript" | "Rendition" => scripts.extend(map.get("JS").and_then(&mut text)),
            "Launch" => {
                let win = map.get("Win").and_then(see).unwrap_or(Value::Other);
                let file = |v: &Value| {
                    v.get("F").and_then(see).map_or(String::new(), |f| letters(if let Value::Text(t) = &f { t } else { f.get("F").map_or(&[], Value::bytes) }))
                };
                let program = [file(&win), file(value)].into_iter().find(|f| !f.is_empty()).unwrap_or_default();
                let with = win.get("P").map_or(String::new(), |p| letters(p.bytes()));
                let shown = format!("{program} {with}");
                let low = shown.to_ascii_lowercase();
                // Old catalogues open other documents this way.
                let harmless =
                    with.is_empty() && [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".htm", ".html", ".jpg"].iter().any(|e| low.trim_end().ends_with(e));
                add(
                    &mut seen,
                    if harmless { 1 } else { 5 },
                    "starts a program when you click, or by itself",
                    "T1204.002",
                    &format!("starts: {}", shown.trim()),
                );
            }
            "URI" => seen.links.extend(map.get("URI").map(|u| letters(u.bytes()))),
            "SubmitForm" | "ImportData" | "GoToR" => {
                if let Some(target) = map.get("F").and_then(see) {
                    let target = letters(target.get("F").map_or(target.bytes(), Value::bytes));
                    // Opening a file on someone's server tells that server who you are, password hash included.
                    if target.starts_with("\\\\") || target.starts_with("//") {
                        add(&mut seen, 3, "connects to another computer when opened", "T1187", &format!("connects to: {target}"));
                    }
                    seen.links.push(target);
                }
            }
            _ => {}
        }
        if let Some(files) = map.get("EF").and_then(see) {
            let name = ["UF", "F"].iter().find_map(|k| map.get(*k)).and_then(see).map_or("attachment".into(), |n| letters(n.bytes()));
            if let Some(Value::See(n)) = ["F", "UF"].iter().find_map(|k| files.get(k)) {
                attached.push((name, *n));
            }
        }
    }
    attached.dedup();
    for (name, number) in attached.into_iter().take(100) {
        let contents = all.get(&number).and_then(|o| data(number, o, all, &mut budget)).unwrap_or_default();
        seen.files.push((name.rsplit(['/', '\\']).next().unwrap_or("").to_string(), contents));
    }
    let mut scripts: Vec<String> = scripts.into_iter().collect();
    scripts.sort();
    seen.macros = scripts.join("\n");
    script(&mut seen, starts);
    seen
}

fn add(seen: &mut Seen, weight: u32, why: &str, technique: &'static str, shown: &str) {
    if !seen.reasons.iter().any(|r| r.1 == why) {
        seen.reasons.push((weight, why.into(), technique));
    }
    let shown: String = shown.chars().filter(|c| !c.is_control()).take(160).collect();
    if seen.evidence.len() < 8 && !seen.evidence.contains(&shown) {
        seen.evidence.push(shown);
    }
}

/// Scripts in forms check dates and add up prices. These have no place there.
fn script(seen: &mut Seen, starts: bool) {
    if seen.macros.is_empty() {
        return;
    }
    let low = seen.macros.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| low.contains(w));
    let line = |word: &str| {
        low.find(word)
            .map_or(String::new(), |at| crate::snippet(seen.macros[seen.macros[..at].rfind('\n').map_or(0, |n| n + 1)..].lines().next().unwrap_or(""), 0))
    };
    let mut found: Vec<(u32, &str, &'static str, String)> = Vec::new();
    if has(&["exportdataobject"]) && has(&["nlaunch"]) {
        found.push((5, "script starts a file hidden in the PDF", "T1204.002", line("exportdataobject")));
    }
    // Functions whose only fame is having been broken into.
    if let Some(word) = [
        "collab.geticon",
        "collab.collectemailinfo",
        "media.newplayer",
        "spell.customdictionaryopen",
        "xfa.resolvenode",
        "doc.printseps",
        "util.printf(\"%45000",
    ]
    .iter()
    .find(|w| low.contains(**w))
    {
        found.push((4, "script uses a known hole in PDF readers", "T1203", line(word)));
    }
    if has(&["unescape("]) && has(&["%u9090", "%u0c0c", "%u4141", "\\u9090", "\\u0c0c"]) {
        found.push((5, "script fills memory to break into the PDF reader", "T1203", line("unescape(")));
    }
    if has(&["app.launchurl", "geturl("]) && starts {
        found.push((1, "script opens a website by itself", "", line(if low.contains("app.launchurl") { "app.launchurl" } else { "geturl(" })));
    }
    for (weight, why, technique, shown) in found {
        add(seen, weight, why, technique, &format!("script: {shown}"));
    }
}

/// Text in a PDF is in one of two alphabets, marked at its start.
fn letters(raw: &[u8]) -> String {
    match raw {
        [0xfe, 0xff, rest @ ..] => String::from_utf16_lossy(&rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => raw.iter().map(|&b| char::from(b)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(body: &str) -> Seen {
        look(format!("%PDF-1.7\n1 0 obj {body} endobj\ntrailer <</Root 1 0 R>>").as_bytes(), "").unwrap()
    }

    #[test]
    fn finds_what_is_hidden() {
        let score = |s: &Seen| s.reasons.iter().map(|r| r.0).sum::<u32>();
        assert_eq!(score(&one("<</Type/Catalog/OpenAction<</S/La#75nch/Win<</F(cmd.exe)/P(/c calc)>>>>>>")), 5);
        assert_eq!(score(&one("<</Type/Catalog/OpenAction<</S/JavaScript/JS(AFDate_Format\\(1\\))>>>>")), 0);
        assert_eq!(one("<</S/JavaScript/JS<feff0061006200630029>>>").macros, "abc)");
        assert_eq!(one("<</S/URI/URI(http://203.0.113.7/a)>>").links, ["http://203.0.113.7/a"]);
    }

    #[test]
    fn undoes_every_packing() {
        assert_eq!(ascii85(b"87cURD]i,\"Ebo80~>").unwrap(), b"Hello World!");
        assert_eq!(lzw(&[0x80, 0x0B, 0x60, 0x50, 0x22, 0x0C, 0x0C, 0x85, 0x01], 100).unwrap(), [45, 45, 45, 45, 45, 65, 45, 45, 45, 66]);
        assert_eq!(rc4(b"Key", b"Plaintext"), [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    }

    #[test]
    fn nonsense_does_no_harm() {
        let parts: [&[u8]; 14] = [
            b"1 0 obj",
            b"<<",
            b">>",
            b"/S/JavaScript/JS",
            b"(",
            b")",
            b"[",
            b"]",
            b"2 0 R",
            b"stream\n",
            b"endstream",
            b"trailer",
            b"/Type/ObjStm/N 3/First 4/Filter/FlateDecode",
            b"/Encrypt<</V 4/R 4/U(a)/O(b)/P 1>>",
        ];
        let mut seed = 11u32;
        for _ in 0..4000 {
            let mut d = b"1 0 obj<<>>endobj ".to_vec();
            for _ in 0..30 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                d.extend(parts[(seed >> 24) as usize % parts.len()]);
                d.push(b' ');
            }
            let _ = look(&d, "");
        }
    }
}
