//! Opens what is encrypted: the ciphers of ZIP, 7z and RAR files, AES with a key that lies beside the data, and programs and
//! words hidden in other programs with a repeated key. Windows does the AES and hashing.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

// ---------- ZIP ----------

const CRC: [u32; 256] = {
    let (mut table, mut i) = ([0u32; 256], 0);
    while i < 256 {
        let (mut c, mut bit) = (i as u32, 0);
        while bit < 8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc_step(crc: u32, byte: u8) -> u32 {
    crc >> 8 ^ CRC[usize::from(crc as u8 ^ byte)]
}

pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |c, &b| crc_step(c, b))
}

/// The classic ZIP cipher. `check` is what the 12th byte must come out as: one wrong password in 256 gets past it, so
/// the result still needs its checksum compared.
pub fn zip_classic(password: &[u8], check: u8, data: &[u8]) -> Option<Vec<u8>> {
    let mut keys = [0x1234_5678u32, 0x2345_6789, 0x3456_7890];
    let update = |keys: &mut [u32; 3], plain: u8| {
        keys[0] = crc_step(keys[0], plain);
        keys[1] = keys[1].wrapping_add(keys[0] & 0xff).wrapping_mul(134_775_813).wrapping_add(1);
        keys[2] = crc_step(keys[2], (keys[1] >> 24) as u8);
    };
    password.iter().for_each(|&b| update(&mut keys, b));
    let mut open = |b: &u8| {
        let t = keys[2] as u16 | 2;
        let plain = b ^ (t.wrapping_mul(t ^ 1) >> 8) as u8;
        update(&mut keys, plain);
        plain
    };
    let (head, body) = data.split_at_checked(12)?;
    let last = head.iter().map(&mut open).last();
    (last == Some(check)).then(|| body.iter().map(open).collect())
}

/// The AES that WinZip, 7-Zip and WinRAR use in ZIP files. Only the right password gets through its checks.
pub fn zip_aes(password: &[u8], strength: u8, data: &[u8]) -> Option<Vec<u8>> {
    let (salt, size) = match strength {
        1 => (8, 16),
        2 => (12, 24),
        3 => (16, 32),
        _ => return None,
    };
    let body = data.get(salt + 2..data.len().checked_sub(10)?)?;
    let mut secret = vec![0u8; size * 2 + 2];
    // SAFETY: every pointer comes with its length.
    let status = unsafe {
        BCryptDeriveKeyPBKDF2(
            HMAC_SHA1,
            password.as_ptr(),
            password.len() as u32,
            data.as_ptr(),
            salt as u32,
            1000,
            secret.as_mut_ptr(),
            secret.len() as u32,
            0,
        )
    };
    if status != 0 || secret[size * 2..] != data[salt..salt + 2] {
        return None;
    }
    let mut seal = [0u8; 20];
    // SAFETY: as above.
    let status = unsafe { BCryptHash(HMAC_SHA1, secret[size..].as_ptr(), size as u32, body.as_ptr(), u32::try_from(body.len()).ok()?, seal.as_mut_ptr(), 20) };
    if status != 0 || seal[..10] != data[data.len() - 10..] {
        return None;
    }
    let blocks: Vec<u8> = (1..=body.len().div_ceil(16) as u128).flat_map(u128::to_le_bytes).collect();
    let stream = aes(AES_ECB, &secret[..size], &mut [], &blocks, true, 0)?;
    Some(body.iter().zip(stream).map(|(b, s)| b ^ s).collect())
}

// ---------- 7z and RAR ----------

/// The AES in 7z files. `settings` holds how the key is made. There is no check: a wrong password gives nonsense.
pub fn seven_zip(password: &str, settings: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    thread_local! {
        /// Making a key is slow on purpose, and all parts of a file usually share one.
        static LAST: std::cell::RefCell<Option<(String, Vec<u8>, [u8; 32])>> = const { std::cell::RefCell::new(None) };
    }
    let (&first, rest) = settings.split_first()?;
    let second = rest.first().copied().unwrap_or(0);
    let (salt, start) = (usize::from(first >> 7) + usize::from(second >> 4), usize::from(first >> 6 & 1) + usize::from(second & 15));
    let (salt, start) = if first & 0xC0 == 0 { (&[][..], &[][..]) } else { (rest.get(1..1 + salt)?, rest.get(1 + salt..1 + salt + start)?) };
    let recipe = [&[first & 0x3f], salt].concat();
    let known = LAST.with_borrow(|l| l.as_ref().filter(|l| l.0 == password && l.1 == recipe).map(|l| l.2));
    let key = if let Some(key) = known {
        key
    } else {
        let mut round = salt.to_vec();
        round.extend(password.encode_utf16().flat_map(u16::to_le_bytes));
        let key = if first & 0x3f == 0x3f {
            round.resize(32, 0);
            round.try_into().ok()?
        } else {
            let rounds = 1u64 << (first & 0x3f).min(63);
            if rounds.checked_mul(round.len() as u64 + 8)? > 256 << 20 {
                return None; // would take too long
            }
            let mut all = Vec::with_capacity(rounds as usize * (round.len() + 8));
            for i in 0..rounds {
                all.extend(&round);
                all.extend(i.to_le_bytes());
            }
            sha256(&all)?
        };
        LAST.set(Some((password.into(), recipe, key)));
        key
    };
    let mut from = [0; 16];
    from[..start.len()].copy_from_slice(start);
    aes_blocks(&key, &from, &data[..data.len() / 16 * 16])
}

/// AES (CBC) over whole blocks, without any padding to check.
pub fn aes_blocks(key: &[u8], start: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    aes(AES_CBC, key, &mut start.to_vec(), data, false, 0)
}

/// The key and start value RAR 4 makes from a password: SHA-1 over 262,144 repetitions, with a look at the state on
/// the way for each byte of the start value.
pub fn old_rar_key(password: &str, salt: &[u8]) -> ([u8; 16], [u8; 16]) {
    const ROUNDS: u32 = 1 << 18;
    let mut once: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    once.extend(salt);
    let (mut sha, mut start) = (Sha1::new(), [0; 16]);
    for i in 0..ROUNDS {
        sha.add(&once);
        sha.add(&i.to_le_bytes()[..3]);
        if i % (ROUNDS / 16) == 0 {
            start[(i / (ROUNDS / 16)) as usize] = sha.clone().finish()[4] as u8;
        }
    }
    let words = sha.finish();
    let mut key = [0; 16];
    key.chunks_mut(4).zip(words).for_each(|(k, w)| k.copy_from_slice(&w.to_le_bytes()));
    (key, start)
}

/// Windows' own SHA-1 can't show its state halfway without starting over.
#[derive(Clone)]
struct Sha1 {
    state: [u32; 5],
    rest: Vec<u8>,
    length: u64,
}

impl Sha1 {
    fn new() -> Sha1 {
        Sha1 { state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0], rest: Vec::with_capacity(256), length: 0 }
    }

    fn add(&mut self, data: &[u8]) {
        self.length += data.len() as u64;
        self.rest.extend(data);
        let whole = self.rest.len() / 64 * 64;
        for block in self.rest[..whole].chunks_exact(64) {
            let mut w = [0u32; 80];
            w.iter_mut().zip(block.chunks_exact(4)).for_each(|(w, b)| *w = u32::from_be_bytes(b.try_into().unwrap()));
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = self.state;
            for (i, w) in w.iter().enumerate() {
                let (f, k) = match i / 20 {
                    0 => (b & c | !b & d, 0x5A82_7999),
                    1 => (b ^ c ^ d, 0x6ED9_EBA1),
                    2 => (b & c | b & d | c & d, 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6u32),
                };
                let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*w);
                (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
            }
            for (s, v) in self.state.iter_mut().zip([a, b, c, d, e]) {
                *s = s.wrapping_add(v);
            }
        }
        self.rest.drain(..whole);
    }

    fn finish(mut self) -> [u32; 5] {
        let bits = self.length * 8;
        self.add(&[0x80]);
        while self.rest.len() != 56 {
            self.add(&[0]);
        }
        self.add(&bits.to_be_bytes());
        self.state
    }
}

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u64) -> Option<[u8; 32]> {
    let mut key = [0; 32];
    // SAFETY: every pointer comes with its length.
    let status = unsafe {
        BCryptDeriveKeyPBKDF2(HMAC_SHA256, password.as_ptr(), password.len() as u32, salt.as_ptr(), salt.len() as u32, rounds, key.as_mut_ptr(), 32, 0)
    };
    (status == 0).then_some(key)
}

// ---------- AES ----------

/// AES in its usual mode (CBC). None if the key is wrong, which the padding at the end gives away.
pub fn decrypt_aes(key: &[u8], start: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    aes(AES_CBC, key, &mut start.to_vec(), data, false, 1)
}

/// `start` is changed by Windows while it works. `flags`: 1 for padding at the end.
fn aes(mode: *const c_void, key: &[u8], start: &mut [u8], data: &[u8], encrypt: bool, flags: u32) -> Option<Vec<u8>> {
    let size = u32::try_from(data.len()).ok()?;
    let mut out = vec![0; data.len()];
    let mut written = 0;
    let mut handle = null_mut();
    let start_at = if start.is_empty() { null_mut() } else { start.as_mut_ptr() };
    // SAFETY: every pointer comes with its length, and the key handle is closed after its only use.
    let ok = unsafe {
        if BCryptGenerateSymmetricKey(mode, &mut handle, null_mut(), 0, key.as_ptr(), key.len() as u32, 0) != 0 {
            return None;
        }
        let work = if encrypt { BCryptEncrypt } else { BCryptDecrypt };
        let status = work(handle, data.as_ptr(), size, null(), start_at, start.len() as u32, out.as_mut_ptr(), size, &mut written, flags);
        BCryptDestroyKey(handle);
        status == 0
    };
    out.truncate(written as usize);
    ok.then_some(out)
}

#[derive(Clone, Copy)]
pub enum Hash {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

pub fn hash(kind: Hash, data: &[u8]) -> Option<Vec<u8>> {
    let (algorithm, size) = match kind {
        Hash::Md5 => (0x21, 16),
        Hash::Sha1 => (0x31, 20),
        Hash::Sha256 => (0x41, 32),
        Hash::Sha384 => (0x51, 48),
        Hash::Sha512 => (0x61, 64),
    };
    let mut hash = vec![0; size];
    // SAFETY: the pointers and lengths describe `data` and `hash`, and there is no key.
    let status = unsafe { BCryptHash(algorithm as *const c_void, null(), 0, data.as_ptr(), u32::try_from(data.len()).ok()?, hash.as_mut_ptr(), size as u32) };
    (status == 0).then_some(hash)
}

/// AES where every block stands for itself, as in Office 2007.
pub fn aes_plain(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    aes(AES_ECB, key, &mut [], data, false, 0)
}

/// Locks instead of unlocking: part of how the newest PDFs make a key.
pub fn aes_lock(key: &[u8], start: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    aes(AES_CBC, key, &mut start.to_vec(), data, true, 0)
}

pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    let mut hash = [0; 32];
    let size = u32::try_from(data.len()).ok()?;
    // SAFETY: the pointers and lengths describe `data` and `hash`, and there is no key.
    let status = unsafe { BCryptHash(SHA256, null(), 0, data.as_ptr(), size, hash.as_mut_ptr(), 32) };
    (status == 0).then_some(hash)
}

// ---------- repeated keys ----------

/// Nearly every Windows program has one of these near its start.
const STUBS: &[&[u8]] = &[b"This program cannot be run in DOS mode", b"This program must be run under Win32"];
const LONGEST_KEY: usize = 32;

/// Windows programs hidden in `data` with a key of up to 32 bytes that repeats (XOR).
///
/// Two letters that share a key byte differ from each other just like the plain ones do, whatever the key is. So the
/// sentence every program has can be found without knowing the key, and then gives the key away.
pub fn hidden_programs(data: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for stub in STUBS {
        let places = data.len().saturating_sub(stub.len());
        for size in 1..=LONGEST_KEY.min(stub.len() - 4) {
            let first = stub[0] ^ stub[size];
            let second = stub[1] ^ stub[size + 1];
            for at in places_where(data, size, first, second, places) {
                let key = |i: usize| data[at + i % size] ^ stub[i % size];
                if !(0..stub.len()).all(|i| data[at + i] ^ key(i) == stub[i]) || (0..size).all(|i| key(i) == 0) {
                    continue;
                }
                // The program starts a little before the sentence.
                let open = |i: usize| data[i] ^ key((i + size * data.len().div_ceil(size) - at) % size);
                let start = (at.saturating_sub(512)..at).rev().find(|&i| open(i) == b'M' && open(i + 1) == b'Z');
                let Some(start) = start else { continue };
                let program: Vec<u8> = (start..data.len()).map(open).collect();
                // A key of 4 bytes also fits as one of 8, 12...
                if crate::unhide::is_program(&program) && !found.contains(&program) {
                    found.push(program);
                }
                if found.len() >= 3 {
                    return found;
                }
            }
        }
    }
    found
}

/// The places below `places` where data[at] ^ data[at + size] is `first` and the next pair gives `second`.
/// Testing place by place was most of a large program's scan time. Eight places are tested at once for `first`
/// (the zero-byte test on a u64: it can fire where no byte matches, never miss one that does), and only those are
/// checked one by one.
fn places_where(data: &[u8], size: usize, first: u8, second: u8, places: usize) -> impl Iterator<Item = usize> + '_ {
    const LOW: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let word = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    let fits = move |at: usize| data[at] ^ data[at + size] == first && data[at + 1] ^ data[at + size + 1] == second;
    (0..places).step_by(8).flat_map(move |block| {
        let end = places.min(block + 8);
        // A whole word must fit in the data at both places; near the end every place is checked.
        let maybe = end - block < 8 || block + size + 8 > data.len() || {
            let x = word(block) ^ word(block + size) ^ (LOW * u64::from(first));
            x.wrapping_sub(LOW) & !x & HIGH != 0
        };
        (block..if maybe { end } else { block }).filter(move |&at| fits(at))
    })
}

/// Where each word of 8 letters or more stands in `data` under a one-byte key (XOR), and that key.
/// Wide text has another byte between its letters, which `step` 2 skips.
pub fn hidden_words(data: &[u8], words: &[&str], step: usize) -> Vec<Option<(usize, u8)>> {
    // Upper and lower case differ in this bit, so it is left out when comparing.
    const CASE: u8 = 0x20;
    let differs = |a: u8, b: u8, c: u8| usize::from((a ^ b) & !CASE) << 8 | usize::from((b ^ c) & !CASE);
    let mut found = vec![None; words.len()];
    let mut starts: Vec<Vec<usize>> = vec![Vec::new(); 1 << 16];
    for (i, word) in words.iter().enumerate().filter(|(_, w)| w.len() >= 8) {
        let w = word.as_bytes();
        starts[differs(w[0], w[1], w[2])].push(i);
    }
    for at in 0..data.len().saturating_sub(2 * step) {
        for &i in &starts[differs(data[at], data[at + step], data[at + 2 * step])] {
            let word = words[i].as_bytes();
            if found[i].is_some() || at + (word.len() - 1) * step >= data.len() {
                continue;
            }
            let keys = [data[at] ^ word[0], data[at] ^ word[0].to_ascii_uppercase()];
            // A key of 0 is text in the open, and one of 0x20 just swaps upper and lower case.
            found[i] = keys
                .into_iter()
                .filter(|k| ![0, CASE].contains(k))
                .find(|k| {
                    word.iter().enumerate().all(|(n, w)| (data[at + n * step] ^ k).eq_ignore_ascii_case(w))
                        && (step == 1 || (1..word.len()).all(|n| data[at + n * step - 1] == *k))
                })
                .map(|k| (at, k));
        }
    }
    found
}

// ---------- Windows ----------

const SHA256: *const c_void = 0x41 as *const c_void;
const HMAC_SHA1: *const c_void = 0xa1 as *const c_void;
const HMAC_SHA256: *const c_void = 0xb1 as *const c_void;
const AES_CBC: *const c_void = 0x1a1 as *const c_void;
const AES_ECB: *const c_void = 0x1b1 as *const c_void;

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenerateSymmetricKey(
        algorithm: *const c_void,
        key: *mut *mut c_void,
        object: *mut u8,
        object_size: u32,
        secret: *const u8,
        secret_size: u32,
        flags: u32,
    ) -> i32;
    fn BCryptDecrypt(
        key: *mut c_void,
        data: *const u8,
        size: u32,
        padding: *const c_void,
        start: *mut u8,
        start_size: u32,
        out: *mut u8,
        out_size: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn BCryptEncrypt(
        key: *mut c_void,
        data: *const u8,
        size: u32,
        padding: *const c_void,
        start: *mut u8,
        start_size: u32,
        out: *mut u8,
        out_size: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn BCryptDestroyKey(key: *mut c_void) -> i32;
    fn BCryptHash(algorithm: *const c_void, key: *const u8, key_size: u32, data: *const u8, size: u32, hash: *mut u8, hash_size: u32) -> i32;
    fn BCryptDeriveKeyPBKDF2(
        algorithm: *const c_void,
        password: *const u8,
        password_size: u32,
        salt: *const u8,
        salt_size: u32,
        rounds: u64,
        key: *mut u8,
        key_size: u32,
        flags: u32,
    ) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_programs_under_any_repeated_key() {
        let mut program = vec![0u8; 0x80];
        program[..2].copy_from_slice(b"MZ");
        program[0x3c] = 0x80;
        program.splice(0x4e..0x4e, STUBS[0].iter().copied());
        program.truncate(0x80);
        program.extend(b"PE\0\0 and the rest");
        for size in [1, 4, 7, 16, 32] {
            let key: Vec<u8> = (0..size).map(|i| (i * 37 + 91) as u8).collect();
            for before in [0, 5, 100] {
                let mut data = vec![b'.'; before];
                data.extend(program.iter().enumerate().map(|(i, b)| b ^ key[i % size]));
                assert_eq!(hidden_programs(&data), [program.clone()], "key of {size}, {before} bytes before");
            }
        }
        assert!(hidden_programs(&program).is_empty(), "a program in the open is not hidden");
        assert!(hidden_programs(&[0; 5000]).is_empty());
    }

    /// The search as it was before it was made faster, place by place: the fast one must find exactly the same.
    fn hidden_programs_slowly(data: &[u8]) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        for stub in STUBS {
            for size in 1..=LONGEST_KEY.min(stub.len() - 4) {
                for at in 0..data.len().saturating_sub(stub.len()) {
                    if data[at] ^ data[at + size] != stub[0] ^ stub[size] || data[at + 1] ^ data[at + size + 1] != stub[1] ^ stub[size + 1] {
                        continue;
                    }
                    let key = |i: usize| data[at + i % size] ^ stub[i % size];
                    if !(0..stub.len()).all(|i| data[at + i] ^ key(i) == stub[i]) || (0..size).all(|i| key(i) == 0) {
                        continue;
                    }
                    let open = |i: usize| data[i] ^ key((i + size * data.len().div_ceil(size) - at) % size);
                    let Some(start) = (at.saturating_sub(512)..at).rev().find(|&i| open(i) == b'M' && open(i + 1) == b'Z') else { continue };
                    let program: Vec<u8> = (start..data.len()).map(open).collect();
                    if crate::unhide::is_program(&program) && !found.contains(&program) {
                        found.push(program);
                    }
                    if found.len() >= 3 {
                        return found;
                    }
                }
            }
        }
        found
    }

    #[test]
    fn the_fast_search_finds_what_the_slow_one_did() {
        let mut program = vec![0u8; 0x80];
        program[..2].copy_from_slice(b"MZ");
        program[0x3c] = 0x80;
        program.splice(0x4e..0x4e, STUBS[1].iter().copied());
        program.truncate(0x80);
        program.extend(b"PE\0\0 and the rest");
        let mut seed = 0x1234_5678_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut hits = 0;
        for round in 0..300 {
            // Noise, with up to four hidden programs under keys of any size, some overlapping the end.
            let mut data: Vec<u8> = (0..next() % 3000).map(|_| next() as u8).collect();
            for _ in 0..next() % 5 {
                let size = 1 + (next() % 33) as usize;
                let key: Vec<u8> = (0..size).map(|_| next() as u8).collect();
                let at = next() as usize % (data.len() + 1);
                let cut = program.len() - (next() % 3 == 0) as usize * (next() as usize % program.len());
                let hidden: Vec<u8> = program[..cut].iter().enumerate().map(|(i, b)| b ^ key[i % size]).collect();
                data.splice(at..at, hidden);
            }
            let fast = hidden_programs(&data);
            assert_eq!(fast, hidden_programs_slowly(&data), "round {round}");
            hits += usize::from(!fast.is_empty());
        }
        assert!(hits > 100, "the test must hide programs that are found: only {hits} rounds found one");
        for short in 0..60 {
            let data: Vec<u8> = (0..short).map(|i| program[i % program.len()] ^ 0x5a).collect();
            assert_eq!(hidden_programs(&data), hidden_programs_slowly(&data), "{short} bytes");
        }
    }

    #[test]
    fn finds_words_under_a_one_byte_key() {
        let hide = |s: &[u8], k: u8| s.iter().map(|b| b ^ k).collect::<Vec<u8>>();
        let wide: Vec<u8> = b"..Wallet.DAT..".iter().flat_map(|&b| [b, 0]).collect();
        assert_eq!(hidden_words(&hide(b"..Wallet.DAT..", 0x5a), &["wallet.dat", "wallets!"], 1), [Some((2, 0x5a)), None]);
        assert_eq!(hidden_words(&hide(&wide, 0x5a), &["wallet.dat"], 2), [Some((4, 0x5a))]);
        assert_eq!(hidden_words(b"..Wallet.DAT..", &["wallet.dat"], 1), [None], "not hidden at all");
        for cut in 0..40 {
            hidden_words(&hide(&wide, 7)[..cut.min(wide.len())], &["wallet.dat"], 2);
        }
    }

    #[test]
    fn checksum_and_hash() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let mut sha = Sha1::new();
        sha.add(b"ab");
        sha.add(b"c");
        assert_eq!(sha.finish(), [0xa999_3e36, 0x4706_816a, 0xba3e_2571, 0x7850_c26c, 0x9cd0_d89d]);
        assert_eq!(sha256(b"abc").unwrap()[..4], [0xba, 0x78, 0x16, 0xbf]);
    }
}
