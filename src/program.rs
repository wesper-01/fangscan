//! Checks on Windows programs (.exe, .dll...), none of which start them: who signed it, whether it is packed, and
//! telltale names and addresses inside, also those it keeps encrypted. Signatures are verified by Windows itself.

use std::collections::HashSet;
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

/// (weight, meaning, MITRE ATT&CK technique or "")
pub type Reason = (u32, String, &'static str);

/// Signs inside a program: all the words of a line, split by "&", must be there, as plain or wide text and in any letter case.
/// Single Windows functions prove little, since most programs use plenty, so mostly combinations count.
const SIGN_TABLE: &[super::Rule] = &[
    ("writeprocessmemory&createremotethread", 3, INJECTS, "T1055"),
    ("writeprocessmemory&queueuserapc", 3, INJECTS, "T1055"),
    ("writeprocessmemory&ntunmapviewofsection", 3, INJECTS, "T1055"),
    ("setwindowshookex&getasynckeystate", 1, "can record what you type", "T1056.001"),
    ("discord.com/api/webhooks/", 3, "sends data to a Discord webhook", "T1567.004"),
    ("discordapp.com/api/webhooks/", 3, "sends data to a Discord webhook", "T1567.004"),
    ("api.telegram.org/bot", 3, "sends data to a Telegram bot", "T1567"),
    ("\\user data&login data&cryptunprotectdata", 3, "reads saved browser passwords", "T1555.003"),
    ("os_crypt&encrypted_key&login data", 3, "reads saved browser passwords", "T1555.003"),
    ("discord&local storage\\leveldb", 3, "reads browser/Discord token storage", "T1528"),
    ("wallet.dat", 2, "reads a crypto wallet", "T1005"),
    ("vssadmin&delete shadows", 5, "deletes shadow copies (ransomware)", "T1490"),
    ("shadowcopy delete", 5, "deletes shadow copies (ransomware)", "T1490"),
    ("wbadmin&delete catalog", 5, "deletes backups (ransomware)", "T1490"),
    ("bcdedit&recoveryenabled", 4, "stops Windows from repairing itself (ransomware)", "T1490"),
    ("files have been encrypted", 5, "contains a ransom note", "T1486"),
    ("nkbihfbeogaeaoehlefnkodbefgpgknn", 3, "reads a crypto wallet", "T1005"), // MetaMask's folder
    ("telegram desktop\\tdata", 3, "takes over Telegram logins", "T1528"),
    ("sekurlsa::", 5, "steals Windows passwords", "T1003"),
    ("stratum+tcp://", 4, "mines cryptocurrency", "T1496"),
    ("disablerealtimemonitoring", 3, "switches off Defender", "T1562.001"),
    ("add-mppreference&-exclusion", 3, "tells Defender to skip files", "T1562.001"),
    ("amsiscanbuffer&virtualprotect", 1, "switches off antivirus checks (AMSI)", "T1562.001"),
    ("powershell& -enc", 2, "encoded PowerShell command", "T1027.010"),
    ("urldownloadtofile", 1, "downloads files", "T1105"),
    ("currentversion\\run&regsetvalueex", 1, "persistence via registry Run key", "T1547.001"),
    ("schtasks&/create", 1, "persistence via scheduled task", "T1053.005"),
    ("vboxservice&vmtoolsd", 2, super::ANTI_VM, "T1497.001"),
    ("sbiedll&vmtoolsd", 2, super::ANTI_VM, "T1497.001"),
    ("sbiedll&vbox", 2, super::ANTI_VM, "T1497.001"),
    ("confuserex", 2, PACKED, "T1027.002"),
    ("confusedbyattribute", 2, PACKED, "T1027.002"),
];
pub fn signs() -> &'static [super::Rule] {
    static SCRAMBLED: [u8; super::table_size(SIGN_TABLE)] = super::scramble(SIGN_TABLE);
    static SIGNS: OnceLock<Vec<super::Rule>> = OnceLock::new();
    SIGNS.get_or_init(|| super::unscramble(&SCRAMBLED))
}
const INJECTS: &str = "puts code into other programs";
const PACKED: &str = "packed to hide its code";
const HIDES: &str = "[decoded] keeps telling words encrypted";
/// Section names that well-known packers leave behind.
const PACKERS: &[&str] = &["upx0", "upx1", ".vmp0", ".vmp1", ".themida", ".winlice", ".aspack", ".mpress1", ".enigma1", ".petite"];

/// How much of a program is searched; the biggest ones are games and installers with their data at the end.
const MAX_READ: u64 = 32 << 20;

/// What the checks found.
#[derive(Default)]
pub struct Seen {
    pub reasons: Vec<Reason>,
    pub evidence: Vec<String>,
    /// Text that was hidden, for the web addresses in it.
    pub texts: Vec<String>,
    pub read: u64,
}

impl Seen {
    fn add(&mut self, weight: u32, why: &str, technique: &'static str) {
        let plain = |w: &str| w.trim_start_matches("[decoded] ").to_string();
        if !self.reasons.iter().any(|r| plain(&r.1) == plain(why)) {
            self.reasons.push((weight, why.into(), technique));
        }
    }

    fn show(&mut self, line: String) {
        if self.evidence.len() < 8 && !self.evidence.contains(&line) {
            self.evidence.push(line);
        }
    }
}

pub fn examine(path: &Path) -> Seen {
    let mut seen = Seen::default();
    let Ok(mut file) = fs::File::open(path) else { return seen };
    let mut data = Vec::new();
    let started = file.by_ref().take(4096).read_to_end(&mut data).is_ok();
    seen.read = data.len() as u64;
    if !started || !super::is_program(&data) || !data.starts_with(b"MZ") {
        return seen;
    }
    if starts_from_firmware(&data) {
        return seen;
    }
    match signature(path, &file, has_certificate(&data)) {
        // Whoever signed it can be held to account; looking for telltale words would only flag honest tools.
        Signature::Trusted => return seen,
        Signature::Tampered => seen.add(4, "changed after it was signed", "T1553.002"),
        Signature::Untrusted => seen.add(1, "signed by someone Windows doesn't trust", "T1553.002"),
        Signature::None => seen.add(1, "not signed", ""),
    }
    let whole = file.by_ref().take(MAX_READ).read_to_end(&mut data).is_ok();
    seen.read = data.len() as u64;
    if !whole {
        return seen;
    }
    for section in sections(&data) {
        let packer = PACKERS.iter().any(|p| section.name.eq_ignore_ascii_case(p));
        if packer || section.runs && section.body.len() > 4096 && super::entropy(section.body) > 7.2 {
            seen.add(2, PACKED, "T1027.002");
        }
    }
    if padded(&mut file) {
        seen.add(2, "blown up with empty space to dodge scanners", "T1027.001");
    }
    contents(&data, "", 0, &mut seen);
    seen
}

/// Looks for telltale words in a program, then for anything it keeps encrypted, and in there again.
/// `label` is "[decoded] " for a program that was itself hidden.
pub fn contents(data: &[u8], label: &str, depth: usize, seen: &mut Seen) {
    // Wide text is ordinary text with a zero after every letter; the extra zeros at its end keep texts apart.
    let wide: Vec<u8> = (0..data.len()).filter(|&i| data[i] != 0 || i > 0 && data[i - 1] == 0).map(|i| data[i]).collect();
    let signs: Vec<&super::Rule> = signs().iter().chain(&super::local::lists().rules).collect();
    let words: Vec<&str> = signs.iter().flat_map(|s| s.0.split('&')).collect();
    let (plain_at, wide_at) = (find_all(data, &words), find_all(&wide, &words));
    let (under_key, wide_under_key) = (super::decrypt::hidden_words(data, &words, 1), super::decrypt::hidden_words(data, &words, 2));
    let mut next = 0;
    for &&(parts, weight, why, technique) in &signs {
        let at = next..next + parts.split('&').count();
        next = at.end;
        let open = |i: usize| plain_at[i].or(wide_at[i]).is_some();
        let hidden = |i: usize| !open(i) && under_key[i].or(wide_under_key[i]).is_some();
        if !at.clone().all(|i| open(i) || hidden(i)) {
            continue;
        }
        if at.clone().any(hidden) {
            seen.add(2, HIDES, "T1027");
            seen.add(weight, &format!("[decoded] {why}"), technique);
        } else {
            seen.add(weight, &format!("{label}{why}"), technique);
        }
        for i in at {
            let size = words[i].len();
            let line = |step: usize, (from, key): (usize, u8)| {
                let text: Vec<u8> = data[from.saturating_sub(40 * step)..].iter().take((size + 120) * step).map(|b| b ^ key).filter(|&b| step == 1 || b != 0).collect();
                let at = find_all(&text, &[words[i]])[0];
                format!("decoded: {}", at.map_or(words[i].into(), |at| around(&text, at, size)))
            };
            seen.show(match (plain_at[i], wide_at[i], under_key[i], wide_under_key[i]) {
                (Some(p), ..) => format!("contains: {}", around(data, p, size)),
                (_, Some(p), ..) => format!("contains: {}", around(&wide, p, size)),
                (_, _, Some(k), _) => line(1, k),
                (.., Some(k)) => line(2, k),
                _ => continue,
            });
        }
    }
    if depth >= 3 {
        return;
    }
    let found = super::unhide::unhide(&encoded_text(data), super::Lang::PowerShell, &|t| !telling(t, 3).is_empty());
    for text in found.layers.iter().skip(1) {
        // Text that a program bothers to encode: commands count here as they do in a script.
        for (rule, line) in telling(text, 3) {
            seen.add(2, HIDES, "T1027");
            seen.add(rule.1, &format!("[decoded] {}", rule.2), rule.3);
            seen.show(format!("decoded: {line}"));
        }
    }
    seen.texts.extend(found.layers.into_iter().skip(1).take(50));
    for program in super::decrypt::hidden_programs(data).iter().chain(&found.programs) {
        seen.add(5, "[decoded] carries a hidden program", "T1027.009");
        contents(program, "[decoded] ", depth + 1, seen);
    }
}

/// The rules of at least this weight that a text matches, scripts' and programs' alike, with the line that shows it.
fn telling(text: &str, weight: u32) -> Vec<(&'static super::Rule, String)> {
    let low = text.to_ascii_lowercase();
    let matches = |r: &&super::Rule| r.1 >= weight && r.0.split('&').all(|w| low.contains(w));
    let shown = |r: &'static super::Rule| {
        let at = r.0.split('&').next().and_then(|w| low.find(w)).unwrap_or(0);
        let start = text[..at].rfind('\n').map_or(0, |n| n + 1);
        (r, super::snippet(text[start..].lines().next().unwrap_or("").trim_end(), at - start))
    };
    super::rules().iter().chain(signs()).chain(&super::local::lists().rules).filter(matches).map(shown).collect()
}

/// The texts in a program that could be data in disguise (base64, hex, and keys for them), as lines `unhide` can read.
fn encoded_text(data: &[u8]) -> String {
    const MOST: usize = 4 << 20;
    let mut text = String::new();
    // Names the program calls by stand in the open, and tell which kinds of wrapping to expect.
    for (word, at) in ["rijndael", "aesmanaged", "aescryptoservice", "deflatestream"].iter().zip(find_all(data, &["rijndael", "aesmanaged", "aescryptoservice", "deflatestream"])) {
        if at.is_some() {
            text += &format!("# {} {word}\n", if word.starts_with("aes") { "aes" } else { "" });
        }
    }
    let keys = text.contains("aes") || text.contains("rijndael");
    let mut known = HashSet::new();
    let usable = |b: &u8| b.is_ascii_alphanumeric() || b"+/=".contains(b);
    let mut keep = |run: &[u8]| {
        let useful = run.len() >= 40 || keys && matches!(run.len(), 16 | 24 | 32);
        if useful && text.len() + run.len() < MOST && known.insert(run.to_vec()) {
            text += &format!("'{}'\n", String::from_utf8_lossy(run));
        }
    };
    data.split(|b| !usable(b)).for_each(&mut keep);
    // Wide text is read in pairs: .NET puts a length right before it, which can look like one more letter.
    let mut at = 0;
    while at + 1 < data.len() {
        let run: Vec<u8> = data[at..].chunks_exact(2).take_while(|p| p[1] == 0 && usable(&p[0])).map(|p| p[0]).collect();
        at += (run.len() * 2).max(1);
        keep(&run);
    }
    text
}

/// Whether Windows trusts the signature on a script: in the file, or in a catalog for those that come with Windows.
pub fn signed_script(path: &Path, text: &[u8]) -> bool {
    let wide = text.starts_with(&[0xff, 0xfe]);
    let plain: Vec<u8> = if wide { text.iter().copied().step_by(2).collect() } else { Vec::new() };
    let embedded = find_all(if wide { &plain } else { text }, &["begin signature block"])[0].is_some();
    fs::File::open(path).is_ok_and(|file| signature(path, &file, embedded) == Signature::Trusted)
}

// ---------- inside the file ----------

struct Section<'a> {
    name: String,
    runs: bool,
    body: &'a [u8],
}

fn u16_at(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?).into())
}

fn u32_at(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Linux kernels and boot menus: Windows refuses to run these.
fn starts_from_firmware(d: &[u8]) -> bool {
    u32_at(d, 0x3c).and_then(|header| u16_at(d, header + 24 + 68)).is_some_and(|system| (10..=13).contains(&system))
}

fn has_certificate(d: &[u8]) -> bool {
    let size = || {
        let options = u32_at(d, 0x3c)? + 24;
        let directories = options + if u16_at(d, options)? == 0x20b { 112 } else { 96 };
        u32_at(d, directories + 4 * 8 + 4)
    };
    size().is_some_and(|s| s > 0)
}

fn sections(d: &[u8]) -> Vec<Section<'_>> {
    let read = |i: usize| {
        let header = u32_at(d, 0x3c)?;
        if i >= u16_at(d, header + 6)? {
            return None;
        }
        let at = header + 24 + u16_at(d, header + 20)? + i * 40;
        let name = d.get(at..at + 8)?;
        let (size, start) = (u32_at(d, at + 16)?, u32_at(d, at + 20)?);
        let start = start.min(d.len());
        Some(Section {
            name: String::from_utf8_lossy(name).trim_end_matches('\0').to_string(),
            runs: u32_at(d, at + 36)? & 0x2000_0000 != 0,
            body: &d[start..(start + size).min(d.len())],
        })
    };
    (0..96).map_while(read).collect() // Windows itself allows 96 sections
}

/// Malware is sometimes inflated past the size limit of scanners: over 100 MB with nothing but one repeated byte at the end.
fn padded(file: &mut fs::File) -> bool {
    let mut tail = vec![0; 1 << 20];
    let big = file.metadata().is_ok_and(|m| m.len() > 100 << 20);
    big && file.seek(SeekFrom::End(-(1 << 20))).is_ok() && file.read_exact(&mut tail).is_ok() && tail.iter().all(|&b| b == tail[0])
}

/// Where each word (lowercase, two letters or more) first appears, in any letter case, reading the data once.
fn find_all(data: &[u8], words: &[&str]) -> Vec<Option<usize>> {
    let mut found = vec![None; words.len()];
    let mut starts: Vec<Vec<usize>> = vec![Vec::new(); 1 << 16];
    for (i, word) in words.iter().enumerate() {
        let w = word.as_bytes();
        starts[usize::from(w[0]) << 8 | usize::from(w[1])].push(i);
    }
    for (at, pair) in data.windows(2).enumerate() {
        for &i in &starts[usize::from(pair[0].to_ascii_lowercase()) << 8 | usize::from(pair[1].to_ascii_lowercase())] {
            let word = words[i].as_bytes();
            if found[i].is_none() && data.get(at..at + word.len()).is_some_and(|d| d.eq_ignore_ascii_case(word)) {
                found[i] = Some(at);
            }
        }
    }
    found
}

/// The readable text around a match.
fn around(data: &[u8], at: usize, len: usize) -> String {
    let readable = |b: &u8| (0x20..0x7f).contains(b);
    let before = data[at.saturating_sub(40)..at].iter().rev().take_while(|b| readable(b)).count();
    let after = data[at + len..].iter().take(80).take_while(|b| readable(b)).count();
    String::from_utf8_lossy(&data[at - before..at + len + after]).trim().to_string()
}

// ---------- known-bad hashes ----------

/// Every SHA-256 in a list, whatever surrounds them, so exports with comments or columns work as they are.
pub fn read_hashes(list: &str) -> HashSet<[u8; 32]> {
    list.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() == 64)
        .filter_map(|w| {
            let mut hash = [0; 32];
            for (i, byte) in hash.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&w[i * 2..i * 2 + 2], 16).ok()?;
            }
            Some(hash)
        })
        .collect()
}

// ---------- signatures ----------

#[derive(Debug, PartialEq)]
pub enum Signature {
    Trusted,
    Untrusted,
    Tampered,
    None,
}

/// Asks Windows about the signature in the file or, for Windows' own files, in its signed catalogs. Stays offline.
pub fn signature(path: &Path, file: &fs::File, embedded: bool) -> Signature {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    if embedded {
        let info = FileInfo { size: size_of::<FileInfo>() as u32, path: name.as_ptr(), file: null_mut(), subject: null() };
        // SAFETY: FileInfo is what choice 1 (a file) takes, and it outlives the call.
        return match unsafe { verify(1, (&raw const info).cast()) } {
            0 => Signature::Trusted,
            0x8009_6010 => Signature::Tampered, // TRUST_E_BAD_DIGEST
            0x800B_0100 | 0x800B_0003 | 0x800B_0001 => Signature::None,
            _ => Signature::Untrusted,
        };
    }
    for algorithm in ["SHA256", "SHA1"] {
        let algorithm: Vec<u16> = algorithm.encode_utf16().chain([0]).collect();
        // SAFETY: `name` and `algorithm` end with a zero and the handle stays open for the call.
        if unsafe { in_catalog(&name, file.as_raw_handle(), &algorithm) } {
            return Signature::Trusted;
        }
    }
    Signature::None
}

/// SAFETY: `name` and `algorithm` must be zero-terminated and `file` an open file.
unsafe fn in_catalog(name: &[u16], file: *mut c_void, algorithm: &[u16]) -> bool {
    unsafe {
        let mut admin = null_mut();
        if CryptCATAdminAcquireContext2(&mut admin, null(), algorithm.as_ptr(), null(), 0) == 0 {
            return false;
        }
        let mut hash = [0u8; 64];
        let mut size = hash.len() as u32;
        let mut trusted = false;
        if CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, hash.as_mut_ptr(), 0) != 0 {
            let catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, null_mut());
            if !catalog.is_null() {
                let mut found = CatalogName { size: size_of::<CatalogName>() as u32, path: [0; 260] };
                if CryptCATCatalogInfoFromContext(catalog, &mut found, 0) != 0 {
                    let tag: String = hash[..size as usize].iter().map(|b| format!("{b:02X}")).collect();
                    let tag: Vec<u16> = tag.encode_utf16().chain([0]).collect();
                    let info = CatalogInfo {
                        size: size_of::<CatalogInfo>() as u32,
                        version: 0,
                        catalog: found.path.as_ptr(),
                        tag: tag.as_ptr(),
                        member: name.as_ptr(),
                        file,
                        hash: hash.as_ptr(),
                        hash_size: size,
                        context: null(),
                        admin,
                    };
                    trusted = verify(2, (&raw const info).cast()) == 0;
                }
                CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        trusted
    }
}

/// SAFETY: `info` must point to a FileInfo (choice 1) or a CatalogInfo (choice 2).
unsafe fn verify(choice: u32, info: *const c_void) -> u32 {
    let mut data = TrustData {
        size: size_of::<TrustData>() as u32,
        policy: null(),
        sip: null(),
        ui: 2, // none
        revocation: 0,
        choice,
        info,
        action: 1, // verify
        state: null_mut(),
        url: null(),
        flags: 0x1010, // no revocation checks, no downloads
        context: 0,
        settings: null(),
    };
    unsafe {
        let result = WinVerifyTrust(-1isize as *mut c_void, &VERIFY_V2, &mut data);
        data.action = 2; // close
        WinVerifyTrust(-1isize as *mut c_void, &VERIFY_V2, &mut data);
        result as u32
    }
}

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);
const VERIFY_V2: Guid = Guid(0x00AA_C56B, 0xCD44, 0x11d0, [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE]);

/// WINTRUST_FILE_INFO
#[repr(C)]
struct FileInfo {
    size: u32,
    path: *const u16,
    file: *mut c_void,
    subject: *const Guid,
}

/// WINTRUST_CATALOG_INFO
#[repr(C)]
struct CatalogInfo {
    size: u32,
    version: u32,
    catalog: *const u16,
    tag: *const u16,
    member: *const u16,
    file: *mut c_void,
    hash: *const u8,
    hash_size: u32,
    context: *const c_void,
    admin: *mut c_void,
}

/// CATALOG_INFO
#[repr(C)]
struct CatalogName {
    size: u32,
    path: [u16; 260],
}

/// WINTRUST_DATA
#[repr(C)]
struct TrustData {
    size: u32,
    policy: *const c_void,
    sip: *const c_void,
    ui: u32,
    revocation: u32,
    choice: u32,
    info: *const c_void,
    action: u32,
    state: *mut c_void,
    url: *const u16,
    flags: u32,
    context: u32,
    settings: *const c_void,
}

#[link(name = "wintrust")]
unsafe extern "system" {
    fn WinVerifyTrust(window: *mut c_void, action: *const Guid, data: *mut TrustData) -> i32;
    fn CryptCATAdminAcquireContext2(admin: *mut *mut c_void, system: *const Guid, algorithm: *const u16, policy: *const c_void, flags: u32) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(admin: *mut c_void, file: *mut c_void, size: *mut u32, hash: *mut u8, flags: u32) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(admin: *mut c_void, hash: *const u8, size: u32, flags: u32, previous: *mut *mut c_void) -> *mut c_void;
    fn CryptCATCatalogInfoFromContext(catalog: *mut c_void, name: *mut CatalogName, flags: u32) -> i32;
    fn CryptCATAdminReleaseCatalogContext(admin: *mut c_void, catalog: *mut c_void, flags: u32) -> i32;
    fn CryptCATAdminReleaseContext(admin: *mut c_void, flags: u32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_vouches_for_signed_files_only() {
        let check = |path: &Path| {
            let data = fs::read(path).unwrap();
            signature(path, &fs::File::open(path).unwrap(), has_certificate(&data))
        };
        assert_eq!(check(Path::new(r"C:\Windows\System32\notepad.exe")), Signature::Trusted, "signed in a catalog");
        // The JDK the project is built with carries its own signature.
        let java = std::env::split_paths(&std::env::var_os("PATH").unwrap()).map(|d| d.join("java.exe")).find(|p| p.exists()).unwrap();
        assert_eq!(check(&java), Signature::Trusted, "signed in the file");

        let dir = std::env::temp_dir().join(format!("fangscan-signed-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let changed = dir.join("changed.exe");
        let mut data = fs::read(&java).unwrap();
        let middle = data.len() / 2;
        data[middle] ^= 1;
        fs::write(&changed, &data).unwrap();
        assert_eq!(check(&changed), Signature::Tampered);
        let reasons = examine(&changed).reasons;
        assert!(reasons.iter().any(|r| r.1 == "changed after it was signed"), "{reasons:?}");
        let mut data = fs::read(r"C:\Windows\System32\notepad.exe").unwrap();
        let middle = data.len() / 2;
        data[middle] ^= 1;
        fs::write(&changed, &data).unwrap();
        assert_eq!(check(&changed), Signature::None, "no catalog knows it any more");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn finds_words_and_hashes() {
        let data = b"..Hello World..WALLET.dat";
        assert_eq!(find_all(data, &["wallet.dat", "hello", "worlds"]), [Some(15), Some(2), None]);
        assert_eq!(around(data, 2, 5), "..Hello World..WALLET.dat");
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let list = read_hashes(&format!("# first,sha256\n\"2026-01-01\",\"{}\"\nnot a hash", abc.to_uppercase()));
        assert_eq!(list.len(), 1);
        assert!(list.contains(&crate::decrypt::sha256(b"abc").unwrap()));
    }

    #[test]
    fn broken_headers_do_no_harm() {
        let mut d = vec![0xffu8; 600];
        d[..2].copy_from_slice(b"MZ");
        for offset in [0u32, 64, 590, u32::MAX] {
            d[0x3c..0x40].copy_from_slice(&offset.to_le_bytes());
            sections(&d);
            has_certificate(&d);
            starts_from_firmware(&d);
        }
        for cut in 0..d.len() {
            sections(&d[..cut]);
            has_certificate(&d[..cut]);
        }
    }
}
