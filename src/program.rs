//! Checks on Windows programs (.exe, .dll...), none of which start them: who signed it, whether it is packed, and
//! telltale names and addresses inside. Signatures are verified by Windows itself.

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
    ("files have been encrypted", 5, "contains a ransom note", "T1486"),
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
/// Section names that well-known packers leave behind.
const PACKERS: &[&str] = &["upx0", "upx1", ".vmp0", ".vmp1", ".themida", ".winlice", ".aspack", ".mpress1", ".enigma1", ".petite"];

/// How much of a program is searched; the biggest ones are games and installers with their data at the end.
const MAX_READ: u64 = 32 << 20;

pub fn examine(path: &Path, evidence: &mut Vec<String>) -> (Vec<Reason>, u64) {
    let mut reasons: Vec<Reason> = Vec::new();
    let Ok(mut file) = fs::File::open(path) else { return (reasons, 0) };
    let mut data = Vec::new();
    if file.by_ref().take(4096).read_to_end(&mut data).is_err() || !super::is_program(&data) || !data.starts_with(b"MZ") {
        return (reasons, data.len() as u64);
    }
    let signature = signature(path, &file, has_certificate(&data));
    match signature {
        // Whoever signed it can be held to account; looking for telltale words would only flag honest tools.
        Signature::Trusted => return (reasons, data.len() as u64),
        Signature::Tampered => reasons.push((4, "changed after it was signed".into(), "T1553.002")),
        Signature::Untrusted => reasons.push((1, "signed by someone Windows doesn't trust".into(), "T1553.002")),
        Signature::None => reasons.push((1, "not signed".into(), "")),
    }
    if file.by_ref().take(MAX_READ).read_to_end(&mut data).is_err() {
        return (reasons, data.len() as u64);
    }

    let add = |reasons: &mut Vec<Reason>, weight: u32, why: &str, technique: &'static str| {
        if !reasons.iter().any(|r| r.1 == why) {
            reasons.push((weight, why.into(), technique));
        }
    };
    for section in sections(&data) {
        let packer = PACKERS.iter().any(|p| section.name.eq_ignore_ascii_case(p));
        if packer || section.runs && section.body.len() > 4096 && super::entropy(section.body) > 7.2 {
            add(&mut reasons, 2, PACKED, "T1027.002");
        }
    }
    if padded(&mut file) {
        add(&mut reasons, 2, "blown up with empty space to dodge scanners", "T1027.001");
    }
    // Wide text is ordinary text with a zero after every letter; the extra zeros at its end keep texts apart.
    let wide: Vec<u8> = (0..data.len()).filter(|&i| data[i] != 0 || i > 0 && data[i - 1] == 0).map(|i| data[i]).collect();
    let signs: Vec<&super::Rule> = signs().iter().chain(&super::local::lists().rules).collect();
    let words: Vec<&str> = signs.iter().flat_map(|s| s.0.split('&')).collect();
    let (plain_at, wide_at) = (find_all(&data, &words), find_all(&wide, &words));
    let mut next = 0;
    for &&(parts, weight, why, technique) in &signs {
        let at = next..next + parts.split('&').count();
        next = at.end;
        if !at.clone().all(|i| plain_at[i].or(wide_at[i]).is_some()) {
            continue;
        }
        add(&mut reasons, weight, why, technique);
        for i in at {
            let shown = match (plain_at[i], wide_at[i]) {
                (Some(p), _) => around(&data, p, words[i].len()),
                (_, Some(p)) => around(&wide, p, words[i].len()),
                _ => continue,
            };
            let shown = format!("contains: {shown}");
            if evidence.len() < 8 && !evidence.contains(&shown) {
                evidence.push(shown);
            }
        }
    }
    (reasons, data.len() as u64)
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

pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    let mut hash = [0; 32];
    let size = u32::try_from(data.len()).ok()?;
    // SAFETY: the pointers and lengths describe `data` and `hash`, and there is no key.
    let status = unsafe { BCryptHash(BCRYPT_SHA256, null(), 0, data.as_ptr(), size, hash.as_mut_ptr(), 32) };
    (status == 0).then_some(hash)
}

/// AES in its usual mode (CBC). None if the key is wrong, which the padding at the end gives away.
pub fn decrypt_aes(key: &[u8], start: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut start = start.to_vec(); // Windows changes it while working
    let mut plain = vec![0; data.len()];
    let mut size = 0;
    let mut handle = null_mut();
    // SAFETY: every pointer comes with its length, and the key handle is closed after its only use.
    let ok = unsafe {
        if BCryptGenerateSymmetricKey(BCRYPT_AES_CBC, &mut handle, null_mut(), 0, key.as_ptr(), key.len() as u32, 0) != 0 {
            return None;
        }
        let status = BCryptDecrypt(
            handle, data.as_ptr(), u32::try_from(data.len()).ok()?, null(), start.as_mut_ptr(), start.len() as u32,
            plain.as_mut_ptr(), plain.len() as u32, &mut size, 1,
        );
        BCryptDestroyKey(handle);
        status == 0
    };
    plain.truncate(size as usize);
    ok.then_some(plain)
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
const BCRYPT_SHA256: *const c_void = 0x41 as *const c_void;
const BCRYPT_AES_CBC: *const c_void = 0x1a1 as *const c_void;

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

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenerateSymmetricKey(algorithm: *const c_void, key: *mut *mut c_void, object: *mut u8, object_size: u32, secret: *const u8, secret_size: u32, flags: u32) -> i32;
    fn BCryptDecrypt(key: *mut c_void, data: *const u8, size: u32, padding: *const c_void, start: *mut u8, start_size: u32, out: *mut u8, out_size: u32, written: *mut u32, flags: u32) -> i32;
    fn BCryptDestroyKey(key: *mut c_void) -> i32;
    fn BCryptHash(algorithm: *const c_void, key: *const u8, key_size: u32, data: *const u8, size: u32, hash: *mut u8, hash_size: u32) -> i32;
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
        let (reasons, _) = examine(&changed, &mut Vec::new());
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
        assert!(list.contains(&sha256(b"abc").unwrap()));
    }

    #[test]
    fn broken_headers_do_no_harm() {
        let mut d = vec![0xffu8; 600];
        d[..2].copy_from_slice(b"MZ");
        for offset in [0u32, 64, 590, u32::MAX] {
            d[0x3c..0x40].copy_from_slice(&offset.to_le_bytes());
            sections(&d);
            has_certificate(&d);
        }
        for cut in 0..d.len() {
            sections(&d[..cut]);
            has_certificate(&d[..cut]);
        }
    }
}
