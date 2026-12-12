//! What the user keeps in %LOCALAPPDATA%\fangscan: their own lists and rules, and files in quarantine. fangscan only
//! reads the lists; nothing is ever downloaded.

use crate::Rule;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

type Hash = [u8; 32];

/// Bigger files are not hashed and can't be quarantined, since that happens in memory.
/// shortcut: 512 MB at once; work in pieces if bigger files ever matter.
const MAX_SIZE: u64 = 512 << 20;
/// Files in quarantine are stored scrambled, so nothing can start them and other scanners don't trip over them.
const KEY: u8 = 0x5A;

pub struct Lists {
    /// known-bad.txt: SHA-256 hashes of malware.
    pub bad: HashSet<Hash>,
    /// bad-addresses.txt: web addresses and host names used by malware, lowercase.
    pub addresses: HashSet<String>,
    /// rules.txt: extra rules, as `weight | words & more words | meaning`.
    pub rules: Vec<Rule>,
    /// allow.txt: SHA-256 hashes of files, and folders, that should not be reported.
    good: HashSet<Hash>,
    folders: Vec<String>,
}

pub fn folder() -> Option<PathBuf> {
    Some(Path::new(&env::var_os("LOCALAPPDATA")?).join("fangscan"))
}

pub fn lists() -> &'static Lists {
    static LISTS: OnceLock<Lists> = OnceLock::new();
    LISTS.get_or_init(|| {
        let read = |name: &str| folder().and_then(|f| fs::read(f.join(name)).ok()).map_or(String::new(), |d| String::from_utf8_lossy(&d).into_owned());
        let allow = read("allow.txt");
        Lists {
            bad: crate::program::read_hashes(&read("known-bad.txt")),
            addresses: addresses(&read("bad-addresses.txt")),
            rules: rules(&read("rules.txt")),
            good: crate::program::read_hashes(&allow),
            folders: folders(&allow),
        }
    })
}

/// A number from settings.txt, where each line is `name = value`. The app writes that file.
pub fn setting(name: &str, usual: usize) -> usize {
    let text = folder().and_then(|f| fs::read_to_string(f.join("settings.txt")).ok()).unwrap_or_default();
    let value = lines(&text).filter_map(|l| l.split_once('=')).find(|(n, _)| n.trim() == name);
    value.and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(usual)
}

/// The lines of a list, without comments.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
}

fn folders(allow: &str) -> Vec<String> {
    let is_path = |l: &&str| l.as_bytes().get(1) == Some(&b':') && l.len() > 3;
    lines(allow).filter(is_path).map(|l| l.trim_end_matches('\\').to_lowercase() + "\\").collect()
}

/// Plain lists of addresses or hosts, and "127.0.0.1 host" lines as blocklists have them.
fn addresses(text: &str) -> HashSet<String> {
    let name = |l: &str| {
        let last = l.split_whitespace().last().unwrap_or("").to_lowercase();
        let last = last.split_once("://").map_or(last.clone(), |(_, rest)| rest.to_string());
        last.trim_end_matches('/').to_string()
    };
    lines(text).map(name).filter(|n| n.contains('.')).collect()
}

fn rules(text: &str) -> Vec<Rule> {
    let rule = |line: &str| -> Option<Rule> {
        let mut parts = line.splitn(3, '|').map(str::trim);
        let weight = parts.next()?.parse::<u32>().ok().filter(|w| *w <= 10)?;
        let words = parts.next()?.to_ascii_lowercase();
        let meaning = parts.next().filter(|m| !m.is_empty())?;
        // One letter would match everything.
        let usable = words.split('&').all(|w| w.trim().len() >= 2);
        let words: Vec<&str> = words.split('&').map(str::trim).collect();
        usable.then(|| -> Rule { (words.join("&").leak(), weight, format!("{meaning} (your rule)").leak(), "") })
    };
    lines(text).filter_map(rule).collect()
}

impl Lists {
    /// Whether a web address, or the host in it, is on the user's list. Takes fangscan's defanged form.
    pub fn is_bad_address(&self, shown: &str) -> bool {
        let plain = shown.replace("[.]", ".").to_lowercase();
        let rest = plain.split_once("://").map_or(plain.as_str(), |(_, rest)| rest).trim_end_matches('/');
        let host = rest.split(['/', ':', '?']).next().unwrap_or("");
        // evil.example also stands for everything under it, such as cdn.evil.example.
        let listed = |h: &str| self.addresses.contains(h);
        listed(rest) || host.match_indices('.').map(|(at, _)| &host[at + 1..]).chain([host]).any(listed)
    }

    pub fn allows(&self, path: &Path) -> bool {
        if self.good.is_empty() && self.folders.is_empty() {
            return false;
        }
        let name = std::path::absolute(path).unwrap_or_default().to_string_lossy().to_lowercase();
        self.folders.iter().any(|f| name.starts_with(f)) || !self.good.is_empty() && hash(path).is_ok_and(|h| self.good.contains(&h))
    }
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || info.len() > MAX_SIZE {
        return Err(io::Error::other("not a plain file of at most 512 MB"));
    }
    fs::read(path)
}

fn hash(path: &Path) -> io::Result<Hash> {
    crate::decrypt::sha256(&read(path)?).ok_or_else(|| io::Error::other("can't hash it"))
}

/// Whether the user let this code run, after the shield had stopped it. Read anew each time, as the app may just have
/// added it.
pub fn stop_allowed(code: &[u8]) -> bool {
    let list = folder().and_then(|f| fs::read_to_string(f.join("stop-allow.txt")).ok()).unwrap_or_default();
    !list.is_empty() && crate::decrypt::sha256(code).is_some_and(|h| crate::program::read_hashes(&list).contains(&h))
}

pub fn hex(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Adds a file to allow.txt by its hash: if it changes, it is checked again.
pub fn allow(home: &Path, path: &Path) -> io::Result<String> {
    use io::Write;
    let hash = hex(&hash(path)?);
    fs::create_dir_all(home)?;
    let mut list = fs::OpenOptions::new().create(true).append(true).open(home.join("allow.txt"))?;
    writeln!(list, "\n# {}\n{hash}", path.display())?;
    Ok(format!("allowed {}", path.display()))
}

/// Moves a file to quarantine: a scrambled copy that is checked before the original goes.
pub fn quarantine(home: &Path, path: &Path) -> io::Result<String> {
    let path = std::path::absolute(path)?;
    let place = path.to_string_lossy().to_lowercase();
    for system in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(env::var_os) {
        if place.starts_with(&(system.to_string_lossy().to_lowercase() + "\\")) {
            return Err(io::Error::other("it belongs to Windows or an installed program, and removing it could break that"));
        }
    }
    let data = read(&path)?;
    let dir = home.join("quarantine");
    fs::create_dir_all(&dir)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let id = (0..).map(|n| format!("{now}-{n}")).find(|id| !dir.join(id).exists()).unwrap();
    let scrambled: Vec<u8> = data.iter().map(|b| b ^ KEY).collect();
    let copy = dir.join(&id);
    fs::write(&copy, &scrambled)?;
    fs::write(dir.join(format!("{id}.txt")), path.to_string_lossy().as_bytes())?;
    if fs::read(&copy)? != scrambled {
        return Err(io::Error::other("the copy in quarantine is damaged, so the file was left alone"));
    }
    if let Err(e) = fs::remove_file(&path) {
        let _ = fs::remove_file(&copy);
        let _ = fs::remove_file(dir.join(format!("{id}.txt")));
        return Err(e);
    }
    Ok(format!("quarantined {id}  {}", path.display()))
}

/// Every file in quarantine: (id, where it came from), oldest first.
pub fn quarantined(home: &Path) -> Vec<(String, String)> {
    let Ok(entries) = fs::read_dir(home.join("quarantine")) else { return Vec::new() };
    let mut all: Vec<(String, String)> = entries
        .flatten()
        .filter_map(|e| Some((e.file_name().to_str()?.strip_suffix(".txt")?.to_string(), fs::read_to_string(e.path()).ok()?)))
        .collect();
    all.sort();
    all
}

/// Puts a file back where it was. It keeps Windows' "came from the internet" mark, so opening it still asks first.
pub fn restore(home: &Path, id: &str) -> io::Result<String> {
    let dir = home.join("quarantine");
    // Only ids from the list: never a path someone made up.
    let (id, original) = quarantined(home).into_iter().find(|(i, _)| i == id).ok_or_else(|| io::Error::other("not in quarantine"))?;
    let original = PathBuf::from(original);
    let data: Vec<u8> = fs::read(dir.join(&id))?.iter().map(|b| b ^ KEY).collect();
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&original)?; // never over another file
    io::Write::write_all(&mut file, &data)?;
    drop(file);
    let mut mark = original.clone().into_os_string();
    mark.push(":Zone.Identifier");
    let _ = fs::write(mark, "[ZoneTransfer]\r\nZoneId=3\r\n");
    fs::remove_file(dir.join(&id))?;
    fs::remove_file(dir.join(format!("{id}.txt")))?;
    Ok(format!("restored {}", original.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_is_safe_and_can_be_undone() {
        let home = env::temp_dir().join(format!("fangscan-store-{}", std::process::id()));
        let file = home.join("in").join("it's [1] \u{e9}t\u{e9}.js");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"WScript.Echo(1)").unwrap();
        quarantine(&home, &file).unwrap();
        assert!(!file.exists());
        let all = quarantined(&home);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].1, file.to_string_lossy());
        assert_ne!(fs::read(home.join("quarantine").join(&all[0].0)).unwrap(), b"WScript.Echo(1)");

        // A new file took its place: restoring must not overwrite it, nor lose the one in quarantine.
        fs::write(&file, b"new").unwrap();
        assert!(restore(&home, &all[0].0).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"new");
        fs::remove_file(&file).unwrap();
        assert!(restore(&home, "..\\in").is_err());
        restore(&home, &all[0].0).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"WScript.Echo(1)");
        assert!(fs::read_to_string(format!("{}:Zone.Identifier", file.display())).unwrap().contains("ZoneId=3"));
        assert!(quarantined(&home).is_empty());

        assert!(quarantine(&home, Path::new(r"C:\Windows\System32\notepad.exe")).is_err());
        assert!(quarantine(&home, &home).is_err(), "folders are left alone");
        allow(&home, &file).unwrap();
        let text = fs::read_to_string(home.join("allow.txt")).unwrap();
        assert_eq!(crate::program::read_hashes(&text).len(), 1);
        assert!(folders(&text).is_empty(), "the path in the comment is not a folder to allow");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn lists_are_read_as_people_write_them() {
        let l = Lists {
            bad: HashSet::new(),
            addresses: addresses("# hosts\n127.0.0.1 Evil.example\nhttps://bad.example/x/\n\nnonsense"),
            rules: rules("3 | Foo & barbaz | does foo\n99 | aa | too heavy\n2 | a | too short\n2 | ab |\nnonsense"),
            good: HashSet::new(),
            folders: folders("C:\\Tools\\\n#C:\\No\nC:\\\n"),
        };
        assert!(l.is_bad_address("hxxps://cdn.evil[.]example/a?b"));
        assert!(l.is_bad_address("hxxps://bad[.]example/x"));
        assert!(!l.is_bad_address("hxxps://bad[.]example/y"));
        assert!(!l.is_bad_address("hxxps://notevil[.]example"));
        assert_eq!(l.rules, [("foo&barbaz", 3, "does foo (your rule)", "")]);
        assert_eq!(l.folders, ["c:\\tools\\"], "a whole drive can't be allowed");
        assert!(l.allows(Path::new("C:\\TOOLS\\a.exe")));
        assert!(!l.allows(Path::new("C:\\Toolshed\\a.exe")));
    }
}
