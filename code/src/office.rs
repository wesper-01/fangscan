//! Looks into Office documents without Office: macros, files hidden in them, and links that fetch code. Locked ones are
//! opened with a password. Nothing in a document is ever run.

use crate::archive::{Fault, Source, entries, piece, read as unzip};
use crate::decrypt::{self, Hash};
use crate::program::Reason;
use std::collections::HashSet;

/// What was found in a document.
#[derive(Default)]
pub struct Seen {
    pub reasons: Vec<Reason>,
    pub evidence: Vec<String>,
    /// The macros, to be read like any other script.
    pub macros: String,
    /// Addresses it fetches things from.
    pub links: Vec<String>,
    /// Files in it: (name, contents).
    pub files: Vec<(String, Vec<u8>)>,
}

impl Seen {
    fn add(&mut self, weight: u32, why: &str, technique: &'static str, shown: &str) {
        if !self.reasons.iter().any(|r| r.1 == why) {
            self.reasons.push((weight, why.into(), technique));
        }
        let shown: String = shown.chars().filter(|c| !c.is_control()).take(160).collect();
        if !shown.is_empty() && self.evidence.len() < 8 && !self.evidence.contains(&shown) {
            self.evidence.push(shown);
        }
    }
}

const MAX_PART: usize = 32 << 20;
const MAX_FILES: usize = 100;

fn le(d: &[u8], at: usize, size: usize) -> Option<usize> {
    Some(d.get(at..at + size)?.iter().rev().fold(0, |n, &b| n << 8 | usize::from(b)))
}

fn utf16(raw: &[u8]) -> String {
    String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

// ---------- the container of older documents ----------

pub const OLE: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

/// A file system in a file: .doc, .xls, .ppt, macros, and the wrapping of locked documents.
pub struct Ole<'a> {
    data: &'a [u8],
    sector: usize,
    table: Vec<u32>,
    /// Small streams share a stream of their own, in pieces of 64 bytes.
    small: Vec<u8>,
    small_table: Vec<u32>,
    limit: usize,
    /// How much may still be read, as many streams can share the same data.
    left: std::cell::Cell<usize>,
    /// (path, first piece, size)
    pub streams: Vec<(String, u32, usize)>,
}

impl<'a> Ole<'a> {
    pub fn new(data: &'a [u8]) -> Option<Ole<'a>> {
        if !data.starts_with(OLE) {
            return None;
        }
        let sector = 1usize << le(data, 30, 2).filter(|s| (9..=12).contains(s))?;
        let mut ole = Ole {
            data,
            sector,
            table: Vec::new(),
            small: Vec::new(),
            small_table: Vec::new(),
            limit: le(data, 56, 4)?.min(1 << 16),
            left: (data.len() * 4 + (1 << 20)).into(),
            streams: Vec::new(),
        };
        // Where the table is: the first 109 places are in the header, the others in a chain.
        let numbers = |d: &[u8]| d.chunks_exact(4).map(|n| u32::from_le_bytes(n.try_into().unwrap())).collect::<Vec<_>>();
        let mut places = numbers(data.get(76..512)?);
        let (mut next, mut steps) = (le(data, 68, 4)? as u32, 0);
        while let Some(more) = ole.piece(next).filter(|_| steps <= data.len() / sector / 64) {
            let mut more = numbers(more);
            next = more.pop()?;
            places.extend(more);
            steps += 1;
        }
        // A table longer than the file needs is a trap: places can repeat.
        let most = data.len() / sector + sector;
        for place in places {
            if ole.table.len() >= most {
                break;
            }
            if let Some(part) = ole.piece(place) {
                ole.table.extend(numbers(part));
            }
        }
        let list = ole.chain(le(data, 48, 4)? as u32, MAX_PART);
        ole.small_table = numbers(&ole.chain(le(data, 60, 4)? as u32, MAX_PART));
        ole.small = ole.chain(le(&list, 116, 4)? as u32, le(&list, 120, 4)?);
        // The folders are trees: each entry knows two neighbours and, for a folder, its first child.
        let (mut waiting, mut seen) = (vec![(le(&list, 76, 4)?, String::new())], HashSet::new());
        while let Some((number, folder)) = waiting.pop() {
            let Some(e) = number.checked_mul(128).and_then(|at| list.get(at..at + 128)).filter(|_| seen.insert(number)) else { continue };
            let name = format!("{folder}{}", utf16(&e[..le(e, 64, 2)?.saturating_sub(2).min(62)]));
            waiting.push((le(e, 68, 4)?, folder.clone()));
            waiting.push((le(e, 72, 4)?, folder));
            match e[66] {
                1 => waiting.push((le(e, 76, 4)?, format!("{name}/"))),
                2 => ole.streams.push((name, le(e, 116, 4)? as u32, le(e, 120, 4)?)),
                _ => {}
            }
        }
        Some(ole)
    }

    fn piece(&self, number: u32) -> Option<&'a [u8]> {
        let at = (number as usize).checked_add(1)?.checked_mul(self.sector)?;
        // The last one can be cut short.
        self.data.get(at..(at + self.sector).min(self.data.len())).filter(|p| !p.is_empty())
    }

    fn chain(&self, mut at: u32, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let size = size.min(self.left.get());
        while let Some(part) = self.piece(at).filter(|_| out.len() < size.min(self.data.len())) {
            out.extend(part);
            at = self.table.get(at as usize).copied().unwrap_or(u32::MAX);
        }
        out.truncate(size);
        self.left.set(self.left.get() - out.len());
        out
    }

    pub fn read(&self, stream: &(String, u32, usize)) -> Vec<u8> {
        let &(_, mut at, size) = stream;
        if size >= self.limit {
            return self.chain(at, size);
        }
        let mut out = Vec::new();
        while let Some(part) = self.small.get(at as usize * 64..).filter(|p| !p.is_empty() && out.len() < size) {
            out.extend(&part[..part.len().min(64)]);
            at = self.small_table.get(at as usize).copied().unwrap_or(u32::MAX);
        }
        out.truncate(size);
        out
    }

    fn named(&self, name: &str) -> Option<Vec<u8>> {
        self.streams.iter().find(|s| s.0.eq_ignore_ascii_case(name)).map(|s| self.read(s))
    }

    /// Whether this is only the lock around a newer document.
    pub fn is_lock(&self) -> bool {
        self.streams.iter().any(|s| s.0 == "EncryptedPackage")
    }
}

// ---------- macros ----------

/// Unpacks the source of a macro: pieces of 4096 letters, with copies of what came before in the same piece.
fn unpack_macro(data: &[u8]) -> Option<Vec<u8>> {
    let (&1, mut rest) = data.split_first()? else { return None };
    let mut out = Vec::new();
    while let Some(head) = le(rest, 0, 2) {
        let size = ((head & 0xfff) + 3).min(rest.len());
        let (mut part, start) = (&rest[2..size.max(2)], out.len());
        rest = &rest[size.max(2)..];
        if head & 0x8000 == 0 {
            out.extend(part);
            continue;
        }
        while let Some((&flags, more)) = part.split_first() {
            part = more;
            for bit in 0..8 {
                if part.is_empty() {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(part[0]);
                    part = &part[1..];
                    continue;
                }
                let token = le(part, 0, 2)?;
                part = &part[2..];
                // The further into the piece, the more bits tell how far back, and the fewer how long.
                let bits = (out.len() - start).max(1).next_power_of_two().trailing_zeros().max(4);
                let from = out.len().checked_sub((token >> (16 - bits)) + 1).filter(|&f| f >= start)?;
                for i in from..from + (token & (0xffff >> bits)) + 3 {
                    out.push(out[i]);
                }
            }
            if out.len() > MAX_PART {
                return None;
            }
        }
    }
    Some(out)
}

/// What makes a macro start without being asked.
const STARTS: &[&str] = &[
    "autoopen",
    "auto_open",
    "autoexec",
    "autonew",
    "autoclose",
    "auto_close",
    "document_open",
    "document_new",
    "document_close",
    "workbook_open",
    "workbook_activate",
    "workbook_beforeclose",
    "presentation_open",
    "slideshowbegin",
    "_layout(",
    "_painted(",
];

/// The macros in a container, wherever in it they are.
fn macros(ole: &Ole, seen: &mut Seen) {
    for stream in &ole.streams {
        let path = stream.0.to_ascii_uppercase();
        if !path.contains("VBA/") || path.ends_with("/DIR") {
            continue;
        }
        let data = ole.read(stream);
        // Every macro starts with the line "Attribute VB_Name", in packed form.
        let start = data.windows(9).position(|w| w == b"\0Attribut").and_then(|p| p.checked_sub(3));
        if let Some(text) = start.and_then(|s| unpack_macro(&data[s..])) {
            let text = String::from_utf8_lossy(&text);
            // Without the lines that only describe it.
            let code: Vec<&str> = text.lines().filter(|l| !l.starts_with("Attribute ")).collect();
            if code.iter().any(|l| !l.trim().is_empty() && !l.trim().eq_ignore_ascii_case("option explicit")) {
                seen.macros += &code.join("\n");
                seen.macros.push('\n');
            }
        } else if data.len() > 2000 && !path.ends_with("_VBA_PROJECT") && !path.contains("__SRP_") {
            seen.add(3, "has a macro whose text was taken out to hide it", "T1027", &format!("macro without text: {}", stream.0));
        }
    }
}

/// Judges the macros themselves. What they do in detail, the rules for scripts find out.
fn judge_macros(seen: &mut Seen) {
    if seen.macros.is_empty() {
        return;
    }
    let low = seen.macros.to_ascii_lowercase();
    seen.add(0, "contains macros", "", "");
    let line = |at: usize| seen.macros[seen.macros[..at].rfind('\n').map_or(0, |n| n + 1)..].lines().next().unwrap_or("").trim().to_string();
    // "Shell" on its own, as in x = Shell("...") or Shell "...", and not part of another word.
    let shell = low.match_indices("shell").map(|m| m.0).find(|&at| {
        let before = low[..at].chars().next_back().unwrap_or(' ');
        let after = low[at + 5..].trim_start().chars().next().unwrap_or(' ');
        let code = !line(at).starts_with('\'') && !low[low[..at].rfind('\n').map_or(0, |n| n + 1)..at].contains('"');
        !before.is_alphanumeric() && !"._".contains(before) && (after == '(' || after == '"' || low[at + 5..].starts_with(' ') && after.is_alphabetic()) && code
    });
    let shell = shell.map(line);
    let starts = STARTS.iter().find_map(|s| low.find(s)).map(line);
    if let Some(shown) = shell {
        seen.add(2, "macro starts programs", "T1059.005", &format!("macro: {shown}"));
    }
    if let Some(shown) = starts {
        seen.add(0, RUNS_ITSELF, "", &format!("macro: {shown}"));
    }
}

/// Only counts if the macros also do something: many honest ones start by themselves too.
pub const RUNS_ITSELF: &str = "macro runs as soon as the file is opened";

// ---------- documents ----------

/// Looks into a document. `name` tells what it claims to be.
pub fn look(source: &mut Source, name: &str) -> Seen {
    let mut seen = Seen::default();
    let Some(start) = piece(source, 0, 8) else { return seen };
    if start == OLE {
        let data = piece(source, 0, source.length().min(64 << 20)).unwrap_or_default();
        if let Some(ole) = Ole::new(&data) {
            old(&ole, &mut seen);
        }
    } else {
        new(source, name, &mut seen);
    }
    judge_macros(&mut seen);
    seen.files.truncate(MAX_FILES);
    seen
}

/// A .doc, .xls or .ppt.
fn old(ole: &Ole, seen: &mut Seen) {
    macros(ole, seen);
    for stream in &ole.streams {
        if stream.0.ends_with("\u{1}Ole10Native") {
            seen.files.extend(packaged(&ole.read(stream)));
        }
    }
    if let Some(book) = ole.named("Workbook").or_else(|| ole.named("Book")) {
        sheets(&book, seen);
    }
    if let Some(show) = ole.named("PowerPoint Document") {
        // Macros and other files are packed containers in here: a record of kind 0x1011, its size, and the size unpacked.
        let mut at = 0;
        while let Some(next) = show.get(at..).and_then(|d| d.windows(4).position(|w| w == [0x10, 0, 0x11, 0x10])).map(|p| p + at) {
            at = next + 4;
            let Some(packed) = le(&show, at, 4).and_then(|size| show.get(at + 10..(at + 4).checked_add(size)?)) else { continue };
            let data = crate::unhide::inflate(packed, MAX_PART).unwrap_or_default();
            if let Some(inner) = Ole::new(&data) {
                macros(&inner, seen);
                inner.streams.iter().filter(|s| s.0.ends_with("\u{1}Ole10Native")).for_each(|s| seen.files.extend(packaged(&inner.read(s))));
            }
        }
    }
}

/// The macros of Excel from before 1993, which still work: a sheet of their own kind, full of commands.
fn sheets(book: &[u8], seen: &mut Seen) {
    let (mut at, mut sheet, mut starts) = (0, None, false);
    while let (Some(kind), Some(size)) = (le(book, at, 2), le(book, at + 2, 2)) {
        let Some(body) = book.get(at + 4..at + 4 + size) else { break };
        match kind {
            0x85 if body.get(5) == Some(&1) => sheet = Some(String::from_utf8_lossy(body.get(8..).unwrap_or_default()).into_owned()),
            // A name that Excel itself knows, number 1: run this on opening.
            0x18 if body.first().is_some_and(|f| f & 0x20 != 0) && body.get(3) == Some(&1) && (body.get(14) == Some(&1) || body.get(15) == Some(&1)) => {
                starts = true
            }
            _ => {}
        }
        at += 4 + size;
    }
    if let Some(name) = sheet {
        seen.add(2, "has macros of a kind that Excel replaced in 1993", "T1059.005", &format!("macro sheet: {name}"));
        if starts {
            seen.add(3, RUNS_ITSELF, "", "");
        }
    }
}

/// A file that was dragged into a document: its name, where it came from, and its contents.
fn packaged(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut rest = data.get(6..)?; // the size, and a mark
    let mut text = || {
        let end = rest.iter().position(|&b| b == 0)?;
        let text = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 1..];
        Some(text)
    };
    let (label, path) = (text()?, text()?);
    rest = rest.get(4..)?;
    let size = le(rest, 0, 4)?;
    rest = rest.get(4 + size..)?; // the path again, for temporary copies
    let size = le(rest, 0, 4)?;
    let data = rest.get(4..)?;
    // What opens on a double-click goes by the ending of the path, whatever the label says.
    let last = |s: &str| s.rsplit(['\\', '/']).next().unwrap_or("").to_string();
    let name = if last(&path).contains('.') { last(&path) } else { last(&label) };
    Some((name, data[..size.min(data.len())].to_vec()))
}

/// A .docx, .xlsx, .pptx and their relatives: a ZIP with a fixed layout.
fn new(source: &mut Source, name: &str, seen: &mut Seen) {
    let list = entries(source).unwrap_or_default();
    for entry in &list {
        let path = entry.name.to_ascii_lowercase();
        let (links, bin) = (path.ends_with(".rels"), path.ends_with(".bin"));
        let body =
            matches!(path.as_str(), "word\\document.xml" | "word\\footnotes.xml") || path.starts_with("word\\header") || path.starts_with("word\\footer");
        if path.starts_with("xl\\macrosheets\\") && path.ends_with(".xml") {
            seen.add(2, "has macros of a kind that Excel replaced in 1993", "T1059.005", &format!("macro sheet: {}", entry.name));
        }
        let wrapped = path.contains("\\embeddings\\");
        if !(links || bin || body || wrapped) || entry.size > MAX_PART as u64 {
            continue;
        }
        let Some(data) = unzip(source, entry, MAX_PART) else { continue };
        if links {
            relations(&String::from_utf8_lossy(&data), seen);
        } else if body {
            fields(&String::from_utf8_lossy(&data), seen);
        } else if let Some(ole) = Ole::new(&data) {
            let before = seen.macros.len();
            macros(&ole, seen);
            let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if seen.macros.len() > before && matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "dotx" | "xltx" | "potx" | "ppsx") {
                seen.add(3, "hides macros in a kind of file that has none", "T1036.008", &entry.name);
            }
            for stream in &ole.streams {
                if stream.0.ends_with("\u{1}Ole10Native") {
                    seen.files.extend(packaged(&ole.read(stream)));
                }
            }
            if wrapped && ole.streams.iter().any(|s| matches!(s.0.as_str(), "WordDocument" | "Workbook" | "PowerPoint Document")) {
                old(&ole, seen);
            }
        } else if wrapped && !bin {
            seen.files.push((entry.name.rsplit('\\').next().unwrap_or("").to_string(), data));
        }
    }
}

/// Connections to things outside the document. Links people click are fine; templates and objects are fetched on opening.
fn relations(text: &str, seen: &mut Seen) {
    for tag in text.split('<').filter(|t| t.starts_with("Relationship ")) {
        let value = |name: &str| tag.split_once(&format!("{name}=\"")).and_then(|t| t.1.split_once('"')).map_or(String::new(), |v| plain(v.0));
        let (kind, target) = (value("Type"), value("Target"));
        if !value("TargetMode").eq_ignore_ascii_case("External") {
            continue;
        }
        let low = target.to_ascii_lowercase();
        let remote = ["http:", "https:", "ftp:", "\\\\", "file://", "mhtml:", "ms-", "javascript:", "script:"].iter().any(|p| low.starts_with(p));
        let kind = kind.rsplit('/').next().unwrap_or("");
        if kind == "hyperlink" || !remote {
            // The programs behind some addresses can be told to run commands.
            if low.starts_with("ms-msdt:") || low.starts_with("search-ms:") || low.starts_with("javascript:") {
                seen.add(4, "has a link that runs commands", "T1221", &format!("link: {target}"));
            }
            continue;
        }
        match kind {
            "attachedTemplate" | "oleObject" | "frame" | "subDocument" | "externalLinkPath"
                if low.starts_with("mhtml:") || low.contains("!x-usc:") || low.ends_with('!') =>
            {
                seen.add(5, "fetches code from the internet when opened", "T1221", &format!("fetches: {target}"));
            }
            "attachedTemplate" | "oleObject" | "frame" | "subDocument" if !low.starts_with("file://") || low.starts_with("file://\\\\") => {
                // Companies keep their templates on their own servers.
                let weight = if low.starts_with("http") || low.starts_with("ftp") { 3 } else { 1 };
                seen.add(weight, "fetches a part from elsewhere when opened", "T1221", &format!("fetches: {target}"));
            }
            _ => continue,
        }
        seen.links.push(target);
    }
}

/// Fields that start a program when the document is opened: {DDEAUTO c:\...\cmd.exe "/k ..."}.
fn fields(text: &str, seen: &mut Seen) {
    if !text.contains("instrText") && !text.contains("fldSimple") {
        return;
    }
    // The command is often cut into many small pieces.
    let mut all = String::new();
    for part in text.split('<') {
        if let Some((tag, body)) = part.split_once('>') {
            if tag.starts_with("w:instrText") {
                all += &plain(body);
            } else if let Some((_, value)) = tag.split_once("w:instr=\"") {
                all += &plain(value.split('"').next().unwrap_or(""));
            }
            if tag.starts_with("w:fldChar") {
                all.push('\n');
            }
        }
    }
    if let Some(line) = all.lines().find(|l| matches!(l.split_whitespace().next().map(str::to_ascii_uppercase).as_deref(), Some("DDEAUTO" | "DDE"))) {
        let program = [".exe", "cmd", "powershell", "mshta"].iter().any(|p| line.to_ascii_lowercase().contains(p));
        seen.add(if program { 5 } else { 2 }, "starts a program through a hidden field", "T1559.002", &format!("field: {line}"));
    }
}

/// Text without the ways XML writes special letters.
fn plain(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

// ---------- locks ----------

/// Excel opens files with this password without asking, so a lock with it only keeps scanners out.
pub const BUILT_IN: &str = "VelvetSweatshop";

/// The document inside a locked one. `Fault::Locked` if the password is wrong, `Fault::Broken` if it isn't a locked one.
pub fn unlock(data: &[u8], password: &str) -> Result<Vec<u8>, Fault> {
    let ole = Ole::new(data).ok_or(Fault::Broken)?;
    let about = ole.named("EncryptionInfo").ok_or(Fault::Broken)?;
    let package = ole.named("EncryptedPackage").ok_or(Fault::Broken)?;
    let size = le(&package, 0, 8).ok_or(Fault::Broken)?;
    let body = &package[8..];
    let mut out = match (le(&about, 0, 2), le(&about, 2, 2)) {
        (Some(4), Some(4)) => newer_lock(&String::from_utf8_lossy(&about[8..]), body, password),
        (Some(2..=4), Some(2)) => older_lock(&about, body, password),
        _ => None,
    }
    .ok_or(Fault::Locked)?;
    out.truncate(size);
    Ok(out)
}

fn base64(text: &str) -> Option<Vec<u8>> {
    crate::unhide::from_base64(text)
}

/// Since Office 2010. The settings are XML, first for the document and then for the password.
fn newer_lock(about: &str, body: &[u8], password: &str) -> Option<Vec<u8>> {
    let tag =
        |name: &str| about.split('<').find(|t| t.split(|c: char| c.is_whitespace() || c == '/').next().is_some_and(|n| n.rsplit(':').next() == Some(name)));
    let value = |tag: &str, name: &str| Some(tag.split_once(&format!(" {name}=\""))?.1.split_once('"')?.0.to_string());
    let (document, lock) = (tag("keyData")?, tag("encryptedKey")?);
    let hash = |tag: &str| match value(tag, "hashAlgorithm")?.as_str() {
        "SHA1" | "SHA-1" => Some(Hash::Sha1),
        "SHA256" => Some(Hash::Sha256),
        "SHA384" => Some(Hash::Sha384),
        "SHA512" => Some(Hash::Sha512),
        _ => None,
    };
    let (alg, salt) = (hash(lock)?, base64(&value(lock, "saltValue")?)?);
    let size = value(lock, "keyBits")?.parse::<usize>().ok()?.checked_div(8).filter(|s| [16, 24, 32].contains(s))?;
    let rounds = value(lock, "spinCount")?.parse::<u32>().ok().filter(|&r| r <= 10_000_000)?;
    let secret = spin(alg, &salt, password, rounds)?;
    let start = fitted(salt.clone(), 16);
    let open = |name: &str, purpose: [u8; 8]| {
        let key = fitted(decrypt::hash(alg, &[secret.as_slice(), &purpose].concat())?, size);
        decrypt::aes_blocks(&key, &start, &base64(&value(lock, name)?)?)
    };
    let check = open("encryptedVerifierHashInput", [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79])?;
    let expected = open("encryptedVerifierHashValue", [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e])?;
    let right = decrypt::hash(alg, check.get(..salt.len())?)?;
    if expected.get(..right.len())? != right {
        return None;
    }
    let key = open("encryptedKeyValue", [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6])?;
    let (alg, salt) = (hash(document)?, base64(&value(document, "saltValue")?)?);
    let mut out = Vec::with_capacity(body.len());
    for (i, part) in body.chunks(4096).enumerate() {
        let start = fitted(decrypt::hash(alg, &[salt.as_slice(), &(i as u32).to_le_bytes()].concat())?, 16);
        out.extend(decrypt::aes_blocks(key.get(..size)?, &start, &part[..part.len() / 16 * 16])?);
    }
    Some(out)
}

/// Turning a password into a key is slow on purpose.
fn spin(alg: Hash, salt: &[u8], password: &str, rounds: u32) -> Option<Vec<u8>> {
    let mut first = salt.to_vec();
    first.extend(password.encode_utf16().flat_map(u16::to_le_bytes));
    let mut hash = decrypt::hash(alg, &first)?;
    let mut round = vec![0; 4 + hash.len()];
    for i in 0..rounds {
        round[..4].copy_from_slice(&i.to_le_bytes());
        round[4..].copy_from_slice(&hash);
        hash = decrypt::hash(alg, &round)?;
    }
    Some(hash)
}

fn fitted(mut data: Vec<u8>, size: usize) -> Vec<u8> {
    data.resize(size, 0x36);
    data
}

/// Office 2007: AES with 128 bits, and SHA-1.
fn older_lock(about: &[u8], body: &[u8], password: &str) -> Option<Vec<u8>> {
    let head = le(about, 8, 4)?;
    let size = le(about, 12 + 16, 4)? / 8;
    let check = about.get(12 + head..)?;
    let salt = check.get(4..4 + le(check, 0, 4)?.min(16))?;
    if ![16, 24, 32].contains(&size) {
        return None;
    }
    let secret = spin(Hash::Sha1, salt, password, 50_000)?;
    let last = decrypt::hash(Hash::Sha1, &[secret.as_slice(), &[0; 4]].concat())?;
    let mixed = |with: u8| {
        let mut pad = vec![with; 64];
        pad.iter_mut().zip(&last).for_each(|(p, l)| *p ^= l);
        decrypt::hash(Hash::Sha1, &pad)
    };
    let mut key = mixed(0x36)?;
    key.extend(mixed(0x5c)?);
    key.truncate(size);
    let input = decrypt::aes_plain(&key, check.get(20..36)?)?;
    let expected = decrypt::aes_plain(&key, check.get(40..72)?)?;
    let right = decrypt::hash(Hash::Sha1, &input)?;
    if expected[..20] != right {
        return None;
    }
    decrypt::aes_plain(&key, &body[..body.len() / 16 * 16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_macros() {
        // The example from Microsoft's description of the format.
        let packed = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66, 0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A, 0x01, 0x38, 0x08,
            0x61, 0x6B, 0x6C, 0x00, 0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74, 0x75, 0x76, 0x10, 0x77, 0x78, 0x79,
            0x7A, 0x00, 0x3C,
        ];
        assert_eq!(unpack_macro(&packed).unwrap(), b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa");
        for cut in 0..packed.len() {
            unpack_macro(&packed[..cut]);
        }
    }

    #[test]
    fn finds_fields_that_start_programs() {
        let judge = |text: &str| {
            let mut seen = Seen::default();
            fields(text, &mut seen);
            seen.reasons.iter().map(|r| r.0).sum::<u32>()
        };
        let field = |kind: &str, what: &str| {
            format!("<w:fldChar/><w:instrText>{}</w:instrText><w:instrText>{} {what}</w:instrText><w:fldChar/>", &kind[..2], &kind[2..])
        };
        assert_eq!(judge(&field("DDE", "notes.exe board")), 5, "cut into pieces");
        assert_eq!(judge(&field("DDE", "Excel Sheet1")), 2);
        assert_eq!(judge(&field("PAGE", "dde.exe")), 0);
    }

    #[test]
    fn judges_macros() {
        let judge = |code: &str| {
            let mut seen = Seen { macros: code.into(), ..Seen::default() };
            judge_macros(&mut seen);
            seen.reasons.iter().map(|r| r.0).sum::<u32>()
        };
        assert_eq!(judge("Sub Tidy()\n  Cells(1, 1) = \"Shell (oil)\" ' shell game\nEnd Sub"), 0);
        assert_eq!(judge("Sub Go()\n  x = Shell(\"calc\", 1)\nEnd Sub"), 2);
        assert_eq!(judge("Sub Go()\n  Shell cmd, 0\nEnd Sub"), 2);
    }
}
