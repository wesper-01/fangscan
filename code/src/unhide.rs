//! Undoes the tricks PowerShell, VBScript and batch malware use to hide its words: joined strings, character codes,
//! reversed or replaced text, variables, base64, gzip and simple keys. It only ever works out constants, the script
//! is never run, so a loop or a trap in it has no effect here.

use std::collections::{HashMap, HashSet};

/// A Windows (PE) or Linux (ELF) program, by its header. "MZ" alone also starts plenty of ordinary text,
/// so a PE file must also have "PE\0\0" where its header says.
pub fn is_program(buf: &[u8]) -> bool {
    let pe_at = buf.get(0x3c..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    buf.starts_with(b"\x7fELF") || buf.starts_with(b"MZ") && pe_at.and_then(|at| buf.get(at..at + 4)) == Some(b"PE\0\0".as_slice())
}

#[derive(Clone, Copy, PartialEq)]
pub enum Lang {
    PowerShell,
    VbScript,
}

#[derive(Default)]
pub struct Unhidden {
    /// The script's text with its hidden words restored, and every script found encoded inside it.
    pub layers: Vec<String>,
    /// Windows and Linux programs that were encoded in the text.
    pub programs: Vec<Vec<u8>>,
}

/// All text this module may create for one file: scripts can ask for strings that double forever.
const BUDGET: usize = 32 << 20;
const MAX_LAYERS: usize = 200;
/// Shorter base64 runs are ordinary words.
const MIN_BASE64: usize = 40;

/// `telling` says whether a text contains something a rule looks for; it decides if a guessed key was right.
pub fn unhide(text: &str, lang: Lang, telling: &dyn Fn(&str) -> bool) -> Unhidden {
    let mut u = Unhider { out: Unhidden::default(), queue: Vec::new(), seen: HashSet::new(), budget: BUDGET, telling };
    u.look_into(text, &[lang]);
    while let Some(layer) = u.queue.pop() {
        // A script hidden in a script can be in either language.
        u.look_into(&layer, &[Lang::PowerShell, Lang::VbScript]);
    }
    u.out
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    /// A string; true if PowerShell fills in $variables in it.
    Str(String, bool),
    Num(i64),
    Word(String),
    Sym(char),
}
use Tok::{Num, Str, Sym, Word};

/// A token, and whether a space came before it.
#[derive(Clone)]
struct T(Tok, bool);

struct Unhider<'a> {
    out: Unhidden,
    queue: Vec<String>,
    seen: HashSet<String>,
    budget: usize,
    telling: &'a dyn Fn(&str) -> bool,
}

impl Unhider<'_> {
    fn spend(&mut self, bytes: usize) -> bool {
        let ok = self.budget >= bytes;
        self.budget = self.budget.saturating_sub(bytes);
        ok
    }

    fn look_into(&mut self, text: &str, langs: &[Lang]) {
        let deflated = contains(text, "deflatestream");
        let aes = contains(text, "aes") || contains(text, "rijndael");
        self.base64_runs(text, deflated);
        for &lang in langs {
            if !self.spend(text.len()) {
                return;
            }
            let tokens = lex(text, lang);
            let keys = keys(&tokens);
            self.number_lists(&tokens, &keys);
            let folded = self.fold(tokens, lang);
            self.number_lists(&folded, &keys);
            for T(tok, _) in &folded {
                if let Str(s, _) = tok {
                    self.string(s, &keys, deflated);
                }
            }
            if aes {
                self.encrypted(&folded, deflated);
            }
            let shown = render(&folded);
            if self.seen.insert(shown.clone()) && self.out.layers.len() < MAX_LAYERS {
                self.out.layers.push(shown);
            }
        }
    }

    /// Queues a hidden script for the same treatment.
    fn layer(&mut self, text: String) {
        if self.seen.len() < MAX_LAYERS && self.spend(text.len()) && self.seen.insert(text.clone()) {
            self.queue.push(text);
        }
    }

    /// Text worth reading as a script, or data in one of the usual wrappings.
    fn string(&mut self, s: &str, keys: &[(char, i64)], deflated: bool) {
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() >= MIN_BASE64 {
            if compact.len() % 2 == 0 && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
                let bytes: Vec<u8> = (0..compact.len() / 2).filter_map(|i| u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16).ok()).collect();
                self.bytes(&bytes, keys, deflated);
            }
            if let Some(bytes) = from_base64(&compact) {
                self.bytes(&bytes, keys, deflated);
            }
        }
        // "73,69,88" or "73!69!88": numbers and at most three kinds of separator.
        let separators: HashSet<char> = s.chars().filter(|c| !c.is_ascii_digit()).collect();
        if !separators.is_empty() && separators.len() <= 3 {
            let numbers: Vec<i64> = s.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).collect();
            self.numbers(&numbers, keys);
        }
        // ROT13 and its relatives move letters round the alphabet; ROT47 does so with every visible character.
        for &(op, key) in keys.iter().filter(|k| s.len() >= 12 && (1..=47).contains(&k.1)) {
            let turn = |c: u8, first: u8, size: i64| (apply(op, i64::from(c - first), key).rem_euclid(size) as u8 + first) as char;
            let turned: String = s
                .bytes()
                .map(|c| match c {
                    b'!'..=b'~' if key == 47 => turn(c, b'!', 94),
                    b'a'..=b'z' if key < 26 => turn(c, b'a', 26),
                    b'A'..=b'Z' if key < 26 => turn(c, b'A', 26),
                    c => c as char,
                })
                .collect();
            if !self.spend(s.len()) {
                return;
            }
            if turned != s && (self.telling)(&turned) && !(self.telling)(s) {
                self.layer(turned);
            }
        }
        if s.len() >= 12 && s.contains(|c: char| c.is_whitespace() || "(&+`^".contains(c)) {
            self.layer(s.to_string());
        }
    }

    /// AES, when the script carries its own key, as it must to run: every short secret is tried on every long one.
    fn encrypted(&mut self, tokens: &[T], deflated: bool) {
        let mut secrets: Vec<Vec<u8>> = Vec::new();
        for T(tok, _) in tokens {
            let Str(s, _) = tok else { continue };
            let raw = matches!(s.len(), 16 | 24 | 32).then(|| s.as_bytes().to_vec());
            secrets.extend(from_base64(s).filter(|b| b.len() >= 16).into_iter().chain(raw));
        }
        secrets.truncate(40);
        let short = |sizes: &[usize]| secrets.iter().filter(|s| sizes.contains(&s.len())).take(6).cloned().collect::<Vec<_>>();
        let (keys, starts) = (short(&[16, 24, 32]), short(&[16]));
        for data in secrets.iter().filter(|s| s.len() >= 32 && s.len() % 16 == 0) {
            for key in keys.iter().filter(|k| *k != data) {
                // The start value is a secret of its own, or stands in front of the data.
                let own = starts.iter().map(|s| (s.as_slice(), data.as_slice()));
                for (start, body) in own.chain([(&data[..16], &data[16..])]) {
                    if !self.spend(body.len()) {
                        return;
                    }
                    if let Some(plain) = crate::decrypt::decrypt_aes(key, start, body) {
                        self.bytes(&plain, &[], deflated);
                    }
                }
            }
        }
    }

    /// Base64 in the open, such as after powershell -enc.
    fn base64_runs(&mut self, text: &str, deflated: bool) {
        let mut before = "";
        for run in text.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=-".contains(c))).filter(|r| !r.is_empty()) {
            // PowerShell accepts any beginning of -EncodedCommand, down to -e, and the short -ec.
            let option = before.to_ascii_lowercase();
            let encoded = option == "-ec" || option.len() >= 2 && "-encodedcommand".starts_with(&option);
            if run.len() >= if encoded { 8 } else { MIN_BASE64 } {
                if let Some(bytes) = from_base64(run) {
                    if self.bytes(&bytes, &[], deflated) && encoded {
                        self.out.layers.push("-encodedcommand ".into());
                    }
                }
            }
            before = run;
        }
    }

    fn number_lists(&mut self, tokens: &[T], keys: &[(char, i64)]) {
        let mut list = Vec::new();
        for (i, T(tok, _)) in tokens.iter().enumerate() {
            match tok {
                Num(n) => list.push(*n),
                Sym(',') | Sym('\n') if !list.is_empty() && i > 0 => {}
                _ => self.numbers(&std::mem::take(&mut list), keys),
            }
        }
        self.numbers(&list, keys);
    }

    fn numbers(&mut self, list: &[i64], keys: &[(char, i64)]) {
        if list.len() < 8 || !self.spend(list.len()) {
            return;
        }
        // Moved numbers can fall outside a byte, so keys are applied before converting.
        let as_bytes = |f: &dyn Fn(i64) -> i64| list.iter().map(|&n| u8::try_from(f(n)).ok()).collect::<Option<Vec<u8>>>();
        // Scrambled numbers can look like text too, so the keys are tried either way.
        if let Some(bytes) = as_bytes(&|n| n) {
            self.bytes(&bytes, &[], false);
        }
        for &(op, key) in keys {
            if let Some(bytes) = as_bytes(&|n| apply(op, n, key)) {
                self.guess(&bytes);
            }
        }
    }

    /// Data that turns out to be text, a program, or either of them compressed. Returns whether it made sense.
    fn bytes(&mut self, bytes: &[u8], keys: &[(char, i64)], deflated: bool) -> bool {
        if !self.spend(bytes.len()) {
            return false;
        }
        if is_program(bytes) {
            self.program(bytes);
            return true;
        }
        if let Some(packed) = gzip_body(bytes).or(deflated.then_some(bytes)) {
            if let Some(plain) = inflate(packed, self.budget.min(16 << 20)).filter(|p| !p.is_empty()) {
                return self.bytes(&plain, &[], false);
            }
        }
        if let Some(text) = as_text(bytes) {
            self.layer(text);
            return true;
        }
        for &(op, key) in keys {
            let changed: Vec<u8> = bytes.iter().map(|&b| apply(op, b.into(), key) as u8).collect();
            if self.guess(&changed) {
                return true;
            }
        }
        false
    }

    fn program(&mut self, bytes: &[u8]) {
        if self.out.programs.len() < 4 && !self.out.programs.iter().any(|p| p == bytes) {
            self.out.programs.push(bytes.to_vec());
        }
    }

    /// The result of a key that may be the wrong one: only believed if it shows something a rule knows.
    fn guess(&mut self, bytes: &[u8]) -> bool {
        if !self.spend(bytes.len()) {
            return false;
        }
        let program = is_program(bytes);
        if program {
            self.program(bytes);
        }
        match as_text(bytes).filter(|t| (self.telling)(t)) {
            Some(text) => {
                self.layer(text);
                true
            }
            None => program,
        }
    }

    /// Replaces everything that can be worked out from constants with its value, reading the script once, in order.
    fn fold(&mut self, tokens: Vec<T>, lang: Lang) -> Vec<T> {
        let ps = lang == Lang::PowerShell;
        // Windows' own variables, which scripts cut letters out of: $env:ComSpec[4,24,25] is "Iex".
        let mut vars: HashMap<String, String> = [
            ("$env:comspec", r"C:\WINDOWS\system32\cmd.exe"),
            ("$pshome", r"C:\Windows\System32\WindowsPowerShell\v1.0"),
            ("$shellid", "Microsoft.PowerShell"),
            ("$verbosepreference", "SilentlyContinue"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into();
        let mut out: Vec<T> = Vec::with_capacity(tokens.len());
        let mut statement = 0; // where the current statement starts in `out`
        for i in 0..tokens.len() {
            let T(mut tok, gap) = tokens[i].clone();
            if tok != Sym(',') {
                format_operator(&mut out, statement);
            }
            if matches!(tok, Sym('\n' | ';' | '{' | '}')) || !ps && tok == Sym(':') {
                assign(&out[statement.min(out.len())..], &mut vars, ps);
                out.push(T(tok, gap));
                statement = out.len();
                continue;
            }
            match &tok {
                Word(w) if w.len() < 200 => {
                    let next = |n: usize| tokens.get(i + n).map(|t| &t.0);
                    let target = next(1) == Some(&Sym('=')) || next(1) == Some(&Sym('+')) && next(2) == Some(&Sym('='));
                    let member = !ps && matches!(out.last(), Some(T(Sym('.'), _)));
                    if let Some(value) = vars.get(&w.to_lowercase()).filter(|_| !target && !member) {
                        if self.spend(value.len()) {
                            tok = Str(value.clone(), false);
                        }
                    }
                }
                Str(s, true) if s.contains('$') => tok = Str(fill_in(s, &vars), false),
                _ => {}
            }
            out.push(T(tok, gap));
            while let Some((drop, tok)) = reduce(&out, statement, ps) {
                if let Str(s, _) = &tok {
                    if !self.spend(s.len()) {
                        return out;
                    }
                }
                let at = out.len() - drop;
                let gap = out[at].1;
                out.truncate(at);
                out.push(T(tok, gap));
            }
        }
        format_operator(&mut out, statement);
        out
    }
}

fn contains(text: &str, lower: &str) -> bool {
    text.as_bytes().windows(lower.len()).any(|w| w.eq_ignore_ascii_case(lower.as_bytes()))
}

fn apply(op: char, n: i64, key: i64) -> i64 {
    match op {
        'x' => n ^ key,
        '+' => n.wrapping_add(key),
        _ => n.wrapping_sub(key),
    }
}

/// Numbers the script computes with, as in `-bxor 53` or `x - 7`: likely keys. At most 16.
fn keys(tokens: &[T]) -> Vec<(char, i64)> {
    let mut keys = Vec::new();
    for pair in tokens.windows(2) {
        let (T(op, _), T(Num(key), _)) = (&pair[0], &pair[1]) else { continue };
        let op = match op {
            Word(w) if w.eq_ignore_ascii_case("-bxor") || w.eq_ignore_ascii_case("xor") => 'x',
            Sym(c @ ('+' | '-')) => *c,
            _ => continue,
        };
        if *key != 0 && keys.len() < 16 && !keys.contains(&(op, *key)) {
            keys.push((op, *key));
        }
    }
    keys
}

// ---------- reading ----------

fn lex(text: &str, lang: Lang) -> Vec<T> {
    let ps = lang == Lang::PowerShell;
    let c: Vec<char> = text.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let single = |ch: char| matches!(ch, '\'' | '\u{2018}'..='\u{201b}'); // PowerShell takes curly quotes too
    let double = |ch: char| ch == '"' || ps && matches!(ch, '\u{201c}'..='\u{201e}');
    let (mut out, mut i, mut gap) = (Vec::new(), 0, false);
    while i < c.len() {
        let ch = c[i];
        let start = i;
        let tok = if ch == '\n' {
            i += 1;
            Sym('\n')
        } else if ch.is_whitespace() {
            i += 1;
            gap = true;
            continue;
        } else if ps && ch == '`' || !ps && ch == '_' && at(i + 1 + usize::from(at(i + 1) == '\r')) == '\n' {
            // A stray backtick means nothing; before a line break it, or VBScript's _, continues the line.
            i += 1;
            i += usize::from(at(i) == '\r');
            i += usize::from(at(i) == '\n');
            continue;
        } else if ps && ch == '<' && at(i + 1) == '#' {
            while i < c.len() && !(c[i] == '#' && at(i + 1) == '>') {
                i += 1;
            }
            i += 2;
            continue;
        } else if ps && ch == '#' || !ps && ch == '\'' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        } else if ps && ch == '@' && (single(at(i + 1)) || double(at(i + 1))) && matches!(at(i + 2), '\r' | '\n') {
            let fills = double(at(i + 1));
            let same = |ch: char| if fills { double(ch) } else { single(ch) };
            i += 3;
            let from = i;
            while i < c.len() && !(c[i] == '\n' && same(at(i + 1)) && at(i + 2) == '@') {
                i += 1;
            }
            let body: String = c[from.min(c.len())..i.min(c.len())].iter().collect();
            i += 3;
            Str(body.trim().to_string(), fills)
        } else if double(ch) || ps && single(ch) {
            let fills = double(ch);
            let same = |ch: char| if fills { double(ch) } else { single(ch) };
            let mut s = String::new();
            i += 1;
            while i < c.len() {
                if same(c[i]) {
                    if !same(at(i + 1)) {
                        break;
                    }
                    i += 1; // a doubled quote stands for one
                } else if !ps && c[i] == '\n' {
                    break; // VBScript strings end with their line
                } else if ps && fills && c[i] == '`' && i + 1 < c.len() {
                    i += 1;
                    if matches!(c[i], 'n' | 'r' | 't' | '0') {
                        s.push(' ');
                        i += 1;
                        continue;
                    }
                }
                s.push(c[i]);
                i += 1;
            }
            i += usize::from(i < c.len() && same(c[i]));
            Str(s, ps && fills)
        } else if !ps && ch == '&' && matches!(at(i + 1), 'h' | 'H') && at(i + 2).is_ascii_hexdigit() {
            let end = (i + 2..).find(|&j| !at(j).is_ascii_hexdigit()).unwrap();
            let value = i64::from_str_radix(&c[i + 2..end].iter().collect::<String>(), 16);
            match value {
                Ok(n) if !word(at(end)) => {
                    i = end + usize::from(at(end) == '&');
                    Num(n)
                }
                _ => {
                    i += 1;
                    Sym('&')
                }
            }
        } else if word(ch) || ps && (ch == '$' && (word(at(i + 1)) || at(i + 1) == '{') || ch == '-' && at(i + 1).is_alphabetic()) {
            i += 1;
            let braces = ch == '$' && at(i) == '{';
            i += usize::from(braces);
            let mut name = String::from(ch);
            while i < c.len() {
                let part = word(c[i])
                    || braces && c[i] != '}'
                    || ps && c[i] == '-' && ch != '$' && ch != '-' && at(i + 1).is_alphabetic()
                    || ps && c[i] == ':' && ch == '$' && word(at(i + 1));
                if part {
                    name.push(c[i]);
                } else if !(ps && c[i] == '`' && word(at(i + 1))) {
                    break;
                }
                i += 1;
            }
            i += usize::from(braces);
            let number = match name.strip_prefix("0x").or(name.strip_prefix("0X")) {
                Some(hex) if ps => i64::from_str_radix(hex, 16).ok(),
                _ if ch.is_ascii_digit() => name.parse().ok(),
                _ => None,
            };
            number.map_or(Word(name), Num)
        } else {
            i += 1;
            Sym(ch)
        };
        debug_assert!(i > start);
        out.push(T(tok, std::mem::take(&mut gap)));
    }
    out
}

fn render(tokens: &[T]) -> String {
    let mut s = String::new();
    for T(tok, gap) in tokens {
        if *gap {
            s.push(' ');
        }
        match tok {
            Str(v, _) => s.extend(["'", v, "'"]),
            Num(n) => s.push_str(&n.to_string()),
            Word(w) if w.eq_ignore_ascii_case("iex") => s.push_str("Invoke-Expression"),
            Word(w) => s.push_str(w),
            Sym(c) => s.push(*c),
        }
    }
    s
}

// ---------- working out constants ----------

/// "$a and ${b}" with the values that are known.
fn fill_in(s: &str, vars: &HashMap<String, String>) -> String {
    let mut out = String::new();
    let mut parts = s.split('$');
    out.push_str(parts.next().unwrap_or(""));
    for part in parts {
        let braces = part.starts_with('{');
        let body = &part[usize::from(braces)..];
        let end = body.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')).unwrap_or(body.len());
        match vars.get(&format!("${}", body[..end].to_lowercase())) {
            Some(value) if out.len() + value.len() < 1 << 20 => {
                out.push_str(value);
                out.push_str(body[end..].strip_prefix('}').filter(|_| braces).unwrap_or(&body[end..]));
            }
            _ => {
                out.push('$');
                out.push_str(part);
            }
        }
    }
    out
}

/// Remembers `name = "constant"` and `name += "constant"`; any other assignment makes the value unknown.
fn assign(statement: &[T], vars: &mut HashMap<String, String>, ps: bool) {
    let statement = match statement {
        [T(Word(w), _), rest @ ..] if !ps && (w.eq_ignore_ascii_case("const") || w.eq_ignore_ascii_case("set")) => rest,
        // A cast, as in [string]$a = "x"
        [T(Sym('['), _), T(Word(_), _), T(Sym(']'), _), rest @ ..] => rest,
        all => all,
    };
    let Some(T(Word(name), _)) = statement.first() else { return };
    if ps && !name.starts_with('$') {
        return;
    }
    let name = name.to_lowercase();
    match &statement[1..] {
        [T(Sym('='), _), T(Str(value, _), _)] => {
            vars.insert(name, value.clone());
        }
        [T(Sym('+'), _), T(Sym('='), _), T(Str(more, _), _)] => {
            if let Some(value) = vars.get_mut(&name).filter(|v| v.len() + more.len() < 4 << 20) {
                value.push_str(more);
            }
        }
        [T(Sym('='), _), ..] | [T(Sym('+'), _), T(Sym('='), _), ..] => {
            vars.remove(&name);
        }
        _ => {}
    }
}

/// `"{1}{0}" -f 'b', 'a'` at the end of `out`, once its last argument is complete.
fn format_operator(out: &mut Vec<T>, statement: usize) {
    let mut args = Vec::new();
    let mut i = out.len();
    loop {
        let Some([before, T(arg, _)]) = i.checked_sub(2).filter(|&at| at >= statement).and_then(|at| out.get(at..i)) else { return };
        args.push(match arg {
            Str(s, _) => s.clone(),
            Num(n) => n.to_string(),
            _ => return,
        });
        i -= 2;
        match &before.0 {
            Sym(',') => {}
            Word(w) if w.eq_ignore_ascii_case("-f") => break,
            _ => return,
        }
    }
    let Some(T(Str(pattern, _), gap)) = i.checked_sub(1).and_then(|at| out.get(at)) else { return };
    args.reverse();
    let mut text = String::new();
    let mut rest = pattern.as_str();
    while let Some(open) = rest.find('{') {
        text.push_str(&rest[..open]);
        rest = &rest[open + 1..];
        let Some(close) = rest.find('}') else { break };
        let number = rest[..close].split([',', ':']).next().unwrap_or("").trim();
        text.push_str(number.parse::<usize>().ok().and_then(|n| args.get(n)).map_or("", |a| a));
        rest = &rest[close + 1..];
        if text.len() > 4 << 20 {
            return;
        }
    }
    text.push_str(rest);
    let gap = *gap;
    out.truncate(i - 1);
    out.push(T(Str(text, false), gap));
}

/// If the last tokens can be worked out: how many to drop, and what to put there instead.
fn reduce(out: &[T], statement: usize, ps: bool) -> Option<(usize, Tok)> {
    let text = |drop: usize, s: String| Some((drop, Str(s, false)));
    let is = |w: &str, names: &[&str]| names.iter().any(|n| w.eq_ignore_ascii_case(n));
    // Whether a token ends a value, so that a "." or "(" after it belongs to that value.
    let value = |t: Option<&T>| matches!(t, Some(T(Str(..) | Num(_) | Word(_) | Sym(')' | ']'), _)));
    let out = &out[statement.min(out.len())..];
    match out {
        [.., T(Str(a, _), _), T(Sym(op), _), T(Str(b, _), _)] if *op == '+' || !ps && *op == '&' => {
            (a.len() + b.len() < 4 << 20).then(|| (3, Str(format!("{a}{b}"), false)))
        }
        // [char]73 and [string]'x'
        [.., T(Sym('['), _), T(Word(w), _), T(Sym(']'), _), T(Num(n), _)] if is(w, &["char"]) => text(4, letter(*n)?),
        [.., T(Sym('['), _), T(Word(w), _), T(Sym(']'), _), T(Str(s, _), _)] if is(w, &["char", "string"]) => text(4, s.clone()),
        // 'a' -replace 'b', 'c'
        [.., T(Str(s, _), _), T(Word(w), _), T(Str(from, _), _), T(Sym(','), _), T(Str(to, _), _)] if is(w, &["-replace", "-creplace", "-ireplace"]) => {
            text(5, replace(s, &from.replace('\\', ""), to)?)
        }
        // 'x','y' -join ''
        [.., T(Sym(')'), _), T(Word(w), _), T(Str(between, _), _)] if is(w, &["-join"]) => {
            let open = opening(&out[..out.len() - 2], '(', ')')?;
            text(out.len() - open, list(&out[open + 1..out.len() - 3])?.join(between))
        }
        [.., T(Str(s, _), _), T(Word(w), _), T(Str(..), _)] if is(w, &["-join"]) => text(3, s.clone()),
        [head @ .., T(Word(w), _), T(Str(s, _), _)] if is(w, &["-join"]) && !value(head.last()) => text(2, s.clone()),
        // &'name' runs that command, and .'name' runs it or picks that member.
        [.., T(Sym('&'), _), T(Str(s, _), _)] if ps && !s.contains(char::is_whitespace) => Some((2, Word(s.clone()))),
        [.., T(Sym('.'), _), T(Str(s, _), _)] if ps && !s.contains(char::is_whitespace) => Some((1, Word(s.clone()))),
        // 'text'[2,0,1] and 'text'[-1..-4]
        [.., T(Sym(']'), _)] => {
            let open = opening(out, '[', ']')?;
            let Some(T(Str(s, _), _)) = open.checked_sub(1).and_then(|at| out.get(at)) else { return None };
            let drop = out.len() - open + 1;
            let inner = &out[open + 1..out.len() - 1];
            if let [T(Sym('-'), _), T(Num(1), _), T(Sym('.'), _), T(Sym('.'), _), ..] = inner {
                return text(drop, s.chars().rev().collect());
            }
            let chars: Vec<char> = s.chars().collect();
            let mut picked = String::new();
            for (i, t) in inner.iter().enumerate() {
                match t {
                    T(Num(n), _) if i % 2 == 0 => picked.push(*chars.get(usize::try_from(*n).ok()?)?),
                    T(Sym(','), _) if i % 2 == 1 => {}
                    _ => return None,
                }
            }
            text(drop, picked)
        }
        [.., T(Sym(')'), _)] => {
            let open = opening(out, '(', ')')?;
            let inner = &out[open + 1..out.len() - 1];
            let head = &out[..open];
            let drop = out.len() - open; // the parentheses and what is in them
            match head {
                [.., T(Str(s, _), _), T(Sym('.'), _), T(Word(w), _)] => match inner {
                    [T(Str(from, _), _), T(Sym(','), _), T(Str(to, _), _)] if is(w, &["replace"]) => {
                        return text(drop + 3, replace(s, from, to)?);
                    }
                    [] if is(w, &["tostring", "trim", "tolower", "toupper"]) => return text(drop + 3, s.clone()),
                    _ => return None,
                },
                [.., T(Sym('['), _), T(Word(w), _), T(Sym(']'), _)] if is(w, &["char"]) => return text(drop + 3, letter(arithmetic(inner)?)?),
                _ => {}
            }
            if let (Some(T(Word(w), _)), false) = (head.last(), ps) {
                match inner {
                    _ if is(w, &["chr", "chrw", "chrb"]) => return text(drop + 1, letter(arithmetic(inner)?)?),
                    [T(Str(s, _), _)] if is(w, &["strreverse"]) => return text(drop + 1, s.chars().rev().collect()),
                    [T(Str(s, _), _)] if is(w, &["lcase", "ucase", "trim", "cstr"]) => return text(drop + 1, s.clone()),
                    [T(Str(s, _), _)] if is(w, &["clng", "cint", "cbyte"]) => {
                        let hex = s.strip_prefix("&H").or(s.strip_prefix("&h"));
                        let n = hex.map_or_else(|| s.trim().parse().ok(), |h| i64::from_str_radix(h.trim_end_matches('&'), 16).ok());
                        return Some((drop + 1, Num(n?)));
                    }
                    _ if is(w, &["clng", "cint", "cbyte"]) => return Some((drop + 1, Num(arithmetic(inner)?))),
                    [T(Str(s, _), _), T(Sym(','), _), T(Str(from, _), _), T(Sym(','), _), T(Str(to, _), _)] if is(w, &["replace"]) => {
                        return text(drop + 1, replace(s, from, to)?);
                    }
                    _ => {}
                }
            }
            // -join ('x','y')
            if let [before @ .., T(Word(w), _)] = head {
                if is(w, &["-join"]) && !value(before.last()) {
                    return text(drop + 1, list(inner)?.concat());
                }
            }
            // Plain parentheses, not a call's: calls have no space before them.
            let operator = matches!(head.last(), Some(T(Word(w), _)) if w.starts_with('-'));
            if value(head.last()) && !out[open].1 && !operator {
                return None;
            }
            match inner {
                [T(Str(s, _), _)] => text(drop, s.clone()),
                _ => Some((drop, Num(arithmetic(inner)?))),
            }
        }
        _ => None,
    }
}

/// Where the bracket closed by the last token was opened. Looks back 4000 tokens at most.
fn opening(out: &[T], open: char, close: char) -> Option<usize> {
    let mut depth = 0;
    for (i, T(tok, _)) in out.iter().enumerate().rev().take(4000) {
        depth += i32::from(*tok == Sym(close)) - i32::from(*tok == Sym(open));
        if depth == 0 {
            return Some(i);
        }
    }
    None
}

/// `'a','b','c'`
fn list(tokens: &[T]) -> Option<Vec<&str>> {
    let mut items = Vec::new();
    for (i, T(tok, _)) in tokens.iter().enumerate() {
        match tok {
            Str(s, _) if i % 2 == 0 => items.push(s.as_str()),
            Sym(',') if i % 2 == 1 => {}
            _ => return None,
        }
    }
    (!items.is_empty()).then_some(items)
}

fn letter(n: i64) -> Option<String> {
    u32::try_from(n).ok().and_then(char::from_u32).map(String::from)
}

fn replace(s: &str, from: &str, to: &str) -> Option<String> {
    let size = s.len() + if from.is_empty() { return None } else { s.matches(from).count() * to.len() };
    (size < 4 << 20).then(|| s.replace(from, to))
}

/// Sums and products of plain numbers; inner parentheses are already worked out.
fn arithmetic(tokens: &[T]) -> Option<i64> {
    let (mut sum, mut product, mut sign, mut op) = (0i64, None::<i64>, 1i64, '*');
    for T(tok, _) in tokens {
        match (tok, product) {
            (Num(n), None) => product = Some(*n),
            (Num(n), Some(p)) if op != ' ' => product = Some(if op == '*' { p.checked_mul(*n)? } else { p.checked_div(*n)? }),
            (Sym('-'), None) => {
                sign = -sign;
                continue;
            }
            (Sym(c @ ('*' | '/')), Some(_)) if op == ' ' => {
                op = *c;
                continue;
            }
            (Sym(c @ ('+' | '-')), Some(p)) if op == ' ' => {
                sum = sum.checked_add(p.checked_mul(sign)?)?;
                (product, sign) = (None, if *c == '+' { 1 } else { -1 });
                continue;
            }
            _ => return None,
        }
        op = ' ';
    }
    sum.checked_add(product.filter(|_| op == ' ')?.checked_mul(sign)?)
}

// ---------- decoding ----------

pub fn from_base64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    if s.len() % 4 == 1 {
        return None;
    }
    let (mut out, mut bits, mut have) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(v);
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    Some(out)
}

/// The bytes as text, if that is what they are: UTF-16, as PowerShell encodes commands, or UTF-8.
fn as_text(bytes: &[u8]) -> Option<String> {
    let wide = bytes.len() >= 6 && bytes.len() % 2 == 0 && bytes.chunks(2).filter(|c| c[1] == 0 && c[0] != 0).count() * 20 >= bytes.len() * 9;
    let text = if wide {
        String::from_utf16_lossy(&bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        std::str::from_utf8(bytes).ok()?.to_string()
    };
    let readable = text.len() >= 3 && !text.chars().any(|c| c.is_control() && !c.is_whitespace());
    readable.then_some(text)
}

/// The compressed part of a gzip file.
fn gzip_body(b: &[u8]) -> Option<&[u8]> {
    if b.len() < 18 || b[..3] != [0x1f, 0x8b, 8] {
        return None;
    }
    let mut at = 10;
    if b[3] & 4 != 0 {
        at += 2 + usize::from(b[10]) + 256 * usize::from(b[11]);
    }
    for flag in [8, 16] {
        if b[3] & flag != 0 {
            at += b.get(at..)?.iter().position(|&c| c == 0)? + 1; // file name, comment
        }
    }
    b.get(at + if b[3] & 2 != 0 { 2 } else { 0 }..)
}

/// Deflate (RFC 1951). Stops at `max` bytes of output, so a zip bomb stays small.
pub fn inflate(data: &[u8], max: usize) -> Option<Vec<u8>> {
    inflate_as(data, max, false)
}

/// `far`: Deflate64, which Windows uses for ZIP files over 2 GB. It knows longer copies, from further back.
pub fn inflate_as(data: &[u8], max: usize, far: bool) -> Option<Vec<u8>> {
    inflate_after(Vec::new(), data, max, far)
}

/// The same, but adds to `out`, which the data can copy from. `max` is for both together.
pub fn inflate_after(mut out: Vec<u8>, data: &[u8], max: usize, far: bool) -> Option<Vec<u8>> {
    struct Bits<'a>(&'a [u8], usize);
    impl Bits<'_> {
        fn take(&mut self, n: usize) -> Option<usize> {
            let mut v = 0;
            for i in 0..n {
                v |= usize::from(self.0.get(self.1 / 8)? >> (self.1 % 8) & 1) << i;
                self.1 += 1;
            }
            Some(v)
        }
        fn symbol(&mut self, (counts, symbols): &([usize; 16], Vec<usize>)) -> Option<usize> {
            let (mut code, mut first, mut index) = (0, 0, 0);
            for &count in &counts[1..] {
                code |= self.take(1)?;
                if code < first + count {
                    return symbols.get(index + code - first).copied();
                }
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
            None
        }
    }
    fn table(lengths: &[usize]) -> ([usize; 16], Vec<usize>) {
        let mut counts = [0; 16];
        lengths.iter().for_each(|&l| counts[l] += 1);
        let mut symbols: Vec<usize> = (0..lengths.len()).filter(|&s| lengths[s] > 0).collect();
        symbols.sort_by_key(|&s| lengths[s]);
        (counts, symbols)
    }
    const LENGTH: [(usize, usize); 29] = [
        (3, 0),
        (4, 0),
        (5, 0),
        (6, 0),
        (7, 0),
        (8, 0),
        (9, 0),
        (10, 0),
        (11, 1),
        (13, 1),
        (15, 1),
        (17, 1),
        (19, 2),
        (23, 2),
        (27, 2),
        (31, 2),
        (35, 3),
        (43, 3),
        (51, 3),
        (59, 3),
        (67, 4),
        (83, 4),
        (99, 4),
        (115, 4),
        (131, 5),
        (163, 5),
        (195, 5),
        (227, 5),
        (258, 0),
    ];
    let mut bits = Bits(data, 0);
    loop {
        let last = bits.take(1)? == 1;
        let (literals, distances) = match bits.take(2)? {
            0 => {
                let at = bits.1.div_ceil(8);
                let size = usize::from(*data.get(at)?) + 256 * usize::from(*data.get(at + 1)?);
                out.extend_from_slice(data.get(at + 4..at + 4 + size)?);
                bits.1 = (at + 4 + size) * 8;
                if out.len() >= max {
                    out.truncate(max);
                    return Some(out);
                }
                if last {
                    return Some(out);
                }
                continue;
            }
            1 => {
                let fixed: Vec<usize> = (0..288)
                    .map(|s| {
                        if s < 144 {
                            8
                        } else if s < 256 {
                            9
                        } else if s < 280 {
                            7
                        } else {
                            8
                        }
                    })
                    .collect();
                (table(&fixed), table(&[5; 32][..if far { 32 } else { 30 }]))
            }
            2 => {
                let (literals, distances, codes) = (bits.take(5)? + 257, bits.take(5)? + 1, bits.take(4)? + 4);
                let mut lengths = [0; 19];
                for at in [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15].into_iter().take(codes) {
                    lengths[at] = bits.take(3)?;
                }
                let codes = table(&lengths);
                let mut lengths: Vec<usize> = Vec::new();
                while lengths.len() < literals + distances {
                    let (value, times) = match bits.symbol(&codes)? {
                        16 => (*lengths.last()?, 3 + bits.take(2)?),
                        17 => (0, 3 + bits.take(3)?),
                        18 => (0, 11 + bits.take(7)?),
                        length => (length, 1),
                    };
                    lengths.extend(std::iter::repeat_n(value, times));
                }
                (table(&lengths[..literals]), table(&lengths[literals..literals + distances]))
            }
            _ => return None,
        };
        loop {
            match bits.symbol(&literals)? {
                256 => break,
                byte @ 0..256 => out.push(byte as u8),
                code => {
                    let &(length, extra) = if far && code == 285 { &(3, 16) } else { LENGTH.get(code - 257)? };
                    let length = length + bits.take(extra)?;
                    let code = bits.symbol(&distances)?;
                    let distance = if code < 4 {
                        code + 1
                    } else if code < 30 || far && code < 32 {
                        let extra = code / 2 - 1;
                        ((2 + code % 2) << extra) + 1 + bits.take(extra)?
                    } else {
                        return None;
                    };
                    let from = out.len().checked_sub(distance)?;
                    for i in 0..length {
                        out.push(out[from + i]);
                    }
                }
            }
            if out.len() >= max {
                out.truncate(max);
                return Some(out);
            }
        }
        if last {
            return Some(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layers(text: &str, lang: Lang) -> String {
        let telling = |t: &str| t.to_lowercase().contains("http");
        unhide(text, lang, &telling).layers.join("\n")
    }

    #[test]
    fn works_out_powershell_constants() {
        for (hidden, plain) in [
            ("'a'+\"b\" + 'c'", "'abc'"),
            ("(\"{1}{0}\" -f 'b','a')", "'ab'"),
            ("[char]73+[char]0x45+[char](80+8)", "'IEX'"),
            ("-join ('a','b')", "'ab'"),
            ("('a','b') -join '-'", "'a-b'"),
            ("'cba'[-1..-3] -join ''", "'abc'"),
            ("'xbx'.Replace('x','a')", "'aba'"),
            ("'a|b' -replace '\\|','c'", "'acb'"),
            ("$a='x'; $a+='y'; w \"<$a>\"", "'<xy>'"),
            ("$a='x'; $a=Get-Thing; w $a", "w $a"),
            ("&('i'+'ex') 5", "Invoke-Expression 5"),
            ("Ne`w-Obj`ect Net.Web`Client", "New-Object Net.WebClient"),
            ("$x.('Down'+'load')()", "$x.Download()"),
            ("f('a')", "f('a')"), // a call keeps its parentheses
        ] {
            let out = layers(hidden, Lang::PowerShell);
            assert!(out.contains(plain), "{hidden} gave {out}");
        }
    }

    #[test]
    fn works_out_vbscript_constants() {
        for (hidden, plain) in [
            ("x = \"a\" & \"b\" & _\r\n \"c\"", "'abc'"),
            ("x = Chr(60+5) & ChrW(&H42) & Chr(CLng(\"&H43\"))", "'ABC'"),
            ("x = StrReverse(\"cba\")", "'abc'"),
            ("x = Replace(\"axc\", \"x\", \"b\")", "'abc'"),
            ("x = \"a\"\nx = x & \"b\": MsgBox x", "MsgBox 'ab'"),
            ("y = \"a\" ' \"comment\"\nz = y", "z = 'a'"),
        ] {
            let out = layers(hidden, Lang::VbScript);
            assert!(out.contains(plain), "{hidden} gave {out}");
        }
    }

    #[test]
    fn arithmetic_follows_the_usual_order() {
        let calc = |s: &str| arithmetic(&lex(s, Lang::VbScript));
        assert_eq!(calc("2+3*4"), Some(14));
        assert_eq!(calc("-2*3+10/5-1"), Some(-5));
        for broken in ["", "2+", "2 3", "*2", "1/0", "9223372036854775807+1"] {
            assert_eq!(calc(broken), None, "{broken}");
        }
    }

    #[test]
    fn hostile_input_ends_quickly() {
        let start = std::time::Instant::now();
        let doubling = format!("$a='{}';{}", "x".repeat(1000), "$a=$a+$a;".repeat(200));
        let nested = format!("{}'a'{}", "(".repeat(20_000), ")".repeat(20_000));
        let unclosed = "(".repeat(5_000) + &"1)(".repeat(20_000);
        for text in [doubling, nested, unclosed, "'a'+".repeat(50_000), "$a='b';".repeat(20_000), "1,".repeat(200_000)] {
            unhide(&text, Lang::PowerShell, &|_| false);
            unhide(&text, Lang::VbScript, &|_| false);
        }
        // Cut-off and scrambled scripts: nothing to find, but nothing may crash either.
        let pieces = [
            "'", "\"", "@'\n", "(", ")", "[", "]", "[char]", "-join", "-f", "{0}", "$a", "=", "+", "&H", "&", "`", "#", "<#", "_", "1", ",", ".", "é", "\r",
            "\n", "Chr(", "${",
        ];
        let mut seed = 7u32;
        for _ in 0..20_000 {
            let text: String = (0..12)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    pieces[(seed >> 16) as usize % pieces.len()]
                })
                .collect();
            unhide(&text, Lang::PowerShell, &|_| false);
            unhide(&text, Lang::VbScript, &|_| false);
            let noise: Vec<u8> = text.bytes().map(|b| b.wrapping_mul(seed as u8 | 1)).collect();
            inflate(&noise, 1 << 16);
        }
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }
}
