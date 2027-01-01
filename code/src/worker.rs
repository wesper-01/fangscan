//! The parser worker: archives and documents, where fangscan's riskiest parsers run (ZIP, 7-Zip, RAR, CAB, disk images,
//! LZMA, PPMd, BZip2, Deflate, PDF, Office), are checked in a process of their own, `fangscan --worker`.
//!
//! main scanner --(one request line)--> worker in a job --(one answer line)--> main scanner
//!
//! The worker runs one file at a time inside a job that caps its memory and CPU time and kills it with fangscan. If it
//! crashes, runs out of memory, takes longer than its time, or answers with anything malformed, it is killed, the file
//! is reported as not fully checked, and the next file gets a new worker. The answer is not trusted: its size, its shape
//! and every value in it are checked, scores are recomputed, and labels must be ones fangscan itself uses.
//!
//! The request and final answer use a decimal request number, a tab and one UTF-8 JSON object (version 1).
//! Between them, helpers.rs handles bounded binary exchanges for JavaScript and RAR4.
//!   request: {"v":1,"path":"...","sandbox":true,"unpack":true,"big":false,"asked":false}
//!   answer:  {"v":1,"bytes":0,"runs":0,"peak":0,"findings":[{"path":"...","inside":"...","reasons":[[3,"why","T1027"]],
//!            "evidence":[],"chain":[["step","line"]],"triggers":[],"indicators":[],"network":[],"touched":[],"unchecked":[]}]}
//!
//! The worker runs with a write-restricted token (contain.rs), checked before it starts: it can read what the user can,
//! as it must read the files being scanned, but write only where the RESTRICTED, logon or Everyone SIDs are allowed,
//! such as its own scratch folder. It is not an AppContainer, and it can still read the user's files, use the network
//! but it cannot start child processes. It contains crashes, hangs, memory exhaustion and most writes; a parser bug exploited to run
//! code still gets that much (docs/THREAT-MODEL.md, "Isolation gaps").

use super::*;
use std::io::{BufRead, BufReader};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};

const VERSION: u64 = 1;
/// The longest request line the worker reads: a path and a few flags.
const MAX_REQUEST: usize = 64 << 10;
/// The longest answer line the scanner reads.
const MAX_ANSWER: usize = 8 << 20;
/// Limits on each string and each list in an answer.
const MAX_TEXT: usize = 16 << 10;
const MAX_ITEMS: usize = 2000;
/// How deep an answer may nest: answer > findings > finding > reasons > reason.
const MAX_DEPTH: usize = 5;
/// The highest weight fangscan gives one reason.
const MAX_WEIGHT: u64 = 20;
/// Added by the parent: a valid worker response cannot prove that worker-side inspection completed.
pub const UNVERIFIED: &str = "partially scanned: parser-worker coverage could not be independently verified";
/// A worker's committed memory: archives are unpacked up to 512 MB in all, 64 MB per file, plus the decompressors' tables.
const MEMORY: usize = 2 << 30;
/// A worker's CPU time per process, and the wall time one file may take.
const CPU: Duration = Duration::from_secs(900);
pub(super) const TIMEOUT: Duration = Duration::from_secs(300);

mod helpers;
pub use helpers::{javascript, tar};
static REQUEST_ID: AtomicU64 = AtomicU64::new(0);

/// Set in a worker process.
pub static IS_WORKER: AtomicBool = AtomicBool::new(false);

/// How many JVMs a scan runs at once: each may use 256 MB, so half as many as there are CPU cores. A worker holds
/// one of these slots while it works, and runs one JVM at a time in it.
pub fn slots() -> usize {
    thread::available_parallelism().map_or(2, |n| (n.get() / 2).max(2))
}

/// The worker's side: answers requests until its input ends.
pub fn serve() {
    IS_WORKER.store(true, Relaxed);
    std::panic::set_hook(Box::new(|info| eprintln!("internal error: {info}")));
    // The write-restricted token can't write to the user's %TEMP%: RAR contents and scratch files go to the folder the
    // scanner made for this worker (see contain::worker_folder), which the scanner removes when the worker ends.
    if let Some(dir) = env::args_os().nth(2).filter(|dir| Path::new(dir).is_dir()) {
        // SAFETY: nothing else runs yet in this process that could read the environment at the same time.
        unsafe {
            env::set_var("TEMP", &dir);
            env::set_var("TMP", &dir);
        }
    }
    let input = std::io::stdin();
    let mut out = std::io::stdout();
    loop {
        let mut line = String::new();
        match input.lock().take(MAX_REQUEST as u64 + 1).read_line(&mut line) {
            Ok(n) if n > 0 && n <= MAX_REQUEST && line.ends_with('\n') => {}
            _ => return, // the scanner closed the pipe, or sent something no scanner sends
        }
        let Some((id, body)) = line.split_once('\t') else { return };
        let Ok(id) = id.parse::<u64>() else { return };
        let Some(request) = Request::read(body) else { return };
        REQUEST_ID.store(id, Relaxed);
        let answer = answer(&request);
        // Simulate an otherwise valid response left over from a previous request.
        #[cfg(debug_assertions)]
        let id = if request.path.file_stem() == Some(OsStr::new("fangscan-worker-stale")) { id.wrapping_sub(1) } else { id };
        if writeln!(out, "{id}\t{answer}").and_then(|_| out.flush()).is_err() {
            return;
        }
    }
}

struct Request {
    path: PathBuf,
    sandbox: bool,
    unpack: bool,
    big: bool,
    asked: bool,
}

impl Request {
    fn line(&self) -> Option<String> {
        // A name that is not valid Unicode can't be written in JSON as it is; the caller reports such a file instead.
        let path = self.path.to_str()?;
        Some(format!(
            r#"{{"v":{VERSION},"path":{},"sandbox":{},"unpack":{},"big":{},"asked":{}}}"#,
            json_str(path),
            self.sandbox,
            self.unpack,
            self.big,
            self.asked
        ))
    }

    fn read(line: &str) -> Option<Request> {
        let json = Json::parse(line.trim_end_matches(['\r', '\n'])).ok()?;
        (json.get("v")?.int()? == VERSION).then_some(())?;
        let flag = |key| json.get(key).and_then(Json::bool);
        Some(Request {
            path: PathBuf::from(json.get("path")?.str()?),
            sandbox: flag("sandbox")?,
            unpack: flag("unpack")?,
            big: flag("big")?,
            asked: flag("asked")?,
        })
    }
}

fn answer(request: &Request) -> String {
    BIG_SCAN.store(request.big, Relaxed);
    ASKED_NOW.store(request.asked, Relaxed);
    let runs = SANDBOX_RUNS.load(Relaxed);
    let bytes = AtomicU64::new(0);
    let findings = super::check(&request.path, request.sandbox, request.unpack, &bytes);
    #[cfg(debug_assertions)]
    if let Some(fault) = fault(&request.path) {
        return fault;
    }
    let findings = fitting(&findings, &request.path);
    format!(
        r#"{{"v":{VERSION},"bytes":{},"runs":{},"peak":{},"findings":[{}]}}"#,
        bytes.load(Relaxed),
        SANDBOX_RUNS.load(Relaxed) - runs,
        SANDBOX_PEAK.load(Relaxed),
        findings.join(",")
    )
}

/// Test builds only: a worker that misbehaves on purpose, for files whose name asks for it, so tests can show the
/// scanner survives it. Release builds have no such switch.
#[cfg(debug_assertions)]
fn fault(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let fault = name.strip_prefix("fangscan-worker-")?.split('.').next()?;
    match fault {
        "child" => {
            // Exercise the actual parser token and job. Only an explicit Windows denial counts.
            let shell = PathBuf::from(env::var_os("SystemRoot")?).join("System32").join("cmd.exe");
            let attempt = std::process::Command::new(shell).args(["/d", "/c", "exit 0"]).status();
            if !matches!(attempt, Err(ref error) if matches!(error.raw_os_error(), Some(5 | 367))) {
                std::process::abort();
            }
            Some(r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[]}"#.into())
        }
        "crash" => std::process::abort(),
        // Takes memory until the job refuses it: Rust then aborts the process.
        "hog" => {
            let mut held = Vec::new();
            loop {
                held.push(vec![1u8; 64 << 20]);
            }
        }
        // Does what a worker taken over by a crafted file would: tries to plant a file in the user's home, then
        // answers that all is well. The test checks that the file is not there.
        "escape" => {
            if let Some(home) = env::var_os("USERPROFILE") {
                let _ = fs::write(PathBuf::from(home).join("fangscan-worker-escaped.txt"), "planted by a test");
            }
            Some(r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[]}"#.into())
        }
        "hang" => loop {
            thread::sleep(Duration::from_secs(60));
        },
        "garbage" => Some("{\"v\":1,\"findings\":[{\"path\":".into()),
        "huge" => Some("x".repeat(MAX_ANSWER + 10)),
        "deep" => Some(format!("{}1{}", "[".repeat(1000), "]".repeat(1000))),
        "elsewhere" => Some(format!(r#"{{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[{{"path":{},"reasons":[]}}]}}"#, json_str("C:\\Windows\\notepad.exe"))),
        "label" => {
            Some(format!(r#"{{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[{{"path":{},"touched":["made up"]}}]}}"#, json_str(&path.display().to_string())))
        }
        "clean" | "stale" => Some(r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[]}"#.into()),
        "complete" => {
            Some(r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[],"complete":true,"stages":{"archive":true,"documents":true,"members":true}}"#.into())
        }
        _ => None,
    }
}

/// The findings as JSON, worst first, as many as the scanner accepts: it refuses an answer over its limits whole, so a
/// file that could make one too long would take the findings about it along. What does not fit is said.
fn fitting(findings: &[Finding], path: &Path) -> Vec<String> {
    let mut room = MAX_ANSWER - (64 << 10); // the rest of the line, and the note below
    let mut out = Vec::new();
    for line in findings.iter().map(finding) {
        if out.len() + 1 >= MAX_ITEMS || line.len() >= room {
            break;
        }
        room -= line.len() + 1;
        out.push(line);
    }
    if out.len() < findings.len() {
        let mut f = Finding { path: path.to_path_buf(), ..Finding::default() };
        f.unchecked.push(format!("only partly checked: {} more findings in it did not fit in the report", findings.len() - out.len()));
        out.push(finding(&f));
    }
    out
}

fn finding(f: &Finding) -> String {
    // Names and texts come from the file; far below what the scanner accepts, so one finding always fits.
    const TEXT: usize = 2 << 10;
    const ITEMS: usize = 100;
    let json_str = |s: &str| super::json_str(&s[..s.floor_char_boundary(TEXT)]);
    let list = |items: Vec<String>| format!("[{}]", items.into_iter().take(ITEMS).collect::<Vec<_>>().join(","));
    let texts = |items: &[String]| list(items.iter().map(|s| json_str(s)).collect());
    let labels = |items: &[&str]| list(items.iter().map(|s| json_str(s)).collect());
    format!(
        r#"{{"path":{},"inside":{},"reasons":{},"evidence":{},"chain":{},"triggers":{},"indicators":{},"network":{},"touched":{},"unchecked":{}}}"#,
        super::json_str(&f.path.display().to_string()), // whole: the scanner compares it
        json_str(&f.inside),
        list(f.reasons.iter().map(|(w, why, t)| format!("[{w},{},{}]", json_str(why), json_str(t))).collect()),
        texts(&f.evidence),
        list(f.chain.iter().map(|(step, line)| format!("[{},{}]", json_str(step), json_str(line))).collect()),
        labels(&f.triggers),
        texts(&f.indicators),
        texts(&f.network),
        labels(&f.touched),
        texts(&f.unchecked),
    )
}

/// The scanner's side of one worker process.
pub struct Worker {
    run: contain::Contained,
    sequence: u64,
    requests: SyncSender<(String, Instant, bool)>,
    answers: Receiver<Result<String, &'static str>>,
    _scratch: TempDir, // last, so it is removed after the worker is gone
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Ended before its folder is removed (the field drops after this), so nothing in it is still open.
        self.run.kill();
        let _ = self.run.wait();
    }
}

impl Worker {
    fn start() -> std::io::Result<Worker> {
        let exe = env::current_exe()?;
        let scratch = TempDir(contain::worker_folder()?);
        let mut run = contain::spawn_worker(&exe, &[OsStr::new("--worker"), scratch.0.as_os_str()], MEMORY, CPU)?;
        let mut input = run.stdin.take().ok_or_else(|| std::io::Error::other("no pipe to the worker"))?;
        let output = run.stdout.take().ok_or_else(|| std::io::Error::other("no pipe from the worker"))?;
        // One request at a time. A worker flooding stdout cannot queue replies in the scanner.
        // Keep both pipe operations off the scan thread: a worker may stop reading stdin too.
        let (requests, pending) = mpsc::sync_channel::<(String, Instant, bool)>(1);
        let (send, answers) = mpsc::sync_channel(0);
        thread::spawn(move || {
            let mut output = BufReader::new(output);
            for (request, deadline, sandbox) in pending {
                let answer = helpers::exchange(&mut input, &mut output, &request, deadline, sandbox);
                let stop = answer.is_err();
                if send.send(answer).is_err() || stop {
                    return;
                }
            }
        });
        Ok(Worker { run, sequence: 0, requests, answers, _scratch: scratch })
    }
}

/// Checks one archive or document in a worker, starting one if needed. Whatever goes wrong, the file comes back as
/// not fully checked, never as clean, and the worker is replaced.
pub fn check(worker: &mut Option<Worker>, path: &Path, sandbox: bool, unpack: bool, bytes: &AtomicU64) -> Vec<Finding> {
    let _slot = slot();
    let request = Request { path: path.to_path_buf(), sandbox, unpack, big: BIG_SCAN.load(Relaxed), asked: asked(path) };
    match ask(worker, &request) {
        Ok(answer) => {
            bytes.fetch_add(answer.bytes, Relaxed);
            // The parent now counts actual JVM runs and their memory use itself.
            unverified(path, answer.findings)
        }
        Err(why) => {
            *worker = None; // killed with its job
            let mut f = Finding { path: path.to_path_buf(), ..Finding::default() };
            f.unchecked.push(format!("the process that reads archives and documents {why}; nothing inside it is known"));
            vec![f]
        }
    }
}

/// Preserve worker observations, but never let a successful IPC response establish complete coverage.
fn unverified(path: &Path, mut findings: Vec<Finding>) -> Vec<Finding> {
    if findings.is_empty() {
        findings.push(Finding { path: path.to_path_buf(), ..Finding::default() });
    }
    for finding in &mut findings {
        // The dashboard uses the first issue as the primary status. Only the parent sets this one.
        finding.unchecked.retain(|why| why != UNVERIFIED);
        finding.unchecked.insert(0, UNVERIFIED.into());
    }
    findings
}

fn ask(worker: &mut Option<Worker>, request: &Request) -> Result<Answer, String> {
    let line = request.line().ok_or("could not be given its name (not valid Unicode)")?;
    if worker.is_none() {
        *worker = Some(Worker::start().map_err(|e| format!("could not be started ({e})"))?);
    }
    let w = worker.as_mut().ok_or("could not be started")?;
    w.sequence += 1;
    let request_line = format!("{}\t{line}", w.sequence);
    if request_line.len() >= MAX_REQUEST {
        return Err("could not take a request that long".into());
    }
    w.requests.try_send((request_line, Instant::now() + timeout(), request.sandbox)).map_err(|_| "could not take a request")?;
    let line = match w.answers.recv_timeout(timeout()) {
        Ok(answer) => answer?,
        Err(RecvTimeoutError::Timeout) => return Err(format!("took longer than {} s and was stopped", timeout().as_secs())),
        Err(RecvTimeoutError::Disconnected) => {
            // A closed pipe does not imply process exit. Drop kills the job before waiting.
            let code = w.run.try_wait().ok().flatten().map_or(String::new(), |c| format!(", exit code {c:#x}"));
            return Err(format!("stopped (it crashed or hit a limit{code})"));
        }
    };
    reply(&line, w.sequence, &request.path).map_err(|e| format!("sent an answer that was refused ({e})"))
}

// Empty replies have no finding path to check. The number catches stale replies, but a
// compromised worker can echo it too, so matching it never establishes coverage.
fn reply(line: &str, expected: u64, path: &Path) -> Result<Answer, String> {
    let (number, body) = line.split_once('\t').ok_or("missing request number")?;
    if number != expected.to_string() {
        return Err("wrong request number".into());
    }
    Answer::read(body, path)
}

fn timeout() -> Duration {
    // Test builds may shorten it, so a test of a hung worker does not wait five minutes.
    #[cfg(debug_assertions)]
    if let Some(s) = env::var("FANGSCAN_WORKER_TIMEOUT").ok().and_then(|s| s.parse().ok()) {
        return Duration::from_secs(s);
    }
    TIMEOUT
}

struct Answer {
    bytes: u64,
    #[cfg(test)]
    runs: usize,
    #[cfg(test)]
    peak: u64,
    findings: Vec<Finding>,
}

impl Answer {
    fn read(line: &str, asked: &Path) -> Result<Answer, String> {
        let json = Json::parse(line.trim_end_matches(['\r', '\n']))?;
        if json.get("v").and_then(Json::int) != Some(VERSION) {
            return Err("unknown version".into());
        }
        let int = |key| json.get(key).and_then(Json::int).ok_or(format!("no {key}"));
        let bytes = int("bytes")?;
        // Keep validating v1 statistics, but count JVM activity in the scanner.
        let (_runs, _peak) = (int("runs")?, int("peak")?);
        // The files a finding may be about: the one asked about, or another part of the same split archive.
        let parts = archive::parts(asked);
        let mut findings = Vec::new();
        for item in json.get("findings").and_then(Json::list).ok_or("no findings")? {
            findings.push(read_finding(item, asked, &parts)?);
        }
        Ok(Answer {
            bytes,
            #[cfg(test)]
            runs: _runs as usize,
            #[cfg(test)]
            peak: _peak,
            findings,
        })
    }
}

fn read_finding(json: &Json, asked: &Path, parts: &[PathBuf]) -> Result<Finding, String> {
    let Json::Map(fields) = json else { return Err("a finding is not an object".into()) };
    let mut f = Finding::default();
    let shown = json.get("path").and_then(Json::str).ok_or("a finding has no path")?;
    f.path = std::iter::once(asked)
        .chain(parts.iter().map(PathBuf::as_path))
        .find(|p| p.display().to_string() == shown)
        .ok_or("a finding about another file")?
        .into();
    for (key, value) in fields {
        let texts = || -> Result<Vec<String>, String> { value.list().ok_or(format!("{key} is not a list"))?.iter().map(text).collect() };
        match key.as_str() {
            "path" => {}
            "inside" => f.inside = text(value)?,
            "reasons" => {
                for reason in value.list().ok_or("reasons is not a list")? {
                    let [weight, why, technique] = reason.list().ok_or("a reason is not a list")? else { return Err("a reason has not three parts".into()) };
                    let weight = weight.int().filter(|w| *w <= MAX_WEIGHT).ok_or("a weight out of range")? as u32;
                    let technique = label(technique, std::iter::once("").chain(TECHNIQUES.iter().map(|t| t.0)))?;
                    // Through add(), so the score is the sum of the reasons, whatever the worker thought it was.
                    f.add(weight, &text(why)?, technique);
                }
            }
            "chain" => {
                for step in value.list().ok_or("chain is not a list")? {
                    let [step, line] = step.list().ok_or("a step is not a list")? else { return Err("a step has not two parts".into()) };
                    f.chain.push((label(step, std::iter::once("hides its code").chain(TECHNIQUES.iter().map(|t| t.2)))?, text(line)?));
                }
            }
            "triggers" => {
                for t in value.list().ok_or("triggers is not a list")? {
                    f.triggers.push(label(t, std::iter::once(NOT_LOOKED_FOR).chain(TRAITS.iter().map(|t| t.1)))?);
                }
            }
            "touched" => {
                for t in value.list().ok_or("touched is not a list")? {
                    f.touched.push(label(t, TOUCHES.iter().map(|t| t.1))?);
                }
            }
            "evidence" => f.evidence = texts()?,
            "indicators" => f.indicators = texts()?,
            "network" => f.network = texts()?,
            "unchecked" => f.unchecked = texts()?,
            _ => return Err(format!("an unknown field {}", json_str(&key.chars().take(40).collect::<String>()))),
        }
    }
    Ok(f)
}

fn text(json: &Json) -> Result<String, String> {
    json.str().map(str::to_string).ok_or_else(|| "a value is not a string".into())
}

/// One of fangscan's own labels, as the scanner's own copy.
fn label(json: &Json, known: impl IntoIterator<Item = &'static str>) -> Result<&'static str, String> {
    let s = json.str().ok_or("a label is not a string")?;
    known.into_iter().find(|k| *k == s).ok_or_else(|| format!("an unknown label {}", json_str(&s.chars().take(40).collect::<String>())))
}

/// The JSON the protocol uses: objects, lists, strings, whole numbers, true and false. Nothing else is accepted.
#[derive(Debug, PartialEq)]
enum Json {
    Map(Vec<(String, Json)>),
    List(Vec<Json>),
    Str(String),
    Int(u64),
    Bool(bool),
}

impl Json {
    fn parse(text: &str) -> Result<Json, String> {
        let mut parser = Parser { s: text.as_bytes(), at: 0 };
        let json = parser.value(0)?;
        if parser.at != text.len() {
            return Err("text after the answer".into());
        }
        Ok(json)
    }

    fn get(&self, key: &str) -> Option<&Json> {
        let Json::Map(fields) = self else { return None };
        fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn list(&self) -> Option<&[Json]> {
        if let Json::List(items) = self { Some(items) } else { None }
    }

    fn str(&self) -> Option<&str> {
        if let Json::Str(s) = self { Some(s) } else { None }
    }

    fn int(&self) -> Option<u64> {
        if let Json::Int(n) = self { Some(*n) } else { None }
    }

    fn bool(&self) -> Option<bool> {
        if let Json::Bool(b) = self { Some(*b) } else { None }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return Err("nested too deep".into());
        }
        match self.s.get(self.at) {
            Some(b'{') => {
                self.at += 1;
                let mut fields: Vec<(String, Json)> = Vec::new();
                while !self.eat(b'}') {
                    if !fields.is_empty() && !self.eat(b',') {
                        return Err("expected , or }".into());
                    }
                    let key = self.string()?;
                    if !self.eat(b':') {
                        return Err("expected :".into());
                    }
                    if fields.iter().any(|(k, _)| *k == key) || fields.len() >= MAX_ITEMS {
                        return Err("a repeated key, or too many".into());
                    }
                    fields.push((key, self.value(depth + 1)?));
                }
                Ok(Json::Map(fields))
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                while !self.eat(b']') {
                    if !items.is_empty() && !self.eat(b',') {
                        return Err("expected , or ]".into());
                    }
                    if items.len() >= MAX_ITEMS {
                        return Err("a list too long".into());
                    }
                    items.push(self.value(depth + 1)?);
                }
                Ok(Json::List(items))
            }
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') if self.s[self.at..].starts_with(b"true") => {
                self.at += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') if self.s[self.at..].starts_with(b"false") => {
                self.at += 5;
                Ok(Json::Bool(false))
            }
            Some(b'0'..=b'9') => {
                let start = self.at;
                while self.s.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                let digits = std::str::from_utf8(&self.s[start..self.at]).map_err(|_| "a bad number")?;
                if digits.len() > 1 && digits.starts_with('0') {
                    return Err("a number with a leading zero".into());
                }
                digits.parse().map(Json::Int).map_err(|_| "a number out of range".into())
            }
            _ => Err(format!("unexpected input at byte {}", self.at)),
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        let found = self.s.get(self.at) == Some(&b);
        self.at += found as usize;
        found
    }

    fn string(&mut self) -> Result<String, String> {
        if !self.eat(b'"') {
            return Err("expected a string".into());
        }
        let mut out = String::new();
        loop {
            if out.len() > MAX_TEXT {
                return Err("a string too long".into());
            }
            let start = self.at;
            while self.s.get(self.at).is_some_and(|&b| b != b'"' && b != b'\\' && b >= 0x20) {
                self.at += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.at]).map_err(|_| "a string that is not UTF-8")?);
            match self.s.get(self.at) {
                Some(b'"') => {
                    self.at += 1;
                    return if out.len() > MAX_TEXT { Err("a string too long".into()) } else { Ok(out) };
                }
                Some(b'\\') => {
                    let escaped = self.s.get(self.at + 1).ok_or("a cut-off escape")?;
                    self.at += 2;
                    out.push(match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'u' => {
                            let hex = self.s.get(self.at..self.at + 4).ok_or("a cut-off escape")?;
                            let code = u32::from_str_radix(std::str::from_utf8(hex).map_err(|_| "a bad escape")?, 16).map_err(|_| "a bad escape")?;
                            self.at += 4;
                            // json_str writes characters outside the BMP as they are, so a lone surrogate is never needed.
                            char::from_u32(code).ok_or("a lone surrogate")?
                        }
                        _ => return Err("an unknown escape".into()),
                    });
                }
                _ => return Err("a control character or a cut-off string".into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_empty_reply_cannot_answer_the_next_request() {
        let path = Path::new("second.zip");
        let body = r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[]}"#;
        assert!(reply(&format!("2\t{body}\n"), 2, path).is_ok());
        for wrong in ["1\t", "3\t", "02\t", "", "invalid\t"] {
            assert!(reply(&format!("{wrong}{body}\n"), 2, path).is_err());
        }
    }

    #[test]
    fn findings_survive_the_trip_unchanged() {
        let path = env::temp_dir().join("a b \"c\" <d>.zip");
        let mut f = Finding { path: path.clone(), inside: "x.zip > é\u{2028}.js".into(), ..Finding::default() };
        f.add(3, "line\none\ttab \\ \u{1}", "T1027");
        f.add(0, "zero", "");
        f.evidence = vec!["</script>".into()];
        f.chain = vec![("hides its code", "eval(x)".into())];
        f.triggers = vec![TRAITS[0].1];
        f.touched = vec![TOUCHES[0].1];
        f.unchecked = vec!["why 😀".into()];
        let line = format!(r#"{{"v":1,"bytes":5,"runs":1,"peak":7,"findings":[{}]}}"#, finding(&f));
        let back = Answer::read(&line, &path).unwrap();
        assert_eq!((back.bytes, back.runs, back.peak), (5, 1, 7));
        let g = &back.findings[0];
        assert_eq!(finding(g), finding(&f));
        assert_eq!(g.score, 3);
    }

    #[test]
    fn a_request_survives_the_trip() {
        let request = Request { path: PathBuf::from(r#"C:\x\y "z".zip"#), sandbox: true, unpack: false, big: true, asked: false };
        let back = Request::read(&request.line().unwrap()).unwrap();
        assert_eq!((back.path, back.sandbox, back.unpack, back.big, back.asked), (request.path, true, false, true, false));
        assert!(Request::read(r#"{"v":2,"path":"x","sandbox":true,"unpack":true,"big":true,"asked":true}"#).is_none());
    }

    #[test]
    fn malformed_answers_are_refused() {
        let path = env::temp_dir().join("asked.zip");
        let shown = json_str(&path.display().to_string());
        let wrap = |finding: &str| format!(r#"{{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[{finding}]}}"#);
        for bad in [
            String::new(),
            "{".into(),
            "null".into(),
            r#"{"v":2,"bytes":0,"runs":0,"peak":0,"findings":[]}"#.into(),
            r#"{"v":1,"bytes":-1,"runs":0,"peak":0,"findings":[]}"#.into(),
            r#"{"v":1,"bytes":1.5,"runs":0,"peak":0,"findings":[]}"#.into(),
            r#"{"v":1,"v":1,"bytes":0,"runs":0,"peak":0,"findings":[]}"#.into(),
            r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[]} x"#.into(),
            r#"{"v":1,"bytes":99999999999999999999,"runs":0,"peak":0,"findings":[]}"#.into(),
            wrap(r#"{"path":"C:\\Windows\\notepad.exe"}"#),
            wrap(&format!(r#"{{"path":{shown},"reasons":[[99,"x",""]]}}"#)),
            wrap(&format!(r#"{{"path":{shown},"reasons":[[3,"x","T9999"]]}}"#)),
            wrap(&format!(r#"{{"path":{shown},"reasons":[[3,"x"]]}}"#)),
            wrap(&format!(r#"{{"path":{shown},"touched":["made up"]}}"#)),
            wrap(&format!(r#"{{"path":{shown},"score":99}}"#)),
            wrap(&format!(r#"{{"path":{shown},"evidence":["\ud800"]}}"#)),
            wrap(&format!(r#"{{"path":{shown},"evidence":["a{}"]}}"#, "\u{1}")),
            wrap(&format!(r#"{{"path":{shown},"evidence":["{}"]}}"#, "x".repeat(MAX_TEXT + 1))),
            wrap(&format!(r#"{{"path":{shown},"evidence":[{}]}}"#, vec!["\"x\""; MAX_ITEMS + 1].join(","))),
            format!("{}1{}", "[".repeat(100), "]".repeat(100)),
        ] {
            assert!(Answer::read(&bad, &path).is_err(), "accepted: {}", bad.chars().take(200).collect::<String>());
        }
        assert!(Answer::read(&wrap(&format!(r#"{{"path":{shown}}}"#)), &path).is_ok());
    }

    #[test]
    fn empty_worker_answer_and_forged_completion_remain_unverified() {
        let path = PathBuf::from(r#"C:\samples\archive.zip"#);
        let answer = r#"{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[],"complete":true,"stages":{"archive":true,"documents":true,"members":true}}"#;
        let parsed = Answer::read(answer, &path).unwrap();
        let findings = unverified(&path, parsed.findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, path);
        assert_eq!(findings[0].score, 0);
        assert_eq!(findings[0].unchecked, vec![UNVERIFIED.to_string()]);
    }

    #[test]
    fn worker_detections_keep_their_score_and_gain_unverified_coverage() {
        let path = PathBuf::from(r#"C:\samples\archive.zip"#);
        let mut finding =
            Finding { path: path.clone(), inside: "invoice.js".into(), unchecked: vec!["unsupported: member".into(), UNVERIFIED.into()], ..Finding::default() };
        finding.add(5, "runs commands", "T1059");
        let findings = unverified(&path, vec![finding]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].score, 5);
        assert_eq!(findings[0].reasons[0].1, "runs commands");
        assert_eq!(findings[0].unchecked, [UNVERIFIED, "unsupported: member"]);
    }

    #[test]
    fn an_answer_always_fits_what_the_scanner_accepts() {
        let path = env::temp_dir().join("asked.zip");
        // The worst a file can ask for: every text long and made of characters that take six each in JSON.
        let long = || vec!["\u{1}".repeat(MAX_TEXT * 2); 300];
        let mut findings: Vec<Finding> = (0..MAX_ITEMS + 100)
            .map(|_| Finding { path: path.clone(), inside: "\u{e9}".repeat(MAX_TEXT), unchecked: vec!["x".into()], ..Finding::default() })
            .collect();
        findings[0] = Finding { path: path.clone(), evidence: long(), indicators: long(), network: long(), unchecked: long(), ..Finding::default() };
        findings[0].add(5, "bad", "");
        let line = format!(r#"{{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[{}]}}"#, fitting(&findings, &path).join(","));
        assert!(line.len() < MAX_ANSWER, "{}", line.len());
        let back = Answer::read(&line, &path).unwrap().findings;
        assert_eq!(back[0].score, 5);
        assert!(back.last().unwrap().unchecked[0].contains("did not fit"));
    }

    #[test]
    fn the_json_reader_survives_noise() {
        // Every prefix and a seeded run of byte flips of a valid answer: errors are fine, panics and hangs are not.
        let mut f = Finding { path: PathBuf::from("x.zip"), ..Finding::default() };
        f.add(3, "a \"b\" \\ c \u{e9}", "T1027");
        let line = format!(r#"{{"v":1,"bytes":0,"runs":0,"peak":0,"findings":[{}]}}"#, finding(&f));
        for end in 0..line.len() {
            if let Some(prefix) = line.get(..end) {
                let _ = Json::parse(prefix);
            }
        }
        let mut seed = 0x5EED_u64;
        for _ in 0..20000 {
            let mut bytes = line.clone().into_bytes();
            for _ in 0..3 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let at = (seed >> 33) as usize % bytes.len();
                bytes[at] = (seed >> 13) as u8;
            }
            if let Ok(text) = String::from_utf8(bytes) {
                let _ = Answer::read(&text, Path::new("x.zip"));
            }
        }
    }
}
