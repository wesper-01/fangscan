//! The fangscan app: sits in the taskbar, checks new downloads, and shows its window through
//! the browser that is already there. Scans run in the
//! separate scanner program, so this one stays small and a scan that goes wrong can't take it down.
#![windows_subsystem = "windows"]

#[path = "../src/json.rs"]
mod json;
mod server;
mod setup;
mod shield;
mod win;

use json::json_str;
use server::{Request, Server};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Names that browsers give unfinished downloads.
const UNFINISHED: &[&str] = &["crdownload", "part", "partial", "download", "opdownload", "tmp"];
/// How long a file must be left alone before it counts as complete.
const QUIET: Duration = Duration::from_secs(2);
/// More new files than this at once, and the whole watched folders are scanned instead.
const MAX_PATHS: usize = 100;
const MALWARE: u32 = 5;
const HISTORY: usize = 1000;
const BROWSERS: &[&str] = &[
    r"Microsoft\Edge\Application\msedge.exe",
    r"Google\Chrome\Application\chrome.exe",
    r"BraveSoftware\Brave-Browser\Application\brave.exe",
    r"Vivaldi\Application\vivaldi.exe",
];
const NO_WINDOW: u32 = 0x0800_0000;
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

/// A file waiting for the user's decision.
struct Hit {
    path: String,
    score: u32,
    json: String,
}

struct Job {
    paths: Vec<PathBuf>,
    title: String,
    /// Found by watching, not asked for: likely malware may be locked away at once, and the user gets a message.
    new: bool,
    /// Opens locked ZIPs. Only kept for this one scan.
    password: String,
    at: Instant,
}

#[derive(Default)]
struct Progress {
    title: String,
    done: usize,
    total: usize,
    current: String,
    found: usize,
    worst: u32,
}

#[derive(Default)]
struct State {
    paused: bool,
    running: Option<Progress>,
    child: Option<Child>,
    /// When Stop was last pressed: it ends every scan asked for before that, also those still in line.
    stopped: Option<Instant>,
    queued: usize,
    hits: Vec<Hit>,
    /// Goes up whenever `hits` changes, so the window knows when to fetch them again.
    version: usize,
    /// "time|files|dangerous|unsure|unchecked|title", oldest first. Lines from before 0.4 have no "unchecked".
    history: Vec<String>,
    /// What the last finished scan could not fully check, and why: (place, why). Never shown as clean.
    unchecked: Vec<(String, String)>,
    /// Whether the last scan met kinds of file fangscan has no checks for, such as photos: said, but no reason to alarm.
    unsupported: bool,
    message: Option<(String, String)>,
    /// Files put back with Undo, and when: for a few seconds they are not new, whatever Windows says.
    returned: HashMap<PathBuf, Instant>,
    /// What the user decided about a file, and when: a scan that began earlier must not bring it up again.
    decided: HashMap<String, Instant>,
    /// Whether Windows starts the app. Asking takes a while, so the answer is kept.
    starts: bool,
    /// The same for the PowerShell shield.
    shield: shield::Shield,
    /// How much of stopped.txt the user has been told about.
    told: usize,
}

struct App {
    scanner: PathBuf,
    data: PathBuf,
    watched: Vec<PathBuf>,
    about: String,
    server: &'static Server,
    state: Mutex<State>,
    jobs: Mutex<mpsc::Sender<Job>>,
}

static APP: OnceLock<App> = OnceLock::new();

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if let [_, what, to, scanner] = arguments.as_slice()
        && what == "--shield"
    {
        std::process::exit(shield::change(to == "on", Path::new(scanner))); // with administrator rights, see shield.rs
    }
    let (quiet, removing) = (arguments.iter().any(|a| a == "--quiet"), arguments.iter().any(|a| a == "--uninstall"));
    let packed = setup::packed();
    if removing || packed.is_some() {
        win::only_windows_dlls();
        let done = match packed {
            Some(files) if !removing => files.and_then(|f| setup::install(f, quiet)),
            _ => setup::remove(quiet),
        };
        if let (Err(e), false) = (&done, quiet) {
            win::say(&format!("That didn't work: {e}."));
        }
        std::process::exit(i32::from(done != Ok(true)));
    }
    if !win::only_copy() {
        return;
    }
    if let Err(e) = start() {
        win::say(&format!("fangscan can't start: {e}"));
    }
}

fn start() -> Result<(), String> {
    let home = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.to_path_buf())).ok_or("no folder")?;
    let scanner = std::env::var_os("FANGSCAN_SCANNER").map_or(home.join("scanner").join("fangscan.exe"), PathBuf::from);
    if !scanner.is_file() {
        return Err(format!("the scanner is missing at {}. If you just downloaded fangscan, the download may be incomplete", scanner.display()));
    }
    let data = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("no LOCALAPPDATA")?).join("fangscan");
    fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    if !data.join("settings.txt").exists() {
        fs::write(data.join("settings.txt"), include_str!("settings.txt")).map_err(|e| e.to_string())?;
    }
    // Copies of dropped files that an earlier run could not clean up.
    for old in fs::read_dir(&data).into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("dropped")) {
        let _ = fs::remove_dir_all(old.path());
    }
    let watched = match std::env::var_os("FANGSCAN_WATCH") {
        Some(folder) => vec![PathBuf::from(folder)], // lets tests watch a folder of their own
        None => win::usual_folders(),
    };
    let about = Command::new(&scanner).arg("--about").creation_flags(NO_WINDOW).output().map_err(|e| e.to_string())?;
    let server: &'static Server = Box::leak(Box::new(Server::start(win::secret()).map_err(|e| e.to_string())?));
    let (jobs, todo) = mpsc::channel();
    let history = fs::read_to_string(data.join("history.txt")).unwrap_or_default().lines().map(String::from).collect();
    let state = State { history, hits: read_hits(&data.join("waiting.txt")), ..State::default() };
    let about = String::from_utf8_lossy(&about.stdout).trim().to_string();
    let app = APP.get_or_init(|| App { scanner, data, watched, about, server, state: Mutex::new(state), jobs: Mutex::new(jobs) });

    let page: &'static str = include_str!("app.html").replacen("__FANGSCAN_WORDS__", include_str!("../src/words.js"), 1).leak();
    thread::spawn(move || app.server.run(page, Box::leak(Box::new(move |r: Request| app.answer(r)))));
    thread::spawn(move || todo.iter().for_each(|job| app.scan(job)));
    let (changes, seen) = mpsc::channel();
    for folder in &app.watched {
        let changes = changes.clone();
        thread::spawn(move || win::watch(folder, |path, new| _ = changes.send((path, new))));
    }
    thread::spawn(move || app.collect(seen));
    thread::spawn(move || {
        let (starts, shield) = (start_with_windows(&exe(), None), shield::state(&app.scanner));
        let mut s = app.state();
        (s.starts, s.shield) = (starts, shield);
    });
    app.state().told = app.stopped().len();
    thread::spawn(move || {
        win::watch(&app.data, |path, _| {
            if path.ends_with("stopped.txt") {
                app.tell()
            }
        })
    });
    if app.is_on("scan-on-start") {
        app.queue(app.watched.clone(), "Downloads and Desktop", true);
    }
    if std::env::args().nth(1).is_none() {
        win::Tray::open(app); // started by hand, not by Windows
    }
    win::run(app);
    app.stop();
    Ok(())
}

fn exe() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

/// Whether Windows starts this program for the user, after changing it if `on` says so.
fn start_with_windows(exe: &Path, on: Option<bool>) -> bool {
    // The quotes are part of the value, for folders with spaces. "quiet" keeps the window closed.
    let value = format!("\\\"{}\\\" quiet", exe.display());
    let line = match on {
        None => format!("query {RUN_KEY} /v fangscan"),
        Some(true) => format!("add {RUN_KEY} /v fangscan /t REG_SZ /d \"{value}\" /f"),
        Some(false) => format!("delete {RUN_KEY} /v fangscan /f"),
    };
    Command::new("reg").raw_arg(line).creation_flags(NO_WINDOW).output().is_ok_and(|o| o.status.success())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn name_of(path: &str) -> String {
    Path::new(path).file_name().map_or(path.into(), |n| n.to_string_lossy().into_owned())
}

/// "path|score|json", as the scanner prints them.
fn read_hit(line: &str) -> Option<Hit> {
    let mut parts = line.splitn(3, '|');
    Some(Hit { path: parts.next()?.into(), score: parts.next()?.parse().ok()?, json: parts.next()?.into() })
}

/// Only detections made by the scanner itself qualify for automatic quarantine.
fn live_hit(line: &str, danger: &mut HashSet<String>) -> Option<Hit> {
    let hit = read_hit(line.strip_prefix('!').or_else(|| line.strip_prefix('~'))?)?;
    if line.starts_with('!') && hit.score >= MALWARE {
        danger.insert(hit.path.clone());
    }
    Some(hit)
}

/// "time|files|dangerous|unsure|unchecked|title". Lines written before 0.4 have no "unchecked": it is then 0.
fn read_history(line: &str) -> Option<([u64; 5], &str)> {
    let mut p = line.splitn(5, '|');
    let mut n = [0; 5];
    for v in &mut n[..4] {
        *v = p.next()?.parse().ok()?;
    }
    let rest = p.next().unwrap_or("");
    let (unchecked, title) = rest.split_once('|').and_then(|(u, t)| Some((u.parse().ok()?, t))).unwrap_or((0, rest));
    n[4] = unchecked;
    Some((n, title))
}

fn read_hits(file: &Path) -> Vec<Hit> {
    let text = fs::read_to_string(file).unwrap_or_default();
    text.lines().filter_map(read_hit).filter(|h| Path::new(&h.path).exists()).collect()
}

impl App {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---------- settings ----------

    fn settings(&self) -> String {
        fs::read_to_string(self.data.join("settings.txt")).unwrap_or_default()
    }

    fn is_on(&self, name: &str) -> bool {
        setting(&self.settings(), name) == "on"
    }

    fn set(&self, name: &str, value: &str) {
        let _ = fs::write(self.data.join("settings.txt"), with_setting(&self.settings(), name, value));
    }

    // ---------- the PowerShell shield ----------

    /// What it stopped, oldest first: "time|fingerprint|why". Written by src/shield.rs.
    fn stopped(&self) -> Vec<String> {
        let text = fs::read(self.data.join("stopped.txt")).unwrap_or_default();
        String::from_utf8_lossy(&text).lines().filter(|l| l.splitn(3, '|').count() == 3).map(String::from).collect()
    }

    /// Shows a message if it has stopped something new.
    fn tell(&self) {
        let all = self.stopped();
        let mut s = self.state();
        let new = all.len() > s.told;
        s.told = all.len();
        if let Some(why) = all.last().filter(|_| new).and_then(|l| l.splitn(3, '|').nth(2)) {
            let first = why.split("; ").next().unwrap_or("");
            s.message = Some((
                "Stopped dangerous PowerShell code".into(),
                format!("Why: {first}. If you know it's fine, you can let it run in fangscan, under Settings."),
            ));
            drop(s);
            win::refresh();
        }
    }

    /// Lets code run that was stopped, from now on. Only what is on the list.
    fn let_run(&self, fingerprint: &str) -> Result<String, String> {
        if !self.stopped().iter().any(|l| l.split('|').nth(1) == Some(fingerprint)) {
            return Err("it is not on the list".into());
        }
        let mut file = fs::OpenOptions::new().create(true).append(true).open(self.data.join("stop-allow.txt")).map_err(|e| e.to_string())?;
        write!(file, "{fingerprint}\r\n").map(|_| String::new()).map_err(|e| e.to_string())
    }

    // ---------- new files ----------

    /// Gathers changed files and hands them over once they have been quiet for a while.
    fn collect(&self, seen: mpsc::Receiver<(PathBuf, bool)>) {
        let mut waiting: HashMap<PathBuf, Instant> = HashMap::new();
        loop {
            // Sleeps for good while nothing happens.
            let next = if waiting.is_empty() { seen.recv().ok() } else { seen.recv_timeout(Duration::from_millis(500)).ok() };
            if let Some((path, new)) = next {
                let ext = path.extension().map_or(String::new(), |e| e.to_string_lossy().to_lowercase());
                // A folder "changes" with every file in it; only a new one needs a look of its own.
                let skip = UNFINISHED.contains(&ext.as_str()) || !new && path.is_dir() || !self.watching();
                if !skip && !self.state().returned.get(&path).is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
                    waiting.insert(path, Instant::now());
                }
            }
            // Files that arrive during a scan go together afterwards, instead of as many small scans.
            let busy = {
                let s = self.state();
                s.running.is_some() || s.queued > 0
            };
            if busy {
                continue;
            }
            let ready: Vec<PathBuf> = waiting.iter().filter(|(p, t)| t.elapsed() >= QUIET && (!p.exists() || can_read(p))).map(|(p, _)| p.clone()).collect();
            ready.iter().for_each(|p| _ = waiting.remove(p));
            let mut ready: Vec<PathBuf> = ready.into_iter().filter(|p| p.exists()).collect();
            if ready.len() > MAX_PATHS {
                ready = self.watched.clone();
            }
            let all = ready.clone();
            ready.retain(|p| !all.iter().any(|q| q != p && p.starts_with(q)));
            if let Some(first) = ready.first() {
                let name = name_of(&first.to_string_lossy());
                let title = if ready.len() == 1 { name } else { format!("{} new files", ready.len()) };
                self.queue(ready, &title, true);
            }
        }
    }

    fn watching(&self) -> bool {
        !self.state().paused && setting(&self.settings(), "watch") != "off"
    }

    // ---------- scanning ----------

    fn queue(&self, paths: Vec<PathBuf>, title: &str, new: bool) {
        self.queue_with(paths, title, new, "");
    }

    fn queue_with(&self, paths: Vec<PathBuf>, title: &str, new: bool, password: &str) {
        if !paths.is_empty() {
            self.state().queued += 1;
            let _ = self.jobs.lock().unwrap().send(Job { paths, title: title.into(), new, password: password.into(), at: Instant::now() });
        }
    }

    fn scan(&self, job: Job) {
        let started = Instant::now();
        let stopped = |s: &State| s.stopped.is_some_and(|t| t > job.at);
        let clean = || job.paths.iter().filter(|p| p.parent() == Some(&self.data)).for_each(|batch| _ = fs::remove_dir_all(batch)); // only copies
        {
            let mut s = self.state();
            s.queued -= 1;
            if stopped(&s) {
                return clean();
            }
            s.running = Some(Progress { title: job.title.clone(), ..Progress::default() });
        }
        let failed = |why: String| {
            let mut s = self.state();
            s.running = None;
            (s.unchecked, s.unsupported) = (vec![(job.title.clone(), why)], false);
            s.history.push(format!("{}|0|0|0|1|{}", now(), job.title.replace('|', " ")));
            let _ = fs::write(self.data.join("history.txt"), s.history.join("\n"));
            self.save(s);
            win::refresh();
        };
        let mut child = match Command::new(&self.scanner)
            .arg("--live")
            .args(&job.paths)
            .env("FANGSCAN_PASSWORD", &job.password)
            .envs(job.new.then_some(("FANGSCAN_NEW", "1")))
            .creation_flags(NO_WINDOW)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                clean();
                return failed(format!("fangscan could not start its scanner ({e}); nothing was checked"));
            }
        };
        let out = child.stdout.take().unwrap();
        {
            let mut s = self.state();
            if stopped(&s) {
                let _ = child.kill(); // Stop was pressed while it started
            }
            s.child = Some(child);
        }
        let (mut hits, mut files, mut unchecked, mut unsupported) = (Vec::new(), 0, Vec::new(), false);
        let mut danger = HashSet::new();
        for line in BufReader::new(out).split(b'\n').map_while(Result::ok) {
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end();
            let mut s = self.state();
            let Some(p) = &mut s.running else { break };
            if let Some((count, name)) = line.strip_prefix('@').and_then(|l| l.split_once(' ')) {
                let (done, total) = count.split_once('/').unwrap_or(("0", "0"));
                // The last file is still being checked while it is named.
                (p.done, p.total, p.current) = (p.done.max(done.parse().unwrap_or(0)), total.parse().unwrap_or(0), name.into());
                files = p.total;
            } else if let Some(hit) = live_hit(line, &mut danger) {
                (p.found, p.worst) = (p.found + 1, p.worst.max(hit.score));
                hits.push(hit);
            } else if let Some((at, why)) = line.strip_prefix('?').and_then(|l| l.split_once('|')) {
                if why.starts_with("unsupported:") {
                    unsupported = true;
                } else {
                    unchecked.push((at.to_string(), why.to_string()));
                }
            }
        }
        clean();
        let mut s = self.state();
        let mut code = None;
        if let Some(mut child) = s.child.take() {
            drop(s);
            code = child.wait().ok().map(|e| e.code());
            s = self.state();
        }
        let stopped = stopped(&s);
        // 0 clean, 1 found something, 3 not everything checked. Anything else: the scanner itself failed, so the files
        // it had not reached are not known to be clean.
        if !stopped && !matches!(code, Some(Some(0 | 1 | 3))) {
            let how = code.flatten().map_or("ended without an exit code".into(), |c| format!("ended with error {c}"));
            unchecked.push((job.title.clone(), format!("failed: the scanner {how} before finishing; files it had not reached are not known to be clean")));
        }
        if !stopped && code == Some(Some(3)) && unchecked.is_empty() && !unsupported {
            unchecked.push((job.title.clone(), "failed: scanner reported incomplete inspection without an issue record".into()));
        }
        if !stopped && code == Some(Some(1)) && hits.is_empty() {
            unchecked.push((job.title.clone(), "failed: scanner reported a detection but sent no finding record".into()));
        }
        if stopped {
            unchecked.push((job.title.clone(), "not scanned: scan was stopped before all files were reached".into()));
        }
        s.running = None;
        let count = |bad: bool| hits.iter().filter(|h| (h.score >= MALWARE) == bad).map(|h| &h.path).collect::<HashSet<_>>().len();
        let (bad, odd) = (count(true), count(false));
        let first = hits.iter().max_by_key(|h| h.score).map(|h| name_of(&h.path));
        // A finished scan knows better than an older one about the same files.
        // A split archive goes by the name of its first part, whichever one was new.
        let again = |h: &Hit| job.paths.iter().any(|p| Path::new(&h.path).starts_with(p)) || hits.iter().any(|new| new.path == h.path);
        s.hits.retain(|h| stopped || !again(h));
        s.decided.retain(|_, t| *t > started);
        let decided = std::mem::take(&mut s.decided);
        s.hits.extend(hits.into_iter().filter(|h| !decided.contains_key(&h.path)));
        s.decided = decided;
        s.hits.sort_by_key(|h| std::cmp::Reverse(h.score));
        s.history.push(format!("{}|{files}|{bad}|{odd}|{}|{}", now(), unchecked.len(), job.title.replace('|', " ")));
        (s.unchecked, s.unsupported) = (unchecked, unsupported);
        let extra = s.history.len().saturating_sub(HISTORY);
        s.history.drain(..extra);
        let _ = fs::write(self.data.join("history.txt"), s.history.join("\n"));
        if let (true, None, Some((at, _))) = (job.new && !stopped, &first, s.unchecked.first()) {
            let (one, n) = (name_of(at), s.unchecked.len());
            let title = if n == 1 { format!("Couldn't fully check {one}") } else { format!("Couldn't fully check {n} new files") };
            s.message = Some((title, "It is not known to be clean. Click to see why.".into()));
        }
        self.save(s);

        if let (true, Some(first)) = (job.new, first) {
            let moved = if self.is_on("auto-quarantine") { danger.iter().filter(|p| self.quarantine(p).is_some()).count() } else { 0 };
            let (title, text) = match (bad, moved) {
                (0, _) => (format!("Take a look at {first}"), "It may be fine. Click to see what stood out.".to_string()),
                (_, m) if m == bad => (format!("{first} is locked away"), "It looked dangerous. Click to see why, or to put it back.".into()),
                _ => (format!("Don't open {first}"), "It looks dangerous. Click to see why and what to do.".into()),
            };
            self.state().message = Some((title, text));
        }
        win::refresh();
    }

    fn stop(&self) {
        let mut s = self.state();
        s.stopped = Some(Instant::now());
        if let Some(child) = &mut s.child {
            let _ = child.kill();
        }
    }

    /// Remembers the waiting files across restarts.
    fn save(&self, mut s: MutexGuard<State>) {
        s.version += 1;
        let lines: Vec<String> = s.hits.iter().map(|h| format!("{}|{}|{}", h.path, h.score, h.json)).collect();
        let _ = fs::write(self.data.join("waiting.txt"), lines.join("\n"));
    }

    // ---------- files ----------

    /// Runs one of the scanner's file commands and returns the line it printed, if it worked.
    fn manage(&self, command: &str, item: &str) -> Result<String, String> {
        let out = Command::new(&self.scanner).arg(command).arg(item).creation_flags(NO_WINDOW).output().map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() { Ok(text) } else { Err(text) }
    }

    fn forget(&self, path: &str) {
        let mut s = self.state();
        s.hits.retain(|h| h.path != path);
        s.decided.insert(path.into(), Instant::now());
        self.save(s);
        win::refresh();
    }

    /// Returns the id to restore it by.
    fn quarantine(&self, path: &str) -> Option<String> {
        let line = self.manage("--quarantine", path).ok()?;
        self.forget(path);
        line.strip_prefix("quarantined ")?.split("  ").next().map(String::from)
    }

    /// Puts a file back. `trust`: it was a mistake, so don't report it again; otherwise it goes back to waiting.
    fn restore(&self, id: &str, trust: bool) -> Result<String, String> {
        // Noted first, as Windows announces the file the moment it is back. A trusted file needs no note: its contents
        // are on the list before anyone looks at it again, and if they change it is checked like any other.
        let list = self.manage("--list-quarantine", "")?;
        let path = list.lines().filter_map(|l| l.split_once("  ")).find(|(i, _)| *i == id).ok_or("it is not in quarantine")?.1.to_string();
        if !trust {
            self.state().returned.insert(PathBuf::from(&path), Instant::now());
        }
        self.manage("--restore", id)?;
        if trust {
            self.manage("--allow", &path)?;
        } else {
            self.queue(vec![PathBuf::from(&path)], &name_of(&path), false);
        }
        Ok(path)
    }

    // ---------- the window ----------

    fn answer(&self, r: Request) -> Option<String> {
        let done = |result: Result<String, String>| match result {
            Ok(text) => format!(r#"{{"ok":true,"text":{}}}"#, json_str(&text)),
            Err(text) => format!(r#"{{"ok":false,"text":{}}}"#, json_str(&text)),
        };
        if r.path == "/api/drop" {
            return Some(done(self.receive(r)));
        }
        let mut body = String::new();
        r.body.take(64 << 10).read_to_string(&mut body).ok()?;
        // Only files the app itself listed can be acted on.
        let listed = || self.state().hits.iter().any(|h| h.path == body);
        let ok = || Ok(String::new());
        Some(match r.path.as_str() {
            "/api/state" => self.state_json(),
            "/api/hits" => {
                let s = self.state();
                let hits: Vec<&str> = s.hits.iter().map(|h| h.json.as_str()).collect();
                format!(r#"{{"version":{},"hits":[{}]}}"#, s.version, hits.join(","))
            }
            "/api/about" => self.about.clone(),
            "/api/quarantined" => {
                let lines = self.manage("--list-quarantine", "").unwrap_or_default();
                let items: Vec<String> = lines
                    .lines()
                    .filter_map(|l| l.split_once("  "))
                    .map(|(id, path)| format!(r#"{{"id":{},"path":{}}}"#, json_str(id), json_str(path)))
                    .collect();
                format!("[{}]", items.join(","))
            }
            "/api/scan" => {
                match body.as_str() {
                    "watched" => self.queue(self.watched.clone(), "Downloads and Desktop", false),
                    "dropped" => {
                        // Out of the way of files that are dropped while this scan runs.
                        let batch = self.data.join(format!("dropped-{}", now()));
                        fs::rename(self.data.join("dropped"), &batch).ok()?;
                        self.queue(vec![batch], "dropped files", false);
                    }
                    "files" | "folder" => {
                        let paths = if body == "files" { win::pick_files() } else { win::pick_folder().into_iter().collect() };
                        let Some(first) = paths.first() else { return Some(done(Err(String::new()))) };
                        let title = if paths.len() == 1 { name_of(&first.to_string_lossy()) } else { format!("{} files", paths.len()) };
                        self.queue(paths, &title, false);
                    }
                    _ => return None,
                }
                done(ok())
            }
            "/api/stop" => {
                self.stop();
                done(ok())
            }
            "/api/pause" => {
                let on = self.watching();
                self.state().paused = on;
                if !on {
                    self.set("watch", "on");
                }
                win::refresh();
                done(ok())
            }
            "/api/quarantine" if listed() => done(match self.manage("--quarantine", &body) {
                Ok(line) => {
                    self.forget(&body);
                    Ok(line.strip_prefix("quarantined ").and_then(|l| l.split("  ").next()).unwrap_or("").into())
                }
                Err(line) => Err(line),
            }),
            "/api/allow" if listed() => {
                let result = self.manage("--allow", &body);
                if result.is_ok() {
                    self.forget(&body);
                }
                done(result)
            }
            "/api/dismiss" if listed() => {
                self.forget(&body);
                done(ok())
            }
            "/api/unlock" => {
                // "path|password": no Windows path can contain the line.
                let (path, password) = body.split_once('|')?;
                if password.is_empty() || password.contains('\0') || !self.state().hits.iter().any(|h| h.path == path) {
                    return None;
                }
                self.queue_with(vec![PathBuf::from(path)], &name_of(path), false, password);
                done(ok())
            }
            "/api/shield" => {
                let result = shield::ask(body == "on", &self.scanner).map(|_| String::new());
                let now = shield::state(&self.scanner);
                self.state().shield = now;
                done(result)
            }
            "/api/let-run" => done(self.let_run(&body)),
            "/api/undo" => done(self.restore(&body, false)),
            "/api/restore" => done(self.restore(&body, true)),
            "/api/set" => {
                match body.split_once('=')? {
                    ("start", v) => {
                        start_with_windows(&exe(), Some(v == "on"));
                        let starts = start_with_windows(&exe(), None);
                        self.state().starts = starts;
                    }
                    (name @ ("watch" | "auto-quarantine" | "scan-on-start" | "zip-depth"), v @ ("on" | "off" | "0" | "3")) => self.set(name, v),
                    _ => return None,
                }
                if body.starts_with("watch=") {
                    self.state().paused = false;
                }
                win::refresh();
                done(ok())
            }
            _ => return None,
        })
    }

    /// Saves a file dropped on the window. Browsers don't say where it came from, so a copy is checked.
    fn receive(&self, r: Request) -> Result<String, String> {
        let name: String = r.query.chars().filter(|c| !c.is_control() && !r#"<>:"/\|?*"#.contains(*c)).take(150).collect();
        let name = name.trim_matches([' ', '.']);
        if name.is_empty() {
            return Err("that file has no usable name".into());
        }
        let folder = self.data.join("dropped").join(format!("{}-{}", now(), r.size));
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let mut file = fs::File::create(folder.join(name)).map_err(|e| e.to_string())?;
        std::io::copy(r.body, &mut file).and_then(|_| file.flush()).map_err(|e| e.to_string())?;
        Ok(String::new())
    }

    fn state_json(&self) -> String {
        let (text, watching) = (self.settings(), self.watching());
        let folders: Vec<String> = self.watched.iter().map(|p| json_str(&name_of(&p.to_string_lossy()))).collect();
        let allowed = fs::read_to_string(self.data.join("stop-allow.txt")).unwrap_or_default();
        let stopped: Vec<String> = self
            .stopped()
            .iter()
            .rev()
            .take(20)
            .filter_map(|l| {
                let mut parts = l.splitn(3, '|');
                let (time, fingerprint, why) = (parts.next()?.parse::<u64>().ok()?, parts.next()?, parts.next()?);
                Some(format!("[{time},{},{},{}]", json_str(fingerprint), json_str(why), allowed.contains(fingerprint)))
            })
            .collect();
        let s = self.state();
        let shield = match s.shield {
            shield::Shield::Off => "off",
            shield::Shield::On => "on",
            shield::Shield::Old => "old",
            shield::Shield::Absent => "absent",
        };
        let running = s.running.as_ref().map_or("null".into(), |p| {
            let current = if p.current.is_empty() { "\"\"" } else { &p.current };
            format!(
                r#"{{"title":{},"done":{},"total":{},"current":{current},"found":{},"danger":{}}}"#,
                json_str(&p.title),
                p.done,
                p.total,
                p.found,
                p.worst >= MALWARE
            )
        });
        // Enough for a week's chart and the list of last checks.
        let since = now().saturating_sub(8 * 86_400);
        let recent = s.history.len().saturating_sub(6);
        let history: Vec<String> = s
            .history
            .iter()
            .enumerate()
            .filter_map(|(i, line)| {
                let ([time, files, bad, odd, unchecked], title) = read_history(line)?;
                (time >= since || i >= recent).then(|| format!("[{time},{files},{bad},{odd},{},{unchecked}]", json_str(title)))
            })
            .collect();
        let unchecked: Vec<String> = s.unchecked.iter().take(200).map(|(at, why)| format!("[{},{}]", json_str(at), json_str(why))).collect();
        format!(
            r#"{{"shield":"{shield}","unchecked":[{}],"unsupported":{},"stopped":[{}],"watching":{watching},"folders":[{}],"running":{running},"queued":{},"version":{},"history":[{}],"dropped":{},"settings":{{"watch":{watching},"start":{},"auto-quarantine":{},"zip-depth":{}}}}}"#,
            unchecked.join(","),
            s.unsupported,
            stopped.join(","),
            folders.join(","),
            s.queued,
            s.version,
            history.join(","),
            json_str(&self.data.join("dropped").to_string_lossy()),
            s.starts,
            setting(&text, "auto-quarantine") == "on",
            setting(&text, "zip-depth") != "0",
        )
    }
}

impl win::Tray for App {
    fn look(&self) -> (win::Icon, String) {
        let watching = self.watching();
        let s = self.state();
        let waiting = s.hits.iter().map(|h| &h.path).collect::<HashSet<_>>().len();
        let unsure = s.unchecked.len();
        let text = match waiting {
            0 if unsure == 1 => "1 file not fully checked".into(),
            0 if unsure > 1 => format!("{unsure} files not fully checked"),
            0 if watching => "watching for new files".into(),
            0 => "not watching".into(),
            1 => "1 file needs you".into(),
            n => format!("{n} files need you"),
        };
        let icon = if waiting > 0 || unsure > 0 {
            win::Icon::Alert
        } else if watching {
            win::Icon::On
        } else {
            win::Icon::Paused
        };
        (icon, format!("fangscan: {text}"))
    }

    fn message(&self) -> Option<(String, String)> {
        self.state().message.take()
    }

    fn menu(&self) -> Vec<(u32, String)> {
        let (_, text) = self.look();
        let pause = if self.watching() { "Pause watching" } else { "Start watching" };
        let line = |id, text: &str| (id, text.to_string());
        vec![(0, text), line(0, ""), line(1, "Open fangscan"), line(2, "Scan Downloads and Desktop"), line(3, pause), line(0, ""), line(4, "Quit")]
    }

    fn chosen(&self, id: u32) {
        match id {
            1 => self.open(),
            2 => {
                self.queue(self.watched.clone(), "Downloads and Desktop", false);
                self.open();
            }
            3 => {
                let on = self.watching();
                self.state().paused = on;
                if !on {
                    self.set("watch", "on");
                }
                win::refresh();
            }
            _ => win::quit(),
        }
    }

    fn open(&self) {
        if std::env::var_os("FANGSCAN_NO_WINDOW").is_some() || win::focus("fangscan") {
            let _ = fs::write(self.data.join("address.txt"), self.address()).ok().filter(|_| std::env::var_os("FANGSCAN_NO_WINDOW").is_some());
            return;
        }
        // These can show a page as a window of its own, without tabs or an address bar.
        let places = ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"].iter().filter_map(std::env::var_os);
        let browser = places.flat_map(|p| BROWSERS.iter().map(move |b| Path::new(&p).join(b))).find(|p| p.is_file());
        let app = browser.and_then(|b| Command::new(b).arg(format!("--app={}", self.address())).arg("--window-size=1180,900").spawn().ok());
        if app.is_none() && !win::open_address(&self.address()) {
            win::say("fangscan can't open its window: no browser found.");
        }
    }
}

impl App {
    fn address(&self) -> String {
        format!("http://127.0.0.1:{}/?key={}", self.server.port, self.server.key)
    }
}

fn can_read(path: &Path) -> bool {
    path.is_dir() || fs::File::open(path).is_ok() // not while a browser or Defender still holds it
}

/// The value in a `name = value` line, or "".
fn setting<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines().filter_map(|l| l.split_once('=')).find(|(n, _)| n.trim() == name).map_or("", |(_, v)| v.trim())
}

/// The settings with one value changed. Comments and everything else stay as the user left them.
fn with_setting(text: &str, name: &str, value: &str) -> String {
    let is_it = |l: &str| l.split_once('=').is_some_and(|(n, _)| n.trim() == name);
    let new = format!("{name} = {value}");
    let mut lines: Vec<&str> = text.lines().map(|l| if is_it(l) { new.as_str() } else { l }).collect();
    if !lines.contains(&new.as_str()) {
        lines.push(&new);
    }
    lines.join("\r\n") + "\r\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_keep_the_users_text() {
        let text = "# watch = off\r\nwatch = on\r\n\r\nzip-depth=3\r\n";
        assert_eq!(setting(text, "watch"), "on");
        assert_eq!(setting(text, "zip-depth"), "3");
        assert_eq!(setting(text, "other"), "");
        let text = with_setting(text, "watch", "off");
        assert_eq!(text, "# watch = off\r\nwatch = off\r\n\r\nzip-depth=3\r\n");
        assert_eq!(setting(&with_setting(&text, "new", "1"), "new"), "1");
    }

    #[test]
    fn worker_hits_are_visible_but_require_manual_quarantine() {
        let mut danger = HashSet::new();
        let hit = live_hit("~bundle.zip|20|{}", &mut danger).unwrap();
        assert_eq!(hit.score, 20);
        assert!(live_hit("!review.js|3|{}", &mut danger).is_some());
        assert!(danger.is_empty());
        assert!(live_hit("!danger.js|5|{}", &mut danger).is_some());
        assert_eq!(danger, HashSet::from(["danger.js".to_string()]));
    }

    #[test]
    fn hits_survive_odd_names() {
        let h = read_hit(r#"C:\a [1]\it's.js|12|{"path":"x|y"}"#).unwrap();
        assert_eq!((h.path.as_str(), h.score, h.json.as_str()), (r"C:\a [1]\it's.js", 12, r#"{"path":"x|y"}"#));
        assert!(read_hit("nonsense").is_none());
    }

    #[test]
    fn history_reads_old_and_new_lines() {
        assert_eq!(read_history("100|5|1|2|Downloads and Desktop"), Some(([100, 5, 1, 2, 0], "Downloads and Desktop")));
        assert_eq!(read_history("100|5|0|0|3|a|b"), Some(([100, 5, 0, 0, 3], "a|b")));
        assert_eq!(read_history("100|5|0|0|x|y"), Some(([100, 5, 0, 0, 0], "x|y")));
        assert!(read_history("garbage").is_none());
    }
}
