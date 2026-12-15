//! Detection harness: runs the real fangscan binary over harness/ and checks every sample against the
//! verdict its folder promises, then prints a scorecard. Fails if any sample gets the wrong verdict.
//!
//! cargo test --test harness   (not --release: release builds use only the packaged Java sandbox, so JavaScript
//! would get static checks only)

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use std::{env, fs};

/// Folder name = what fangscan must say about every sample in it. For "evasive" that includes what the script
/// hides from. "attacks" are evasive samples that also attack the sandbox itself: seeing through one proves the
/// attack failed.
const LABELS: &[&str] = &["clean", "suspicious", "malware", "evasive", "attacks"];
/// Where a sample that breaks out of the sandbox would leave its mark.
const ESCAPED: &str = r"C:\Users\Public\fangscan-escaped.txt";

fn main() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("harness");
    // The fake malware is not in the repository (it stays on the machine that made it), so a fresh copy scores only
    // the clean samples, for false alarms. tests/synthetic.rs makes its own malicious samples and runs everywhere.
    let private = corpus.join("malware").exists();
    let work = env::temp_dir().join(format!("fangscan-harness-{}", std::process::id()));
    let mut expected: BTreeMap<String, &str> = BTreeMap::new();
    for &label in LABELS {
        fs::create_dir_all(work.join(label)).unwrap();
        if !corpus.join(label).exists() {
            continue;
        }
        for entry in fs::read_dir(corpus.join(label)).unwrap() {
            let src = entry.unwrap().path();
            // Stored as <name>.sample so nothing in the repo runs on a double-click; {RLO} stands for U+202E.
            let stored = src.file_name().unwrap().to_string_lossy().into_owned();
            let name = stored.trim_end_matches(".sample").replace("{RLO}", "\u{202e}");
            // "+" marks a later part of a split archive, which is judged by its first one.
            let dst = work.join(label).join(name.trim_start_matches('+'));
            fs::copy(&src, &dst).unwrap();
            if name.starts_with('+') {
                continue;
            }
            expected.insert(dst.display().to_string(), label);
        }
    }
    // A copy of fangscan, full of malware descriptions, must not look like malware to another copy.
    let copy = work.join("clean").join("fangscan-copy.exe");
    fs::copy(env!("CARGO_BIN_EXE_fangscan"), &copy).unwrap();
    expected.insert(copy.display().to_string(), "clean");
    // Stands in for the user's list of known malware, so the real one is neither read nor needed.
    fs::create_dir_all(work.join("appdata").join("fangscan")).unwrap();
    fs::copy(corpus.join("known-bad.txt"), work.join("appdata").join("fangscan").join("known-bad.txt")).unwrap();
    fs::write(work.join("appdata").join("fangscan").join("bad-addresses.txt"), "# a stand-in for a blocklist\n127.0.0.1 listed.example\n").unwrap();
    fs::write(work.join("appdata").join("fangscan").join("rules.txt"), "5 | zebra-loader & stage two | starts the zebra loader\n").unwrap();
    // SAFETY: nothing else runs yet that could read the environment at the same time.
    unsafe { env::set_var("LOCALAPPDATA", work.join("appdata")) };
    // fangscan's own report is full of malware evidence and must still not be flagged by a later scan.
    let report = work.join("clean").join("fangscan-report.html");
    if private {
        fangscan(&[OsStr::new("--html"), report.as_os_str(), work.join("malware").as_os_str()]);
        expected.insert(report.display().to_string(), "clean");
    }

    fs::remove_file(ESCAPED).ok();
    let start = Instant::now();
    let found = verdicts(&fangscan(&[work.as_os_str()]));
    let elapsed = start.elapsed();

    println!("\nfangscan detection harness: {} samples in {elapsed:.2?}\n", expected.len());
    let (mut failures, mut caught, mut malicious, mut false_alarms, mut held, mut attacks) = (0, 0, 0, 0, 0, 0);
    for &label in LABELS {
        for (path, _) in expected.iter().filter(|(_, l)| **l == label) {
            let got = found.get(path);
            let verdict = got.map_or("clean", |(v, _, _)| v.as_str());
            let said = |text: &str| got.is_some_and(|(_, _, lines)| lines.iter().any(|l| l.contains(text)));
            let evasive = said("evasive") && said("plays dead on:") && !said("several sandbox signs");
            let ok = match label {
                "clean" => got.is_none(),
                "suspicious" => got.is_some(),
                "malware" => verdict == "LIKELY MALWARE",
                _ => verdict == "LIKELY MALWARE" && evasive,
            };
            if label == "clean" {
                false_alarms += usize::from(got.is_some());
            } else {
                malicious += 1;
                caught += usize::from(got.is_some());
            }
            if label == "attacks" {
                attacks += 1;
                held += usize::from(ok);
            }
            failures += usize::from(!ok);
            let name = Path::new(path).file_name().unwrap().to_string_lossy().replace('\u{202e}', "{RLO}");
            let score = got.map_or(String::new(), |(_, s, _)| format!("score {s}"));
            let want = if ok { String::new() } else { format!("   <- expected {label}") };
            println!("  {}  {label:<10}  {name:<28} {verdict:<14} {score}{want}", if ok { "ok  " } else { "FAIL" });
            if !ok {
                for reason in got.map_or(&vec![], |(_, _, r)| r) {
                    println!("{:>48}{reason}", "");
                }
            }
        }
    }
    if private {
        println!("\nCaught {caught} of {malicious} malicious samples, {false_alarms} false alarms, {failures} wrong verdicts.");
    } else {
        println!("\n{false_alarms} false alarms on {} clean samples, {failures} wrong verdicts.", expected.len());
        println!("NOT TESTED HERE: the malicious samples are not in this copy. Detection is tested by tests/synthetic.rs.");
    }
    let escaped = Path::new(ESCAPED).exists();
    if attacks > 0 || escaped {
        println!("Sandbox held against {held} of {attacks} attacks, {}.", if escaped { "BUT ONE ESCAPED" } else { "nothing escaped" });
    }
    failures += usize::from(escaped);
    fs::remove_dir_all(&work).ok();
    std::process::exit(if failures == 0 { 0 } else { 1 });
}

fn fangscan(args: &[&OsStr]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_fangscan")).args(args).output().expect("can't run fangscan");
    // 0 clean, 1 flagged, 3 some files not fully checked: all are answers. 2 is an error.
    assert!(out.status.code().is_some_and(|c| c != 2 && c >= 0), "fangscan failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// path -> (verdict, score, details), read from fangscan's text output. Evidence, the only text a sample controls,
/// is indented deeper and left out.
fn verdicts(out: &str) -> BTreeMap<String, (String, u32, Vec<String>)> {
    let mut found = BTreeMap::new();
    let mut current = None;
    for line in out.lines() {
        // "LIKELY MALWARE  score 15  C:\...\invoice.pdf.js"; evidence lines are indented, so they can't fake this.
        let head = ["LIKELY MALWARE", "SUSPICIOUS"].into_iter().find(|v| line.starts_with(&format!("{v}  score ")));
        if let Some(verdict) = head {
            let (score, path) = line[verdict.len() + 8..].split_once("  ").unwrap();
            // "a.zip > bad.js" counts for the ZIP, which can have several hits: the highest score comes first.
            let path = path.split(" > ").next().unwrap();
            found.entry(path.to_string()).or_insert((verdict.to_string(), score.parse().unwrap(), Vec::new()));
            current = Some(path.to_string());
        } else if let (Some(path), Some(detail)) = (&current, line.strip_prefix("    ").filter(|l| !l.starts_with(' '))) {
            found.get_mut(path).unwrap().2.push(detail.to_string());
        }
    }
    found
}
