//! Nested helper calls share the scan's pipes, sequence number, slot and absolute deadline.
//! A header is followed by exactly the advertised number of binary bytes. Only the final
//! response is a findings JSON object. No worker-selected path is ever opened in the parent.
use super::*;
use std::io::{self, BufRead};

const MAX_RAR: usize = MAX_UNPACKED as usize;
// Allow for per-entry headers in a rewritten RAR4 with up to 50,000 members.
const MAX_COPY: usize = MAX_RAR + (3 << 20);

/// Only one exchange may use stdin/stdout at a time, including parallel JS profiles.
fn call(header: &str, data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    static PIPE: Mutex<()> = Mutex::new(());
    let _guard = lock(&PIPE);
    let id = REQUEST_ID.load(Relaxed);
    let mut out = io::stdout().lock();
    writeln!(out, "{id}\t@{}\t{header}", data.len())?;
    out.write_all(data)?;
    out.flush()?;
    let mut input = io::stdin().lock();
    let mut line = String::new();
    (&mut input).take(128).read_line(&mut line)?;
    let (tag, length) = line.strip_suffix('\n').and_then(|l| l.split_once('\t')).ok_or(io::ErrorKind::InvalidData)?;
    let (ok, length) = length.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
    if tag != id.to_string() || !matches!(ok, "0" | "1") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let limit = if ok == "1" { limit } else { MAX_TEXT };
    let size = length.parse::<usize>().ok().filter(|n| *n <= limit).ok_or(io::ErrorKind::InvalidData)?;
    let data = read_bytes(&mut input, size)?;
    if ok == "1" { Ok(data) } else { Err(io::Error::other(String::from_utf8_lossy(&data).into_owned())) }
}

fn read_bytes(input: &mut impl Read, size: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    data.try_reserve_exact(size).map_err(io::Error::other)?;
    data.resize(size, 0);
    input.read_exact(&mut data)?;
    Ok(data)
}

pub fn javascript(sample: &[u8], name: &str, profile: &str) -> Result<String, String> {
    let name = Path::new(name).file_name().and_then(OsStr::to_str).ok_or("invalid script name")?;
    let data = call(&format!("js\t{profile}\t{}", json_str(name)), sample, MAX_ENTRY).map_err(|e| e.to_string())?;
    String::from_utf8(data).map_err(|e| e.to_string())
}

pub fn tar(copy: &[u8], expected: usize, time: Duration) -> Option<Vec<u8>> {
    let data = call(&format!("rar\t{expected}\t{}", time.as_secs()), copy, expected).ok()?;
    (data.len() == expected).then_some(data)
}

enum Helper {
    Js(String, String),
    Rar(usize, Duration),
}

fn parse(header: &str, sandbox: bool) -> Option<(usize, Helper)> {
    let mut fields = header.splitn(4, '\t');
    let size = fields.next()?.parse::<usize>().ok()?;
    let (kind, arg, last) = (fields.next()?, fields.next()?, fields.next()?);
    match kind {
        "js" if sandbox && size <= MAX_ENTRY => {
            if !matches!(arg, "pc" | "vm" | "convert" | "pc+ci") && !TRAITS.iter().any(|(name, _)| arg.strip_prefix("pc+") == Some(*name)) {
                return None;
            }
            let json = Json::parse(last).ok()?;
            let name = json.str()?;
            if name.is_empty() || name.len() > MAX_TEXT || name.contains(['\0', '"', '\\', '/', ':', '\r', '\n']) {
                return None;
            }
            Some((size, Helper::Js(name.into(), arg.into())))
        }
        "rar" if (7..=MAX_COPY).contains(&size) => {
            let expected = arg.parse::<usize>().ok()?;
            let time = Duration::from_secs(last.parse().ok()?);
            (expected <= MAX_RAR && !time.is_zero() && time <= UNPACK_TIME).then_some((size, Helper::Rar(expected, time)))
        }
        _ => None,
    }
}

/// Runs on the parent's pipe thread. The scan thread still kills an unresponsive worker,
/// even when it stalls halfway through a frame or stops reading a helper response.
pub(super) fn exchange(
    input: &mut impl Write,
    output: &mut BufReader<impl Read>,
    request: &str,
    deadline: Instant,
    sandbox: bool,
) -> Result<String, &'static str> {
    let (id, _) = request.split_once('\t').ok_or("missing request number")?;
    writeln!(input, "{request}").and_then(|_| input.flush()).map_err(|_| "could not receive the request")?;
    let mut remaining = 4096; // The scan deadline also bounds repeated, short helper calls.
    loop {
        let mut line = String::new();
        let n = (&mut *output).take(MAX_ANSWER as u64 + 1).read_line(&mut line).map_err(|_| "sent an answer that is not text")?;
        if n == 0 {
            return Err("stopped before answering");
        }
        if n > MAX_ANSWER || !line.ends_with('\n') {
            return Err("sent an answer that is too long");
        }
        let Some((number, header)) = line.strip_suffix('\n').and_then(|l| l.split_once("\t@")) else {
            if !output.buffer().is_empty() {
                return Err("sent unsolicited data after the answer");
            }
            return Ok(line);
        };
        if number != id || remaining == 0 || Instant::now() >= deadline || header.len() > MAX_REQUEST {
            return Err("sent an invalid or excessive helper request");
        }
        remaining -= 1;
        let (size, helper) = parse(header, sandbox).ok_or("requested an invalid helper operation")?;
        // Limit simultaneous large RAR buffers across all scan threads.
        static RAR: Mutex<()> = Mutex::new(());
        let _rar = if matches!(helper, Helper::Rar(..)) { Some(lock(&RAR)) } else { None };
        if Instant::now() >= deadline {
            return Err("ran out of time before the helper could start");
        }
        let result = match helper {
            Helper::Js(name, profile) => {
                let data = read_bytes(output, size).map_err(|_| "sent incomplete script input")?;
                if !output.buffer().is_empty() || Instant::now() >= deadline {
                    return Err("sent unsolicited or late script data");
                }
                run_js(data, &name, &profile, deadline).map(String::into_bytes)
            }
            Helper::Rar(expected, time) => {
                let file = archive_input(output, size).map_err(|_| "sent invalid or incomplete RAR input")?;
                if !output.buffer().is_empty() || Instant::now() >= deadline {
                    return Err("sent unsolicited or late RAR data");
                }
                unpack(file, expected, deadline.min(Instant::now() + time)).map_err(|e| e.to_string())
            }
        };
        // A helper failure belongs to this member. Let the parser report it and
        // retain earlier findings, including when testing archive passwords.
        let ok = u8::from(result.is_ok());
        let result = result.unwrap_or_else(String::into_bytes);
        writeln!(input, "{id}\t{ok}\t{}", result.len())
            .and_then(|_| input.write_all(&result))
            .and_then(|_| input.flush())
            .map_err(|_| "stopped reading helper data")?;
    }
}

/// Windows tar needs seekable input for RAR4. Create a new, unshared, delete-on-close
/// file in the parent's temp folder. Never follow a worker-supplied path or reopen by name.
fn archive_input(input: &mut impl Read, size: usize) -> io::Result<fs::File> {
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!("fangscan-rar-{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Relaxed));
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(0x0400_0000) // FILE_FLAG_DELETE_ON_CLOSE
        .open(env::temp_dir().join(name))?;
    let mut stream = input.take(size as u64);
    let mut magic = [0; 7];
    stream.read_exact(&mut magic)?;
    if &magic != b"Rar!\x1a\x07\x00" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.write_all(&magic)?;
    io::copy(&mut stream, &mut file)?;
    if stream.limit() != 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

fn unpack(file: fs::File, expected: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut child = contain::spawn_tar(&file)?;
    let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no pipe from tar"))?;
    let reader = thread::spawn(move || {
        let mut out = Vec::new();
        out.try_reserve_exact(expected + 1).map_err(io::Error::other)?;
        stdout.take(expected as u64 + 1).read_to_end(&mut out)?;
        Ok::<_, io::Error>(out)
    });
    let code = loop {
        if let Some(code) = child.try_wait()? {
            break code;
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    let out = reader.join().map_err(|_| io::Error::other("tar reader stopped"))??;
    if code != 0 || out.len() != expected {
        return Err(io::Error::other("incomplete RAR output"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_helper_operations_and_bounded_payloads_are_accepted() {
        assert!(parse("8\tjs\tpc\t\"a.js\"", true).is_some());
        assert!(parse("8\tjs\tpc\t\"a.js\"", false).is_none());
        assert!(parse("64\trar\t2\t10", false).is_some());
        for header in [
            "0\tcmd.exe\t/c\t\"x\"",
            "8\tjs\t-jar\t\"a.js\"",
            "8\tjs\tpc\t\"../a.js\"",
            "8\tjs\tpc\t\"C:\\\\a.js\"",
            "8\tjs\tpc\t\"a\\u0000.js\"",
            "8\tjs\tpc\t\"a.js\"\textra",
            "67108865\tjs\tpc\t\"a.js\"",
            "7\trar\t536870913\t10",
            "7\trar\t1\t61",
            "7\trar\t1\t0",
            "18446744073709551615\trar\t1\t10",
        ] {
            assert!(parse(header, true).is_none(), "{header}");
        }
    }

    #[test]
    fn refuse_stale_truncated_and_unsolicited_helper_data_before_launch() {
        for frame in ["1\t@0\tjs\tpc\t\"a.js\"\n", "2\t@4\tjs\tpc\t\"a.js\"\nab", "2\t@1\tjs\tpc\t\"a.js\"\nxy"] {
            let mut replies = BufReader::new(frame.as_bytes());
            let mut sent = Vec::new();
            assert!(exchange(&mut sent, &mut replies, "2\t{}", Instant::now() + TIMEOUT, true).is_err());
            assert_eq!(sent, b"2\t{}\n", "{frame}");
        }
    }
}
